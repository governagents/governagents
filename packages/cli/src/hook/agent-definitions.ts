/**
 * The hook's report on an agent definition write (and its change to the "File write or edit" row).
 *
 * A coding agent's write to an agent definition file (`.claude/agents/*.md` and the other `agent-definition` locations
 * of `@governagents/policy/commands`) follows the tenant's setting, `allow`, `require-approval` or `block`, and the server
 * decides it from the file's full text. This module is what the hook adds for that, after the wire build
 * (`./wire-payload.ts`) and the local secret scan (`./local-scan.ts`) succeeded, as the hook context field
 * `swayantra_agent_definitions` (`WIRE_AGENT_DEFINITIONS_FIELD`, `WireAgentDefinitionEntry`):
 *
 *   - **The attachment.** One entry per target, sent only when all of these hold:
 *       - the local profile says `agentDefinitions.attachContent` (the setting is not `block`; a profile without the
 *         field attaches nothing);
 *       - every target of the call is an `agent-definition` change and nothing else (the classifier's own judgement,
 *         with the hook's real-path reader: no other class, no `symlinkEscape`, and no `agent.definition-escalation`
 *         from it, which an unseen source, a patch's Update or Move, or a patch that also touches another file raises);
 *       - the (runtime, tool) pair is a row of `WHOLE_FILE_TOOLS`, read for the runtime the adapter read the payload
 *         as (`wholeFileToolFor`), and the payload is the runtime's own (`hookSource: 'native'`): only Claude Code's
 *         `Write` and Codex's `apply_patch` Add File and Delete File have documented payloads that carry the whole text.
 * The classifier has no runtime, so this is where a Cursor, Copilot or VS Code `Write` stops counting;
 *       - the text is the one the call's own content summary describes (the same SHA-256 and size: a Claude Code
 *         `Write`'s `tool_input.content`, a Codex patch's `tool_input.swayantra_patch`), its local scan found no secret
 *         (`fingerprints` empty) and did not reach the scan limit, and it is at most 64 KiB;
 *       - no target's path holds a secret, and the report's texts fit `WIRE_AGENT_DEFINITION_LIMITS`.
 *     A Codex entry's text is the whole patch, from which the server takes the path's Add File body itself.
 *   - **The file it replaces.** Read with a capped reader that does not follow a final link (`O_NOFOLLOW`, and
 *     `O_NONBLOCK` so a FIFO swapped in cannot hold the hook), and scanned with the same detectors. Its text is sent only
 *     when it is a regular UTF-8 file within 64 KiB, its scan finds no secret, and neither link fact below holds (through
 *     a link it is another file's text too); otherwise the entry says `previous.unreadable` (the safer choice: a file
 *     holding a secret is never sent).
 *   - **Link and inode facts.** `symlink`: the file, or a folder on its path from the agent folder down (`.claude`,
 *     `.claude/agents`, a subfolder), is a symbolic link or junction (`lstat` of each). `links`: the file's link count
 *     from the open file itself (`fstat`), so a hard link to `settings.json` or `.codex/config.toml`, which no real path
 *     reveals, shows as `links > 1`.
 *   - **The local inspector.** The same pure inspector the server runs (`inspectAgentDefinition`,
 *     `inspectAgentDefinitionDelete`), on the new text (a Codex Add File body from `patchAddedFiles`) against the file it
 *     replaces.
 *
 * When anything stops the attachment, or a link fact, an unreadable file it replaces, or an inspector finding needs a
 * person, the hook raises `agent.definition-escalation` as a local verdict (`withAgentDefinitionReport`). Local verdicts
 * only add: the server never lowers anything for them, and it judges the attached text itself. So a failure here can
 * only make a write need approval, never allow one. An entry is still sent for a finding (a file that declares hooks,
 * say), so the approver sees the text. Nothing is attached for a read, a shell write, a post event or any other call.
 *
 * What it never does: send a text whose scan found a secret, send anything under `block`, or send any other file's
 * content (every other content travels as its summary).
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`): Node built-ins, the connectors hooks subpath
 * and the cedar-free policy subpaths only.
 */
import { createHash } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync, realpathSync } from 'node:fs';
import * as path from 'node:path';
import {
  isPairedPermissionRequest,
  isWireContentSummary,
  WIRE_AGENT_DEFINITION_LIMITS,
  WIRE_AGENT_DEFINITION_VERSION,
  WIRE_AGENT_DEFINITIONS_FIELD,
  WIRE_PATCH_FIELD,
  wireHashText,
  wireUtf8Bytes,
  type HookEventV2,
  type WireAgentDefinitionEntry,
  type WireAgentDefinitionPrevious,
} from '@governagents/connectors/hooks';
import { scanString, type Detector } from '@governagents/policy/classify';
import {
  agentDefinitionFormat,
  agentDefinitionHostAt,
  CLASSIFIER_VERSION,
  classifyFileToolCall,
  inspectAgentDefinition,
  inspectAgentDefinitionDelete,
  patchAddedFiles,
  wholeFileToolFor,
  type AgentDefinitionInspection,
  type ClassifiedTarget,
  type WholeFileTool,
} from '@governagents/policy/commands';
import type { LocalProfile } from './local-profile';
import { profileDetectors } from './local-scan';

/** The risk id the hook raises as a local verdict when an agent definition write needs a person. */
export const AGENT_DEFINITION_ESCALATION_ID = 'agent.definition-escalation';

/** The runtime field that holds the tool input in both whole-file runtimes' payloads (Claude Code and Codex document `tool_input`). */
const TOOL_INPUT_FIELD = 'tool_input';

/** What is at a path, without following a final link. */
export interface AgentDefinitionStat {
  kind: 'file' | 'dir' | 'symlink' | 'other';
  links: number;
  size: number;
}

export type AgentDefinitionRead = { ok: true; bytes: Uint8Array; links: number } | { ok: false; why: 'missing' | 'link' | 'not-file' | 'too-large' | 'error'; links?: number };

/** File access for the report; tests pass a real temporary folder or a fake. */
export interface AgentDefinitionFs {
  /** What is at `p` without following a final link; null when nothing is there; `'error'` when it cannot be told. */
  lstat(p: string): AgentDefinitionStat | null | 'error';
  /** The regular file at `p`, opened without following a final link, at most `maxBytes`: its bytes and the open file's link count, or why not. */
  readFile(p: string, maxBytes: number): AgentDefinitionRead;
  /** `p` with every link followed, or null (for the classifier's real-path check). */
  realpath(p: string): string | null;
}

const errno = (err: unknown): string => (err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'string' ? (err as { code: string }).code : '');

/** The real file system, every call total. */
export function nodeAgentDefinitionFs(): AgentDefinitionFs {
  return {
    lstat(p) {
      try {
        const s = lstatSync(p);
        return { kind: s.isSymbolicLink() ? 'symlink' : s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other', links: s.nlink, size: s.size };
      } catch (err) {
        const code = errno(err);
        return code === 'ENOENT' || code === 'ENOTDIR' ? null : 'error';
      }
    },
    readFile(p, maxBytes) {
      let fd: number | null = null;
      try {
        // No final link followed (POSIX; Windows has no O_NOFOLLOW, and `lstat` above it decides), and no wait on a FIFO.
        fd = openSync(p, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
        const st = fstatSync(fd);
        if (!st.isFile()) return { ok: false, why: 'not-file', links: st.nlink };
        if (st.size > maxBytes) return { ok: false, why: 'too-large', links: st.nlink };
        const buf = Buffer.alloc(maxBytes + 1);
        let n = 0;
        while (n <= maxBytes) {
          const r = readSync(fd, buf, n, buf.length - n, null);
          if (r <= 0) break;
          n += r;
        }
        if (n > maxBytes) return { ok: false, why: 'too-large', links: st.nlink };
        return { ok: true, bytes: new Uint8Array(buf.subarray(0, n)), links: st.nlink };
      } catch (err) {
        const code = errno(err);
        if (code === 'ENOENT' || code === 'ENOTDIR') return { ok: false, why: 'missing' };
        // ELOOP (Linux, macOS) and EMLINK (FreeBSD): the final component is a link and O_NOFOLLOW refused it.
        if (code === 'ELOOP' || code === 'EMLINK') return { ok: false, why: 'link' };
        return { ok: false, why: 'error' };
      } finally {
        if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
      }
    },
    realpath(p) {
      try { return realpathSync(p); } catch { return null; }
    },
  };
}

/** What the hook adds for one event: the entries to send (possibly none) and whether it raises the escalation as a local verdict. */
export interface AgentDefinitionReport {
  /** The `swayantra_agent_definitions` entries; empty when nothing is attached. */
  entries: WireAgentDefinitionEntry[];
  /** True when the hook raises `agent.definition-escalation` (a local verdict, which only adds). */
  escalate: boolean;
  /** Why, in fixed words (never a value from the file); kept for tests and never sent. */
  reasons: string[];
}

export interface AgentDefinitionReportOptions {
  /** The tenant's profile: `agentDefinitions.attachContent` and the secret detectors. */
  profile: LocalProfile;
  /** `buildWirePayload`'s output for this event: the content summaries an attached text must match. */
  wirePayload: Record<string, unknown>;
  /** The workspace root the local context found (as read, before its scan), or null. */
  workspaceRoot: string | null;
  /** The OS account's home directory, or null. */
  home: string | null;
  fs?: AgentDefinitionFs;
}

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const CHANGES: ReadonlySet<string> = new Set(['write', 'append', 'delete', 'link']);
const sha256Wire = (text: string): string => wireHashText(new Uint8Array(createHash('sha256').update(text, 'utf8').digest()));
const hasSecret = (text: string, detectors: readonly Detector[]): boolean => {
  const r = scanString(text, detectors);
  return r.limitExceeded === true || r.findings.some((f) => f.cls === 'secret');
};

/** The target as the classifier judged it clean apart from the setting: an `agent-definition` change and nothing else. */
function attachable(t: ClassifiedTarget): boolean {
  return (t.access === 'write' || t.access === 'delete') && !t.unresolved && !t.symlinkEscape && t.classes.length === 1 && t.classes[0] === 'agent-definition' && t.riskIds.length === 1 && t.riskIds[0] === 'agent.definition-write';
}

/** A target's path on this machine: `~` with the home directory, a relative one against the event's working directory. */
export function nativeTargetPath(p: string, cwd: string | null, home: string | null): string | null {
  let q = p;
  if (q === '~' || q.startsWith('~/') || q.startsWith('~\\')) {
    if (!home) return null;
    q = path.join(home, q.slice(1));
  }
  if (path.isAbsolute(q)) return path.resolve(q);
  return cwd && path.isAbsolute(cwd) ? path.resolve(cwd, q) : null;
}

/**
 * Whether the file at `abs`, or a folder on its path from the outermost agent folder down (a folder of
 * `AGENT_DEFINITION_FOLDERS`, or `.gemini/config`, directly followed by `agents`), is a symbolic link or junction.
 * Folders above it (a symlinked home or volume) do not change which agent definition the runtime reads, and are not
 * counted. A path with no agent folder, or a component that cannot be told, counts as a link (the strict side).
 */
export function agentDefinitionLinked(abs: string, fs: AgentDefinitionFs): boolean {
  const segs = abs.split(/[\\/]+/);
  const lower = segs.map((s) => s.toLowerCase());
  let start = -1;
  for (let i = 0; i + 1 < segs.length; i++) {
    const host = agentDefinitionHostAt(lower, i);
    if (host >= 0) { start = host; break; }
  }
  if (start < 1) return true;
  // The paths from the agent folder down to the file, by `dirname` (so a drive letter or a UNC prefix stays as it is).
  const chain: string[] = [];
  let at = abs;
  for (let i = segs.length - 1; i >= start; i--) {
    chain.unshift(at);
    at = path.dirname(at);
  }
  for (let i = 0; i < chain.length; i++) {
    const st = fs.lstat(chain[i]!);
    if (st === null) return false;
    if (st === 'error' || st.kind === 'symlink') return true;
    if (i < chain.length - 1 && st.kind !== 'dir') return true;
  }
  return false;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** The file a target replaces, as sent (`previous`), and the text the inspector compares with (null when it cannot be read). */
function readPrevious(abs: string, fs: AgentDefinitionFs, detectors: readonly Detector[]): { previous: WireAgentDefinitionPrevious; text: string | null; links: number } {
  const st = fs.lstat(abs);
  if (st === null) return { previous: { exists: false }, text: null, links: 0 };
  const unreadable = (links: number) => ({ previous: { exists: true, unreadable: true as const }, text: null, links });
  // A link, a folder, a FIFO, a device or a socket is not read at all.
  if (st === 'error') return unreadable(0);
  if (st.kind !== 'file') return unreadable(st.links);
  const r = fs.readFile(abs, WIRE_AGENT_DEFINITION_LIMITS.textBytes);
  if (!r.ok) return r.why === 'missing' ? { previous: { exists: false }, text: null, links: 0 } : unreadable(r.links ?? st.links);
  let text: string;
  try { text = UTF8.decode(r.bytes); } catch { return unreadable(r.links); }
  if (hasSecret(text, detectors)) return unreadable(r.links);
  return { previous: { exists: true, text }, text, links: r.links };
}

/** The new text the call carries for its whole-file row, if it is the one the call's own summary describes (same SHA-256 and size). */
function attachedText(event: HookEventV2, row: WholeFileTool, wirePayload: Record<string, unknown>): { text: string; summaryClean: boolean } | null {
  const field = row.kind === 'write' ? row.contentField : row.patchField;
  const text = field ? event.args?.[field] : undefined;
  if (typeof text !== 'string') return null;
  let input: unknown = wirePayload[TOOL_INPUT_FIELD];
  if (typeof input === 'string') { try { input = JSON.parse(input); } catch { return null; } }
  if (!isRecord(input)) return null;
  const summary = row.kind === 'write' ? input[row.contentField!] : input[WIRE_PATCH_FIELD];
  if (!isWireContentSummary(summary) || summary.sha256 !== sha256Wire(text) || summary.bytes !== wireUtf8Bytes(text)) return null;
  return { text, summaryClean: summary.fingerprints.length === 0 && summary.limitExceeded !== true };
}

/** One target's inspection by the local inspector, or a reason it cannot be inspected. */
function inspectTarget(t: ClassifiedTarget, newText: string | null, prev: { previous: WireAgentDefinitionPrevious; text: string | null }): AgentDefinitionInspection | string {
  const format = agentDefinitionFormat(t.path);
  if (prev.previous.exists && prev.text === null) return 'the file it replaces cannot be sent or compared';
  if (t.access === 'delete') {
    if (!prev.previous.exists || prev.text === null) return 'a delete of a file that is not there';
    return inspectAgentDefinitionDelete(prev.text, format);
  }
  if (newText === null) return 'an Add File body that does not parse';
  return inspectAgentDefinition(newText, { format, previous: prev.previous.exists && prev.text !== null ? { exists: true, text: prev.text } : { exists: false } });
}

/**
 * The report for one event, or null when the event changes no agent definition (a read, a shell command, a post event,
 * any other file). Total: never throws. A failure before the event is known to change an agent definition is null (the
 * server classifies the write itself and escalates a missing report); a failure after it escalates with no entries.
 */
export function agentDefinitionReportFor(event: HookEventV2, opts: AgentDefinitionReportOptions): AgentDefinitionReport | null {
  if (event.phase !== 'pre' && !isPairedPermissionRequest(event)) return null;
  if (event.family !== 'file.write' && event.family !== 'file.delete') return null;
  const fs = opts.fs ?? nodeAgentDefinitionFs();
  let targets: ClassifiedTarget[];
  let unreadableTargets: number;
  const cwd = event.cwd && path.isAbsolute(event.cwd) ? path.resolve(event.cwd) : null;
  // The same context and reader the local verdicts classify with (`localVerdictsFor`), so both see the same classes.
  const root = opts.workspaceRoot ?? cwd;
  try {
    const c = classifyFileToolCall(
      { family: event.family, toolName: event.toolName, args: event.args ?? {}, rawInput: event.rawInput },
      { ...(cwd ? { cwd } : {}), ...(root ? { workspaceRoot: root } : {}), ...(opts.home ? { home: opts.home } : {}) },
      { realpath: (p) => (path.isAbsolute(p) ? fs.realpath(p) : null) },
    );
    targets = c.files.targets;
    unreadableTargets = c.unreadable.length;
  } catch {
    return null;
  }
  const defs = targets.filter((t) => t.classes.includes('agent-definition') && CHANGES.has(t.access));
  if (!defs.length) return null;
  const reasons: string[] = [];
  const none = (why: string): AgentDefinitionReport => ({ entries: [], escalate: true, reasons: [...reasons, why] });
  try {
    if (opts.profile.agentDefinitions?.attachContent !== true) return none('the local profile does not ask for agent definition text (the setting is block, or the server sent none)');
    const row = event.hookSource === 'native' ? wholeFileToolFor(event.runtime, event.toolName) : undefined;
    if (!row) return none(`${event.runtime} ${event.toolName} is not a tool whose documented payload carries the whole file`);
    if (unreadableTargets > 0 || !targets.every(attachable)) return none('a target is not only an agent definition seen whole (another class or file, a link the classifier saw, or a source that is never whole)');
    if (targets.length > WIRE_AGENT_DEFINITION_LIMITS.entries) return none(`more than ${WIRE_AGENT_DEFINITION_LIMITS.entries} targets`);
    if (new Set(targets.map((t) => t.path)).size !== targets.length) return none('a path named twice');
    const compiled = profileDetectors(opts.profile);
    if (!compiled.ok) return none('the local scan cannot run');
    const detectors = compiled.detectors;
    if (targets.some((t) => hasSecret(t.path, detectors))) return none('a target path holds a secret');
    const writes = targets.some((t) => t.access === 'write');
    const carried = writes ? attachedText(event, row, opts.wirePayload) : null;
    if (writes && !carried) return none('the text is not the one the call\'s content summary describes');
    if (carried && !carried.summaryClean) return none('the local scan found a secret in the text, or did not cover all of it');
    if (carried && wireUtf8Bytes(carried.text) > WIRE_AGENT_DEFINITION_LIMITS.textBytes) return none(`the text is over ${WIRE_AGENT_DEFINITION_LIMITS.textBytes} bytes`);
    const bodies = row.kind === 'apply_patch' && carried ? patchAddedFiles(carried.text) : null;
    const entries: WireAgentDefinitionEntry[] = [];
    let total = 0;
    let escalate = false;
    for (const t of targets) {
      const abs = nativeTargetPath(t.path, cwd, opts.home);
      if (!abs) return none('a target path that cannot be found on this machine');
      const symlink = agentDefinitionLinked(abs, fs);
      let prev = readPrevious(abs, fs, detectors);
      // Through a link, the file it replaces is some other file's text too (a hard link to `settings.json`, a linked
      // folder): it is not sent, and the write cannot be compared, so it escalates.
      if ((symlink || prev.links > 1) && prev.text !== null) prev = { previous: { exists: true, unreadable: true }, text: null, links: prev.links };
      const op = t.access === 'delete' ? 'delete' : 'write';
      const newText = op === 'write' ? (row.kind === 'write' ? carried!.text : (bodies?.find((b) => b.path === t.path)?.text ?? null)) : null;
      const inspection = inspectTarget(t, newText, prev);
      if (typeof inspection === 'string') { escalate = true; reasons.push(inspection); }
      else if (!inspection.plain) { escalate = true; reasons.push(`the local inspector found ${inspection.findings.map((f) => f.kind).join(', ')}`); }
      if (symlink) { escalate = true; reasons.push('the file or a folder on its path is a link'); }
      if (prev.links > 1) { escalate = true; reasons.push('the file has more than one link'); }
      const entry: WireAgentDefinitionEntry = { v: WIRE_AGENT_DEFINITION_VERSION, path: t.path, op, ...(op === 'write' ? { text: carried!.text } : {}), previous: prev.previous, symlink, links: prev.links };
      total += (entry.text !== undefined ? wireUtf8Bytes(entry.text) : 0) + (prev.previous.text !== undefined ? wireUtf8Bytes(prev.previous.text) : 0);
      if (total > WIRE_AGENT_DEFINITION_LIMITS.reportBytes) return none(`the report is over ${WIRE_AGENT_DEFINITION_LIMITS.reportBytes} bytes`);
      entries.push(entry);
    }
    return { entries, escalate, reasons };
  } catch {
    return none('the report could not be built');
  }
}

/**
 * The local context with the report added: its entries as `swayantra_agent_definitions`, and, when the hook escalates,
 * `agent.definition-escalation` among the local verdicts' file risk ids (created when the context has none). A null
 * report changes nothing. The texts are not scanned again here: the new text's scan is its summary's (it is attached
 * only when that found no secret), the file it replaces was scanned when it was read, and the paths are the call's own.
 */
export function withAgentDefinitionReport(context: Record<string, unknown>, report: AgentDefinitionReport | null): Record<string, unknown> {
  if (!report) return context;
  const out: Record<string, unknown> = { ...context };
  delete out[WIRE_AGENT_DEFINITIONS_FIELD];
  if (report.entries.length) out[WIRE_AGENT_DEFINITIONS_FIELD] = report.entries;
  if (report.escalate) {
    const prior = isRecord(out.swayantra_local_verdicts) ? out.swayantra_local_verdicts : null;
    const verdicts: Record<string, unknown> = prior ? { ...prior } : { riskIds: [], classifierVersion: CLASSIFIER_VERSION };
    const ids = Array.isArray(verdicts.fileRiskIds) ? verdicts.fileRiskIds.filter((x): x is string => typeof x === 'string') : [];
    verdicts.fileRiskIds = [...new Set([...ids, AGENT_DEFINITION_ESCALATION_ID])].sort();
    out.swayantra_local_verdicts = verdicts;
  }
  return out;
}
