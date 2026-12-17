/**
 * Whether the Govern Agents hooks are present, set to fail closed and trusted, per runtime and install
 * mode.
 *
 * Every runtime is read the same way, from its `hookInstall` data (`@governagents/connectors`): the file
 * each mode names (resolved through the path tables), the events the installer writes, and the
 * keys it sets on each entry. For Claude Code and Cursor, which have writers, the report adds
 * doctor's checks (`hooks-present` runs each writer's `verify`; `./report.ts`), so their findings
 * (a missing binary, a changed entry, a `disableAllHooks`) appear with the file.
 *
 *   - **present**: every event the installer writes has a Govern Agents entry (`present`), some do
 *     (`partial`), none do or there is no file (`absent`), or the file cannot be read (`unreadable`).
 *   - **failClosed**: the keys the installer sets on an entry (`fields`: Claude Code `onFailure:
 *     "block"`, Cursor `failClosed: true`) are on every Govern Agents entry of those events (`yes`) or not
 *     (`no`); Claude Code before v2.1.295 ignores `onFailure` (`no`). A runtime whose entries carry no
 *     such key (Codex, Copilot, VS Code) is `unknown`: the file does not show it.
 *   - **trust**: Codex's user hooks through the `codexHookTrustState` (local files only; `unknown`
 *     while the capabilities record has no readable trust store for the version), Codex's managed
 *     hooks `by-policy`; a runtime the capabilities record notes no trust step for is `not-recorded`.
 *   - **switchedOff**: a settings key the hooks need (`hookInstall` `settings`, Codex
 *     `features.hooks = true`) set to another value.
 *
 * Read only; local files only.
 */
import { CAPABILITIES, connector, type CapabilitiesFile, type HookFileShape, type HookInstallMode, type HookInstallModeSpec } from '@governagents/connectors';
import { resolveInstallFile, type PathContext, type PlatformTable } from '../platform/index';
import { codexHookTrustState } from '../doctor/checks/codex-hooks-trusted';
import type { DoctorFs } from '../doctor/context';
import { hookEntryCommand, hookSpecForOs, looksLikeOurHook } from '../writers/common';
import { realScanFs, type ScanFs } from './files';
import { scanRuntimeEntry, type ScanRuntime } from './runtimes';

export type HookPresence = 'present' | 'partial' | 'absent' | 'unreadable';
export type FailClosedState = 'yes' | 'no' | 'unknown';
export type TrustState = 'trusted' | 'untrusted' | 'unknown' | 'by-policy' | 'not-recorded';

export interface HookFileReport {
  runtime: ScanRuntime;
  mode: HookInstallMode;
  /** As the runtime reads it (a machine-wide path is never shown under a test root). */
  path: string;
  /** The runtime whose install writes this file, when it is another runtime's (VS Code reads Copilot's files). */
  sharedWith?: string;
  present: HookPresence;
  /** The events the installer writes that have no Govern Agents entry. */
  missingEvents: string[];
  failClosed: FailClosedState;
  failClosedDetail: string;
  trust: TrustState;
  trustDetail: string;
  /** A settings key the hooks need, set otherwise (`~/.codex/config.toml` `features.hooks = false`); null when none is. */
  switchedOff: string | null;
}

export interface HookScanOptions {
  paths: PathContext;
  platform: PlatformTable;
  /** Where to read a machine-wide path (tests: under a temporary root). */
  systemPath(p: string): string;
  fs: DoctorFs;
  capabilities?: CapabilitiesFile;
  /** The runtime's version, for Codex's trust record; and whether it honours the fail-closed key (Claude Code's `onFailure`). */
  version: string | null;
  failClosedSupported: boolean | null;
  /** `detect`'s warning when the version is too old to honour the key. */
  failClosedWarning?: string;
  /** The scan's reads (default `realScanFs`). */
  scanFs?: ScanFs;
}

type JsonObject = Record<string, unknown>;
const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

function parse(text: string, format: string): unknown {
  if (format === 'json') return JSON.parse(text);
  if (format === 'toml') {
    const toml = (globalThis as { Bun?: { TOML?: { parse(s: string): unknown } } }).Bun?.TOML;
    if (!toml) throw new Error('no TOML parser');
    return toml.parse(text);
  }
  throw new Error(`no reader for ${format}`);
}

/** A config document, or why not; a missing file is null. The parser's message is never kept. */
function readDoc(file: string, format: string, fs: ScanFs = realScanFs): { doc: JsonObject } | { error: string } | null {
  const r = fs.readCapped(file);
  if (r.state === 'absent') return null;
  if (r.state === 'error') return { error: r.reason };
  if (r.truncated) return { error: 'larger than 1 MiB' };
  let doc: unknown;
  try { doc = parse(r.text, format); } catch { return { error: `not valid ${format.toUpperCase()}` }; }
  return isObject(doc) ? { doc } : { error: `not a ${format.toUpperCase()} object` };
}

/** The Govern Agents hook entries of a hook document, per event (any binary, the `swayantra-hook` included). */
export function swayantraEntries(doc: JsonObject, shape: HookFileShape): Map<string, JsonObject[]> {
  const out = new Map<string, JsonObject[]>();
  const hooks = isObject(doc.hooks) ? doc.hooks : {};
  for (const [event, list] of Object.entries(hooks)) {
    if (!Array.isArray(list)) continue;
    const entries = shape.grouping === 'flat'
      ? list.filter(isObject)
      : list.filter(isObject).flatMap((g) => (Array.isArray(g.hooks) ? g.hooks.filter(isObject) : []));
    // An exec-form entry (Claude Code on Windows: `command` and `args`) is read as one command line.
    const ours = entries.filter((e) => { const c = hookEntryCommand(e, shape); return typeof c === 'string' && looksLikeOurHook(c); });
    if (ours.length) out.set(event, ours);
  }
  return out;
}

const dotted = (doc: JsonObject, key: string): unknown => key.split('.').reduce<unknown>((v, k) => (isObject(v) ? v[k] : undefined), doc);
const show = (v: unknown) => (typeof v === 'string' ? JSON.stringify(v) : String(v));

function failClosedOf(spec: HookInstallModeSpec, entries: Map<string, JsonObject[]>, opts: HookScanOptions, runtime: ScanRuntime): { state: FailClosedState; detail: string } {
  const keyed = spec.events.filter((e) => e.fields && Object.keys(e.fields).length > 0);
  if (keyed.length === 0) return { state: 'unknown', detail: `the ${scanRuntimeEntry(runtime).label} hook file has no fail-closed setting, so the file does not show what a hook failure does` };
  const wanted = Object.entries(keyed[0]!.fields!).map(([k, v]) => `${k}: ${show(v)}`).join(', ');
  const problems: string[] = [];
  for (const e of keyed) {
    const ours = entries.get(e.event) ?? [];
    if (ours.length === 0) { problems.push(`${e.event} has no entry`); continue; }
    for (const [k, v] of Object.entries(e.fields!)) if (ours.some((o) => o[k] !== v)) problems.push(`${e.event} lacks ${k}: ${show(v)}`);
  }
  if (problems.length) return { state: 'no', detail: problems.join('; ') };
  if (opts.failClosedSupported === false) return { state: 'no', detail: opts.failClosedWarning ?? `this ${scanRuntimeEntry(runtime).label} version does not honour ${wanted}` };
  return { state: 'yes', detail: `every entry sets ${wanted}${opts.failClosedSupported === null ? ' (the runtime version could not be read, so whether it honours it is unknown)' : ''}` };
}

function trustOf(runtime: ScanRuntime, mode: HookInstallMode, present: HookPresence, opts: HookScanOptions): { state: TrustState; detail: string } {
  if (present === 'absent' || present === 'unreadable') return { state: 'unknown', detail: 'no Govern Agents entry to trust' };
  if (runtime === 'codex' && mode === 'managed') return { state: 'by-policy', detail: 'ChatGPT (Codex) trusts managed hooks (requirements.toml) by policy, with no /hooks step' };
  if (runtime === 'codex' && mode === 'user') {
    const s = codexHookTrustState(opts.paths, opts.version, { platform: opts.platform, fs: opts.fs, record: opts.capabilities ?? CAPABILITIES });
    if (s.state === 'trusted') return { state: 'trusted', detail: `${s.trustFile} names every Govern Agents hook command` };
    if (s.state === 'untrusted') return { state: 'untrusted', detail: `ChatGPT (Codex) skips the Govern Agents hooks until they are trusted: open it, run /hooks and trust them (${s.trustFileMissing ? `${s.trustFile} does not exist` : `${s.trustFile} does not name ${s.untrusted.length} of them`})` };
    if (s.state === 'unknown') return { state: 'unknown', detail: s.why };
    return { state: 'unknown', detail: s.state === 'hooks-unreadable' ? s.reason : 'no Govern Agents entry to trust' };
  }
  const record = opts.capabilities ?? CAPABILITIES;
  const versions = record.runtimes[runtime]?.versions ?? {};
  const anyTrust = Object.values(versions).some((v) => (v as { hookTrust?: unknown }).hookTrust !== undefined);
  return anyTrust
    ? { state: 'unknown', detail: 'the scan cannot read this runtime\'s hook trust yet' }
    : { state: 'not-recorded', detail: 'the capabilities record notes no hook-trust step for this runtime' };
}

/** The hook files of one runtime, in its `hookInstall` modes' order (a project file only inside a repository). */
export function scanRuntimeHooks(runtime: ScanRuntime, opts: HookScanOptions): HookFileReport[] {
  const out: HookFileReport[] = [];
  for (const mode of scanRuntimeEntry(runtime).hookModes) {
    // As this OS's writers spell the entries (on Windows, Copilot's `powershell` key in place of `bash`).
    const spec = hookSpecForOs(connector(runtime)?.hookInstall?.[mode], opts.platform.os);
    if (!spec) continue;
    if (spec.file.scope === 'project' && !opts.paths.projectDir) continue;
    let file: string;
    try { file = resolveInstallFile(opts.platform, spec.file, opts.paths); } catch { continue; }
    const readAt = spec.file.scope === 'system' ? opts.systemPath(file) : file;
    const doc = readDoc(readAt, spec.file.format, opts.scanFs);
    const sharedWith = spec.command.runtime !== runtime ? { sharedWith: spec.command.runtime } : {};
    let present: HookPresence;
    let entries = new Map<string, JsonObject[]>();
    if (doc === null) present = 'absent';
    else if ('error' in doc) present = 'unreadable';
    else {
      try { entries = swayantraEntries(doc.doc, spec.shape); } catch { entries = new Map(); }
      const have = spec.events.filter((e) => entries.has(e.event)).length;
      present = entries.size === 0 ? 'absent' : have === spec.events.length ? 'present' : 'partial';
    }
    const missingEvents = present === 'absent' || present === 'unreadable' ? spec.events.map((e) => e.event) : spec.events.filter((e) => !entries.has(e.event)).map((e) => e.event);
    const fc = present === 'absent' || present === 'unreadable'
      ? { state: 'unknown' as const, detail: doc && 'error' in doc ? `${file}: ${doc.error}` : 'no Govern Agents entry' }
      : failClosedOf(spec, entries, opts, runtime);
    const trust = trustOf(runtime, mode, present, opts);
    let switchedOff: string | null = null;
    for (const s of spec.settings) {
      let sf: string;
      try { sf = resolveInstallFile(opts.platform, s.file, opts.paths); } catch { continue; }
      const sd = readDoc(s.file.scope === 'system' ? opts.systemPath(sf) : sf, s.file.format, opts.scanFs);
      if (!sd || 'error' in sd) continue;
      const v = dotted(sd.doc, s.key);
      if (v !== undefined && v !== s.value) { switchedOff = `${sf} sets ${s.key} = ${show(v)}; the hooks need ${show(s.value)}`; break; }
    }
    out.push({ runtime, mode, path: file, ...sharedWith, present, missingEvents, failClosed: fc.state, failClosedDetail: fc.detail, trust: trust.state, trustDetail: trust.detail, switchedOff });
  }
  return out;
}
