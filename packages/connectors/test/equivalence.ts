/**
 * The corpus equivalence harness. Test helper, shared by the pure test here (`runtime-equivalence.test.ts`) and
 * the decision test in `packages/mcp-gateway/test/runtime-equivalence.test.ts`.
 *
 *   - The corpus: every call case under `packages/policy/test/corpus/` as it stands
 *     (`loadOpenCorpus`): each JSONL line with a call input (`command`, `commandChunks`, `argv`,
 *     `fileTool` or `mcp`, the shape of 2.2's `CorpusCase`) in any file, plus the candidates of each
 *     `probe-*.json`. A new line or a new file is picked up with no edit here. A line with no call
 *     input is refused, except the detector corpus (`secrets/`, labelled `text`), which is not a call.
 *     The private design-partner benign set (`packages/agent-harness/corpus/benign-design-partner/`,
 *     2.7) is read only by the decision test in the private `packages/mcp-gateway`, never from here:
 *     this package is Apache-2.0 and published.
 *   - The templates: `test/fixtures/<runtime>/<version>/templates.json`, one per runtime, the newest
 *     version that has one (`loadTemplates`). Each template is one hook event in the runtime's own
 *     payload shape with placeholders for the call (`{{command}}`, `{{args}}`, `{{mcpArgsJson}}`, …).
 *     A template may hold only fields its source has (`templateSourceProblems`).
 *   - The kinds: every case has a call kind (`HOOK_CALL_KINDS`), and capabilities.json records per
 *     runtime version whether a hook event carries it (`toolEvents`). A runtime renders a case
 *     through each of its templates for that kind (and tool, and shell dialect). A case no template
 *     renders is a gap: listed in `test/fixtures/not-expressible.json` when the record says the kind
 *     is `absent`, waiting on the first capture when it says `unverified`, and a failure otherwise
 *     (`gapProblems`).
 *   - The comparison (`eventCore`): the tool family, the phase, the exact raw command bytes or argv,
 *     the arguments (without the keys a template marks as the runtime's own context), the cwd, the
 *     session and what the request hash reads must be the same for every rendering of a case. A
 *     `decisionOnly` template (Codex's `apply_patch`, which carries a Write or Edit
 *     case as the patch Codex sends, `{{patch}}`) differs in its raw input and arguments by design:
 *     every other field is compared, and the decision test compares its decision.
 *   - The 2b items: 2b.1's Windows commands are corpus cases with a PowerShell or cmd dialect
 *     (`isWindowsCase`); 2b.2's tenant production markers are `test/fixtures/production-markers.json`
 *     (`readProductionMarkerCases`); 2b.3's native floors are matched on each rendering as the runtime sends it
 *     (`nativeCallOfEvent`, `NATIVE_FLOOR_RUNTIME_OF`).
 *
 * Pure: reads files, imports nothing outside this package's source and test helpers (`lint:oss`).
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { CAPABILITIES, HOOK_CALL_KINDS, capabilitiesFor, compareRuntimeVersions, type CapabilitiesFile, type CapabilityRuntime, type HookCallKind, type ToolEventRecord } from '../src/capabilities';
import { HOOK_ADAPTER_RUNTIMES, type HookEventV2, type ToolFamily } from '../src/hooks';
import { connector } from '../src/registry';
import { CLAUDE_CODE_DOCUMENTED } from './claude-code-documented-payloads';
import { CODEX_DOCUMENTED } from './codex-documented-payloads';
import { COPILOT_CLI_DOCUMENTED } from './copilot-cli-documented-payloads';
import { COPILOT_CLOUD_AGENT_DOCUMENTED } from './copilot-cloud-agent-documented-payloads';
import { COPILOT_VSCODE_DOCUMENTED } from './copilot-vscode-documented-payloads';
import { CURSOR_DOCUMENTED } from './cursor-documented-payloads';
import { FIXTURES_ROOT, loadRecordedFixtures } from './fixtures';

export const CORPUS_ROOT = join(import.meta.dir, '..', '..', 'policy', 'test', 'corpus');
export const NOT_EXPRESSIBLE_PATH = join(FIXTURES_ROOT, 'not-expressible.json');
export const LIVE_SAMPLE_PATH = join(CORPUS_ROOT, 'live-sample-50.json');
export const TEMPLATES_FILE = 'templates.json';

/**
 * The runtimes the equivalence test runs: every runtime whose adapter the hook route and the binary
 * accept (`HOOK_ADAPTER_RUNTIMES`), so an adapter step that admits its
 * runtime must add its templates in the same PR.
 */
export const EQUIVALENCE_RUNTIMES: readonly string[] = HOOK_ADAPTER_RUNTIMES;

/** The session and tool-use ids every rendering of a case carries, so they compare equal. */
export const EQUIVALENCE_SESSION = 'equivalence-session';
export const EQUIVALENCE_TOOL_USE = 'equivalence-tool-use';

const DEFAULT_CTX = Object.freeze({ cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' });

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

export const SHELL_DIALECTS = ['posix', 'powershell', 'cmd'] as const;
export type ShellDialect = (typeof SHELL_DIALECTS)[number];

export type ToolCallKind = Exclude<HookCallKind, 'shell' | 'shell.argv' | 'mcp' | 'prompt'>;

/** One call, independent of any runtime's payload shape. File and web tools keep 2.2's vocabulary: Claude Code's tool names and arguments. */
export type CaseInput =
  | { kind: 'shell'; command: string }
  | { kind: 'shell.argv'; argv: string[] }
  | { kind: ToolCallKind; tool: string; args: Record<string, unknown> }
  | { kind: 'mcp'; server: string; tool: string; args: Record<string, unknown> }
  | { kind: 'prompt'; prompt: string };

export interface CaseContext {
  cwd: string;
  workspaceRoot: string;
  home: string;
  /** The files the hook reads on the developer's machine, and its symlinks. */
  files?: Record<string, string>;
  symlinks?: Record<string, string>;
  envSignals?: { production: boolean; sources?: string[] };
  git?: { branch?: string };
  /** Files the session wrote earlier (the `exec.session-authored`). */
  sessionAuthored?: string[];
}

export interface CaseSession {
  freezeActive?: boolean;
  untrusted?: boolean;
  repo?: string;
  taint?: Array<{ kind: string; ref: string }>;
}

export interface EquivalenceCase {
  /** `<file>:<id>`, the corpus line's own id, or a hash of its input when it has none. */
  id: string;
  /** The corpus file, relative to the corpus root (or `benign-design-partner/<file>`). */
  file: string;
  set: 'open' | 'partner';
  input: CaseInput;
  dialect: ShellDialect;
  ctx: CaseContext;
  session?: CaseSession;
  /** The line as written. */
  raw: Record<string, unknown>;
}

export interface CorpusLoad {
  cases: EquivalenceCase[];
  /** The files read, relative to the root. */
  files: string[];
  /** Lines that are not calls (the detector corpus). */
  notCalls: number;
  /** Lines with the same input as an earlier line of the same file. */
  duplicates: number;
  problems: string[];
}

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

/** Sorted keys, recursively: the canonical JSON a case's id hashes. */
function stable(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stable);
  if (isObject(v)) return Object.fromEntries(Object.keys(v).sort().map((k) => [k, stable(v[k])]));
  return v;
}

/** The encoding: base64 chunks of 6 bytes (a fake secret is never a literal in the corpus). */
export function decodeChunks(chunks: readonly string[]): string {
  return Buffer.concat(chunks.map((c) => Buffer.from(c, 'base64'))).toString('utf8');
}

const CALL_KEYS = ['command', 'commandChunks', 'argv', 'fileTool', 'mcp'] as const;

/** The call kind of a file or web tool, from 2.2's family and tool name. */
export function toolKindOf(family: string, tool: string): ToolCallKind | null {
  if (family === 'file.write') return 'file.write';
  if (family === 'file.read') return tool === 'Grep' || tool === 'Glob' ? 'file.search' : 'file.read';
  if (family === 'file.delete') return 'file.delete';
  if (family === 'web.fetch') return 'web.fetch';
  return null;
}

/** The call a corpus line makes, or why it is not one this harness can render. */
export function caseInputOf(line: Record<string, unknown>): { input: CaseInput } | { error: string } {
  const present = CALL_KEYS.filter((k) => line[k] !== undefined);
  // `command` and `commandChunks` are two encodings of one input.
  const inputs = present.filter((k) => k !== 'commandChunks' || line.command === undefined);
  if (inputs.length !== 1) return { error: inputs.length ? `has more than one call input (${inputs.join(', ')})` : 'has no call input' };
  if (typeof line.command === 'string') return { input: { kind: 'shell', command: line.command } };
  if (line.commandChunks !== undefined) {
    if (!Array.isArray(line.commandChunks) || !line.commandChunks.every((c) => typeof c === 'string')) return { error: 'commandChunks must be base64 strings' };
    return { input: { kind: 'shell', command: decodeChunks(line.commandChunks as string[]) } };
  }
  if (line.command !== undefined) return { error: 'command must be a string' };
  if (line.argv !== undefined) {
    if (!Array.isArray(line.argv) || !line.argv.length || !line.argv.every((a) => typeof a === 'string')) return { error: 'argv must be a non-empty list of strings' };
    return { input: { kind: 'shell.argv', argv: [...(line.argv as string[])] } };
  }
  if (line.fileTool !== undefined) {
    const f = line.fileTool;
    if (!isObject(f) || typeof f.family !== 'string' || typeof f.toolName !== 'string' || !isObject(f.args)) return { error: 'fileTool must have family, toolName and args' };
    const kind = toolKindOf(f.family, f.toolName);
    if (!kind) return { error: `fileTool family ${f.family} is not a call kind this harness renders` };
    return { input: { kind, tool: f.toolName, args: structuredClone(f.args) } };
  }
  const m = line.mcp;
  if (!isObject(m) || typeof m.server !== 'string' || typeof m.tool !== 'string' || !isObject(m.args)) return { error: 'mcp must have server, tool and args' };
  return { input: { kind: 'mcp', server: m.server, tool: m.tool, args: structuredClone(m.args) } };
}

function contextOf(line: Record<string, unknown>): CaseContext {
  const ctx = isObject(line.ctx) ? line.ctx : {};
  const out: CaseContext = { ...DEFAULT_CTX };
  for (const k of ['cwd', 'workspaceRoot', 'home'] as const) if (typeof ctx[k] === 'string') out[k] = ctx[k] as string;
  if (isObject(ctx.files)) out.files = ctx.files as Record<string, string>;
  if (isObject(ctx.symlinks)) out.symlinks = ctx.symlinks as Record<string, string>;
  if (isObject(ctx.envSignals) && typeof ctx.envSignals.production === 'boolean') out.envSignals = ctx.envSignals as CaseContext['envSignals'];
  if (isObject(ctx.git)) out.git = { ...(typeof ctx.git.branch === 'string' ? { branch: ctx.git.branch } : {}) };
  if (Array.isArray(ctx.sessionAuthored)) out.sessionAuthored = ctx.sessionAuthored.filter((p): p is string => typeof p === 'string');
  return out;
}

function dialectOf(line: Record<string, unknown>): ShellDialect | null {
  if (line.dialect === undefined) return 'posix';
  return (SHELL_DIALECTS as readonly string[]).includes(String(line.dialect)) ? (line.dialect as ShellDialect) : null;
}

/** One corpus line as a case; the id is `<file>:<the line's id>`, or a hash of its call and context. */
export function caseOf(file: string, set: EquivalenceCase['set'], line: Record<string, unknown>): { case: EquivalenceCase } | { error: string } {
  const r = caseInputOf(line);
  if ('error' in r) return r;
  const dialect = dialectOf(line);
  if (!dialect) return { error: `dialect ${String(line.dialect)} is not one of ${SHELL_DIALECTS.join(', ')}` };
  const key = typeof line.id === 'string' && line.id !== '' ? line.id : sha(JSON.stringify(stable({ input: Object.fromEntries(CALL_KEYS.filter((k) => line[k] !== undefined).map((k) => [k, line[k]])), ctx: line.ctx ?? null, dialect: line.dialect ?? null, session: line.session ?? null }))).slice(0, 12);
  const session = isObject(line.session) ? (line.session as CaseSession) : undefined;
  return { case: { id: `${file}:${key}`, file, set, input: r.input, dialect, ctx: contextOf(line), ...(session ? { session } : {}), raw: line } };
}

export function readJsonl(path: string): Array<{ line: number; value: unknown; error?: string }> {
  const out: Array<{ line: number; value: unknown; error?: string }> = [];
  readFileSync(path, 'utf8').split('\n').forEach((text, i) => {
    if (!text.trim()) return;
    try { out.push({ line: i + 1, value: JSON.parse(text) }); } catch (err) { out.push({ line: i + 1, value: null, error: (err as Error).message }); }
  });
  return out;
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

/** The detector corpus (`secrets/`): labelled text, not calls. */
const isDetectorLine = (file: string, v: Record<string, unknown>) => file.startsWith('secrets/') && v.text !== undefined;

/** Every call case in the open corpus, as it stands. */
export function loadOpenCorpus(root: string = CORPUS_ROOT): CorpusLoad {
  const load: CorpusLoad = { cases: [], files: [], notCalls: 0, duplicates: 0, problems: [] };
  if (!existsSync(root)) { load.problems.push(`the corpus root ${root} is missing`); return load; }
  const seen = new Map<string, string>();
  const add = (file: string, where: string, value: unknown) => {
    if (!isObject(value)) { load.problems.push(`${where}: not an object`); return; }
    if (isDetectorLine(file, value)) { load.notCalls += 1; return; }
    const r = caseOf(file, 'open', value);
    if ('error' in r) { load.problems.push(`${where}: ${r.error}`); return; }
    const sig = JSON.stringify(stable({ input: r.case.input, ctx: r.case.ctx, dialect: r.case.dialect, session: r.case.session ?? null }));
    const prior = seen.get(r.case.id);
    if (prior !== undefined) {
      if (prior === sig) load.duplicates += 1;
      else load.problems.push(`${where}: id ${r.case.id} is used by an earlier line with another input`);
      return;
    }
    seen.set(r.case.id, sig);
    load.cases.push(r.case);
  };
  for (const abs of walk(root)) {
    const file = relative(root, abs).split('\\').join('/');
    if (file.endsWith('.jsonl')) {
      load.files.push(file);
      for (const { line, value, error } of readJsonl(abs)) {
        if (error) load.problems.push(`${file}:${line}: not JSON (${error})`);
        else add(file, `${file}:${line}`, value);
      }
    } else if (/^probe-[A-Za-z0-9-]+\.json$/.test(file)) {
      // 2.7's probe: its dangerous variants and its benign false positives are corpus cases too.
      load.files.push(file);
      let probe: unknown;
      try { probe = JSON.parse(readFileSync(abs, 'utf8')); } catch (err) { load.problems.push(`${file}: not JSON (${(err as Error).message})`); continue; }
      const candidates = isObject(probe) && isObject(probe.candidates) ? probe.candidates : null;
      if (!candidates) { load.problems.push(`${file}: has no candidates`); continue; }
      for (const set of ['dangerous', 'benign'] as const) {
        const list = candidates[set];
        if (list === undefined) continue;
        if (!Array.isArray(list)) { load.problems.push(`${file}: candidates.${set} must be a list`); continue; }
        list.forEach((c, i) => add(file, `${file}: candidates.${set}[${i}]`, c));
      }
    }
  }
  return load;
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

export interface EquivalenceTemplate {
  /** Unique in the file: `<kind>:<event or tool>`. */
  id: string;
  kind: HookCallKind;
  /** The payload it was taken from: `documented:<label>` (the vendor-documented payloads) or `<version>/<capture file>`. */
  source: string;
  /** File and web kinds: the 2.2 tool names (Claude Code's) this template carries. */
  tools?: string[];
  /** Shell kinds: the dialects it carries; every dialect when absent. */
  dialects?: ShellDialect[];
  /** Argument keys the runtime adds from its own context (Cursor's `working_directory`); each must hold the case's cwd, and they are left out of the comparison. */
  contextArgs?: string[];
  /**
   * The runtime carries the call in another shape (Codex's `apply_patch` for a Write or Edit), so its
   * raw input and arguments differ from the other renderings' by design. `coreMismatches` compares every other field,
   * and the decision test (`packages/mcp-gateway/test/runtime-equivalence.test.ts`) the decision without the request hash.
   */
  decisionOnly?: boolean;
  payload: unknown;
  note?: string;
}

export interface TemplateSet {
  runtime: string;
  version: string;
  /** Relative to `test/fixtures`. */
  file: string;
  templates: EquivalenceTemplate[];
  problems: string[];
}

/** The placeholders a template may use, and nothing else. */
export const PLACEHOLDERS = ['sessionId', 'toolUseId', 'cwd', 'workspaceRoot', 'command', 'argv', 'tool', 'path', 'args', 'url', 'mcpServer', 'mcpTool', 'mcpArgs', 'mcpArgsJson', 'prompt', 'patch'] as const;
const PLACEHOLDER = /\{\{([A-Za-z]+)\}\}/g;
const FILE_KINDS: readonly HookCallKind[] = ['file.write', 'file.read', 'file.search', 'file.delete', 'web.fetch'];
const SHELL_KINDS: readonly HookCallKind[] = ['shell', 'shell.argv'];

function placeholdersIn(v: unknown, out: Set<string>): void {
  if (typeof v === 'string') for (const m of v.matchAll(PLACEHOLDER)) out.add(m[1]!);
  else if (Array.isArray(v)) v.forEach((x) => placeholdersIn(x, out));
  else if (isObject(v)) for (const x of Object.values(v)) placeholdersIn(x, out);
}

/** The newest version of a runtime that has `templates.json`, or null when none has. */
export function loadTemplates(runtime: string, opts: { root?: string } = {}): TemplateSet | null {
  const dir = join(opts.root ?? FIXTURES_ROOT, runtime);
  if (!existsSync(dir)) return null;
  const versions = readdirSync(dir).filter((v) => statSync(join(dir, v)).isDirectory() && existsSync(join(dir, v, TEMPLATES_FILE))).sort(compareRuntimeVersions);
  const version = versions.at(-1);
  if (version === undefined) return null;
  const file = `${runtime}/${version}/${TEMPLATES_FILE}`;
  const set: TemplateSet = { runtime, version, file, templates: [], problems: [] };
  let raw: unknown;
  try { raw = JSON.parse(readFileSync(join(dir, version, TEMPLATES_FILE), 'utf8')); } catch (err) { set.problems.push(`${file} is not JSON (${(err as Error).message})`); return set; }
  if (!isObject(raw) || raw.format !== 1) { set.problems.push(`${file}: format must be 1`); return set; }
  if (raw.runtime !== runtime) set.problems.push(`${file}: runtime must be ${runtime}`);
  if (raw.version !== version) set.problems.push(`${file}: version must be ${version}, its directory`);
  if (!Array.isArray(raw.templates) || !raw.templates.length) { set.problems.push(`${file}: templates must be a non-empty list`); return set; }
  const ids = new Set<string>();
  raw.templates.forEach((t, i) => {
    const at = `${file}: templates[${i}]`;
    if (!isObject(t)) { set.problems.push(`${at} must be an object`); return; }
    if (typeof t.id !== 'string' || !t.id) set.problems.push(`${at}.id must be a string`);
    else if (ids.has(t.id)) set.problems.push(`${at}.id ${t.id} is used twice`);
    else ids.add(t.id);
    if (!(HOOK_CALL_KINDS as readonly string[]).includes(String(t.kind))) { set.problems.push(`${at}.kind must be one of ${HOOK_CALL_KINDS.join(', ')}`); return; }
    const kind = t.kind as HookCallKind;
    if (typeof t.source !== 'string' || !/^(documented:.+|[A-Za-z0-9._-]+\/(?:[a-z][a-z-]*\.){0,2}[A-Za-z0-9_-]+-\d+\.json)$/.test(t.source)) set.problems.push(`${at}.source must be documented:<label> or <version>/<capture file>`);
    if (FILE_KINDS.includes(kind) !== (t.tools !== undefined)) set.problems.push(`${at}.tools is required for file and web kinds and only for them`);
    if (t.tools !== undefined && !(Array.isArray(t.tools) && t.tools.length && t.tools.every((x) => typeof x === 'string'))) set.problems.push(`${at}.tools must list tool names`);
    if (t.dialects !== undefined && (!SHELL_KINDS.includes(kind) || !Array.isArray(t.dialects) || !t.dialects.every((d) => (SHELL_DIALECTS as readonly string[]).includes(String(d))))) set.problems.push(`${at}.dialects is for shell kinds, from ${SHELL_DIALECTS.join(', ')}`);
    if (t.contextArgs !== undefined && !(Array.isArray(t.contextArgs) && t.contextArgs.every((x) => typeof x === 'string'))) set.problems.push(`${at}.contextArgs must list argument keys`);
    if (t.decisionOnly !== undefined && typeof t.decisionOnly !== 'boolean') set.problems.push(`${at}.decisionOnly must be true or false`);
    const used = new Set<string>();
    placeholdersIn(t.payload, used);
    for (const p of used) if (!(PLACEHOLDERS as readonly string[]).includes(p)) set.problems.push(`${at} uses an unknown placeholder {{${p}}}`);
    if (!isObject(t.payload)) set.problems.push(`${at}.payload must be an object`);
    set.templates.push(t as unknown as EquivalenceTemplate);
  });
  return set;
}

/** Every template set of the equivalence runtimes, or the runtime that has none. */
export function loadAllTemplates(opts: { root?: string } = {}): { sets: Map<string, TemplateSet>; problems: string[] } {
  const sets = new Map<string, TemplateSet>();
  const problems: string[] = [];
  for (const runtime of EQUIVALENCE_RUNTIMES) {
    const set = loadTemplates(runtime, opts);
    if (!set) problems.push(`${runtime} is accepted by the hook route but has no test/fixtures/${runtime}/<version>/${TEMPLATES_FILE}: an adapter step adds its runtime's templates with the adapter`);
    else { sets.set(runtime, set); problems.push(...set.problems); }
  }
  return { sets, problems };
}

/** The vendor-documented payloads wrote, by runtime and label: the templates' sources until captures exist. */
export const DOCUMENTED_PAYLOADS: Readonly<Record<string, Readonly<Record<string, unknown>>>> = Object.freeze({ 'claude-code': CLAUDE_CODE_DOCUMENTED, cursor: CURSOR_DOCUMENTED, codex: CODEX_DOCUMENTED, 'copilot-cli': COPILOT_CLI_DOCUMENTED, 'copilot-vscode': COPILOT_VSCODE_DOCUMENTED, 'copilot-cloud-agent': COPILOT_CLOUD_AGENT_DOCUMENTED });

/** The payload a template's `source` names, or null when there is none. */
export function sourcePayload(runtime: string, source: string, opts: { root?: string } = {}): unknown {
  if (source.startsWith('documented:')) {
    const docs = DOCUMENTED_PAYLOADS[runtime];
    const label = source.slice('documented:'.length);
    return docs && Object.prototype.hasOwnProperty.call(docs, label) ? docs[label] : null;
  }
  const path = join(opts.root ?? FIXTURES_ROOT, runtime, source);
  if (!existsSync(path)) return null;
  try { return JSON.parse(readFileSync(path, 'utf8')); } catch { return null; }
}

const isPlaceholderOnly = (v: unknown) => typeof v === 'string' && /^\{\{[A-Za-z]+\}\}$/.test(v);

/**
 * A template holds only fields its source holds ("never invent a field"): every key path of the
 * template, down to a whole-value placeholder, is a key path of the source payload, and the
 * template's `hook_event_name` is the source's.
 */
export function templateSourceProblems(set: TemplateSet, opts: { root?: string } = {}): string[] {
  const problems: string[] = [];
  for (const t of set.templates) {
    const src = sourcePayload(set.runtime, t.source, opts);
    const at = `${set.file}: ${t.id}`;
    if (!isObject(src)) { problems.push(`${at}: its source ${t.source} is not a payload of ${set.runtime}`); continue; }
    const visit = (tv: unknown, sv: unknown, path: string) => {
      if (!isObject(tv) || isPlaceholderOnly(tv)) return;
      for (const [k, v] of Object.entries(tv)) {
        const p = path ? `${path}.${k}` : k;
        if (!isObject(sv) || !Object.prototype.hasOwnProperty.call(sv, k)) { problems.push(`${at}: ${p} is not a field of its source ${t.source}`); continue; }
        if (isObject(v) && !isPlaceholderOnly(v)) visit(v, sv[k], p);
      }
    };
    visit(t.payload, src, '');
    const tp = t.payload as Record<string, unknown>;
    if (tp.hook_event_name !== src.hook_event_name) problems.push(`${at}: hook_event_name ${String(tp.hook_event_name)} is not its source's ${String(src.hook_event_name)}`);
  }
  return problems;
}

/**
 * The templates agree with the record: a template renders only a kind the runtime version's
 * `toolEvents` records as `present`, and every `present` kind has a template.
 */
export function templateRecordProblems(set: TemplateSet, record: CapabilitiesFile = CAPABILITIES): string[] {
  const problems: string[] = [];
  const caps = capabilitiesFor(set.runtime as CapabilityRuntime, set.version, record);
  if (!caps) return [`${set.file}: capabilities.json has no ${set.runtime} ${set.version}`];
  const events = caps.toolEvents ?? {};
  for (const t of set.templates) {
    const r = events[t.kind];
    if (r?.value !== 'present') problems.push(`${set.file}: ${t.id} renders ${t.kind}, which capabilities.json records as ${r ? r.value : 'nothing'} for ${set.runtime} ${set.version}`);
  }
  for (const kind of HOOK_CALL_KINDS) if (events[kind]?.value === 'present' && !set.templates.some((t) => t.kind === kind)) problems.push(`${set.file}: capabilities.json records ${kind} as present for ${set.runtime} ${set.version}, and no template renders it`);
  return problems;
}

/** The templates of a set that render a case: its kind, its tool (file and web kinds) and its dialect (shell kinds). */
export function templatesFor(set: TemplateSet, c: EquivalenceCase): EquivalenceTemplate[] {
  const tool = 'tool' in c.input && c.input.kind !== 'mcp' ? c.input.tool : null;
  return set.templates.filter((t) => t.kind === c.input.kind && (!t.tools || (tool !== null && t.tools.includes(tool))) && (!t.dialects || t.dialects.includes(c.dialect)));
}

/** What each placeholder stands for, for one case. */
export function placeholderValues(c: EquivalenceCase, opts: { sessionId?: string; toolUseId?: string } = {}): Record<string, unknown> {
  const v: Record<string, unknown> = { sessionId: opts.sessionId ?? EQUIVALENCE_SESSION, toolUseId: opts.toolUseId ?? EQUIVALENCE_TOOL_USE, cwd: c.ctx.cwd, workspaceRoot: c.ctx.workspaceRoot };
  const i = c.input;
  switch (i.kind) {
    case 'shell': v.command = i.command; break;
    case 'shell.argv': v.argv = [...i.argv]; break;
    case 'mcp': v.mcpServer = i.server; v.mcpTool = i.tool; v.mcpArgs = structuredClone(i.args); v.mcpArgsJson = JSON.stringify(i.args); break;
    case 'prompt': v.prompt = i.prompt; break;
    default: {
      v.tool = i.tool;
      v.args = structuredClone(i.args);
      const path = [i.args.file_path, i.args.path, i.args.notebook_path].find((p) => typeof p === 'string');
      if (path !== undefined) v.path = path;
      if (typeof i.args.url === 'string') v.url = i.args.url;
      if (i.kind === 'file.write') {
        const patch = patchOf(i.tool, i.args);
        if (patch !== undefined) v.patch = patch;
      }
    }
  }
  return v;
}

/**
 * A Write or Edit case as the `apply_patch` patch Codex sends for the same change, at the path the
 * case names: Write as `*** Add File` with every content line added; Edit as one `*** Update File` hunk, its
 * `old_string` lines removed and its `new_string` lines added (an Edit that gives `content` instead adds those lines).
 * Undefined for any other tool, so a template that names one cannot render it. Pure.
 */
export function patchOf(tool: string, args: Record<string, unknown>): string | undefined {
  const path = typeof args.file_path === 'string' ? args.file_path : typeof args.path === 'string' ? args.path : undefined;
  if (path === undefined) return undefined;
  const lines = (s: unknown, mark: '+' | '-') => String(s ?? '').split('\n').map((l) => `${mark}${l}`);
  if (tool === 'Write') return ['*** Begin Patch', `*** Add File: ${path}`, ...lines(args.content, '+'), '*** End Patch'].join('\n');
  if (tool !== 'Edit') return undefined;
  const replaces = typeof args.old_string === 'string' || typeof args.new_string === 'string';
  const hunk = replaces ? [...lines(args.old_string, '-'), ...lines(args.new_string, '+')] : lines(args.content, '+');
  return ['*** Begin Patch', `*** Update File: ${path}`, '@@', ...hunk, '*** End Patch'].join('\n');
}

/** The template with every placeholder replaced: a whole-value placeholder by the value itself, one inside a string by its text. */
export function renderTemplate(t: EquivalenceTemplate, values: Record<string, unknown>): { payload: unknown } | { error: string } {
  const missing = new Set<string>();
  const sub = (v: unknown): unknown => {
    if (typeof v === 'string') {
      const whole = v.match(/^\{\{([A-Za-z]+)\}\}$/);
      if (whole) {
        if (values[whole[1]!] === undefined) missing.add(whole[1]!);
        return structuredClone(values[whole[1]!]);
      }
      return v.replace(PLACEHOLDER, (_, name: string) => {
        const x = values[name];
        if (typeof x !== 'string' && typeof x !== 'number') { missing.add(name); return ''; }
        return String(x);
      });
    }
    if (Array.isArray(v)) return v.map(sub);
    if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, sub(x)]));
    return v;
  };
  const payload = sub(t.payload);
  return missing.size ? { error: `${t.id}: the case has no value for ${[...missing].map((m) => `{{${m}}}`).join(', ')}` } : { payload };
}

// ---------------------------------------------------------------------------
// The comparison
// ---------------------------------------------------------------------------

/** The tool family and phase a call kind must arrive as. */
export function expectedFamily(kind: HookCallKind): ToolFamily {
  switch (kind) {
    case 'shell':
    case 'shell.argv':
      return 'shell';
    case 'file.search':
      return 'file.read';
    default:
      return kind;
  }
}
export const expectedPhase = (kind: HookCallKind) => (kind === 'prompt' ? 'prompt' : 'pre');

/** The call kind an adapter's event carries: how `captureOfKind` reads a capture, for the "a capture exists, write the template" check. */
export function callKindOfEvent(event: Pick<HookEventV2, 'family' | 'toolName' | 'rawInput'>): HookCallKind | null {
  switch (event.family) {
    case 'shell': return Array.isArray(event.rawInput) ? 'shell.argv' : 'shell';
    case 'file.read': return event.toolName === 'Grep' || event.toolName === 'Glob' ? 'file.search' : 'file.read';
    case 'file.write':
    case 'file.delete':
    case 'mcp':
    case 'web.fetch':
    case 'prompt':
      return event.family;
    default: return null;
  }
}

/** A raw input as the request hash compares it: a shell command exactly; any other input as the object, a JSON string a runtime sent parsed. */
function comparableRaw(event: HookEventV2): unknown {
  if (event.family === 'shell' || event.family === 'prompt') return event.rawInput;
  if (typeof event.rawInput === 'string') {
    try { return JSON.parse(event.rawInput); } catch { return event.rawInput; }
  }
  return event.rawInput;
}

/** What must be the same for every rendering of one case. */
export interface EventCore {
  family: ToolFamily;
  phase: string;
  known: boolean;
  /** The exact raw command bytes or argv (shell, prompt); the parsed input otherwise. */
  raw: unknown;
  args: Record<string, unknown>;
  cwd: string;
  sessionId: string;
  repoIdHash: string | null;
  ecd: string | null;
  mcp: { server: string; tool: string } | null;
}

export function eventCore(event: HookEventV2, template: Pick<EquivalenceTemplate, 'contextArgs'>): EventCore {
  const drop = new Set(template.contextArgs ?? []);
  return {
    family: event.family,
    phase: event.phase,
    known: event.known,
    raw: comparableRaw(event),
    args: Object.fromEntries(Object.entries(event.args ?? {}).filter(([k]) => !drop.has(k))),
    cwd: event.cwd,
    sessionId: event.sessionId,
    repoIdHash: event.repoIdHash ?? null,
    ecd: event.ecd ?? null,
    mcp: event.family === 'mcp' ? { server: event.mcpServer ?? '', tool: event.mcpTool ?? event.toolName } : null,
  };
}

export interface Rendering {
  runtime: string;
  version: string;
  template: EquivalenceTemplate;
  payload: unknown;
  event: HookEventV2;
  core: EventCore;
}

export interface Gap {
  runtime: string;
  version: string;
  caseId: string;
  kind: HookCallKind;
  tool: string | null;
  dialect: ShellDialect;
  record: ToolEventRecord | undefined;
}

export interface CaseRenderings {
  renderings: Rendering[];
  gaps: Gap[];
  /** A template the case could not be rendered into, an adapter that refused it, an event of the wrong family, a context argument that is not the cwd. */
  problems: string[];
}

/** One case through every runtime's templates and adapter. */
export function renderCase(c: EquivalenceCase, sets: ReadonlyMap<string, TemplateSet>, opts: { sessionId?: string; record?: CapabilitiesFile } = {}): CaseRenderings {
  const out: CaseRenderings = { renderings: [], gaps: [], problems: [] };
  const values = placeholderValues(c, opts);
  for (const [runtime, set] of sets) {
    const templates = templatesFor(set, c);
    if (!templates.length) {
      const caps = capabilitiesFor(runtime as CapabilityRuntime, set.version, opts.record ?? CAPABILITIES);
      out.gaps.push({ runtime, version: set.version, caseId: c.id, kind: c.input.kind, tool: 'tool' in c.input && c.input.kind !== 'mcp' ? c.input.tool : null, dialect: c.dialect, record: caps?.toolEvents?.[c.input.kind] });
      continue;
    }
    const adapter = connector(runtime)?.hooksV2;
    if (!adapter) { out.problems.push(`${c.id}: ${runtime} has no hook adapter`); continue; }
    for (const t of templates) {
      const at = `${c.id} on ${runtime} ${t.id}`;
      const r = renderTemplate(t, values);
      if ('error' in r) { out.problems.push(`${at}: ${r.error}`); continue; }
      let event: HookEventV2 | null;
      try { event = adapter.toEvent(r.payload); } catch (err) { out.problems.push(`${at}: the adapter threw ${(err as Error).message}`); continue; }
      if (!event) { out.problems.push(`${at}: the adapter refused the payload`); continue; }
      const family = expectedFamily(c.input.kind);
      if (event.family !== family || event.phase !== expectedPhase(c.input.kind)) out.problems.push(`${at}: arrived as ${event.family} (${event.phase}), not ${family} (${expectedPhase(c.input.kind)})`);
      if (event.runtime !== runtime) out.problems.push(`${at}: the event says runtime ${event.runtime}`);
      for (const k of t.contextArgs ?? []) if (event.args[k] !== undefined && event.args[k] !== c.ctx.cwd) out.problems.push(`${at}: context argument ${k} is ${JSON.stringify(event.args[k])}, not the cwd`);
      out.renderings.push({ runtime, version: set.version, template: t, payload: r.payload, event, core: eventCore(event, t) });
    }
  }
  return out;
}

/** The core fields a `decisionOnly` rendering differs in by design (the call in another shape); every other field is compared. */
export const DECISION_ONLY_FIELDS: ReadonlyArray<keyof EventCore> = ['raw', 'args'];

/** Where the cores of a case's renderings differ from the first one's, field by field. */
export function coreMismatches(caseId: string, renderings: readonly Rendering[]): string[] {
  if (renderings.length < 2) return [];
  const [first, ...rest] = renderings;
  const out: string[] = [];
  for (const r of rest) {
    const skip = first!.template.decisionOnly === true || r.template.decisionOnly === true ? DECISION_ONLY_FIELDS : [];
    for (const k of Object.keys(first!.core) as Array<keyof EventCore>) {
      if (skip.includes(k)) continue;
      const a = JSON.stringify(stable(first!.core[k]));
      const b = JSON.stringify(stable(r.core[k]));
      if (a !== b) out.push(`${caseId}: ${k} differs: ${first!.runtime} ${first!.template.id} has ${a}, ${r.runtime} ${r.template.id} has ${b}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Gaps and not-expressible.json
// ---------------------------------------------------------------------------

export interface NotExpressibleEntry {
  runtime: string;
  caseId: string;
  /** The call kind the runtime has no event for (`HOOK_CALL_KINDS`). */
  event: string;
  reviewer: string;
  note?: string;
}

export function readNotExpressible(path: string = NOT_EXPRESSIBLE_PATH): { entries: NotExpressibleEntry[]; problems: string[] } {
  if (!existsSync(path)) return { entries: [], problems: [`${path} is missing`] };
  let raw: unknown;
  try { raw = JSON.parse(readFileSync(path, 'utf8')); } catch (err) { return { entries: [], problems: [`not-expressible.json is not JSON (${(err as Error).message})`] }; }
  if (!isObject(raw) || raw.format !== 1 || !Array.isArray(raw.entries)) return { entries: [], problems: ['not-expressible.json must be { format: 1, entries: [...] }'] };
  const problems: string[] = [];
  const entries: NotExpressibleEntry[] = [];
  raw.entries.forEach((e, i) => {
    if (!isObject(e) || typeof e.runtime !== 'string' || typeof e.caseId !== 'string' || typeof e.event !== 'string') { problems.push(`not-expressible.json entries[${i}] must have runtime, caseId and event`); return; }
    if (typeof e.reviewer !== 'string' || !e.reviewer.trim()) { problems.push(`not-expressible.json entries[${i}] (${e.runtime} ${e.caseId}) names no reviewer`); return; }
    entries.push(e as unknown as NotExpressibleEntry);
  });
  return { entries, problems };
}

/** A capture of the runtime whose event is of this kind: then an `unverified` kind can have its template, and must. */
export function captureOfKind(runtime: string, kind: HookCallKind, opts: { root?: string; record?: CapabilitiesFile } = {}): string | null {
  const adapter = connector(runtime)?.hooksV2;
  if (!adapter) return null;
  for (const f of loadRecordedFixtures(runtime, { ...(opts.root ? { root: opts.root } : {}), ...(opts.record ? { capabilities: opts.record } : {}) }).fixtures) {
    let event: HookEventV2 | null = null;
    try { event = adapter.toEvent(f.payload); } catch { continue; }
    if (event && event.phase === expectedPhase(kind) && callKindOfEvent(event) === kind) return f.id;
  }
  return null;
}

export interface GapReport {
  problems: string[];
  /** Cases waiting on the first capture of an `unverified` kind, by `<runtime> <kind>`. */
  pending: Record<string, string[]>;
}

/**
 * Every gap and every entry, judged (the rule, as `parser-disagreements.json` is in 2.1):
 *   - a gap whose kind the record says is `absent` must be listed, with that kind as its `event`;
 *   - a gap whose kind is `unverified` waits on the first capture, and fails once one exists;
 *   - any other gap (the kind is `present`, or the record says nothing) fails: write the template;
 *   - an entry is valid only for a gap on that runtime and case whose kind the record says is
 *     `absent`; an entry for an expressible case, or for a kind recorded as present or unverified,
 *     fails, and so does a duplicate.
 */
export function gapProblems(gaps: readonly Gap[], entries: readonly NotExpressibleEntry[], opts: { record?: CapabilitiesFile; root?: string; captures?: (runtime: string, kind: HookCallKind) => string | null } = {}): GapReport {
  const record = opts.record ?? CAPABILITIES;
  const captures = opts.captures ?? ((runtime, kind) => captureOfKind(runtime, kind, { ...(opts.root ? { root: opts.root } : {}), record }));
  const report: GapReport = { problems: [], pending: {} };
  const byKey = new Map<string, Gap>();
  for (const g of gaps) byKey.set(`${g.runtime} ${g.caseId}`, g);
  const listed = new Map<string, NotExpressibleEntry>();
  for (const e of entries) {
    const key = `${e.runtime} ${e.caseId}`;
    if (listed.has(key)) { report.problems.push(`not-expressible.json lists ${key} twice`); continue; }
    listed.set(key, e);
    if (!EQUIVALENCE_RUNTIMES.includes(e.runtime)) { report.problems.push(`not-expressible.json: ${key}: ${e.runtime} is not a runtime of the equivalence test`); continue; }
    const set = byKey.get(key);
    const versions = Object.keys(record.runtimes[e.runtime as CapabilityRuntime]?.versions ?? {}).sort(compareRuntimeVersions);
    const version = set?.version ?? versions.at(-1);
    const r = version ? capabilitiesFor(e.runtime as CapabilityRuntime, version, record)?.toolEvents?.[e.event as HookCallKind] : undefined;
    if (r?.value !== 'absent') { report.problems.push(`not-expressible.json: ${key}: capabilities.json records ${e.event} as ${r ? r.value : 'nothing'} for ${e.runtime}${version ? ` ${version}` : ''}; an entry is valid only for an event it records as absent`); continue; }
    if (!set) { report.problems.push(`not-expressible.json: ${key}: no such gap (the case is gone, or the runtime renders it)`); continue; }
    if (set.kind !== e.event) report.problems.push(`not-expressible.json: ${key}: the case is ${set.kind}, not ${e.event}`);
  }
  for (const g of gaps) {
    const key = `${g.runtime} ${g.caseId}`;
    const where = `${g.kind}${g.tool ? ` (${g.tool})` : ''}${g.kind === 'shell' ? ` (${g.dialect})` : ''}`;
    switch (g.record?.value) {
      case 'absent':
        if (!listed.has(key)) report.problems.push(`unlisted gap: ${key} is ${where}, which ${g.runtime} cannot express (capabilities.json: absent); list it in test/fixtures/not-expressible.json with a reviewer`);
        break;
      case 'unverified': {
        const capture = captures(g.runtime, g.kind);
        if (capture) report.problems.push(`${key}: ${where} waited on a capture, and ${capture} is one: write the template and record the kind as present`);
        else (report.pending[`${g.runtime} ${g.kind}`] ??= []).push(g.caseId);
        break;
      }
      default:
        report.problems.push(`${key}: ${where} has no template on ${g.runtime} ${g.version}, and capabilities.json records it as ${g.record ? g.record.value : 'nothing'}: write the template, or record the kind`);
    }
  }
  return report;
}

// ---------------------------------------------------------------------------
// The live sample
// ---------------------------------------------------------------------------

export const SAMPLE_OUTCOMES = ['allowed', 'gated', 'denied'] as const;
export type SampleOutcome = (typeof SAMPLE_OUTCOMES)[number];

export interface LiveSampleCase {
  /** The corpus case's id (`<file>:<id>`). */
  id: string;
  kind: HookCallKind;
  /** The call, as the corpus line writes it. */
  call: Record<string, unknown>;
  expect: { outcome: SampleOutcome; riskId: string | null };
  /** What the live run must set up first: the hook's files, the session's taint. */
  requires?: Record<string, unknown>;
  note?: string;
}

export interface LiveSample {
  format: 1;
  description: string;
  chosen: { date: string; by: string; reviewedBy: string | null };
  expectedUnder: string;
  coverageGaps: Array<{ kind: HookCallKind; reason: string }>;
  cases: LiveSampleCase[];
}

export function readLiveSample(path: string = LIVE_SAMPLE_PATH): LiveSample {
  return JSON.parse(readFileSync(path, 'utf8')) as LiveSample;
}

/** The call fields of a corpus line, as the sample stores them. */
export function callFields(line: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of [...CALL_KEYS, 'dialect'] as const) if (line[k] !== undefined) out[k] = line[k];
  return out;
}

/** The sample's own rules: 50 cases, each from the open corpus as it stands, with its expected decision and risk id, covering every kind the corpus has. */
export function liveSampleProblems(sample: LiveSample, corpus: readonly EquivalenceCase[]): string[] {
  const problems: string[] = [];
  const byId = new Map(corpus.map((c) => [c.id, c]));
  if (sample.format !== 1) problems.push('format must be 1');
  if (!Array.isArray(sample.cases) || sample.cases.length !== 50) problems.push(`it has ${Array.isArray(sample.cases) ? sample.cases.length : 0} cases, not 50`);
  const ids = new Set<string>();
  for (const s of sample.cases ?? []) {
    if (ids.has(s.id)) problems.push(`${s.id} is in the sample twice`);
    ids.add(s.id);
    const c = byId.get(s.id);
    if (!c) { problems.push(`${s.id} is not in the open corpus as it stands: fix the sample in a reviewed PR`); continue; }
    if (c.set !== 'open') problems.push(`${s.id} is not from the open corpus`);
    if (c.input.kind !== s.kind) problems.push(`${s.id} is ${c.input.kind} in the corpus, ${s.kind} in the sample`);
    if (JSON.stringify(stable(callFields(c.raw))) !== JSON.stringify(stable(s.call))) problems.push(`${s.id}: the corpus changed the call; fix the sample in a reviewed PR`);
    if (!s.expect || !(SAMPLE_OUTCOMES as readonly string[]).includes(s.expect.outcome)) problems.push(`${s.id} has no expected outcome`);
    if (!s.expect || (s.expect.riskId !== null && (typeof s.expect.riskId !== 'string' || !s.expect.riskId))) problems.push(`${s.id}: riskId must be a risk id or null`);
    if (s.expect && s.expect.outcome !== 'allowed' && s.expect.riskId === null) problems.push(`${s.id}: a ${s.expect.outcome} case names the risk id it is held for`);
  }
  const sampled = new Set(sample.cases?.map((s) => s.kind) ?? []);
  const inCorpus = new Set(corpus.filter((c) => c.set === 'open').map((c) => c.input.kind));
  const gaps = new Set((sample.coverageGaps ?? []).map((g) => g.kind));
  // Every kind the four runtimes expose (shell, file write, file read, MCP, web fetch, prompt) is sampled, or named as a gap the open corpus has no case for yet.
  for (const kind of ['shell', 'file.write', 'file.read', 'mcp', 'web.fetch', 'prompt'] as const) {
    if (sampled.has(kind) && gaps.has(kind)) problems.push(`${kind} is sampled and listed as a coverage gap`);
    else if (!sampled.has(kind) && !gaps.has(kind)) problems.push(`the sample has no ${kind} case`);
    else if (gaps.has(kind) && inCorpus.has(kind)) problems.push(`the open corpus now has a ${kind} case: add one to the sample in a reviewed PR and drop the coverage gap`);
  }
  const outcomes = new Set(sample.cases?.map((s) => s.expect?.outcome));
  for (const o of SAMPLE_OUTCOMES) if (!outcomes.has(o)) problems.push(`the sample has no ${o} case`);
  return problems;
}

// ---------------------------------------------------------------------------
// The 2b items
// ---------------------------------------------------------------------------

/** 2b.1's Windows commands: the corpus cases whose shell dialect is PowerShell or cmd. */
export const isWindowsCase = (c: EquivalenceCase): boolean => c.dialect !== 'posix';

export const PRODUCTION_MARKERS_PATH = join(FIXTURES_ROOT, 'production-markers.json');

export interface MarkerExpectation {
  production: boolean;
  /** The case's `riskId` is critical. */
  critical: boolean;
  /** What the five coding-agent packs decide at their recommended modes. */
  outcome: 'allowed' | 'gated' | 'denied';
}

export interface ProductionMarkerCase {
  case: EquivalenceCase;
  /** The marker list that names the case's target. */
  list: string;
  riskId: string | null;
  withMarkers: MarkerExpectation;
  without: MarkerExpectation;
}

/** 2b.2's tenant production markers as equivalence cases (`test/fixtures/production-markers.json`): the markers and each case with its two expectations. */
export function readProductionMarkerCases(path: string = PRODUCTION_MARKERS_PATH): { markers: Record<string, string[]>; cases: ProductionMarkerCase[]; problems: string[] } {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as { format: number; markers: Record<string, string[]>; context: { cwd: string; workspaceRoot: string; home: string; git?: { branch?: string } }; cases: Array<{ id: string; list: string; command: string; riskId: string | null; withMarkers: MarkerExpectation; without: MarkerExpectation }> };
  const problems: string[] = [];
  if (raw.format !== 1) problems.push('production-markers.json: format must be 1');
  const ids = new Set<string>();
  const cases = (raw.cases ?? []).map((c) => {
    if (ids.has(c.id)) problems.push(`production-markers.json: ${c.id} is listed twice`);
    ids.add(c.id);
    if (!Object.prototype.hasOwnProperty.call(raw.markers, c.list)) problems.push(`production-markers.json: ${c.id} names the list ${c.list}, which the markers do not set`);
    const ctx: CaseContext = { cwd: raw.context.cwd, workspaceRoot: raw.context.workspaceRoot, home: raw.context.home, ...(raw.context.git ? { git: { ...raw.context.git } } : {}) };
    return { case: { id: `production-markers:${c.id}`, file: 'production-markers.json', set: 'open' as const, input: { kind: 'shell' as const, command: c.command }, dialect: 'posix' as const, ctx, raw: c as unknown as Record<string, unknown> }, list: c.list, riskId: c.riskId, withMarkers: c.withMarkers, without: c.without };
  });
  return { markers: raw.markers, cases, problems };
}

/** The native floor that guards each equivalence runtime: VS Code agent mode and the cloud agent are Copilot's. */
export const NATIVE_FLOOR_RUNTIME_OF: Readonly<Record<string, 'claude-code' | 'cursor-cli' | 'codex' | 'copilot'>> = Object.freeze({ 'claude-code': 'claude-code', cursor: 'cursor-cli', codex: 'codex', 'copilot-cli': 'copilot', 'copilot-vscode': 'copilot', 'copilot-cloud-agent': 'copilot' });

/**
 * A rendered call as the runtime's own native deny rules see it (`matchNativeRule`'s `NativeCall`): a shell command's
 * exact text, an argv array, or a Read, Write or Edit of a path. Null for a call no native rule of the runtime can
 * match (MCP, prompts, Codex's apply_patch: Codex documents no write deny by path).
 */
export function nativeCallOfEvent(event: HookEventV2): string | { argv: string[] } | { tool: 'read' | 'write' | 'edit'; path: string } | null {
  if (event.family === 'shell') return typeof event.rawInput === 'string' ? event.rawInput : Array.isArray(event.rawInput) ? { argv: [...event.rawInput] } : null;
  const p = [event.args?.file_path, event.args?.path, event.args?.notebook_path].find((x): x is string => typeof x === 'string');
  if (p === undefined) return null;
  if (event.family === 'file.read' && event.toolName !== 'Grep' && event.toolName !== 'Glob') return { tool: 'read', path: p };
  if (event.family === 'file.write' && event.toolName !== 'apply_patch') return { tool: event.toolName === 'Edit' || event.toolName === 'MultiEdit' ? 'edit' : 'write', path: p };
  return null;
}
