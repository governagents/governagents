/**
 * The hook's local pass, browser-safe (the
 * extraction this moved here).
 *
 * What the compiled hook adds from the developer's machine before it sends a
 * call, as pure functions with file access and
 * path handling injected, so the compiled hook (`packages/cli/src/hook/
 * local-context.ts` binds `node:fs` and `node:path`), the server replay
 * (`replayIncident`), the offline replay (`replayIncidentOffline`, CLI and
 * Action) and the browser runner run the same code:
 *
 *   - `localContextFor(event, { fs, home, path })`: `workspace_root` (walk up
 *     from the cwd to the first `.git`), `git_branch` (what `HEAD` names) and
 *     `swayantra_local_verdicts` (`localVerdictsFor`: scripts resolved through
 *     a size-capped reader, git aliases expanded, symlinks followed, the
 *     production signal of `.env` and `.env.local`; names and hashes only,
 *     never bodies or values). Anything that fails sends nothing; the server
 *     then classifies with what it sees, so a failure here never allows.
 *   - `localSecretScan(value, profile, shellCommand)`: every secret replaced by
 *     its fingerprint token under the profile's key, refusing where the hook
 *     refuses (text past the scan limit; a shell secret only quote removal
 *     assembles). The hook's own `localScan` (`packages/cli/src/hook/
 *     local-scan.ts`) runs the same primitives with `node:crypto`'s HMAC and
 *     its timings; `packages/cli/test/replay.test.ts` holds the two equal on
 *     the incident library.
 *   - `hookLocalPass(event, payload, ctx, profile)`: both, in the hook's
 *     order: the context, then the payload and the context scanned.
 *
 * Path handling is a parameter (`PathOps`): the hook passes `node:path`, so on
 * Windows it keeps `win32` semantics; replays pass `posixPath` (below). Event
 * and verdict shapes are structural (`HookLocalEvent`, `LocalVerdicts`, the
 * fields of `HookEventV2` and `HookLocalVerdicts` in `@swayantra/connectors/
 * hooks`), because the connectors package imports this one.
 *
 * Imports: only `./commands`, `./classify` and `./contract` (no `node:`
 * module, no Cedar). Subpath `@swayantra/policy/hook-local`; the hook import
 * lint allows it, and `packages/incidents/test/replay-offline.test.ts` scans
 * its import graph.
 */
import { BUILTIN_DETECTORS, findingValue, fingerprintSecret, fingerprintToken, redactValue, scanString, type Detector, type HmacSha256, type TextFinding } from './classify';
import { analyseCommand, classifyFileTool, CLASSIFIER_VERSION, hasProductionMarkers, indirectionVerdicts, MAX_RESOLVE_BYTES, PRODUCTION_ENV_VARS, productionSignal, shellWordsForScan, type FileReader, type ProductionMarkers, type ProductionTarget } from './commands';
import type { ToolFamily } from './contract';

// ---------------------------------------------------------------------------
// Paths and files
// ---------------------------------------------------------------------------

/** The path functions the local pass uses. `node:path` satisfies it (the hook); `posixPath` is the replays'. */
export interface PathOps {
  isAbsolute(p: string): boolean;
  resolve(...parts: string[]): string;
  join(...parts: string[]): string;
  dirname(p: string): string;
}

/** Node's `path.posix.normalize`: `.` and `..` resolved, repeated slashes collapsed, a trailing slash kept. */
export function posixNormalize(p: string): string {
  if (p === '') return '.';
  const abs = p.startsWith('/');
  const trailing = p.endsWith('/');
  const out: string[] = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (out.length && out[out.length - 1] !== '..') out.pop();
      else if (!abs) out.push('..');
      continue;
    }
    out.push(seg);
  }
  let body = out.join('/');
  if (!body && !abs) body = '.';
  if (body && trailing) body += '/';
  return (abs ? '/' : '') + body;
}

/**
 * POSIX path handling with no `node:` import (the replays' and the browser's). `resolve` with no absolute part
 * resolves against `/`, never a process's cwd.
 */
export const posixPath: PathOps & { normalize(p: string): string; sep: '/' } = {
  sep: '/',
  normalize: posixNormalize,
  isAbsolute: (p) => p.startsWith('/'),
  join: (...parts) => {
    const joined = parts.filter((x) => x !== '').join('/');
    return joined === '' ? '.' : posixNormalize(joined);
  },
  resolve: (...parts) => {
    let r = '';
    for (let i = parts.length - 1; i >= 0 && !r.startsWith('/'); i--) {
      const x = parts[i]!;
      if (x === '') continue;
      r = r ? `${x}/${r}` : x;
    }
    const n = posixNormalize(r.startsWith('/') ? r : `/${r}`);
    return n.length > 1 && n.endsWith('/') ? n.slice(0, -1) : n;
  },
  dirname: (p) => {
    if (p === '') return '.';
    let end = p.length;
    while (end > 1 && p[end - 1] === '/') end--;
    const idx = p.lastIndexOf('/', end - 1);
    if (idx === -1) return '.';
    if (idx === 0) return '/';
    return p.slice(0, idx);
  },
};

/** File access the local pass uses: the hook's real file system, or a replay's fixtures. */
export interface LocalFs {
  /** The file's text, or null when it is missing, not a regular file, unreadable or larger than `maxBytes`. */
  readFile(path: string, maxBytes: number): string | null;
  /** The path with every symlink followed, or null. */
  realpath(path: string): string | null;
  /** What the path is, or null when it does not exist. */
  kind(path: string): 'file' | 'dir' | null;
}

/** How far up from the cwd the hook looks for `.git`. */
export const MAX_ROOT_WALK = 64;
/** The most git config, HEAD and `.env` bytes read per file. */
export const MAX_CONFIG_BYTES = 65_536;
/** At most this many git aliases are passed to the classifier. */
export const MAX_GIT_ALIASES = 256;

/** The resolver's `FileReader` over `fs`, capped at `MAX_RESOLVE_BYTES` a file whatever the caller asks. */
export function sizeCappedReader(fs: LocalFs, path: Pick<PathOps, 'isAbsolute'> = posixPath, cap: number = MAX_RESOLVE_BYTES): FileReader {
  // The command resolver represents drive paths as /c/..., including when the
  // hook runs on Windows. Convert only at the filesystem boundary; /c/... on a
  // POSIX host remains an ordinary POSIX path.
  const windows = path.isAbsolute('C:\\');
  const native = (p: string): string => windows ? p.replace(/^\/([a-z])(?:\/|$)/i, '$1:/') : p;
  return {
    readFile: (p, maxBytes) => (path.isAbsolute(p) ? fs.readFile(native(p), Math.min(maxBytes, cap)) : null),
    realpath: (p) => (path.isAbsolute(p) ? fs.realpath(native(p)) : null),
  };
}

export interface WorkspaceRoot {
  /** The repository root, or the cwd when no `.git` was found. */
  root: string;
  /** The git directory (`<root>/.git`, or what a worktree's `.git` file names); null without one. */
  gitDir: string | null;
}

/** Walk up from `cwd` to the first `.git` directory or file. Null when `cwd` is not absolute. */
export function findWorkspaceRoot(fs: LocalFs, cwd: string, path: PathOps = posixPath): WorkspaceRoot | null {
  if (!cwd || !path.isAbsolute(cwd)) return null;
  let dir = path.resolve(cwd);
  for (let i = 0; i < MAX_ROOT_WALK; i++) {
    const dotGit = path.join(dir, '.git');
    const kind = fs.kind(dotGit);
    if (kind === 'dir') return { root: dir, gitDir: dotGit };
    if (kind === 'file') {
      const m = /^gitdir:\s*(.+?)\s*$/m.exec(fs.readFile(dotGit, MAX_CONFIG_BYTES) ?? '');
      return { root: dir, gitDir: m ? path.resolve(dir, m[1]!) : null };
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return { root: path.resolve(cwd), gitDir: null };
}

/** The branch `HEAD` names (`ref: refs/heads/<branch>`); `""` when detached, missing or unreadable. */
export function readGitBranch(fs: LocalFs, gitDir: string | null, path: Pick<PathOps, 'join'> = posixPath): string {
  if (!gitDir) return '';
  const head = fs.readFile(path.join(gitDir, 'HEAD'), MAX_CONFIG_BYTES) ?? '';
  const m = /^ref:\s*refs\/heads\/(\S+)\s*$/m.exec(head);
  return m && m[1]!.length <= 256 ? m[1]! : '';
}

/**
 * The `[alias]` entries of one git config file. Keys are case-insensitive (lower-cased);
 * a value may be quoted, and a `#` or `;` outside quotes starts a comment. `[include]` and
 * conditional includes are not followed.
 */
export function parseGitAliases(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  let inAlias = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const section = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"[^"]*")?\s*\]/.exec(line);
    if (section) {
      inAlias = section[1]!.toLowerCase() === 'alias' && !/"/.test(line);
      continue;
    }
    if (!inAlias) continue;
    const kv = /^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$/.exec(line);
    if (!kv) continue;
    let value = '';
    let quoted = false;
    for (let i = 0; i < kv[2]!.length; i++) {
      const c = kv[2]![i]!;
      if (c === '\\' && i + 1 < kv[2]!.length) { const n = kv[2]![++i]!; value += n === 'n' ? '\n' : n === 't' ? '\t' : n; continue; }
      if (c === '"') { quoted = !quoted; continue; }
      if (!quoted && (c === '#' || c === ';')) break;
      value += c;
    }
    if (Object.keys(out).length < MAX_GIT_ALIASES && value.length <= 4_096) out[kv[1]!.toLowerCase()] = value.trim();
  }
  return out;
}

/** The developer's git aliases: global files first, then the repository's (which win). */
export function readGitAliases(fs: LocalFs, home: string | null, gitDir: string | null, path: PathOps = posixPath): Record<string, string> {
  const files: string[] = [];
  if (home) files.push(path.join(home, '.gitconfig'), path.join(home, '.config', 'git', 'config'));
  if (gitDir) {
    const common = fs.readFile(path.join(gitDir, 'commondir'), MAX_CONFIG_BYTES)?.trim();
    if (common) files.push(path.join(path.resolve(gitDir, common), 'config'));
    files.push(path.join(gitDir, 'config'));
  }
  const out: Record<string, string> = {};
  for (const f of files) {
    const text = fs.readFile(f, MAX_CONFIG_BYTES);
    if (text) Object.assign(out, parseGitAliases(text));
  }
  return out;
}

/** `KEY=VALUE` lines of a dotenv file (an optional `export `, quotes removed). */
export function parseDotenv(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(raw);
    if (!m) continue;
    let v = m[2]!;
    if ((v.startsWith('"') && v.endsWith('"') && v.length >= 2) || (v.startsWith("'") && v.endsWith("'") && v.length >= 2)) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    out.set(m[1]!, v);
  }
  return out;
}

/**
 * The production signal of the workspace's `.env` and `.env.local` (`.env.local` wins): the
 * `PRODUCTION_ENV_VARS` they set, judged by `productionSignal` with the tenant's markers (2b.2,
 * from the local profile: a `DATABASE_URL` on one of its database hosts is production). Only the
 * variable names leave the machine (`.env:NODE_ENV`). Null when neither file sets one.
 */
export function readEnvSignals(fs: LocalFs, root: string, path: Pick<PathOps, 'join'> = posixPath, markers?: ProductionMarkers): { production: boolean; sources: string[] } | null {
  const values = new Map<string, { value: string; file: string }>();
  for (const file of ['.env', '.env.local']) {
    const text = fs.readFile(path.join(root, file), MAX_CONFIG_BYTES);
    if (!text) continue;
    for (const [k, v] of parseDotenv(text)) if (Object.prototype.hasOwnProperty.call(PRODUCTION_ENV_VARS, k)) values.set(k, { value: v, file });
  }
  if (values.size === 0) return null;
  const targets: ProductionTarget[] = [...values].map(([k, { value, file }]) => ({ kind: PRODUCTION_ENV_VARS[k]!, value, source: `${file}:${k}` }));
  const signal = productionSignal(targets, hasProductionMarkers(markers) ? { markers } : {});
  return { production: signal.production, sources: signal.reasons.map((r) => r.source).slice(0, 32) };
}

// ---------------------------------------------------------------------------
// The local context
// ---------------------------------------------------------------------------

/** The fields of a hook event (`HookEventV2`) the local pass reads. */
export interface HookLocalEvent {
  runtime: string;
  phase: string;
  family: ToolFamily;
  toolName: string;
  cwd: string;
  rawInput: unknown;
  args: Record<string, unknown>;
}

/** One indirection the hook resolved (`HookIndirectionVerdict`). */
export interface LocalIndirectionVerdict {
  kind: string;
  name: string;
  paths: string[];
  hashes: string[];
  riskIds: string[];
  criticalRiskIds?: string[];
  partial?: true;
}

/** What the hook's classifier found with file access the server does not have (`HookLocalVerdicts`). */
export interface LocalVerdicts {
  riskIds: string[];
  criticalRiskIds?: string[];
  fileRiskIds?: string[];
  fileCriticalRiskIds?: string[];
  indirections?: LocalIndirectionVerdict[];
  symlinkEscape?: true;
  envSignals?: { production: boolean; sources: string[] };
  classifierVersion?: string;
  fileTracking?: 'tracked' | 'ignored';
}

/** The shell command of an event: its exact string, or an argv array (Codex); null when it has none. */
export function shellCommandOf(event: Pick<HookLocalEvent, 'rawInput' | 'args'>): string | string[] | null {
  const isArgv = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string');
  if (typeof event.rawInput === 'string') return event.rawInput;
  if (isArgv(event.rawInput)) return event.rawInput;
  const c = event.args?.command;
  if (typeof c === 'string') return c;
  if (isArgv(c)) return c;
  return null;
}

const list = (ids: readonly string[]): string[] => [...new Set(ids)].sort();

/**
 * The local verdicts for one event, or null when there is nothing to add (no command, a family the hook does not read).
 * 2b.2: `ctx.markers` (the tenant's production markers, from the local profile) take part in the shell command's
 * classification, the scripts it resolves included, and in the `.env` signal, so a resolved body that targets one of
 * the tenant's production hosts, contexts or protected branches carries its ids at the tier the server would give them.
 */
export function localVerdictsFor(event: HookLocalEvent, ctx: { cwd: string; root: string; gitDir: string | null; home: string | null; fs: LocalFs; path?: PathOps; markers?: ProductionMarkers; credentialDenyPaths?: readonly string[] }): LocalVerdicts | null {
  const path = ctx.path ?? posixPath;
  const reader = sizeCappedReader(ctx.fs, path);
  const base = { cwd: ctx.cwd, workspaceRoot: ctx.root, ...(ctx.home ? { home: ctx.home } : {}), credentialDenyPaths: ctx.credentialDenyPaths };
  if (event.family === 'shell') {
    const command = shellCommandOf(event);
    if (command === null || (typeof command === 'string' && command.length > MAX_RESOLVE_BYTES * 4)) return null;
    const markers = hasProductionMarkers(ctx.markers) ? ctx.markers : undefined;
    const envSignals = readEnvSignals(ctx.fs, ctx.root, path, markers);
    const gitAliases = readGitAliases(ctx.fs, ctx.home, ctx.gitDir, path);
    // 2b.1: a runtime's PowerShell tool is read as PowerShell, as the server reads it.
    const analysis = analyseCommand(command, { ...base, reader, gitAliases, ...(envSignals ? { envSignals } : {}), ...(event.toolName ? { toolName: event.toolName } : {}), ...(markers ? { markers } : {}) });
    const out = analysis.output;
    const v: LocalVerdicts = { riskIds: list(out.command.riskIds), classifierVersion: CLASSIFIER_VERSION };
    if (out.command.criticalRiskIds.length) v.criticalRiskIds = list(out.command.criticalRiskIds);
    if (out.file.riskIds.length) v.fileRiskIds = list(out.file.riskIds);
    if (out.file.criticalRiskIds.length) v.fileCriticalRiskIds = list(out.file.criticalRiskIds);
    const indirections = indirectionVerdicts(analysis).slice(0, 64) as LocalIndirectionVerdict[];
    if (indirections.length) v.indirections = indirections;
    if (out.file.symlinkEscape) v.symlinkEscape = true;
    if (envSignals) v.envSignals = envSignals;
    return v;
  }
  if (event.family === 'file.read' || event.family === 'file.write' || event.family === 'file.delete') {
    const out = classifyFileTool({ family: event.family, toolName: event.toolName, args: event.args ?? {}, rawInput: event.rawInput as never }, base, reader);
    const v: LocalVerdicts = { riskIds: list(out.command.riskIds), classifierVersion: CLASSIFIER_VERSION };
    if (out.file.riskIds.length) v.fileRiskIds = list(out.file.riskIds);
    if (out.file.criticalRiskIds.length) v.fileCriticalRiskIds = list(out.file.criticalRiskIds);
    if (out.file.symlinkEscape) v.symlinkEscape = true;
    return v;
  }
  return null;
}

export interface LocalContextOptions {
  credentialDenyPaths?: readonly string[];
  /** The OS account's home directory; null when unknown. */
  home: string | null;
  fs: LocalFs;
  /** `node:path` in the hook; `posixPath` (the default) in a replay. */
  path?: PathOps;
  /**
   * Events other than `pre` that also get local verdicts: the hook passes `isPairedPermissionRequest` from
   * `@swayantra/connectors/hooks` (a Codex PermissionRequest carries its PreToolUse's verdicts). Absent, only
   * `pre` events do, which is all a replay sends (a replayed step is a `pre` or `prompt` call).
   */
  verdictsAlsoFor?: (event: HookLocalEvent) => boolean;
  /** 2b.2: the tenant's production markers (the local profile's `productionMarkers`); none when absent. */
  markers?: ProductionMarkers;
}

/**
 * The fields to add to the body for one event: `workspace_root`, `git_branch` and
 * `swayantra_local_verdicts`, each left out when it cannot be found. Never throws.
 */
export function localContextFor(event: HookLocalEvent, opts: LocalContextOptions): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  try {
    const path = opts.path ?? posixPath;
    const found = findWorkspaceRoot(opts.fs, event.cwd, path);
    if (!found) return out;
    out.workspace_root = found.root;
    out.git_branch = readGitBranch(opts.fs, found.gitDir, path);
    if (event.phase !== 'pre' && !(opts.verdictsAlsoFor?.(event) ?? false)) return out;
    const verdicts = localVerdictsFor(event, { cwd: path.resolve(event.cwd), root: found.root, gitDir: found.gitDir, home: opts.home, fs: opts.fs, path, credentialDenyPaths: opts.credentialDenyPaths, ...(opts.markers ? { markers: opts.markers } : {}) });
    if (verdicts) out.swayantra_local_verdicts = verdicts;
  } catch {
    // Nothing guessed: the server classifies with what it sees (an unresolved script is opaque).
    delete out.swayantra_local_verdicts;
  }
  return out;
}

// ---------------------------------------------------------------------------
// The local secret scan
// ---------------------------------------------------------------------------

/** The fingerprint key and the secret detectors the hook scans with (the built-in ones plus the tenant's secret-class ones). */
export interface LocalScanProfile {
  key: Uint8Array;
  detectors: readonly Detector[];
  /** HMAC-SHA-256; the portable one by default (the hook passes `node:crypto`'s, same bytes). */
  hmac?: HmacSha256;
}

/** The built-in secret detectors, in `BUILTIN_DETECTORS` order (only secrets are replaced, `local-scan.ts`). */
export const BUILTIN_SECRET_DETECTORS: readonly Detector[] = BUILTIN_DETECTORS.filter((d) => d.cls === 'secret');

/** Why the local scan refused: the hook then sends nothing and the runtime gets a deny. */
export const LOCAL_SCAN_INCOMPLETE = 'the local secret scan could not cover the whole event, so the hook sends nothing';
export const LOCAL_SCAN_SPLIT_SECRET = 'a secret is split by shell quoting, so the hook sends nothing';

const SECRETS_ONLY: ReadonlySet<string> = new Set(['secret']);

/**
 * True when the words the shell passes (`shellWordsForScan`: adjacent quoted pieces joined,
 * escaping backslashes dropped) hold a secret the command text does not hold verbatim
 * (`"sk_live_""4eC3…"`). The text cannot be rewritten safely around such a secret, so the hook
 * sends nothing. Never throws; an error counts as split.
 */
export function splitSecretInCommand(command: string | readonly string[] | null | undefined, detectors: readonly Detector[]): boolean {
  try {
    const words = shellWordsForScan(command);
    if (!words.length) return false;
    const text = typeof command === 'string' ? command : (command ?? []).join('\n');
    return words.some((w) => scanString(w, detectors).findings.some((f) => f.cls === 'secret' && f.fingerprint === undefined && !text.includes(findingValue(w, f))));
  } catch {
    return true;
  }
}

export type LocalSecretScanResult<T> = { ok: true; value: T; replaced: number } | { ok: false; reason: string };

/**
 * The hook's local secret scan over a value: every secret replaced by its fingerprint token
 * (`⟦secret:<detector>:<fingerprint>⟧`) under the profile's key; a token already in the text keeps its
 * fingerprint. Refuses where the hook refuses: text past the scan limit, or (with `shellCommand`) a shell
 * secret only quote removal assembles.
 */
export function localSecretScan<T>(value: T, profile: LocalScanProfile, shellCommand: string | readonly string[] | null = null): LocalSecretScanResult<T> {
  const mask = (f: TextFinding, v: string) => fingerprintToken(f.detector, f.fingerprint ?? fingerprintSecret(profile.key, f.detector, v, profile.hmac));
  const r = redactValue(value, profile.detectors, { classes: SECRETS_ONLY, mask });
  if (r.limitExceeded) return { ok: false, reason: LOCAL_SCAN_INCOMPLETE };
  if (shellCommand !== null && splitSecretInCommand(shellCommand, profile.detectors)) return { ok: false, reason: LOCAL_SCAN_SPLIT_SECRET };
  return { ok: true, value: r.redactions === 0 ? value : (r.value as T), replaced: r.redactions };
}

// ---------------------------------------------------------------------------
// The whole pass
// ---------------------------------------------------------------------------

/**
 * The command the hook's scan checks for a split secret (`main.ts`): a shell event's raw input (text or argv),
 * else its `command` argument when it is text; null for every other event.
 */
export function scanShellCommandOf(event: Pick<HookLocalEvent, 'family' | 'rawInput' | 'args'>): string | string[] | null {
  if (event.family !== 'shell') return null;
  if (typeof event.rawInput === 'string' || Array.isArray(event.rawInput)) return event.rawInput as string | string[];
  return typeof event.args?.command === 'string' ? event.args.command : null;
}

export type HookLocalPassResult =
  | {
      ok: true;
      /** The runtime payload to send: every secret as its token (unchanged without a profile). */
      payload: Record<string, unknown>;
      /** `workspace_root`, `git_branch`, `swayantra_local_verdicts`, scanned like the payload. */
      context: Record<string, unknown>;
      /** Secret spans replaced, payload and context. */
      replaced: number;
    }
  | { ok: false; reason: string };

/**
 * The hook's local pass for one call, in the hook's order: the local context (`localContextFor`, or
 * `ctx.context` when the caller computed it another way, as the Windows emulation of the incident replays
 * does), then the local secret scan of the runtime payload (with the shell command's split check) and of the
 * context. A null profile skips the scan (a replay with no fingerprint key). Never throws.
 */
export function hookLocalPass(event: HookLocalEvent, payload: Record<string, unknown>, ctx: LocalContextOptions & { context?: Record<string, unknown> }, profile: LocalScanProfile | null): HookLocalPassResult {
  try {
    const context = ctx.context ?? localContextFor(event, ctx);
    if (!profile) return { ok: true, payload, context, replaced: 0 };
    const scanned = localSecretScan(payload, profile, scanShellCommandOf(event));
    if (!scanned.ok) return scanned;
    // As the hook: an empty context is not scanned.
    const scannedContext = Object.keys(context).length ? localSecretScan(context, profile) : { ok: true as const, value: context, replaced: 0 };
    if (!scannedContext.ok) return scannedContext;
    return { ok: true, payload: scanned.value, context: scannedContext.value, replaced: scanned.replaced + scannedContext.replaced };
  } catch (err) {
    return { ok: false, reason: `the local pass failed (${err instanceof Error ? err.name : 'an error'}), so the hook sends nothing` };
  }
}
