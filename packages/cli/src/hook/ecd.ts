/**
 * The execution-context digest `ecd1` ("Approvals bound to the execution context").
 *
 * Approving `npm run deploy` is not enough if the deploy script, the database
 * URL, the kube context or the git branch changes while the approval is
 * pending, or between approval and execution. `computeEcd1(event, env, fs,
 * opts)` describes what the call would run against, from files only: no
 * network, no subprocess, about 5 ms. It resolves only what the command's
 * tools need, as parts (`ExecutionContextDigest`, `@governagents/connectors/hooks`):
 *
 *   command              the exact bytes or argv, and the input fields that
 *                        change execution (`timeout`, `run_in_background`, …;
 *                        never the model-written `description`);
 *   program, path        each program's resolved real path, its file identity
 *                        (device, inode, size, mtime, mode) and, for a script
 *                        of up to 1 MB, its content hash; a hash of `PATH`;
 *   scripts              what it runs: `package.json` scripts with `pre` and
 *                        `post` scripts and nested `npm run` up to depth 5,
 *                        Makefile and justfile targets with their includes and
 *                        imports, script files and `manage.py` commands (all
 *                        through the `resolveIndirection`, which this step
 *                        hashes), every workspace package's scripts for a
 *                        workspace filter, and the version a lockfile pins for
 *                        an unpinned `npx`;
 *   files                the files the command acts on (`psql -f change.sql`,
 *                        `kubectl apply -f k8s/`), and the migration folder or
 *                        deploy config its tool reads (`./named-files.ts`), by
 *                        path and content hash; `files.steps` when the command
 *                        runs other steps too, which may write them;
 *   env.<NAME>           target-selecting environment values (`DATABASE_URL`
 *                        and `PG*`, `KUBECONFIG`, `AWS_PROFILE` and region,
 *                        `TF_WORKSPACE` and `TF_VAR_*`, `DOCKER_CONTEXT`, PaaS
 *                        project variables, `NODE_ENV`, every production
 *                        variable), and `VAR=x` written before the
 *                        command; `dotenv` hashes the `.env` files;
 *   kube.*, aws.profile, gcloud.project, terraform.*, pulumi.stack, paas.*,
 *   docker.context       the targets the tools resolve from their config files;
 *   git.head, git.branch, git.upstream, git.push
 *                        HEAD, the branch, the upstream, the push remote with
 *                        credentials stripped and the push refspecs;
 *   file.target          for a file tool: each target's real path;
 *   unresolved           everything that could not be resolved.
 *
 * Every part's hash is an HMAC keyed with the agent's fingerprint key
 * (`./fingerprint-key.ts`, never sent), so the server compares parts but can
 * neither reverse nor guess the values behind them. `terraform.planFile` is
 * the exception: the plan file's plain SHA-256, which the approval card (1.7)
 * compares with the plan summary's. `display` carries credential-stripped
 * values for the card (labelled "reported by the developer's machine"), and
 * the hook scans them with the local secret scan before they are sent
 * (`withExecutionContext`'s caller, `./main.ts`).
 *
 * What stays open (`docs/dev/approvals-delivery.md`): without the exec
 * wrapper a short window remains between the server's check and
 * execution, and a background job could change a file in it; environment
 * values are what the hook process saw, which can differ from the shell the
 * runtime launches (under the documented `/usr/bin/env -i` registration the
 * hook sees no environment at all, so `env.*` binds only the `VAR=x` written
 * in the command, and programs resolve against the default `PATH`; on the
 * critical and production tiers the exec wrapper then refuses a shell whose
 * `PATH` finds another program, or that sets a target-selecting or
 * code-injection variable, `isCodeInjectionEnvName`).
 *
 * Windows (`EcdOptions.windows`, built by `./ecd-windows.ts`):
 * the same parts, from files only, with paths in the Git Bash form. Programs
 * resolve with `PATH` and `PATHEXT` by the rule of the shell the runtime uses
 * (cmd searches the current directory first; PowerShell does not; Git Bash
 * adds `.exe`), and every file that exists where the search stopped is bound;
 * `.cmd`, `.bat` and `.ps1` programs are hashed as scripts; a recognised
 * npm, pnpm, yarn or bun shim binds the file it launches and its interpreter
 * as well as itself, and one whose target cannot be read is `program.shim`
 * under `unresolved`; a shell that cannot be determined is `program.shell`
 * there (both count as production, 2.1). Environment names ignore case,
 * `KUBECONFIG` splits on `;` and gcloud's default configuration is
 * `<APPDATA>\gcloud`. PowerShell and cmd text is read by 2b.1's readers.
 *
 * Total: an error anywhere becomes an `unresolved` entry, never a throw.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`):
 * Node built-ins, `@governagents/policy/commands`, `@governagents/connectors/hooks`
 * and the platform's pure Windows modules (`windows-resolve`, `windows-shims`).
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readdirSync, readSync, realpathSync, statSync } from 'node:fs';
import * as nodePath from 'node:path';
import { canonicalJson, ECD_FILES_PART, ECD_LIMITS, ECD_STEP_FILES_PART, ECD_TERRAFORM_PLAN_PART, ECD_VERSION, ecdDigestInput, ecdHashText, isPairedPermissionRequest, type ExecutionContextDigest, type HookEventV2, type HookLocalVerdicts } from '@governagents/connectors/hooks';
import {
  analyseCommand,
  chooseShellDialect,
  fileToolTargets,
  JUSTFILE_NAMES,
  MAKEFILE_NAMES,
  MAX_COMMAND_LENGTH,
  MAX_RESOLVE_BYTES,
  normalise,
  normalisePath,
  normaliseWindows,
  parseCommand,
  parseMakefile,
  powerShellCommandName,
  PRODUCTION_ENV_VARS,
  resolvePath,
  shellFileTargets,
  type CommandParseResult,
  type FileReader,
  type IndirectionAnalysis,
  type NormalisedCommand,
  type NormalisedSegment,
} from '@governagents/policy/commands';
import type { PrivateFiles } from '../platform/host';
import { CMD_INTERNAL_COMMANDS, resolveWindowsProgram, toGitBashPath, type WindowsShell } from '../platform/windows-resolve';
import { bunxPathFor, MAX_SHIM_BYTES, parseBunx, parseCmdShim, parsePs1Shim, parseShShim, shimReaderFor, type ShimParse } from '../platform/windows-shims';
import { ensureFingerprintKey } from './fingerprint-key';
import { findWorkspaceRoot, nodeLocalFs, type LocalFs } from './local-context';
import { hashNamedFiles, namedFiles, otherSteps, type NamedFileRequest } from './named-files';

/**
 * POSIX path rules on every host: a Windows call is digested with its paths in the Git Bash form
 * (`/c/Users/ada/x`), the form `@governagents/policy/commands` reads Windows paths in, and `./ecd-windows.ts` maps it to
 * `C:\Users\ada\x` at the file system. On macOS and Linux this is the `node:path` the module always used.
 */
const path = nodePath.posix;

export type { ExecutionContextDigest };

/** The families that carry a digest: commands, and the file tools that write or delete. */
export const ECD_FAMILIES: ReadonlySet<string> = new Set(['shell', 'file.write', 'file.delete']);
/** The largest script whose content is hashed as the program ("the content hash of scripts up to 1 MB"). */
export const MAX_PROGRAM_SCRIPT_BYTES = 1_048_576;
/** The largest config file read (kubeconfig, AWS config, git config, a `.env` file, …). */
export const MAX_CONFIG_FILE_BYTES = 1_048_576;
/** The largest lockfile searched for an `npx` pin, and the largest Terraform plan file hashed. */
export const MAX_LOCKFILE_BYTES = 8_388_608;
export const MAX_PLAN_FILE_BYTES = 33_554_432;
/** At most this many programs, segments resolved and environment parts per call. */
export const MAX_ECD_PROGRAMS = 32;
export const MAX_ECD_SEGMENTS = 64;
export const MAX_ECD_ENV_PARTS = 48;
/** `PATH` when the hook's environment has none (the documented `env -i` registration). */
export const DEFAULT_PATH = '/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin';

// ---------------------------------------------------------------------------
// File access
// ---------------------------------------------------------------------------

export interface EcdStat {
  kind: 'file' | 'dir' | 'other';
  /** Device and inode as decimal strings (64-bit on some file systems). */
  dev: string;
  ino: string;
  size: number;
  mtimeMs: number;
  mode: number;
  ctimeNs?: string;
}

/** What the digest reads; every call total (`null` for anything missing, unreadable or over the cap). */
export interface EcdFs {
  /** UTF-8 text of a regular file of at most `maxBytes`. */
  readFile(path: string, maxBytes: number): string | null;
  /** The bytes of a regular file of at most `maxBytes`. */
  readBytes(path: string, maxBytes: number): Uint8Array | null;
  /** The first `n` bytes of a regular file. */
  readHead(path: string, n: number): Uint8Array | null;
  /** Every symlink followed. */
  realpath(path: string): string | null;
  /** `stat`, following symlinks. */
  stat(path: string): EcdStat | null;
  /** Entry names of a directory (at most 1,024). */
  listDir(path: string): string[] | null;
}

/** The real file system. Only `node:fs` reads: nothing here starts a process or opens a socket. */
export function nodeEcdFs(): EcdFs {
  const stat = (p: string): EcdStat | null => {
    try {
      const s = statSync(p, { bigint: true });
      return { kind: s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other', dev: s.dev.toString(), ino: s.ino.toString(), size: Number(s.size), mtimeMs: Number(s.mtimeNs) / 1_000_000, mode: Number(s.mode), ctimeNs: s.ctimeNs.toString() };
    } catch {
      return null;
    }
  };
  const read = (p: string, maxBytes: number, head = false): Uint8Array | null => {
    let fd: number | null = null;
    try {
      fd = openSync(p, constants.O_RDONLY | constants.O_NONBLOCK);
      const before = fstatSync(fd, { bigint: true });
      if (!before.isFile() || (!head && before.size > BigInt(maxBytes))) return null;
      const size = Math.min(Number(before.size), maxBytes);
      const buf = Buffer.alloc(size);
      let got = 0;
      while (got < size) {
        const n = readSync(fd, buf, got, size - got, got);
        if (!n) return null;
        got += n;
      }
      const after = fstatSync(fd, { bigint: true });
      const current = statSync(p, { bigint: true });
      // Bind one regular file, not metadata from one inode and bytes from its replacement.
      if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs || current.dev !== after.dev || current.ino !== after.ino || current.size !== after.size || current.mtimeNs !== after.mtimeNs || current.ctimeNs !== after.ctimeNs) return null;
      return new Uint8Array(buf);
    } catch {
      return null;
    } finally {
      if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
    }
  };
  return {
    readFile: (p, maxBytes) => {
      const bytes = read(p, maxBytes);
      return bytes === null ? null : Buffer.from(bytes).toString('utf8');
    },
    readBytes: (p, maxBytes) => read(p, maxBytes),
    readHead: (p, n) => read(p, n, true),
    realpath(p) {
      try { return realpathSync(p); } catch { return null; }
    },
    stat,
    listDir(p) {
      try { return readdirSync(p).slice(0, 1_024); } catch { return null; }
    },
  };
}

// ---------------------------------------------------------------------------
// The builder
// ---------------------------------------------------------------------------

const sha256Hex = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const sha256Text = (data: string): string => ecdHashText(createHash('sha256').update(data).digest());
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/g;

class Builder {
  private readonly material = new Map<string, unknown>();
  private readonly plain = new Map<string, string>();
  readonly display: Record<string, string> = {};
  private readonly missing = new Set<string>();

  constructor(private readonly key: Uint8Array) {}

  /** A keyed part; the first material for a name wins. */
  part(name: string, material: unknown): void {
    if (this.material.has(name) || this.plain.has(name)) return;
    if (this.material.size + this.plain.size >= ECD_LIMITS.parts - 1) return this.miss('ecd: too many parts');
    this.material.set(name, material);
  }

  /** A part whose value is the hash given (`sha256:<hex>`), not keyed. */
  plainPart(name: string, hash: string): void {
    if (this.material.has(name) || this.plain.has(name)) return;
    this.plain.set(name, hash);
  }

  has(name: string): boolean {
    return this.material.has(name) || this.plain.has(name);
  }

  show(name: string, value: string | null | undefined): void {
    if (!value || name in this.display || Object.keys(this.display).length >= ECD_LIMITS.display) return;
    const v = value.replace(CONTROL, ' ').trim();
    if (v) this.display[name] = v.length > ECD_LIMITS.displayValueChars ? `${v.slice(0, ECD_LIMITS.displayValueChars - 1)}…` : v;
  }

  miss(item: string): void {
    const v = item.replace(CONTROL, ' ');
    if (this.missing.size < ECD_LIMITS.unresolved * 2) this.missing.add(v.length > ECD_LIMITS.unresolvedChars ? `${v.slice(0, ECD_LIMITS.unresolvedChars - 1)}…` : v);
  }

  /** A keyed hash, `h1:<base32>`. */
  hash(name: string, material: unknown): string {
    return `h1:${ecdHashText(createHmac('sha256', this.key).update(`${ECD_VERSION}\u0000${name}\u0000${canonicalJson(material)}`).digest())}`;
  }

  finish(): ExecutionContextDigest {
    const parts: Record<string, string> = {};
    for (const [name, m] of this.material) parts[name] = this.hash(name, m);
    for (const [name, h] of this.plain) parts[name] = h;
    const unresolved = [...this.missing].sort().slice(0, ECD_LIMITS.unresolved);
    if (unresolved.length) parts.unresolved = this.hash('unresolved', unresolved);
    return { v: ECD_VERSION, digest: `${ECD_VERSION}:${sha256Text(ecdDigestInput(parts))}`, parts, display: { ...this.display }, unresolved };
  }
}

// ---------------------------------------------------------------------------
// The digest
// ---------------------------------------------------------------------------

export interface EcdOptions {
  /** The agent's fingerprint key (32 bytes). */
  key: Uint8Array;
  /** The OS account's home (never `$HOME`): `~/.kube/config`, `~/.aws/config`, `~/.gitconfig`. */
  home?: string | null;
  /** The repository root (`findWorkspaceRoot`); the cwd when there is none. */
  workspaceRoot?: string | null;
  /** The git directory (`<root>/.git`, or what a worktree's `.git` file names); null outside a repository. */
  gitDir?: string | null;
  /** Lines added to `unresolved` before the parts are hashed (the caller's own, e.g. an ephemeral key). */
  unresolved?: readonly string[];
  /**
   * Hash each program as what runs (its word, real
   * path, file identity and script hash), without the `PATH` entry that found it, so the program the default `PATH`
   * finds and the one the shell's `PATH` finds compare equal exactly when they are the same file.
   */
  programIdentity?: boolean;
  /** Also bind the code-injection variables (`isCodeInjectionEnvName`) as `env.<NAME>` parts. */
  injectionEnv?: boolean;
  /** Receives the program entries as hashed (`word`, `real`, …), so the wrapper can name the one that differs. */
  onPrograms?: (programs: ReadonlyArray<Readonly<Record<string, unknown>>>) => void;
  /**
   * Digest a Windows call. Every path (the event's `cwd`, `home`, `workspaceRoot`, `gitDir`, and what
   * `fs` is asked for) is in the Git Bash form (`/c/Users/ada/x`); environment names ignore case; programs resolve
   * by the shell's rule (`../platform/windows-resolve.ts`), `.cmd`, `.bat` and `.ps1` programs are scripts, and a
   * package-manager shim binds the file it launches (`../platform/windows-shims.ts`). `./ecd-windows.ts` builds it.
   */
  windows?: EcdWindowsOptions;
}

/** How a Windows call is digested (`EcdOptions.windows`). */
export interface EcdWindowsOptions {
  /** The shell the runtime runs this call's command in (`./ecd-windows.ts`, `windowsShellFor`); `unknown` puts each program under `unresolved`. */
  shell: WindowsShell;
  /** Where the shell was read from (the runtime's documentation, or the Windows capture), for the card. */
  shellSource?: string;
  /** `FOLDERID_RoamingAppData` in the Git Bash form: gcloud's default configuration (`<APPDATA>\gcloud`). Null when unknown. */
  appData?: string | null;
}

type Env = Readonly<Record<string, string | undefined>>;

interface Ctx {
  b: Builder;
  fs: EcdFs;
  env: Env;
  /** The environment the command's programs see: the hook's, then `VAR=x` written before the first command. */
  effective: Map<string, { value: string; fromCommand: boolean }>;
  cwd: string | null;
  home: string | undefined;
  root: string | null;
  gitDir: string | null;
  programIdentity: boolean;
  injectionEnv: boolean;
  onPrograms: EcdOptions['onPrograms'];
  /** A Windows call (`EcdOptions.windows`); null on macOS and Linux. */
  win: EcdWindowsOptions | null;
  /** The runtime's tool name (`PowerShell`, …), for the Windows dialect. */
  toolName: string | null;
}

/**
 * The digest for one event, or null for a family or phase that has none. Never throws.
 */
export function computeEcd1(event: HookEventV2, env: Env, fs: EcdFs, opts: EcdOptions): ExecutionContextDigest | null {
  if (!ECD_FAMILIES.has(event.family) || (event.phase !== 'pre' && event.phase !== 'post' && !isPairedPermissionRequest(event))) return null;
  const b = new Builder(opts.key);
  for (const u of opts.unresolved ?? []) b.miss(u);
  const win = opts.windows ?? null;
  // A Windows cwd (`C:\x`, or Git Bash's `/c/x`) in the Git Bash form the rest of the digest reads.
  const cwd = win ? (event.cwd ? toGitBashPath(event.cwd) : null) : event.cwd && path.isAbsolute(event.cwd) ? normalisePath(event.cwd) : null;
  if (!cwd) b.miss('cwd: not an absolute path');
  const ctx: Ctx = { b, fs, env, effective: new Map(), cwd, home: opts.home ?? undefined, root: opts.workspaceRoot ?? cwd, gitDir: opts.gitDir ?? null, programIdentity: opts.programIdentity === true, injectionEnv: opts.injectionEnv === true, onPrograms: opts.onPrograms, win, toolName: event.toolName ?? null };
  // Windows names ignore case (`Path` is `PATH`): each name in upper case, the spelling that sorts first winning.
  const names = Object.keys(env).filter((k) => typeof env[k] === 'string');
  for (const k of win ? names.sort() : names) {
    const name = win ? k.toUpperCase() : k;
    if (!win || !ctx.effective.has(name)) ctx.effective.set(name, { value: env[k]!, fromCommand: false });
  }
  try {
    const real = cwd ? fs.realpath(cwd) : null;
    const directory = real ? fs.stat(real) : null;
    if (!real || directory?.kind !== 'dir') b.miss('cwd: directory cannot be resolved');
    b.part('cwd', { path: cwd, real, ...(directory?.kind === 'dir' ? { dev: directory.dev, ino: directory.ino, mode: directory.mode } : {}) });
    if (event.family === 'shell') shellParts(ctx, event);
    else fileParts(ctx, event);
    const current = real ? fs.stat(real) : null;
    if (cwd && (fs.realpath(cwd) !== real || directory?.dev !== current?.dev || directory?.ino !== current?.ino || directory?.mode !== current?.mode)) b.miss('cwd: directory changed while resolving');
  } catch (err) {
    b.miss(`ecd: internal error (${err instanceof Error ? err.name : 'error'})`);
  }
  try {
    gitParts(ctx);
  } catch (err) {
    b.miss(`git: internal error (${err instanceof Error ? err.name : 'error'})`);
  }
  return b.finish();
}

/** The command as received: the exact string or argv (`shellCommandOf` in `./local-context.ts` reads the same fields). */
function commandOf(event: Pick<HookEventV2, 'rawInput' | 'args'>): string | string[] | null {
  const isArgv = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string');
  if (typeof event.rawInput === 'string') return event.rawInput;
  if (isArgv(event.rawInput)) return event.rawInput;
  const c = event.args?.command;
  if (typeof c === 'string') return c;
  if (isArgv(c)) return c;
  return null;
}

/**
 * Input fields that are not execution flags: the command itself, the model-written `description`, and the
 * directory fields. The directory is bound on its own (the `cwd` the event resolved, and the request hash,
 * which keeps every other input field: `../../../mcp-gateway/src/request-hash.ts`). Cursor's `preToolUse` for
 * `Shell` names it `working_directory` and its `beforeShellExecution` names it `cwd` (cursor.com/docs/hooks);
 * keeping `working_directory` here gave the two events of one call different digests, so the server could
 * never pair them (review of the Cursor same-call pairing, 17 Oct 2026).
 */
const NOT_EXECUTION_FLAGS: ReadonlySet<string> = new Set(['command', 'description', 'cwd', 'working_directory']);

/** The input fields beside the command that change how it runs. */
function executionFlags(event: Pick<HookEventV2, 'rawInput' | 'args'>): Record<string, unknown> {
  const src = event.rawInput && typeof event.rawInput === 'object' && !Array.isArray(event.rawInput) ? event.rawInput : event.args ?? {};
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(src)) if (!NOT_EXECUTION_FLAGS.has(k)) out[k] = v;
  return out;
}

function shellParts(c: Ctx, event: HookEventV2): void {
  const { b } = c;
  const command = commandOf(event);
  if (command === null) {
    b.miss('command: none');
    return;
  }
  b.part('command', { command, flags: executionFlags(event) });
  const text = typeof command === 'string' ? command : command.join(' ');
  if (text.length > MAX_COMMAND_LENGTH) {
    b.miss('command: longer than the parser reads');
    return;
  }
  let n: NormalisedCommand;
  let parsed: CommandParseResult;
  const dialect = windowsDialect(c, command);
  if (dialect === 'posix') {
    parsed = parseCommand(command);
    if (!parsed.ok) b.miss('command: does not parse');
    // Non-interactive shells expand no aliases, so the programs are the ones written.
    n = normalise(parsed, { builtinAliases: false });
  } else {
    // PowerShell or cmd text, read by 2b.1's Windows readers.
    const w = normaliseWindows(text, dialect, { builtinAliases: false });
    if (!w.parsed.ok) b.miss(`command: does not parse as ${dialect === 'cmd' ? 'cmd' : 'PowerShell'}`);
    n = w.n;
    parsed = w.parsed;
  }
  const segments = n.segments.slice(0, MAX_ECD_SEGMENTS);
  if (n.segments.length > MAX_ECD_SEGMENTS) b.miss(`command: more than ${MAX_ECD_SEGMENTS} commands`);
  // `VAR=x cmd`: the value the program sees (Windows names in upper case, as the environment's).
  for (const seg of segments) {
    if (seg.depth !== 0) continue;
    for (const a of seg.origin.assignments) c.effective.set(c.win ? a.name.toUpperCase() : a.name, { value: a.value, fromCommand: true });
  }
  programParts(c, segments, dialect);
  const bodies = scriptParts(c, command, segments);
  try { namedFileParts(c, segments, parsed, bodies); } catch (err) { b.miss(`files: internal error (${err instanceof Error ? err.name : 'error'})`); }
  envParts(c);
  dotenvParts(c);
  targetParts(c, [text, ...bodies.map((x) => x.text)], segments, bodies);
}

/**
 * How a call's command text is read: POSIX on macOS and Linux, and on Windows in Git Bash; PowerShell or cmd when the
 * runtime's shell is one of them; with the shell unknown, 2b.1's own choice (`chooseShellDialect`). An argv is POSIX.
 */
function windowsDialect(c: Ctx, command: string | readonly string[]): 'posix' | 'powershell' | 'cmd' {
  if (!c.win || typeof command !== 'string') return 'posix';
  if (c.win.shell === 'bash') return 'posix';
  if (c.win.shell === 'powershell' || c.win.shell === 'cmd') return c.win.shell;
  return chooseShellDialect(command, c.toolName ?? undefined);
}

// ---------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------

/** Shell builtins: no file runs (unless a wrapper execs the program, which then is looked up on `PATH`). */
const BUILTINS = new Set(
  ('. : [ [[ alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs disown echo enable eval exec exit export ' +
    'false fc fg getopts hash help history jobs kill let local logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt ' +
    'source suspend test time times trap true type typeset ulimit umask unalias unset wait').split(' '),
);

function programParts(c: Ctx, segments: readonly NormalisedSegment[], dialect: 'posix' | 'powershell' | 'cmd' = 'posix'): void {
  const { b } = c;
  const pathVar = c.effective.get('PATH')?.value;
  // On Windows `PATHEXT` picks the program as much as `PATH` does.
  b.part('path', c.win ? { PATH: pathVar ?? null, PATHEXT: c.effective.get('PATHEXT')?.value ?? null } : { PATH: pathVar ?? null });
  if (pathVar === undefined) b.show('path', c.win ? "not set in the hook's environment" : "not set in the hook's environment; programs resolved on the default PATH");
  const dirs = (pathVar ?? DEFAULT_PATH).split(':').filter((d) => d.startsWith('/'));
  const words: Array<{ word: string; wrapped: boolean; runner: boolean; cwd: string | null; quiet: boolean }> = [];
  const seen = new Set<string>();
  // The working directory, followed across a top-level `cd` or `pushd` (a relative program path is resolved against it).
  let cwd = c.cwd;
  for (const seg of segments) {
    const top = seg.depth === 0 && seg.origin.nesting === 0;
    const here = top ? cwd : c.cwd;
    for (const w of seg.wrapped) {
      const first = w.argv[0];
      if (first && !seen.has(`${here}\u0000${first}`)) { seen.add(`${here}\u0000${first}`); words.push({ word: first, wrapped: false, runner: false, cwd: here, quiet: false }); }
    }
    const word = seg.programPath;
    const runner = seg.wrapped.some((w) => PACKAGE_RUNNERS.has(w.name));
    const key = `${here}\u0000${runner ? 'bin:' : ''}${word}`;
    if (word && !seen.has(key)) { seen.add(key); words.push({ word, wrapped: seg.wrappers.length > 0, runner, cwd: here, quiet: !runner && seg.wrappers.length === 0 && notAFileByName(seg, word, dialect) }); }
    if (top) cwd = cwdAfter(c, seg, cwd);
  }
  // A package runner runs the bin installed in node_modules/.bin above the cwd before anything on PATH.
  let bins: string[] | null = null;
  const binDirs = (): string[] => (bins ??= nodeModulesBins(c));
  const programs: unknown[] = [];
  for (const { word, wrapped, runner, cwd: base, quiet } of words.slice(0, MAX_ECD_PROGRAMS)) {
    programs.push(c.win ? windowsProgramEntry(c, word, { wrapped, runner, cwd: base, quiet, bins: runner ? binDirs() : [] }) : programEntry(c, word, wrapped, runner ? [...binDirs(), ...dirs] : dirs, runner, base));
  }
  if (words.length > MAX_ECD_PROGRAMS) b.miss(`program: more than ${MAX_ECD_PROGRAMS} programs`);
  // As what runs, without the PATH candidate (`path`) that found it, for the wrapper's run-environment check.
  const hashed = c.programIdentity ? programs.map((p) => Object.fromEntries(Object.entries(p as Record<string, unknown>).filter(([k]) => k !== 'path'))) : programs;
  b.part('program', hashed);
  try { c.onPrograms?.(hashed as Array<Record<string, unknown>>); } catch { /* the caller's; never the digest's */ }
  const first = programs.find((p) => typeof (p as { real?: unknown }).real === 'string') as { real: string } | undefined;
  b.show('program', first?.real);
}

/** The working directory after a segment: `cd` and `pushd` move it, `popd` makes it unknown (null). */
function cwdAfter(c: Ctx, seg: NormalisedSegment, cwd: string | null): string | null {
  if (seg.program === 'popd') return null;
  if (seg.program !== 'cd' && seg.program !== 'pushd') return cwd;
  const target = seg.words.slice(1).find((w) => !/^-[LPe@]+$/.test(w.value));
  if (!target) return c.home ?? null;
  return target.value === '-' || target.expansions.some((e) => e !== 'tilde') ? null : resolvePath(cwd ?? undefined, target.value, c.home) ?? null;
}

/** `node_modules/.bin` directories from the cwd up to the workspace root, nearest first. */
function nodeModulesBins(c: Ctx): string[] {
  const out: string[] = [];
  for (let dir = c.cwd, k = 0; dir && k < 32; k++) {
    const bin = path.join(dir, 'node_modules', '.bin');
    if (c.fs.stat(bin)?.kind === 'dir') out.push(bin);
    if (c.root && dir === c.root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return out;
}

function programEntry(c: Ctx, word: string, wrapped: boolean, dirs: readonly string[], runner = false, cwd: string | null = c.cwd): unknown {
  if (/[$`*?[\]]/.test(word)) {
    c.b.miss(`program: ${word} is computed`);
    return { word, computed: true };
  }
  let candidate: string | null = null;
  if (word.includes('/')) {
    candidate = resolvePath(cwd ?? undefined, word, c.home) ?? null;
    if (!candidate) {
      c.b.miss(`program: ${word}: its directory is not known`);
      return { word, unresolved: true };
    }
  } else {
    if (BUILTINS.has(word) && !wrapped) return { word, builtin: true };
    for (const d of dirs) {
      const p = `${d.replace(/\/+$/, '')}/${word}`;
      const s = c.fs.stat(p);
      if (s && s.kind === 'file' && (s.mode & 0o111) !== 0) { candidate = p; break; }
    }
    if (!candidate) {
      if (BUILTINS.has(word)) return { word, builtin: true };
      c.b.miss(runner ? `program: ${word} is not installed (the package runner would fetch it)` : `program: ${word} is not on PATH`);
      return { word, unresolved: true };
    }
  }
  const real = c.fs.realpath(candidate);
  const s = real ? c.fs.stat(real) : null;
  if (!real || !s || s.kind !== 'file') {
    c.b.miss(`program: ${word} does not exist`);
    return { word, path: candidate, missing: true };
  }
  const entry: Record<string, unknown> = { word, path: candidate, real, id: { dev: s.dev, ino: s.ino, size: s.size, mtimeMs: s.mtimeMs, mode: s.mode, ...(s.ctimeNs ? { ctimeNs: s.ctimeNs } : {}) } };
  const head = c.fs.readHead(real, 2);
  if (!head) c.b.miss(`program: ${word} cannot be read`);
  if (head && head.length === 2 && head[0] === 0x23 && head[1] === 0x21) {
    const bytes = s.size <= MAX_PROGRAM_SCRIPT_BYTES ? c.fs.readBytes(real, MAX_PROGRAM_SCRIPT_BYTES) : null;
    if (bytes) entry.sha256 = sha256Hex(bytes);
    else c.b.miss(`program: ${word} is a script over 1 MB`);
  }
  if (c.fs.realpath(candidate) !== real || canonicalJson(c.fs.stat(real)) !== canonicalJson(s)) c.b.miss(`program: ${word} changed while resolving`);
  return entry;
}

// ---------------------------------------------------------------------------
// Programs on Windows
// ---------------------------------------------------------------------------

/** Windows program files whose text is a script, hashed up to 1 MB as a POSIX `#!` script is. */
const WINDOWS_SCRIPT_EXT = /\.(?:cmd|bat|ps1)$/i;
/** At most this many files are bound for one program word (the candidates where the search stopped). */
const MAX_WINDOWS_CANDIDATES = 8;

/** The first word of a command's text as written: quotes removed, cmd's `@` and PowerShell's `&` call operator skipped. */
function firstWordOf(text: string): string {
  let t = text.replace(/^[\s@]+/, '');
  if (t.startsWith('&')) t = t.slice(1).trimStart();
  const q = /^(['"])(.*?)\1/.exec(t);
  if (q) return q[2]!;
  return /^[^\s;|&()]+/.exec(t)?.[0] ?? '';
}

/**
 * A word that names no file in the Windows dialect it was read in, so not finding it on `PATH` is expected and adds no
 * `unresolved` line: a cmdlet the reader translated to its POSIX equivalent (`Remove-Item` read as `rm`), a PowerShell
 * cmdlet or alias, a cmd internal command or one the reader translated (`del /s` read as `rm`). A file of that name is
 * still bound when one is found (`windowsProgramEntry`).
 */
function notAFileByName(seg: NormalisedSegment, word: string, dialect: 'posix' | 'powershell' | 'cmd'): boolean {
  if (dialect === 'posix' || /[\\/]/.test(word) || /\.[A-Za-z0-9]{1,8}$/.test(word)) return false;
  const written = firstWordOf(seg.origin.text);
  if (written && written.toLowerCase() !== (seg.origin.argv[0] ?? '').toLowerCase()) return true;
  if (dialect === 'cmd') return CMD_INTERNAL_COMMANDS.has(word.toLowerCase());
  return /^[A-Za-z]+-[A-Za-z][A-Za-z0-9]*$/.test(word) || powerShellCommandName(word) !== word.toLowerCase();
}

/** The environment the resolver reads: the effective values, by their upper-case names. */
function effectiveRecord(c: Ctx): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of c.effective) out[k] = v.value;
  return out;
}

/**
 * One program word on Windows: resolved by the shell's rule, with every file that exists where the search stopped
 * bound (`also` for the ones after the first). A shell that is not known puts the word under `unresolved`
 * (`program.shell`, which 2.1 treats as production) and still binds the candidates.
 */
function windowsProgramEntry(c: Ctx, word: string, o: { wrapped: boolean; runner: boolean; cwd: string | null; quiet: boolean; bins: readonly string[] }): unknown {
  const win = c.win!;
  if (/[$`*?[\]%]/.test(word)) {
    c.b.miss(`program: ${word} is computed`);
    return { word, computed: true };
  }
  const explicit = /[\\/]/.test(word) || /^[A-Za-z]:/.test(word);
  if (win.shell === 'bash' && !explicit && BUILTINS.has(word) && !o.wrapped) return { word, builtin: true };
  const r = resolveWindowsProgram(word, { env: effectiveRecord(c), cwd: o.cwd, shell: win.shell, fs: { kind: (p) => c.fs.stat(p)?.kind ?? null }, home: c.home ?? null, extraDirs: o.bins });
  switch (r.kind) {
    case 'builtin':
      return { word, builtin: true };
    case 'missing':
      if (win.shell === 'bash' && BUILTINS.has(word)) return { word, builtin: true };
      if (o.quiet) return { word, command: true };
      c.b.miss(o.runner ? `program: ${word} is not installed (the package runner would fetch it)` : `program: ${r.reason}`);
      return { word, unresolved: true };
    case 'unresolved': {
      c.b.miss(win.shell === 'unknown' ? `program.shell: ${r.reason}${win.shellSource ? ` (${win.shellSource})` : ''}` : `program: ${r.reason}`);
      return { word, unresolved: true, shell: win.shell, files: r.candidates.slice(0, MAX_WINDOWS_CANDIDATES).map((p) => windowsFileEntry(c, word, p)) };
    }
    case 'found': {
      const [first, ...rest] = r.candidates.slice(0, MAX_WINDOWS_CANDIDATES).map((p) => windowsFileEntry(c, word, p));
      return { word, via: r.via, ...first, ...(rest.length ? { also: rest } : {}) };
    }
  }
}

/** A file a program word resolved to: its real path (junctions and symlinks followed), identity, script hash and shim. */
function windowsFileEntry(c: Ctx, word: string, candidate: string): Record<string, unknown> {
  const real = c.fs.realpath(candidate);
  const s = real ? c.fs.stat(real) : null;
  if (!real || !s || s.kind !== 'file') {
    c.b.miss(`program: ${word} does not exist`);
    return { path: candidate, missing: true };
  }
  const entry: Record<string, unknown> = { path: candidate, real, id: { dev: s.dev, ino: s.ino, size: s.size, mtimeMs: s.mtimeMs, mode: s.mode, ...(s.ctimeNs ? { ctimeNs: s.ctimeNs } : {}) } };
  const head = c.fs.readHead(real, 2);
  if (!head) c.b.miss(`program: ${word} cannot be read`);
  let bytes: Uint8Array | null = null;
  if (WINDOWS_SCRIPT_EXT.test(real) || (head && head.length === 2 && head[0] === 0x23 && head[1] === 0x21)) {
    bytes = s.size <= MAX_PROGRAM_SCRIPT_BYTES ? c.fs.readBytes(real, MAX_PROGRAM_SCRIPT_BYTES) : null;
    if (bytes) entry.sha256 = sha256Hex(bytes);
    else c.b.miss(`program: ${word} is a script over 1 MB`);
  }
  const shim = shimEntry(c, word, real, bytes);
  if (shim) entry.shim = shim;
  if (c.fs.realpath(candidate) !== real || canonicalJson(c.fs.stat(real)) !== canonicalJson(s)) c.b.miss(`program: ${word} changed while resolving`);
  return entry;
}

const SHIM_LABEL: Readonly<Record<string, string>> = { 'npm-cmd': 'npm', 'zkochan-cmd': 'pnpm or yarn', 'cmd-shim-ps1': 'npm, pnpm or yarn PowerShell', 'cmd-shim-sh': 'npm, pnpm or yarn sh', bun: 'Bun' };

/**
 * A package-manager shim's binding: the file it launches (real path, identity, content hash up to 1 MB) and the
 * interpreter it launches it with. A recognised shim whose target cannot be read is `program.shim` under `unresolved`
 * (production, 2.1). Null for a file that is not a recognised shim.
 */
function shimEntry(c: Ctx, word: string, real: string, scriptBytes: Uint8Array | null): Record<string, unknown> | null {
  const reader = shimReaderFor(real);
  if (!reader) return null;
  const dir = path.dirname(real);
  let parsed: ShimParse;
  let own: Record<string, unknown> = {};
  if (reader === 'bun-exe') {
    const bunx = bunxPathFor(real);
    const st = c.fs.stat(bunx);
    if (!st || st.kind !== 'file') return null;
    const data = c.fs.readBytes(bunx, MAX_SHIM_BYTES);
    parsed = data ? parseBunx(data, dir) : { kind: 'unparseable', format: 'bun', reason: 'its .bunx file could not be read' };
    if (data) own = { bunx: { path: bunx, sha256: sha256Hex(data) } };
  } else {
    if (reader === 'sh' && !scriptBytes) return null;
    const text = scriptBytes ? Buffer.from(scriptBytes).toString('utf8') : c.fs.readFile(real, MAX_SHIM_BYTES);
    if (text === null) return null;
    parsed = reader === 'cmd' ? parseCmdShim(text, dir) : reader === 'ps1' ? parsePs1Shim(text, dir) : parseShShim(text, dir);
  }
  if (parsed.kind === 'not-a-shim') return null;
  if (parsed.kind === 'unparseable') {
    c.b.miss(`program.shim: ${word}: ${real} is a ${SHIM_LABEL[parsed.format] ?? parsed.format} shim and ${parsed.reason}`);
    return { format: parsed.format, unparseable: true, ...own };
  }
  const targets = parsed.targets.map((t) => {
    const tr = c.fs.realpath(t);
    const ts = tr ? c.fs.stat(tr) : null;
    if (!tr || !ts || ts.kind !== 'file') {
      c.b.miss(`program: ${word}: the file its shim launches does not exist`);
      return { path: t, missing: true };
    }
    const tb = ts.size <= MAX_PROGRAM_SCRIPT_BYTES ? c.fs.readBytes(tr, MAX_PROGRAM_SCRIPT_BYTES) : null;
    if (!tb) c.b.miss(`program: ${word}: the file its shim launches is over 1 MB`);
    return { path: t, real: tr, id: { dev: ts.dev, ino: ts.ino, size: ts.size, mtimeMs: Math.trunc(ts.mtimeMs), mode: ts.mode }, ...(tb ? { sha256: sha256Hex(tb) } : {}) };
  });
  return { format: parsed.format, ...own, targets, ...(parsed.interpreter ? { interpreter: shimInterpreter(c, parsed, reader) } : {}) };
}

/** The interpreter a shim launches its target with: the copy beside the shim when there is one, else as the shim's shell finds it. */
function shimInterpreter(c: Ctx, parsed: Extract<ShimParse, { kind: 'shim' }>, reader: 'cmd' | 'ps1' | 'sh' | 'bun-exe'): Record<string, unknown> {
  const name = parsed.interpreter!;
  const describe = (p: string): Record<string, unknown> | null => {
    const real = c.fs.realpath(p);
    const s = real ? c.fs.stat(real) : null;
    return real && s && s.kind === 'file' ? { real, id: { dev: s.dev, ino: s.ino, size: s.size, mtimeMs: Math.trunc(s.mtimeMs), mode: s.mode } } : null;
  };
  if (parsed.localInterpreter) {
    const local = describe(parsed.localInterpreter);
    if (local) return { name, ...local };
  }
  // Bun's launcher runs `bun` itself; the shells run the name as their own rule finds it (cmd: the cwd first).
  if (reader === 'bun-exe') return { name };
  const shell: WindowsShell = reader === 'cmd' ? 'cmd' : reader === 'ps1' ? 'powershell' : 'bash';
  const r = resolveWindowsProgram(name, { env: effectiveRecord(c), cwd: c.cwd, shell, fs: { kind: (p) => c.fs.stat(p)?.kind ?? null }, home: c.home ?? null });
  if (r.kind === 'found') return { name, ...(describe(r.path) ?? { path: r.path, missing: true }) };
  return { name, notFound: true };
}

// ---------------------------------------------------------------------------
// What it runs
// ---------------------------------------------------------------------------

interface ResolvedText {
  text: string;
  kind: string;
  path: string;
}

const WORKSPACE_REASON = /workspace filters run the script|a workspace named by package name|runs a script in other packages/;

/**
 * What the command runs, through the classifier's own walk (`analyseCommand` with a reader): the same resolver
 * the verdicts come from, with the working directory followed across `cd` in the command.
 */
function scriptParts(c: Ctx, command: string | readonly string[], segments: readonly NormalisedSegment[]): ResolvedText[] {
  const { b, fs } = c;
  const reader: FileReader = {
    readFile: (p, max) => (path.isAbsolute(p) ? fs.readFile(p, Math.min(max, MAX_RESOLVE_BYTES)) : null),
    realpath: (p) => (path.isAbsolute(p) ? fs.realpath(p) : null),
  };
  const entries: unknown[] = [];
  const texts: ResolvedText[] = [];
  const configFiles = new Set<string>();
  let workspace = false;
  let resolved: IndirectionAnalysis[];
  try {
    // A Windows call is read in the dialect the runtime's tool names (2b.1), as the server reads it.
    resolved = analyseCommand(command, { reader, ...(c.cwd ? { cwd: c.cwd } : {}), ...(c.home ? { home: c.home } : {}), ...(c.root ? { workspaceRoot: c.root } : {}), ...(c.win && c.toolName ? { toolName: c.toolName } : {}) }).indirections;
  } catch {
    b.miss('scripts: the command could not be resolved');
    resolved = [];
  }
  for (const r of resolved.slice(0, MAX_ECD_SEGMENTS)) {
    if (!r.ref || r.ref.informational) continue;
    const bodies = r.bodies.map((x) => ({ kind: x.kind, name: x.name, path: x.path, sha256: x.sha256, depth: x.depth }));
    entries.push({ kind: r.ref.kind, name: r.ref.name, bodies });
    for (const x of r.bodies) {
      texts.push({ text: x.body, kind: x.kind, path: x.path });
      if (x.riskIds.includes('shell.opaque')) b.miss(`scripts: ${x.name} runs something that cannot be resolved`);
    }
    for (const u of r.unresolvable) {
      if (WORKSPACE_REASON.test(u)) workspace = true;
      else b.miss(`scripts: ${u}`);
    }
    for (const p of r.paths) configFiles.add(p);
  }
  // Makefile includes and justfile imports, which the resolver does not follow.
  for (const file of [...configFiles].slice(0, 32)) {
    const base = path.basename(file);
    if ((MAKEFILE_NAMES as readonly string[]).includes(base) || /\.mk$/i.test(base)) includeEntries(c, file, 'make', entries, 0, new Set());
    else if ((JUSTFILE_NAMES as readonly string[]).includes(base) || /\.just$/i.test(base)) includeEntries(c, file, 'just', entries, 0, new Set());
  }
  if (workspace) workspaceEntries(c, entries);
  npxEntries(c, segments, texts, entries);
  if (entries.length) b.part('scripts', entries);
  return texts;
}

/** How a command replaces a whole file before a later one reads it; `>>`, `touch` and `sed -i` keep what was there. */
const REPLACES_FILE = /^(?:redirect (?:>\|?|&>)|tee|cp|mv|install|curl|wget|dd)$/;

/** Whether what a command prints is in its own text (`echo x`, `cat <<EOF`), so the command's bytes bind it. */
function printsItsText(seg: NormalisedSegment | undefined): boolean {
  if (!seg) return false;
  return seg.program === 'echo' || seg.program === 'printf' || (seg.program === 'cat' && !seg.operands.length && seg.origin.redirects.some((r) => r.op.startsWith('<<')));
}

/**
 * The `files` part: what `psql -f`, `kubectl apply -f`, a migration tool or a deploy reads, in the command and in the
 * scripts it runs. The working directory is followed across `cd`, in subshells too.
 */
function namedFileParts(c: Ctx, segments: readonly NormalisedSegment[], parsed: CommandParseResult, bodies: readonly ResolvedText[]): void {
  const requests: NamedFileRequest[] = [];
  /** Steps that read none of the files, in the command and in its scripts. */
  let others = 0;
  const collect = (segs: readonly NormalisedSegment[], from: CommandParseResult, starts: ReadonlyArray<string | null>): void => {
    const perSegment = namedFiles(segs, from);
    others += otherSteps(segs, perSegment);
    if (!perSegment.some((f) => f.length)) return;
    // One stack of directories per place the text may start in: a subshell's `cd` ends with it.
    const stacks = starts.map((d) => [d]);
    let written: ReadonlyMap<string, boolean> = new Map();
    segs.forEach((seg, i) => {
      const level = seg.depth + seg.origin.nesting;
      for (const stack of stacks) {
        while (stack.length <= level) stack.push(stack[stack.length - 1]!);
        stack.length = level + 1;
      }
      const here = stacks.map((stack) => stack[level] ?? null);
      for (const f of perSegment[i]!) requests.push({ ...f, bases: [...here, ...starts], written });
      const targets = shellFileTargets({ segments: [seg], opaque: [] }).targets.filter((t) => t.access === 'write' && !t.unresolved && !t.glob && REPLACES_FILE.test(t.source));
      if (targets.length) {
        const known = printsItsText(seg.program === 'tee' ? segs[i - 1] : seg);
        const next = new Map(written);
        for (const t of targets) for (const dir of here) {
          const abs = resolvePath(dir ?? undefined, t.path, c.home);
          if (abs) next.set(abs, known);
        }
        written = next;
      }
      stacks.forEach((stack) => { stack[level] = cwdAfter(c, seg, stack[level] ?? null); });
    });
  };
  collect(segments, parsed, [c.cwd]);
  for (const body of bodies.slice(0, 32)) {
    if (body.text.length > MAX_RESOLVE_BYTES) continue;
    const text = parseCommand(body.text);
    const segs = normalise(text, { builtinAliases: false }).segments.slice(0, MAX_ECD_SEGMENTS);
    // A package script, a make target and a recipe run in their file's folder; a script file runs where it is called.
    const own = body.path ? path.dirname(body.path) : null;
    collect(segs, text, body.kind === 'script-file' ? [c.cwd, own] : [own ?? c.cwd, c.cwd]);
  }
  if (!requests.length) return;
  // Each script has a step that starts it.
  const steps = others > bodies.length;
  const part = steps ? ECD_STEP_FILES_PART : ECD_FILES_PART;
  const r = hashNamedFiles(c.fs, requests, c.home, steps);
  for (const m of r.missing) c.b.miss(m);
  if (r.entries.length) c.b.part(part, r.entries);
  c.b.show(part, r.shown.join(', '));
}

const MAX_INCLUDE_DEPTH = 3;

function includeEntries(c: Ctx, file: string, kind: 'make' | 'just', entries: unknown[], depth: number, seen: Set<string>): void {
  if (seen.has(file) || seen.size > 64) return;
  seen.add(file);
  const text = c.fs.readFile(file, MAX_RESOLVE_BYTES);
  if (text === null) return;
  const dir = path.dirname(file);
  const names: string[] = [];
  if (kind === 'make') {
    const mf = parseMakefile(text);
    names.push(...mf.includes);
  } else {
    for (const m of text.matchAll(/^\s*import\??\s+(['"])([^'"\n]+)\1/gm)) names.push(m[2]!);
    for (const m of text.matchAll(/^\s*mod\??\s+([A-Za-z_][\w-]*)(?:\s+(['"])([^'"\n]+)\2)?/gm)) {
      if (m[3]) names.push(m[3]);
      else names.push(...['.just', '/mod.just', '/justfile', '/Justfile', '/.justfile'].map((s) => `${m[1]}${s}`).filter((n) => c.fs.stat(path.join(dir, n))?.kind === 'file').slice(0, 1));
    }
  }
  for (const name of names.slice(0, 32)) {
    if (/[$`]/.test(name)) {
      c.b.miss(`scripts: ${kind} include ${name} is computed`);
      continue;
    }
    for (const p of expandOne(c, resolvePath(dir, name, c.home) ?? null)) {
      const bytes = c.fs.readBytes(p, MAX_RESOLVE_BYTES);
      entries.push({ kind: `${kind}-include`, path: p, sha256: bytes ? sha256Hex(bytes) : null });
      if (bytes && depth + 1 < MAX_INCLUDE_DEPTH) includeEntries(c, p, kind, entries, depth + 1, seen);
    }
  }
}

/** A path whose last segment may hold a `*` glob, expanded with `listDir`; the path itself otherwise. */
function expandOne(c: Ctx, p: string | null): string[] {
  if (!p) return [];
  const base = path.basename(p);
  if (!base.includes('*')) return [p];
  const re = new RegExp(`^${base.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')}$`);
  return (c.fs.listDir(path.dirname(p)) ?? []).filter((n) => re.test(n) && !n.startsWith('.')).sort().slice(0, 64).map((n) => path.join(path.dirname(p), n));
}

/** The workspace root above the cwd: a `pnpm-workspace.yaml`, or a `package.json` with `workspaces`. */
function workspaceRootOf(c: Ctx): { dir: string; globs: string[] } | null {
  if (!c.cwd) return null;
  for (let dir = c.cwd, k = 0; k < 32; k++) {
    const pnpm = c.fs.readFile(path.join(dir, 'pnpm-workspace.yaml'), MAX_CONFIG_FILE_BYTES);
    if (pnpm !== null) {
      const globs: string[] = [];
      let inPackages = false;
      for (const line of pnpm.split(/\r?\n/)) {
        if (/^packages\s*:/.test(line)) { inPackages = true; continue; }
        if (inPackages && /^\S/.test(line)) inPackages = false;
        const m = inPackages ? /^\s*-\s*['"]?([^'"#]+?)['"]?\s*(?:#.*)?$/.exec(line) : null;
        if (m) globs.push(m[1]!.trim());
      }
      return { dir, globs };
    }
    const pkg = c.fs.readFile(path.join(dir, 'package.json'), MAX_CONFIG_FILE_BYTES);
    if (pkg !== null) {
      try {
        const j = JSON.parse(pkg) as { workspaces?: unknown };
        const w = Array.isArray(j.workspaces) ? j.workspaces : j.workspaces && typeof j.workspaces === 'object' ? (j.workspaces as { packages?: unknown }).packages : undefined;
        if (Array.isArray(w)) return { dir, globs: w.filter((g): g is string => typeof g === 'string') };
      } catch {
        /* not JSON: keep walking */
      }
    }
    if (c.root && dir === c.root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

/**
 * A workspace filter (`pnpm --filter`, `-r`, `npm --workspaces`, `yarn workspace`) runs a script in
 * other packages: bind the scripts of every workspace package (more than the filter selects, never less).
 */
function workspaceEntries(c: Ctx, entries: unknown[]): void {
  const ws = workspaceRootOf(c);
  if (!ws) return c.b.miss('scripts: a workspace filter, and no workspace root was found');
  const dirs = new Set<string>([ws.dir]);
  for (const g of ws.globs.slice(0, 64)) {
    if (g.startsWith('!')) continue; // an exclusion only narrows: binding more is the safe side
    if (g.includes('**')) {
      c.b.miss(`scripts: workspace glob ${g} is not expanded`);
      continue;
    }
    const abs = resolvePath(ws.dir, g.replace(/\/+$/, ''));
    for (const d of expandDirs(c, abs ?? null)) dirs.add(d);
  }
  const packages: unknown[] = [];
  for (const d of [...dirs].sort().slice(0, 256)) {
    const text = c.fs.readFile(path.join(d, 'package.json'), MAX_CONFIG_FILE_BYTES);
    if (text === null) continue;
    try {
      const j = JSON.parse(text) as { name?: unknown; scripts?: unknown };
      packages.push({ dir: path.relative(ws.dir, d) || '.', name: typeof j.name === 'string' ? j.name : '', scripts: j.scripts && typeof j.scripts === 'object' ? j.scripts : {} });
    } catch {
      c.b.miss(`scripts: ${path.join(d, 'package.json')} is not valid JSON`);
    }
  }
  entries.push({ kind: 'workspace', root: ws.dir, packages });
}

/** Directories a workspace glob names: `dir`, or `dir/*`-style globs in any segment of one level each. */
function expandDirs(c: Ctx, abs: string | null): string[] {
  if (!abs) return [];
  const parts = abs.split('/').filter(Boolean);
  let current = ['/'];
  for (const part of parts) {
    const next: string[] = [];
    for (const dir of current) {
      if (!part.includes('*')) {
        next.push(path.join(dir, part));
        continue;
      }
      const re = new RegExp(`^${part.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')}$`);
      for (const n of (c.fs.listDir(dir) ?? []).sort()) if (re.test(n) && !n.startsWith('.') && n !== 'node_modules' && c.fs.stat(path.join(dir, n))?.kind === 'dir') next.push(path.join(dir, n));
    }
    current = next.slice(0, 256);
  }
  return current;
}

/** Wrappers that run a package's bin, installing it when it is missing (`npx prisma`, `pnpm dlx x`, `npm exec x`). */
export const PACKAGE_RUNNERS: ReadonlySet<string> = new Set(['npx', 'bunx', 'bun x', 'pnpm dlx', 'pnpm exec', 'yarn dlx', 'yarn exec', 'npm exec', 'npm x']);

/** The package spec without a version (`@scope/x@1.2` gives `@scope/x`), and whether it had one. */
function splitSpec(spec: string): { name: string; pinned: boolean } {
  const at = spec.indexOf('@', spec.startsWith('@') ? 1 : 0);
  return at > 0 ? { name: spec.slice(0, at), pinned: at < spec.length - 1 } : { name: spec, pinned: false };
}

/**
 * The package a package runner runs for this segment when no version is written (`npx prisma`, `npx -p x y`,
 * `pnpm dlx x`, `npm exec x`); null when the segment is not run by one, or the version is in the command (the
 * command bytes bind it then).
 */
function npxPackage(seg: NormalisedSegment): string | null {
  const i = seg.wrapped.findIndex((w) => PACKAGE_RUNNERS.has(w.name));
  if (i < 0) return null;
  const runner = seg.wrapped[i]!;
  let spec = flagValues(runner.argv.slice(1), ['-p', '--package'])[0];
  if (!spec) {
    // The word that became the program, version and all (the normaliser drops the version from the program).
    const offset = seg.wrapped.slice(0, i + 1).reduce((n, w) => n + w.argv.length, 0);
    const word = seg.origin.argv[offset];
    spec = word && splitSpec(word).name === seg.programPath ? word : seg.programPath;
  }
  if (!spec || /[$`]/.test(spec)) return null;
  const { name, pinned } = splitSpec(spec);
  if (pinned) return null;
  return /^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(name) ? name : null;
}

function npxEntries(c: Ctx, segments: readonly NormalisedSegment[], bodies: readonly ResolvedText[], entries: unknown[]): void {
  const segs: NormalisedSegment[] = [...segments];
  for (const body of bodies.slice(0, 32)) {
    if (!/\b(?:npx|bunx|dlx|exec|x)\b/.test(body.text) || body.text.length > MAX_RESOLVE_BYTES) continue;
    try {
      segs.push(...normalise(parseCommand(body.text), { builtinAliases: false }).segments.slice(0, MAX_ECD_SEGMENTS));
    } catch {
      /* the resolver already judged the body */
    }
  }
  const seen = new Set<string>();
  for (const seg of segs) {
    const pkg = npxPackage(seg);
    if (!pkg || seen.has(pkg) || seen.size >= 16) continue;
    seen.add(pkg);
    const pin = npxPin(c, pkg);
    if (pin) entries.push({ kind: 'npx', package: pkg, ...pin });
    else c.b.miss(`scripts: npx ${pkg}: no version pinned in node_modules or a lockfile`);
  }
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

/** The version `npx <pkg>` runs: the one installed in `node_modules` above the cwd, else the lockfile's. */
function npxPin(c: Ctx, pkg: string): { version: string; from: string } | null {
  if (!c.cwd) return null;
  for (let dir = c.cwd, k = 0; k < 32; k++) {
    const installed = c.fs.readFile(path.join(dir, 'node_modules', pkg, 'package.json'), MAX_CONFIG_FILE_BYTES);
    if (installed !== null) {
      try {
        const v = (JSON.parse(installed) as { version?: unknown }).version;
        if (typeof v === 'string') return { version: v, from: path.join(dir, 'node_modules', pkg) };
      } catch { /* keep looking */ }
    }
    const e = escapeRe(pkg);
    const locks: Array<[string, RegExp]> = [
      ['package-lock.json', new RegExp(`"node_modules/${e}"\\s*:\\s*\\{[^{}]*?"version"\\s*:\\s*"([^"]+)"`)],
      ['npm-shrinkwrap.json', new RegExp(`"node_modules/${e}"\\s*:\\s*\\{[^{}]*?"version"\\s*:\\s*"([^"]+)"`)],
      ['pnpm-lock.yaml', new RegExp(`\\n\\s+'?${e}'?:\\s*\\n\\s+specifier:[^\\n]*\\n\\s+version:\\s*'?([^\\s'(]+)`)],
      ['yarn.lock', new RegExp(`(?:^|\\n)"?${e}@[^\\n]*:\\n\\s+version:?\\s+"?([^"\\n]+)"?`)],
      ['bun.lock', new RegExp(`"${e}"\\s*:\\s*\\[\\s*"${e}@([^"]+)"`)],
    ];
    for (const [name, re] of locks) {
      const text = c.fs.readFile(path.join(dir, name), MAX_LOCKFILE_BYTES);
      if (text === null) continue;
      const m = re.exec(text);
      if (m) return { version: m[1]!, from: path.join(dir, name) };
    }
    if (c.root && dir === c.root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

/** Environment variables that pick where a command acts, beyond the production list. */
const TARGET_ENV_NAMES = new Set([
  ...Object.keys(PRODUCTION_ENV_VARS),
  'KUBECONFIG', 'HELM_KUBECONTEXT', 'HELM_NAMESPACE',
  'AWS_PROFILE', 'AWS_DEFAULT_PROFILE', 'AWS_REGION', 'AWS_DEFAULT_REGION', 'AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE', 'AWS_ROLE_ARN', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_VAULT', 'AWS_ENDPOINT_URL',
  'TF_WORKSPACE', 'TF_DATA_DIR', 'TF_CLI_ARGS',
  'DOCKER_CONTEXT', 'DOCKER_HOST', 'DOCKER_CONFIG',
  'CLOUDSDK_CONFIG', 'CLOUDSDK_ACTIVE_CONFIG_NAME', 'CLOUDSDK_CORE_PROJECT', 'GOOGLE_CLOUD_PROJECT', 'GCLOUD_PROJECT', 'GOOGLE_APPLICATION_CREDENTIALS',
  'PULUMI_STACK', 'PULUMI_BACKEND_URL', 'PULUMI_HOME',
  'AZURE_SUBSCRIPTION_ID', 'ARM_SUBSCRIPTION_ID',
  'NODE_ENV', 'DATABASE_URL',
]);
const TARGET_ENV_PREFIXES = ['PG', 'TF_VAR_', 'TF_CLI_ARGS_', 'RAILWAY_', 'VERCEL_', 'FLY_', 'HEROKU_', 'NETLIFY_', 'SUPABASE_', 'FIREBASE_', 'RENDER_', 'CLOUDSDK_', 'PULUMI_', 'KUBE', 'DOCKER_', 'ARM_'];
/** Never displayed (fingerprinted only): credentials and Terraform variables, which may hold secrets. */
const NEVER_SHOWN = /PASS|SECRET|TOKEN|KEY|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|^TF_VAR_|^TF_CLI_ARGS/i;
/** Shown as a URL with credentials, query and fragment stripped. */
const URL_KINDS = new Set(['database-url', 'host']);
/** Shown as written: names of environments, profiles, contexts, workspaces, stacks, projects. */
const SHOWN_KINDS = new Set(['environment', 'paas-environment', 'paas-project', 'aws-profile', 'kubeconfig', 'kube-context', 'terraform-workspace', 'pulumi-stack', 'gcp-project', 'azure-subscription', 'docker-context']);
const SHOWN_NAMES = new Set(['AWS_REGION', 'AWS_DEFAULT_REGION', 'HELM_NAMESPACE', 'PGPORT', 'PGDATABASE', 'TF_DATA_DIR', 'CLOUDSDK_ACTIVE_CONFIG_NAME', 'PULUMI_BACKEND_URL']);

export function isTargetEnvName(name: string): boolean {
  return TARGET_ENV_NAMES.has(name) || TARGET_ENV_PREFIXES.some((p) => name.startsWith(p));
}

/**
 * Variables that make a program load or run code the command does not name: runtime options and
 * module paths (`NODE_OPTIONS`, `PYTHONPATH`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, npm's script shell), the
 * dynamic loader's search paths, git's command and configuration injection (`GIT_SSH_COMMAND`, `GIT_CONFIG_*`) and
 * Terraform's extra arguments and CLI configuration. They are not in the digest the hook sends; the exec wrapper binds
 * them in the lease's environment hash and, under `/usr/bin/env -i`, refuses a shell that sets one the command does
 * not write itself.
 */
export const CODE_INJECTION_ENV_NAMES: ReadonlySet<string> = new Set([
  'NODE_OPTIONS', 'NODE_PATH', 'npm_config_script_shell', 'NPM_CONFIG_SCRIPT_SHELL', 'npm_config_node_options', 'NPM_CONFIG_NODE_OPTIONS',
  'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME', 'PERL5OPT', 'PERL5LIB', 'PERLLIB', 'RUBYOPT', 'RUBYLIB', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS',
  'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH', 'DYLD_FRAMEWORK_PATH', 'DYLD_FALLBACK_LIBRARY_PATH',
  'GIT_SSH_COMMAND', 'GIT_SSH', 'GIT_ASKPASS', 'GIT_PROXY_COMMAND', 'GIT_EXTERNAL_DIFF', 'GIT_EXEC_PATH', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
  'TF_CLI_CONFIG_FILE',
]);
const CODE_INJECTION_ENV_PREFIXES = ['GIT_CONFIG_KEY_', 'GIT_CONFIG_VALUE_', 'TF_CLI_ARGS'];

export function isCodeInjectionEnvName(name: string): boolean {
  return CODE_INJECTION_ENV_NAMES.has(name) || CODE_INJECTION_ENV_PREFIXES.some((p) => name.startsWith(p));
}

/**
 * A URL or `user@host:path` with the credentials, query and fragment removed
 * (`postgres://u:p@db.prod:5432/app?sslmode=x` → `postgres://db.prod:5432/app`).
 */
export function stripCredentials(value: string): string {
  const v = value.trim();
  const scheme = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#]*)([^?#]*)/i.exec(v);
  if (scheme) {
    const authority = scheme[2]!.includes('@') ? scheme[2]!.slice(scheme[2]!.lastIndexOf('@') + 1) : scheme[2]!;
    return `${scheme[1]}${authority}${scheme[3]}`;
  }
  const scp = /^[^@/\s]+@([^:/\s]+):(.*)$/.exec(v);
  if (scp) return `${scp[1]}:${scp[2]!.replace(/[?#].*$/, '')}`;
  return v.replace(/[?#].*$/, '');
}

function envParts(c: Ctx): void {
  const names = [...c.effective.keys()].filter((n) => /^[A-Za-z_][A-Za-z0-9_]{0,79}$/.test(n) && (isTargetEnvName(n) || (c.injectionEnv && isCodeInjectionEnvName(n)))).sort();
  const shown = names.slice(0, MAX_ECD_ENV_PARTS);
  for (const name of shown) {
    const { value, fromCommand } = c.effective.get(name)!;
    c.b.part(`env.${name}`, { value });
    if (fromCommand && /[$`]/.test(value)) c.b.miss(`env.${name}: set from a variable in the command`);
    if (NEVER_SHOWN.test(name) || value === '') continue;
    const kind = PRODUCTION_ENV_VARS[name];
    if (kind && URL_KINDS.has(kind)) c.b.show(`env.${name}`, stripCredentials(value));
    else if ((kind && SHOWN_KINDS.has(kind)) || SHOWN_NAMES.has(name) || name === 'KUBECONFIG') c.b.show(`env.${name}`, value);
  }
  if (names.length > shown.length) c.b.part('env.more', names.slice(shown.length).map((n) => [n, c.effective.get(n)!.value]));
}

const DOTENV_FILES = ['.env', '.env.local', '.env.development', '.env.development.local', '.env.test', '.env.test.local', '.env.staging', '.env.production', '.env.production.local'];

function dotenvParts(c: Ctx): void {
  const dirs = [...new Set([c.cwd, c.root].filter((d): d is string => Boolean(d)))];
  const nodeEnv = c.effective.get('NODE_ENV')?.value;
  const names = [...DOTENV_FILES, ...(nodeEnv && /^[A-Za-z0-9_-]{1,32}$/.test(nodeEnv) ? [`.env.${nodeEnv}`, `.env.${nodeEnv}.local`] : [])];
  const files: Record<string, string> = {};
  for (const dir of dirs) {
    for (const name of [...new Set(names)]) {
      const p = path.join(dir, name);
      const text = c.fs.readFile(p, MAX_CONFIG_FILE_BYTES);
      if (text !== null) files[p] = text;
      else if (c.fs.stat(p)?.kind === 'file') c.b.miss(`dotenv: ${name} is over 1 MB`);
    }
  }
  const found = Object.keys(files);
  if (!found.length) return;
  c.b.part('dotenv', files);
  c.b.show('dotenv', found.map((p) => (c.root ? path.relative(c.root, p) || p : p)).join(', '));
}

// ---------------------------------------------------------------------------
// Targets from config files
// ---------------------------------------------------------------------------

const KUBE_TOOLS = ['kubectl', 'helm', 'oc', 'kubecolor', 'stern', 'k9s', 'kubectx', 'kubens', 'skaffold', 'tilt', 'kustomize', 'helmfile'];
const AWS_TOOLS = ['aws', 'cdk', 'sam', 'serverless', 'sls', 'sst', 'copilot', 'eb', 'chalice', 'amplify', 'aws-vault', 'terraform', 'tofu', 'terragrunt', 'pulumi'];
const GCP_TOOLS = ['gcloud', 'gsutil', 'bq'];
const TF_TOOLS = ['terraform', 'tofu', 'terragrunt'];
const DOCKER_TOOLS = ['docker', 'podman', 'docker-compose'];
const PAAS_TOOLS = ['vercel', 'netlify', 'fly', 'flyctl', 'firebase', 'supabase', 'railway', 'heroku'];

function tokensOf(texts: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const t of texts) for (const w of t.slice(0, 1_048_576).split(/[^A-Za-z0-9_.-]+/)) if (w && w.length <= 32) out.add(w);
  return out;
}

/** `--name value`, `--name=value` and (for one-letter names) `-n value` from a segment's arguments. */
function flagValues(args: readonly string[], names: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') break;
    for (const n of names) {
      if (a === n && i + 1 < args.length) { out.push(args[++i]!); break; }
      if (n.startsWith('--') && a.startsWith(`${n}=`)) { out.push(a.slice(n.length + 1)); break; }
      if (!n.startsWith('--') && n.length > 2 && a.startsWith(`${n}=`)) { out.push(a.slice(n.length + 1)); break; }
    }
  }
  return out;
}

function targetParts(c: Ctx, texts: readonly string[], segments: readonly NormalisedSegment[], bodies: readonly ResolvedText[]): void {
  const tokens = tokensOf(texts);
  const uses = (tools: readonly string[]) => tools.some((t) => tokens.has(t));
  // The segments, the bodies' too, that run one of `tools` (flags such as `--context` are read from them).
  const bodySegs = (): NormalisedSegment[] => {
    const out: NormalisedSegment[] = [];
    for (const body of bodies.slice(0, 32)) {
      if (body.text.length > MAX_RESOLVE_BYTES) continue;
      try { out.push(...normalise(parseCommand(body.text), { builtinAliases: false }).segments.slice(0, MAX_ECD_SEGMENTS)); } catch { /* judged by the resolver */ }
    }
    return out;
  };
  let all: NormalisedSegment[] | null = null;
  const segsOf = (tools: readonly string[]) => (all ??= [...segments, ...bodySegs()]).filter((s) => tools.includes(s.program));
  const guard = (area: string, fn: () => void) => {
    try { fn(); } catch (err) { c.b.miss(`${area}: internal error (${err instanceof Error ? err.name : 'error'})`); }
  };
  if (uses(KUBE_TOOLS)) guard('kube', () => kubeParts(c, segsOf(KUBE_TOOLS)));
  if (uses(AWS_TOOLS)) guard('aws', () => awsParts(c, segsOf(AWS_TOOLS)));
  if (uses(GCP_TOOLS)) guard('gcloud', () => gcloudParts(c, segsOf(GCP_TOOLS)));
  if (uses(TF_TOOLS)) guard('terraform', () => terraformParts(c, segsOf(TF_TOOLS)));
  if (tokens.has('pulumi')) guard('pulumi', () => pulumiParts(c, segsOf(['pulumi'])));
  if (uses(DOCKER_TOOLS)) guard('docker', () => dockerParts(c, segsOf(DOCKER_TOOLS)));
  for (const tool of PAAS_TOOLS) if (tokens.has(tool)) guard(`paas.${tool}`, () => paasPart(c, tool === 'flyctl' ? 'fly' : tool, segsOf([tool])));
}

/** The first file found walking up from the cwd to the workspace root. */
function findUp(c: Ctx, rel: string, maxBytes = MAX_CONFIG_FILE_BYTES): { path: string; text: string } | null {
  if (!c.cwd) return null;
  for (let dir = c.cwd, k = 0; k < 32; k++) {
    const p = path.join(dir, rel);
    const text = c.fs.readFile(p, maxBytes);
    if (text !== null) return { path: p, text };
    if (c.root && dir === c.root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

const stripQuotes = (s: string) => s.trim().replace(/^(['"])(.*)\1$/, '$2');

/** What a kubeconfig says: the current context, contexts (cluster, namespace) and clusters (server). Tolerant of YAML and JSON. */
export function parseKubeconfig(text: string): { current: string; contexts: Map<string, { cluster: string; namespace: string }>; clusters: Map<string, string> } {
  const out = { current: '', contexts: new Map<string, { cluster: string; namespace: string }>(), clusters: new Map<string, string>() };
  const t = text.trim();
  if (t.startsWith('{')) {
    try {
      const j = JSON.parse(t) as { 'current-context'?: unknown; contexts?: Array<{ name?: unknown; context?: { cluster?: unknown; namespace?: unknown } }>; clusters?: Array<{ name?: unknown; cluster?: { server?: unknown } }> };
      out.current = typeof j['current-context'] === 'string' ? j['current-context'] : '';
      for (const x of j.contexts ?? []) if (typeof x?.name === 'string') out.contexts.set(x.name, { cluster: String(x.context?.cluster ?? ''), namespace: String(x.context?.namespace ?? '') });
      for (const x of j.clusters ?? []) if (typeof x?.name === 'string') out.clusters.set(x.name, String(x.cluster?.server ?? ''));
    } catch { /* not JSON */ }
    return out;
  }
  let section = '';
  let item: Record<string, string> | null = null;
  const flush = () => {
    if (!item?.name) return;
    if (section === 'contexts' && !out.contexts.has(item.name)) out.contexts.set(item.name, { cluster: item.cluster ?? '', namespace: item.namespace ?? '' });
    if (section === 'clusters' && !out.clusters.has(item.name)) out.clusters.set(item.name, item.server ?? '');
  };
  for (const raw of t.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '');
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const top = /^([A-Za-z-]+):\s*(.*)$/.exec(line);
    if (top) {
      flush();
      item = null;
      section = top[1]!;
      if (section === 'current-context') out.current = stripQuotes(top[2]!);
      continue;
    }
    if (section !== 'contexts' && section !== 'clusters') continue;
    const start = /^\s*-\s+(.*)$/.exec(line);
    if (start) {
      flush();
      item = {};
    }
    const kv = /^[\s-]*([A-Za-z-]+):\s*(\S.*)?$/.exec(line);
    if (kv && item && kv[2] !== undefined && ['name', 'cluster', 'namespace', 'server'].includes(kv[1]!)) item[kv[1]!] ??= stripQuotes(kv[2]);
  }
  flush();
  return out;
}

function kubeParts(c: Ctx, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  const flagged = segs.flatMap((s) => flagValues(s.args, ['--kubeconfig']));
  const envList = c.effective.get('KUBECONFIG')?.value;
  // Kubectl splits KUBECONFIG with the OS's list separator, `;` on Windows; the default is `<profile>\.kube\config` either way.
  const files = (flagged.length ? flagged : envList ? envList.split(c.win ? ';' : ':') : c.home ? [path.join(c.home, '.kube', 'config')] : []).filter(Boolean).map((f) => resolvePath(c.cwd ?? undefined, f, c.home)).filter((f): f is string => Boolean(f));
  const configs = files.slice(0, 8).map((f) => ({ f, text: c.fs.readFile(f, MAX_CONFIG_FILE_BYTES) })).filter((x): x is { f: string; text: string } => x.text !== null).map((x) => ({ f: x.f, k: parseKubeconfig(x.text) }));
  if (!configs.length) {
    b.miss('kube.context: no kubeconfig could be read');
    return;
  }
  const current = configs.find((x) => x.k.current)?.k.current ?? '';
  const helmCtx = segs.some((s) => s.program === 'helm') ? c.effective.get('HELM_KUBECONTEXT')?.value : undefined;
  const explicit = [...new Set(segs.flatMap((s) => flagValues(s.args, s.program === 'helm' ? ['--kube-context'] : ['--context'])))];
  const names = explicit.length ? explicit : helmCtx ? [helmCtx] : current ? [current] : [];
  if (!names.length) {
    b.miss('kube.context: no current context');
    return;
  }
  const namespaces = [...new Set(segs.flatMap((s) => flagValues(s.args, ['-n', '--namespace'])))];
  const contexts = names.slice(0, 8).map((name) => {
    const entry = configs.map((x) => x.k.contexts.get(name)).find(Boolean);
    if (!entry) b.miss(`kube.context: ${name} is not in the kubeconfig`);
    const server = entry ? configs.map((x) => x.k.clusters.get(entry.cluster)).find((s) => s !== undefined) ?? '' : '';
    return { context: name, cluster: entry?.cluster ?? '', server: stripCredentials(server), namespace: entry?.namespace || 'default' };
  });
  b.part('kube.context', { files: configs.map((x) => x.f), contexts: contexts.map(({ context, cluster, server }) => ({ context, cluster, server })) });
  const ns = namespaces.length ? namespaces : c.effective.get('HELM_NAMESPACE')?.value && segs.some((s) => s.program === 'helm') ? [c.effective.get('HELM_NAMESPACE')!.value] : contexts.map((x) => x.namespace);
  b.part('kube.namespace', [...new Set(ns)].sort());
  b.show('kube.context', contexts.map((x) => x.context).join(', '));
  b.show('kube.cluster', contexts.map((x) => x.cluster).filter(Boolean).join(', '));
  b.show('kube.server', contexts.map((x) => x.server).filter(Boolean).join(', '));
  b.show('kube.namespace', [...new Set(ns)].join(', '));
}

/** INI sections (`[profile x]`, `[default]`, `[core]`) to their keys; keys lower-cased. */
export function parseIni(text: string): Map<string, Record<string, string>> {
  const out = new Map<string, Record<string, string>>();
  let current: Record<string, string> | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const s = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (s) {
      const name = s[1]!.replace(/\s+/g, ' ');
      current = out.get(name) ?? {};
      out.set(name, current);
      continue;
    }
    const kv = /^([^=:\s][^=:]*?)\s*[=:]\s*(.*)$/.exec(line);
    if (kv && current) current[kv[1]!.toLowerCase()] = kv[2]!.replace(/\s+[#;].*$/, '').trim();
  }
  return out;
}

function awsParts(c: Ctx, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  const flagged = [...new Set(segs.flatMap((s) => flagValues(s.args, ['--profile', '--aws-profile'])))];
  const vault = segs.flatMap((s) => s.wrapped.filter((w) => w.name === 'aws-vault exec').map((w) => w.argv.slice(2).find((a) => !a.startsWith('-')) ?? '')).filter(Boolean);
  const profile = flagged[0] ?? vault[0] ?? c.effective.get('AWS_PROFILE')?.value ?? c.effective.get('AWS_DEFAULT_PROFILE')?.value ?? 'default';
  const configFile = resolvePath(c.cwd ?? undefined, c.effective.get('AWS_CONFIG_FILE')?.value ?? '~/.aws/config', c.home);
  const credsFile = resolvePath(c.cwd ?? undefined, c.effective.get('AWS_SHARED_CREDENTIALS_FILE')?.value ?? '~/.aws/credentials', c.home);
  const config = configFile ? parseIni(c.fs.readFile(configFile, MAX_CONFIG_FILE_BYTES) ?? '') : new Map<string, Record<string, string>>();
  const creds = credsFile ? parseIni(c.fs.readFile(credsFile, MAX_CONFIG_FILE_BYTES) ?? '') : new Map<string, Record<string, string>>();
  const section = (name: string) => config.get(name === 'default' ? 'default' : `profile ${name}`) ?? (name === 'default' ? config.get('profile default') : undefined);
  const cfg = section(profile);
  const cred = creds.get(profile);
  if (!cfg && !cred && !c.effective.has('AWS_ACCESS_KEY_ID')) b.miss(`aws.profile: ${profile} is not in the AWS config or credentials files`);
  const sourceName = cfg?.source_profile;
  const source = sourceName ? { config: section(sourceName) ?? null, credentials: creds.get(sourceName) ?? null } : null;
  const ssoSession = cfg?.sso_session ? config.get(`sso-session ${cfg.sso_session}`) ?? null : null;
  b.part('aws.profile', { profile, config: cfg ?? null, credentials: cred ?? null, source, ssoSession, otherProfiles: flagged.slice(1) });
  const roleArn = cfg?.role_arn ?? '';
  const account = /^arn:aws[a-z-]*:iam::(\d{12}):/.exec(roleArn)?.[1] ?? cfg?.sso_account_id ?? '';
  const role = /:role\/(.+)$/.exec(roleArn)?.[1] ?? cfg?.sso_role_name ?? '';
  b.show('aws.profile', profile);
  b.show('aws.account', account);
  b.show('aws.role', role);
  b.show('aws.region', c.effective.get('AWS_REGION')?.value ?? c.effective.get('AWS_DEFAULT_REGION')?.value ?? cfg?.region);
}

function gcloudParts(c: Ctx, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  // On Windows gcloud keeps its configuration in `<APPDATA>\gcloud` (the RoamingAppData known folder), not `~/.config`.
  const configEnv = c.effective.get('CLOUDSDK_CONFIG')?.value;
  const dir = configEnv !== undefined || !c.win ? resolvePath(c.cwd ?? undefined, configEnv ?? '~/.config/gcloud', c.home) : c.win.appData ? path.join(c.win.appData, 'gcloud') : undefined;
  if (!dir && c.win && configEnv === undefined) b.miss('gcloud.project: the RoamingAppData folder is not known, so the gcloud configuration cannot be read');
  const active = c.effective.get('CLOUDSDK_ACTIVE_CONFIG_NAME')?.value ?? (dir ? c.fs.readFile(path.join(dir, 'active_config'), 4_096)?.trim() : undefined) ?? 'default';
  const name = /^[A-Za-z0-9_-]{1,64}$/.test(active) ? active : 'default';
  const ini = dir ? parseIni(c.fs.readFile(path.join(dir, 'configurations', `config_${name}`), MAX_CONFIG_FILE_BYTES) ?? '') : new Map<string, Record<string, string>>();
  const flagged = [...new Set(segs.flatMap((s) => flagValues(s.args, ['--project'])))];
  const project = flagged[0] ?? c.effective.get('CLOUDSDK_CORE_PROJECT')?.value ?? ini.get('core')?.project ?? '';
  if (!project) b.miss('gcloud.project: no project in the command, the environment or the active configuration');
  b.part('gcloud.project', { config: name, project, flagged, core: ini.get('core') ?? null, compute: ini.get('compute') ?? null });
  b.show('gcloud.config', name);
  b.show('gcloud.project', project);
}

function terraformParts(c: Ctx, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  const seg = segs[0];
  const chdir = seg ? flagValues(seg.args, ['-chdir'])[0] : undefined;
  const dir = chdir ? resolvePath(c.cwd ?? undefined, chdir, c.home) ?? null : c.cwd;
  if (!dir) {
    b.miss('terraform.workspace: the working directory is not known');
    return;
  }
  const dataDir = resolvePath(dir, c.effective.get('TF_DATA_DIR')?.value ?? '.terraform', c.home) ?? path.join(dir, '.terraform');
  const workspace = c.effective.get('TF_WORKSPACE')?.value ?? c.fs.readFile(path.join(dataDir, 'environment'), 4_096)?.trim() ?? 'default';
  b.part('terraform.workspace', { dir, workspace });
  b.show('terraform.workspace', workspace);
  b.show('terraform.dir', c.root ? path.relative(c.root, dir) || '.' : dir);
  const backend = c.fs.readFile(path.join(dataDir, 'terraform.tfstate'), MAX_CONFIG_FILE_BYTES);
  const backendConfigs = seg ? flagValues(seg.args, ['-backend-config']).filter((v) => !v.includes('=')).map((f) => resolvePath(dir, f, c.home)).filter((f): f is string => Boolean(f)) : [];
  b.part('terraform.backend', { state: backend, configs: Object.fromEntries(backendConfigs.map((f) => [f, c.fs.readFile(f, MAX_CONFIG_FILE_BYTES)])) });
  const varFiles = seg ? flagValues(seg.args, ['-var-file', '--var-file']).map((f) => resolvePath(dir, f, c.home)).filter((f): f is string => Boolean(f)) : [];
  const auto = (c.fs.listDir(dir) ?? []).filter((n) => n === 'terraform.tfvars' || n === 'terraform.tfvars.json' || /\.auto\.tfvars(?:\.json)?$/.test(n)).sort().map((n) => path.join(dir, n));
  const vars: Record<string, string | null> = {};
  for (const f of [...varFiles, ...auto].slice(0, 32)) {
    vars[f] = c.fs.readFile(f, MAX_CONFIG_FILE_BYTES);
    if (vars[f] === null && varFiles.includes(f)) b.miss(`terraform.varFiles: ${path.basename(f)} could not be read`);
  }
  b.part('terraform.varFiles', vars);
  // `terraform apply <planfile>`: the plan file's plain SHA-256, which the approval card checks (1.7).
  if (seg && (seg.operands[0] === 'apply' || seg.subcommand === 'apply')) {
    const operands = seg.subcommand === 'apply' ? seg.operands : seg.operands.slice(1);
    const plan = operands.find((o) => !o.startsWith('-'));
    if (plan) {
      const p = resolvePath(dir, plan, c.home);
      const s = p ? c.fs.stat(p) : null;
      if (p && s?.kind === 'file') {
        const bytes = c.fs.readBytes(p, MAX_PLAN_FILE_BYTES);
        if (bytes) {
          b.plainPart(ECD_TERRAFORM_PLAN_PART, `sha256:${sha256Hex(bytes)}`);
          b.show(ECD_TERRAFORM_PLAN_PART, path.basename(p));
        } else b.miss(`${ECD_TERRAFORM_PLAN_PART}: ${path.basename(plan)} is over the size cap`);
      } else if (!s) b.miss(`${ECD_TERRAFORM_PLAN_PART}: ${path.basename(plan)} does not exist`);
    }
  }
}

function pulumiParts(c: Ctx, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  const project = findUp(c, 'Pulumi.yaml') ?? findUp(c, 'Pulumi.yml');
  const name = project ? stripQuotes(/^name:\s*(.+)$/m.exec(project.text)?.[1] ?? '') : '';
  const flagged = [...new Set(segs.flatMap((s) => flagValues(s.args, ['-s', '--stack'])))];
  let stack = flagged[0] ?? c.effective.get('PULUMI_STACK')?.value ?? '';
  if (!stack && name) {
    // The selected stack, from the workspace file Pulumi keeps per project (`<home>/workspaces/<project>-<hash>-workspace.json`).
    const home = resolvePath(c.cwd ?? undefined, c.effective.get('PULUMI_HOME')?.value ?? '~/.pulumi', c.home);
    const dir = home ? path.join(home, 'workspaces') : null;
    const files = dir ? (c.fs.listDir(dir) ?? []).filter((f) => f.startsWith(`${name}-`) && f.endsWith('-workspace.json')) : [];
    if (files.length === 1) {
      try {
        const s = (JSON.parse(c.fs.readFile(path.join(dir!, files[0]!), MAX_CONFIG_FILE_BYTES) ?? '{}') as { stack?: unknown }).stack;
        if (typeof s === 'string') stack = s;
      } catch { /* unreadable: unresolved below */ }
    }
  }
  if (!stack) b.miss('pulumi.stack: no stack in the command, PULUMI_STACK or a single workspace file');
  const stackConfig = project && stack && /^[A-Za-z0-9_./-]{1,128}$/.test(stack) ? c.fs.readFile(path.join(path.dirname(project.path), `Pulumi.${stack.split('/').pop()}.yaml`), MAX_CONFIG_FILE_BYTES) : null;
  b.part('pulumi.stack', { project: name, projectFile: project?.path ?? null, stack, stackConfig });
  b.show('pulumi.project', name);
  b.show('pulumi.stack', stack);
}

function dockerParts(c: Ctx, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  const flagged = [...new Set(segs.flatMap((s) => flagValues(s.args, ['--context', '-c'])))];
  const dir = resolvePath(c.cwd ?? undefined, c.effective.get('DOCKER_CONFIG')?.value ?? '~/.docker', c.home);
  let current = '';
  if (dir) {
    try { const j = JSON.parse(c.fs.readFile(path.join(dir, 'config.json'), MAX_CONFIG_FILE_BYTES) ?? '{}') as { currentContext?: unknown }; if (typeof j.currentContext === 'string') current = j.currentContext; } catch { /* not JSON */ }
  }
  const context = flagged[0] ?? c.effective.get('DOCKER_CONTEXT')?.value ?? (current || 'default');
  let host = '';
  if (context !== 'default' && dir) {
    // Docker keeps a context's endpoint at contexts/meta/<sha256 of the name>/meta.json.
    try {
      const meta = JSON.parse(c.fs.readFile(path.join(dir, 'contexts', 'meta', sha256Hex(context), 'meta.json'), MAX_CONFIG_FILE_BYTES) ?? 'null') as { Endpoints?: { docker?: { Host?: unknown } } } | null;
      if (typeof meta?.Endpoints?.docker?.Host === 'string') host = meta.Endpoints.docker.Host;
      else b.miss(`docker.context: ${context} has no endpoint in the Docker config`);
    } catch {
      b.miss(`docker.context: ${context} could not be read`);
    }
  }
  b.part('docker.context', { context, host: stripCredentials(host) });
  b.show('docker.context', context);
  b.show('docker.host', host ? stripCredentials(host) : undefined);
}

function paasPart(c: Ctx, tool: string, segs: readonly NormalisedSegment[]): void {
  const { b } = c;
  const name = `paas.${tool}`;
  const flag = (names: string[]) => segs.flatMap((s) => flagValues(s.args, names))[0];
  const json = (rel: string): Record<string, unknown> | null => {
    const f = findUp(c, rel);
    if (!f) return null;
    try { const j = JSON.parse(f.text) as unknown; return j && typeof j === 'object' && !Array.isArray(j) ? (j as Record<string, unknown>) : null; } catch { return null; }
  };
  let link: Record<string, unknown> | null = null;
  let shown = '';
  switch (tool) {
    case 'vercel': {
      const j = json('.vercel/project.json');
      link = j ? { projectId: j.projectId ?? null, orgId: j.orgId ?? null } : null;
      shown = typeof j?.projectId === 'string' ? j.projectId : '';
      break;
    }
    case 'netlify': {
      const site = flag(['--site']) ?? c.effective.get('NETLIFY_SITE_ID')?.value ?? json('.netlify/state.json')?.siteId;
      link = site ? { siteId: site } : null;
      shown = typeof site === 'string' ? site : '';
      break;
    }
    case 'fly': {
      const config = flag(['-c', '--config']);
      const toml = config ? c.fs.readFile(resolvePath(c.cwd ?? undefined, config, c.home) ?? '', MAX_CONFIG_FILE_BYTES) : findUp(c, 'fly.toml')?.text ?? null;
      const app = flag(['-a', '--app']) ?? c.effective.get('FLY_APP')?.value ?? (toml ? stripQuotes(/^app\s*=\s*(.+)$/m.exec(toml)?.[1] ?? '') : '');
      link = app ? { app } : null;
      shown = app;
      break;
    }
    case 'firebase': {
      const projects = json('.firebaserc')?.projects as Record<string, unknown> | undefined;
      const active = c.home ? (() => { try { return (JSON.parse(c.fs.readFile(path.join(c.home!, '.config', 'configstore', 'firebase-tools.json'), MAX_CONFIG_FILE_BYTES) ?? '{}') as { activeProjects?: Record<string, unknown> }).activeProjects ?? {}; } catch { return {}; } })() : {};
      const project = flag(['-P', '--project']) ?? (c.cwd ? (active as Record<string, unknown>)[c.cwd] : undefined) ?? (c.root ? (active as Record<string, unknown>)[c.root] : undefined) ?? projects?.default;
      link = typeof project === 'string' ? { project } : null;
      shown = typeof project === 'string' ? project : '';
      break;
    }
    case 'supabase': {
      const ref = flag(['--project-ref']) ?? findUp(c, 'supabase/.temp/project-ref', 4_096)?.text.trim();
      link = ref ? { projectRef: ref } : null;
      shown = ref ?? '';
      break;
    }
    case 'railway': {
      // The Railway CLI keeps the link per directory in ~/.railway/config.json (`projects`); only that entry is read, never the user's token.
      let entry: Record<string, unknown> | null = null;
      try {
        const projects = (JSON.parse((c.home ? c.fs.readFile(path.join(c.home, '.railway', 'config.json'), MAX_CONFIG_FILE_BYTES) : null) ?? '{}') as { projects?: Record<string, Record<string, unknown>> }).projects ?? {};
        for (let dir = c.cwd, k = 0; dir && k < 32 && !entry; k++) {
          entry = projects[dir] ?? null;
          const parent = path.dirname(dir);
          if (parent === dir) break;
          dir = parent;
        }
      } catch { /* not JSON */ }
      const env = flag(['-e', '--environment']);
      link = entry ? { project: entry.project ?? null, environment: env ?? entry.environment ?? null, service: entry.service ?? null } : env ? { environment: env } : null;
      shown = typeof entry?.name === 'string' ? entry.name : typeof entry?.project === 'string' ? entry.project : '';
      break;
    }
    case 'heroku': {
      const app = flag(['-a', '--app']) ?? c.effective.get('HEROKU_APP')?.value ?? '';
      link = app ? { app } : null;
      shown = app;
      break;
    }
    default:
      return;
  }
  if (!link) b.miss(`${name}: no project link found`);
  b.part(name, link);
  b.show(name, shown);
}

// ---------------------------------------------------------------------------
// File tools
// ---------------------------------------------------------------------------

function fileParts(c: Ctx, event: HookEventV2): void {
  const { targets, unreadable } = fileToolTargets({ family: event.family, toolName: event.toolName, args: event.args ?? {}, rawInput: event.rawInput });
  for (const u of unreadable.slice(0, 8)) c.b.miss(`file.target: ${u}`);
  const out: unknown[] = [];
  for (const t of targets.slice(0, 32)) {
    const abs = resolvePath(c.cwd ?? undefined, t.path, c.home);
    if (!abs) {
      c.b.miss(`file.target: ${t.path}: its directory is not known`);
      out.push({ path: t.path, unresolved: true });
      continue;
    }
    // The real path, not the file's identity: a write changes its size and inode, a symlink swap changes where it lands.
    const real = c.fs.realpath(abs) ?? (() => { const d = c.fs.realpath(path.dirname(abs)); return d ? path.join(d, path.basename(abs)) : null; })();
    out.push({ path: t.path, real });
    if (!real) c.b.miss(`file.target: ${t.path}: its directory does not exist`);
  }
  if (targets.length > 32) c.b.miss('file.target: more than 32 targets');
  c.b.part('file.target', out);
}

// ---------------------------------------------------------------------------
// Git
// ---------------------------------------------------------------------------

/** A git config file: `section.subsection.key` (section and key lower-cased) to every value, in order. */
export function parseGitConfig(text: string, into: Map<string, string[]> = new Map()): Map<string, string[]> {
  let section = '';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const s = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]/.exec(line);
    if (s) {
      const dotted = s[1]!.split('.');
      const name = dotted[0]!.toLowerCase();
      const sub = s[2] !== undefined ? s[2].replace(/\\(.)/g, '$1') : dotted.length > 1 ? dotted.slice(1).join('.').toLowerCase() : '';
      section = sub ? `${name}.${sub}` : name;
      continue;
    }
    const kv = /^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$/.exec(line);
    if (!kv || !section) continue;
    let value = '';
    let quoted = false;
    const v = kv[2] ?? 'true';
    for (let i = 0; i < v.length; i++) {
      const ch = v[i]!;
      if (ch === '\\' && i + 1 < v.length) { const n = v[++i]!; value += n === 'n' ? '\n' : n === 't' ? '\t' : n; continue; }
      if (ch === '"') { quoted = !quoted; continue; }
      if (!quoted && (ch === '#' || ch === ';')) break;
      value += ch;
    }
    const key = `${section}.${kv[1]!.toLowerCase()}`;
    const list = into.get(key) ?? [];
    if (list.length < 64) list.push(value.trim());
    into.set(key, list);
  }
  return into;
}

/** The URL after `url.<base>.insteadOf` (and, for a push, `pushInsteadOf`) rewrites: the longest prefix wins. */
function rewriteUrl(config: Map<string, string[]>, url: string, push: boolean): string {
  let best: { prefix: string; base: string } | null = null;
  for (const [key, values] of config) {
    const m = /^url\.(.+)\.(insteadof|pushinsteadof)$/.exec(key);
    if (!m || (m[2] === 'pushinsteadof' && !push)) continue;
    for (const prefix of values) if (prefix && url.startsWith(prefix) && (!best || prefix.length > best.prefix.length)) best = { prefix, base: m[1]! };
  }
  return best ? best.base + url.slice(best.prefix.length) : url;
}

function readRef(c: Ctx, gitDir: string, common: string, ref: string): string | null {
  if (!/^[A-Za-z0-9/._-]{1,255}$/.test(ref) || ref.includes('..')) return null;
  for (const dir of [gitDir, common]) {
    const loose = c.fs.readFile(path.join(dir, ref), 4_096);
    const sha = loose ? /^([0-9a-f]{40}|[0-9a-f]{64})\s*$/.exec(loose)?.[1] : undefined;
    if (sha) return sha;
  }
  const packed = c.fs.readFile(path.join(common, 'packed-refs'), MAX_LOCKFILE_BYTES);
  if (packed) {
    const m = new RegExp(`^([0-9a-f]{40}|[0-9a-f]{64}) ${escapeRe(ref)}$`, 'm').exec(packed);
    if (m) return m[1]!;
  }
  return null;
}

function gitParts(c: Ctx): void {
  const { b } = c;
  const gitDir = c.gitDir;
  if (!gitDir) return;
  const commonRel = c.fs.readFile(path.join(gitDir, 'commondir'), 4_096)?.trim();
  const common = commonRel ? path.resolve(gitDir, commonRel) : gitDir;
  const head = c.fs.readFile(path.join(gitDir, 'HEAD'), 4_096);
  if (head === null) {
    b.miss('git.head: HEAD could not be read');
    return;
  }
  const ref = /^ref:\s*(\S+)\s*$/m.exec(head)?.[1] ?? null;
  const sha = ref ? readRef(c, gitDir, common, ref) : /^([0-9a-f]{40}|[0-9a-f]{64})\s*$/.exec(head)?.[1] ?? null;
  const branch = ref?.startsWith('refs/heads/') ? ref.slice('refs/heads/'.length) : '';
  b.part('git.head', { sha, unborn: Boolean(ref && !sha) });
  b.part('git.branch', { ref: ref ?? '', detached: !ref });
  b.show('git.branch', branch || (ref ? ref : 'detached HEAD'));
  b.show('git.head', sha ? sha.slice(0, 12) : ref ? 'no commits yet' : undefined);
  const config = new Map<string, string[]>();
  if (c.home) for (const f of [path.join(c.home, '.gitconfig'), path.join(c.home, '.config', 'git', 'config')]) parseGitConfig(c.fs.readFile(f, MAX_CONFIG_FILE_BYTES) ?? '', config);
  parseGitConfig(c.fs.readFile(path.join(common, 'config'), MAX_CONFIG_FILE_BYTES) ?? '', config);
  parseGitConfig(c.fs.readFile(path.join(gitDir, 'config.worktree'), MAX_CONFIG_FILE_BYTES) ?? '', config);
  const last = (key: string): string | undefined => config.get(key)?.at(-1);
  const upstream = branch ? { remote: last(`branch.${branch}.remote`) ?? '', merge: last(`branch.${branch}.merge`) ?? '' } : { remote: '', merge: '' };
  b.part('git.upstream', upstream);
  if (upstream.remote) b.show('git.upstream', `${upstream.remote}/${upstream.merge.replace(/^refs\/heads\//, '')}`);
  const pushRemote = (branch ? last(`branch.${branch}.pushremote`) : undefined) ?? last('remote.pushdefault') ?? (upstream.remote || 'origin');
  const pushUrls = config.get(`remote.${pushRemote}.pushurl`);
  const urls = (pushUrls?.length ? pushUrls : config.get(`remote.${pushRemote}.url`) ?? []).map((u) => stripCredentials(pushUrls?.length ? u : rewriteUrl(config, u, true)));
  b.part('git.push', { remote: pushRemote, urls, refspecs: config.get(`remote.${pushRemote}.push`) ?? [], pushDefault: last('push.default') ?? '' });
  b.show('git.pushRemote', pushRemote);
  b.show('git.pushUrl', urls[0]);
}

// ---------------------------------------------------------------------------
// The hook's glue
// ---------------------------------------------------------------------------

/**
 * Risk-free names of what could not be resolved that pick a target (an unresolvable target is production), and a Windows program whose shell is not known or whose package-manager shim could not be read: both go
 * under "unresolved", which 2.1 treats as production.
 */
const TARGET_AREAS = /^(?:(?:kube|aws|gcloud|terraform|pulumi|paas|docker|env)\.|program\.(?:shell|shim)$)/;

/**
 * The digest's unresolved targets as a production verdict (the rule that a target which cannot be resolved counts as
 * production), merged into the local verdicts the body carries. Local verdicts only add, so this never lowers anything.
 */
export function withExecutionContext(body: Record<string, unknown>, ecd: ExecutionContextDigest | null): Record<string, unknown> {
  const out: Record<string, unknown> = { ...body };
  delete out.ecd;
  if (!ecd) return out;
  out.ecd = ecd;
  const sources = ecd.unresolved.map((u) => /^([a-z]+\.[A-Za-z0-9_.-]+):/.exec(u)?.[1]).filter((s): s is string => Boolean(s && TARGET_AREAS.test(s))).map((s) => `ecd:${s}`.slice(0, 128));
  if (!sources.length) return out;
  const verdicts = (out.swayantra_local_verdicts && typeof out.swayantra_local_verdicts === 'object' ? { ...(out.swayantra_local_verdicts as HookLocalVerdicts) } : { riskIds: [] }) as HookLocalVerdicts;
  const prior = verdicts.envSignals;
  verdicts.envSignals = { production: true, sources: [...new Set([...(prior?.sources ?? []), ...sources])].slice(0, 32) };
  out.swayantra_local_verdicts = verdicts;
  return out;
}

/** A key for one invocation, when the fingerprint key cannot be read or written: every digest then differs, so nothing matches more. */
export function ephemeralKey(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

let processKey: Uint8Array | null = null;
/** The ephemeral key, one per hook process, so the approved re-POST of this invocation still matches its first POST. */
export function processEphemeralKey(): Uint8Array {
  processKey ??= ephemeralKey();
  return processKey;
}

export interface HookEcdOptions {
  /** `~/.swayantra` (the config's `stateDir`); the fingerprint key lives in its `keys` directory. Null: no key can be kept. */
  stateDir: string | null;
  agentId: string;
  /** The OS account's home (the state directory's parent), never `$HOME`. */
  home: string | null;
  /** The environment the hook process saw. */
  env: Env;
  /** The account's uid, for the key file's owner check. */
  uid?: number;
  /** Windows: the platform's state-file primitives for the fingerprint key. */
  files?: PrivateFiles;
  fs?: EcdFs;
  localFs?: LocalFs;
}

/**
 * The digest the hook sends for one event (pre and post events of the
 * families that carry one): the fingerprint key (created on first use),
 * the workspace root and git directory (`findWorkspaceRoot`), then
 * `computeEcd1`. A key that cannot be read or written is replaced by one
 * kept only for this process, and `unresolved` says so. Never throws.
 */
export function executionContextFor(event: HookEventV2, opts: HookEcdOptions): ExecutionContextDigest | null {
  if (!ECD_FAMILIES.has(event.family) || (event.phase !== 'pre' && event.phase !== 'post' && !isPairedPermissionRequest(event))) return null;
  const unresolved: string[] = [];
  let key: Uint8Array;
  const fp = opts.stateDir ? ensureFingerprintKey(opts.stateDir, opts.agentId, { ...(opts.uid !== undefined ? { uid: opts.uid } : {}), ...(opts.files ? { files: opts.files } : {}) }) : ({ ok: false, reason: 'no state directory' } as const);
  if (fp.ok) key = fp.key;
  else {
    key = processEphemeralKey();
    unresolved.push(`fingerprint key: ${fp.reason}; this digest used a key kept only by this hook process`);
  }
  let found: { root: string; gitDir: string | null } | null = null;
  try { found = findWorkspaceRoot(opts.localFs ?? nodeLocalFs(), event.cwd); } catch { found = null; }
  return computeEcd1(event, opts.env, opts.fs ?? nodeEcdFs(), { key, home: opts.home, workspaceRoot: found?.root ?? null, gitDir: found?.gitDir ?? null, unresolved });
}
