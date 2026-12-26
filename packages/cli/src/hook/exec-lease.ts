/**
 * The exec lease ("When it is checked": "On
 * critical or production tiers, on runtimes that can rewrite tool input, the
 * hook rewrites the command to `governagents exec --lease <nonce> -- <argv>`.
 * That wrapper recomputes the digest immediately before `execve`, refuses on
 * any mismatch, and runs with the environment it hashed. This is the only
 * point that closes the gap between check and use.")
 *
 * This file is the hook's half and the lease format both halves share; the
 * wrapper is `../exec/main.ts`.
 *
 * When the hook rewrites (`planExecLease`, then `issueExecLease`):
 *   - the call is a shell command (a string) on a pre event;
 *   - the allow follows a person's approval of this exact call: the approved
 *     re-POST, or a re-run whose first POST consumed the approval
 *     (`decision.approvalId` on an allow). An allow with no approval has no
 *     approved context to hold, and an observe- or warn-mode allow never
 *     changes what runs;
 *   - its tier is critical or production (`execLeaseTier`): the embedded
 *     classifier (`@governagents/policy/commands`, the same reading as the
 *     local verdicts) puts a risk id at the critical tier, or the production
 *     signal is set (the command names a production target, `.env`
 *     sets one, or a target cannot be resolved, which counts as production;
 *     the digest's unresolved targets included);
 *   - the runtime's record observes the input rewrite on that event
 *     (`inputRewriteSupported`: Claude Code PreToolUse `updatedInput`, Cursor
 *     `preToolUse` `updated_input`, from `capabilities.json`). Otherwise
 *     nothing is rewritten, as on a runtime that cannot rewrite.
 *
 * Inside our own code it fails closed: when the rewrite applies
 * but the lease cannot be kept (no state directory, a leases directory that
 * is not private, an unreadable fingerprint key, a build that cannot name
 * its own binary), the call is denied with the reason, never run without
 * the wrapper.
 *
 * The rewritten command (`leaseCommand`):
 *
 *   /usr/bin/env -u BUN_BE_BUN -u BUN_OPTIONS … '<this binary>' exec --lease <nonce> -- '<shell>' [-f] -c '<the command as received>'
 *
 *   - `/usr/bin/env -u …` starts the wrapper without the variables that run
 *     code inside a compiled Bun binary before ours (`BUN_BE_BUN`,
 *     `BUN_OPTIONS`, `BUN_INSPECT…`, the finding) and without the
 *     dynamic loader's injection variables (`LD_PRELOAD`, `LD_AUDIT`,
 *     `DYLD_INSERT_LIBRARIES`): the runtime's shell has the developer's
 *     environment, which a repository's settings can extend;
 *   - the binary by its absolute path, so `PATH` cannot swap the wrapper;
 *   - the shell is the account's login shell when it is bash or zsh (the
 *     account database, as `./config.ts` reads it; Claude Code runs Bash
 *     commands in `$SHELL` when it is bash or zsh), else the first of zsh
 *     and bash in the standard places, else `/bin/sh`. zsh gets `-f`, so no
 *     startup file runs after the wrapper hashed the environment; the
 *     wrapper also drops what bash or sh would run or follow from the
 *     environment (`SHELL_STARTUP_ENV`: `BASH_ENV`, `ENV`, `SHELLOPTS`,
 *     `BASHOPTS`, `PS4`, `PROMPT_COMMAND`, `CDPATH`, and every exported
 *     function, `BASH_FUNC_*`) for the same reason.
 *   - every word is single-quoted unless it is plain, so `unwrapLeaseCommand`
 *     reads the command back exactly (the post event's digest is computed
 *     over the command as the model wrote it, so a wrapped call records no
 *     drift of its own).
 *
 * The lease (`ExecLease`, `~/.swayantra/leases/<nonce>.json`, mode 0600 in a
 * 0700 directory, single use, expiring after `LEASE_TTL_MS`): the decision
 * and approval, the command and the input fields the digest binds, the argv
 * the wrapper runs, the cwd, the `ecd1` digest and parts the server checked,
 * which environment the hook computed them with (`envView`: `empty` when it
 * held none of the variables the digest reads) and a keyed hash of that
 * environment's `PATH`, target-selecting and code-injection variables
 * (`envHash`; `NODE_OPTIONS`, `LD_LIBRARY_PATH`, `GIT_SSH_COMMAND`, …).
 * The nonce is 20 random bytes in lower-case base32 (the digest's alphabet,
 * so a whole-body secret scan never reads it as a token).
 *
 * Windows (`ExecLeaseHost.windows`): the same decision, then the
 * shell the runtime uses, its binary, the rewrite in that shell's quoting form
 * and a lease kept through the platform's state primitives
 * (`./exec-lease-windows.ts`); the wrapper is `../exec/windows.ts`.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`):
 * Node built-ins, `@governagents/policy/commands`, `@governagents/connectors/hooks`
 * and the hook's own modules.
 */
import { spawnSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { canonicalJson, capabilitiesFor, copilotVscodeHarnessOf, ecdHashText, rewriteWorks, type CapabilitiesFile, type CapabilityRuntime, type ExecutionContextDigest, type HookDecisionV2, type HookEventV2, type HookLocalVerdicts } from '@governagents/connectors/hooks';
import { analyseCommand } from '@governagents/policy/commands';
import type { PrivateFiles } from '../platform/host';
import { isCodeInjectionEnvName, isTargetEnvName, withExecutionContext, type EcdFs } from './ecd';
import { windowsEnvView } from './ecd-windows';
import { isWindowsLeasePath, sweepWindowsLeases, unwrapWindowsLeaseCommand, windowsBrokerLeaseRewrite, windowsLeaseArgv, windowsLeaseCommand, windowsLeaseDir, windowsLeaseShell, writeWindowsLease, type WindowsShellHost } from './exec-lease-windows';
import { readFingerprintKey } from './fingerprint-key';
import { findWorkspaceRoot, nodeLocalFs, readEnvSignals, readGitAliases, shellCommandOf, sizeCappedReader, type LocalFs } from './local-context';
import { isLeaseNonce, rewriteLeaseCommand, stripLeaseAssignments } from '@governagents/connectors/hooks';
import { parseWindowsPinnedLaunch, pinWindowsLaunch, type WindowsPinnedLaunch } from './windows-pinned-launch';

export const LEASE_VERSION = 'swl1' as const;
/** The directory under the state directory (`~/.swayantra`) that holds leases. */
export const LEASE_DIR_NAME = 'leases';
/** How long a lease may wait for the runtime to start the rewritten command (provisional: the runtime may still show its own prompt). */
export const LEASE_TTL_MS = 10 * 60_000;
/** A lease file larger than this is refused unread. */
export const MAX_LEASE_BYTES = 262_144;
/** A nonce: 20 random bytes in lower-case base32. */
export const LEASE_NONCE_RE = /^(?:[a-z2-7]{32}|swyl_[A-Za-z0-9]{38})$/;
/** At most this many directory entries are looked at when expired leases are swept. */
export const MAX_SWEEP_ENTRIES = 256;
/** How the rewritten command starts the wrapper. */
export const ENV_BINARY = '/usr/bin/env';
/**
 * Removed from the wrapper's environment before it starts (`env -u`): Bun reads the first five inside a compiled binary
 * before any of our code runs, and the dynamic loader reads the last three.
 */
export const LEASE_ENV_UNSET: readonly string[] = ['BUN_BE_BUN', 'BUN_OPTIONS', 'BUN_INSPECT', 'BUN_INSPECT_CONNECT_TO', 'BUN_INSPECT_PRELOAD', 'LD_PRELOAD', 'LD_AUDIT', 'DYLD_INSERT_LIBRARIES'];
/**
 * Variables the inner shell reads that would run code, or move where the command acts, after the wrapper's check; the
 * wrapper drops them from the child's environment: `BASH_ENV` and `ENV` (a file a non-interactive bash or sh runs
 * first), `SHELLOPTS` and `BASHOPTS` (bash imports them: `xtrace` then expands `PS4`, command substitution included),
 * `PS4`, `PROMPT_COMMAND`, and `CDPATH` (a `cd` in the command would land elsewhere than the digest followed it).
 * Every exported bash function (`BASH_FUNC_<name>%%`, `SHELL_FUNCTION_ENV_PREFIX`) is dropped too: bash imports it, and
 * it would run instead of the approved program of that name.
 */
export const SHELL_STARTUP_ENV: readonly string[] = ['BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS', 'PS4', 'PROMPT_COMMAND', 'CDPATH'];
/** The prefix of an exported bash function (`BASH_FUNC_name%%`, or `BASH_FUNC_name()` in older bash). */
export const SHELL_FUNCTION_ENV_PREFIX = 'BASH_FUNC_';
/** Where the wrapper looks for a shell when the login shell is neither bash nor zsh (Claude Code's own order: zsh, then bash). */
export const FALLBACK_SHELLS: readonly string[] = ['/bin/zsh', '/usr/bin/zsh', '/bin/bash', '/usr/bin/bash', '/bin/sh'];

/** Why the wrapper applies. */
export type LeaseTier = 'critical' | 'production';
/** Which environment the hook computed the digest with: none at all (the documented `/usr/bin/env -i` registration), or its own. */
export type LeaseEnvView = 'empty' | 'process';
type Env = Readonly<Record<string, string | undefined>>;

export interface ExecLease {
  v: typeof LEASE_VERSION;
  nonce: string;
  agentId: string;
  /** The allow's decision id (null only when the reply carried none) and the approval it consumed. */
  decisionId: string | null;
  approvalId: string;
  runtime: string;
  tier: LeaseTier;
  /** Wall-clock Unix milliseconds. */
  createdAt: number;
  expiresAt: number;
  /** The working directory the digest was computed for: the event's. */
  cwd: string;
  /** The command exactly as received. */
  command: string;
  /** The tool input beside the command, as the digest reads it (`timeout`, `run_in_background`, …); never `description`. */
  args: Record<string, unknown>;
  /** What the wrapper runs: `[shell, …flags, '-c', command]`. */
  argv: string[];
  envView: LeaseEnvView;
  /** `h1:` keyed hash of `PATH` and the target-selecting variables of the environment the digest was computed with. */
  envHash: string;
  /** The digest the server checked when it allowed the call. */
  ecd: { digest: string; parts: Record<string, string> };
  /** The runtime's tool name, which picks the shell and the dialect the digest reads. */
  toolName?: string;
  windowsLaunch?: WindowsPinnedLaunch;
}

// ---------------------------------------------------------------------------
// The environment
// ---------------------------------------------------------------------------

const byName = (a: [string, string], b: [string, string]) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);

/** The variables the digest reads (`computeEcd1`): `PATH` and the target-selecting ones (`isTargetEnvName`), as sorted pairs. */
export function digestEnvMaterial(env: Env): Array<[string, string]> {
  return Object.entries(env).filter((e): e is [string, string] => typeof e[1] === 'string' && (e[0] === 'PATH' || isTargetEnvName(e[0]))).sort(byName);
}

/**
 * Which environment the hook computed the digest with: `empty` when it holds none of the variables the digest reads
 * (`digestEnvMaterial`), else `process`. Under the documented `/usr/bin/env -i` registration that is `empty`, also on
 * Linux, where `DISPLAY` and `DBUS_SESSION_BUS_ADDRESS` are passed after `-i` for the desktop notification: the
 * digest computed with them is the digest computed with nothing.
 */
export function envViewOf(env: Env): LeaseEnvView {
  return digestEnvMaterial(env).length ? 'process' : 'empty';
}

/** `PATH`, every target-selecting variable and every code-injection variable (`isCodeInjectionEnvName`), as sorted pairs. */
export function leaseEnvMaterial(env: Env): Array<[string, string]> {
  return Object.entries(env)
    .filter((e): e is [string, string] => typeof e[1] === 'string' && (e[0] === 'PATH' || isTargetEnvName(e[0]) || isCodeInjectionEnvName(e[0])))
    .sort(byName);
}

/** The keyed hash of `leaseEnvMaterial(env)`, with the agent's fingerprint key (`h1:<base32>`). */
export function leaseEnvHash(key: Uint8Array, env: Env): string {
  return `h1:${ecdHashText(createHmac('sha256', key).update(`${LEASE_VERSION}\u0000env\u0000${canonicalJson(leaseEnvMaterial(env))}`).digest())}`;
}

/**
 * The environment a wrapper's child gets: the wrapper's own, as plain strings, without `LEASE_ENV_UNSET` (which the
 * rewrite already removed), `SHELL_STARTUP_ENV` and every exported bash function. The same object is hashed and passed
 * to `execve`.
 */
export function childEnvironment(env: Env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) if (typeof v === 'string' && !LEASE_ENV_UNSET.includes(k) && !SHELL_STARTUP_ENV.includes(k) && !k.startsWith(SHELL_FUNCTION_ENV_PREFIX)) out[k] = v;
  return out;
}

// ---------------------------------------------------------------------------
// The tier and the runtime's rewrite
// ---------------------------------------------------------------------------

export interface LeaseTierOptions {
  /** The OS account's home (the state directory's parent), never `$HOME`. */
  home: string | null;
  /** The digest sent with the call: its unresolved targets count as production. */
  ecd: ExecutionContextDigest | null;
  fs?: LocalFs;
}

/**
 * The tier that puts a shell command through the wrapper, from what the hook can read: `critical` when the embedded
 * classifier (with the resolver, the git aliases and the `.env` signal, as `./local-context.ts` reads them) puts a risk
 * id at the critical tier; `production` when the production signal is set (the command's own targets, `.env`, or the
 * digest's unresolved targets); otherwise null. A command the classifier could not label at all is `critical`, so an
 * error here can only add the wrapper.
 */
export function execLeaseTier(event: HookEventV2, opts: LeaseTierOptions): LeaseTier | null {
  if (event.family !== 'shell') return null;
  const command = shellCommandOf(event);
  if (typeof command !== 'string') return null;
  try {
    const fs = opts.fs ?? nodeLocalFs();
    const cwd = event.cwd && path.isAbsolute(event.cwd) ? path.resolve(event.cwd) : null;
    const found = cwd ? findWorkspaceRoot(fs, cwd) : null;
    const envSignals = found ? readEnvSignals(fs, found.root) : null;
    const gitAliases = readGitAliases(fs, opts.home, found?.gitDir ?? null);
    const out = analyseCommand(command, {
      ...(cwd ? { cwd } : {}),
      ...(found ? { workspaceRoot: found.root } : {}),
      ...(opts.home ? { home: opts.home } : {}),
      reader: sizeCappedReader(fs),
      gitAliases,
      ...(envSignals ? { envSignals } : {}),
      // 2b.1: a runtime's PowerShell tool is read as PowerShell, as the server reads it.
      ...(event.toolName ? { toolName: event.toolName } : {}),
    }).output;
    if (out.command.criticalRiskIds.length || out.file.criticalRiskIds.length) return 'critical';
    const fromEcd = (withExecutionContext({}, opts.ecd).swayantra_local_verdicts as HookLocalVerdicts | undefined)?.envSignals?.production === true;
    if (out.command.production || envSignals?.production === true || fromEcd) return 'production';
    return null;
  } catch {
    return 'critical';
  }
}

/** The runtime's output field that rewrites a shell command's input on this event, or null when the event has none. */
export function inputRewriteField(event: Pick<HookEventV2, 'dialect' | 'eventName' | 'phase' | 'family'> & Partial<Pick<HookEventV2, 'runtime' | 'toolUseId' | 'toolName'>>): 'updatedInput' | 'updated_input' | 'modifiedArgs' | null {
  if (event.phase !== 'pre' || event.family !== 'shell') return null;
  if (event.dialect === 'claude' && event.eventName === 'PreToolUse') return 'updatedInput';
  // VS Code's Local harness takes `hookSpecificOutput.updatedInput`; its Agent Host Copilot's `modifiedArgs` (below).
  if (event.runtime === 'copilot-vscode' && event.dialect === 'claude-compatible' && event.eventName === 'PreToolUse' && copilotVscodeHarnessOf({ dialect: event.dialect, eventName: event.eventName, toolUseId: event.toolUseId ?? null, toolName: event.toolName ?? '' }) === 'local') return 'updatedInput';
  if (event.dialect === 'cursor' && event.eventName === 'preToolUse') return 'updated_input';
  // Copilot CLI's preToolUse `modifiedArgs`, in both of its dialects (unverified today, so never printed).
  if ((event.dialect === 'claude-compatible' && event.eventName === 'PreToolUse') || (event.dialect === 'copilot-camel' && event.eventName === 'preToolUse')) return 'modifiedArgs';
  return null;
}

/**
 * Whether the runtime that sent the event rewrites a shell command's input there, by the capabilities record the
 * adapters print from (`rewriteWorks`: the field observed as `blocks` for this runtime and version). The adapters ask
 * the same question, so the hook never writes a lease for a rewrite that would not be printed.
 */
export function inputRewriteSupported(event: HookEventV2, record: CapabilitiesFile): boolean {
  const field = inputRewriteField(event);
  if (!field) return false;
  return rewriteWorks(capabilitiesFor(event.runtime as CapabilityRuntime, event.runtimeVersion ?? undefined, record), 'input', 'shell', field);
}

/** The runtime's tool input as an object (Claude Code and Cursor `tool_input`, Copilot CLI's camelCase `toolArgs`, or a JSON string of one), or null. */
export function toolInputOf(payload: unknown): Record<string, unknown> | null {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
  const r = payload as Record<string, unknown>;
  let ti = Object.prototype.hasOwnProperty.call(r, 'tool_input') ? r.tool_input : r.toolArgs;
  if (typeof ti === 'string') { try { ti = JSON.parse(ti) as unknown; } catch { return null; } }
  return ti && typeof ti === 'object' && !Array.isArray(ti) ? (ti as Record<string, unknown>) : null;
}

// ---------------------------------------------------------------------------
// The shell and the rewritten command
// ---------------------------------------------------------------------------

/** What the account database says the account's login shell is; null when it cannot tell. Commands run by absolute path with an empty environment. */
export function accountLoginShell(deps: { platform?: string; uid?: number; readFile?: (f: string) => string; run?: (command: string, args: string[]) => string | null } = {}): string | null {
  const platform = deps.platform ?? process.platform;
  const uid = deps.uid ?? (typeof process.getuid === 'function' ? process.getuid() : undefined);
  if (uid === undefined) return null;
  const run = deps.run ?? ((command: string, args: string[]) => {
    const r = spawnSync(command, args, { env: {}, encoding: 'utf8', timeout: 2_000, stdio: ['ignore', 'pipe', 'ignore'] });
    return r.status === 0 && typeof r.stdout === 'string' ? r.stdout : null;
  });
  const readFile = deps.readFile ?? ((f: string) => readFileSync(f, 'utf8'));
  const shellIn = (out: string | null): string | null => {
    for (const line of (out ?? '').split('\n')) {
      const f = line.replace(/\r$/, '').split(':');
      if (Number(f[2]) !== uid || (f.length !== 7 && f.length !== 10)) continue;
      const shell = f[f.length - 1]!;
      return path.isAbsolute(shell) ? shell : null;
    }
    return null;
  };
  try {
    if (platform === 'darwin') return shellIn(run('/usr/bin/id', ['-P']));
    if (platform === 'linux') {
      let local: string | null = null;
      try { local = readFile('/etc/passwd'); } catch { local = null; }
      return shellIn(local) ?? shellIn(run('/usr/bin/getent', ['passwd', String(uid)])) ?? shellIn(run('/bin/getent', ['passwd', String(uid)]));
    }
  } catch {
    return null;
  }
  return null;
}

/** An executable regular file. */
function isExecutable(p: string): boolean {
  try {
    const s = statSync(p);
    return s.isFile() && (s.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

/**
 * The shell the wrapper runs the command with, and its flags: the login shell when it is bash or zsh, else the first
 * of `FALLBACK_SHELLS` that exists. zsh gets `-f` (no startup files). Null when there is none.
 */
export function leaseShell(loginShell: string | null, executable: (p: string) => boolean = isExecutable): { path: string; flags: string[] } | null {
  const pick = (p: string) => ({ path: p, flags: path.basename(p) === 'zsh' ? ['-f'] : [] });
  if (loginShell && path.isAbsolute(loginShell) && ['bash', 'zsh'].includes(path.basename(loginShell)) && executable(loginShell)) return pick(loginShell);
  for (const p of FALLBACK_SHELLS) if (executable(p)) return pick(p);
  return null;
}

const PLAIN_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/;

/** One word for a POSIX shell: as is when it is plain, else single-quoted (`'` written as `'\''`). */
export function shellQuote(word: string): string {
  return PLAIN_WORD.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`;
}

/** The command the runtime runs instead of the one the model wrote. */
export function leaseCommand(opts: { self: readonly string[]; nonce: string; argv: readonly string[] }): string {
  return [ENV_BINARY, ...LEASE_ENV_UNSET.flatMap((n) => ['-u', n]), ...opts.self, 'exec', '--lease', opts.nonce, '--', ...opts.argv].map(shellQuote).join(' ');
}

/** The words of a command `shellQuote` wrote (plain words, `'…'` and `\'`, single spaces); null for anything else. */
function quotedWords(text: string): string[] | null {
  const words: string[] = [];
  let cur = '';
  let started = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === ' ') {
      if (!started) return null;
      words.push(cur);
      cur = '';
      started = false;
      continue;
    }
    started = true;
    if (c === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) return null;
      cur += text.slice(i + 1, end);
      i = end;
    } else if (c === '\\') {
      if (text[i + 1] !== "'") return null;
      cur += "'";
      i += 1;
    } else if (PLAIN_WORD.test(c)) cur += c;
    else return null;
  }
  if (!started) return null;
  words.push(cur);
  return words;
}

/**
 * The command a lease rewrite carries, read back exactly: the nonce, the argv and the command the model wrote
 * (`[shell, …flags, '-c', command]`). Null for any other command, including one that only looks similar.
 */
export function unwrapLeaseCommand(text: string): { nonce: string; argv: string[]; original: string } | null {
  if (typeof text !== 'string' || text.length > 1_048_576 || !text.startsWith(`${ENV_BINARY} `)) return null;
  const w = quotedWords(text);
  if (!w || w[0] !== ENV_BINARY) return null;
  let i = 1;
  for (const name of LEASE_ENV_UNSET) {
    if (w[i] !== '-u' || w[i + 1] !== name) return null;
    i += 2;
  }
  const at = w.indexOf('exec', i + 1);
  if (at < 0 || w[at + 1] !== '--lease' || !LEASE_NONCE_RE.test(w[at + 2] ?? '') || w[at + 3] !== '--') return null;
  const argv = w.slice(at + 4);
  if (argv.length < 3 || argv[argv.length - 2] !== '-c' || !path.isAbsolute(argv[0]!)) return null;
  return { nonce: w[at + 2]!, argv, original: argv[argv.length - 1]! };
}

/**
 * The event as the model wrote it, when its command is a lease rewrite (a post event of a wrapped call): the digest of
 * the post event is then computed over the same command as the pre event's. Any other event is returned unchanged.
 */
export function eventBeforeLease(event: HookEventV2, os: string = process.platform): HookEventV2 {
  if (event.family !== 'shell' || typeof event.rawInput !== 'string') return event;
  // On Windows the rewrite is in the shell's own form (`./exec-lease-windows.ts`); only read there.
  const u = unwrapLeaseCommand(event.rawInput) ?? (os === 'win32' ? unwrapWindowsLeaseCommand(event.rawInput) : null);
  const command = stripLeaseAssignments(u?.original ?? event.rawInput);
  if (command === event.rawInput) return event;
  return { ...event, rawInput: command, args: { ...(event.args ?? {}), command } };
}

/** A fresh nonce. */
export function newLeaseNonce(): string {
  return ecdHashText(new Uint8Array(randomBytes(20)));
}

// ---------------------------------------------------------------------------
// The lease store
// ---------------------------------------------------------------------------

export function leaseDir(stateDir: string): string {
  return path.join(stateDir, LEASE_DIR_NAME);
}

const privateMode = (mode: number) => (mode & 0o077) === 0;

/** Why the leases directory cannot be trusted, or null: a real directory, owned by `uid` when given, with no group or other bits. */
export function leaseDirProblem(dir: string, uid: number | undefined): string | null {
  try {
    const s = lstatSync(dir);
    if (s.isSymbolicLink() || !s.isDirectory()) return `${dir} is not a directory`;
    if (uid !== undefined && s.uid !== uid) return `${dir} is not owned by this account`;
    if (!privateMode(s.mode)) return `${dir} is readable by others (it must be mode 0700)`;
    return null;
  } catch {
    return `${dir} does not exist`;
  }
}

/** Create the leases directory (0700) when it is missing; the reason when it is not usable. */
export function ensureLeaseDir(stateDir: string, uid: number | undefined): { ok: true; dir: string } | { ok: false; reason: string } {
  const dir = leaseDir(stateDir);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const s = lstatSync(dir);
    if (s.isDirectory() && !s.isSymbolicLink() && (uid === undefined || s.uid === uid) && !privateMode(s.mode)) chmodSync(dir, 0o700);
  } catch {
    return { ok: false, reason: `${dir} could not be created` };
  }
  const problem = leaseDirProblem(dir, uid);
  return problem ? { ok: false, reason: problem } : { ok: true, dir };
}

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isString = (v: unknown): v is string => typeof v === 'string';

/** A lease from untrusted JSON, every field checked; null when anything is off. */
export function parseLease(v: unknown, opts: { windows?: boolean } = {}): ExecLease | null {
  // A Windows lease holds Windows paths (`C:\x`), checked by Windows rules on any host.
  const absolute = opts.windows ? isWindowsLeasePath : (p: string) => path.isAbsolute(p);
  if (!isRecord(v) || v.v !== LEASE_VERSION) return null;
  if (!isString(v.nonce) || !LEASE_NONCE_RE.test(v.nonce) || !isString(v.agentId) || !v.agentId || !isString(v.approvalId) || !v.approvalId || !isString(v.runtime)) return null;
  if (v.decisionId !== null && !isString(v.decisionId)) return null;
  if (v.tier !== 'critical' && v.tier !== 'production') return null;
  if (!Number.isFinite(v.createdAt) || !Number.isFinite(v.expiresAt)) return null;
  if (!isString(v.cwd) || !absolute(v.cwd) || !isString(v.command) || !isRecord(v.args)) return null;
  if (!Array.isArray(v.argv) || v.argv.length < 3 || !v.argv.every(isString) || !absolute(v.argv[0] as string)) return null;
  if (v.toolName !== undefined && !isString(v.toolName)) return null;
  const windowsLaunch = opts.windows ? parseWindowsPinnedLaunch(v.windowsLaunch) : null;
  if (opts.windows && !windowsLaunch) return null;
  if (v.envView !== 'empty' && v.envView !== 'process') return null;
  if (!isString(v.envHash) || !/^h1:[a-z2-7]{52}$/.test(v.envHash)) return null;
  if (!isRecord(v.ecd) || !isString(v.ecd.digest) || !isRecord(v.ecd.parts) || !Object.values(v.ecd.parts).every(isString)) return null;
  return {
    v: LEASE_VERSION,
    nonce: v.nonce,
    agentId: v.agentId,
    decisionId: v.decisionId as string | null,
    approvalId: v.approvalId,
    runtime: v.runtime,
    tier: v.tier,
    createdAt: v.createdAt as number,
    expiresAt: v.expiresAt as number,
    cwd: v.cwd,
    command: v.command,
    args: v.args,
    argv: v.argv as string[],
    envView: v.envView,
    envHash: v.envHash,
    ecd: { digest: v.ecd.digest, parts: v.ecd.parts as Record<string, string> },
    ...(isString(v.toolName) ? { toolName: v.toolName } : {}),
    ...(windowsLaunch ? { windowsLaunch } : {}),
  };
}

/** Remove leases, claim leftovers and used markers older than the lease lifetime (at most `MAX_SWEEP_ENTRIES` entries looked at). */
export function sweepLeases(dir: string, nowMs: number): number {
  let removed = 0;
  let names: string[] = [];
  try { names = readdirSync(dir).slice(0, MAX_SWEEP_ENTRIES); } catch { return 0; }
  for (const name of names) {
    if (!/^\.?[a-z2-7]{32}\.(?:json|used|claim\.[A-Za-z0-9.]+|tmp\.[A-Za-z0-9.]+)$/.test(name)) continue;
    const file = path.join(dir, name);
    try {
      const s = lstatSync(file);
      if (nowMs - s.mtimeMs > LEASE_TTL_MS * 2) { unlinkSync(file); removed += 1; }
    } catch { /* gone already */ }
  }
  return removed;
}

/** Write a lease: the whole file under a temporary name (0600), then an exclusive link to `<nonce>.json`. */
export function writeLease(dir: string, lease: ExecLease): { ok: true; file: string } | { ok: false; reason: string } {
  const file = path.join(dir, `${lease.nonce}.json`);
  const tmp = path.join(dir, `.${lease.nonce}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`);
  let fd: number | null = null;
  try {
    fd = openSync(tmp, 'wx', 0o600);
    writeSync(fd, `${JSON.stringify(lease)}\n`);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    chmodSync(tmp, 0o600);
    linkSync(tmp, file);
    return { ok: true, file };
  } catch {
    return { ok: false, reason: `${file} could not be written` };
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
    try { unlinkSync(tmp); } catch { /* nothing to remove */ }
  }
}

export type ClaimResult = { ok: true; lease: ExecLease } | { ok: false; reason: string };

/**
 * Take the lease for `nonce`, once: rename it out of the way (atomic, so two wrappers cannot both take it), check the
 * file (a regular file, not a link, the account's, mode 0600), read it, delete it, leave a `<nonce>.used` marker, and
 * refuse one that has expired. A second claim finds the marker and says the lease was used.
 */
export function claimLease(stateDir: string, nonce: string, opts: { uid?: number; nowMs: number }): ClaimResult {
  if (!LEASE_NONCE_RE.test(nonce)) return { ok: false, reason: 'the lease nonce is not one this hook writes' };
  const dir = leaseDir(stateDir);
  const never = `no lease ${nonce} (it was never written, or it expired and was removed)`;
  let dirExists = true;
  try { lstatSync(dir); } catch { dirExists = false; }
  if (!dirExists) return { ok: false, reason: never };
  const dirProblem = leaseDirProblem(dir, opts.uid);
  if (dirProblem) return { ok: false, reason: `no lease ${nonce}: ${dirProblem}` };
  const file = path.join(dir, `${nonce}.json`);
  const used = path.join(dir, `${nonce}.used`);
  const claimed = path.join(dir, `.${nonce}.claim.${process.pid}.${randomBytes(4).toString('hex')}`);
  try {
    renameSync(file, claimed);
  } catch {
    let wasUsed = false;
    try { wasUsed = lstatSync(used).isFile(); } catch { wasUsed = false; }
    return { ok: false, reason: wasUsed ? `the lease ${nonce} was already used; a lease runs its command once` : never };
  }
  let text: string;
  try {
    const s = lstatSync(claimed);
    if (s.isSymbolicLink() || !s.isFile()) return { ok: false, reason: `the lease ${nonce} is not a regular file` };
    if (opts.uid !== undefined && s.uid !== opts.uid) return { ok: false, reason: `the lease ${nonce} is not owned by this account` };
    if (!privateMode(s.mode)) return { ok: false, reason: `the lease ${nonce} is readable by others (it must be mode 0600)` };
    if (s.size > MAX_LEASE_BYTES) return { ok: false, reason: `the lease ${nonce} is too large` };
    text = readFileSync(claimed, 'utf8');
  } catch {
    return { ok: false, reason: `the lease ${nonce} could not be read` };
  } finally {
    try { unlinkSync(claimed); } catch { /* removed already */ }
    try { closeSync(openSync(used, 'wx', 0o600)); } catch { /* a marker exists, or none can be written: the lease is gone either way */ }
  }
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { parsed = null; }
  const lease = parseLease(parsed);
  if (!lease || lease.nonce !== nonce) return { ok: false, reason: `the lease ${nonce} is not a lease this hook writes` };
  if (opts.nowMs > lease.expiresAt) return { ok: false, reason: `the lease ${nonce} expired at ${new Date(lease.expiresAt).toISOString()}` };
  if (lease.createdAt > opts.nowMs + 60_000) return { ok: false, reason: `the lease ${nonce} was written in the future (check the clock)` };
  return { ok: true, lease };
}

// ---------------------------------------------------------------------------
// The hook's side: plan, then issue
// ---------------------------------------------------------------------------

/** What the hook needs to write a lease and rewrite the command; `./main.ts` fills it from `HookDeps` and the config. */
export interface ExecLeaseHost {
  /** How the rewritten command starts this binary: the compiled binary's absolute path; null when this build cannot name itself. */
  self: readonly string[] | null;
  /** The account's login shell (the account database); null when unknown. */
  loginShell(): string | null;
  /** The capabilities record the adapters print from. */
  capabilities: CapabilitiesFile;
  /** `~/.swayantra`; null when the config has none. */
  stateDir: string | null;
  agentId: string;
  /** The OS account's home (the state directory's parent). */
  home: string | null;
  uid?: number;
  /** The environment the digest was computed with. */
  env: Env;
  /** Wall-clock Unix milliseconds. */
  nowMs(): number;
  fs?: LocalFs;
  /** The shell lookup (tests); `leaseShell` by default. */
  shell?: (loginShell: string | null) => { path: string; flags: string[] } | null;
  /** The nonce source (tests); `newLeaseNonce` by default. */
  nonce?: () => string;
  /** On Windows, the platform's state primitives and the shells' host (`./exec-lease-windows.ts`). */
  windows?: WindowsLeaseHost;
}

/** What a Windows lease needs beyond the POSIX host: the state primitives and where the shells are. */
export interface WindowsLeaseHost {
  files: PrivateFiles;
  shells: WindowsShellHost;
  fs: EcdFs;
}

export type LeasePlan =
  | { kind: 'none' }
  | { kind: 'refuse'; reason: string }
  | { kind: 'ready'; tier: LeaseTier; toolInput: Record<string, unknown>; command: string; shell: { path: string; flags: string[] }; key: Uint8Array; dir: string; self: readonly string[]; windowsShell?: 'bash' | 'powershell'; windowsLaunch?: WindowsPinnedLaunch };

const refuse = (why: string): LeasePlan => ({ kind: 'refuse', reason: `governagents hook: this call must run through governagents exec, but ${why}; it is denied rather than run unchecked` });

/**
 * Whether the call needs the wrapper, and everything it needs to get it, checked before anything is written (and,
 * on the approved path, before the approval is used): `none` when nothing is rewritten, `refuse` when the wrapper
 * applies but cannot be set up, `ready` otherwise.
 */
export function planExecLease(event: HookEventV2, payload: unknown, ecd: ExecutionContextDigest | null, host: ExecLeaseHost): LeasePlan {
  if (event.phase !== 'pre' || event.family !== 'shell' || typeof event.rawInput !== 'string') return { kind: 'none' };
  if (!inputRewriteSupported(event, host.capabilities)) return { kind: 'none' };
  const tier = execLeaseTier(event, { home: host.home, ecd, ...(host.fs ? { fs: host.fs } : {}) });
  if (!tier) return { kind: 'none' };
  const toolInput = toolInputOf(payload);
  if (!toolInput || toolInput.command !== event.rawInput) return refuse('the tool input is not the documented object with its command');
  if (!ecd) return refuse('the execution-context digest could not be computed');
  if (!host.self || !host.self.length || !(host.windows ? isWindowsLeasePath : path.isAbsolute)(host.self[0]!)) return refuse('this hook build cannot name its own binary (run the installed binary, not a source checkout)');
  if (!host.stateDir) return refuse('the configuration has no state directory');
  const key = readFingerprintKey(host.stateDir, host.agentId, { ...(host.uid !== undefined ? { uid: host.uid } : {}), ...(host.windows ? { files: host.windows.files } : {}) });
  if (!key.ok) return refuse(`the fingerprint key cannot be read (${key.reason})`);
  if (ecd.unresolved.some((u) => u.startsWith('fingerprint key:'))) return refuse('the digest was computed with a key only this hook process holds');
  if (host.windows) {
    // The shell the runtime runs the command in, and the leases directory through the platform's primitives.
    const sh = windowsLeaseShell(event, host.windows.shells);
    if (!sh.ok) return refuse(sh.reason);
    const pinned = pinWindowsLaunch(event.rawInput, { shell: sh.shell.kind, cwd: event.cwd, home: host.home, env: host.env, fs: host.windows.fs });
    if (!pinned.ok) return refuse(pinned.reason);
    const dir = windowsLeaseDir(host.windows.files, host.stateDir);
    const problem = host.windows.files.ensureDir(dir);
    if (problem) return refuse(`the leases directory is not usable (${problem})`);
    return { kind: 'ready', tier, toolInput, command: event.rawInput, shell: { path: sh.shell.path, flags: [] }, key: key.key, dir, self: host.self, windowsShell: sh.shell.kind, windowsLaunch: pinned.launch };
  }
  const shell = (host.shell ?? ((s) => leaseShell(s)))(host.loginShell());
  if (!shell) return refuse('no shell was found to run the command with (bash, zsh or /bin/sh)');
  const dir = ensureLeaseDir(host.stateDir, host.uid);
  if (!dir.ok) return refuse(`the leases directory is not usable (${dir.reason})`);
  return { kind: 'ready', tier, toolInput, command: event.rawInput, shell, key: key.key, dir: dir.dir, self: host.self };
}

/**
 * Write the lease for an allow and return the rewrite (`HookDecisionV2.updatedInput`: the tool input with its command
 * replaced; the runtime replaces the whole input, so every other field is kept). `ecd` is the digest the allowed POST
 * carried. A failure is a reason: the caller denies.
 */
export function issueExecLease(plan: Extract<LeasePlan, { kind: 'ready' }>, opts: { event: HookEventV2; decision: Pick<HookDecisionV2, 'decisionId' | 'approvalId' | 'leases'>; ecd: ExecutionContextDigest; host: ExecLeaseHost }): { ok: true; nonce: string; updatedInput: Record<string, unknown>; lease: ExecLease } | { ok: false; reason: string } {
  const { event, decision, ecd, host } = opts;
  if (!decision.approvalId) return { ok: false, reason: 'governagents hook: the allow names no approval, so no lease is written' };
  const nonce = decision.leases?.[0]?.nonce ?? (host.nonce ?? newLeaseNonce)();
  if (!LEASE_NONCE_RE.test(nonce)) return { ok: false, reason: 'governagents hook: the lease nonce is malformed' };
  if (decision.leases?.length && !isLeaseNonce(nonce)) return { ok: false, reason: 'governagents hook: invalid broker lease nonce' };
  const now = host.nowMs();
  const win = plan.windowsShell && host.windows ? plan.windowsShell : null;
  if (win && !plan.windowsLaunch) return { ok: false, reason: 'governagents hook: the Windows lease has no pinned launch plan; request a new approval' };
  if (win && decision.leases?.length && (decision.leases.length !== 1 || (decision.leases[0]!.segment ?? 0) !== 0)) return { ok: false, reason: 'governagents hook: the pinned Windows invocation takes one credential lease on its only command' };
  // On Windows a broker lease's nonce (7.2.1) goes in the shell's own form (Git Bash: the POSIX assignment;
  // PowerShell: `$env:SWAYANTRA_LEASE=…;` on a one-segment command), and the wrapper's lease takes the same nonce.
  let leased = plan.command;
  if (decision.leases?.length) {
    if (win) {
      const r = windowsBrokerLeaseRewrite(plan.command, decision.leases, win);
      if (!r.ok) return r;
      leased = r.command;
    } else leased = rewriteLeaseCommand(plan.command, decision.leases);
  }
  const argv = win ? windowsLeaseArgv({ kind: win, path: plan.shell.path }, leased) : [plan.shell.path, ...plan.shell.flags, '-c', leased];
  const args: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(event.args ?? {})) if (k !== 'description') args[k] = v;
  // Windows names ignore case (`Path` is `PATH`), as the digest read them.
  const env = win ? windowsEnvView(host.env) : host.env;
  const envView = envViewOf(env);
  const lease: ExecLease = {
    v: LEASE_VERSION,
    nonce,
    agentId: host.agentId,
    decisionId: decision.decisionId,
    approvalId: decision.approvalId,
    runtime: event.runtime,
    tier: plan.tier,
    createdAt: now,
    expiresAt: decision.leases?.length ? Math.min(...decision.leases.map((l) => Date.parse(l.expiresAt))) : now + LEASE_TTL_MS,
    cwd: event.cwd,
    command: plan.command,
    args,
    argv,
    envView,
    // Under `empty` the wrapper's reference is no environment at all (its step 10 then checks the shell's own).
    envHash: leaseEnvHash(plan.key, envView === 'empty' ? {} : env),
    ecd: { digest: ecd.digest, parts: { ...ecd.parts } },
    ...(win && event.toolName ? { toolName: event.toolName } : {}),
    ...(win ? { windowsLaunch: plan.windowsLaunch } : {}),
  };
  if (win && host.windows) {
    const command = windowsLeaseCommand({ shell: win, self: plan.self[0]!, nonce, argv });
    if (command === null) return { ok: false, reason: 'governagents hook: this call must run through governagents exec, but the rewrite cannot be quoted for the shell (a path holds a quote it reads as its own); it is denied rather than run unchecked' };
    sweepWindowsLeases(plan.dir, now, LEASE_TTL_MS);
    const kept = writeWindowsLease(host.windows.files, plan.dir, lease);
    if (!kept.ok) return { ok: false, reason: `governagents hook: this call must run through governagents exec, but the lease could not be kept (${kept.reason}); it is denied rather than run unchecked` };
    return { ok: true, nonce, lease, updatedInput: { ...plan.toolInput, command } };
  }
  sweepLeases(plan.dir, now);
  const written = writeLease(plan.dir, lease);
  if (!written.ok) return { ok: false, reason: `governagents hook: this call must run through governagents exec, but the lease could not be kept (${written.reason}); it is denied rather than run unchecked` };
  return { ok: true, nonce, lease, updatedInput: { ...plan.toolInput, command: leaseCommand({ self: plan.self, nonce, argv }) } };
}

/** Remove a lease that will not be used (the rewrite was not printed). Never throws. */
export function dropLease(dir: string, nonce: string): void {
  try { unlinkSync(path.join(dir, `${nonce}.json`)); } catch { /* gone already */ }
}
