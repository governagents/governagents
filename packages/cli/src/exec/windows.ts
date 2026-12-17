/**
 * `governagents exec --lease <nonce> -- <argv>` on Windows ("`governagents exec --lease` on Windows"). Windows has no
 * `execve`, so the wrapper cannot become the command; it starts it instead,
 * and holds the files it hashed so they cannot change between its check and
 * the start. In order:
 *
 *   1. the arguments, the variables the rewrite removes and the account's
 *      configuration, as on POSIX (`./main.ts`, steps 1 to 3; Windows names
 *      ignore case);
 *   2. the lease, once (`claimWindowsLease`: under the `claims` lock, private
 *      to the account, removed, a `<nonce>.used` marker left);
 *   3. the argv is the lease's, and the working directory is the one the
 *      digest was computed for (real paths, compared as Windows compares them);
 *   4. the fingerprint key (never created here) and the environment the child
 *      gets (`windowsChildEnvironment`: without the Bun and loader variables,
 *      the bash startup variables and exported bash functions, by any case);
 *   5. `ecd1` recomputed as the hook computed it (`./ecd-windows.ts`): any part
 *      that differs refuses, naming the parts (never values);
 *   6. every file the digest bound for the programs (each candidate, a shim's
 *      target, its `.bunx`, the interpreter beside it) is opened with read
 *      sharing only (`WindowsPlatform.holdFile`, `read-hold`): from then on
 *      no other handle can write, rename or delete it, and one already open
 *      for writing refuses. The digest is computed again, reading those files
 *      through the open handles; a handle whose file is not the one the path
 *      named (another identity, a reparse point) refuses;
 *   7. the keyed hash of `PATH`, `PATHEXT`, the target-selecting and the
 *      code-injection variables against the lease's;
 *   8. the lease-bound literal native argv starts at once, without a shell
 *      or another PATH search, with exactly that environment, its stdin,
 *      stdout and stderr the wrapper's own. Supported package shims run their
 *      pinned interpreter and target directly; other scripts are refused.
 *      Each argument is quoted by the C runtime's rules
 *      (`windowsArgQuote`), so Git Bash's runtime does not expand an unquoted
 *      wildcard of its own;
 *   9. all held program and shim-target files remain held until the child
 *      exits: spawning a shell does not mean it has opened those targets.
 *      Ctrl+C reaches the child through the
 *      console the two share (the wrapper ignores it and waits), and the
 *      wrapper exits with the child's exit code.
 *
 * A refusal prints `governagents exec: refused: <reason>` on stderr and exits
 * `EXEC_REFUSED_EXIT` (126). What stays open on Windows
 * (`docs/dev/windows.md`): files the wrapper does not hold, such as files the
 * child opens later, config files read for resolved targets and anything a
 * script loads at run time, can still change between the check and their use;
 * later programs the executable or its script launches are not recursively
 * pinned. Shell syntax that cannot be represented by one literal native
 * invocation is refused before approval consumption.
 *
 * Loaded by `./main.ts` with `import()` on Windows only.
 */
import { spawn as nodeSpawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import * as nodePath from 'node:path';
import { changedEcdParts } from '@governagents/connectors/hooks';
import { loadHookConfigWindows, type ConfigResult } from '../hook/config';
import { computeEcd1, type EcdFs, type EcdOptions, type ExecutionContextDigest } from '../hook/ecd';
import { boundProgramFiles, gitBashFormFs, nodeWindowsFs, windowsEnvView, windowsShellFor, windowsWorkspaceRoot } from '../hook/ecd-windows';
import { LEASE_ENV_UNSET, leaseEnvHash, parseLease, SHELL_FUNCTION_ENV_PREFIX, SHELL_STARTUP_ENV, type ExecLease } from '../hook/exec-lease';
import { claimWindowsLease } from '../hook/exec-lease-windows';
import { readFingerprintKey } from '../hook/fingerprint-key';
import { loadHostPlatform, type FileIdentity, type PrivateFiles } from '../platform/host';
import type { HeldFile } from '../platform/windows';
import { fromGitBashForm, toGitBashPath } from '../platform/windows-resolve';
import { sameWindowsPath, windowsPathKey } from '../platform/windows-paths';
import { pinWindowsLaunch } from '../hook/windows-pinned-launch';
import { EXEC_NOT_FOUND_EXIT, EXEC_REFUSED_EXIT, leaseEvent, parseExecArgs, RUN_ENV_EXEMPT_PARTS, runEnvironmentReason } from './main';

const W = nodePath.win32;
type Env = Readonly<Record<string, string | undefined>>;

/** The parts of the Windows platform the wrapper uses (`WindowsPlatform`, `../platform/windows.ts`). */
export interface WindowsExecPlatform {
  privateFiles(stateRoot: string | null): PrivateFiles;
  holdFile(path: string): HeldFile | null;
  fileIdentity(path: string): FileIdentity | null;
  /** `FOLDERID_System`, for `cmd.exe`. */
  systemDir(): string;
  /** `FOLDERID_RoamingAppData`, as the hook passes it to the digest (gcloud). */
  appDataDir(): string;
}

/** What the Windows wrapper talks to; every field has a real default, and tests replace them. */
export interface WindowsExecDeps {
  platform: WindowsExecPlatform;
  loadConfig(): ConfigResult;
  env: Env;
  cwd(): string;
  wallNow(): number;
  realpath(p: string): string | null;
  /** The file system for Windows paths the digest reads (`nodeWindowsFs`). */
  fs: EcdFs;
  /** Delete a file (the claimed lease). */
  removeFile?: (p: string) => boolean;
}

export type WindowsExecCheck =
  | { ok: true; file: string; argv: string[]; env: Record<string, string>; lease: ExecLease; held: HeldFile[] }
  | { ok: false; code: number; reason: string };

const refused = (reason: string, held: readonly HeldFile[] = []): WindowsExecCheck => {
  for (const h of held) { try { h.close(); } catch { /* closing */ } }
  return { ok: false, code: EXEC_REFUSED_EXIT, reason };
};

/**
 * The environment the child gets: the wrapper's own as plain strings, without the variables the rewrite removes
 * (`LEASE_ENV_UNSET`), bash's startup variables (`SHELL_STARTUP_ENV`) and exported bash functions, each by any case
 * (Windows names ignore case). The same object is hashed and passed to the child.
 */
export function windowsChildEnvironment(env: Env): Record<string, string> {
  const drop = new Set([...LEASE_ENV_UNSET, ...SHELL_STARTUP_ENV].map((n) => n.toUpperCase()));
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) if (typeof v === 'string' && !drop.has(k.toUpperCase()) && !k.toUpperCase().startsWith('BUN_') && !k.toUpperCase().startsWith(SHELL_FUNCTION_ENV_PREFIX)) out[k] = v;
  return out;
}

/** The digest of the lease's call, computed as the hook computes it on Windows (`executionContextForWindows`). */
export function leaseDigestWindows(lease: ExecLease, env: Env, key: Uint8Array, opts: { home: string | null; appData: string | null; fs: EcdFs; strict?: boolean; onPrograms?: EcdOptions['onPrograms'] }): ExecutionContextDigest {
  const event = leaseEvent(lease);
  const fs = gitBashFormFs(opts.fs);
  const cwd = toGitBashPath(lease.cwd);
  let found: { root: string; gitDir: string | null } | null = null;
  try { found = cwd ? windowsWorkspaceRoot(fs, cwd) : null; } catch { found = null; }
  const { shell, source } = windowsShellFor(event);
  return computeEcd1(event, windowsEnvView(env), fs, {
    key,
    home: opts.home ? toGitBashPath(opts.home) : null,
    workspaceRoot: found?.root ?? null,
    gitDir: found?.gitDir ?? null,
    unresolved: [],
    windows: { shell, shellSource: source, appData: opts.appData ? toGitBashPath(opts.appData) : null },
    ...(opts.strict ? { programIdentity: true, injectionEnv: true } : {}),
    ...(opts.onPrograms ? { onPrograms: opts.onPrograms } : {}),
  })!;
}

/** `base` with the held files read through their handles (Windows paths). */
export function heldEcdFs(base: EcdFs, held: ReadonlyMap<string, HeldFile>): EcdFs {
  const cache = new Map<string, Uint8Array>();
  const bytesOf = (p: string, max: number): Uint8Array | null | undefined => {
    const k = windowsPathKey(p);
    const h = k ? held.get(k) : undefined;
    if (!h) return undefined;
    const c = cache.get(k!);
    if (c && c.length < max) return c;
    const b = h.read(max + 1);
    cache.set(k!, b);
    return b;
  };
  return {
    realpath: (p) => base.realpath(p),
    stat: (p) => base.stat(p),
    listDir: (p) => base.listDir(p),
    readFile: (p, max) => { const b = bytesOf(p, max); return b === undefined ? base.readFile(p, max) : b && b.length <= max ? Buffer.from(b).toString('utf8') : null; },
    readBytes: (p, max) => { const b = bytesOf(p, max); return b === undefined ? base.readBytes(p, max) : b && b.length <= max ? b.slice() : null; },
    readHead: (p, n) => { const b = bytesOf(p, Math.max(n, 1_048_576)); return b === undefined ? base.readHead(p, n) : b ? b.slice(0, n) : null; },
  };
}

/** Steps 1 to 7: everything up to the start. Never throws; a refusal carries its reason (and closes what it held). */
export function checkExecWindows(args: readonly string[], deps: WindowsExecDeps): WindowsExecCheck {
  const parsed = parseExecArgs(args);
  if (!parsed.ok) return refused(parsed.reason);
  const view = windowsEnvView(deps.env);
  const injected = LEASE_ENV_UNSET.filter((n) => typeof view[n] === 'string');
  if (injected.length) return refused(`started with ${injected.join(', ')} set; the rewrite removes them before it starts governagents exec, so this was not started by it`);
  const loaded = deps.loadConfig();
  if (!loaded.ok) return refused(loaded.reason.replace(/^(?:governagents|swayantra) hook: /, ''));
  const config = loaded.config;
  if (!config.stateDir) return refused('the configuration has no state directory, so there is no lease');
  const files = deps.platform.privateFiles(config.stateDir);
  const claim = claimWindowsLease(files, config.stateDir, parsed.nonce, { nowMs: deps.wallNow(), parse: (v) => parseLease(v, { windows: true }), ...(deps.removeFile ? { remove: deps.removeFile } : {}) });
  if (!claim.ok) return refused(claim.reason);
  const lease = claim.lease;
  if (lease.agentId !== config.agentId) return refused(`the lease ${lease.nonce} was written for another agent`);
  if (parsed.argv.length !== lease.argv.length || parsed.argv.some((a, i) => a !== lease.argv[i])) return refused(`the command is not the one the lease ${lease.nonce} was written for`);
  const here = deps.realpath(deps.cwd());
  const there = deps.realpath(lease.cwd);
  if (!here || !there || !sameWindowsPath(here, there)) return refused(`the command would run in ${here ?? deps.cwd()}, not in ${lease.cwd}, where it was approved`);
  const key = readFingerprintKey(config.stateDir, lease.agentId, { files });
  if (!key.ok) return refused(`the fingerprint key cannot be read (${key.reason})`);
  const env = windowsChildEnvironment(deps.env);
  const home = W.dirname(config.stateDir);
  let appData: string | null = null;
  try { appData = deps.platform.appDataDir(); } catch { appData = null; }
  const envView = lease.envView === 'empty' ? {} : env;
  const shell = windowsShellFor(leaseEvent(lease)).shell;
  if (shell !== 'bash' && shell !== 'powershell') return refused('the lease has no supported Windows command shell');
  // Step 5: the digest as the hook computed it.
  let programs: ReadonlyArray<Readonly<Record<string, unknown>>> = [];
  const now = leaseDigestWindows(lease, envView, key.key, { home, appData, fs: deps.fs, onPrograms: (p) => { programs = p; } });
  if (now.digest !== lease.ecd.digest) {
    const changed = changedEcdParts(lease.ecd.parts, now.parts);
    return refused(`the execution context changed after the approval (${changed.join(', ') || 'the digest'}); re-run the same command to ask for a new approval`);
  }
  const pinned = pinWindowsLaunch(lease.command, { shell, cwd: lease.cwd, home, env: envView, fs: deps.fs });
  if (!pinned.ok) return refused(pinned.reason);
  if (JSON.stringify(pinned.launch) !== JSON.stringify(lease.windowsLaunch)) return refused('the pinned program or shim plan changed after approval; request a new approval');
  // Step 6: hold what the digest bound for the programs, then compute it again through the handles.
  const held = new Map<string, HeldFile>();
  const boundKeys = new Set(boundProgramFiles(programs).map((p) => windowsPathKey(fromGitBashForm(p) ?? p)));
  if (pinned.launch.files.some((p) => !boundKeys.has(windowsPathKey(p)))) return refused('the pinned program or interpreter was not bound by the approved execution context');
  for (const bound of boundProgramFiles(programs)) {
    const p = fromGitBashForm(bound);
    const k = p ? windowsPathKey(p) : null;
    if (!p || !k || held.has(k)) continue;
    let h: HeldFile | null;
    try {
      h = deps.platform.holdFile(p);
    } catch (err) {
      const code = (err as { code?: unknown }).code;
      return refused(code === 32 ? `${p} is open for writing by another process, so it cannot be held while the command starts` : `${p} cannot be held open (${err instanceof Error ? err.message : 'error'})`, [...held.values()]);
    }
    if (!h) return refused(`${p} disappeared after the check`, [...held.values()]);
    held.set(k, h);
    const id = deps.fs.stat(p);
    if (h.reparse || h.directory || (id && id.ino !== '0' && (id.dev !== h.identity.dev.toString() || id.ino !== h.identity.ino.toString()))) return refused(`${p} changed while it was being held (another file or a link is there now)`, [...held.values()]);
  }
  const through = leaseDigestWindows(lease, envView, key.key, { home, appData, fs: heldEcdFs(deps.fs, held) });
  if (through.digest !== lease.ecd.digest) {
    const changed = changedEcdParts(lease.ecd.parts, through.parts);
    return refused(`the execution context changed while the wrapper held its files (${changed.join(', ') || 'the digest'}); re-run the same command to ask for a new approval`, [...held.values()]);
  }
  const heldPin = pinWindowsLaunch(lease.command, { shell, cwd: lease.cwd, home, env: envView, fs: heldEcdFs(deps.fs, held) });
  if (!heldPin.ok || JSON.stringify(heldPin.launch) !== JSON.stringify(lease.windowsLaunch)) return refused('the pinned launch changed while its files were being held', [...held.values()]);
  // Step 7: PATH, PATHEXT and the target-selecting and code-injection variables.
  if (leaseEnvHash(key.key, lease.envView === 'empty' ? {} : windowsEnvView(env)) !== lease.envHash) return refused('the environment changed after the approval (PATH, PATHEXT, a variable that selects a target, or one that loads code); re-run the same command to ask for a new approval', [...held.values()]);
  if (lease.envView === 'empty') {
    let boundPrograms: ReadonlyArray<Readonly<Record<string, unknown>>> = [];
    let runPrograms: ReadonlyArray<Readonly<Record<string, unknown>>> = [];
    const bound = leaseDigestWindows(lease, {}, key.key, { home, appData, fs: deps.fs, strict: true, onPrograms: (p) => { boundPrograms = p; } });
    const run = leaseDigestWindows(lease, env, key.key, { home, appData, fs: deps.fs, strict: true, onPrograms: (p) => { runPrograms = p; } });
    const differs = changedEcdParts(bound.parts, run.parts).filter((n) => !RUN_ENV_EXEMPT_PARTS.has(n));
    if (differs.length) return refused(runEnvironmentReason(differs, run.display, boundPrograms, runPrograms), [...held.values()]);
  }
  const argv = [...pinned.launch.argv];
  if (lease.nonce.startsWith('swyl_')) env.SWAYANTRA_LEASE = lease.nonce;
  return { ok: true, file: argv[0]!, argv, env, lease, held: [...held.values()] };
}

// ---------------------------------------------------------------------------
// Starting the child
// ---------------------------------------------------------------------------

/** One argument by the C runtime's rules (`CommandLineToArgvW`), always quoted: backslashes before a `"` doubled, `"` escaped. */
export function windowsArgQuote(arg: string): string {
  let out = '"';
  let slashes = 0;
  for (const ch of arg) {
    if (ch === '\\') { slashes += 1; continue; }
    if (ch === '"') { out += '\\'.repeat(slashes * 2 + 1) + '"'; slashes = 0; continue; }
    out += '\\'.repeat(slashes) + ch;
    slashes = 0;
  }
  return `${out}${'\\'.repeat(slashes * 2)}"`;
}

/** Characters cmd cannot be given safely inside a quoted argument: `%` expands even in quotes, `"` ends the quote, `!` expands where a batch file turns delayed expansion on, a line end ends the command. */
const CMD_UNSAFE = /["%!\r\n\0]/;

/** `argv0` and `rest` are the command line's first word and the rest, each already quoted; `commandLine` is both. */
export type WindowsLaunch = { ok: true; file: string; argv0: string; rest: string; commandLine: string; batch: boolean } | { ok: false; reason: string };

/**
 * How the child is started: a `.cmd` or `.bat` target through `<System>\cmd.exe /d /v:off /s /c ""<target>" "<arg>" …"`
 * (refused when an argument cannot be quoted for cmd); any other target directly, each argument quoted.
 */
export function windowsLaunch(argv: readonly string[], systemDir: string | null): WindowsLaunch {
  const [file, ...args] = argv;
  if (!file || !W.isAbsolute(file)) return { ok: false, reason: 'the program to run is not an absolute path' };
  if (/\.(?:cmd|bat)$/i.test(file)) {
    if (!systemDir) return { ok: false, reason: 'the System folder is not known, so cmd.exe cannot be started by its path' };
    const bad = [file, ...args].find((a) => CMD_UNSAFE.test(a));
    if (bad !== undefined) return { ok: false, reason: `${W.basename(file)} is a batch file, which cmd.exe parses again, and the argument ${JSON.stringify(bad.length > 60 ? `${bad.slice(0, 60)}…` : bad)} holds a character cmd cannot be given safely (", %, !, a line end); run the program it starts directly instead` };
    const cmd = W.join(systemDir, 'cmd.exe');
    const rest = `/d /v:off /s /c "${[file, ...args].map((a) => `"${a}"`).join(' ')}"`;
    return { ok: true, file: cmd, batch: true, argv0: windowsArgQuote(cmd), rest, commandLine: `${windowsArgQuote(cmd)} ${rest}` };
  }
  const rest = args.map(windowsArgQuote).join(' ');
  return { ok: true, file, batch: false, argv0: windowsArgQuote(file), rest, commandLine: rest ? `${windowsArgQuote(file)} ${rest}` : windowsArgQuote(file) };
}

/** The child, as the wrapper sees it (`node:child_process`'s `ChildProcess`; tests pass a fake). */
export interface WindowsChild {
  once(event: 'spawn', cb: () => void): unknown;
  once(event: 'error', cb: (err: Error) => void): unknown;
  once(event: 'exit', cb: (code: number | null, signal: string | null) => void): unknown;
}

export type WindowsSpawn = (launch: Extract<WindowsLaunch, { ok: true }>, env: Record<string, string>) => WindowsChild;

/** `node:child_process` with the command line as built: verbatim (no second quoting), stdio inherited. */
export const nodeWindowsSpawn: WindowsSpawn = (launch, env) =>
  // With `windowsVerbatimArguments` the command line is `argv0` and the arguments joined as given (Node's
  // child_process documentation); both are quoted here, once.
  nodeSpawn(launch.file, launch.rest ? [launch.rest] : [], { env, stdio: 'inherit', windowsVerbatimArguments: true, argv0: launch.argv0, windowsHide: false });

/**
 * Steps 8 and 9: start the child at once, keep all bound targets held until it exits,
 * wait for it, and give its exit code. A child that cannot be started gives 127 (not found) or 126.
 */
export function runWindowsExec(check: Extract<WindowsExecCheck, { ok: true }>, opts: { systemDir: string | null; spawn?: WindowsSpawn; stderr: { write(text: string): unknown }; signals?: { on(sig: string, cb: () => void): unknown; off?(sig: string, cb: () => void): unknown } }): Promise<number> {
  const released = new Set<HeldFile>();
  const release = (which: (h: HeldFile) => boolean) => {
    for (const h of check.held) if (!released.has(h) && which(h)) { released.add(h); try { h.close(); } catch { /* closing */ } }
  };
  const launch = windowsLaunch(check.argv, opts.systemDir);
  if (!launch.ok) {
    release(() => true);
    opts.stderr.write(`governagents exec: refused: ${launch.reason}\n`);
    return Promise.resolve(EXEC_REFUSED_EXIT);
  }
  return new Promise<number>((resolve) => {
    // Ctrl+C and Ctrl+Break reach every process of the console, the child included: the wrapper waits for it.
    const ignore = () => {};
    const sigs = ['SIGINT', 'SIGBREAK'];
    for (const s of sigs) opts.signals?.on(s, ignore);
    const done = (code: number) => {
      for (const s of sigs) opts.signals?.off?.(s, ignore);
      release(() => true);
      resolve(code);
    };
    let child: WindowsChild;
    try {
      child = (opts.spawn ?? nodeWindowsSpawn)(launch, check.env);
    } catch (err) {
      opts.stderr.write(`governagents exec: could not start ${check.file}${(err as NodeJS.ErrnoException)?.code ? ` (${(err as NodeJS.ErrnoException).code})` : ''}\n`);
      done((err as NodeJS.ErrnoException)?.code === 'ENOENT' ? EXEC_NOT_FOUND_EXIT : EXEC_REFUSED_EXIT);
      return;
    }
    child.once('error', (err: Error) => {
      const code = (err as NodeJS.ErrnoException).code;
      opts.stderr.write(`governagents exec: could not start ${check.file}${code ? ` (${code})` : ''}\n`);
      done(code === 'ENOENT' ? EXEC_NOT_FOUND_EXIT : EXEC_REFUSED_EXIT);
    });
    child.once('exit', (code: number | null) => done(typeof code === 'number' ? code : 1));
  });
}

/** The parts of `process` the Windows wrapper uses; tests pass a fake. */
export interface WindowsExecProcess {
  stderr: { write(text: string): unknown };
  exit(code: number): void;
  on?(sig: string, cb: () => void): unknown;
  off?(sig: string, cb: () => void): unknown;
}

/** The real dependencies: the Windows platform over `bun:ffi` (`loadHostPlatform`), node:fs and the account's config. */
async function defaultWindowsDeps(): Promise<{ ok: true; deps: WindowsExecDeps } | { ok: false; reason: string }> {
  const host = await loadHostPlatform('win32');
  if (!host.ok || !host.platform) return { ok: false, reason: host.ok ? 'the Windows platform layer is missing' : host.reason.replace(/^(?:governagents|swayantra) hook: /, '') };
  const win = host.platform as unknown as WindowsExecPlatform & Parameters<typeof loadHookConfigWindows>[0];
  return {
    ok: true,
    deps: {
      platform: win,
      loadConfig: () => loadHookConfigWindows(win),
      env: { ...process.env },
      cwd: () => process.cwd(),
      wallNow: () => Date.now(),
      realpath: (p) => { try { return realpathSync.native(p); } catch { return null; } },
      fs: nodeWindowsFs({ identity: (p) => win.fileIdentity(p) }),
    },
  };
}

/** The process entry on Windows (`./main.ts` loads it): check, start, wait, exit with the child's code. */
export async function execMainWindows(args: readonly string[], proc: WindowsExecProcess = process as unknown as WindowsExecProcess, given?: WindowsExecDeps & { spawn?: WindowsSpawn }): Promise<void> {
  let deps: WindowsExecDeps & { spawn?: WindowsSpawn };
  if (given) deps = given;
  else {
    const d = await defaultWindowsDeps().catch((err: unknown) => ({ ok: false as const, reason: err instanceof Error ? err.message : 'internal error' }));
    if (!d.ok) { proc.stderr.write(`governagents exec: refused: ${d.reason}\n`); proc.exit(EXEC_REFUSED_EXIT); return; }
    deps = d.deps;
  }
  let check: WindowsExecCheck;
  try { check = checkExecWindows(args, deps); } catch { check = refused('internal error'); }
  if (!check.ok) {
    proc.stderr.write(`governagents exec: refused: ${check.reason}\n`);
    proc.exit(check.code);
    return;
  }
  let systemDir: string | null = null;
  try { systemDir = deps.platform.systemDir(); } catch { systemDir = null; }
  const code = await runWindowsExec(check, { systemDir, ...(deps.spawn ? { spawn: deps.spawn } : {}), stderr: proc.stderr, ...(proc.on ? { signals: { on: (s, cb) => proc.on!(s, cb), ...(proc.off ? { off: (s: string, cb: () => void) => proc.off!(s, cb) } : {}) } } : {}) });
  proc.exit(code);
}
