/**
 * The exec lease on Windows (,
 * "`governagents exec --lease` on Windows"): the hook's half. `./exec-lease.ts`
 * decides when a call goes through the wrapper (an approved allow, a critical
 * or production tier, a runtime that rewrites tool input) on every OS; on
 * Windows it hands the rest to this file:
 *
 *   - **The shell** is the one the runtime runs the command in
 *     (`windowsShellFor`, `./ecd-windows.ts`): Git Bash for Claude Code's Bash
 *     tool, PowerShell for its PowerShell tool. A shell that is not known (or
 *     cmd, which no runtime documents as its shell tool) refuses: the hook
 *     cannot write a rewrite the shell would run as written.
 *   - **The shell's binary** is found from the account's own folders and
 *     `PATH`, never from the repository: Git Bash from
 *     `CLAUDE_CODE_GIT_BASH_PATH` (Claude Code's documented setting) or beside
 *     the `git.exe` on `PATH` (`<Git>\cmd\git.exe` gives `<Git>\bin\bash.exe`,
 *     the layout Claude Code's own example names); PowerShell as Claude Code
 *     picks it: `pwsh.exe` on `PATH`, else Windows PowerShell 5.1 under the
 *     `FOLDERID_System` folder. How Claude Code finds Git Bash itself is
 *     recorded by the capture (TODO).
 *   - **The rewrite**, in the quoting form of that shell (TODO:
 *     confirmed on Windows by Q1's checks):
 *
 *       Git Bash:   MSYS2_ARG_CONV_EXCL='*' '<swayantra-hook.exe>' exec --lease <nonce> -- '<bash.exe>' -c '<command>'
 *       PowerShell: & { & '<swayantra-hook.exe>' exec --lease <nonce> '--' '<pwsh.exe>' -NoProfile -ExecutionPolicy Bypass -EncodedCommand <base64> }
 *
 *     The native launcher removes every BUN_* and loader variable before Bun
 *     starts, preserving the remaining environment for ECD revalidation.
 *     `MSYS2_ARG_CONV_EXCL`
 *     stops the MSYS2 runtime from rewriting `/…` arguments into Windows paths
 *     when the shell starts the native wrapper (MSYS2's "Filesystem Paths"
 *     page). The PowerShell command travels base64-encoded (UTF-16LE,
 *     `-EncodedCommand`, about_Pwsh), so no PowerShell version re-quotes it on
 *     the way to the wrapper; `--` is written quoted, because a bare `--` is
 *     PowerShell's end-of-parameters token (TODO: confirm that
 *     5.1 and 7 pass `'--'` through). PowerShell's single quotes double a `'`; a path
 *     with a typographic quote (`‘’‚‛`, which PowerShell also reads as a single
 *     quote) refuses.
 *   - **The lease** is the POSIX lease (`ExecLease`) with Windows paths,
 *     `toolName` recorded, kept in `<profile>\.swayantra\leases\` through the
 *     platform's state primitives (the protected user-and-SYSTEM DACL,
 *     `LockFileEx`, the atomic replace). Claiming it is single-use under the
 *     `claims` lock: read, removed, then a `<nonce>.used` marker.
 *
 * Import rule: part of the hook graph: Node built-ins, `@governagents/connectors/hooks`,
 * `@governagents/policy/commands` (the broker rewrite) and the hook's and the platform's pure modules (types only
 * from `../platform/host`).
 */
import { readdirSync, statSync, unlinkSync } from 'node:fs';
import * as nodePath from 'node:path';
import { rewriteLeaseCommand, type HookDecisionV2, type HookEventV2 } from '@governagents/connectors/hooks';
import { parseCommand } from '@governagents/policy/commands';
import { isWindowsHookLauncherName, windowsHookLauncherPath } from '../platform/state-dir';
import type { PrivateFiles } from '../platform/host';
import { envGetInsensitive, fromGitBashForm, resolveWindowsProgram, toGitBashPath } from '../platform/windows-resolve';
import { windowsShellFor } from './ecd-windows';
import type { ClaimResult, ExecLease } from './exec-lease';

const W = nodePath.win32;

/** PowerShell's flags for the command, as Claude Code starts its PowerShell tool (profiles not loaded, process-scope bypass). */
export const POWERSHELL_LEASE_FLAGS: readonly string[] = ['-NoProfile', '-ExecutionPolicy', 'Bypass'];
/** This hook's own nonces and the broker's `swyl_` lease nonces (7.2.1): one nonce serves both. */
const NONCE = /^(?:[a-z2-7]{32}|swyl_[A-Za-z0-9]{38})$/;

// ---------------------------------------------------------------------------
// The shell and its binary
// ---------------------------------------------------------------------------

export type WindowsLeaseShell = { kind: 'bash' | 'powershell'; path: string };

/** What the hook can ask the OS to find the shells (the platform's folders; the hook's environment for `PATH`). */
export interface WindowsShellHost {
  env: Readonly<Record<string, string | undefined>>;
  /** `FOLDERID_System` (`C:\Windows\System32`). */
  systemDir(): string | null;
  /** Program Files from the platform's known-folder API, never from the inherited environment. */
  programFiles?(): string | null;
  /** Whether a Windows path is a regular file. */
  isFile(p: string): boolean;
}

/** The node:fs and platform form of `WindowsShellHost`. */
export function nodeShellHost(env: Readonly<Record<string, string | undefined>>, systemDir: () => string | null, programFiles?: () => string | null): WindowsShellHost {
  return { env, systemDir, programFiles, isFile: (p) => { try { return statSync(p).isFile(); } catch { return false; } } };
}

/** The binary of the shell `event` runs in, or why there is none. */
export function windowsLeaseShell(event: Pick<HookEventV2, 'runtime' | 'toolName'>, host: WindowsShellHost): { ok: true; shell: WindowsLeaseShell } | { ok: false; reason: string } {
  const { shell } = windowsShellFor(event);
  const onPath = (name: string): string | null => {
    const r = resolveWindowsProgram(name, { env: host.env, cwd: null, shell: 'powershell', fs: { kind: (p) => { const w = fromGitBashForm(p); return w && host.isFile(w) ? 'file' : null; } } });
    return r.kind === 'found' ? fromGitBashForm(r.path) : null;
  };
  if (shell === 'bash') {
    const set = envGetInsensitive(host.env, 'CLAUDE_CODE_GIT_BASH_PATH');
    if (set !== undefined) {
      return set && W.isAbsolute(set) && /\.exe$/i.test(set) && host.isFile(set) ? { ok: true, shell: { kind: 'bash', path: W.normalize(set) } } : { ok: false, reason: `CLAUDE_CODE_GIT_BASH_PATH (${set.slice(0, 120)}) is not a bash.exe that exists` };
    }
    const programFiles = host.programFiles?.();
    const installed = programFiles && /^[A-Za-z]:\\/.test(programFiles) ? W.join(programFiles, 'Git', 'bin', 'bash.exe') : null;
    if (installed && host.isFile(installed)) return { ok: true, shell: { kind: 'bash', path: installed } };
    const git = onPath('git.exe');
    const bash = git ? W.join(W.dirname(W.dirname(git)), 'bin', 'bash.exe') : null;
    if (bash && host.isFile(bash)) return { ok: true, shell: { kind: 'bash', path: bash } };
    return { ok: false, reason: 'Git Bash was not found (set CLAUDE_CODE_GIT_BASH_PATH, as Claude Code documents, or put Git for Windows on PATH)' };
  }
  if (shell === 'powershell') {
    const pwsh = onPath('pwsh.exe');
    if (pwsh) return { ok: true, shell: { kind: 'powershell', path: pwsh } };
    const sys = host.systemDir();
    const legacy = sys ? W.join(sys, 'WindowsPowerShell', 'v1.0', 'powershell.exe') : null;
    if (legacy && host.isFile(legacy)) return { ok: true, shell: { kind: 'powershell', path: legacy } };
    return { ok: false, reason: 'neither pwsh.exe on PATH nor Windows PowerShell under the System folder was found' };
  }
  return { ok: false, reason: `the shell ${event.runtime} runs this tool's commands in on Windows is not known yet (the Windows capture records it)` };
}

/** The argv the wrapper runs: `[bash.exe, -c, command]` or `[pwsh.exe, …flags, -EncodedCommand, base64]`. */
export function windowsLeaseArgv(shell: WindowsLeaseShell, command: string): string[] {
  if (shell.kind === 'bash') return [shell.path, '-c', command];
  return [shell.path, ...POWERSHELL_LEASE_FLAGS, '-EncodedCommand', Buffer.from(command, 'utf16le').toString('base64')];
}

/** The command a lease argv runs, read back (`-c <command>`, or `-EncodedCommand` decoded); null for any other argv. */
export function windowsLeaseCommandOf(argv: readonly string[]): string | null {
  if (argv.length === 3 && argv[1] === '-c') return argv[2]!;
  const flags = argv.slice(1, 1 + POWERSHELL_LEASE_FLAGS.length);
  if (argv.length === 3 + POWERSHELL_LEASE_FLAGS.length && flags.every((f, i) => f === POWERSHELL_LEASE_FLAGS[i]) && argv[argv.length - 2] === '-EncodedCommand') {
    const b64 = argv[argv.length - 1]!;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4) return null;
    const text = Buffer.from(b64, 'base64').toString('utf16le');
    return Buffer.from(text, 'utf16le').toString('base64') === b64 ? text : null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// The rewritten command
// ---------------------------------------------------------------------------

const PLAIN_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/;
/** One word for Git Bash: as is when plain, else single-quoted (`'` written as `'\''`). */
export function bashQuote(word: string): string {
  return PLAIN_WORD.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`;
}
const PS_TYPOGRAPHIC = /[‘’‚‛]/;
/** One word for PowerShell, single-quoted (`'` doubled); null when it holds a quote PowerShell also reads as `'`, or a NUL. */
export function powerShellQuote(word: string): string | null {
  if (PS_TYPOGRAPHIC.test(word) || word.includes('\0')) return null;
  return `'${word.replace(/'/g, "''")}'`;
}

const BASH_PREFIX = `MSYS2_ARG_CONV_EXCL='*'`;
const PS_PREFIX = '& { & ';
const nativeLauncher = (binary: string) => windowsHookLauncherPath(binary);
const isNativeLauncher = (binary: string) => /^[A-Za-z]:\\/.test(binary) && isWindowsHookLauncherName(binary);

/** The command the runtime runs instead of the one the model wrote, in the shell's own form; null when it cannot be quoted. */
export function windowsLeaseCommand(opts: { shell: WindowsLeaseShell['kind']; self: string; nonce: string; argv: readonly string[] }): string | null {
  if (!NONCE.test(opts.nonce) || !/^[A-Za-z]:\\/.test(opts.self)) return null;
  const launcher = nativeLauncher(opts.self);
  if (opts.shell === 'bash') {
    return [BASH_PREFIX, ...[launcher, 'exec', '--lease', opts.nonce, '--', ...opts.argv].map(bashQuote)].join(' ');
  }
  const self = powerShellQuote(launcher);
  const shellPath = powerShellQuote(opts.argv[0] ?? '');
  if (!self || !shellPath || opts.argv.slice(1).some((a) => !/^[A-Za-z0-9+/=-]+$/.test(a))) return null;
  // `'--'` quoted: a bare `--` is PowerShell's end-of-parameters token, which some versions drop on the way to a native program.
  return `${PS_PREFIX}${self} exec --lease ${opts.nonce} '--' ${shellPath} ${opts.argv.slice(1).join(' ')} }`;
}

/** The POSIX words of a `bashQuote`d line (plain words, `'…'`, `\'`, single spaces); null for anything else. */
function bashWords(text: string): string[] | null {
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
 * A Windows lease rewrite read back exactly: the nonce, the argv and the command the model wrote. Null for any other
 * text, including one that only looks similar.
 */
export function unwrapWindowsLeaseCommand(text: string): { nonce: string; argv: string[]; original: string; shell: 'bash' | 'powershell' } | null {
  if (typeof text !== 'string' || text.length > 1_048_576) return null;
  if (text.startsWith(`${BASH_PREFIX} `)) {
    const w = bashWords(text.slice(BASH_PREFIX.length + 1));
    if (!w) return null;
    const i = 0;
    if (!isNativeLauncher(w[i] ?? '')) return null;
    if (w[i + 1] !== 'exec' || w[i + 2] !== '--lease' || !NONCE.test(w[i + 3] ?? '') || w[i + 4] !== '--') return null;
    const argv = w.slice(i + 5);
    const original = windowsLeaseCommandOf(argv);
    if (original === null || argv[1] !== '-c' || !W.isAbsolute(argv[0]!)) return null;
    return { nonce: w[i + 3]!, argv, original, shell: 'bash' };
  }
  if (text.startsWith(PS_PREFIX) && text.endsWith(' }')) {
    const m = /^('(?:[^'‘’‚‛]|'')*') exec --lease ([a-z2-7]{32}|swyl_[A-Za-z0-9]{38}) '--' ('(?:[^'‘’‚‛]|'')*') ((?:[A-Za-z0-9+/=-]+ ?)+) \}$/.exec(text.slice(PS_PREFIX.length));
    if (!m) return null;
    const unq = (q: string) => q.slice(1, -1).replace(/''/g, "'");
    if (!isNativeLauncher(unq(m[1]!))) return null;
    const argv = [unq(m[3]!), ...m[4]!.trim().split(' ')];
    const original = windowsLeaseCommandOf(argv);
    if (original === null || !W.isAbsolute(argv[0]!)) return null;
    return { nonce: m[2]!, argv, original, shell: 'powershell' };
  }
  return null;
}

// ---------------------------------------------------------------------------
// The broker lease's nonce
// ---------------------------------------------------------------------------

/**
 * The broker lease's one-time `SWAYANTRA_LEASE=<nonce>` in the form of the shell the
 * runtime runs the command in, from the documented shell table (`windowsShellFor`):
 *
 *   - Git Bash: the POSIX form on the credential-using segment (`rewriteLeaseCommand`, segment-scoped);
 *   - PowerShell: `$env:SWAYANTRA_LEASE='<nonce>'; <command>`;
 *   - cmd: `set "SWAYANTRA_LEASE=<nonce>" && <command>`.
 *
 * PowerShell and cmd set the variable for the rest of the session, so their form is written only for a command of
 * one segment with one lease: in `npm test; git push` the assignment would reach `npm test` too, and the parser that
 * finds segments is the POSIX one. Anything else, and a shell that is not known, is refused, so the call is denied
 * rather than run without its credential. The nonce is bound to the lease and the exact argv and expires with the
 * command, so one left behind in a persistent PowerShell session opens nothing else.
 */
export function windowsBrokerLeaseRewrite(command: string, leases: NonNullable<HookDecisionV2['leases']>, shell: 'bash' | 'powershell' | 'cmd' | 'unknown'): { ok: true; command: string } | { ok: false; reason: string } {
  const refuse = (why: string) => ({ ok: false as const, reason: `governagents hook: this call needs a credential lease, and ${why}; it is denied rather than run without its credential` });
  if (!leases.length) return { ok: true, command };
  if (shell === 'bash') {
    try { return { ok: true, command: rewriteLeaseCommand(command, leases) }; } catch (e) { return refuse(`the lease cannot be placed in this command (${e instanceof Error ? e.message : 'parse error'})`); }
  }
  if (shell === 'unknown') return refuse('the shell this tool runs its commands in on Windows is not known, so the lease cannot be placed');
  const name = shell === 'powershell' ? 'PowerShell' : 'cmd';
  const nonce = leases[0]!.nonce;
  if (leases.length !== 1 || (leases[0]!.segment ?? 0) !== 0 || !/^swyl_[A-Za-z0-9]{38}$/.test(nonce)) return refuse(`a ${name} command takes one lease on its only command`);
  const parsed = parseCommand(command);
  if (!parsed.ok || parsed.segments.length !== 1) return refuse(`a compound ${name} command would hand the lease to every part of it; run the credential-using command on its own`);
  return { ok: true, command: shell === 'powershell' ? `$env:SWAYANTRA_LEASE='${nonce}'; ${command}` : `set "SWAYANTRA_LEASE=${nonce}" && ${command}` };
}

// ---------------------------------------------------------------------------
// The lease store
// ---------------------------------------------------------------------------

/** `<profile>\.swayantra\leases`. */
export function windowsLeaseDir(files: PrivateFiles, stateDir: string): string {
  return files.path.join(stateDir, 'leases');
}

/** Write a lease, private to the account (created with the protected DACL, then renamed into place). */
export function writeWindowsLease(files: PrivateFiles, dir: string, lease: ExecLease): { ok: true; file: string } | { ok: false; reason: string } {
  const problem = files.ensureDir(dir);
  if (problem) return { ok: false, reason: `the leases directory is not usable (${problem})` };
  const file = files.path.join(dir, `${lease.nonce}.json`);
  return files.atomicReplace(file, `${JSON.stringify(lease)}\n`) ? { ok: true, file } : { ok: false, reason: `${file} could not be written` };
}

/** Remove leases and markers older than twice the lease lifetime (at most 256 entries looked at). Never throws. */
export function sweepWindowsLeases(dir: string, nowMs: number, ttlMs: number): number {
  let removed = 0;
  let names: string[] = [];
  try { names = readdirSync(dir).slice(0, 256); } catch { return 0; }
  for (const name of names) {
    if (!/^\.?(?:[a-z2-7]{32}|swyl_[A-Za-z0-9]{38})\.(?:json|used)(?:\.[A-Za-z0-9.]+\.tmp)?$/.test(name)) continue;
    const file = W.join(dir, name);
    try {
      if (nowMs - statSync(file).mtimeMs > ttlMs * 2) { unlinkSync(file); removed += 1; }
    } catch { /* gone already */ }
  }
  return removed;
}

export interface WindowsClaimOptions {
  nowMs: number;
  /** Delete a file (`DeleteFileW` through `node:fs` by default); false when it could not be removed. */
  remove?: (file: string) => boolean;
  /** The lease parser (`parseLease` of `./exec-lease.ts`, with Windows paths). */
  parse: (v: unknown) => ExecLease | null;
}

/**
 * Take the lease for `nonce`, once, under the `claims` lock (`LockFileEx`, released by the OS if the wrapper dies):
 * the file must be private to the account; it is read, removed (a lease that cannot be removed refuses, so it can never
 * run twice) and a `<nonce>.used` marker is left, so a second claim says the lease was used.
 */
export function claimWindowsLease(files: PrivateFiles, stateDir: string, nonce: string, opts: WindowsClaimOptions): ClaimResult {
  if (!NONCE.test(nonce)) return { ok: false, reason: 'the lease nonce is not one this hook writes' };
  const dir = windowsLeaseDir(files, stateDir);
  const never = `no lease ${nonce} (it was never written, or it expired and was removed)`;
  const dirProblem = files.checkDir(dir);
  if (dirProblem) return { ok: false, reason: /does not exist/.test(dirProblem) ? never : `no lease ${nonce}: ${dirProblem}` };
  const remove = opts.remove ?? ((f: string) => { try { unlinkSync(f); return true; } catch { return false; } });
  const file = files.path.join(dir, `${nonce}.json`);
  const used = files.path.join(dir, `${nonce}.used`);
  const taken = files.withLock(files.path.join(dir, 'claims'), (): ClaimResult | { text: string } => {
    const c = files.checkFile(file);
    if (!c.ok) {
      if (!c.missing) return { ok: false, reason: `the lease ${nonce} is not private to this account (${c.reason})` };
      return { ok: false, reason: files.checkFile(used).ok ? `the lease ${nonce} was already used; a lease runs its command once` : never };
    }
    if (c.size > 262_144) return { ok: false, reason: `the lease ${nonce} is too large` };
    const text = files.readText(file, { maxBytes: 262_144 });
    if (!remove(file)) return { ok: false, reason: `the lease ${nonce} could not be removed, so it is not run (it could run twice)` };
    files.atomicReplace(used, '');
    return text === null ? { ok: false, reason: `the lease ${nonce} could not be read` } : { text };
  });
  if (taken === null) return { ok: false, reason: `the lease ${nonce} could not be claimed (the leases lock was not taken)` };
  if ('ok' in taken) return taken;
  let parsed: unknown;
  try { parsed = JSON.parse(taken.text); } catch { parsed = null; }
  const lease = opts.parse(parsed);
  if (!lease || lease.nonce !== nonce) return { ok: false, reason: `the lease ${nonce} is not a lease this hook writes` };
  if (opts.nowMs > lease.expiresAt) return { ok: false, reason: `the lease ${nonce} expired at ${new Date(lease.expiresAt).toISOString()}` };
  if (lease.createdAt > opts.nowMs + 60_000) return { ok: false, reason: `the lease ${nonce} was written in the future (check the clock)` };
  return { ok: true, lease };
}

/** Whether a lease's paths are Windows paths (the cwd and the shell), as a Windows lease writes them. */
export function isWindowsLeasePath(p: string): boolean {
  return W.isAbsolute(p) && toGitBashPath(p) !== null;
}
