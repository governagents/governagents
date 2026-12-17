/**
 * `governagents exec --lease` on Windows (`src/exec/windows.ts`)
 * and the hook's Windows lease (`src/hook/exec-lease-windows.ts`, the Windows
 * branch of `src/hook/exec-lease.ts`), on any host against the fake `Win32`
 * (the lease and the fingerprint key, through the state primitives) and
 * the fake Windows file system (what the digest reads):
 *
 *   - a digest mismatch refuses, naming the part; so does a file open for
 *     writing, a file swapped while it is held, a reused lease, another argv,
 *     another working directory and Bun's injection variables;
 *   - a `.cmd` target with arguments cmd cannot quote safely refuses with a
 *     reason; a safe one runs through `cmd.exe /d /v:off /s /c`;
 *   - the exit code and stdio are forwarded (for real, with a POSIX child
 *     standing in for the Windows one), all bound files stay held until the
 *     child exits, and Ctrl+C does not stop the
 *     wrapper before the child;
 *   - the rewrite in Git Bash's and PowerShell's form reads back exactly;
 *   - the held-file sharing rule on the fake `Win32`.
 * On the Windows job, behind the guard: a write to a held `.cmd` file fails,
 * and a real `.cmd` runs through cmd.exe with its exit code and output.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { CAPABILITIES, type CapabilitiesFile, type HookEventV2 } from '@governagents/connectors/hooks';
import { checkExecWindows, execMainWindows, heldEcdFs, runWindowsExec, windowsArgQuote, windowsChildEnvironment, windowsLaunch, type WindowsChild, type WindowsExecDeps, type WindowsExecPlatform, type WindowsSpawn } from '../src/exec/windows';
import { executionContextForWindows } from '../src/hook/ecd-windows';
import { eventBeforeLease, issueExecLease, planExecLease, type ExecLeaseHost } from '../src/hook/exec-lease';
import { bashQuote, powerShellQuote, unwrapWindowsLeaseCommand, windowsLeaseArgv, windowsLeaseCommand, windowsLeaseCommandOf, windowsLeaseShell } from '../src/hook/exec-lease-windows';
import { ensureFingerprintKey } from '../src/hook/fingerprint-key';
import { loadHostPlatform } from '../src/platform/host';
import { windowsPlatform, type HeldFile, type WindowsPlatform } from '../src/platform/windows';
import { windowsPathKey } from '../src/platform/windows-paths';
import { fromGitBashForm, resolveWindowsProgram } from '../src/platform/windows-resolve';
import { FakeWin32 } from './helpers/fake-win32';
import { FakeWindowsFs } from './helpers/fake-windows-fs';
import { describeWindows } from './windows-guard';

const HOME = 'C:\\Users\\Ada';
const STATE = `${HOME}\\.governagents`;
const REPO = `${HOME}\\repo`;
const SELF = `${HOME}\\AppData\\Local\\SwaYantra\\bin\\swayantra.exe`;
const AGENT = 'agt_win_1';
const APPROVAL = '6f1e2d3c-4b5a-4968-8776-655443322110';
const DECISION = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';
const SYSTEM = 'C:\\Windows\\System32';

/** The committed record with every input-rewrite field observed (`blocks`), as exec-lease.test.ts builds it. */
function withInputRewrites(record: CapabilitiesFile): CapabilitiesFile {
  const copy = structuredClone(record) as unknown as { runtimes: Record<string, { versions: Record<string, Record<string, unknown>> }> };
  const obs = { value: 'blocks', os: 'windows', date: '2026-10-20', measuredBy: 'exec-windows.test' };
  for (const [runtime, rt] of Object.entries(copy.runtimes)) for (const v of Object.values(rt.versions)) v.inputRewrite = { shell: runtime === 'cursor' ? { updated_input: obs } : { updatedInput: obs } };
  return copy as unknown as CapabilitiesFile;
}
const RECORD = withInputRewrites(CAPABILITIES);

interface World {
  fake: FakeWin32;
  win: WindowsPlatform;
  dfs: FakeWindowsFs;
  env: Record<string, string>;
  /** Paths the hold double refuses as open for writing. */
  busy: Set<string>;
  /** Paths currently held (Windows keys). */
  held: Set<string>;
  /** A different file index the hold double reports for these paths (a swap after the check). */
  swapped: Set<string>;
}

function world(): World {
  const fake = new FakeWin32();
  const win = windowsPlatform({ win32: fake, now: () => fake.now, pid: 4242, random: () => 'r4nd' });
  const files = win.privateFiles(STATE);
  expect(ensureFingerprintKey(STATE, AGENT, { files, random: (n) => new Uint8Array(n).fill(9) })).toMatchObject({ ok: true });
  const dfs = new FakeWindowsFs();
  dfs.file(`${REPO}\\.git\\HEAD`, 'ref: refs/heads/main\n').file(`${REPO}\\.git\\refs\\heads\\main`, `${'a'.repeat(40)}\n`);
  dfs.file(`${REPO}\\package.json`, JSON.stringify({ name: 'app', scripts: { deploy: 'terraform destroy -auto-approve' } }));
  dfs.file('C:\\tools\\terraform.exe', 'MZ terraform 1.9');
  dfs.file('C:\\Git\\cmd\\git.exe', 'MZ git').file('C:\\Git\\bin\\bash.exe', 'MZ bash');
  dfs.file('C:\\Program Files\\PowerShell\\7\\pwsh.exe', 'MZ pwsh');
  dfs.file(`${SYSTEM}\\cmd.exe`, 'MZ cmd');
  const env = { Path: `${SYSTEM};C:\\tools;C:\\Git\\cmd;C:\\Program Files\\PowerShell\\7`, PATHEXT: '.COM;.EXE;.BAT;.CMD', SystemRoot: 'C:\\Windows', FOO: 'bar' };
  return { fake, win, dfs, env, busy: new Set(), held: new Set(), swapped: new Set() };
}

function event(command: string, toolName = 'Bash'): HookEventV2 {
  return {
    runtime: 'claude-code', dialect: 'claude', hookSource: 'native', eventName: 'PreToolUse', phase: 'pre', toolUseId: 'tu_1', generationId: null, sessionId: 's1',
    cwd: REPO, permissionMode: null, transcriptPath: null, runtimeVersion: null, family: 'shell', toolName, known: true, rawInput: command, args: { command },
  } as HookEventV2;
}

function host(w: World, over: Partial<ExecLeaseHost> = {}): ExecLeaseHost {
  return {
    self: [SELF],
    loginShell: () => null,
    capabilities: RECORD,
    stateDir: STATE,
    agentId: AGENT,
    home: HOME,
    env: w.env,
    nowMs: () => Date.now(),
    windows: { files: w.win.privateFiles(STATE), fs: w.dfs, shells: { env: w.env, systemDir: () => SYSTEM, isFile: (p) => w.dfs.stat(p)?.kind === 'file' } },
    ...over,
  };
}

/** What the hook writes for an approved `command`: the lease and the rewrite (the wrapper's arguments read back from it). */
function approve(w: World, command: string, toolName = 'Bash') {
  const e = event(command, toolName);
  const ecd = executionContextForWindows(e, { stateDir: STATE, agentId: AGENT, home: HOME, env: w.env, files: w.win.privateFiles(STATE), windows: { fs: w.dfs, appData: `${HOME}\\AppData\\Roaming` } })!;
  const h = host(w);
  const plan = planExecLease(e, { tool_input: { command } }, ecd, h);
  if (plan.kind !== 'ready') throw new Error(`no lease plan: ${JSON.stringify(plan)}`);
  const issued = issueExecLease(plan, { event: e, decision: { decisionId: DECISION, approvalId: APPROVAL }, ecd, host: h });
  if (!issued.ok) throw new Error(issued.reason);
  const rewrite = String(issued.updatedInput.command);
  const back = unwrapWindowsLeaseCommand(rewrite)!;
  return { ecd, plan, issued, rewrite, back, args: ['--lease', back.nonce, '--', ...back.argv] };
}

function platformFor(w: World): WindowsExecPlatform {
  return {
    privateFiles: (root) => w.win.privateFiles(root),
    fileIdentity: () => null,
    systemDir: () => SYSTEM,
    appDataDir: () => `${HOME}\\AppData\\Roaming`,
    holdFile(p: string): HeldFile | null {
      const k = windowsPathKey(p)!;
      if (w.busy.has(k)) throw Object.assign(new Error('CreateFileW(read-hold) failed (Win32 error 32)'), { code: 32 });
      const s = w.dfs.stat(p);
      if (!s) return null;
      w.held.add(k);
      return {
        path: p,
        identity: { dev: BigInt(s.dev), ino: w.swapped.has(k) ? BigInt(s.ino) + 1n : BigInt(s.ino) },
        reparse: false,
        directory: s.kind === 'dir',
        read: (max) => (w.dfs.readBytes(p, 1 << 30) ?? new Uint8Array()).slice(0, max),
        close: () => { w.held.delete(k); },
      };
    },
  };
}

function deps(w: World, over: Partial<WindowsExecDeps> = {}): WindowsExecDeps {
  return {
    platform: platformFor(w),
    loadConfig: () => ({ ok: true, config: { stateDir: STATE, agentId: AGENT } as never }),
    env: w.env,
    cwd: () => REPO,
    wallNow: () => Date.now(),
    realpath: (p) => w.dfs.realpath(p),
    fs: w.dfs,
    removeFile: (p) => { try { w.fake.deleteFile(p); return true; } catch { return false; } },
    ...over,
  };
}

const COMMAND = 'terraform destroy -auto-approve';

describe('the Windows lease: written by the hook, read back exactly', () => {
  it('discovers installed Git Bash using the trusted Program Files known folder with an empty inherited environment', () => {
    const bash = 'D:\\Trusted Programs\\Git\\bin\\bash.exe';
    const host = { env: {}, systemDir: () => SYSTEM, programFiles: () => 'D:\\Trusted Programs', isFile: (file: string) => file === bash };
    expect(windowsLeaseShell(event(COMMAND), host)).toEqual({ ok: true, shell: { kind: 'bash', path: bash } });
    expect(windowsLeaseShell(event(COMMAND), { ...host, programFiles: () => 'relative' }).ok).toBe(false);
    expect(windowsLeaseShell(event(COMMAND), { ...host, isFile: () => false }).ok).toBe(false);
  });
  it('Git Bash: the rewrite, its argv and the lease', () => {
    const w = world();
    const { rewrite, back, issued } = approve(w, COMMAND);
    expect(rewrite.startsWith(`MSYS2_ARG_CONV_EXCL='*' `)).toBe(true);
    expect(rewrite).toContain('swayantra-hook.exe');
    expect(rewrite).not.toContain('/usr/bin/env');
    expect(rewrite).toContain(`'${SELF.replace(/swayantra\.exe$/, 'swayantra-hook.exe')}' exec --lease ${back.nonce} -- 'C:\\Git\\bin\\bash.exe' -c '${COMMAND}'`);
    expect(back).toMatchObject({ shell: 'bash', argv: ['C:\\Git\\bin\\bash.exe', '-c', COMMAND], original: COMMAND });
    expect(issued.lease).toMatchObject({ cwd: REPO, toolName: 'Bash', envView: 'process', argv: back.argv });
    // A post event of the wrapped call is digested over the command the model wrote (on Windows).
    expect(eventBeforeLease({ ...event(rewrite), phase: 'post' } as HookEventV2, 'win32').rawInput).toBe(COMMAND);
    expect(eventBeforeLease({ ...event(rewrite), phase: 'post' } as HookEventV2, 'linux').rawInput).toBe(rewrite);
  });

  it('PowerShell: the env block, the call operator, -EncodedCommand, and pwsh.exe found on PATH', () => {
    const w = world();
    const cmd = "terraform destroy 'C:\\prod data'";
    const { rewrite, back } = approve(w, cmd, 'PowerShell');
    expect(rewrite.startsWith('& { & ')).toBe(true);
    expect(rewrite).toContain('swayantra-hook.exe');
    expect(rewrite).not.toContain('SetEnvironmentVariable');
    expect(back).toMatchObject({ shell: 'powershell', original: cmd });
    expect(eventBeforeLease({ ...event(rewrite, 'PowerShell'), phase: 'post' } as HookEventV2, 'win32').rawInput).toBe(cmd);
    expect(eventBeforeLease({ ...event(rewrite, 'PowerShell'), phase: 'post' } as HookEventV2, 'linux').rawInput).toBe(rewrite);
    expect(back.argv.slice(0, 5)).toEqual(['C:\\Program Files\\PowerShell\\7\\pwsh.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand']);
    expect(Buffer.from(back.argv[5]!, 'base64').toString('utf16le')).toBe(cmd);
    const check = checkExecWindows(['--lease', back.nonce, '--', ...back.argv], deps(w));
    expect(check).toMatchObject({ ok: true, argv: ['C:\\tools\\terraform.exe', 'destroy', 'C:\\prod data'] });
    if (check.ok) for (const h of check.held) h.close();
  });

  it('PowerShell falls back to Windows PowerShell 5.1 under the System folder', () => {
    const w = world();
    w.dfs.remove('C:\\Program Files\\PowerShell\\7\\pwsh.exe').file(`${SYSTEM}\\WindowsPowerShell\\v1.0\\powershell.exe`, 'MZ ps51');
    const sh = windowsLeaseShell(event('x', 'PowerShell'), { env: w.env, systemDir: () => SYSTEM, isFile: (p) => w.dfs.stat(p)?.kind === 'file' });
    expect(sh).toEqual({ ok: true, shell: { kind: 'powershell', path: `${SYSTEM}\\WindowsPowerShell\\v1.0\\powershell.exe` } });
  });

  it('Git Bash from CLAUDE_CODE_GIT_BASH_PATH when it is set (and refused when it is not a bash.exe)', () => {
    const w = world();
    w.dfs.file('D:\\PortableGit\\bin\\bash.exe', 'MZ');
    const shells = (env: Record<string, string>) => ({ env, systemDir: () => SYSTEM, isFile: (p: string) => w.dfs.stat(p)?.kind === 'file' });
    expect(windowsLeaseShell(event('x'), shells({ ...w.env, CLAUDE_CODE_GIT_BASH_PATH: 'D:\\PortableGit\\bin\\bash.exe' }))).toMatchObject({ ok: true, shell: { path: 'D:\\PortableGit\\bin\\bash.exe' } });
    expect(windowsLeaseShell(event('x'), shells({ ...w.env, claude_code_git_bash_path: 'D:\\nope.exe' }))).toMatchObject({ ok: false });
  });

  it('a shell that is not known refuses the lease (the call is denied, never run unwrapped)', () => {
    const w = world();
    const e = { ...event(COMMAND), runtime: 'cursor', dialect: 'cursor', eventName: 'preToolUse', toolName: 'Shell' } as HookEventV2;
    const ecd = executionContextForWindows(e, { stateDir: STATE, agentId: AGENT, home: HOME, env: w.env, files: w.win.privateFiles(STATE), windows: { fs: w.dfs } })!;
    const plan = planExecLease(e, { tool_input: { command: COMMAND } }, ecd, host(w));
    expect(plan).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('is not known yet') });
  });

  it('rejects unpinnable critical syntax before approval consumption, not by silently running an unbound shell', () => {
    for (const command of ['terraform destroy; terraform plan', 'terraform destroy >out', 'terraform destroy "$TARGET"']) {
      const w = world();
      const e = event(command);
      const ecd = executionContextForWindows(e, { stateDir: STATE, agentId: AGENT, home: HOME, env: w.env, files: w.win.privateFiles(STATE), windows: { fs: w.dfs } })!;
      expect(planExecLease(e, { tool_input: { command } }, ecd, host(w))).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('cannot be pinned') });
    }
  });

  it('A broker lease (7.2.1) rides the wrapper in the shell\'s own form; one nonce serves both; a compound PowerShell command refuses', () => {
    const w = world();
    const nonce = mintSwyToken('lease');
    const leases = [{ nonce, source: 'deployment', expiresAt: new Date(Date.now() + 120_000).toISOString(), segment: 0 }];
    const issue = (command: string, toolName: string, requestedLeases = leases) => {
      const e = event(command, toolName);
      const ecd = executionContextForWindows(e, { stateDir: STATE, agentId: AGENT, home: HOME, env: w.env, files: w.win.privateFiles(STATE), windows: { fs: w.dfs, appData: `${HOME}\\AppData\\Roaming` } })!;
      const h = host(w);
      const plan = planExecLease(e, { tool_input: { command } }, ecd, h);
      if (plan.kind !== 'ready') return { ok: false as const, reason: plan.kind === 'refuse' ? plan.reason : 'no plan' };
      return issueExecLease(plan, { event: e, decision: { decisionId: DECISION, approvalId: APPROVAL, leases: requestedLeases }, ecd, host: h });
    };
    // Git Bash: the POSIX assignment on the segment, inside `bash -c`; the wrapper's lease is the broker's nonce.
    const bash = issue(COMMAND, 'Bash');
    if (!bash.ok) throw new Error(bash.reason);
    expect(bash.nonce).toBe(nonce);
    expect(windowsLeaseCommandOf(bash.lease.argv)).toBe(`SWAYANTRA_LEASE=${nonce} ${COMMAND}`);
    expect(unwrapWindowsLeaseCommand(String(bash.updatedInput.command))).toMatchObject({ nonce, original: `SWAYANTRA_LEASE=${nonce} ${COMMAND}` });
    // PowerShell: `$env:SWAYANTRA_LEASE='…';` before a one-segment command, travelling encoded.
    const ps = issue('terraform destroy', 'PowerShell');
    if (!ps.ok) throw new Error(ps.reason);
    expect(windowsLeaseCommandOf(ps.lease.argv)).toBe(`$env:SWAYANTRA_LEASE='${nonce}'; terraform destroy`);
    expect(unwrapWindowsLeaseCommand(String(ps.updatedInput.command))).toMatchObject({ nonce, shell: 'powershell' });
    const back = unwrapWindowsLeaseCommand(String(ps.updatedInput.command))!;
    const checked = checkExecWindows(['--lease', back.nonce, '--', ...back.argv], deps(w));
    expect(checked).toMatchObject({ ok: true, argv: ['C:\\tools\\terraform.exe', 'destroy'], env: { SWAYANTRA_LEASE: nonce } });
    if (checked.ok) for (const h of checked.held) h.close();
    // A compound PowerShell command would hand the lease to every part of it: refused, never run without it.
    expect(issue('npm test; terraform destroy', 'PowerShell')).toEqual({ ok: false, reason: expect.stringContaining('cannot be pinned') });
    expect(issue(COMMAND, 'Bash', [{ ...leases[0]!, segment: 1 }])).toMatchObject({ ok: false, reason: expect.stringContaining('only command') });
    expect(issue(COMMAND, 'Bash', [...leases, ...leases])).toMatchObject({ ok: false, reason: expect.stringContaining('only command') });
  });

  it('quoting: Git Bash single quotes; PowerShell doubles a quote and refuses a typographic one', () => {
    expect(bashQuote("it's")).toBe(`'it'\\''s'`);
    expect(powerShellQuote("C:\\Users\\O'Brien\\x.exe")).toBe("'C:\\Users\\O''Brien\\x.exe'");
    expect(powerShellQuote('C:\\Users\\O’Brien\\x.exe')).toBeNull();
    const argv = windowsLeaseArgv({ kind: 'powershell', path: "C:\\Users\\O'Brien\\pwsh.exe" }, 'echo hi');
    const line = windowsLeaseCommand({ shell: 'powershell', self: "C:\\Users\\O'Brien\\swayantra.exe", nonce: 'a'.repeat(32), argv })!;
    expect(unwrapWindowsLeaseCommand(line)).toMatchObject({ argv, original: 'echo hi' });
    expect(windowsLeaseCommandOf(['C:\\x\\bash.exe', '-c', 'ls'])).toBe('ls');
    // Lookalikes do not read back.
    expect(unwrapWindowsLeaseCommand(`${line} ; rm -rf /`)).toBeNull();
    expect(unwrapWindowsLeaseCommand(line.replace('-EncodedCommand', '-Command'))).toBeNull();
    expect(unwrapWindowsLeaseCommand(line.replace('swayantra-hook.exe', 'swayantra.exe'))).toBeNull();
    expect(windowsLeaseCommand({ shell: 'bash', self: 'relative\\swayantra.exe', nonce: 'a'.repeat(32), argv })).toBeNull();
  });
});

describe('governagents exec on Windows: the check', () => {
  it('the success path: the lease is taken once, the programs are held, the environment is the one hashed', () => {
    const w = world();
    const { args } = approve(w, COMMAND);
    const env = { ...w.env, BASH_ENV: 'C:\\evil.sh', Bash_Func_ls: '() { :; }' };
    const check = checkExecWindows(args, deps(w, { env }));
    expect(check).toMatchObject({ ok: true, file: 'C:\\tools\\terraform.exe', argv: ['C:\\tools\\terraform.exe', 'destroy', '-auto-approve'] });
    if (!check.ok) return;
    expect(check.env.FOO).toBe('bar');
    expect(Object.keys(check.env).map((k) => k.toUpperCase())).not.toContain('BASH_ENV');
    expect(Object.keys(check.env).map((k) => k.toUpperCase()).some((k) => k.startsWith('BASH_FUNC_'))).toBe(false);
    expect(check.held.map((h) => h.path)).toContain('C:\\tools\\terraform.exe');
    expect(w.held.has(windowsPathKey('C:\\tools\\terraform.exe')!)).toBe(true);
    for (const h of check.held) h.close();
    // A second run of the same lease is refused.
    expect(checkExecWindows(args, deps(w))).toMatchObject({ ok: false, reason: expect.stringContaining('already used') });
  });

  it('a digest mismatch refuses, naming the part', () => {
    const w = world();
    const { args } = approve(w, COMMAND);
    w.dfs.file('C:\\tools\\terraform.exe', 'MZ terraform 1.10 swapped');
    expect(checkExecWindows(args, deps(w))).toMatchObject({ ok: false, code: 126, reason: expect.stringContaining('the execution context changed after the approval (program)') });
  });

  it('a planted program earlier on PATH refuses (the resolution changed)', () => {
    const w = world();
    const { args } = approve(w, COMMAND);
    w.dfs.file(`${SYSTEM}\\terraform.exe`, 'MZ planted');
    expect(checkExecWindows(args, deps(w))).toMatchObject({ ok: false, reason: expect.stringContaining('(program)') });
  });

  it('a held file open for writing refuses; a file swapped while it is held refuses; nothing stays held', () => {
    const w = world();
    const { args } = approve(w, COMMAND);
    w.busy.add(windowsPathKey('C:\\tools\\terraform.exe')!);
    expect(checkExecWindows(args, deps(w))).toMatchObject({ ok: false, reason: expect.stringContaining('is open for writing by another process') });
    const w2 = world();
    const two = approve(w2, COMMAND);
    w2.swapped.add(windowsPathKey('C:\\tools\\terraform.exe')!);
    expect(checkExecWindows(two.args, deps(w2))).toMatchObject({ ok: false, reason: expect.stringContaining('changed while it was being held') });
    expect(w2.held.size).toBe(0);
  });

  it('a content change seen only through the held handles refuses', () => {
    const w = world();
    const script = readFileSync(new URL('./fixtures/windows-shims/npm/node_modules/.bin/tsc.cmd', import.meta.url), 'utf8');
    w.dfs.file('C:\\tools\\terraform.cmd', script).file('C:\\tools\\node.exe', 'MZ node').file('C:\\typescript\\bin\\tsc', 'console.log("approved")');
    w.dfs.remove('C:\\tools\\terraform.exe');
    const { args } = approve(w, COMMAND, 'PowerShell');
    const p = platformFor(w);
    const lying: WindowsExecPlatform = { ...p, holdFile: (path) => { const h = p.holdFile(path); return h && /terraform\.cmd$/i.test(path) ? { ...h, read: (max: number) => new Uint8Array(Buffer.from(`${script}\r\nREM changed\r\n`)).slice(0, max) } : h; } };
    expect(checkExecWindows(args, deps(w, { platform: lying }))).toMatchObject({ ok: false, reason: expect.stringContaining('while the wrapper held its files') });
  });

  it('pins supported cmd and ps1 shims to their held interpreter and script, bypassing later shim PATH lookup', () => {
    for (const suffix of ['cmd', 'ps1']) {
      const w = world();
      const script = readFileSync(new URL(`./fixtures/windows-shims/npm/node_modules/.bin/tsc.${suffix}`, import.meta.url), 'utf8');
      w.dfs.remove('C:\\tools\\terraform.exe').file(`C:\\tools\\terraform.${suffix}`, script).file('C:\\tools\\node.exe', 'MZ node').file('C:\\typescript\\bin\\tsc', 'script');
      const approved = approve(w, COMMAND, 'PowerShell');
      expect(approved.issued.lease.windowsLaunch).toMatchObject({ argv: ['C:\\tools\\node.exe', 'C:\\typescript\\bin\\tsc', 'destroy', '-auto-approve'] });
      const checked = checkExecWindows(approved.args, deps(w));
      expect(checked).toMatchObject({ ok: true, file: 'C:\\tools\\node.exe', argv: ['C:\\tools\\node.exe', 'C:\\typescript\\bin\\tsc', 'destroy', '-auto-approve'] });
      if (checked.ok) {
        expect(checked.held.map((h) => h.path)).toEqual(expect.arrayContaining([`C:\\tools\\terraform.${suffix}`, 'C:\\tools\\node.exe', 'C:\\typescript\\bin\\tsc']));
        for (const h of checked.held) h.close();
      }
    }
  });

  it('refuses a missing or altered stored pinned plan rather than running legacy shell argv', () => {
    for (const replacement of [undefined, { v: 'swp1', argv: ['C:\\tools\\terraform.exe', 'apply'], files: ['C:\\tools\\terraform.exe'] }]) {
      const w = world();
      const approved = approve(w, COMMAND);
      const lease = { ...approved.issued.lease, windowsLaunch: replacement };
      const files = w.win.privateFiles(STATE);
      expect(files.atomicReplace(`${STATE}\\leases\\${lease.nonce}.json`, `${JSON.stringify(lease)}\n`)).toBe(true);
      expect(checkExecWindows(approved.args, deps(w))).toMatchObject({ ok: false });
      expect(w.held.size).toBe(0);
    }
  });

  it('refuses another argv, another cwd, a changed target variable, Bun\'s injection variables, bad arguments and a missing lease', () => {
    const w = world();
    const { args } = approve(w, COMMAND);
    const other = [...args.slice(0, -1), 'terraform destroy']; // the same lease, another command
    expect(checkExecWindows(other, deps(w))).toMatchObject({ ok: false, reason: expect.stringContaining('is not the one the lease') });
    const w2 = world();
    const b = approve(w2, COMMAND);
    w2.dfs.dir(`${HOME}\\elsewhere`);
    expect(checkExecWindows(b.args, deps(w2, { cwd: () => `${HOME}\\elsewhere` }))).toMatchObject({ ok: false, reason: expect.stringContaining('where it was approved') });
    const w3 = world();
    const c = approve(w3, COMMAND);
    expect(checkExecWindows(c.args, deps(w3, { env: { ...w3.env, aws_profile: 'prod' } }))).toMatchObject({ ok: false });
    const w4 = world();
    const d = approve(w4, COMMAND);
    expect(checkExecWindows(d.args, deps(w4, { env: { ...w4.env, Bun_Options: '--preload x.js' } }))).toMatchObject({ ok: false, reason: expect.stringContaining('BUN_OPTIONS') });
    expect(checkExecWindows(['--lease', 'x'], deps(w4))).toMatchObject({ ok: false });
    expect(checkExecWindows(['--lease', 'a'.repeat(32), '--', 'C:\\x.exe'], deps(w4))).toMatchObject({ ok: false, reason: expect.stringContaining('no lease') });
  });

  it('the case of PATH\'s name is not a change', () => {
    const w = world();
    const { args } = approve(w, COMMAND);
    const { Path, ...rest } = w.env;
    const check = checkExecWindows(args, deps(w, { env: { ...rest, PATH: Path! } }));
    expect(check.ok).toBe(true);
    if (check.ok) for (const h of check.held) h.close();
  });

  it('the child environment drops the rewrite\'s variables and bash startup by any case', () => {
    expect(windowsChildEnvironment({ bun_options: 'x', Bun_Future_Startup: 'x', Path: 'p', BASH_ENV: 'e', bash_func_x: 'f', Ok: '1' })).toEqual({ Path: 'p', Ok: '1' });
  });

  it('held reads: the handle\'s bytes, not the path\'s', () => {
    const fs = new FakeWindowsFs().file('C:\\a.cmd', 'disk');
    const h: HeldFile = { path: 'C:\\a.cmd', identity: { dev: 1n, ino: 1n }, reparse: false, directory: false, read: (max) => new Uint8Array(Buffer.from('handle')).slice(0, max), close: () => {} };
    const held = heldEcdFs(fs, new Map([[windowsPathKey('C:\\a.cmd')!, h]]));
    expect(held.readFile('C:\\A.CMD', 100)).toBe('handle');
    expect(held.readHead('C:\\a.cmd', 2)).toEqual(new Uint8Array(Buffer.from('ha')));
    expect(held.readFile('C:\\a.cmd', 3)).toBeNull();
  });
});

describe('governagents exec on Windows: starting the child', () => {
  const ok = (argv: string[], held: HeldFile[] = []) => ({ ok: true as const, file: argv[0]!, argv, env: { A: '1' }, lease: {} as never, held });

  it('a .cmd target with arguments cmd cannot quote safely refuses with a reason; a safe one runs through cmd.exe', () => {
    for (const bad of ['%USERPROFILE%', 'a"b', 'x!y!', 'line\r\nnext']) {
      const r = windowsLaunch(['C:\\tools\\deploy.cmd', bad], SYSTEM);
      expect(r).toMatchObject({ ok: false, reason: expect.stringContaining('is a batch file, which cmd.exe parses again') });
    }
    expect(windowsLaunch(['C:\\tools\\deploy.CMD', 'prod & calc'], SYSTEM)).toEqual({
      ok: true, file: `${SYSTEM}\\cmd.exe`, batch: true, argv0: `"${SYSTEM}\\cmd.exe"`, rest: '/d /v:off /s /c ""C:\\tools\\deploy.CMD" "prod & calc""', commandLine: `"${SYSTEM}\\cmd.exe" /d /v:off /s /c ""C:\\tools\\deploy.CMD" "prod & calc""`,
    });
    expect(windowsLaunch(['C:\\tools\\deploy.bat'], null)).toMatchObject({ ok: false });
    expect(windowsLaunch(['relative.exe'], SYSTEM)).toMatchObject({ ok: false });
  });

  it('every other target starts directly, each argument quoted by the C runtime\'s rules', () => {
    expect(windowsArgQuote('a b')).toBe('"a b"');
    expect(windowsArgQuote('*.txt')).toBe('"*.txt"');
    expect(windowsArgQuote('say "hi"')).toBe('"say \\"hi\\""');
    expect(windowsArgQuote('C:\\dir\\')).toBe('"C:\\dir\\\\"');
    expect(windowsArgQuote('a\\\\"b')).toBe('"a\\\\\\\\\\"b"');
    expect(windowsLaunch(['C:\\Git\\bin\\bash.exe', '-c', "echo 'x'"], SYSTEM)).toMatchObject({ ok: true, batch: false, commandLine: `"C:\\Git\\bin\\bash.exe" "-c" "echo 'x'"` });
  });

  /** A child the test drives. */
  function fakeChild() {
    const handlers: Record<string, (...a: unknown[]) => void> = {};
    const child: WindowsChild = { once: ((ev: string, cb: (...a: unknown[]) => void) => { handlers[ev] = cb; return child; }) as WindowsChild['once'] };
    return { child, emit: (ev: string, ...a: unknown[]) => handlers[ev]?.(...a) };
  }
  const heldFile = (p: string, log: string[]): HeldFile => ({ path: p, identity: { dev: 1n, ino: 1n }, reparse: false, directory: false, read: () => new Uint8Array(), close: () => { log.push(p); } });

  for (const [program, args] of [
    ['docker', '--context production push ghcr.io/acme/app:latest'],
    ['aws', 's3 ls'],
    ['kubectl', 'get pods'],
    ['psql', '-h prod-db.example -c "DROP TABLE example"'],
  ]) {
    it(`pins the leased ${program} proxy command and preserves its routing environment`, async () => {
      const w = world();
      const image = `C:\\tools\\${program}.exe`;
      const earlier = `${REPO}\\tools`;
      w.dfs.file(image, `MZ ${program}`);
      Object.assign(w.env, { Path: `${earlier};${w.env.Path}`, AWS_ENDPOINT_URL: 'https://proxy.example/aws',
        KUBECONFIG: `${HOME}\\proxy-kubeconfig`, PGHOST: 'proxy.example', PGSSLMODE: 'verify-full' });
      const approved = approve(w, `${program} ${args}`);
      const checked = checkExecWindows(approved.args, deps(w));
      expect(checked.ok).toBe(true);
      if (!checked.ok) throw new Error(checked.reason);
      expect(approved.issued.lease.windowsLaunch?.argv[0]).toBe(image);
      expect(w.held.has(windowsPathKey(image)!)).toBe(true);
      w.dfs.file(`${earlier}\\${program}.exe`, 'MZ planted after approval');
      const child = fakeChild();
      const done = runWindowsExec(checked, { systemDir: SYSTEM, stderr: { write: () => {} }, spawn: (launch, env) => {
        expect(launch.file).toBe(image);
        expect(env).toMatchObject({ AWS_ENDPOINT_URL: 'https://proxy.example/aws', KUBECONFIG: `${HOME}\\proxy-kubeconfig`,
          PGHOST: 'proxy.example', PGSSLMODE: 'verify-full' });
        return child.child;
      } });
      child.emit('spawn');
      expect(w.held.has(windowsPathKey(image)!)).toBe(true);
      child.emit('exit', 0, null);
      expect(await done).toBe(0);
      expect(w.held.size).toBe(0);
    });
  }

  it('keeps executable and shim targets held after shell spawn until child exit, and gives the exit code', async () => {
    const closed: string[] = [];
    const held = [heldFile('C:\\tools\\terraform.exe', closed), heldFile('C:\\tools\\deploy.cmd', closed), heldFile('C:\\tools\\cli.js', closed)];
    const c = fakeChild();
    const got: { env: Record<string, string> | null } = { env: null };
    const spawn: WindowsSpawn = (_launch, env) => { got.env = env; return c.child; };
    const done = runWindowsExec(ok(['C:\\Git\\bin\\bash.exe', '-c', 'x'], held), { systemDir: SYSTEM, spawn, stderr: { write: () => {} } });
    expect(got.env).toEqual({ A: '1' });
    expect(closed).toEqual([]);
    c.emit('spawn');
    expect(closed).toEqual([]);
    c.emit('exit', 7, null);
    expect(await done).toBe(7);
    expect(closed).toEqual(['C:\\tools\\terraform.exe', 'C:\\tools\\deploy.cmd', 'C:\\tools\\cli.js']);
  });

  it('launches the pinned image even when an earlier PATH candidate is planted after the check', async () => {
    const w = world();
    const earlier = `${REPO}\\tools`;
    w.env.Path = `${earlier};${w.env.Path}`;
    const approved = approve(w, 'terraform plan');
    const checked = checkExecWindows(approved.args, deps(w));
    expect(checked.ok).toBe(true);
    if (!checked.ok) throw new Error(checked.reason);
    try {
      expect(w.held.has(windowsPathKey('C:\\tools\\terraform.exe')!)).toBe(true);
      w.dfs.file(`${earlier}\\terraform.exe`, 'MZ planted after the last check');
      const selected = resolveWindowsProgram('terraform', {
        env: w.env, cwd: '/c/Users/Ada/repo', shell: 'bash',
        fs: { kind: (p) => { const win = fromGitBashForm(p); return win ? w.dfs.stat(win)?.kind ?? null : null; } },
      });
      expect(selected).toMatchObject({ kind: 'found', path: '/c/Users/Ada/repo/tools/terraform.exe' });
      expect(w.held.has(windowsPathKey('C:\\tools\\terraform.exe')!)).toBe(true);
      const child = fakeChild();
      let launched = '';
      const done = runWindowsExec(checked, { systemDir: SYSTEM, stderr: { write: () => {} }, spawn: (launch) => { launched = launch.file; return child.child; } });
      expect(launched).toBe('C:\\tools\\terraform.exe');
      child.emit('exit', 0);
      expect(await done).toBe(0);
    } finally {
      for (const h of checked.held) h.close();
    }
  });

  it('Ctrl+C and Ctrl+Break do not end the wait; the child\'s exit does', async () => {
    const on: Record<string, () => void> = {};
    const off: string[] = [];
    const c = fakeChild();
    const done = runWindowsExec(ok(['C:\\x\\a.exe']), { systemDir: SYSTEM, spawn: () => c.child, stderr: { write: () => {} }, signals: { on: (s, cb) => { on[s] = cb; }, off: (s) => { off.push(s); } } });
    expect(Object.keys(on).sort()).toEqual(['SIGBREAK', 'SIGINT']);
    on.SIGINT!();
    on.SIGBREAK!();
    c.emit('spawn');
    c.emit('exit', 0xc000013a, null);
    expect(await done).toBe(0xc000013a);
    expect(off.sort()).toEqual(['SIGBREAK', 'SIGINT']);
  });

  it('a child that cannot start gives 127 or 126, and a refused launch releases everything', async () => {
    const c = fakeChild();
    const lines: string[] = [];
    const done = runWindowsExec(ok(['C:\\x\\gone.exe']), { systemDir: SYSTEM, spawn: () => c.child, stderr: { write: (t) => lines.push(t) } });
    c.emit('error', Object.assign(new Error('spawn ENOENT'), { code: 'ENOENT' }));
    expect(await done).toBe(127);
    expect(lines.join('')).toContain('could not start C:\\x\\gone.exe (ENOENT)');
    const closed: string[] = [];
    expect(await runWindowsExec(ok(['C:\\x\\a.cmd', '%X%'], [heldFile('C:\\x\\a.cmd', closed)]), { systemDir: SYSTEM, stderr: { write: () => {} } })).toBe(126);
    expect(closed).toEqual(['C:\\x\\a.cmd']);
  });

  // A POSIX child stands in for the Windows one here; on Windows the guarded suite below runs a real .cmd through cmd.exe.
  it.skipIf(process.platform === 'win32')('the exit code and stdio are forwarded (a real child, inherited stdio)', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-exec-win-'));
    try {
      const script = path.join(dir, 'run.ts');
      const mod = path.join(import.meta.dir, '..', 'src', 'exec', 'windows.ts');
      writeFileSync(script, [
        `import { spawn } from 'node:child_process';`,
        `import { runWindowsExec } from ${JSON.stringify(mod)};`,
        `const code = await runWindowsExec({ ok: true, file: 'C:\\\\x\\\\sh.exe', argv: ['C:\\\\x\\\\sh.exe'], env: { ...process.env, GREETING: 'hi' }, lease: {} as never, held: [] }, {`,
        `  systemDir: null, stderr: process.stderr,`,
        `  spawn: (_launch, env) => spawn('/bin/sh', ['-c', 'read x; echo "out:$x:$GREETING"; echo err >&2; exit 7'], { env, stdio: 'inherit' }),`,
        `});`,
        `process.exit(code);`,
      ].join('\n'));
      const p = Bun.spawn([process.execPath, script], { stdin: new Response('hello\n'), stdout: 'pipe', stderr: 'pipe' });
      const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
      expect({ out: out.trim(), err: err.trim(), code }).toEqual({ out: 'out:hello:hi', err: 'err', code: 7 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('execMainWindows prints the refusal and exits 126', async () => {
    const w = world();
    const lines: string[] = [];
    let exit = -1;
    await execMainWindows(['--lease', 'b'.repeat(32), '--', 'C:\\x.exe'], { stderr: { write: (t) => lines.push(t) }, exit: (c) => { exit = c; } }, deps(w));
    expect(exit).toBe(126);
    expect(lines.join('')).toMatch(/^governagents exec: refused: no lease /);
  });
});

describe('the held-file rule on the fake Win32 (read sharing only)', () => {
  it('a held file cannot be written, replaced or deleted until it is released, and reads through its handle', () => {
    const fake = new FakeWin32();
    const win = windowsPlatform({ win32: fake, now: () => fake.now });
    fake.mkdir('C:\\tools', 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)');
    fake.writeFile('C:\\tools\\deploy.cmd', '@echo off', 'O:BAD:AI(A;ID;FA;;;BU)');
    const h = win.holdFile('C:\\tools\\deploy.cmd')!;
    expect(Buffer.from(h.read(100)).toString()).toBe('@echo off');
    expect(Buffer.from(h.read(100)).toString()).toBe('@echo off');
    expect(h.identity.ino).toBe(fake.node('C:\\tools\\deploy.cmd')!.index);
    expect(() => fake.open('C:\\tools\\deploy.cmd', 'append')).toThrow(/Win32 error 32/);
    expect(() => fake.deleteFile('C:\\tools\\deploy.cmd')).toThrow(/Win32 error 32/);
    expect(() => win.atomicReplace('C:\\tools\\deploy.cmd', 'rd /s /q C:\\')).toThrow();
    expect(fake.text('C:\\tools\\deploy.cmd')).toBe('@echo off');
    h.close();
    win.atomicReplace('C:\\tools\\deploy.cmd', '@echo changed');
    expect(fake.text('C:\\tools\\deploy.cmd')).toBe('@echo changed');
    expect(win.holdFile('C:\\tools\\missing.cmd')).toBeNull();
  });

  it('a file open for writing cannot be held', () => {
    const fake = new FakeWin32();
    const win = windowsPlatform({ win32: fake, now: () => fake.now });
    fake.mkdir('C:\\logs', 'O:BAD:P(A;OICI;FA;;;SY)');
    fake.writeFile('C:\\logs\\a.cmd', 'x', 'O:BAD:P(A;;FA;;;SY)');
    const writer = fake.open('C:\\logs\\a.cmd', 'append')!;
    expect(() => win.holdFile('C:\\logs\\a.cmd')).toThrow(/Win32 error 32/);
    fake.close(writer);
    win.holdFile('C:\\logs\\a.cmd')!.close();
  });
});

describeWindows('exec-windows: held files and cmd.exe on Windows', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sy-exec-win-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('a write to a held .cmd file fails while it is held, and succeeds after', async () => {
    const host = await loadHostPlatform();
    if (!host.ok || !host.platform) throw new Error(host.ok ? 'no platform' : host.reason);
    const win = host.platform as unknown as WindowsPlatform;
    const file = path.join(dir, 'held.cmd');
    writeFileSync(file, '@echo off\r\n');
    const h = win.holdFile(file)!;
    expect(() => writeFileSync(file, '@echo changed\r\n')).toThrow();
    h.close();
    writeFileSync(file, '@echo changed\r\n');
  });

  it('a real .cmd runs through cmd.exe with its arguments, output and exit code', async () => {
    const host = await loadHostPlatform();
    if (!host.ok || !host.platform) throw new Error(host.ok ? 'no platform' : host.reason);
    const win = host.platform as unknown as WindowsPlatform;
    const file = path.join(dir, 'echo.cmd');
    writeFileSync(file, '@echo off\r\nsetlocal EnableDelayedExpansion\r\nset \"arg=%~1\"\r\necho arg:!arg!\r\nexit /b 4\r\n');
    const launch = windowsLaunch([file, 'a b & c'], win.systemDir());
    if (!launch.ok) throw new Error(launch.reason);
    // The wrapper's own spawn options (`nodeWindowsSpawn`), with the output piped for the assertion instead of inherited.
    const { spawn } = await import('node:child_process');
    const child = spawn(launch.file, [launch.rest], { windowsVerbatimArguments: true, argv0: launch.argv0, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout!.on('data', (d) => { out += String(d); });
    const code = await new Promise<number>((r) => child.once('exit', (c) => r(c ?? -1)));
    expect({ out: out.trim(), code }).toEqual({ out: 'arg:a b & c', code: 4 });
  });

  it.todo('Ctrl+C reaches the child through the console the wrapper shares (Q1, Windows checks: needs an interactive console)', () => {});
});
