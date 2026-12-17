/**
 * Wait notifications on Windows. On any host, against the fake Win32 layer and a fake
 * spawner:
 *
 *   - the toast XML is escaped, with control and bidirectional-text
 *     characters removed, and is printable ASCII with no quote in its text;
 *   - no link token, no `syal_` prefix and no `swy<kind>_` token (2.4)
 *     appears in the toast text or the status line, and the status line is
 *     plain text (no terminal control sequence);
 *   - the spawn is Windows PowerShell by its absolute path under the system
 *     known folder, with `-NoProfile -NonInteractive -WindowStyle Hidden
 *     -EncodedCommand <base64 UTF-16LE>`, the text only inside the encoded
 *     command, started in the system folder with `SystemRoot` only;
 *   - the hook returns at its deadline while the notifier's process is still
 *     sleeping (macOS and Linux: in process, with a real sleeping child).
 *
 * On the Windows job only, behind the guard (`./windows-guard.ts`): a gated
 * call against the stub server, through the compiled windows-x64 test build
 * whose toast starts a fake PowerShell that sleeps for 5 s, still returns at
 * the hook deadline.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'bun:test';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { HOOK_ADAPTER_RUNTIMES, MCP_BRIDGE_RUNTIMES } from '@governagents/connectors/hooks';
import { composeWaitNotice, desktopCommand, fireAndForget, plainNoticeText, processNotifier, RUNTIME_NAMES, type DesktopCommand, type WaitNotice } from '../src/hook/notify';
import { cleanWindowsProcessParameters, decodeCommand, encodeCommand, MAX_TOAST_TEXT, POWERSHELL_APP_ID, POWERSHELL_TOAST_ARGS, powerShellPath, toastScript, toastText, toastXml, windowsToastCommand, windowsToastProvider, xmlEscape } from '../src/platform/notify-windows';
import { windowsPlatform } from '../src/platform/windows';
import { testOverridesForSandbox } from '../scripts/build-bin';
import { FakeWin32 } from './helpers/fake-win32';
import { AGENT_ID, TENANT, approvalStatus, decision, hookSandbox, json, startStub, type Stub } from './helpers/control-plane';
import { PRE_TOOL_USE, compiledTestBinary, spawnHook } from './helpers/hook';
import { describeWindows, windowsTestsEnabled } from './windows-guard';

const APPROVAL = '0b9c8d7e-1f2a-4b3c-9d4e-5f6a7b8c9d0e';
const SYSTEM = 'C:\\WINDOWS\\system32';
const POWERSHELL = 'C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\powershell.exe';
/** A link token, the old prefix and the 2.4 family: none may reach a notification. */
const TOKENISH = /syal_|swy[a-z]?_[0-9A-Za-z]/;
/** C0, DEL, C1, the bidirectional-text marks, embeddings, overrides and isolates, zero-width characters and the BOM. */
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/;

const notice = (over: Partial<WaitNotice> = {}): WaitNotice => ({ ...composeWaitNotice({ runtime: 'claude-code', toolName: 'Bash', approvalId: APPROVAL, channels: ['slack', 'email'], votesRequired: 2, waitSeconds: 50 }), ...over });
const fakeWindows = () => { const fake = new FakeWin32(); return { fake, win: windowsPlatform({ win32: fake, now: () => fake.now }) }; };
/** The script an encoded command carries, and the XML literal inside it. */
const scriptOf = (cmd: DesktopCommand) => decodeCommand(cmd.args.at(-1)!);
const xmlOf = (script: string) => /\$xml\.LoadXml\('([^']*)'\)/.exec(script)?.[1] ?? null;
/** The toast's two texts, decoded back from the XML (numeric references and the five entities). */
function textsOf(xml: string): string[] {
  const m = /^<toast><visual><binding template="ToastGeneric"><text>([^<]*)<\/text><text>([^<]*)<\/text><\/binding><\/visual><\/toast>$/.exec(xml);
  if (!m) throw new Error(`not the toast shape: ${xml}`);
  const decode = (s: string) => s.replace(/&#x([0-9A-F]+);/g, (_, h: string) => String.fromCodePoint(Number.parseInt(h, 16))).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  return [decode(m[1]!), decode(m[2]!)];
}

describe('the toast XML', () => {
  it('is escaped, printable ASCII, with control and bidirectional-text characters removed', () => {
    const hostile = 'a<b>&"c\'d \u0007bell \u001b[31mred\u001b[0m \u202eevil\u202c \u2066iso\u2069 \u200fmark \ufeffbom \u0085nel\u2028line \ud800lone 😀 ’quote‘ \u00e9';
    const xml = toastXml({ title: hostile, message: `${hostile}\n${hostile}` });
    expect(xml).toMatch(/^[\x20-\x7e]*$/);
    // no quote character inside the text: the only quotes are the template attribute's
    expect(xml.replace('template="ToastGeneric"', '')).not.toMatch(/["']/);
    const [title, message] = textsOf(xml);
    for (const t of [title!, message!]) {
      expect(t).not.toMatch(CONTROL_OR_BIDI);
      expect(t).not.toContain('\ud800');
      expect(t).not.toContain('[31m');
      expect(t).toContain('a<b>&"c\'d bell red evil iso mark bom nel line lone 😀 ’quote‘ é');
    }
    // the markup characters are entities, and everything outside printable ASCII a numeric reference
    expect(xml).toContain('a&lt;b&gt;&amp;&quot;c&apos;d');
    expect(xml).toContain('&#x1F600;');
    expect(xml).toContain('&#x2019;quote&#x2018;');
    expect(xml).not.toMatch(/&#x(?:202E|202C|2066|2069|200F|FEFF|85|7|1B|2028|D800);/);
  });

  it('carries the same title and message 1.4 composes for osascript and notify-send', () => {
    const n = notice();
    const mac = desktopCommand(n, 'darwin')!;
    const linux = desktopCommand(n, 'linux', () => true, {})!;
    const [title, message] = textsOf(toastXml(n));
    expect(title).toBe(n.title);
    expect(message).toBe(n.message);
    expect(mac.args.slice(-2)).toEqual([n.message, n.title]);
    expect(linux.args).toEqual([n.title, n.message]);
  });

  it('caps each text', () => {
    const long = 'x'.repeat(2_000);
    expect(Array.from(toastText(long))).toHaveLength(MAX_TOAST_TEXT);
    expect(toastText(long).endsWith('…')).toBe(true);
    const [title] = textsOf(toastXml({ title: long, message: 'm' }));
    expect(Array.from(title!)).toHaveLength(MAX_TOAST_TEXT);
  });

  it('xmlEscape writes the five markup characters as entities and nothing outside printable ASCII', () => {
    expect(xmlEscape(`<>&"'`)).toBe('&lt;&gt;&amp;&quot;&apos;');
    expect(xmlEscape('é\u00a0Ω')).toBe('&#xE9;&#xA0;&#x3A9;');
  });
});

describe('the PowerShell script', () => {
  it('holds the XML in one single-quoted literal, calls the toast notifier with PowerShell\'s AppUserModelID, and uses no cmdlet', () => {
    const xml = toastXml(notice());
    const script = toastScript(xml);
    expect(xmlOf(script)).toBe(xml);
    expect(script).toContain(`::CreateToastNotifier('${POWERSHELL_APP_ID}').Show($toast)`);
    expect(script).toContain('[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]');
    expect(POWERSHELL_APP_ID).toBe('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe');
    // no cmdlet (Verb-Noun), so no module is loaded from PSModulePath
    expect(script).not.toMatch(/\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b/);
    // printable ASCII only, and exactly the quotes the script's own literals use
    expect(script).toMatch(/^[\x20-\x7e\n]*$/);
    expect((script.match(/'/g) ?? []).length).toBe(6);
  });

  it('refuses text that could close the literal: a quote, or a typographic quote PowerShell reads as one', () => {
    expect(() => toastScript("<toast>'</toast>")).toThrow();
    expect(() => toastScript('<toast>\u2019</toast>')).toThrow();
    expect(() => toastScript('<toast>\n</toast>')).toThrow();
  });

  it('is encoded as UTF-16LE base64, which -EncodedCommand expects', () => {
    const script = toastScript(toastXml(notice()));
    const encoded = encodeCommand(script);
    expect(encoded).toMatch(/^[A-Za-z0-9+/]+=*$/);
    const bytes = Buffer.from(encoded, 'base64');
    expect(bytes.length).toBe(script.length * 2);
    expect([bytes[0], bytes[1]]).toEqual([0x24, 0x00]); // "$" in UTF-16LE
    expect(decodeCommand(encoded)).toBe(script);
  });
});

describe('the spawn', () => {
  it('is Windows PowerShell by its absolute path under the system known folder, with the encoded command only', () => {
    const { fake, win } = fakeWindows();
    const cmd = windowsToastProvider(win)(notice())!;
    expect(cmd.command).toBe(POWERSHELL);
    expect(cmd.args).toHaveLength(6);
    expect(cmd.args.slice(0, 5)).toEqual([...POWERSHELL_TOAST_ARGS]);
    expect([...POWERSHELL_TOAST_ARGS]).toEqual(['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand']);
    // the text travels only inside the encoded command
    for (const a of cmd.args) {
      expect(a).not.toContain('approval');
      expect(a).not.toContain(APPROVAL);
    }
    expect(textsOf(xmlOf(scriptOf(cmd))!)).toEqual([notice().title, notice().message]);
    // started in the system folder, with SystemRoot from that folder and nothing else of the hook's environment
    expect(cmd.cwd).toBe(SYSTEM);
    expect(cmd.env).toEqual({ SystemRoot: 'C:\\WINDOWS' });
    expect(cmd.windowsHide).toBe(true);
    // the folder came from the known folder (FOLDERID_System through the process token), never the environment
    expect(fake.calls.filter((c) => c.op === 'knownFolder').map((c) => c.path)).toEqual(['System']);
  });

  it('never reads PATH, the current directory or SystemRoot: a decoy environment changes nothing', () => {
    const { win } = fakeWindows();
    const saved = { ...process.env };
    try {
      Object.assign(process.env, { SystemRoot: 'D:\\evil', SYSTEMROOT: 'D:\\evil', windir: 'D:\\evil', PATH: 'D:\\repo', Path: 'D:\\repo', PATHEXT: '.CMD' });
      const cmd = windowsToastProvider(win)(notice())!;
      expect(cmd.command).toBe(POWERSHELL);
      expect(cmd.env).toEqual({ SystemRoot: 'C:\\WINDOWS' });
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
      Object.assign(process.env, saved);
    }
  });

  it('no toast when the system folder cannot be read or is not an absolute drive path; the status line still shows', () => {
    expect(powerShellPath('C:\\Windows\\System32\\')).toBe(POWERSHELL.replace('WINDOWS\\system32', 'Windows\\System32'));
    for (const bad of ['', 'system32', '\\\\server\\share\\system32', '\\\\?\\C:\\Windows\\System32', '/c/Windows/System32']) {
      expect(windowsToastCommand(notice(), { systemDir: bad })).toBeNull();
    }
    const lines: string[] = [];
    const ran: DesktopCommand[] = [];
    const n = processNotifier({ status: (l) => lines.push(l), desktop: true, run: (c) => ran.push(c), command: windowsToastProvider({ systemDir: () => { throw new Error('SHGetKnownFolderPath failed'); } }) });
    expect(() => n.notify(notice())).not.toThrow();
    expect(lines).toEqual([notice().statusLine]);
    expect(ran).toEqual([]);
  });

  it('a test build may name another program (the Windows job\'s fake); a release build has no such override', () => {
    const cmd = windowsToastCommand(notice(), { systemDir: SYSTEM, powerShell: 'C:\\t\\fake-ps\\powershell.exe' })!;
    expect(cmd.command).toBe('C:\\t\\fake-ps\\powershell.exe');
    expect(cmd.args.slice(0, 5)).toEqual([...POWERSHELL_TOAST_ARGS]);
  });
});

describe('no link token in the toast or the status line', () => {
  it('a token-shaped tool name, and server text that never reaches the notice, leave none', () => {
    const { win } = fakeWindows();
    const ran: DesktopCommand[] = [];
    const lines: string[] = [];
    const notifier = processNotifier({ status: (l) => lines.push(l), desktop: true, run: (c) => ran.push(c), command: windowsToastProvider(win) });
    const n = composeWaitNotice({ runtime: 'claude-code', toolName: `mcp__x__syal_${'a'.repeat(64)} swyv_AbCdEf123456 swy_acme_xyz`, approvalId: APPROVAL, channels: ['slack'], votesRequired: 1, waitSeconds: 40 });
    notifier.notify(n);
    expect(ran).toHaveLength(1);
    const [title, message] = textsOf(xmlOf(scriptOf(ran[0]!))!);
    for (const text of [title!, message!, lines[0]!, scriptOf(ran[0]!)]) expect(text).not.toMatch(TOKENISH);
    expect(message).toContain('[redacted]');
    expect(lines).toHaveLength(1);
  });

  it('the status line is plain text: no escape sequence, control or bidirectional-text character', () => {
    const line = plainNoticeText('governagents mcp: \u001b]0;title\u0007\u001b[2Jtool\u202e\u0008 is waiting up to 9s for approval syal_deadbeef (asked on Slack)\r\n');
    expect(line).toBe('governagents mcp: tool is waiting up to 9s for approval [redacted] (asked on Slack)');
    // ordinary text is unchanged
    expect(plainNoticeText(notice().statusLine)).toBe(notice().statusLine);
    const lines: string[] = [];
    processNotifier({ status: (l) => lines.push(l), desktop: false }).notify({ ...notice(), statusLine: 'a\u001b[31mb\u0007c' });
    expect(lines).toEqual(['ab c']);
  });
});

// ---------------------------------------------------------------------------
// The deadline, in process (macOS and Linux; the Windows job runs the compiled form below)
// ---------------------------------------------------------------------------

const hooksPath = `/t/${TENANT}/hooks/claude-code`;
const waitDecision = (hookWaitSeconds: number) => decision({ outcome: 'wait', approvalId: APPROVAL, statusUrl: `/t/${TENANT}/agent/approvals/${APPROVAL}?token=syal_FAKE_LINK_TOKEN`, channels: ['slack'], expiresAt: new Date(Date.now() + 3_600_000).toISOString(), hookWaitSeconds, reason: 'approval required; link syal_FAKE_LINK_TOKEN' });
/** Gates the first POST and reports the approval pending on every status read. */
const pendingStub = (publicKey: string, hookWaitSeconds: number): Stub => startStub((req) => {
  if (req.method === 'POST' && req.path === hooksPath) return json(waitDecision(hookWaitSeconds));
  if (req.method === 'GET' && req.path.startsWith(`/t/${TENANT}/agent/approvals/`)) return json(approvalStatus(APPROVAL, 'pending'));
  return json({ error: 'not-found' }, 404);
}, { publicKey });

const children: ChildProcess[] = [];
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });
afterAll(() => { for (const c of children) { try { c.kill('SIGKILL'); } catch { /* gone */ } } });

describe.skipIf(process.platform === 'win32')('the hook returns at its deadline while the notifier is still sleeping', () => {
  it('fireAndForget starts the command detached in its folder, with only its environment, and returns at once', async () => {
    const dir = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-notify-win-')));
    const out = path.join(dir, 'seen.json');
    const started = performance.now();
    fireAndForget({ command: process.execPath, args: ['-e', `setTimeout(() => require('node:fs').writeFileSync(${JSON.stringify(out)}, JSON.stringify({ cwd: process.cwd(), SystemRoot: process.env.SystemRoot ?? null, PATH: process.env.PATH ?? null })), 300)`], env: { SystemRoot: 'C:\\WINDOWS' }, cwd: dir, windowsHide: true });
    expect(performance.now() - started).toBeLessThan(250);
    for (let i = 0; i < 100 && !existsSync(out); i += 1) await Bun.sleep(50);
    expect(JSON.parse(readFileSync(out, 'utf8'))).toEqual({ cwd: dir, SystemRoot: 'C:\\WINDOWS', PATH: null });
    rmSync(dir, { recursive: true, force: true });
  }, 10_000);

  it('a gated call whose toast process sleeps for 5 s still answers at the wait deadline', async () => {
    const sandbox = hookSandbox();
    stub = pendingStub(sandbox.publicKey, 1);
    const { win } = fakeWindows();
    const spawned: DesktopCommand[] = [];
    let sleeper: ChildProcess | null = null;
    // The Windows provider builds the command; the fake spawner records it and starts a real process that sleeps for 5 s.
    const notifier = processNotifier({
      status: () => {},
      desktop: true,
      command: windowsToastProvider(win),
      run: (cmd) => {
        spawned.push(cmd);
        sleeper = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], { stdio: 'ignore', detached: true });
        children.push(sleeper);
        sleeper.unref();
      },
    });
    const startedAt = performance.now();
    const io: HookIo = { readStdin: async () => JSON.stringify(PRE_TOOL_USE), write: async () => {}, now: () => performance.now() - startedAt, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); }, status: () => {} };
    const deps: Partial<HookDeps> = { loadConfig: () => ({ ok: true, config: sandbox.config(stub!.url) }), readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }), notifier, pin: { origin: new URL(stub!.url).origin, tenant: TENANT } };
    const r = await runHook(['claude-code', '--timeout', '60'], io, deps);
    const elapsed = performance.now() - startedAt;
    // the pending-approval deny at the 1 s wait deadline, not after the 5 s sleeper
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain(`pending_approval id=${APPROVAL}`);
    expect(elapsed).toBeGreaterThan(900);
    expect(elapsed).toBeLessThan(3_000);
    expect(spawned).toHaveLength(1);
    expect(spawned[0]!.command).toBe(POWERSHELL);
    const s = sleeper as ChildProcess | null;
    expect(s).not.toBeNull();
    expect(s!.exitCode).toBeNull();
    expect(s!.signalCode).toBeNull();
    for (const text of [r.stdout, r.stderr, r.reason, scriptOf(spawned[0]!)]) expect(text).not.toContain('syal_');
    rmSync(sandbox.dir, { recursive: true, force: true });
  }, 15_000);
});

// ---------------------------------------------------------------------------
// The Windows job: the compiled windows-x64 test build and a fake PowerShell that sleeps for 5 s
// ---------------------------------------------------------------------------

describe('the native Windows notification launch boundary', () => {
  it('quotes spaces, quotes and trailing backslashes, and supplies only the explicit environment', () => {
    const command = String.raw`C:\Program Files\toast.exe`;
    const root = String.raw`C:\WINDOWS`;
    const input = cleanWindowsProcessParameters({ command, args: ['', 'a"b', String.raw`C:\tail` + '\\\\'], cwd: SYSTEM, env: { SystemRoot: root } });
    const text = (b: Buffer) => b.toString('utf16le');
    expect(text(input.commandLine)).toBe(String.raw`"C:\Program Files\toast.exe" "" "a\"b" "C:\tail\\\\"` + '\0');
    expect(text(input.environment)).toBe(`SystemRoot=${root}\0\0`);
    expect(text(input.application)).toBe(`${command}\0`);
    expect(text(input.cwd!)).toBe(`${SYSTEM}\0`);
    expect(text(cleanWindowsProcessParameters({ command: POWERSHELL, args: [], env: {} }).environment)).toBe('\0\0');
  });
  it('refuses relative paths, NULs and ambiguous environment keys', () => {
    const command = { command: POWERSHELL, args: [], env: {} };
    for (const invalid of [{ command: 'toast.exe' }, { cwd: 'relative' }, { args: ['bad\0arg'] }, { env: { bad: 'a\0b' } }, { env: { Path: 'a', PATH: 'b' } }]) expect(() => cleanWindowsProcessParameters({ ...command, ...invalid })).toThrow();
  });
});

const enabled = windowsTestsEnabled();
const winDir = enabled ? realpathSync.native(mkdtempSync(path.join(tmpdir(), 'sy-win-toast-'))) : path.join(tmpdir(), 'sy-win-toast-unused');
const fakePsDir = path.join(winDir, 'fake-ps');
const fakePs = path.join(fakePsDir, 'powershell.exe');
const winHome = path.join(winDir, 'home');
const winState = path.join(winHome, '.governagents');
const winKey = path.join(winState, 'agent.pem');
const winOverrides = { ...testOverridesForSandbox(winDir, 0), desktopNotifications: true, toastPowerShellPath: fakePs };
const winKp = generateAgentKeypair();
let winBin = '';

beforeAll(async () => {
  if (!enabled) return;
  mkdirSync(winState, { recursive: true });
  mkdirSync(path.join(winDir, 'etc'), { recursive: true });
  mkdirSync(fakePsDir, { recursive: true });
  writeFileSync(winKey, winKp.privateKeyPem);
  const build = Bun.spawnSync([process.execPath, 'build', '--compile', path.join(import.meta.dir, 'helpers', 'fake-powershell.ts'), '--outfile', fakePs], { stdout: 'pipe', stderr: 'pipe' });
  if (build.exitCode !== 0 || !existsSync(fakePs)) throw new Error(`could not compile the fake PowerShell: ${build.stderr.toString().slice(0, 500)}`);
  winBin = (await compiledTestBinary(winOverrides)).file;
}, 300_000);
afterAll(async () => {
  if (!enabled) return;
  const record = path.join(fakePsDir, 'argv.json');
  if (existsSync(record)) {
    const { pid } = JSON.parse(readFileSync(record, 'utf8')) as { pid: number };
    try { process.kill(pid); } catch { /* the test child already exited */ }
  }
  // TerminateProcess returns before Windows releases the executable's file handle.
  for (let i = 0; ; i += 1) {
    try { rmSync(winDir, { recursive: true, force: true }); break; }
    catch (e) { if (i >= 40) throw e; await Bun.sleep(50); }
  }
});

describeWindows('notify-windows: the toast under the compiled hook', () => {
  it('a gated call, with a fake PowerShell that sleeps for 5 s, still returns at the hook deadline', async () => {
    stub = pendingStub(winKp.publicKey, 2);
    writeFileSync(winOverrides.userConfigPath!, JSON.stringify({ version: 1, url: stub.url, tenant: TENANT, agentId: AGENT_ID, keyPath: winKey, pinnedHost: new URL(stub.url).host }));
    const env: Record<string, string> = { PATH: process.env.PATH ?? '' };
    for (const k of ['SYSTEMROOT', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP']) if (process.env[k]) env[k] = process.env[k]!;
    const r = await spawnHook([winBin, 'hook', 'claude-code', '--timeout', '30'], JSON.stringify(PRE_TOOL_USE), { env, cwd: winDir });
    // the deny at the 2 s wait deadline, long before the fake PowerShell wakes up
    expect(r.code).toBe(2);
    expect(r.ms).toBeLessThan(4_500);
    expect(existsSync(path.join(fakePsDir, 'done'))).toBe(false);
    expect(r.stdout.charCodeAt(0)).not.toBe(0xfeff);
    expect(r.stderr).toContain(`governagents: waiting up to`);
    expect(r.stderr).toContain(`pending_approval id=${APPROVAL}`);
    for (const text of [r.stdout, r.stderr]) expect(text).not.toContain('syal_');
    // the fake was started as the toast: the five arguments, then the encoded command, in the system folder
    for (let i = 0; i < 60 && !existsSync(path.join(fakePsDir, 'argv.json')); i += 1) await Bun.sleep(50);
    const seen = JSON.parse(readFileSync(path.join(fakePsDir, 'argv.json'), 'utf8')) as { argv: string[]; cwd: string; envNames: string[] };
    const at = seen.argv.indexOf('-NoProfile');
    expect(at).toBeGreaterThan(-1);
    expect(seen.argv.slice(at, at + 5)).toEqual([...POWERSHELL_TOAST_ARGS]);
    expect(seen.argv.slice(at + 5)).toHaveLength(1);
    const script = decodeCommand(seen.argv[at + 5]!);
    expect(script).toContain('CreateToastNotifier(');
    expect(textsOf(xmlOf(script)!)[1]).toContain('Claude Code is waiting for approval of Bash');
    expect(script).not.toContain('syal_');
    expect(seen.cwd.toLowerCase()).toMatch(/\\system32$/);
    // none of the hook's environment reached it (the job passes PATH, TEMP and TMP to the hook)
    for (const name of ['PATH', 'TEMP', 'TMP', 'USERPROFILE']) expect(seen.envNames.map((n) => n.toUpperCase())).not.toContain(name);
  }, 60_000);
});

describe('the notice names the tool that waits', () => {
  it('every tool the hook and the bridge serve has its name, with the names people know', () => {
    for (const runtime of [...HOOK_ADAPTER_RUNTIMES, ...MCP_BRIDGE_RUNTIMES]) {
      const n = composeWaitNotice({ runtime, toolName: 'Bash', approvalId: APPROVAL, channels: ['slack'], votesRequired: 1, waitSeconds: 30 });
      expect(n.message.startsWith(`${RUNTIME_NAMES[runtime]} is waiting for approval of Bash`)).toBe(true);
      expect(n.message).not.toContain('The agent');
    }
    expect(RUNTIME_NAMES.codex).toBe('ChatGPT (Codex)');
    expect(RUNTIME_NAMES.cursor).toBe('Grok Build (Cursor)');
    // A tool it does not know still reads as a sentence.
    expect(composeWaitNotice({ runtime: 'something-new', toolName: 'Bash', approvalId: APPROVAL, channels: [], votesRequired: null, waitSeconds: 30 }).message.startsWith('The agent is waiting')).toBe(true);
  });
});
