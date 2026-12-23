/**
 * The Claude Code and Cursor writers on Windows ("Tests"). Runs on macOS and
 * Linux against a fake Windows machine (`helpers/fake-windows-host.ts`: the `FakeWin32` under the real
 * `windowsPlatform`), so the locks and the atomic replaces are the own code:
 *
 *   - the Windows path table is used (`<profile>\.claude\settings.json`, `<profile>\.cursor\hooks.json`, the backups
 *     and locks under `<profile>\.governagents\`, the user install under `<LOCALAPPDATA>\Programs\SwaYantra\`);
 *   - the command is the real path of `swayantra.exe` (a profile with a space in it), in each runtime's Windows
 *     launcher form, never a `.cmd` shim or an npm package; `--timeout` matches each entry's timeout;
 *   - the entries are exactly the on Linux for the same input but for the command: `onFailure: "block"` on every
 *     Claude Code entry (600 s on PreToolUse), `failClosed: true` and an explicit timeout on every Cursor entry;
 *   - `.CLAUDE\Settings.json` is the same file as `.claude\settings.json`;
 *   - a byte-order mark and CRLF survive `apply` and `remove`; `plan`, `apply`, `remove` and `verify` are
 *     idempotent; only our entries are touched; `governagents uninstall` restores the original bytes;
 *   - the lock is `LockFileEx` (no exclusive-create lock file), and a writer that died holding it leaves none.
 *
 * The Windows job runs the guarded suite at the end: two writer processes at once on one file under the real
 * `LockFileEx` lock, and a writer killed while it holds the lock (live until that job runs).
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { CLAUDE_CODE_HOOK_INSTALL, CODEX_HOOK_INSTALL, COPILOT_CLI_HOOK_INSTALL, COPILOT_VSCODE_HOOK_INSTALL, CURSOR_HOOK_INSTALL } from '@governagents/connectors';
import { compileNativeFloor, renderCodexRulesFile } from '@governagents/policy/floors';
import { uninstallMain } from '../src/commands/uninstall';
import { windowsHostWriterEnv } from '../src/windows-host';
import { backupsDir, locksDir, resolveConfigFile, userInstallPath, WINDOWS_TABLE } from '../src/platform/index';
import { WINDOWS_HOOK_LAUNCHERS, WINDOWS_WRITER_RUNTIMES } from '../src/platform/windows-table';
import { privateDaclSddl } from '../src/platform/windows-acl';
import { BackupStore, desiredEntries, hookEntryCommand, hookSpecForOs, windowsHookLineBinary, windowsPowerShellHookLine, WriterError } from '../src/writers/common';
import { CODEX_TRUST_STEP } from '../src/writers/codex';
import { findWindowsProgram, windowsExec, windowsWriterFs } from '../src/writers/fs';
import { writerFor, type ExecFn, type WriterEnv, type WriterMode } from '../src/writers/index';
import { FakeWindowsHost, INHERITED_FILE_SDDL, PROFILE } from './helpers/fake-windows-host';
import { USER_SID } from './helpers/fake-win32';
import { describeWindows } from './windows-guard';

const EXE = `${PROFILE}\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe`;
const HOOK_EXE = EXE.replace(/swayantra.exe$/, 'swayantra-hook.exe');
const SETTINGS = `${PROFILE}\\.claude\\settings.json`;
const CURSOR_HOOKS = `${PROFILE}\\.cursor\\hooks.json`;
const CURSOR_CLI = `${PROFILE}\\.cursor\\cli-config.json`;

const noExec: ExecFn = () => ({ status: 1, stdout: '', stderr: 'not run in this test' });

function machine(): { host: FakeWindowsHost; env(mode?: WriterMode, over?: Partial<WriterEnv>, projectDir?: string): WriterEnv } {
  const host = new FakeWindowsHost();
  host.file(EXE, 'MZ fake swayantra.exe');
  return {
    host,
    env: (mode = 'user', over = {}, projectDir) => ({ ...windowsHostWriterEnv(host.platform, mode, projectDir, { io: host.io, exec: noExec, env: { Path: 'C:\\WINDOWS\\system32' } }), binary: EXE, ...over }),
  };
}

type Group = { matcher?: string; hooks: Array<Record<string, unknown>> };
const claudeOurs = (doc: { hooks?: Record<string, Group[]> }) => Object.entries(doc.hooks ?? {}).flatMap(([event, groups]) => groups.flatMap((g) => g.hooks.filter((h) => h.command === HOOK_EXE).map((h) => ({ event, matcher: g.matcher, h }))));
const errCode = async (p: Promise<unknown>) => { try { await p; return 'no error'; } catch (e) { return e instanceof WriterError ? e.code : `other: ${(e as Error).message}`; } };

describe('starting a program by its plain name on Windows', () => {
  const GIT = 'C:\\Program Files\\Git\\cmd\\git.exe';
  const only = (...files: string[]) => (p: string) => files.includes(p);

  it('finds it on PATH with PATHEXT, and never in the current folder', () => {
    const env = { Path: `.;tools;C:\\Windows;"C:\\Program Files\\Git\\cmd"`, PATHEXT: '.COM;.EXE;.CMD' };
    expect(findWindowsProgram('git', env, [], only(GIT))).toBe(GIT);
    expect(findWindowsProgram('git.exe', env, [], only(GIT))).toBe(GIT);
    expect(findWindowsProgram('git', env, [], only('git.exe', '.\\git.exe', 'tools\\git.exe'))).toBeNull();
    expect(findWindowsProgram('..\\git', env, [], () => true)).toBeNull();
  });

  it('says so when it is not there, and starts nothing', () => {
    expect(windowsExec('C:\\Windows\\System32', PROFILE)('no-such-program', ['--version'], { timeoutMs: 1_000, env: { PATH: 'C:\\no-such-folder' } })).toEqual({ status: null, stdout: '', stderr: 'no-such-program is not on PATH' });
  });
});

describe('the Windows path table', () => {
  it('names the profile files, the state, backups and locks, and the user install under LOCALAPPDATA', () => {
    const m = machine();
    const e = m.env();
    expect(e.platform).toBe(WINDOWS_TABLE);
    expect(e.paths.home).toBe(PROFILE);
    expect(resolveConfigFile(WINDOWS_TABLE, 'claude-code.settings.user', e.paths)).toBe(SETTINGS);
    expect(resolveConfigFile(WINDOWS_TABLE, 'cursor.hooks.user', e.paths)).toBe(CURSOR_HOOKS);
    expect(resolveConfigFile(WINDOWS_TABLE, 'cursor-cli.config.user', e.paths)).toBe(CURSOR_CLI);
    expect(backupsDir(WINDOWS_TABLE, e.paths)).toBe(`${PROFILE}\\.governagents\\backups`);
    expect(locksDir(WINDOWS_TABLE, e.paths)).toBe(`${PROFILE}\\.governagents\\locks`);
    expect(userInstallPath(WINDOWS_TABLE, e.paths)).toBe(EXE);
    // The documented override, by Windows's case rule, and only a drive path counts.
    expect(resolveConfigFile(WINDOWS_TABLE, 'claude-code.settings.user', { ...e.paths, env: { claude_config_dir: 'D:\\cfg\\claude' } })).toBe('D:\\cfg\\claude\\settings.json');
    expect(resolveConfigFile(WINDOWS_TABLE, 'claude-code.settings.user', { ...e.paths, env: { CLAUDE_CONFIG_DIR: '\\cfg' } })).toBe(SETTINGS);
    expect(resolveConfigFile(WINDOWS_TABLE, 'claude-code.settings.project', { ...e.paths, projectDir: 'C:\\src\\app' })).toBe('C:\\src\\app\\.claude\\settings.json');
    // All four writers run on Windows, each with its recorded launcher.
    expect([...WINDOWS_WRITER_RUNTIMES]).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    expect(Object.keys(WINDOWS_HOOK_LAUNCHERS).sort()).toEqual(['claude-code', 'codex', 'copilot-cli', 'cursor']);
  });
});

describe('the hook entries on Windows', () => {
  it('Claude Code: exec form, the .exe path with a space, the entries with onFailure "block"', async () => {
    const m = machine();
    const w = writerFor('claude-code', m.env());
    const plan = await w.plan();
    expect(plan.binary).toBe(EXE);
    expect(plan.files.map((f) => f.path)).toEqual([SETTINGS]);
    await w.apply(plan);
    const doc = JSON.parse(m.host.text(SETTINGS)!);
    const ours = claudeOurs(doc);
    expect(ours.map((o) => o.event)).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
    for (const o of ours) {
      expect(o.h).toEqual({ type: 'command', command: HOOK_EXE, args: ['hook', 'claude-code', '--timeout', String(o.h.timeout)], timeout: o.h.timeout, onFailure: 'block' });
      // No env -i, no shell: the program is the .exe itself, never a .cmd shim.
      expect(String(o.h.command)).toMatch(/\\swayantra-hook\.exe$/);
    }
    expect(ours.find((o) => o.event === 'PreToolUse')).toMatchObject({ matcher: '', h: { timeout: 600, args: ['hook', 'claude-code', '--timeout', '600'] } });
    // The floor (2.3) is written unchanged.
    expect(doc.permissions.deny.length).toBeGreaterThan(5);
  });

  it('Cursor: the quoted .exe command line, failClosed and an explicit timeout on every entry, afterFileEdit included', async () => {
    const m = machine();
    const w = writerFor('cursor', m.env());
    await w.apply(await w.plan());
    const doc = JSON.parse(m.host.text(CURSOR_HOOKS)!);
    expect(doc.version).toBe(1);
    for (const event of ['preToolUse', 'beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile', 'beforeSubmitPrompt', 'afterFileEdit']) {
      const [entry] = doc.hooks[event];
      expect(entry).toEqual({ command: `"${HOOK_EXE}" hook cursor --timeout ${entry.timeout}`, timeout: entry.timeout, failClosed: true });
      expect(Number.isInteger(entry.timeout) && entry.timeout > 0).toBe(true);
    }
    expect(doc.hooks.sessionStart[0].command).toBe(`"${HOOK_EXE}" hook cursor --timeout ${doc.hooks.sessionStart[0].timeout}`);
    // The Cursor CLI floor goes beside it; the home-directory rules are left out on Windows (no documented path form).
    expect(JSON.parse(m.host.text(CURSOR_CLI)!).permissions.deny.length).toBeGreaterThan(0);
  });

  it('the entries equal what this writes on Linux for the same input, but for the command', () => {
    for (const [spec, runtime] of [[CLAUDE_CODE_HOOK_INSTALL.user!, 'claude-code'], [CURSOR_HOOK_INSTALL.user!, 'cursor']] as const) {
      const linux = desiredEntries(spec, '/home/jane/.governagents/bin/governagents');
      const windows = desiredEntries(spec, EXE, { launcher: WINDOWS_HOOK_LAUNCHERS[runtime]! });
      const strip = (e: Record<string, unknown>) => { const { command: _c, args: _a, ...rest } = e; return rest; };
      expect(windows.map((d) => ({ event: d.event, matcher: d.matcher, entry: strip(d.entry) }))).toEqual(linux.map((d) => ({ event: d.event, matcher: d.matcher, entry: strip(d.entry) })));
      for (const d of windows) {
        // --timeout repeats the entry's timeout, and the line names the .exe.
        expect(d.command).toBe(`"${HOOK_EXE}" hook ${runtime} --timeout ${d.entry.timeout}`);
        expect(hookEntryCommand(d.entry, spec.shape)).toBe(d.command);
        if (runtime === 'claude-code') expect(d.entry.onFailure).toBe('block');
        // The six Cursor events fail closed; its seventh, sessionStart, is the heartbeat and does not.
        else if (d.event !== 'sessionStart') expect(d.entry.failClosed).toBe(true);
      }
      if (runtime === 'claude-code') expect(windows.find((d) => d.event === 'PreToolUse')!.entry.timeout).toBe(600);
    }
  });

  it('never names a .cmd shim, an npm package, a UNC path or a path the command line cannot carry', async () => {
    const m = machine();
    for (const binary of [`${PROFILE}\\AppData\\Roaming\\npm\\swayantra.cmd`, '\\\\server\\share\\swayantra.exe', 'C:\\a"b\\swayantra.exe', 'swayantra.exe']) {
      expect(await errCode(writerFor('claude-code', m.env('user', { binary })).plan())).toBe('no-binary');
    }
    // A % reaches no shell in Claude Code's exec form; Cursor's quoted line would have cmd.exe expand it.
    m.host.file('C:\\100%\\swayantra.exe', 'MZ');
    expect(await errCode(writerFor('claude-code', m.env('user', { binary: 'C:\\100%\\swayantra.exe' })).plan())).toBe('no error');
    expect(await errCode(writerFor('cursor', m.env('user', { binary: 'C:\\100%\\swayantra.exe' })).plan())).toBe('no-binary');
    // A binary that runs from the Windows npm package is named by the user install path, never by its npm path
    // (apply copies it there first: npm-install-windows.test.ts); anything else under node_modules is refused.
    const npmPlan = await writerFor('cursor', m.env('user', { binary: undefined, execPath: `${PROFILE}\\AppData\\Roaming\\npm\\node_modules\\swayantra\\node_modules\\@swayantra\\cli-windows-x64\\bin\\swayantra.exe` })).plan();
    expect(npmPlan.binary).toBe(EXE);
    expect(JSON.stringify(npmPlan.files.map((f) => f.after))).not.toContain('node_modules');
    expect(await errCode(writerFor('cursor', m.env('user', { binary: undefined, execPath: `${PROFILE}\\AppData\\Roaming\\npm\\node_modules\\swayantra\\bin\\swayantra.exe` })).plan())).toBe('no-binary');
    // A source run names none.
    expect(await errCode(writerFor('claude-code', m.env('user', { binary: undefined })).plan())).toBe('no-binary');
  });
});

describe('file handling on Windows', () => {
  const ORIGINAL = '\uFEFF{\r\n  "model": "opus",\r\n  "hooks": {\r\n    "Stop": [{ "hooks": [{ "type": "command", "command": "say done" }] }]\r\n  }\r\n}\r\n';

  it('keeps a byte-order mark and CRLF through apply, and restores the original bytes on remove', async () => {
    const m = machine();
    m.host.file(SETTINGS, ORIGINAL);
    const w = writerFor('claude-code', m.env());
    const plan = await w.plan();
    // The diff shows lines, not carriage returns.
    expect(plan.files[0]!.diff).not.toContain('\r');
    await w.apply(plan);
    const after = m.host.text(SETTINGS)!;
    expect(after.startsWith('\uFEFF{\r\n')).toBe(true);
    expect(after.replace(/\r\n/g, '')).not.toContain('\n');
    expect(JSON.parse(after.slice(1)).model).toBe('opus');
    const r = await w.remove();
    expect(r.restored).toEqual([SETTINGS]);
    expect(m.host.bytes(SETTINGS)!.equals(Buffer.from(ORIGINAL, 'utf8'))).toBe(true);
  });

  it('an edited file loses only our entries and keeps its BOM, CRLF and the user\'s own keys', async () => {
    const m = machine();
    m.host.file(SETTINGS, ORIGINAL);
    const w = writerFor('claude-code', m.env());
    await w.apply(await w.plan());
    const doc = JSON.parse(m.host.text(SETTINGS)!.slice(1));
    doc.theme = 'dark';
    m.host.file(SETTINGS, `\uFEFF${JSON.stringify(doc, null, 2).replace(/\n/g, '\r\n')}\r\n`);
    const r = await w.remove();
    expect(r.edited).toEqual([SETTINGS]);
    const left = m.host.text(SETTINGS)!;
    expect(left.startsWith('\uFEFF')).toBe(true);
    expect(left.replace(/\r\n/g, '')).not.toContain('\n');
    const back = JSON.parse(left.slice(1));
    // As on POSIX, the deny list the floor created stays, emptied (the remove takes out only the rules it owns).
    expect(back).toEqual({ model: 'opus', hooks: { Stop: [{ hooks: [{ type: 'command', command: 'say done' }] }] }, permissions: { deny: [] }, theme: 'dark' });
  });

  it('.CLAUDE\\Settings.json is the same file as .claude\\settings.json, whatever the override spells', async () => {
    const m = machine();
    m.host.file(`${PROFILE}\\.CLAUDE\\Settings.json`, '{\n  "model": "opus"\n}\n');
    const w = writerFor('claude-code', m.env());
    await w.apply(await w.plan());
    expect(claudeOurs(JSON.parse(m.host.text(SETTINGS)!)).length).toBe(4);
    // CLAUDE_CONFIG_DIR spelled another way names the same file: nothing to change, one index entry.
    const other = writerFor('claude-code', m.env('user', { paths: { ...m.env().paths, env: { CLAUDE_CONFIG_DIR: 'c:/users/JANE DOE/.CLAUDE' } } }));
    expect((await other.plan()).changed).toBe(false);
    const index = new BackupStore(`${PROFILE}\\.governagents\\backups\\claude-code`, windowsWriterFs({ platform: m.host.platform, stateRoot: `${PROFILE}\\.governagents`, io: m.host.io })).load();
    expect(Object.keys(index.entries)).toEqual([`c:\\users\\jane doe\\.claude\\settings.json`]);
    expect(index.entries['C:\\Users\\Jane Doe\\.Claude\\SETTINGS.JSON']?.path).toBe(SETTINGS);
    const r = await other.remove();
    expect(r.restored.length).toBe(1);
    expect(m.host.text(SETTINGS)).toBe('{\n  "model": "opus"\n}\n');
  });

  it('plan, apply, remove and verify are idempotent, and only our entries are touched', async () => {
    const m = machine();
    const USERS = '{\n  "hooks": {\n    "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "C:\\\\tools\\\\lint.exe", "args": ["--fix"] }] }]\n  },\n  "permissions": { "deny": ["Bash(curl *)"] }\n}\n';
    m.host.file(SETTINGS, USERS);
    const w = writerFor('claude-code', m.env());
    const first = await w.plan();
    await w.apply(first);
    const second = await w.plan();
    expect(second.changed).toBe(false);
    const again = await w.apply(second);
    expect(again.written).toEqual([]);
    const v = await w.verify();
    expect(v.ok).toBe(true);
    const doc = JSON.parse(m.host.text(SETTINGS)!);
    // The user's own exec-form hook is not ours, and stays.
    expect(doc.hooks.PreToolUse[0]).toEqual({ matcher: 'Bash', hooks: [{ type: 'command', command: 'C:\\tools\\lint.exe', args: ['--fix'] }] });
    expect(doc.permissions.deny[0]).toBe('Bash(curl *)');
    const r1 = await w.remove();
    expect(r1.restored).toEqual([SETTINGS]);
    expect(m.host.text(SETTINGS)).toBe(USERS);
    const r2 = await w.remove();
    expect(r2.untouched).toContain(SETTINGS);
    expect([...r2.restored, ...r2.edited, ...r2.deleted]).toEqual([]);
    expect(m.host.text(SETTINGS)).toBe(USERS);
  });

  it('a file that did not exist is deleted on remove; verify reports a missing binary', async () => {
    const m = machine();
    const w = writerFor('cursor', m.env());
    await w.apply(await w.plan());
    expect(m.host.exists(CURSOR_HOOKS)).toBe(true);
    m.host.win32.deleteFile(EXE);
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'binary')).toMatchObject({ ok: false, path: EXE });
    const r = await w.remove();
    expect(r.deleted.sort()).toEqual([CURSOR_CLI, CURSOR_HOOKS].sort());
    expect(m.host.exists(CURSOR_HOOKS)).toBe(false);
  });

  it('writes with the primitives: a LockFileEx lock, a temp file with the private DACL, then MoveFileExW; backups private', async () => {
    const m = machine();
    m.host.file(SETTINGS, '{}\n');
    const w = writerFor('claude-code', m.env());
    const plan = await w.plan();
    m.host.win32.calls.length = 0;
    await w.apply(plan);
    const calls = m.host.win32.calls;
    const lockFile = `${PROFILE}\\.governagents\\locks\\claude-code.lock`;
    expect(calls.some((c) => c.op === 'open' && c.mode === 'lock' && c.path === lockFile)).toBe(true);
    expect(calls.some((c) => c.op === 'lock')).toBe(true);
    // No exclusive-create lock file.
    expect(calls.some((c) => c.op === 'open' && c.mode === 'create-new' && /\.lock$/i.test(c.path ?? ''))).toBe(false);
    const fileSddl = privateDaclSddl(USER_SID, { dir: false });
    const tmp = calls.find((c) => c.op === 'open' && c.mode === 'create-new' && /\.settings\.json\.\d+\..+\.tmp$/.test(c.path ?? ''));
    expect(tmp?.sddl).toBe(fileSddl);
    expect(calls.some((c) => c.op === 'moveReplace' && c.path === SETTINGS)).toBe(true);
    expect(m.host.win32.sddlOf(SETTINGS)).toBe(`O:${USER_SID}${fileSddl}`);
    // The backups folder has the state DACL.
    expect(m.host.win32.sddlOf(`${PROFILE}\\.governagents\\backups\\claude-code`)).toBe(`O:${USER_SID}${privateDaclSddl(USER_SID, { dir: true })}`);
    expect(m.host.win32.list(`${PROFILE}\\.governagents\\backups\\claude-code`).some((n) => n.endsWith('-settings.json'))).toBe(true);
  });

  it('another writer holding the lock makes this one wait and refuse; a writer that died leaves no stale lock', async () => {
    const m = machine();
    const other = new FakeWindowsHost({ share: m.host });
    let waited = false;
    m.host.win32.onSleep = () => { waited = true; };
    const lockFile = `${PROFILE}\\.governagents\\locks\\claude-code`;
    // The other process takes the lock and dies holding it (TerminateProcess): the OS releases it.
    let attempt: Promise<string> | null = null;
    other.platform.withFileLock(lockFile, () => {
      attempt = errCode(writerFor('claude-code', m.env('user', { lock: { waitMs: 20 } })).plan().then((p) => writerFor('claude-code', m.env('user', { lock: { waitMs: 20 } })).apply(p)));
    });
    expect(await attempt!).toBe('no error');
    // Held by another process (not released): this run waits, then refuses.
    m.host.win32.calls.length = 0;
    const holder = other.win32.open(`${lockFile}.lock`, 'lock');
    expect(other.win32.tryLock(holder!)).toBe(true);
    expect(await errCode(writerFor('claude-code', m.env('user', { lock: { waitMs: 20 } })).remove())).toBe('locked');
    expect(waited).toBe(true);
    other.win32.die();
    const r = await writerFor('claude-code', m.env('user', { lock: { waitMs: 20 } })).remove();
    expect(r.deleted).toEqual([SETTINGS]);
  });

  it('a repo install writes the 5.4 per-machine form unchanged, and says what that means on a Windows teammate\'s machine', async () => {
    const m = machine();
    m.host.dir('C:\\src\\app\\.git');
    const w = writerFor('claude-code', m.env('repo', {}, 'C:\\src\\app'));
    const plan = await w.plan();
    expect(plan.files[0]!.path).toBe('C:\\src\\app\\.claude\\settings.json');
    expect(plan.notes.some((n) => n.includes('Windows teammate') && n.includes('the same on every OS'))).toBe(true);
    await w.apply(plan);
    const doc = JSON.parse(m.host.text('C:\\src\\app\\.claude\\settings.json')!);
    expect(doc.hooks.PreToolUse[0].hooks[0].command).toBe('/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook claude-code --timeout 600');
    // The profile itself is never a repository.
    expect(await errCode(writerFor('claude-code', m.env('repo', {}, 'c:\\USERS\\jane doe')).plan())).toBe('unsupported');
  });
});

describe('uninstall on Windows', () => {
  it('restores the original bytes of both runtimes\' files and keeps the backups', async () => {
    const m = machine();
    const CLAUDE_ORIGINAL = '\uFEFF{\r\n  "model": "opus"\r\n}\r\n';
    const CURSOR_ORIGINAL = '{\r\n  "version": 1,\r\n  "hooks": {}\r\n}\r\n';
    m.host.file(SETTINGS, CLAUDE_ORIGINAL);
    m.host.file(CURSOR_HOOKS, CURSOR_ORIGINAL);
    for (const runtime of ['claude-code', 'cursor'] as const) { const w = writerFor(runtime, m.env()); await w.apply(await w.plan()); }
    expect(m.host.text(SETTINGS)).not.toBe(CLAUDE_ORIGINAL);
    let out = '';
    const code = await uninstallMain(['--json'], { env: (mode, projectDir) => m.env(mode, {}, projectDir), runtimes: WINDOWS_WRITER_RUNTIMES, out: (t) => { out += t; }, err: () => {}, cwd: PROFILE, systemPath: (p) => p, managedConfigPath: 'C:\\ProgramData\\GovernAgents\\config.json' });
    const report = JSON.parse(out);
    expect(code).toBe(0);
    expect(report.ok).toBe(true);
    expect(m.host.bytes(SETTINGS)!.equals(Buffer.from(CLAUDE_ORIGINAL, 'utf8'))).toBe(true);
    expect(m.host.bytes(CURSOR_HOOKS)!.equals(Buffer.from(CURSOR_ORIGINAL, 'utf8'))).toBe(true);
    expect(report.notes.some((n: string) => n.includes(`${PROFILE}\\.governagents\\backups`))).toBe(true);
    // The program is not in the state folder on Windows, and the notes say where it is.
    expect(report.notes).toContain(`The program stays in ${PROFILE}\\AppData\\Local\\Programs\\SwaYantra; delete that folder to remove it.`);
    expect(report.notes.some((n: string) => n.startsWith('The keys, the hook config and the CLI login stay in '))).toBe(true);
    expect(m.host.win32.list(`${PROFILE}\\.governagents\\backups\\claude-code`).length).toBeGreaterThan(1);
    // No decoy is planted on Windows, so none is removed.
    expect(report.decoys).toBeUndefined();
    void INHERITED_FILE_SDDL;
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The Codex and Copilot CLI writers on Windows.
// ---------------------------------------------------------------------------------------------------------------

const CODEX_HOOKS = `${PROFILE}\\.codex\\hooks.json`;
const CODEX_CONFIG = `${PROFILE}\\.codex\\config.toml`;
const CODEX_RULES = `${PROFILE}\\.codex\\rules\\governagents.rules`;
const COPILOT_HOOKS = `${PROFILE}\\.copilot\\hooks\\governagents.json`;
const COPILOT_MCP = `${PROFILE}\\.copilot\\mcp-config.json`;
const CODEX_LINE = `"${HOOK_EXE}" hook codex --timeout 600`;
const psLine = (exe: string) => windowsPowerShellHookLine(exe.replace(/swayantra.exe$/i, 'swayantra-hook.exe'), ['hook', 'copilot-cli', '--timeout', '600']);
const RULES = renderCodexRulesFile(compileNativeFloor('codex'));

describe('The Codex and Copilot CLI files in the Windows path table', () => {
  it('names the profile files, and the documented overrides by Windows\'s case rule (a drive path only)', () => {
    const e = machine().env();
    const at = (id: string, env: Record<string, string> = {}) => resolveConfigFile(WINDOWS_TABLE, id, { ...e.paths, env });
    expect(at('codex.hooks.user')).toBe(CODEX_HOOKS);
    expect(at('codex.config.user')).toBe(CODEX_CONFIG);
    expect(at('codex.rules.user')).toBe(CODEX_RULES);
    expect(at('copilot-cli.hooks.user')).toBe(COPILOT_HOOKS);
    expect(at('copilot-cli.settings.user')).toBe(`${PROFILE}\\.copilot\\settings.json`);
    // CODEX_HOME moves config.toml and the rules, not hooks.json (the hooks page names only ~/.codex/hooks.json).
    expect(at('codex.config.user', { codex_home: 'D:\\codex' })).toBe('D:\\codex\\config.toml');
    expect(at('codex.rules.user', { Codex_Home: 'D:\\codex' })).toBe('D:\\codex\\rules\\governagents.rules');
    expect(at('codex.hooks.user', { CODEX_HOME: 'D:\\codex' })).toBe(CODEX_HOOKS);
    expect(at('copilot-cli.hooks.user', { copilot_home: 'E:\\cop' })).toBe('E:\\cop\\hooks\\governagents.json');
    expect(at('copilot-cli.hooks.user', { COPILOT_HOME: '\\cop' })).toBe(COPILOT_HOOKS);
  });
});

describe('The Codex writer on Windows', () => {
  it('writes hooks.json with the quoted .exe line, features.hooks = true and the rules file, and prints the /hooks step', async () => {
    const m = machine();
    const w = writerFor('codex', m.env());
    const plan = await w.plan();
    expect(plan.binary).toBe(EXE);
    expect(plan.files.map((f) => f.path)).toEqual([CODEX_HOOKS, CODEX_CONFIG, CODEX_RULES]);
    expect(plan.userSteps?.[0]).toContain(CODEX_TRUST_STEP);
    expect(plan.notes.some((n) => n.includes('%COMSPEC%') && n.includes('T5'))).toBe(true);
    await w.apply(plan);
    const doc = JSON.parse(m.host.text(CODEX_HOOKS)!);
    for (const event of ['PreToolUse', 'PermissionRequest', 'PostToolUse']) {
      expect(doc.hooks[event]).toEqual([{ matcher: '', hooks: [{ type: 'command', command: CODEX_LINE, timeout: 600 }] }]);
    }
    expect(m.host.text(CODEX_CONFIG)).toBe('[features]\nhooks = true\n');
    expect(m.host.text(CODEX_RULES)).toBe(RULES);
    // The governagents mcp bridge table is not written on Windows (the bridge does not run there yet).
    expect(m.host.text(CODEX_CONFIG)).not.toContain('mcp_servers');
    // Every file it wrote ends with the private DACL.
    for (const f of [CODEX_HOOKS, CODEX_CONFIG, CODEX_RULES]) expect(m.host.win32.sddlOf(f)).toBe(`O:${USER_SID}${privateDaclSddl(USER_SID, { dir: false })}`);
  });

  it('verify: the hooks, the setting and the floor as written; trust not verified (no trust record for this Codex), never ok', async () => {
    const m = machine();
    const w = writerFor('codex', m.env());
    await w.apply(await w.plan());
    const v = await w.verify();
    const check = (id: string) => v.checks.find((c) => c.id === id);
    for (const id of ['binary', 'hook:PreToolUse', 'hook:PermissionRequest', 'hook:PostToolUse', 'setting:features.hooks', 'floor']) expect({ id, ok: check(id)?.ok }).toEqual({ id, ok: true });
    expect(check('trust')).toMatchObject({ ok: false });
    expect(check('trust')!.detail).toContain('not verified');
    expect(check('hook:PreToolUse')!.detail).toContain(CODEX_LINE);
  });

  it('keeps a config.toml byte-order mark and CRLF, puts the user\'s features.hooks = false back on remove, and restores byte for byte', async () => {
    const ORIGINAL = '\uFEFFmodel = "o4"\r\n\r\n[features]\r\nhooks = false\r\n';
    const m = machine();
    m.host.file(CODEX_CONFIG, ORIGINAL);
    const w = writerFor('codex', m.env());
    const plan = await w.plan();
    expect(plan.notes.some((n) => n.includes('sets features.hooks = false'))).toBe(true);
    const cfg = plan.files.find((f) => f.path === CODEX_CONFIG)!;
    expect(cfg.diff).not.toContain('\r');
    await w.apply(plan);
    expect(m.host.text(CODEX_CONFIG)).toBe('\uFEFFmodel = "o4"\r\n\r\n[features]\r\nhooks = true\r\n');
    // Unedited since apply: the original bytes come back.
    const r = await w.remove();
    expect(r.restored).toContain(CODEX_CONFIG);
    expect(m.host.bytes(CODEX_CONFIG)!.equals(Buffer.from(ORIGINAL, 'utf8'))).toBe(true);
    expect(m.host.exists(CODEX_RULES)).toBe(false);
    expect(m.host.exists(CODEX_HOOKS)).toBe(false);
    // Edited since apply: only our line goes back, the user's new line, the BOM and the CRLF stay.
    await w.apply(await w.plan());
    m.host.file(CODEX_CONFIG, m.host.text(CODEX_CONFIG)!.replace('\uFEFF', '\uFEFFapproval_policy = "never"\r\n'));
    const r2 = await w.remove();
    expect(r2.edited).toContain(CODEX_CONFIG);
    expect(m.host.text(CODEX_CONFIG)).toBe('\uFEFFapproval_policy = "never"\r\nmodel = "o4"\r\n\r\n[features]\r\nhooks = false\r\n');
  });

  it('plan, apply, remove and verify are idempotent; .CODEX\\Hooks.json is the same file; the user\'s own hooks stay', async () => {
    const m = machine();
    const USERS = '{\r\n  "hooks": {\r\n    "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "C:\\\\tools\\\\lint.exe" }] }]\r\n  }\r\n}\r\n';
    m.host.file(`${PROFILE}\\.CODEX\\Hooks.json`, USERS);
    const w = writerFor('codex', m.env());
    await w.apply(await w.plan());
    const second = await w.plan();
    expect(second.changed).toBe(false);
    expect((await w.apply(second)).written).toEqual([]);
    const doc = JSON.parse(m.host.text(CODEX_HOOKS)!);
    expect(doc.hooks.PreToolUse[0]).toEqual({ matcher: 'Bash', hooks: [{ type: 'command', command: 'C:\\tools\\lint.exe' }] });
    expect(doc.hooks.PreToolUse[1].hooks[0].command).toBe(CODEX_LINE);
    expect(m.host.text(CODEX_HOOKS)!.replace(/\r\n/g, '')).not.toContain('\n');
    const index = new BackupStore(`${PROFILE}\\.governagents\\backups\\codex`, windowsWriterFs({ platform: m.host.platform, stateRoot: `${PROFILE}\\.governagents`, io: m.host.io })).load();
    expect(Object.keys(index.entries).filter((k) => k.endsWith('hooks.json'))).toEqual(['c:\\users\\jane doe\\.codex\\hooks.json']);
    const r1 = await w.remove();
    expect(r1.restored).toContain(CODEX_HOOKS);
    expect(m.host.text(CODEX_HOOKS)).toBe(USERS);
    const r2 = await w.remove();
    expect([...r2.restored, ...r2.edited, ...r2.deleted]).toEqual([]);
  });

  it('a path cmd.exe would read differently is refused (the quoted line), as for Cursor', async () => {
    const m = machine();
    m.host.file('C:\\100%\\swayantra.exe', 'MZ');
    expect(await errCode(writerFor('codex', m.env('user', { binary: 'C:\\100%\\swayantra.exe' })).plan())).toBe('no-binary');
    expect(await errCode(writerFor('codex', m.env('user', { binary: `${PROFILE}\\AppData\\Roaming\\npm\\swayantra.cmd` })).plan())).toBe('no-binary');
  });
});

describe('The Copilot CLI writer on Windows', () => {
  it('writes ~\\.copilot\\hooks\\governagents.json with the powershell key in place of bash and timeoutSec: 600', async () => {
    const m = machine();
    const w = writerFor('copilot-cli', m.env());
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual([COPILOT_HOOKS]);
    expect(plan.notes.some((n) => n.includes('powershell') && n.includes('PowerShell'))).toBe(true);
    await w.apply(plan);
    const entry = { type: 'command', powershell: psLine(EXE), timeoutSec: 600 };
    expect(JSON.parse(m.host.text(COPILOT_HOOKS)!)).toEqual({ version: 1, hooks: { PreToolUse: [entry], PostToolUse: [entry] } });
    // No bridge entry on Windows: the user's MCP config is not created.
    expect(m.host.exists(COPILOT_MCP)).toBe(false);
    const v = await w.verify();
    expect(v.ok).toBe(true);
    expect(v.checks.find((c) => c.id === 'hook:PreToolUse')!.detail).toContain(psLine(EXE));
    // Idempotent, and remove deletes the file it created.
    expect((await w.plan()).changed).toBe(false);
    const r = await w.remove();
    expect(r.deleted).toEqual([COPILOT_HOOKS]);
  });

  it('the PowerShell line: a quote in the profile is doubled and read back; % and $ are literal there; a typographic quote is refused', async () => {
    const profile = "C:\\Users\\O'Brien";
    const host = new FakeWindowsHost({ profile });
    const exe = `${profile}\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe`;
    host.file(exe, 'MZ');
    const env = (over: Partial<WriterEnv> = {}): WriterEnv => ({ ...windowsHostWriterEnv(host.platform, 'user', undefined, { io: host.io, exec: noExec, env: {} }), binary: exe, ...over });
    const w = writerFor('copilot-cli', env());
    await w.apply(await w.plan());
    const line = JSON.parse(host.text(`${profile}\\.copilot\\hooks\\governagents.json`)!).hooks.PreToolUse[0].powershell as string;
    expect(line).toContain(`$p.StartInfo.FileName='C:\\Users\\O''Brien\\AppData\\Local\\Programs\\SwaYantra\\swayantra-hook.exe'`);
    expect(line).toContain(`$p.StartInfo.Arguments='hook copilot-cli --timeout 600'`);
    expect(line).toContain('[Console]::Out.Write($o.GetAwaiter().GetResult()); [Console]::Error.Write($e.GetAwaiter().GetResult()); exit $p.ExitCode');
    expect(windowsHookLineBinary(line)).toBe(exe.replace(/swayantra.exe$/, 'swayantra-hook.exe'));
    expect(windowsHookLineBinary(line.replace("Arguments='hook ", "Arguments='--version "))).toBeNull();
    for (const input of ['[Console]::In.ReadToEnd() | ', '$input | ', '']) {
      const legacy = `try { ${input}& 'C:\\Users\\O''Brien\\AppData\\Local\\Programs\\SwaYantra\\swayantra-hook.exe' hook copilot-cli --timeout 600 } catch { exit 2 }; exit $LASTEXITCODE`;
      expect(windowsHookLineBinary(legacy)).toBe(exe.replace(/swayantra.exe$/, 'swayantra-hook.exe'));
    }
    expect((await w.verify()).ok).toBe(true);
    host.file('C:\\100%\\$x\\swayantra.exe', 'MZ');
    expect(await errCode(writerFor('copilot-cli', env({ binary: 'C:\\100%\\$x\\swayantra.exe' })).plan())).toBe('no error');
    expect(await errCode(writerFor('copilot-cli', env({ binary: 'C:\\Users\\O\u2019Brien\\swayantra.exe' })).plan())).toBe('no-binary');
    expect(windowsPowerShellHookLine('C:\\a b\\swayantra.exe', ['hook', 'copilot-cli', '--timeout', '600', 'x y'])).toContain(`$p.StartInfo.Arguments='hook copilot-cli --timeout 600 "x y"'`);
  });

  it('keeps the user\'s own Copilot hooks file bytes (BOM, CRLF) through apply and remove', async () => {
    const m = machine();
    const ORIGINAL = '\uFEFF{\r\n  "version": 1,\r\n  "hooks": {\r\n    "PostToolUse": [{ "type": "command", "powershell": "Write-Host done", "timeoutSec": 5 }]\r\n  }\r\n}\r\n';
    m.host.file(COPILOT_HOOKS, ORIGINAL);
    const w = writerFor('copilot-cli', m.env());
    await w.apply(await w.plan());
    const after = m.host.text(COPILOT_HOOKS)!;
    expect(after.startsWith('\uFEFF{\r\n')).toBe(true);
    const doc = JSON.parse(after.slice(1));
    expect(doc.hooks.PostToolUse).toEqual([{ type: 'command', powershell: 'Write-Host done', timeoutSec: 5 }, { type: 'command', powershell: psLine(EXE), timeoutSec: 600 }]);
    const r = await w.remove();
    expect(r.restored).toEqual([COPILOT_HOOKS]);
    expect(m.host.bytes(COPILOT_HOOKS)!.equals(Buffer.from(ORIGINAL, 'utf8'))).toBe(true);
  });
});

describe('The entries on Windows equal what this writes on Linux for the same input, but for the command', () => {
  it('Codex: the quoted line in `command`; Copilot CLI: the PowerShell line under `powershell`, no `bash`', () => {
    for (const [spec, runtime] of [[CODEX_HOOK_INSTALL.user!, 'codex'], [COPILOT_CLI_HOOK_INSTALL.user!, 'copilot-cli']] as const) {
      const linux = desiredEntries(spec, '/home/jane/.governagents/bin/governagents');
      const winSpec = hookSpecForOs(spec, 'win32');
      const windows = desiredEntries(winSpec, EXE, { launcher: WINDOWS_HOOK_LAUNCHERS[runtime]! });
      const strip = (e: Record<string, unknown>) => { const { command: _c, bash: _b, powershell: _p, args: _a, ...rest } = e; return rest; };
      expect(windows.map((d) => ({ event: d.event, matcher: d.matcher, entry: strip(d.entry) }))).toEqual(linux.map((d) => ({ event: d.event, matcher: d.matcher, entry: strip(d.entry) })));
      for (const d of windows) {
        expect(hookEntryCommand(d.entry, winSpec.shape)).toBe(d.command);
        expect(d.command).toBe(runtime === 'codex' ? CODEX_LINE : psLine(EXE));
        expect('bash' in d.entry).toBe(false);
        expect(d.entry[spec.shape.timeoutKey]).toBe(600);
      }
    }
  });

  it('hookSpecForOs changes only Copilot\'s absolute-path modes on Windows (the CLI and the VS Code Local harness read one file)', () => {
    expect(hookSpecForOs(COPILOT_CLI_HOOK_INSTALL.user, 'win32')!.shape.commandKey).toBe('powershell');
    expect(hookSpecForOs(COPILOT_VSCODE_HOOK_INSTALL.user, 'win32')!.shape.commandKey).toBe('powershell');
    expect(hookSpecForOs(COPILOT_CLI_HOOK_INSTALL.user, 'linux')).toBe(COPILOT_CLI_HOOK_INSTALL.user);
    expect(hookSpecForOs(COPILOT_CLI_HOOK_INSTALL.user, 'darwin')).toBe(COPILOT_CLI_HOOK_INSTALL.user);
    for (const spec of [CODEX_HOOK_INSTALL.user, CLAUDE_CODE_HOOK_INSTALL.user, CURSOR_HOOK_INSTALL.user, CLAUDE_CODE_HOOK_INSTALL.repo, COPILOT_VSCODE_HOOK_INSTALL.repo]) expect(hookSpecForOs(spec, 'win32')).toBe(spec);
    expect(hookSpecForOs(undefined, 'win32')).toBeUndefined();
    // The connectors' data is not changed.
    expect(COPILOT_CLI_HOOK_INSTALL.user!.shape.commandKey).toBe('bash');
  });
});

describe('Uninstall on Windows, all four runtimes', () => {
  it('restores the Codex and Copilot originals byte for byte, BOM and CRLF included, and deletes what did not exist', async () => {
    const m = machine();
    const CODEX_HOOKS_ORIGINAL = '{\r\n  "hooks": {}\r\n}\r\n';
    const CODEX_CONFIG_ORIGINAL = '\uFEFF# mine\r\nmodel = "o4"\r\n';
    m.host.file(CODEX_HOOKS, CODEX_HOOKS_ORIGINAL);
    m.host.file(CODEX_CONFIG, CODEX_CONFIG_ORIGINAL);
    for (const runtime of WINDOWS_WRITER_RUNTIMES) { const w = writerFor(runtime, m.env()); await w.apply(await w.plan()); }
    expect(m.host.text(CODEX_CONFIG)).toBe('\uFEFF# mine\r\nmodel = "o4"\r\n\r\n[features]\r\nhooks = true\r\n');
    expect(m.host.exists(COPILOT_HOOKS)).toBe(true);
    let out = '';
    const code = await uninstallMain(['--json'], { env: (mode, projectDir) => m.env(mode, {}, projectDir), runtimes: WINDOWS_WRITER_RUNTIMES, out: (t) => { out += t; }, err: () => {}, cwd: PROFILE, systemPath: (p) => p, managedConfigPath: 'C:\\ProgramData\\GovernAgents\\config.json' });
    const report = JSON.parse(out);
    expect(code).toBe(0);
    expect(report.ok).toBe(true);
    expect(report.remaining).toEqual([]);
    expect(m.host.bytes(CODEX_HOOKS)!.equals(Buffer.from(CODEX_HOOKS_ORIGINAL, 'utf8'))).toBe(true);
    expect(m.host.bytes(CODEX_CONFIG)!.equals(Buffer.from(CODEX_CONFIG_ORIGINAL, 'utf8'))).toBe(true);
    expect(m.host.exists(CODEX_RULES)).toBe(false);
    expect(m.host.exists(COPILOT_HOOKS)).toBe(false);
  });
});

// The Windows job: the real LockFileEx lock across processes (live until that job runs).
describeWindows('writers-windows: two writers and a killed writer under LockFileEx', () => {
  const dirs: string[] = [];
  afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

  it('two writer processes at once on one file both finish, and the file holds our entries once', async () => {
    const home = mkdtempSync(path.join(tmpdir(), 'sy-w3a-'));
    dirs.push(home);
    const script = path.join(import.meta.dir, 'helpers', 'writer-apply-windows.ts');
    const run = () => Bun.spawn(['bun', script, home, 'claude-code'], { stdout: 'pipe', stderr: 'pipe', cwd: path.resolve(import.meta.dir, '..') });
    const [a, b] = [run(), run()];
    // The helpers' stderr in the failure message: the Windows job is the only place these run.
    const finished = async (p: ReturnType<typeof run>) => { const [code, err] = await Promise.all([p.exited, new Response(p.stderr).text()]); return code === 0 ? 0 : { code, err }; };
    expect([await finished(a), await finished(b)]).toEqual([0, 0]);
    const doc = JSON.parse(await Bun.file(path.join(home, '.claude', 'settings.json')).text());
    for (const event of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']) expect(doc.hooks[event].length).toBe(1);
  });

  it('a writer killed while it holds the lock leaves no stale lock', async () => {
    const home = mkdtempSync(path.join(tmpdir(), 'sy-w3a-'));
    dirs.push(home);
    const holder = Bun.spawn(['bun', path.join(import.meta.dir, 'helpers', 'hold-lock-windows.ts'), path.join(home, '.governagents', 'locks', 'claude-code')], { stdout: 'pipe', stderr: 'pipe', cwd: path.resolve(import.meta.dir, '..') });
    const reader = holder.stdout.getReader();
    const first = await reader.read();
    const said = new TextDecoder().decode(first.value);
    // When the holder exits instead of locking, its stderr says why (the Windows job is the only place this runs).
    const why = said.includes('locked') ? '' : await Promise.race([new Response(holder.stderr).text(), Bun.sleep(2_000).then(() => '(still running, no stderr yet)')]);
    expect(`${said}${why}`).toContain('locked');
    holder.kill();
    await holder.exited;
    const apply = Bun.spawn(['bun', path.join(import.meta.dir, 'helpers', 'writer-apply-windows.ts'), home, 'claude-code'], { stdout: 'pipe', stderr: 'pipe', cwd: path.resolve(import.meta.dir, '..') });
    const [code, err] = await Promise.all([apply.exited, new Response(apply.stderr).text()]);
    expect(code === 0 ? 0 : { code, err }).toBe(0);
  });
});
