/**
 * `governagents sandbox`: the settings go in beside the person's own, come out byte for byte, and the state is read from
 * the same files. Nothing here starts a real tool; `docs/dev/sandbox-measurements.md` holds what real ones did.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { sandbox, startFixes } from '../src/commands/sandbox';
import { uninstallMain } from '../src/commands/uninstall';
import { createDoctorContext, type DoctorOptions } from '../src/doctor/context';
import { sandbox as sandboxCheck } from '../src/doctor/checks/sandbox';
import { PLATFORM_TABLES, WINDOWS_TABLE } from '../src/platform/index';
import { APPARMOR_PROFILE, readSandbox, type SandboxReading } from '../src/sandbox/state';
import type { ScanRuntime } from '../src/scan/runtimes';
import { parseToml } from '../src/writers/toml-edit';

const made: string[] = [];
afterEach(() => { for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true }); });

const TEMP = '/var/folders/ab/cdef/T/';
const FILES = { 'claude-code': '.claude/settings.json', codex: '.codex/config.toml', cursor: '.cursor/sandbox.json', 'copilot-cli': '.copilot/settings.json' } as const;

function computer(os: 'darwin' | 'linux' = 'darwin', env: Record<string, string> = {}) {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'sandbox-command-'))); made.push(root);
  const home = path.join(root, 'home');
  const system = path.join(root, 'system');
  mkdirSync(home); mkdirSync(system);
  const exec: NonNullable<DoctorOptions['exec']> = (file) => (file === '/usr/bin/getconf' ? { status: 0, stdout: `${TEMP}\n`, stderr: '' } : { status: 1, stdout: '', stderr: '' });
  const doctor: DoctorOptions = { home, env: { PATH: path.join(root, 'bin'), ...env }, platform: PLATFORM_TABLES[os], projectDir: null, systemRoot: system, exec };
  const at = (rel: string) => path.join(home, rel);
  const put = (rel: string, text: string) => { mkdirSync(path.dirname(at(rel)), { recursive: true }); writeFileSync(at(rel), text); };
  const read = (rel: string) => readFileSync(at(rel), 'utf8');
  const json = (rel: string) => JSON.parse(read(rel)) as Record<string, any>;
  const program = (name: string) => { const p = path.join(system, 'usr/bin', name); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, ''); chmodSync(p, 0o755); };
  const run = async (args: string[], over: { installed?: ScanRuntime[]; answer?: boolean | null } = {}) => {
    const out: string[] = []; const err: string[] = []; const asked: string[] = [];
    const code = await sandbox(args, {
      doctor, env: { euid: 501 }, write: (l) => out.push(l), warn: (l) => err.push(l),
      installed: (r) => (over.installed ?? ['claude-code', 'codex', 'cursor', 'copilot-cli']).includes(r),
      confirm: over.answer === undefined || over.answer === null ? null : async (q) => { asked.push(q); return over.answer!; },
    });
    return { code, out: out.join('\n'), err: err.join('\n'), asked };
  };
  const state = (runtime: ScanRuntime) => readSandbox(createDoctorContext(doctor), runtime).state;
  return { home, system, doctor, at, put, read, json, program, run, state };
}

describe.skipIf(process.platform === 'win32')('sandbox on and off', () => {
  it('changes nothing without an answer, on no, and on a dry run', async () => {
    const c = computer();
    expect(await c.run(['on'])).toMatchObject({ code: 1, err: expect.stringContaining('Add --yes') });
    expect(await c.run(['on'], { answer: false })).toMatchObject({ code: 0, asked: ['Write these settings?'] });
    expect(await c.run(['on', '--dry-run'])).toMatchObject({ code: 0, out: expect.stringContaining('Nothing was changed.') });
    for (const f of Object.values(FILES)) expect(existsSync(c.at(f))).toBe(false);
  });

  it('writes every tool here, and takes each file away again', async () => {
    const c = computer();
    mkdirSync(c.at('.npm')); c.put('.npmrc', 'x');
    expect((await c.run(['on', '--yes'])).code).toBe(0);
    const claude = c.json(FILES['claude-code']).sandbox;
    expect(claude).toMatchObject({ enabled: true, autoAllowBashIfSandboxed: false });
    expect(claude.filesystem.allowWrite).toContain('/private/var/folders/ab/cdef/T');
    expect(claude.filesystem.denyRead).toContain('~/.npmrc');
    const codex = parseToml(c.read(FILES.codex)) as any;
    expect(codex).toMatchObject({ default_permissions: 'governagents', features: { network_proxy: true } });
    expect(codex.permissions.governagents.filesystem['~/.ssh']).toBe('deny');
    expect(c.json(FILES.cursor).additionalReadwritePaths).toEqual([c.at('.npm'), '/private/var/folders/ab/cdef/T']);
    // It makes a folder for a hidden path that is not there, so only what exists is named.
    expect(c.json(FILES['copilot-cli']).sandbox.userPolicy.filesystem.deniedPaths).toEqual([c.at('.npmrc')]);
    expect([c.state('claude-code'), c.state('codex'), c.state('cursor'), c.state('copilot-cli')]).toEqual(['on', 'on', 'unknown', 'on']);
    expect((await c.run(['off', '--yes'])).code).toBe(0);
    for (const f of Object.values(FILES)) expect(existsSync(c.at(f))).toBe(false);
    expect(existsSync(c.at('.governagents/sandbox.json'))).toBe(false);
  });

  it('puts the person\'s files back byte for byte', async () => {
    const c = computer();
    const before = {
      'claude-code': '{\n    "model": "opus",\n    "sandbox": { "enabled": false, "network": { "allowedDomains": ["github.com", "mine.example"] } }\n}',
      codex: '# mine\nmodel = "gpt-5"\ndefault_permissions = ":read-only"\n\n[features]\nhooks = true # keep\n',
      'copilot-cli': '{"trusted_folders": ["/x"]}\n',
    };
    for (const [r, text] of Object.entries(before)) c.put(FILES[r as keyof typeof before], text);
    await c.run(['on', '--yes']);
    const s = c.json(FILES['claude-code']);
    expect(s.model).toBe('opus');
    expect(s.sandbox.enabled).toBe(true);
    expect(s.sandbox.network.allowedDomains.filter((d: string) => d === 'github.com')).toHaveLength(1);
    expect(s.sandbox.network.allowedDomains).toContain('mine.example');
    // A second run, with more, still comes out whole.
    await c.run(['on', '--yes', '--allow-host', 'registry.acme.example', '--certificate-checks']);
    expect(c.json(FILES['claude-code']).sandbox).toMatchObject({ enableWeakerNetworkIsolation: true, network: { allowedDomains: expect.arrayContaining(['registry.acme.example']) } });
    expect((await c.run(['off', '--yes'])).out).toContain('back as it was');
    for (const [r, text] of Object.entries(before)) expect(c.read(FILES[r as keyof typeof before])).toBe(text);
  });

  it('keeps what the person changed afterwards, and their own values', async () => {
    const c = computer();
    c.put(FILES['claude-code'], '{"sandbox":{"autoAllowBashIfSandboxed":true}}');
    c.put(FILES.codex, 'model = "a"\n');
    expect((await c.run(['on', '--yes'])).out).toContain('Your own setting is kept: sandbox.autoAllowBashIfSandboxed stays true');
    const s = c.json(FILES['claude-code']);
    s.theme = 'dark'; s.sandbox.network.allowedDomains.push('later.example');
    c.put(FILES['claude-code'], JSON.stringify(s));
    c.put(FILES.codex, `${c.read(FILES.codex)}\n[tools]\nweb_search = true\n`);
    expect((await c.run(['off', '--yes'])).out).toContain('your later changes stay');
    expect(c.json(FILES['claude-code'])).toEqual({ sandbox: { autoAllowBashIfSandboxed: true, network: { allowedDomains: ['later.example'] } }, theme: 'dark' });
    expect(parseToml(c.read(FILES.codex)) as unknown).toEqual({ model: 'a', tools: { web_search: true } });
  });

  it('leaves a file it cannot go beside, and still does the others', async () => {
    const c = computer();
    c.put(FILES.codex, 'sandbox_mode = "workspace-write"\n');
    c.put(FILES['copilot-cli'], '{ not json');
    const r = await c.run(['on', '--yes']);
    expect(r.code).toBe(1);
    expect(r.err).toContain('sandbox_mode');
    expect(c.read(FILES.codex)).toBe('sandbox_mode = "workspace-write"\n');
    expect(c.read(FILES['copilot-cli'])).toBe('{ not json');
    expect(c.state('claude-code')).toBe('on');
  });

  it('writes through a link and keeps the link', async () => {
    const c = computer();
    c.put('dotfiles/claude.json', '{}\n');
    mkdirSync(c.at('.claude')); symlinkSync(c.at('dotfiles/claude.json'), c.at(FILES['claude-code']));
    await c.run(['on', '--yes', '--runtime', 'claude-code']);
    expect(lstatSync(c.at(FILES['claude-code'])).isSymbolicLink()).toBe(true);
    expect(c.json('dotfiles/claude.json').sandbox.enabled).toBe(true);
    await c.run(['off', '--yes']);
    expect(c.read('dotfiles/claude.json')).toBe('{}\n');
  });

  it('keeps logins readable when asked, and takes out only the tools named', async () => {
    const c = computer();
    await c.run(['on', '--yes', '--keep-logins', '--runtime=claude-code,codex']);
    expect(c.json(FILES['claude-code']).sandbox.filesystem.denyRead).toBeUndefined();
    expect(c.read(FILES.codex)).not.toContain('"deny"');
    await c.run(['off', '--yes', '--runtime', 'codex']);
    expect(existsSync(c.at(FILES.codex))).toBe(false);
    expect(c.state('claude-code')).toBe('on');
  });

  it('on Linux tells git about the empty files, beside the person\'s own list', async () => {
    const c = computer('linux');
    c.put('.config/git/ignore', '*.swp\n');
    await c.run(['on', '--yes', '--runtime', 'claude-code']);
    const list = c.at('.governagents/sandbox.gitignore');
    expect(c.json(FILES['claude-code']).env).toEqual({ GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.excludesFile', GIT_CONFIG_VALUE_0: list });
    expect(readFileSync(list, 'utf8')).toStartWith('*.swp\n');
    expect(existsSync(c.at('.cache'))).toBe(true);
    await c.run(['off', '--yes']);
    expect(existsSync(list)).toBe(false);
  });

  it('uninstall takes the settings out as well', async () => {
    const c = computer();
    c.put(FILES['claude-code'], '{ "model": "opus" }');
    await c.run(['on', '--yes']);
    const out: string[] = [];
    const ctx = createDoctorContext(c.doctor);
    const code = await uninstallMain([], { env: () => ({ mode: 'user', paths: ctx.paths, platform: ctx.platform, euid: 501, exec: c.doctor.exec! }), out: (t) => out.push(t), err: (t) => out.push(t), systemPath: (p) => path.join(c.system, p) });
    expect([code, out.join('\n')]).toEqual([0, expect.stringContaining('Sandbox settings are out of')]);
    expect(c.read(FILES['claude-code'])).toBe('{ "model": "opus" }');
    expect(existsSync(c.at(FILES.codex))).toBe(false);
  });

  it('refuses words it does not know', async () => {
    const c = computer();
    for (const args of [['maybe'], ['on', '--runtime', 'vim'], ['on', '--allow-host', 'https://x.example/'], ['--keep-logins'], ['off', '--allow-host', 'x.example'], ['on', 'off'], ['on', '--runtime']]) expect((await c.run(args)).code).toBe(2);
    expect((await c.run(['on', '--yes'], { installed: [] })).code).toBe(1);
  });
});

describe.skipIf(process.platform === 'win32')('the state of each sandbox', () => {
  it('reads each tool\'s own default', async () => {
    const c = computer();
    expect((['claude-code', 'codex', 'cursor', 'copilot-cli', 'copilot-vscode'] as const).map(c.state)).toEqual(['off', 'on', 'unknown', 'off', 'off']);
    c.put(FILES.codex, 'sandbox_mode = "danger-full-access"\n');
    c.put(FILES.cursor, '{"type":"insecure_none"}');
    c.put('Library/Application Support/Code/User/settings.json', '{"chat.agent.sandbox.enabled":"on"}');
    expect((['codex', 'cursor', 'copilot-vscode'] as const).map(c.state)).toEqual(['off', 'off', 'on']);
    c.put('Library/Application Support/Code/User/settings.json', '// mine\n{}');
    c.put(FILES['claude-code'], 'x');
    expect((['claude-code', 'copilot-vscode'] as const).map(c.state)).toEqual(['unknown', 'unknown']);
    expect(await c.run([], { installed: ['codex'] })).toMatchObject({ code: 0, out: expect.stringContaining('ChatGPT (Codex): off (set to full access)') });
    expect(JSON.parse((await c.run(['--json'], { installed: ['codex'] })).out)).toEqual({ tools: [expect.objectContaining({ runtime: 'codex', state: 'off', ours: false })] });
  });

  it('says when the whole tool runs inside OpenShell, and only then', async () => {
    const c = computer('linux', { OPENSHELL_SANDBOX: '1' });
    expect(c.state('claude-code')).toBe('off');
    mkdirSync(path.join(c.system, '.openshell'));
    for (const r of ['claude-code', 'codex', 'cursor', 'copilot-cli'] as const) expect(c.state(r)).toBe('openshell');
    const shown = await c.run([], { installed: ['claude-code'] });
    expect(shown.out).toBe('Claude Code: OpenShell (the whole tool runs inside it)');
    // Without the variable (a hook gets none), the first program says it; the folder alone does not.
    const d = computer('linux');
    mkdirSync(path.join(d.system, '.openshell'));
    expect(d.state('claude-code')).toBe('off');
    mkdirSync(path.join(d.system, 'proc/1'), { recursive: true });
    writeFileSync(path.join(d.system, 'proc/1/cmdline'), '/.openshell/runtime/openshell-sandbox\0--bootstrap\0');
    expect(d.state('claude-code')).toBe('openshell');
    const mac = computer('darwin', { OPENSHELL_SANDBOX: '1' });
    mkdirSync(path.join(mac.system, '.openshell'));
    expect(mac.state('claude-code')).toBe('off');
  });

  it('says when one that is turned on cannot start', async () => {
    const c = computer('linux');
    c.put(FILES['claude-code'], '{"sandbox":{"enabled":true}}');
    expect(c.state('claude-code')).toBe('cannot-start');
    c.program('bwrap'); c.program('socat');
    expect(c.state('claude-code')).toBe('on');
    mkdirSync(path.join(c.system, 'proc/sys/kernel'), { recursive: true });
    writeFileSync(path.join(c.system, 'proc/sys/kernel/apparmor_restrict_unprivileged_userns'), '1\n');
    expect(c.state('claude-code')).toBe('cannot-start');
    expect(await sandboxCheck.run(createDoctorContext(c.doctor))).toContainEqual(expect.objectContaining({ status: 'warn', runtime: 'claude-code', message: expect.stringContaining('AppArmor') }));
  });

  it('says how to let one start, and asks to turn on only a tool that is off', async () => {
    const c = computer('linux');
    c.put(FILES['claude-code'], '{"sandbox":{"enabled":true}}');
    c.program('bwrap');
    const missingSocat = await c.run([], { installed: ['claude-code'] });
    expect(missingSocat.out).toContain('sudo apt-get install socat');
    expect(missingSocat.out).not.toContain('Turn it on with');
    c.program('socat');
    mkdirSync(path.join(c.system, 'proc/sys/kernel'), { recursive: true });
    writeFileSync(path.join(c.system, 'proc/sys/kernel/apparmor_restrict_unprivileged_userns'), '1\n');
    const apparmor = await c.run([], { installed: ['claude-code'] });
    expect(apparmor.out).toContain('https://governagents.io/docs/cli/sandbox#linux');
    expect(apparmor.out).not.toContain('apt-get');
    mkdirSync(path.join(c.system, 'etc/apparmor.d'), { recursive: true });
    writeFileSync(path.join(c.system, 'etc/apparmor.d/bwrap'), 'profile bwrap {}\n');
    expect((await c.run([], { installed: ['claude-code'] })).out).toBe('Claude Code: on');
    expect((await c.run([], { installed: ['claude-code', 'codex'] })).out).not.toContain('Turn it on with');
  });

  it('names each missing package once, with its Debian name', () => {
    const r = (missing: string[]): SandboxReading => ({ state: 'cannot-start', why: 'x', file: null, missing });
    expect(startFixes([r(['bwrap', 'socat']), r(['bwrap', 'slirp4netns', APPARMOR_PROFILE])])).toEqual([
      'To let it start, install what is missing. On Debian or Ubuntu: sudo apt-get install bubblewrap socat slirp4netns',
      expect.stringContaining('#linux'),
    ]);
    expect(startFixes([{ state: 'on', why: 'turned on', file: null }])).toEqual([]);
  });

  it('follows the company\'s setting before the person\'s', () => {
    const c = computer();
    const f = path.join(c.system, 'Library/Application Support/ClaudeCode/managed-settings.json');
    mkdirSync(path.dirname(f), { recursive: true }); writeFileSync(f, '{"sandbox":{"enabled":true}}');
    expect(c.state('claude-code')).toBe('on');
  });

  it('on Windows the command says so and writes nothing', async () => {
    const err: string[] = [];
    const code = await sandbox(['on', '--yes'], { doctor: { home: 'C:\\Users\\ada', env: {}, platform: WINDOWS_TABLE, projectDir: null }, write: () => {}, warn: (l) => err.push(l), confirm: null });
    expect([code, err.join()]).toEqual([1, expect.stringContaining('macOS and Linux')]);
  });
});
