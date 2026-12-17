import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { defaultBrokerSideDoors } from '@governagents/broker';
import { readInstalledSideDoors, removeSideDoorConfigs, writeSideDoorConfigs } from '../../src/writers/side-doors';
import { testMachine, type TestMachine } from './helpers';
import { parseToml } from '../../src/writers/toml-edit';
import { brokerSideDoors } from '../../src/doctor/checks/broker-side-doors';
import { createDoctorContext } from '../../src/doctor/context';

let m: TestMachine;
afterEach(() => m?.cleanup());
const settings = () => ({ ...defaultBrokerSideDoors(), enabled: true });

describe('opted-in standing-credential writers (7.5.1)', () => {
  it('writes critical-only native rules, sandbox settings and Codex excludes; updates idempotently and removes only owned values', async () => {
    m = testMachine();
    m.write('~/.claude/settings.json', JSON.stringify({ sandbox: { enabled: true }, permissions: { deny: ['Read(~/personal)'] }, env: { PERSONAL: 'keep' } }));
    const originalCodex = '# personal config\n[shell_environment_policy]\nexclude = ["PERSONAL_*"] # keep this comment\n';
    m.write('~/.codex/config.toml', originalCodex);
    await writeSideDoorConfigs(m.env('user'), ['claude-code', 'codex', 'cursor'], settings());
    const file = join(m.home, '.claude/settings.json');
    let doc = JSON.parse(readFileSync(file, 'utf8'));
    expect(doc.permissions.deny).toContain('Read(~/.aws/credentials)');
    expect(doc.permissions.deny).not.toContain('Read(~/.aws/config)');
    expect(doc.sandbox.credentials.files).toContainEqual({ path: '~/.aws/credentials', mode: 'deny' });
    expect(doc.sandbox.credentials.files).toContainEqual({ path: '~/**/.env', mode: 'deny' });
    expect(doc.sandbox.credentials.envVars).toContainEqual({ name: 'GITHUB_TOKEN', mode: 'deny' });
    expect(doc.env).toEqual({ PERSONAL: 'keep', CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: '1' });
    expect(parseToml(m.read('~/.codex/config.toml'))).toMatchObject({ shell_environment_policy: { exclude: ['PERSONAL_*', ...settings().codexEnvExcludes] } });
    const first = readFileSync(file, 'utf8');
    await writeSideDoorConfigs(m.env('user'), ['claude-code', 'codex', 'cursor'], settings());
    expect(readFileSync(file, 'utf8')).toBe(first);
    doc = JSON.parse(first); doc.permissions.deny.push('Read(~/later)'); doc.env.LATER = 'keep';
    writeFileSync(file, JSON.stringify(doc));
    await removeSideDoorConfigs(m.env('user'));
    doc = JSON.parse(readFileSync(file, 'utf8'));
    expect(doc.permissions.deny).toEqual(['Read(~/personal)', 'Read(~/later)']);
    expect(doc.env).toEqual({ PERSONAL: 'keep', LATER: 'keep' }); expect(doc.sandbox).toEqual({ enabled: true });
    expect(m.read('~/.codex/config.toml')).toBe(originalCodex);
    expect(existsSync(join(m.home, '.governagents/side-doors.json'))).toBe(false);
  });
  it('does not enable a sandbox or write sandbox-only keys without one; disabling removes the critical rules', async () => {
    m = testMachine(); m.write('~/.claude/settings.json', '{}\n');
    await writeSideDoorConfigs(m.env('user'), ['claude-code'], settings());
    let doc = JSON.parse(m.read('~/.claude/settings.json'));
    expect(doc.sandbox).toBeUndefined(); expect(doc.env).toBeUndefined();
    expect(readInstalledSideDoors(m.home)!.warnings.join(' ')).toContain('not enabled');
    await writeSideDoorConfigs(m.env('user'), ['claude-code'], defaultBrokerSideDoors());
    doc = JSON.parse(m.read('~/.claude/settings.json'));
    expect(doc.permissions).toBeUndefined();
  });
  it('writes mask for concrete files, denies wildcard files, preserves existing controls and refuses Codex mixed filter forms', async () => {
    m = testMachine(); m.write('~/.claude/settings.json', JSON.stringify({ sandbox: { enabled: true }, permissions: { deny: ['Read(~/.aws/credentials)'] } }));
    await writeSideDoorConfigs(m.env('user'), ['claude-code'], { ...settings(), claudeSandboxCredentials: 'mask' });
    expect(JSON.parse(m.read('~/.claude/settings.json')).sandbox.credentials.files).toContainEqual({ path: '~/.aws/credentials', mode: 'mask' });
    await removeSideDoorConfigs(m.env('user'));
    expect(JSON.parse(m.read('~/.claude/settings.json')).permissions.deny).toEqual(['Read(~/.aws/credentials)']);
    m.write('~/.codex/config.toml', '[shell_environment_policy]\nfilters = []\n');
    await expect(writeSideDoorConfigs(m.env('user'), ['claude-code', 'codex'], settings())).rejects.toThrow('combining filters');
    expect(JSON.parse(m.read('~/.claude/settings.json')).sandbox.credentials).toBeUndefined();
  });
  it('refuses edited scalar settings and malformed native settings rather than claiming success', async () => {
    m = testMachine(); m.write('~/.claude/settings.json', '{"sandbox":{"enabled":true}}\n');
    await writeSideDoorConfigs(m.env('user'), ['claude-code'], settings());
    const doc = JSON.parse(m.read('~/.claude/settings.json')); doc.env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB = '0';
    m.write('~/.claude/settings.json', JSON.stringify(doc));
    await expect(removeSideDoorConfigs(m.env('user'))).rejects.toThrow('changed after installation');
    m.write('~/.claude/settings.json', 'not JSON');
    await expect(writeSideDoorConfigs(m.env('user'), ['claude-code'], settings())).rejects.toThrow();
  });
  it('doctor checks the actual settings, detects sandbox disablement and does not claim same-user isolation', async () => {
    m = testMachine(); m.write('~/.claude/settings.json', '{"sandbox":{"enabled":true}}\n');
    const ctx = createDoctorContext({ home: m.home, projectDir: null, platform: m.env('user').platform });
    expect((await brokerSideDoors.run(ctx))[0]!.status).toBe('warn');
    await writeSideDoorConfigs(m.env('user'), ['claude-code'], settings());
    const closed = (await brokerSideDoors.run(ctx))[0]!;
    expect(closed.status).toBe('ok'); expect(closed.message).toContain('user install can be bypassed');
    const doc = JSON.parse(m.read('~/.claude/settings.json')); doc.sandbox.enabled = false;
    m.write('~/.claude/settings.json', JSON.stringify(doc));
    expect((await brokerSideDoors.run(ctx))[0]!.status).toBe('warn');
  });
});
