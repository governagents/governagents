/**
 * The managed installer's accounts and configuration: accounts from the account database (never
 * `$HOME`), root refused, the macOS console account as the default; the git email from a file the account owns, never
 * through a symbolic link; the managed config the hook accepts, and one it would refuse never written.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { gitEmailOf, lookupAccount, parsePasswdLine, readGitEmail, readOwnedFile, resolveAccounts, type AccountSystem } from '../../src/managed/accounts';
import { existingAccountAgents, managedConfigText, renderManagedConfig, sameWorkspace } from '../../src/managed/config';

const UID = process.getuid!();

const linux = (passwd: string): AccountSystem => ({ platform: 'linux', readFile: () => passwd, run: () => null, consoleUid: () => null });

describe('accounts', () => {
  it('reads Linux passwd and macOS id -P lines with the gid; refuses root and malformed names', () => {
    expect(parsePasswdLine('dev:x:1001:1002:Dev:/home/dev:/bin/sh')).toEqual({ name: 'dev', uid: 1001, gid: 1002, home: '/home/dev' });
    expect(parsePasswdLine('alice:********:501:20::0:0:Alice:/Users/alice:/bin/zsh')).toEqual({ name: 'alice', uid: 501, gid: 20, home: '/Users/alice' });
    expect(parsePasswdLine('bad:x:1:1:x:relative:/bin/sh')).toBeNull();
    const sys = linux('root:x:0:0:root:/root:/bin/sh\ndev:x:1001:1002:Dev:/home/dev:/bin/sh\n');
    expect(lookupAccount('dev', sys)).toEqual({ ok: true, account: { name: 'dev', uid: 1001, gid: 1002, home: '/home/dev' } });
    expect(lookupAccount('root', sys)).toMatchObject({ ok: false });
    expect(lookupAccount('nobody', sys)).toMatchObject({ ok: false, reason: 'the OS account nobody is not in the account database' });
    expect(lookupAccount('../etc', sys)).toMatchObject({ ok: false });
  });

  it('with no --user: the console account on macOS, a clear refusal on Linux', () => {
    const mac: AccountSystem = { platform: 'darwin', readFile: () => '', run: (cmd, args) => (cmd === '/usr/bin/id' && ['501', 'alice'].includes(args[1]!) ? 'alice:********:501:20::0:0:Alice:/Users/alice:/bin/zsh\n' : null), consoleUid: () => 501 };
    expect(resolveAccounts([], mac)).toEqual({ ok: true, accounts: [{ name: 'alice', uid: 501, gid: 20, home: '/Users/alice' }] });
    expect(resolveAccounts([], { ...mac, consoleUid: () => 0 })).toMatchObject({ ok: false });
    expect(resolveAccounts([], linux(''))).toMatchObject({ ok: false, reason: expect.stringContaining('--user') });
  });
});

describe('the git email', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(path.join(tmpdir(), 'sy-gitcfg-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('takes user.email from the [user] section, an email-shaped value only', () => {
    expect(gitEmailOf('[core]\n\temail = no@example.test\n[user]\n\tname = Dev\n\temail = dev@example.test ; work\n')).toBe('dev@example.test');
    expect(gitEmailOf('[user]\n\temail = "quoted@example.test"\n')).toBe('quoted@example.test');
    expect(gitEmailOf('[user]\n\temail = not-an-email\n')).toBeNull();
  });

  it('reads only a regular file the account owns, never through a symbolic link', () => {
    writeFileSync(path.join(dir, 'real'), '[user]\n\temail = dev@example.test\n');
    symlinkSync(path.join(dir, 'real'), path.join(dir, '.gitconfig'));
    expect(readOwnedFile(path.join(dir, '.gitconfig'), UID, 1024)).toBeNull();
    expect(readOwnedFile(path.join(dir, 'real'), UID, 1024)).toContain('dev@example.test');
    expect(readOwnedFile(path.join(dir, 'real'), UID + 1, 1024)).toBeNull();
    expect(readOwnedFile(path.join(dir, 'real'), UID, 4)).toBeNull();
    writeFileSync(path.join(dir, 'home.gitconfig'), '');
    expect(readGitEmail({ name: 'dev', uid: UID, gid: 0, home: dir })).toBeNull();
  });
});

describe('the managed config', () => {
  const input = {
    url: 'https://app.example.test',
    tenant: 'acme',
    machineId: '7a1e0000-0000-4000-8000-0000000000aa',
    bundlePublicKeys: [],
    accounts: [{ osUser: 'dev', runtimes: [
      { runtime: 'claude-code', agent: { agentId: 'agent-cc', keyPath: '/etc/governagents/keys/1001/claude-code.pem', keyId: '60000000-0000-4000-8000-000000000000' } },
      { runtime: 'codex', agent: { agentId: 'agent-cx', keyPath: '/etc/governagents/keys/1001/codex.pem' } },
    ] }],
  };

  it('renders 1.4\'s managed format with machineId, the account\'s own agent and its runtime agents; the hook accepts it', () => {
    const doc = renderManagedConfig({ ...input, offline: { mode: 'fail-closed' } });
    expect(doc).toEqual({
      version: 1, url: 'https://app.example.test', tenant: 'acme', pinnedHost: 'app.example.test', machineId: input.machineId, bundlePublicKeys: [],
      agents: { dev: { agentId: 'agent-cc', keyPath: '/etc/governagents/keys/1001/claude-code.pem', keyId: '60000000-0000-4000-8000-000000000000', runtimeAgents: { 'claude-code': { agentId: 'agent-cc', keyPath: '/etc/governagents/keys/1001/claude-code.pem' }, codex: { agentId: 'agent-cx', keyPath: '/etc/governagents/keys/1001/codex.pem' } } } },
      offline: { mode: 'fail-closed' },
    });
    expect(managedConfigText(doc, [{ name: 'dev', uid: 1001, home: '/home/dev' }])).toContain('"machineId"');
    expect(existingAccountAgents(doc, 'dev')).toEqual({ 'claude-code': { agentId: 'agent-cc', keyPath: '/etc/governagents/keys/1001/claude-code.pem', keyId: '60000000-0000-4000-8000-000000000000' }, codex: { agentId: 'agent-cx', keyPath: '/etc/governagents/keys/1001/codex.pem' } });
    expect(sameWorkspace(doc, 'acme', 'https://APP.example.test')).toBe(true);
    expect(sameWorkspace(doc, 'other', 'https://app.example.test')).toBe(false);
    // A regional apiBase: the file names the --url it was enrolled through.
    const regional = renderManagedConfig({ ...input, url: 'https://eu.example.test', enrollOrigin: 'https://app.example.test' });
    expect(regional).toMatchObject({ url: 'https://eu.example.test', pinnedHost: 'eu.example.test', enrollOrigin: 'https://app.example.test' });
    expect(sameWorkspace(regional, 'acme', 'https://app.example.test')).toBe(true);
    expect(sameWorkspace(regional, 'acme', 'https://staging.example.test')).toBe(false);
    expect(renderManagedConfig({ ...input, enrollOrigin: 'https://app.example.test' })).not.toHaveProperty('enrollOrigin');
  });

  it('never writes a file the hook would refuse, or one with no agent', () => {
    expect(() => managedConfigText(renderManagedConfig({ ...input, url: 'http://app.example.test' }), [])).toThrow('the hook would refuse');
    expect(() => managedConfigText(renderManagedConfig({ ...input, accounts: [] }), [])).toThrow('no agent');
  });
});
