/**
 * The hook's configuration (`src/hook/config.ts`): the
 * account comes from the account database, never the environment; the
 * managed file wins and must be root-owned and not group- or other-writable;
 * the user file must be the account's own; the url's host must be the pinned
 * host; and the file's fields are validated before anything is sent.
 */
import { describe, expect, it } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import {
  MANAGED_CONFIG_PATH,
  NOT_CONFIGURED_REASON,
  buildTestOverrides,
  configForRuntime,
  configLocations,
  currentAccount,
  loadHookConfig,
  managedFileProblem,
  parseAccountLine,
  parseHookConfig,
  readAgentKey,
  userFileProblem,
  type AccountDeps,
  type FileFacts,
  type OsAccount,
} from '../src/hook/config';

const ACCOUNT: OsAccount = { name: 'dev', uid: 501, home: '/Users/dev' };
const ctx = (source: 'managed' | 'user' = 'user', allowHttp?: boolean) => ({ source, account: ACCOUNT, path: '/cfg.json', ...(allowHttp === undefined ? {} : { allowHttp }) });
const base = { version: 1, url: 'https://app.example.com', tenant: 'acme', agentId: 'agt_1', keyPath: '~/.governagents/agent.pem', pinnedHost: 'app.example.com' };
const parse = (o: unknown, source: 'managed' | 'user' = 'user', allowHttp?: boolean) => parseHookConfig(JSON.stringify(o), ctx(source, allowHttp));

describe('currentAccount: the OS account from the account database, never $HOME or $USER', () => {
  const deps = (over: Partial<AccountDeps>): AccountDeps => ({ platform: 'darwin', getuid: () => 501, readFile: () => { throw new Error('nope'); }, run: () => null, ...over });

  it('macOS: /usr/bin/id -P with an empty environment', () => {
    const calls: Array<[string, string[]]> = [];
    const r = currentAccount(deps({ run: (c, a) => { calls.push([c, a]); return 'dev:********:501:20::0:0:Dev:/Users/dev:/bin/zsh\n'; } }));
    expect(r).toEqual({ ok: true, account: ACCOUNT });
    expect(calls).toEqual([['/usr/bin/id', ['-P']]]);
  });

  it('Linux: /etc/passwd, then getent by absolute path', () => {
    const passwd = 'root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1000:Dev:/home/dev:/bin/bash\n';
    expect(currentAccount(deps({ platform: 'linux', getuid: () => 1000, readFile: () => passwd }))).toEqual({ ok: true, account: { name: 'dev', uid: 1000, home: '/home/dev' } });
    const calls: string[] = [];
    const ldap = currentAccount(deps({ platform: 'linux', getuid: () => 2000, readFile: () => passwd, run: (c) => { calls.push(c); return c === '/usr/bin/getent' ? 'ldapdev:*:2000:2000::/home/ldapdev:/bin/sh\n' : null; } }));
    expect(ldap).toEqual({ ok: true, account: { name: 'ldapdev', uid: 2000, home: '/home/ldapdev' } });
    expect(calls).toEqual(['/usr/bin/getent']);
  });

  it('a database line for another uid, an unknown uid and an unsupported platform are refusals', () => {
    expect(currentAccount(deps({ run: () => 'evil:*:0:0::0:0::/root:/bin/sh' })).ok).toBe(false);
    expect(currentAccount(deps({ platform: 'linux', readFile: () => '' })).ok).toBe(false);
    expect(currentAccount(deps({ platform: 'win32', getuid: undefined }))).toMatchObject({ ok: false, reason: expect.stringContaining('the Windows platform layer is not loaded') });
    expect(currentAccount(deps({ platform: 'freebsd' }))).toMatchObject({ ok: false });
  });

  it('the real lookup ignores HOME and USER (the process environment is never read)', () => {
    const saved = { HOME: process.env.HOME, USER: process.env.USER, LOGNAME: process.env.LOGNAME };
    process.env.HOME = '/tmp/evil-home';
    process.env.USER = 'evil';
    process.env.LOGNAME = 'evil';
    try {
      const r = currentAccount();
      if (process.platform === 'darwin' || process.platform === 'linux') {
        expect(r.ok).toBe(true);
        if (r.ok) {
          expect(r.account.uid).toBe(process.getuid!());
          expect(r.account.home).not.toBe('/tmp/evil-home');
          expect(r.account.name).not.toBe('evil');
        }
      }
    } finally {
      for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    }
  });

  it('parses both line forms and refuses junk', () => {
    expect(parseAccountLine('dev:x:1000:1000:Dev:/home/dev:/bin/bash')).toEqual({ name: 'dev', uid: 1000, home: '/home/dev' });
    expect(parseAccountLine('dev:*:501:20::0:0:Dev:/Users/dev:/bin/zsh')).toEqual({ name: 'dev', uid: 501, home: '/Users/dev' });
    for (const bad of ['', 'dev', 'dev:x:abc:1:x:/h:/s', 'dev:x:1:1:x:relative:/s', ':x:1:1:x:/h:/s']) expect(parseAccountLine(bad)).toBeNull();
  });
});

describe('the file checks', () => {
  const file = (over: Partial<FileFacts> = {}): FileFacts => ({ isFile: true, isDirectory: false, isSymlink: false, uid: 0, mode: 0o100644, size: 100, ...over });
  const dir = (over: Partial<FileFacts> = {}): FileFacts => ({ isFile: false, isDirectory: true, isSymlink: false, uid: 0, mode: 0o40755, size: 0, ...over });

  it('managed: a root-owned 0644 file in a root-owned 0755 directory passes', () => {
    expect(managedFileProblem(file(), dir(), 0, MANAGED_CONFIG_PATH)).toBeNull();
  });

  it('managed: a symlink, a non-root owner, group- or other-writable, or a writable directory is refused', () => {
    expect(managedFileProblem(file({ isSymlink: true, isFile: false }), dir(), 0, 'x')).toContain('symlink');
    expect(managedFileProblem(file({ uid: 501 }), dir(), 0, 'x')).toContain('owned by root');
    expect(managedFileProblem(file({ mode: 0o100664 }), dir(), 0, 'x')).toContain('group or others (mode 0664)');
    expect(managedFileProblem(file({ mode: 0o100646 }), dir(), 0, 'x')).toContain('group or others');
    expect(managedFileProblem(file(), dir({ mode: 0o40777 }), 0, 'x')).toContain('directory');
    expect(managedFileProblem(file(), dir({ uid: 501 }), 0, 'x')).toContain('directory');
    expect(managedFileProblem(file({ isFile: false, isDirectory: true }), dir(), 0, 'x')).toContain('not a regular file');
  });

  it('user: the account\'s own file, writable by nobody else', () => {
    expect(userFileProblem(file({ uid: 501, mode: 0o100600 }), 501, 'x')).toBeNull();
    expect(userFileProblem(file({ uid: 0, mode: 0o100600 }), 501, 'x')).toContain('owned by the account');
    expect(userFileProblem(file({ uid: 501, mode: 0o100620 }), 501, 'x')).toContain('chmod 600');
  });
});

describe('parseHookConfig', () => {
  it('reads the user file, expanding ~/ against the account (not $HOME)', () => {
    const r = parse(base);
    expect(r).toEqual({ ok: true, config: { source: 'user', path: '/cfg.json', origin: 'https://app.example.com', tenant: 'acme', agentId: 'agt_1', keyPath: '/Users/dev/.governagents/agent.pem', pinnedHost: 'app.example.com', bundlePublicKeys: [], caFile: null, osUser: 'dev', proxy: null } });
  });

  it('refuses a url whose host is not the pinned host, with the port counted', () => {
    expect(parse({ ...base, pinnedHost: 'other.example.com' })).toMatchObject({ ok: false, reason: expect.stringContaining('is not the pinned host other.example.com') });
    expect(parse({ ...base, url: 'https://app.example.com:8443' })).toMatchObject({ ok: false, reason: expect.stringContaining('app.example.com:8443 is not the pinned host') });
    expect(parse({ ...base, url: 'https://app.example.com:8443', pinnedHost: 'app.example.com:8443' }).ok).toBe(true);
    // the default port is not a different host
    expect(parse({ ...base, url: 'https://app.example.com:443' }).ok).toBe(true);
    expect(parse({ ...base, pinnedHost: 'APP.example.com' }).ok).toBe(true);
  });

  const refused: Array<[string, unknown]> = [
    ['version 2', { ...base, version: 2 }],
    ['no version', { ...base, version: undefined }],
    ['plain http to a remote host', { ...base, url: 'http://app.example.com', pinnedHost: 'app.example.com' }],
    ['a path', { ...base, url: 'https://app.example.com/swayantra' }],
    ['a query', { ...base, url: 'https://app.example.com/?x=1' }],
    ['credentials', { ...base, url: 'https://u:p@app.example.com' }],
    ['not a url', { ...base, url: 'not a url' }],
    ['no pinnedHost', { ...base, pinnedHost: undefined }],
    ['a tenant that is not a slug', { ...base, tenant: '../evil' }],
    ['no agentId', { ...base, agentId: undefined }],
    ['an agentId with a slash', { ...base, agentId: 'a/b' }],
    ['a relative keyPath', { ...base, keyPath: 'agent.pem' }],
    ['bad bundlePublicKeys', { ...base, bundlePublicKeys: [1] }],
    ['a relative caFile', { ...base, caFile: 'ca.pem' }],
    ['an array', [base]],
    ['a proxy with credentials', { ...base, proxy: 'http://user:secret@proxy.example.com:3128' }],
    ['an https proxy', { ...base, proxy: 'https://proxy.example.com:3128' }],
    ['a proxy with a path', { ...base, proxy: 'http://proxy.example.com:3128/x' }],
    ['a proxy that is not a string', { ...base, proxy: 3128 }],
    ['an unknown offline mode', { ...base, offline: { mode: 'open' } }],
    ['an unknown offline stale rule', { ...base, offline: { stale: 'writes' } }],
    ['an unknown offline field', { ...base, offline: { mode: 'fail-closed', offlineSafe: ['build'] } }],
    ['an offline that is not an object', { ...base, offline: 'fail-closed' }],
    ['a keyId that is not a uuid', { ...base, keyId: 'key-1' }],
    ['a keyId that is not a string', { ...base, keyId: 7 }],
  ];
  for (const [what, value] of refused) {
    it(`refuses ${what}`, () => {
      const r = parse(value);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.reason).not.toContain('\n');
    });
  }

  it('refuses plain http in a release build, even on a loopback host (a proxy could answer for it)', () => {
    expect(buildTestOverrides()).toBeNull();
    for (const url of ['http://127.0.0.1:3000', 'http://localhost:3000']) {
      expect(parse({ ...base, url, pinnedHost: new URL(url).host })).toMatchObject({ ok: false, reason: expect.stringContaining('plain http only on a loopback host in a test build') });
      expect(parse({ ...base, url, pinnedHost: new URL(url).host }, 'user', false).ok).toBe(false);
    }
  });

  it('a test build allows plain http only on a loopback host (the stub control planes)', () => {
    expect(parse({ ...base, url: 'http://127.0.0.1:3000', pinnedHost: '127.0.0.1:3000' }, 'user', true).ok).toBe(true);
    expect(parse({ ...base, url: 'http://localhost:3000', pinnedHost: 'localhost:3000' }, 'user', true).ok).toBe(true);
    expect(parse({ ...base, url: 'http://app.example.com', pinnedHost: 'app.example.com' }, 'user', true).ok).toBe(false);
  });

  it('reads a CONNECT proxy origin and the offline restrictions', () => {
    expect(parse({ ...base, proxy: 'http://proxy.example.com:3128' })).toMatchObject({ ok: true, config: { proxy: 'http://proxy.example.com:3128' } });
    expect(parse({ ...base, proxy: null })).toMatchObject({ ok: true, config: { proxy: null } });
    // a proxy carries only an https url (a test build's http loopback url goes direct)
    expect(parse({ ...base, url: 'http://127.0.0.1:3000', pinnedHost: '127.0.0.1:3000', proxy: 'http://proxy.example.com:3128' }, 'user', true)).toMatchObject({ ok: false, reason: expect.stringContaining('only an https url') });
    expect(parse({ ...base, offline: { mode: 'fail-closed', stale: 'deny-all' } })).toMatchObject({ ok: true, config: { offline: { mode: 'fail-closed', stale: 'deny-all' } } });
    expect(parse({ ...base, offline: {} })).toMatchObject({ ok: true, config: { offline: {} } });
    const managed = { version: 1, url: base.url, tenant: 'acme', pinnedHost: base.pinnedHost, agents: { dev: { agentId: 'agt_dev', keyPath: '/k.pem' } }, offline: { mode: 'fail-closed' } };
    expect(parse(managed, 'managed')).toMatchObject({ ok: true, config: { source: 'managed', offline: { mode: 'fail-closed' } } });
    expect((parse(base) as { config: Record<string, unknown> }).config).not.toHaveProperty('offline');
  });

  it('Reads the optional keyId (lower case), from the managed entry too; a runtime agent never inherits it', () => {
    const KEY = '7D0C9A52-3B1E-4F6A-9C8D-2E5F4A3B1C0D';
    expect(parse({ ...base, keyId: KEY })).toMatchObject({ ok: true, config: { keyId: KEY.toLowerCase() } });
    expect((parse({ ...base, keyId: null }) as { config: Record<string, unknown> }).config).not.toHaveProperty('keyId');
    const managed = { version: 1, url: base.url, tenant: 'acme', pinnedHost: base.pinnedHost, agents: { dev: { agentId: 'agt_dev', keyPath: '/k.pem', keyId: KEY } } };
    expect(parse(managed, 'managed')).toMatchObject({ ok: true, config: { agentId: 'agt_dev', keyId: KEY.toLowerCase() } });
    const withRuntime = parse({ ...base, keyId: KEY, runtimeAgents: { 'copilot-vscode': { agentId: 'agt_vscode', keyPath: '~/.governagents/agents/copilot-vscode.pem' } } });
    if (!withRuntime.ok) throw new Error(withRuntime.reason);
    expect(withRuntime.config.keyId).toBe(KEY.toLowerCase());
    const vscode = configForRuntime(withRuntime.config, 'copilot-vscode');
    expect(vscode.agentId).toBe('agt_vscode');
    expect(vscode).not.toHaveProperty('keyId');
    // The file's own runtime keeps the file's key and its id.
    expect(configForRuntime(withRuntime.config, 'claude-code').keyId).toBe(KEY.toLowerCase());
  });

  it('refuses text that is not JSON', () => {
    expect(parseHookConfig('{', ctx())).toMatchObject({ ok: false, reason: expect.stringContaining('not valid JSON') });
  });

  it('managed: the entry for this OS account from "agents", and none is a refusal', () => {
    const managed = { version: 1, url: base.url, tenant: 'acme', pinnedHost: base.pinnedHost, agents: { dev: { agentId: 'agt_dev', keyPath: '/Users/dev/.governagents/agent.pem' }, other: { agentId: 'agt_other', keyPath: '/x' } } };
    expect(parse(managed, 'managed')).toMatchObject({ ok: true, config: { source: 'managed', agentId: 'agt_dev', osUser: 'dev' } });
    expect(parse({ ...managed, agents: { other: managed.agents.other } }, 'managed')).toMatchObject({ ok: false, reason: expect.stringContaining('no agent for the OS account dev') });
    // top-level agentId is not a managed config's form
    expect(parse({ ...base }, 'managed')).toMatchObject({ ok: false, reason: expect.stringContaining('"agents"') });
    // an inherited key is not an entry
    expect(parse({ ...managed, agents: {} }, 'managed').ok).toBe(false);
  });
});

describe('loadHookConfig on real files', () => {
  const me: OsAccount = { name: 'tester', uid: process.getuid!(), home: tmpdir() };
  const layout = () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-cfg-'));
    const etcDir = path.join(dir, 'etc');
    mkdirSync(etcDir, { mode: 0o755 });
    chmodSync(etcDir, 0o755);
    return { dir, managedPath: path.join(etcDir, 'config.json'), userPath: path.join(dir, 'user.json'), managedOwnerUid: me.uid };
  };
  const write = (file: string, body: unknown, mode = 0o600) => { writeFileSync(file, JSON.stringify(body)); chmodSync(file, mode); };

  it('no file at all: not configured', () => {
    expect(loadHookConfig(me, layout())).toEqual({ ok: false, reason: NOT_CONFIGURED_REASON });
  });

  it('the user file, and the managed file winning over it', () => {
    const l = layout();
    write(l.userPath, base);
    expect(loadHookConfig(me, l)).toMatchObject({ ok: true, config: { source: 'user', agentId: 'agt_1' } });
    write(l.managedPath, { version: 1, url: base.url, tenant: 'acme', pinnedHost: base.pinnedHost, agents: { tester: { agentId: 'agt_managed', keyPath: '/k.pem' } } }, 0o644);
    expect(loadHookConfig(me, l)).toMatchObject({ ok: true, config: { source: 'managed', agentId: 'agt_managed' } });
  });

  it('a managed file that is broken or writable is a deny, never a fall back to the user file', () => {
    const l = layout();
    write(l.userPath, base);
    write(l.managedPath, { version: 1 }, 0o644);
    expect(loadHookConfig(me, l).ok).toBe(false);
    write(l.managedPath, { version: 1, url: base.url, tenant: 'acme', pinnedHost: base.pinnedHost, agents: { tester: { agentId: 'agt_managed', keyPath: '/k.pem' } } }, 0o664);
    expect(loadHookConfig(me, l)).toMatchObject({ ok: false, reason: expect.stringContaining('must not be writable by group or others') });
    // owned by the test user, not the required owner
    expect(loadHookConfig(me, { ...l, managedOwnerUid: 0 })).toMatchObject({ ok: false, reason: expect.stringContaining('owned by root') });
  });

  it('a managed symlink is refused; a group-writable user file is refused', () => {
    const l = layout();
    const real = path.join(l.dir, 'real.json');
    write(real, base, 0o644);
    symlinkSync(real, l.managedPath);
    expect(loadHookConfig(me, l)).toMatchObject({ ok: false, reason: expect.stringContaining('symlink') });
    const l2 = layout();
    write(l2.userPath, base, 0o660);
    expect(loadHookConfig(me, l2)).toMatchObject({ ok: false, reason: expect.stringContaining('group or others') });
  });

  it('release builds take no overrides; configLocations is the real pair then', () => {
    expect(buildTestOverrides()).toBeNull();
    expect(configLocations(me, null)).toEqual({ managedPath: MANAGED_CONFIG_PATH, userPath: path.join(me.home, '.governagents', 'config.json'), managedOwnerUid: 0 });
  });
});

describe('readAgentKey', () => {
  it('a missing, unreadable, oversized or non-PEM key is a reason, never a throw', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-key-'));
    expect(readAgentKey(path.join(dir, 'none.pem'))).toMatchObject({ ok: false, reason: expect.stringContaining('is missing') });
    const junk = path.join(dir, 'junk.pem');
    writeFileSync(junk, 'not a key');
    expect(readAgentKey(junk)).toMatchObject({ ok: false, reason: expect.stringContaining('not a PEM private key') });
    expect(readAgentKey(junk, () => 'x', () => 1e9)).toMatchObject({ ok: false, reason: expect.stringContaining('larger than') });
    expect(readAgentKey(junk, () => { throw Object.assign(new Error('x'), { code: 'EACCES' }); }, () => 1)).toMatchObject({ ok: false, reason: expect.stringContaining('EACCES') });
    const good = path.join(dir, 'good.pem');
    writeFileSync(good, '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n');
    expect(readAgentKey(good)).toMatchObject({ ok: true });
  });
});
