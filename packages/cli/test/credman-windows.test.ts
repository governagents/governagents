/**
 * The CLI login in Windows Credential Manager (`../src/platform/credman-windows.ts`): the
 * adapter's contract against a fake `CredManApi` on every host, and, on the Windows job only, a real `CredWriteW`,
 * `CredReadW`, `CredEnumerateW` and `CredDeleteW` round trip through `bun:ffi` (live until that job runs).
 *
 *   - one login per OS account: a write replaces every Govern Agents target; a read finds it, and refuses two;
 *   - the target name carries the API base and the user; nothing secret is in the target, the user name or the
 *     comment, only in the blob;
 *   - a credential whose name does not match the login it holds is refused; a blob over the Credential Manager limit
 *     is refused, never cut;
 *   - it reports no isolation from the same user; `openCredentialStore` picks it on `win32`, and without it refuses
 *     (or, with `--allow-file-credentials` and the platform's primitives, writes the file with the private DACL).
 */
import { describe, expect, it } from 'bun:test';
import { randomBytes } from 'node:crypto';
import { openCredentialStore, type StoredCliLogin } from '../src/credentials/store';
import { CRED_MAX_CREDENTIAL_BLOB_SIZE, credmanTarget, CREDMAN_TARGET_PREFIX, loadCredManApi, WindowsCredentialManagerStore, type CredManApi, type CredManCredential } from '../src/platform/credman-windows';
import { privateDaclSddl } from '../src/platform/windows-acl';
import { USER_SID } from './helpers/fake-win32';
import { FakeWindowsHost, PROFILE } from './helpers/fake-windows-host';
import { describeWindows } from './windows-guard';

const LOGIN: StoredCliLogin = {
  version: 1,
  accessToken: 'swyc_access_0123456789abcdefghij',
  refreshToken: 'swyc_refresh_0123456789abcdefghij',
  accessExpiresAt: '2026-10-20T12:00:00.000Z',
  tenant: { slug: 'acme', name: 'Acme Ünïcode' },
  user: { email: 'jane@example.com' },
  apiBase: 'https://eu.app.example.com/',
  savedAt: '2026-10-20T11:00:00.000Z',
};

class FakeCredMan implements CredManApi {
  readonly items = new Map<string, CredManCredential>();
  readonly calls: string[] = [];
  failWith: string | null = null;
  write(cred: CredManCredential) { this.calls.push(`write ${cred.target}`); if (this.failWith) throw new Error(this.failWith); this.items.set(cred.target, { ...cred, blob: new Uint8Array(cred.blob) }); }
  read(target: string) { this.calls.push(`read ${target}`); if (this.failWith) throw new Error(this.failWith); const c = this.items.get(target); return c ? { ...c, blob: new Uint8Array(c.blob) } : null; }
  list(prefix: string) { this.calls.push(`list ${prefix}`); if (this.failWith) throw new Error(this.failWith); return [...this.items.keys()].filter((k) => k.startsWith(prefix)); }
  delete(target: string) { this.calls.push(`delete ${target}`); if (this.failWith) throw new Error(this.failWith); return this.items.delete(target); }
}

describe('WindowsCredentialManagerStore', () => {
  it('writes one generic credential named by the API base and the user, reads it back and deletes it', async () => {
    const api = new FakeCredMan();
    const store = new WindowsCredentialManagerStore(api);
    expect(store.backend).toBe('windows-credential-manager');
    expect(store.isolation).toBe('none');
    expect(await store.read()).toBeNull();
    await store.write(LOGIN);
    const target = `${CREDMAN_TARGET_PREFIX}https://eu.app.example.com:jane@example.com`;
    expect([...api.items.keys()]).toEqual([target]);
    expect(credmanTarget(LOGIN)).toBe(target);
    const item = api.items.get(target)!;
    // Nothing secret outside the blob; the blob is the ASCII-only JSON the other stores keep.
    for (const visible of [item.target, item.userName, item.comment]) {
      expect(visible).not.toContain('swyc_');
    }
    expect(item.userName).toBe('jane@example.com');
    expect(Buffer.from(item.blob).toString('utf8')).toMatch(/^[\x20-\x7e]+$/);
    expect(await store.read()).toEqual(LOGIN);
    expect(await store.delete()).toBe(true);
    expect(await store.delete()).toBe(false);
    expect(api.items.size).toBe(0);
  });

  it('keeps one login per account: a new one replaces every other Govern Agents target, and two found are refused', async () => {
    const api = new FakeCredMan();
    const store = new WindowsCredentialManagerStore(api);
    await store.write(LOGIN);
    await store.write({ ...LOGIN, apiBase: 'https://us.app.example.com', user: { email: 'ops@example.com' } });
    expect([...api.items.keys()]).toEqual([`${CREDMAN_TARGET_PREFIX}https://us.app.example.com:ops@example.com`]);
    // Another program's credential is never touched.
    api.items.set('git:https://github.com', { target: 'git:https://github.com', userName: 'x', comment: '', blob: new Uint8Array([1]) });
    await store.write(LOGIN);
    expect(api.items.has('git:https://github.com')).toBe(true);
    api.items.set(`${CREDMAN_TARGET_PREFIX}https://other.example.com:x@example.com`, api.items.get(credmanTarget(LOGIN))!);
    await expect(store.read()).rejects.toThrow('2 Govern Agents logins');
  });

  it('refuses a credential that does not hold the login its name says, a login too large to keep, and reports API failures', async () => {
    const api = new FakeCredMan();
    const store = new WindowsCredentialManagerStore(api);
    await store.write(LOGIN);
    const t = credmanTarget(LOGIN);
    const other = Buffer.from(JSON.stringify({ ...LOGIN, apiBase: 'https://evil.example.com' }), 'utf8');
    api.items.set(t, { ...api.items.get(t)!, blob: new Uint8Array(other) });
    await expect(store.read()).rejects.toThrow('does not hold the login its name says');
    await expect(store.write({ ...LOGIN, accessToken: 'x'.repeat(CRED_MAX_CREDENTIAL_BLOB_SIZE) })).rejects.toThrow('more than Credential Manager keeps');
    api.failWith = 'Win32 error 1312';
    await expect(store.read()).rejects.toThrow('could not list');
    await expect(store.write(LOGIN)).rejects.toThrow('Win32 error 1312');
  });

  it('a login with no account is named "default"; an apiBase that is not a URL is refused', () => {
    expect(credmanTarget({ apiBase: 'https://app.example.com', user: null })).toBe(`${CREDMAN_TARGET_PREFIX}https://app.example.com:default`);
    expect(() => credmanTarget({ apiBase: 'not a url', user: null })).toThrow('not a URL');
  });
});

describe('openCredentialStore on win32', () => {
  it('picks Credential Manager when its calls load', async () => {
    const r = await openCredentialStore({ platform: 'win32', credMan: new FakeCredMan() });
    expect(r.ok && r.store.backend).toBe('windows-credential-manager');
  });

  it('without Credential Manager refuses, and writes no file', async () => {
    const r = await openCredentialStore({ platform: 'win32', credMan: null, home: PROFILE });
    expect(r).toMatchObject({ ok: false, error: 'no-keychain' });
    // The FFI layer does not load off Windows: the default is a refusal there too.
    expect(await loadCredManApi('darwin')).toBeNull();
  });

  it('with --allow-file-credentials, the file gets the private DACL through the platform\'s primitives', async () => {
    const host = new FakeWindowsHost();
    const files = host.platform.privateFiles(`${PROFILE}\\.governagents`);
    expect((await openCredentialStore({ platform: 'win32', credMan: null, allowFileCredentials: true, home: PROFILE })).ok).toBe(false);
    const r = await openCredentialStore({ platform: 'win32', credMan: null, allowFileCredentials: true, home: PROFILE, files });
    if (!r.ok) throw new Error(r.message);
    expect(r.store.backend).toBe('file');
    expect(r.warning).toContain('Any process running as your user can read it');
    await r.store.write(LOGIN);
    const file = `${PROFILE}\\.governagents\\credentials.json`;
    expect(host.win32.sddlOf(file)).toBe(`O:${USER_SID}${privateDaclSddl(USER_SID, { dir: false })}`);
    expect(await r.store.read()).toEqual(LOGIN);
    // A file another account can read is refused.
    host.win32.writeFile(file, JSON.stringify(LOGIN), `O:${USER_SID}D:P(A;;FA;;;${USER_SID})(A;;FR;;;WD)`);
    await expect(r.store.read()).rejects.toThrow();
  });
});

describeWindows('credman-windows: a real Credential Manager round trip', () => {
  it('CredWriteW, CredEnumerateW, CredReadW and CredDeleteW through bun:ffi', async () => {
    const api = await loadCredManApi('win32');
    expect(api).not.toBeNull();
    const target = `dev.swayantra.cli-test:${randomBytes(6).toString('hex')}`;
    const blob = new Uint8Array(Buffer.from('{"test":true}', 'utf8'));
    try {
      api!.write({ target, userName: 'test', comment: 'swayantra test', blob });
      expect(api!.list(target)).toEqual([target]);
      const back = api!.read(target);
      expect(back?.userName).toBe('test');
      expect(Buffer.from(back!.blob).toString('utf8')).toBe('{"test":true}');
    } finally {
      expect(api!.delete(target)).toBe(true);
    }
    expect(api!.read(target)).toBeNull();
    expect(api!.delete(target)).toBe(false);
  });
});
