/**
 * The CLI's credential store (`src/credentials/store.ts`), with
 * fake `security` and `secret-tool` programs in a temporary directory that record every argv and
 * stdin:
 *
 *   - the recorded argv never contains a token, the stored JSON or its hex: the secret travels
 *     only on stdin (`security -i`, `secret-tool store`);
 *   - macOS: the add command passes `-T` with the binary's absolute path (quoted when it has a
 *     space), and replaces rather than updates; with the framework calls (`macos-native.ts`, a
 *     fake here) reads and deletes never go through the `security` tool;
 *   - Linux: Secret Service store / lookup / clear;
 *   - no keychain and no flag: refused with a message naming Secret Service and how to install
 *     it, and no file is written; with `--allow-file-credentials` the file is 0600 in a 0700
 *     directory, and a file other accounts can read is refused;
 *   - the helper programs are found in the given directories, never through `$PATH`.
 * Every token here is generated or obviously fake.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { loadMacKeychainNative, type FfiModule, type MacKeychainNative } from '../src/credentials/macos-native';
import {
  asciiJson,
  CREDENTIAL_ACCOUNT,
  CREDENTIAL_SERVICE,
  FILE_CREDENTIALS_WARNING,
  existingCredentialStores,
  findKeychainProgram,
  LINUX_PROGRAM_DIRS,
  loginFromDeviceTokens,
  MACOS_PROGRAM_DIRS,
  openCredentialStore,
  parseStoredLogin,
  type StoredCliLogin,
} from '../src/credentials/store';

const ACCESS = 'swyc_fakeAccessTokenForTheStoreTest0000000';
const REFRESH = 'swyc_fakeRefreshTokenForTheStoreTest000000';
const LOGIN: StoredCliLogin = loginFromDeviceTokens({ accessToken: ACCESS, refreshToken: REFRESH, tokenType: 'Bearer', expiresIn: 3600, tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@acme.test' }, apiBase: 'https://app.example.test' }, Date.parse('2026-10-16T10:00:00Z'));

let dir = '';
let bin = '';
let home = '';

/** A fake program: a sh wrapper that runs a small script with this Bun, recording argv and stdin. */
function fakeProgram(name: string, script: string): void {
  const js = path.join(bin, `${name}.js`);
  writeFileSync(js, `const fs = require('node:fs');\nconst DIR = ${JSON.stringify(dir)};\nconst args = process.argv.slice(2);\nfs.appendFileSync(DIR + '/${name}.argv', JSON.stringify(args) + '\\n');\n${script}\n`);
  writeFileSync(path.join(bin, name), `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(js)} "$@"\n`);
  chmodSync(path.join(bin, name), 0o755);
}

const FAKE_SECURITY = `
const item = DIR + '/security.item';
const notFound = () => { process.stderr.write('security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\\n'); process.exit(44); };
if (args[0] === '-i') {
  const input = fs.readFileSync(0, 'utf8');
  fs.appendFileSync(DIR + '/security.stdin', input);
  for (const line of input.split('\\n').filter(Boolean)) {
    const parts = line.match(/"[^"]*"|\\S+/g).map((p) => p.replace(/^"|"$/g, ''));
    if (parts[0] !== 'add-generic-password') { process.exit(2); }
    if (fs.existsSync(item)) { process.stderr.write('security: SecKeychainItemCreateFromContent (<default>): The specified item already exists in the keychain.\\n'); process.exit(45); }
    fs.writeFileSync(item, Buffer.from(parts[parts.indexOf('-X') + 1], 'hex'));
    fs.writeFileSync(DIR + '/security.trusted', parts[parts.indexOf('-T') + 1]);
  }
  process.exit(0);
}
if (args[0] === 'find-generic-password') { if (!fs.existsSync(item)) notFound(); process.stdout.write(fs.readFileSync(item, 'utf8') + '\\n'); process.exit(0); }
if (args[0] === 'delete-generic-password') { if (!fs.existsSync(item)) notFound(); fs.unlinkSync(item); process.exit(0); }
process.exit(2);
`;

const FAKE_SECRET_TOOL = `
const item = DIR + '/secret-tool.item';
if (args[0] === 'store') { const input = fs.readFileSync(0, 'utf8'); fs.appendFileSync(DIR + '/secret-tool.stdin', input); fs.writeFileSync(item, input); process.exit(0); }
if (args[0] === 'lookup') { if (!fs.existsSync(item)) process.exit(1); process.stdout.write(fs.readFileSync(item, 'utf8')); process.exit(0); }
if (args[0] === 'clear') { if (fs.existsSync(item)) fs.unlinkSync(item); process.exit(0); }
process.exit(2);
`;

const read = (name: string) => (existsSync(path.join(dir, name)) ? readFileSync(path.join(dir, name), 'utf8') : '');
const argvLog = (name: string): string[][] => read(`${name}.argv`).split('\n').filter(Boolean).map((l) => JSON.parse(l) as string[]);
const secrets = [ACCESS, REFRESH, JSON.stringify(LOGIN), Buffer.from(JSON.stringify(LOGIN), 'utf8').toString('hex')];
const expectNoSecretIn = (text: string) => { for (const s of secrets) expect({ leaked: text.includes(s) }).toEqual({ leaked: false }); };

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'swy-store-'));
  bin = path.join(dir, 'bin');
  home = path.join(dir, 'home');
  mkdirSync(bin);
  mkdirSync(home);
  fakeProgram('security', FAKE_SECURITY);
  fakeProgram('secret-tool', FAKE_SECRET_TOOL);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('macOS keychain (fake security)', () => {
  const TRUSTED = '/Applications/Swa Yantra/bin/swayantra';

  it('the secret goes only on security -i stdin; the item trusts the binary by absolute path (-T); read, replace and delete work', async () => {
    const opened = await openCredentialStore({ platform: 'darwin', searchPath: [bin], execPath: TRUSTED, macNative: null, home });
    expect(opened.ok).toBe(true);
    if (!opened.ok) return;
    const store = opened.store;
    expect({ backend: store.backend, isolation: store.isolation, warning: opened.warning }).toEqual({ backend: 'macos-keychain', isolation: 'code-signature-bypassable', warning: null });
    expect(await store.read()).toBeNull();
    await store.write(LOGIN);
    expect(await store.read()).toEqual(LOGIN);
    // Replace (delete, then add): a second write does not fail on the existing item.
    const next = { ...LOGIN, accessToken: 'swyc_fakeSecondAccessTokenForTheStore00000' };
    await store.write(next);
    expect(await store.read()).toEqual(next);

    const stdin = read('security.stdin');
    expect(stdin).toContain(`add-generic-password -a ${CREDENTIAL_ACCOUNT} -s ${CREDENTIAL_SERVICE} -l "Govern Agents CLI login" -T "${TRUSTED}" -X `);
    expect(read('security.trusted')).toBe(TRUSTED);
    // argv: only `-i` for the add, and the non-secret find / delete arguments.
    const calls = argvLog('security');
    expect(calls.filter((a) => a[0] === '-i')).toEqual([['-i'], ['-i']]);
    for (const a of calls) expect(['-i', 'find-generic-password', 'delete-generic-password']).toContain(a[0]!);
    expectNoSecretIn(JSON.stringify(calls));

    expect(await store.delete()).toBe(true);
    expect(await store.read()).toBeNull();
    expect(await store.delete()).toBe(false);
    expect(existsSync(path.join(home, '.governagents', 'credentials.json'))).toBe(false);
  });

  it('with the framework calls, reads and deletes never run the security tool; a write deletes natively, then adds through security -i', async () => {
    const items = new Map<string, Uint8Array>();
    const calls: string[] = [];
    const native: MacKeychainNative = {
      find(service, account) { calls.push(`find ${service} ${account}`); const v = items.get(`${service}/${account}`); return v ? { status: 'found', data: v } : { status: 'not-found' }; },
      delete(service, account) { calls.push(`delete ${service} ${account}`); return items.delete(`${service}/${account}`) ? { status: 'deleted' } : { status: 'not-found' }; },
    };
    const opened = await openCredentialStore({ platform: 'darwin', searchPath: [bin], execPath: '/usr/local/bin/swayantra', macNative: native, home });
    if (!opened.ok) throw new Error('expected a store');
    expect(await opened.store.read()).toBeNull();
    await opened.store.write(LOGIN);
    expect(calls).toEqual([`find ${CREDENTIAL_SERVICE} ${CREDENTIAL_ACCOUNT}`, `delete ${CREDENTIAL_SERVICE} ${CREDENTIAL_ACCOUNT}`]);
    expect(argvLog('security')).toEqual([['-i']]);
    expect(read('security.stdin')).toContain('-T /usr/local/bin/swayantra -X ');
    // The fake security wrote the item; hand it to the fake framework, as the real keychain would.
    items.set(`${CREDENTIAL_SERVICE}/${CREDENTIAL_ACCOUNT}`, new Uint8Array(readFileSync(path.join(dir, 'security.item'))));
    expect(await opened.store.read()).toEqual(LOGIN);
    expect(await opened.store.delete()).toBe(true);
    expect(argvLog('security')).toEqual([['-i']]);
    // A framework error is reported, not swallowed as "no login".
    const failing = await openCredentialStore({ platform: 'darwin', searchPath: [bin], execPath: '/usr/local/bin/swayantra', macNative: { find: () => ({ status: 'error', code: -25308 }), delete: () => ({ status: 'error', code: -25308 }) }, home });
    if (!failing.ok) throw new Error('expected a store');
    await expect(failing.store.read()).rejects.toThrow(/-25308/);
  });

  it('a non-ASCII workspace name or email is stored as ASCII-only JSON, so security prints it back as text', async () => {
    const opened = await openCredentialStore({ platform: 'darwin', searchPath: [bin], execPath: '/usr/local/bin/swayantra', macNative: null, home });
    if (!opened.ok) throw new Error('expected a store');
    const intl = { ...LOGIN, tenant: { slug: 'acme', name: 'Ačme GmbH, 東京' }, user: { email: 'zoë@acme.test' } };
    await opened.store.write(intl);
    const hex = /-X ([0-9a-f]+)/.exec(read('security.stdin'))![1]!;
    expect(/^[\x00-\x7f]*$/.test(Buffer.from(hex, 'hex').toString('utf8'))).toBe(true);
    expect(asciiJson(intl)).toContain('\\u6771');
    expect(await opened.store.read()).toEqual(intl);
  });

  it('a trusted path with a quote is refused rather than passed to security -i', async () => {
    const opened = await openCredentialStore({ platform: 'darwin', searchPath: [bin], execPath: '/tmp/bad"path', macNative: null, home });
    if (!opened.ok) throw new Error('expected a store');
    await expect(opened.store.write(LOGIN)).rejects.toThrow(/cannot pass/);
    expect(read('security.stdin')).toBe('');
  });

  it('the framework loader is null off macOS; on macOS it loads, and a lookup of an item that does not exist is not-found', async () => {
    expect(await loadMacKeychainNative('linux')).toBeNull();
    if (process.platform !== 'darwin') return;
    const native = await loadMacKeychainNative();
    expect(native).not.toBeNull();
    // Read-only, and nothing matches: no keychain item is created or changed.
    expect(native!.find(`dev.swayantra.cli.test-absent-${Date.now()}`, 'nobody')).toEqual({ status: 'not-found' });
  });

  it('no /usr/bin/security: refused, unless --allow-file-credentials', async () => {
    const none = await openCredentialStore({ platform: 'darwin', searchPath: [path.join(dir, 'empty')], execPath: '/usr/local/bin/swayantra', macNative: null, home });
    expect(none).toMatchObject({ ok: false, error: 'no-keychain' });
    const file = await openCredentialStore({ platform: 'darwin', searchPath: [path.join(dir, 'empty')], execPath: '/usr/local/bin/swayantra', macNative: null, home, allowFileCredentials: true });
    expect(file.ok && file.store.backend).toBe('file');
  });
});

describe('macos-native.ts against a fake bun:ffi', () => {
  /** A fake of the three bun:ffi calls: `ptr` hands out handles; the fake framework writes through them. */
  function fakeFfi(items: Map<string, Uint8Array>, opts: { findStatus?: number; deleteStatus?: number; dlopenThrows?: boolean } = {}) {
    const views = new Map<number, ArrayBufferView>();
    const log: string[] = [];
    let next = 1000;
    const handle = (v: ArrayBufferView) => { const h = next++; views.set(h, v); return h; };
    const text = (h: number, n: number) => Buffer.from((views.get(h) as Uint8Array).subarray(0, n)).toString('utf8');
    const ffi = {
      ptr: (v: ArrayBufferView) => handle(v),
      toArrayBuffer: (h: number, offset: number, length: number) => { const v = views.get(h) as Uint8Array; return v.buffer.slice(v.byteOffset + offset, v.byteOffset + offset + length); },
      dlopen: (lib: string) => {
        if (opts.dlopenThrows) throw new Error('no such library');
        if (lib.includes('CoreFoundation')) return { symbols: { CFRelease: (h: number) => { log.push(`CFRelease ${h}`); } }, close() {} };
        return {
          symbols: {
            SecKeychainFindGenericPassword: (_kc: null, sl: number, sp: number, al: number, ap: number, lenP: number | null, dataP: number | null, itemP: number | null) => {
              const key = `${text(sp, sl)}/${text(ap, al)}`;
              log.push(`find ${key} data=${dataP !== null} item=${itemP !== null}`);
              if (opts.findStatus) return opts.findStatus;
              const v = items.get(key);
              if (!v) return -25300;
              if (lenP !== null) (views.get(lenP) as Uint32Array)[0] = v.length;
              if (dataP !== null) (views.get(dataP) as BigUint64Array)[0] = BigInt(handle(new Uint8Array(v)));
              if (itemP !== null) (views.get(itemP) as BigUint64Array)[0] = BigInt(handle(new Uint8Array(1)));
              return 0;
            },
            SecKeychainItemFreeContent: (_attrs: null, h: number) => { log.push(`free ${h}`); return 0; },
            SecKeychainItemDelete: (h: number) => { log.push(`delete ${h}`); if (opts.deleteStatus) return opts.deleteStatus; items.clear(); return 0; },
          },
          close() {},
        };
      },
    };
    return { ffi: ffi as unknown as FfiModule, log };
  }

  it('find copies the password out and frees it; a missing item is not-found; another status is an error', async () => {
    const items = new Map([[`${CREDENTIAL_SERVICE}/${CREDENTIAL_ACCOUNT}`, new Uint8Array(Buffer.from(JSON.stringify(LOGIN)))]]);
    const { ffi, log } = fakeFfi(items);
    const native = await loadMacKeychainNative('darwin', async () => ffi);
    const found = native!.find(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT);
    expect(found.status).toBe('found');
    expect(parseStoredLogin(Buffer.from((found as { data: Uint8Array }).data).toString('utf8'))).toEqual(LOGIN);
    expect(log[0]).toBe(`find ${CREDENTIAL_SERVICE}/${CREDENTIAL_ACCOUNT} data=true item=false`);
    expect(log.some((l) => l.startsWith('free '))).toBe(true);
    expect(native!.find('other', 'nobody')).toEqual({ status: 'not-found' });
    const failing = await loadMacKeychainNative('darwin', async () => fakeFfi(items, { findStatus: -25308 }).ffi);
    expect(failing!.find(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT)).toEqual({ status: 'error', code: -25308 });
    expect(failing!.delete(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT)).toEqual({ status: 'error', code: -25308 });
  });

  it('delete looks the item up without reading the password, deletes it and releases the ref, also when the delete fails', async () => {
    const key = `${CREDENTIAL_SERVICE}/${CREDENTIAL_ACCOUNT}`;
    const items = new Map([[key, new Uint8Array([1, 2, 3])]]);
    const { ffi, log } = fakeFfi(items);
    const native = await loadMacKeychainNative('darwin', async () => ffi);
    expect(native!.delete(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT)).toEqual({ status: 'deleted' });
    expect(log[0]).toBe(`find ${key} data=false item=true`);
    expect(log.filter((l) => l.startsWith('delete ')).length).toBe(1);
    expect(log.filter((l) => l.startsWith('CFRelease ')).length).toBe(1);
    expect(log.some((l) => l.startsWith('free '))).toBe(false);
    expect(native!.delete(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT)).toEqual({ status: 'not-found' });
    const refused = fakeFfi(new Map([[key, new Uint8Array([1])]]), { deleteStatus: -25244 });
    const n2 = await loadMacKeychainNative('darwin', async () => refused.ffi);
    expect(n2!.delete(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT)).toEqual({ status: 'error', code: -25244 });
    expect(refused.log.filter((l) => l.startsWith('CFRelease ')).length).toBe(1);
  });

  it('a framework that will not load gives null, so the store falls back to the security tool', async () => {
    expect(await loadMacKeychainNative('darwin', async () => fakeFfi(new Map(), { dlopenThrows: true }).ffi)).toBeNull();
    expect(await loadMacKeychainNative('darwin', async () => { throw new Error('no bun:ffi'); })).toBeNull();
  });
});

describe('Linux Secret Service (fake secret-tool)', () => {
  it('store reads the secret from stdin; lookup and clear; argv carries only the attributes', async () => {
    const opened = await openCredentialStore({ platform: 'linux', searchPath: [bin], hasSessionBus: () => true, home });
    if (!opened.ok) throw new Error('expected a store');
    expect({ backend: opened.store.backend, isolation: opened.store.isolation }).toEqual({ backend: 'secret-service', isolation: 'none' });
    expect(await opened.store.read()).toBeNull();
    await opened.store.write(LOGIN);
    expect(read('secret-tool.stdin')).toBe(JSON.stringify(LOGIN));
    expect(await opened.store.read()).toEqual(LOGIN);
    expect(await opened.store.delete()).toBe(true);
    expect(await opened.store.read()).toBeNull();
    const calls = argvLog('secret-tool');
    expect(calls).toContainEqual(['store', '--label=Govern Agents CLI login', 'service', CREDENTIAL_SERVICE, 'account', CREDENTIAL_ACCOUNT]);
    expect(calls).toContainEqual(['lookup', 'service', CREDENTIAL_SERVICE, 'account', CREDENTIAL_ACCOUNT]);
    expect(calls).toContainEqual(['clear', 'service', CREDENTIAL_SERVICE, 'account', CREDENTIAL_ACCOUNT]);
    expectNoSecretIn(JSON.stringify(calls));
  });

  it('a secret-tool or security earlier on $PATH is not used: programs are found only in the given (default: system) directories', () => {
    const savedPath = process.env.PATH;
    process.env.PATH = `${bin}:${savedPath ?? ''}`;
    try {
      for (const [name, dirs] of [['secret-tool', LINUX_PROGRAM_DIRS], ['security', MACOS_PROGRAM_DIRS]] as const) {
        const found = findKeychainProgram(name, dirs);
        expect({ name, fake: found === path.join(bin, name) }).toEqual({ name, fake: false });
        if (found) expect(dirs.some((d) => found.startsWith(`${d}/`))).toBe(true);
      }
      expect(findKeychainProgram('secret-tool', [bin])).toBe(path.join(bin, 'secret-tool'));
      expect(findKeychainProgram('secret-tool', [path.join(dir, 'empty')])).toBeNull();
    } finally {
      process.env.PATH = savedPath;
    }
  });
});

describe('no keychain: refuse, or the 0600 file with --allow-file-credentials', () => {
  it('without a keychain and without the flag the store refuses, names Secret Service, and writes no file', async () => {
    for (const opts of [{ searchPath: [bin], hasSessionBus: () => false }, { searchPath: [path.join(dir, 'empty')], hasSessionBus: () => true }]) {
      const r = await openCredentialStore({ platform: 'linux', home, ...opts });
      expect(r.ok).toBe(false);
      if (r.ok) return;
      expect(r.error).toBe('no-keychain');
      expect(r.message).toContain('secret-tool');
      expect(r.message).toContain('libsecret');
      expect(r.message).toContain('--allow-file-credentials');
    }
    expect(existsSync(path.join(home, '.governagents'))).toBe(false);
    expect((await openCredentialStore({ platform: 'win32', home })).ok).toBe(false);
  });

  it('with --allow-file-credentials: ~/.governagents/credentials.json at 0600 in a 0700 directory, with the doctor warning', async () => {
    const r = await openCredentialStore({ platform: 'linux', home, searchPath: [path.join(dir, 'empty')], hasSessionBus: () => false, allowFileCredentials: true });
    if (!r.ok) throw new Error('expected the file store');
    expect({ backend: r.store.backend, isolation: r.store.isolation, warning: r.warning }).toEqual({ backend: 'file', isolation: 'none', warning: FILE_CREDENTIALS_WARNING });
    await r.store.write(LOGIN);
    const file = path.join(home, '.governagents', 'credentials.json');
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(statSync(path.join(home, '.governagents')).mode & 0o777).toBe(0o700);
    expect(await r.store.read()).toEqual(LOGIN);
    // Rewritten atomically, still 0600, no temporary file left behind.
    await r.store.write({ ...LOGIN, refreshToken: 'swyc_fakeOtherRefreshTokenForTheStore00000' });
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect((await r.store.read())!.refreshToken).toBe('swyc_fakeOtherRefreshTokenForTheStore00000');
    // existingCredentialStores (logout) finds the file even where a keychain is now available.
    const stores = await existingCredentialStores({ platform: 'linux', home, searchPath: [bin], hasSessionBus: () => true });
    expect(stores.map((s) => s.backend)).toEqual(['secret-service', 'file']);
    expect(await r.store.delete()).toBe(true);
    expect(existsSync(file)).toBe(false);
  });

  it('a credentials file other accounts can read, or a symlink, is refused', async () => {
    const r = await openCredentialStore({ platform: 'linux', home, searchPath: [path.join(dir, 'empty')], hasSessionBus: () => false, allowFileCredentials: true });
    if (!r.ok) throw new Error('expected the file store');
    await r.store.write(LOGIN);
    const file = path.join(home, '.governagents', 'credentials.json');
    chmodSync(file, 0o644);
    await expect(r.store.read()).rejects.toThrow(/readable by other accounts/);
    rmSync(file);
    const elsewhere = path.join(dir, 'elsewhere.json');
    writeFileSync(elsewhere, JSON.stringify(LOGIN), { mode: 0o600 });
    symlinkSync(elsewhere, file);
    await expect(r.store.read()).rejects.toThrow(/not a regular file/);
  });
});

describe('the stored login', () => {
  it('loginFromDeviceTokens keeps what the client needs; parseStoredLogin refuses anything else', () => {
    expect(LOGIN).toEqual({ version: 1, accessToken: ACCESS, refreshToken: REFRESH, accessExpiresAt: '2026-10-16T11:00:00.000Z', tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@acme.test' }, apiBase: 'https://app.example.test', savedAt: '2026-10-16T10:00:00.000Z' });
    expect(parseStoredLogin(`${JSON.stringify(LOGIN)}\n`)).toEqual(LOGIN);
    expect(parseStoredLogin('not json')).toBeNull();
    expect(parseStoredLogin(JSON.stringify({ ...LOGIN, version: 2 }))).toBeNull();
    expect(parseStoredLogin(JSON.stringify({ ...LOGIN, tenant: null }))).toBeNull();
  });
});
