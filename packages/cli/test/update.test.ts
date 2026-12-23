/**
 * `governagents update` (and 5.1 "`update` rejects lower versions and expired manifests").
 *
 *   - It refuses a lower version, an expired (or not yet valid) manifest, a bad signature or an
 *     unknown key, another channel, and a binary whose sha256 or size is not the manifest's; each
 *     refusal leaves the installed binary, its alias and the saved manifest exactly as they were.
 *   - On success it replaces the user install by rename (a process holding the old file keeps it),
 *     re-links `governagents-hook` and the earlier names `swayantra` and `swayantra-hook`, and saves the new manifest for `doctor`.
 *   - It refuses a managed install (MDM updates it), a Homebrew keg, a run from source, `sudo` into
 *     a user's home, a missing or linked user install and a missing or refused saved manifest.
 *
 * The release key is a throwaway Ed25519 key made per test (`helpers/release.ts`); the install site
 * is a fake `fetch`. Nothing here reaches the network.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { closeSync, existsSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, renameSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { COMMANDS } from '../bin/governagents';
import { generateAgentKeypair } from '@governagents/agent-identity';
import type { HookRequestInit } from '../src/hook/http-client';
import { parseUpdateArgs, updateMain } from '../src/commands/update';
import { PLATFORM_TABLES } from '../src/platform/index';
import { canonicalManifest, utcSeconds, type ReleaseManifest } from '../src/release/manifest';
import { installedManifestFiles } from '../src/release/site';
import { BodyTooLargeError, NPM_UPDATE, SUDO_NPM_UPDATE, defaultUpdateFetch, runUpdate, siteOf, type UpdateDeps, type UpdateFetch, type UpdateOutcome } from '../src/release/update';
import { sha256, signManifestWith, testKey, type TestKey } from './helpers/release';
import { npmPlatformUrl, serveNpm, tarball } from './helpers/npm-release';
import { filesFromTarball, NPM_DIST_TAGS_URL, npmWrapperTarballUrl } from '../src/release/npm-source';
import { testMachine, type TestMachine } from './writers/helpers';
import clientFixture from './fixtures/broker-client-config.json';
import { defaultBrokerSideDoors } from '@governagents/broker';

const NOW = Date.parse('2026-11-02T10:00:00Z');
const DAY = 86_400_000;
const SITE = 'https://get.swayantra-example.invalid';
const TARGET = 'linux-x64';
const NEW_BIN = '#!/bin/sh\n# swayantra 0.3.0 (test)\necho new\n';

let m: TestMachine;
afterEach(() => m?.cleanup());

function manifest(version: string, binary: string, over: Partial<ReleaseManifest> = {}, kid = 'srm-test-a'): ReleaseManifest {
  return {
    v: 'srm1', kid, version, channel: 'beta',
    issuedAt: utcSeconds(NOW - DAY), expiresAt: utcSeconds(NOW + 30 * DAY),
    artifacts: { [TARGET]: { sha256: sha256(binary), size: Buffer.byteLength(binary), url: `${SITE}/v${version}/governagents-${TARGET}` } },
    installScriptSha256: 'a'.repeat(64),
    ...over,
  };
}

const fileText = (mf: ReleaseManifest) => `${canonicalManifest(mf)}\n`;

interface Fx {
  key: TestKey;
  userBin: string;
  alias: string;
  saved: { manifest: string; signature: string };
  /** What the fake site serves, by url. */
  site: Map<string, { status: number; body: string | Buffer } | Error>;
  calls: string[];
  deps(over?: Partial<UpdateDeps>): UpdateDeps;
  /** The channel serves this manifest (signed with the test key unless `signature` is given). */
  serve(mf: ReleaseManifest, opts?: { signature?: string; binary?: string | Buffer; channel?: string }): void;
  state(): { bin: string; alias: string | null; manifest: string; signature: string };
}

/** A machine with release 0.2.0 installed as install.sh lays it out: the binary, the alias hard link, the saved manifest. */
function installed(opts: { savedOver?: Partial<ReleaseManifest>; build?: string } = {}): Fx {
  m = testMachine();
  const key = testKey();
  const userBin = m.binary;
  const alias = path.join(path.dirname(userBin), 'governagents-hook');
  linkSync(userBin, alias);
  for (const name of ['swayantra', 'swayantra-hook']) linkSync(userBin, path.join(path.dirname(userBin), name));
  const oldBody = readFileSync(userBin, 'utf8');
  const saved = installedManifestFiles(m.home);
  mkdirSync(path.dirname(saved.manifest), { recursive: true });
  const old = manifest('0.2.0', oldBody, opts.savedOver ?? {});
  writeFileSync(saved.manifest, fileText(old));
  writeFileSync(saved.signature, signManifestWith(key.privateKey, old));
  const site = new Map<string, { status: number; body: string | Buffer } | Error>();
  const calls: string[] = [];
  const fetch: UpdateFetch = async (url, o) => {
    calls.push(url);
    const r = site.get(url);
    if (!r) return { status: 404, body: Buffer.alloc(0) };
    if (r instanceof Error) throw r;
    const body = Buffer.isBuffer(r.body) ? r.body : Buffer.from(r.body);
    if (body.length > o.maxBytes) throw new BodyTooLargeError(url, o.maxBytes);
    return { status: r.status, body: r.status === 200 ? body : Buffer.alloc(0) };
  };
  return {
    key, userBin, alias, saved, site, calls,
    deps: (over = {}) => ({
      home: m.home, platform: PLATFORM_TABLES.linux, build: { version: opts.build ?? '0.2.0', target: TARGET, compiled: true },
      execPath: userBin, keys: key.keys, now: () => NOW, fetch, euid: 501, uid: 501, ownerOf: () => 501,
      managedBinary: path.join(m.root, 'usr/local/lib/governagents/governagents'), lock: { waitMs: 20, pollMs: 5 }, ...over,
    }),
    serve(mf, o = {}) {
      const channel = o.channel ?? mf.channel;
      site.set(`${SITE}/${channel}/manifest.json`, { status: 200, body: fileText(mf) });
      site.set(`${SITE}/${channel}/manifest.json.sig`, { status: 200, body: o.signature ?? signManifestWith(key.privateKey, mf) });
      const url = mf.artifacts[TARGET as 'linux-x64']?.url;
      if (url) site.set(url, { status: 200, body: o.binary ?? NEW_BIN });
    },
    state: () => ({ bin: readFileSync(userBin, 'utf8'), alias: existsSync(alias) ? readFileSync(alias, 'utf8') : null, manifest: readFileSync(saved.manifest, 'utf8'), signature: readFileSync(saved.signature, 'utf8') }),
  };
}

const refused = (o: UpdateOutcome) => (o.ok ? `not refused: ${o.action}` : o.reason);
const noTemps = (dir: string) => readdirSync(dir).filter((f) => f.endsWith('.tmp'));

describe('update replaces the user install with the channel\'s newer release', () => {
  it('downloads, checks and renames the binary into place, re-links the alias and saves the manifest', async () => {
    const fx = installed();
    const next = manifest('0.3.0', NEW_BIN);
    fx.serve(next);
    // a process that has the old binary open (a running hook) keeps reading the old file: a rename, not an overwrite
    const fd = openSync(fx.userBin, 'r');
    const r = await runUpdate(fx.deps(), { check: false });
    expect(r).toEqual({ ok: true, action: 'updated', from: '0.2.0', to: '0.3.0', channel: 'beta', binary: fx.userBin, sha256: sha256(NEW_BIN), alias: fx.alias });
    const buf = Buffer.alloc(64);
    const n = readSync(fd, buf, 0, 64, 0);
    closeSync(fd);
    expect(buf.subarray(0, n).toString()).toStartWith('#!/bin/sh\nfor a in');
    expect(readFileSync(fx.userBin, 'utf8')).toBe(NEW_BIN);
    expect(statSync(fx.userBin).mode & 0o777).toBe(0o755);
    expect(statSync(fx.alias).ino).toBe(statSync(fx.userBin).ino);
    // the earlier names are relinked too: a hook entry written as ~/.swayantra/bin/swayantra runs the new release
    for (const name of ['swayantra', 'swayantra-hook']) expect([name, statSync(path.join(path.dirname(fx.userBin), name)).ino]).toEqual([name, statSync(fx.userBin).ino]);
    expect(fx.state().manifest).toBe(fileText(next));
    expect(fx.state().signature).toBe(signManifestWith(fx.key.privateKey, next));
    expect(fx.calls).toEqual([`${SITE}/beta/manifest.json`, `${SITE}/beta/manifest.json.sig`, `${SITE}/v0.3.0/governagents-${TARGET}`]);
    expect(noTemps(path.dirname(fx.userBin))).toEqual([]);
    expect(noTemps(path.dirname(fx.saved.manifest))).toEqual([]);
    // run again: current, nothing downloaded
    fx.calls.length = 0;
    expect(await runUpdate(fx.deps({ build: { version: '0.3.0', target: TARGET, compiled: true } }), { check: false })).toEqual({ ok: true, action: 'current', version: '0.3.0', channel: 'beta', binary: fx.userBin });
    expect(fx.calls).toEqual([`${SITE}/beta/manifest.json`, `${SITE}/beta/manifest.json.sig`]);
  });

  it('an install from before the rename, not moved yet: updates ~/.swayantra/bin/swayantra in place and gives it the new names', async () => {
    const fx = installed();
    const next = manifest('0.3.0', NEW_BIN);
    fx.serve(next);
    // the earlier layout: ~/.swayantra/bin/swayantra and swayantra-hook, no governagents names
    unlinkSync(fx.alias);
    unlinkSync(fx.userBin);
    renameSync(path.join(m.home, '.governagents'), path.join(m.home, '.swayantra'));
    const bin = path.join(m.home, '.swayantra', 'bin', 'swayantra');
    const r = await runUpdate(fx.deps({ execPath: bin }), { check: false });
    expect(r).toEqual({ ok: true, action: 'updated', from: '0.2.0', to: '0.3.0', channel: 'beta', binary: bin, sha256: sha256(NEW_BIN), alias: path.join(path.dirname(bin), 'governagents-hook') });
    expect(readFileSync(bin, 'utf8')).toBe(NEW_BIN);
    for (const name of ['governagents', 'governagents-hook', 'swayantra-hook']) expect([name, statSync(path.join(path.dirname(bin), name)).ino]).toEqual([name, statSync(bin).ino]);
    expect(readFileSync(path.join(m.home, '.swayantra', 'release', 'manifest.json'), 'utf8')).toBe(fileText(next));
    expect(existsSync(path.join(m.home, '.governagents'))).toBe(false);
  });

  it('--check says what it would do and changes nothing (no binary is downloaded)', async () => {
    const fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const before = fx.state();
    expect(await runUpdate(fx.deps(), { check: true })).toEqual({ ok: true, action: 'available', from: '0.2.0', to: '0.3.0', channel: 'beta', binary: fx.userBin, repair: false });
    expect(fx.state()).toEqual(before);
    expect(fx.calls.some((u) => u.includes('/v0.3.0/'))).toBe(false);
  });

  it('the same version over a binary that does not match it is repaired', async () => {
    const fx = installed();
    const released = readFileSync(fx.userBin, 'utf8');
    const same = manifest('0.2.0', released);
    fx.serve(same, { binary: released });
    writeFileSync(fx.userBin, '#!/bin/sh\necho tampered\n');
    expect(await runUpdate(fx.deps(), { check: true })).toMatchObject({ ok: true, action: 'available', repair: true, to: '0.2.0' });
    const r = await runUpdate(fx.deps(), { check: false });
    expect(r).toMatchObject({ ok: true, action: 'repaired', to: '0.2.0' });
    expect(readFileSync(fx.userBin, 'utf8')).toBe(released);
  });

  it('a release with the user install already matching is current', async () => {
    const fx = installed();
    fx.serve(manifest('0.2.0', readFileSync(fx.userBin, 'utf8')));
    const before = fx.state();
    expect(await runUpdate(fx.deps(), { check: false })).toMatchObject({ ok: true, action: 'current', version: '0.2.0' });
    expect(fx.state()).toEqual(before);
  });

  it('run from an npm package (not the user install), it updates the user install', async () => {
    const fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const npmBin = path.join(m.root, 'cache/_npx/1/node_modules/@swayantra/cli-linux-x64/bin/swayantra');
    mkdirSync(path.dirname(npmBin), { recursive: true });
    writeFileSync(npmBin, '#!/bin/sh\n', { mode: 0o755 });
    expect(await runUpdate(fx.deps({ execPath: npmBin, build: { version: '0.1.0', target: TARGET, compiled: true } }), { check: false })).toMatchObject({ ok: true, action: 'updated', from: '0.2.0', to: '0.3.0' });
    expect(readFileSync(fx.userBin, 'utf8')).toBe(NEW_BIN);
  });
});

describe('update refuses, and leaves everything as it was', () => {
  const unchanged = async (fx: Fx, deps: UpdateDeps, reason: string) => {
    const before = fx.state();
    const r = await runUpdate(deps, { check: false });
    expect(refused(r)).toBe(reason);
    expect(fx.state()).toEqual(before);
    expect(noTemps(path.dirname(fx.userBin))).toEqual([]);
    return r;
  };

  it('a lower version (below the saved release, or below this binary when it is the user install)', async () => {
    let fx = installed();
    fx.serve(manifest('0.1.0', NEW_BIN));
    const r = await unchanged(fx, fx.deps(), 'downgrade');
    expect(!r.ok && r.detail).toContain('lower than the installed 0.2.0');
    expect(fx.calls.some((u) => u.includes('/v0.1.0/'))).toBe(false);
    // the saved manifest says 0.2.0, this binary says 0.4.0: 0.3.0 is a downgrade
    fx = installed({ build: '0.4.0' });
    fx.serve(manifest('0.3.0', NEW_BIN));
    await unchanged(fx, fx.deps(), 'downgrade');
    // a binary that is not the user install does not lower the floor below the saved release
    fx = installed();
    fx.serve(manifest('0.1.5', NEW_BIN));
    await unchanged(fx, fx.deps({ execPath: '/elsewhere/swayantra', build: { version: '0.1.0', target: TARGET, compiled: true } }), 'downgrade');
  });

  it('an expired manifest, and one issued in the future', async () => {
    let fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN, { issuedAt: utcSeconds(NOW - 40 * DAY), expiresAt: utcSeconds(NOW - DAY) }));
    await unchanged(fx, fx.deps(), 'expired');
    fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN, { issuedAt: utcSeconds(NOW + DAY), expiresAt: utcSeconds(NOW + 30 * DAY) }));
    await unchanged(fx, fx.deps(), 'not-yet-valid');
  });

  it('a bad signature, an unknown key and a malformed manifest', async () => {
    let fx = installed();
    const next = manifest('0.3.0', NEW_BIN);
    fx.serve(next, { signature: signManifestWith(testKey().privateKey, next) });
    await unchanged(fx, fx.deps(), 'bad-signature');
    fx = installed();
    const other = testKey('srm-test-b');
    const foreign = manifest('0.3.0', NEW_BIN, {}, 'srm-test-b');
    fx.serve(foreign, { signature: signManifestWith(other.privateKey, foreign) });
    await unchanged(fx, fx.deps(), 'unknown-key');
    fx = installed();
    fx.serve(next);
    fx.site.set(`${SITE}/beta/manifest.json`, { status: 200, body: `${JSON.stringify(next, null, 2)}\n` });
    await unchanged(fx, fx.deps(), 'malformed');
  });

  it('another channel than the one installed', async () => {
    const fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN, { channel: 'stable' }), { channel: 'beta' });
    await unchanged(fx, fx.deps(), 'wrong-channel');
  });

  it('a binary whose sha256 is not the manifest\'s, and one larger than its size', async () => {
    let fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN), { binary: NEW_BIN.replace('new', 'bad') });
    const r = await unchanged(fx, fx.deps(), 'hash-mismatch');
    expect(!r.ok && r.detail).toContain('nothing was installed');
    fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN), { binary: `${NEW_BIN}# and more\n` });
    await unchanged(fx, fx.deps(), 'too-large');
  });

  it('the site does not answer, or answers 404', async () => {
    let fx = installed();
    fx.site.set(`${SITE}/beta/manifest.json`, Object.assign(new Error('getaddrinfo ENOTFOUND get.swayantra-example.invalid'), { code: 'ENOTFOUND' }));
    const r = await unchanged(fx, fx.deps(), 'unreachable');
    expect(!r.ok && r.detail).toContain('ENOTFOUND');
    fx = installed();
    await unchanged(fx, fx.deps(), 'unreachable');
    fx = installed();
    const next = manifest('0.3.0', NEW_BIN);
    fx.serve(next);
    fx.site.set(next.artifacts[TARGET as 'linux-x64']!.url, { status: 503, body: '' });
    await unchanged(fx, fx.deps(), 'unreachable');
  });

  it('a managed install: the managed path, or any root-owned binary or user install', async () => {
    let fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const managed = fx.deps().managedBinary!;
    mkdirSync(path.dirname(managed), { recursive: true });
    writeFileSync(managed, '#!/bin/sh\n', { mode: 0o755 });
    const r = await unchanged(fx, fx.deps({ execPath: managed }), 'managed');
    expect(!r.ok && r.fix).toContain('roll out the new release');
    expect(fx.calls).toEqual([]);
    fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    await unchanged(fx, fx.deps({ ownerOf: (p) => (p === fx.userBin ? 0 : 501) }), 'managed');
    fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const elsewhere = path.join(m.root, 'usr/local/bin/swayantra');
    await unchanged(fx, fx.deps({ execPath: elsewhere, ownerOf: (p) => (p === elsewhere ? 0 : 501) }), 'managed');
  });

  it('a Homebrew keg', async () => {
    const fx = installed();
    const keg = path.join(m.root, 'opt/homebrew/Cellar/swayantra/0.2.0/bin/swayantra');
    mkdirSync(path.dirname(keg), { recursive: true });
    writeFileSync(keg, '#!/bin/sh\n', { mode: 0o755 });
    const r = await unchanged(fx, fx.deps({ execPath: keg }), 'homebrew');
    expect(!r.ok && r.fix).toBe('run brew upgrade swayantra');
    const fx2 = installed();
    const kegNew = path.join(m.root, 'opt/homebrew/Cellar/governagents/0.2.0/bin/governagents');
    mkdirSync(path.dirname(kegNew), { recursive: true });
    writeFileSync(kegNew, '#!/bin/sh\n', { mode: 0o755 });
    const r2 = await unchanged(fx2, fx2.deps({ execPath: kegNew }), 'homebrew');
    expect(!r2.ok && r2.fix).toBe('run brew upgrade governagents');
  });

  it('a run from source, and sudo into a home that is not root\'s', async () => {
    const fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    await unchanged(fx, fx.deps({ build: { version: '0.2.0', target: TARGET, compiled: false } }), 'not-compiled');
    const r = await unchanged(fx, fx.deps({ euid: 0 }), 'root');
    expect(!r.ok && r.fix).toBe('run governagents update without sudo');
  });

  it('no user install, or a user install that is a symbolic link', async () => {
    let fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    for (const name of ['governagents', 'governagents-hook', 'swayantra', 'swayantra-hook']) unlinkSync(path.join(path.dirname(fx.userBin), name));
    expect(refused(await runUpdate(fx.deps({ execPath: '/elsewhere/swayantra' }), { check: false }))).toBe('no-install');
    fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const real = path.join(m.root, 'elsewhere-swayantra');
    writeFileSync(real, readFileSync(fx.userBin));
    unlinkSync(fx.userBin);
    symlinkSync(real, fx.userBin);
    expect(refused(await runUpdate(fx.deps({ execPath: '/elsewhere/swayantra' }), { check: false }))).toBe('not-regular');
  });

  it('no saved manifest, one this build cannot verify, and one whose url is not the site layout', async () => {
    let fx = installed();
    unlinkSync(fx.saved.manifest);
    const r = await runUpdate(fx.deps(), { check: false });
    expect(refused(r)).toBe('no-saved-manifest');
    expect(fx.calls).toEqual([]);
    fx = installed();
    await unchanged(fx, fx.deps({ keys: testKey().keys }), 'saved-manifest-refused');
    fx = installed({ savedOver: { artifacts: { [TARGET]: { sha256: 'b'.repeat(64), size: 10, url: `${SITE}/elsewhere/governagents-${TARGET}` } } } });
    await unchanged(fx, fx.deps(), 'unknown-site');
    expect(fx.calls).toEqual([]);
  });

  it('an npm install with no user install is told to update with npm', async () => {
    const fx = installed();
    for (const name of ['governagents', 'governagents-hook', 'swayantra', 'swayantra-hook']) unlinkSync(path.join(path.dirname(fx.userBin), name));
    const r = await runUpdate(fx.deps({ execPath: '/usr/local/lib/node_modules/@governagents/cli-darwin-arm64/bin/governagents' }), { check: false });
    expect(refused(r)).toBe('no-install');
    expect(!r.ok && r.fix).toBe(NPM_UPDATE);
    const other = await runUpdate(fx.deps({ execPath: '/elsewhere/swayantra' }), { check: false });
    expect(!other.ok && other.fix).not.toBe(NPM_UPDATE);
  });

  it('an npm install made with sudo, with no user install, is told to update with sudo npm', async () => {
    const fx = installed();
    for (const name of ['governagents', 'governagents-hook', 'swayantra', 'swayantra-hook']) unlinkSync(path.join(path.dirname(fx.userBin), name));
    const r = await runUpdate(fx.deps({ execPath: '/usr/lib/node_modules/@governagents/cli-linux-x64/bin/governagents', ownerOf: () => 0 }), { check: false });
    expect(refused(r)).toBe('no-install');
    expect(!r.ok && r.fix).toBe(SUDO_NPM_UPDATE);
  });

  it('a user install that links to an npm install made with sudo names npm, not device management', async () => {
    const fx = installed();
    const bin = path.join(m.root, 'lib/node_modules/governagents/bin/governagents');
    mkdirSync(path.dirname(bin), { recursive: true });
    writeFileSync(bin, '#!/bin/sh\n', { mode: 0o755 });
    unlinkSync(fx.userBin);
    symlinkSync(bin, fx.userBin);
    const r = await runUpdate(fx.deps({ ownerOf: () => 0 }), { check: false });
    expect(refused(r)).toBe('managed');
    expect(!r.ok && r.fix).toBe(SUDO_NPM_UPDATE);
  });

  it('another update holding the lock', async () => {
    const fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const lock = path.join(m.home, '.governagents/locks/update.lock');
    mkdirSync(path.dirname(lock), { recursive: true });
    writeFileSync(lock, `${process.pid} held ${new Date().toISOString()}\n`);
    await unchanged(fx, fx.deps(), 'locked');
  });
});

describe('a release published on npm only', () => {
  const npm = (version: string, binary: string, over: Partial<ReleaseManifest> = {}) => manifest(version, binary, { artifacts: { [TARGET]: { sha256: sha256(binary), size: Buffer.byteLength(binary), url: npmPlatformUrl(TARGET, version) } }, ...over });
  /** 0.2.0 installed from npm: `init` copied the binary and saved the npm package's manifest. */
  const fromNpm = () => {
    const fx = installed();
    const old = npm('0.2.0', readFileSync(fx.userBin, 'utf8'));
    writeFileSync(fx.saved.manifest, fileText(old));
    writeFileSync(fx.saved.signature, signManifestWith(fx.key.privateKey, old));
    return fx;
  };
  const BIN = 'package/bin/governagents';
  const serve = (fx: Fx, mf: ReleaseManifest, o: { signature?: string; files?: Record<string, string> } = {}) => serveNpm(fx.site, fx.key, mf, TARGET, o.files ?? { [BIN]: NEW_BIN }, o);

  it('updates from the npm packages: the signed manifest first, then the binary it names', async () => {
    const fx = fromNpm();
    const next = npm('0.3.0', NEW_BIN);
    serve(fx, next);
    expect(await runUpdate(fx.deps(), { check: true })).toMatchObject({ ok: true, action: 'available', from: '0.2.0', to: '0.3.0' });
    expect(fx.calls).toEqual([NPM_DIST_TAGS_URL, npmWrapperTarballUrl('0.3.0')]);
    fx.calls.length = 0;
    expect(await runUpdate(fx.deps(), { check: false })).toEqual({ ok: true, action: 'updated', from: '0.2.0', to: '0.3.0', channel: 'beta', binary: fx.userBin, sha256: sha256(NEW_BIN), alias: fx.alias });
    expect(fx.calls).toEqual([NPM_DIST_TAGS_URL, npmWrapperTarballUrl('0.3.0'), npmPlatformUrl(TARGET, '0.3.0')]);
    expect(fx.state()).toEqual({ bin: NEW_BIN, alias: NEW_BIN, manifest: fileText(next), signature: signManifestWith(fx.key.privateKey, next) });
    expect(statSync(fx.userBin).mode & 0o777).toBe(0o755);
    // and from there it is current
    expect(await runUpdate(fx.deps({ build: { version: '0.3.0', target: TARGET, compiled: true } }), { check: false })).toMatchObject({ ok: true, action: 'current', version: '0.3.0' });
  });

  it('follows npm latest to another channel, and to a release that has an install site', async () => {
    let fx = fromNpm();
    serve(fx, npm('1.0.0', NEW_BIN, { channel: 'stable' }));
    expect(await runUpdate(fx.deps(), { check: false })).toMatchObject({ ok: true, action: 'updated', to: '1.0.0', channel: 'stable' });
    fx = fromNpm();
    const onSite = manifest('0.3.0', NEW_BIN);
    serve(fx, onSite);
    fx.serve(onSite);
    expect(await runUpdate(fx.deps(), { check: false })).toMatchObject({ ok: true, action: 'updated', to: '0.3.0' });
    expect(fx.calls.at(-1)).toBe(`${SITE}/v0.3.0/governagents-${TARGET}`);
  });

  it('run by the npm command, it says that command keeps its version', async () => {
    const fx = fromNpm();
    serve(fx, npm('0.3.0', NEW_BIN));
    const bin = path.join(m.root, `lib/node_modules/governagents/node_modules/@governagents/cli-${TARGET}/bin/governagents`);
    mkdirSync(path.dirname(bin), { recursive: true });
    writeFileSync(bin, '#!/bin/sh\n', { mode: 0o755 });
    const r = await runUpdate(fx.deps({ execPath: bin }), { check: false });
    expect(r.ok && 'warnings' in r && r.warnings?.join()).toContain('the npm command that ran this is still 0.2.0');
  });

  it('run by an npm command installed with sudo, it updates the account\'s own copy', async () => {
    const fx = fromNpm();
    serve(fx, npm('0.3.0', NEW_BIN));
    const bin = path.join(m.root, `lib/node_modules/governagents/node_modules/@governagents/cli-${TARGET}/bin/governagents`);
    mkdirSync(path.dirname(bin), { recursive: true });
    writeFileSync(bin, '#!/bin/sh\n', { mode: 0o755 });
    const r = await runUpdate(fx.deps({ execPath: bin, ownerOf: (p) => (p.includes('node_modules') ? 0 : 501) }), { check: false });
    expect(r).toMatchObject({ ok: true, action: 'updated', to: '0.3.0', binary: fx.userBin });
    expect(r.ok && 'warnings' in r && r.warnings?.join()).toContain('sudo npm install -g governagents@latest');
    expect(readFileSync(fx.userBin, 'utf8')).toBe(NEW_BIN);
    expect(readFileSync(bin, 'utf8')).toBe('#!/bin/sh\n');
  });

  it('refuses what is not the signed release, and leaves the install as it was', async () => {
    const good = npm('0.3.0', NEW_BIN);
    const cases: Array<[string, (fx: Fx) => void]> = [
      ['bad-signature', (fx) => serve(fx, good, { signature: signManifestWith(testKey().privateKey, good) })],
      ['downgrade', (fx) => serve(fx, npm('0.1.0', NEW_BIN))],
      ['expired', (fx) => serve(fx, npm('0.3.0', NEW_BIN, { expiresAt: utcSeconds(NOW - 1000) }))],
      ['hash-mismatch', (fx) => serve(fx, good, { files: { [BIN]: NEW_BIN.replace('new', 'bad') } })],
      ['unreachable', (fx) => serve(fx, good, { files: { 'package/elsewhere': NEW_BIN } })],
      ['unreachable', (fx) => { serve(fx, good); fx.site.set(npmPlatformUrl(TARGET, '0.3.0'), { status: 200, body: 'not a tarball' }); }],
      ['unreachable', (fx) => { serve(fx, good); fx.site.set(npmWrapperTarballUrl('0.3.0'), { status: 200, body: tarball({ 'package/package.json': '{}' }) }); }],
      ['unreachable', (fx) => { fx.site.set(NPM_DIST_TAGS_URL, { status: 200, body: '{"latest":"../../evil"}' }); }],
      ['unreachable', () => { /* npm answers 404 */ }],
    ];
    for (const [reason, arrange] of cases) {
      const fx = fromNpm();
      arrange(fx);
      const before = fx.state();
      const r = await runUpdate(fx.deps(), { check: false });
      expect([reason, refused(r)]).toEqual([reason, reason]);
      expect(fx.state()).toEqual(before);
      m.cleanup();
    }
  });

  it('reads only whole archives, up to the size allowed', async () => {
    const t = tarball({ 'package/a': 'one', 'package/b': 'x'.repeat(2000) });
    expect([...await filesFromTarball(t, ['package/b'], 10_000)].map(([n, b]) => [n, b.length])).toEqual([['package/b', 2000]]);
    await expect(filesFromTarball(t, ['package/b'], 1000)).rejects.toThrow();
  });
});

describe('the install site and the transport', () => {
  it('siteOf takes the origin of a site-layout url, and nothing else', () => {
    const mf = manifest('0.2.0', 'x');
    expect(siteOf(mf, TARGET)).toMatchObject({ ok: true, base: SITE });
    expect(siteOf(mf, 'darwin-arm64')).toMatchObject({ ok: false });
    expect(siteOf(manifest('0.2.0', 'x', { artifacts: { [TARGET]: { sha256: 'b'.repeat(64), size: 1, url: `${SITE}/v0.1.0/governagents-${TARGET}` } } }), TARGET)).toMatchObject({ ok: false });
  });

  it('the default fetch refuses a url that is not https, caps the body, and returns no body for another status', async () => {
    await expect(defaultUpdateFetch('http://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).rejects.toThrow(/not an https url/);
    const real = globalThis.fetch;
    try {
      globalThis.fetch = (async () => new Response('0123456789A')) as unknown as typeof fetch;
      await expect(defaultUpdateFetch('https://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).rejects.toBeInstanceOf(BodyTooLargeError);
      globalThis.fetch = (async () => new Response('0123456789')) as unknown as typeof fetch;
      expect((await defaultUpdateFetch('https://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).body.toString()).toBe('0123456789');
      globalThis.fetch = (async () => new Response('not found', { status: 404 })) as unknown as typeof fetch;
      expect(await defaultUpdateFetch('https://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).toEqual({ status: 404, body: Buffer.alloc(0) });
      globalThis.fetch = (async () => new Response('x', { headers: { 'content-length': '999' } })) as unknown as typeof fetch;
      await expect(defaultUpdateFetch('https://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).rejects.toBeInstanceOf(BodyTooLargeError);
    } finally {
      globalThis.fetch = real;
    }
  });
});

describe('governagents update, the native provider refresh', () => {
  it('refreshes with a signed request after an update, skips --check, and reports refresh failures explicitly', async () => {
    const fx = installed();
    // This case reads real owner-only hook files: bind the fake updater to the
    // actual test account (GitHub's Linux runner is not macOS uid 501).
    const uid = process.getuid?.() ?? 501;
    const account = { uid, euid: process.geteuid?.() ?? uid, ownerOf: () => uid };
    fx.serve(manifest('0.3.0', NEW_BIN));
    const key = generateAgentKeypair(), keyPath = path.join(m.home, '.governagents/agent.pem');
    writeFileSync(keyPath, key.privateKeyPem, { mode: 0o600 });
    writeFileSync(path.join(m.home, '.governagents/config.json'), JSON.stringify({
      version: 1, url: 'https://control.example.test', tenant: 'acme',
      agentId: '00000000-0000-4000-8000-000000000001', keyPath, pinnedHost: 'control.example.test',
    }), { mode: 0o600 });
    let calls = 0, status = 200;
    const io = { out: (_: string) => {}, err: (_: string) => {},
      brokerFetch: async (url: string, init: HookRequestInit) => {
        calls++;
        expect(['https://control.example.test/t/acme/broker/client-config', 'https://control.example.test/t/acme/broker/side-doors']).toContain(url);
        expect(init.method).toBe('GET');
        expect(new Headers(init.headers).get('x-swayantra-signature')).toBeTruthy();
        expect(new Headers(init.headers).get('authorization')).toBeNull();
        return Response.json(url.endsWith('/side-doors') ? { sideDoors: defaultBrokerSideDoors(), nonceMaxSeconds: 600 } : clientFixture, { status });
      } };
    expect(await updateMain(['--check'], { ...io, update: fx.deps(account) })).toBe(0);
    expect(calls).toBe(0);
    expect(await updateMain([], { ...io, update: fx.deps(account) })).toBe(0);
    expect(calls).toBe(2);
    expect(readFileSync(path.join(m.home, '.aws/config'), 'utf8')).toContain('[profile swayantra-team-aws]');
    status = 503;
    const out: string[] = [];
    expect(await updateMain(['--json'], { ...io, out: (s) => { out.push(s); }, update: fx.deps({ ...account, build: { version: '0.3.0', target: TARGET, compiled: true } }) })).toBe(1);
    expect(JSON.parse(out[0]!)).toMatchObject({ ok: false, reason: 'client-config-refresh' });
  });

  it('in local mode there is no provider configuration to refresh: the update succeeds, says so plainly and sends nothing', async () => {
    const fx = installed();
    const uid = process.getuid?.() ?? 501;
    const account = { uid, euid: process.geteuid?.() ?? uid, ownerOf: () => uid };
    fx.serve(manifest('0.3.0', NEW_BIN));
    writeFileSync(path.join(m.home, '.governagents/config.json'), JSON.stringify({ version: 1, mode: 'local', whenItCannotAsk: 'allow' }), { mode: 0o600 });
    const out: string[] = [], err: string[] = [];
    let calls = 0;
    const io = { out: (t: string) => { out.push(t); }, err: (t: string) => { err.push(t); }, brokerFetch: async () => { calls++; return Response.json({}); } };
    expect(await updateMain([], { ...io, update: fx.deps(account) })).toBe(0);
    expect(out.join('\n')).toContain('updated from 0.2.0 to 0.3.0');
    expect(err).toEqual([]);
    expect(await updateMain(['--json'], { ...io, update: fx.deps({ ...account, build: { version: '0.3.0', target: TARGET, compiled: true } }) })).toBe(0);
    expect(JSON.parse(out.pop()!)).toMatchObject({ update: 1, ok: true, action: 'current' });
    expect(calls).toBe(0);
  });
});

describe('governagents update, the command', () => {
  it('prints the outcome as text or JSON, exit 0 on success and 1 on a refusal', async () => {
    const fx = installed();
    fx.serve(manifest('0.3.0', NEW_BIN));
    const out: string[] = [];
    const err: string[] = [];
    const io = { out: (t: string) => out.push(t), err: (t: string) => err.push(t) };
    expect(await updateMain(['--check'], { ...io, update: fx.deps() })).toBe(0);
    expect(out.pop()).toBe('governagents update: 0.3.0 is available on the beta channel (installed: 0.2.0); run governagents update to install it');
    expect(await updateMain(['--json'], { ...io, update: fx.deps() })).toBe(0);
    expect(JSON.parse(out.pop()!)).toMatchObject({ update: 1, ok: true, action: 'updated', from: '0.2.0', to: '0.3.0' });
    fx.serve(manifest('0.1.0', NEW_BIN));
    expect(await updateMain([], { ...io, update: fx.deps({ build: { version: '0.3.0', target: TARGET, compiled: true } }) })).toBe(1);
    expect(err.pop()).toContain('governagents update: refused: downgrade:');
  });

  it('flags: --check and --json; anything else is usage; it is in the command table', async () => {
    expect(parseUpdateArgs([])).toEqual({ check: false, json: false });
    expect(parseUpdateArgs(['--json', '--check'])).toEqual({ check: true, json: true });
    for (const bad of [['--force'], ['--check', '--check'], ['0.3.0']]) expect(parseUpdateArgs(bad)).toBeNull();
    expect(await updateMain(['--channel', 'stable'])).toBe('usage');
    expect(COMMANDS.update!.run).toBeDefined();
    expect(COMMANDS.update!.lands).toBeUndefined();
  });
});
