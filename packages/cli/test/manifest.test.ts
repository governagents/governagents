/**
 * The signed release manifest:
 * `src/release/manifest.ts` (canonical form, `verifyManifest`, `checkUpdate`, `checkInstalled`),
 * `src/release/keys.ts` (the compiled-in table, empty until the maintainers make the key, so a build
 * trusts no release), `src/release/self-hash.ts`, and `governagents release verify`
 * (`src/commands/release.ts`), which install.sh runs on the downloaded binary.
 *
 * The keys are throwaway Ed25519 keys made per test (`helpers/release.ts`); nothing here touches a
 * real release key.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import {
  POSIX_TARGETS, PUBLISHED_TARGETS, RELEASE_TARGETS, canonicalManifest, checkArtifact, checkInstalled, checkUpdate, compareVersions, decodeSignature,
  manifestFromSigningInput, manifestSigningInput, parseManifest, utcSeconds, verifyManifest, type ReleaseManifest,
} from '../src/release/manifest';
import { RELEASE_MANIFEST_KEYS } from '../src/release/keys';
import { hashFile, hashFileSync, selfHash } from '../src/release/self-hash';
import { installedManifestFiles, sitePaths, siteUrl, userInstallBinary } from '../src/release/site';
import { releaseMain } from '../src/commands/release';
import { runCommand, COMMANDS } from '../bin/governagents';
import { BIN, compiledHostBinary, spawnHook } from './helpers/hook';
import { sha256, signManifestWith, testKey, tmp } from './helpers/release';

const NOW = Date.parse('2026-11-02T10:00:00Z');
const DAY = 86_400_000;
const hex = (c: string) => c.repeat(64);

function manifest(over: Partial<ReleaseManifest> = {}): ReleaseManifest {
  return {
    v: 'srm1', kid: 'srm-test-a', version: '0.2.0', channel: 'beta',
    issuedAt: utcSeconds(NOW - DAY), expiresAt: utcSeconds(NOW + 30 * DAY),
    artifacts: Object.fromEntries(POSIX_TARGETS.map((t, i) => [t, { sha256: hex(String(i + 1)), size: 1000 + i, url: `https://get.swayantra-example.invalid/v0.2.0/governagents-${t}` }])),
    installScriptSha256: hex('a'),
    ...over,
  };
}

describe('the canonical form', () => {
  it('has a fixed key order and target order, whatever the input order', () => {
    const m = manifest();
    const shuffled = { installScriptSha256: m.installScriptSha256, artifacts: Object.fromEntries(Object.entries(m.artifacts).reverse().map(([t, a]) => [t, { url: a!.url, size: a!.size, sha256: a!.sha256 }])), expiresAt: m.expiresAt, issuedAt: m.issuedAt, channel: m.channel, version: m.version, kid: m.kid, v: m.v } as ReleaseManifest;
    const c = canonicalManifest(shuffled);
    expect(c).toBe(canonicalManifest(m));
    expect(c.startsWith('{"v":"srm1","kid":"srm-test-a","version":"0.2.0","channel":"beta","issuedAt":"')).toBe(true);
    expect(c).toContain('"artifacts":{"darwin-arm64":{"sha256":"');
    expect(Object.keys(JSON.parse(c).artifacts)).toEqual(['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64']);
    expect(c).not.toMatch(/\s/);
  });

  it('the signing input is srm1.<base64url(canonical)> and decodes back for review', () => {
    const m = manifest();
    const input = manifestSigningInput(m);
    expect(input).toBe(`srm1.${Buffer.from(canonicalManifest(m)).toString('base64url')}`);
    expect(manifestFromSigningInput(input)).toEqual(JSON.parse(canonicalManifest(m)));
    expect(manifestFromSigningInput(`${input}x`)).toBeNull();
    expect(manifestFromSigningInput('syl1.abc')).toBeNull();
  });

  it('a file must be exactly the canonical form: an extra key, another order or whitespace is refused', () => {
    const c = canonicalManifest(manifest());
    expect(parseManifest(c).ok).toBe(true);
    expect(parseManifest(`${c}\n`).ok).toBe(true);
    expect(parseManifest(`${c}\n\n`)).toEqual({ ok: false, detail: 'not in canonical form' });
    expect(parseManifest('{')).toEqual({ ok: false, detail: 'not JSON' });
    expect(parseManifest(JSON.stringify(JSON.parse(c), null, 2))).toEqual({ ok: false, detail: 'not in canonical form' });
    expect(parseManifest(c.replace('{"v":"srm1",', '{"v":"srm1","note":"x",'))).toEqual({ ok: false, detail: 'unknown key "note"' });
    expect(parseManifest(c.replace('"sha256":"', '"extra":1,"sha256":"'))).toMatchObject({ ok: false, detail: expect.stringContaining('unknown key "extra"') });
  });

  it('refuses every malformed field', () => {
    const bad: Array<[Partial<ReleaseManifest> | Record<string, unknown>, RegExp]> = [
      [{ v: 'srm2' as 'srm1' }, /v is not srm1/],
      [{ kid: 'has space' }, /kid/],
      [{ version: 'v1.2.3' }, /semver/],
      [{ channel: 'nightly' as 'beta' }, /channel/],
      [{ issuedAt: '2026-11-02T10:00:00.000Z' }, /issuedAt/],
      [{ expiresAt: utcSeconds(NOW - 2 * DAY) }, /not after issuedAt/],
      [{ installScriptSha256: 'abc' }, /installScriptSha256/],
      [{ artifacts: {} }, /empty/],
      [{ artifacts: { 'darwin-arm65': { sha256: hex('1'), size: 1, url: 'https://x.invalid/a' } } as ReleaseManifest['artifacts'] }, /unknown target/],
      [{ artifacts: { 'linux-x64': { sha256: hex('A'), size: 1, url: 'https://x.invalid/a' } } }, /sha256/],
      [{ artifacts: { 'linux-x64': { sha256: hex('1'), size: 0, url: 'https://x.invalid/a' } } }, /size/],
      [{ artifacts: { 'linux-x64': { sha256: hex('1'), size: 1, url: 'http://x.invalid/a' } } }, /https/],
      [{ artifacts: { 'linux-x64': { sha256: hex('1'), size: 1, url: 'https://u:p@x.invalid/a' } } }, /https/],
    ];
    for (const [over, re] of bad) expect(() => canonicalManifest(manifest(over as Partial<ReleaseManifest>))).toThrow(re);
    expect(RELEASE_TARGETS).toContain('windows-x64');
    // A release publishes windows-x64; install.sh and Homebrew offer the macOS and Linux targets
    expect(PUBLISHED_TARGETS).toEqual([...POSIX_TARGETS, 'windows-x64']);
    expect(POSIX_TARGETS).not.toContain('windows-x64');
  });
});

describe('verifyManifest', () => {
  const k = testKey();
  const m = manifest();
  const text = `${canonicalManifest(m)}\n`;
  const sig = signManifestWith(k.privateKey, m);

  it('a valid manifest verifies, as a file and as an object, with a base64url or base64 signature', () => {
    expect(verifyManifest(text, sig, k.keys)).toEqual({ ok: true, manifest: JSON.parse(canonicalManifest(m)) });
    expect(verifyManifest(m, sig, k.keys).ok).toBe(true);
    const b64 = Buffer.from(sig, 'base64url').toString('base64');
    expect(verifyManifest(text, `${b64}\n`, k.keys).ok).toBe(true);
    expect(decodeSignature(b64)!.length).toBe(64);
  });

  it('a changed artefact hash is a bad signature (and a binary that does not match is hash-mismatch)', () => {
    const changed = text.replace(m.artifacts['linux-x64']!.sha256, hex('f'));
    expect(changed).not.toBe(text);
    expect(verifyManifest(changed, sig, k.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(checkArtifact(m, 'linux-x64', { sha256: hex('f') })).toMatchObject({ ok: false, reason: 'hash-mismatch' });
    expect(checkArtifact(m, 'linux-x64', { sha256: m.artifacts['linux-x64']!.sha256, size: 1 })).toMatchObject({ ok: false, reason: 'size-mismatch' });
    expect(checkArtifact(m, 'windows-x64', { sha256: hex('1') })).toMatchObject({ ok: false, reason: 'no-artifact' });
    expect(checkArtifact(m, 'linux-x64', { sha256: m.artifacts['linux-x64']!.sha256.toUpperCase(), size: m.artifacts['linux-x64']!.size }).ok).toBe(true);
  });

  it('an unknown key id, a key that is not Ed25519, and a bad or truncated signature are refused with their reasons', () => {
    expect(verifyManifest(text, sig, {})).toMatchObject({ ok: false, reason: 'unknown-key' });
    expect(verifyManifest(text, sig, { 'other-kid': k.publicKey })).toMatchObject({ ok: false, reason: 'unknown-key' });
    expect(verifyManifest(text, sig, { [k.kid]: 'not-a-key' })).toMatchObject({ ok: false, reason: 'unknown-key' });
    const other = testKey(k.kid);
    expect(verifyManifest(text, sig, other.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(verifyManifest(text, signManifestWith(other.privateKey, m), k.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(verifyManifest(text, sig.slice(0, -4), k.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(verifyManifest(text, '', k.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(verifyManifest(text, 'not base64 !', k.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(verifyManifest('{}', sig, k.keys)).toMatchObject({ ok: false, reason: 'malformed' });
    // the object form refuses an extra key rather than dropping it from what is verified
    expect(verifyManifest({ ...m, extra: 'unsigned' } as ReleaseManifest, sig, k.keys)).toMatchObject({ ok: false, reason: 'malformed' });
  });

  it('a rotated key verifies: both keys during the rotation, then only the new one', () => {
    const oldKey = testKey('srm-2026-11-a');
    const newKey = testKey('srm-2027-05-a');
    const both = { ...oldKey.keys, ...newKey.keys };
    const signedOld = manifest({ kid: oldKey.kid });
    const signedNew = manifest({ kid: newKey.kid, version: '0.3.0' });
    expect(verifyManifest(signedOld, signManifestWith(oldKey.privateKey, signedOld), both).ok).toBe(true);
    expect(verifyManifest(signedNew, signManifestWith(newKey.privateKey, signedNew), both).ok).toBe(true);
    // after the old key is removed, its manifests no longer verify; the new key's still do
    expect(verifyManifest(signedOld, signManifestWith(oldKey.privateKey, signedOld), newKey.keys)).toMatchObject({ ok: false, reason: 'unknown-key' });
    expect(verifyManifest(signedNew, signManifestWith(newKey.privateKey, signedNew), newKey.keys).ok).toBe(true);
    // the key id is signed: relabelling an old-key manifest with the new id fails
    const relabelled = { ...signedOld, kid: newKey.kid };
    expect(verifyManifest(relabelled, signManifestWith(oldKey.privateKey, signedOld), both)).toMatchObject({ ok: false, reason: 'bad-signature' });
  });
});

describe('checkUpdate', () => {
  const k = testKey();
  const signed = (over: Partial<ReleaseManifest> = {}) => { const m = manifest(over); return { manifest: `${canonicalManifest(m)}\n`, signature: signManifestWith(k.privateKey, m) }; };
  const opts = { publicKeys: k.keys };

  it('offers a higher version, and stays on the same one', () => {
    expect(checkUpdate('0.1.9', signed(), NOW, opts)).toMatchObject({ ok: true, action: 'update', from: '0.1.9', to: '0.2.0' });
    expect(checkUpdate('0.2.0-beta.3', signed(), NOW, opts)).toMatchObject({ ok: true, action: 'update' });
    expect(checkUpdate('0.2.0', signed(), NOW, opts)).toMatchObject({ ok: true, action: 'current' });
  });

  it('refuses a lower version (downgrade)', () => {
    for (const current of ['0.2.1', '0.3.0', '1.0.0', '0.10.0']) expect(checkUpdate(current, signed(), NOW, opts)).toMatchObject({ ok: false, reason: 'downgrade' });
    expect(checkUpdate('0.2.0', signed({ version: '0.2.0-rc.1' }), NOW, opts)).toMatchObject({ ok: false, reason: 'downgrade' });
  });

  it('refuses an expired manifest, and one issued in the future beyond the clock skew', () => {
    expect(checkUpdate('0.1.0', signed({ issuedAt: utcSeconds(NOW - 40 * DAY), expiresAt: utcSeconds(NOW - 1000) }), NOW, opts)).toMatchObject({ ok: false, reason: 'expired' });
    expect(checkUpdate('0.1.0', signed(), NOW + 31 * DAY, opts)).toMatchObject({ ok: false, reason: 'expired' });
    expect(checkUpdate('0.1.0', signed({ issuedAt: utcSeconds(NOW + 10 * 60_000), expiresAt: utcSeconds(NOW + DAY) }), NOW, opts)).toMatchObject({ ok: false, reason: 'not-yet-valid' });
    expect(checkUpdate('0.1.0', signed({ issuedAt: utcSeconds(NOW + 4 * 60_000), expiresAt: utcSeconds(NOW + DAY) }), NOW, opts).ok).toBe(true);
  });

  it('checks the signature before it believes anything: an expired, lower manifest with a bad signature is bad-signature', () => {
    const s = signed({ version: '0.0.1', issuedAt: utcSeconds(NOW - 40 * DAY), expiresAt: utcSeconds(NOW - DAY) });
    expect(checkUpdate('0.2.0', { ...s, signature: signManifestWith(testKey().privateKey, manifest()) }, NOW, opts)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(checkUpdate('0.2.0', s, NOW, { publicKeys: {} })).toMatchObject({ ok: false, reason: 'unknown-key' });
  });

  it('refuses another channel when one is asked for, and a current version that is not semver', () => {
    expect(checkUpdate('0.1.0', signed(), NOW, { ...opts, channel: 'stable' })).toMatchObject({ ok: false, reason: 'wrong-channel' });
    expect(checkUpdate('0.1.0', signed({ channel: 'stable' }), NOW, { ...opts, channel: 'stable' }).ok).toBe(true);
    expect(checkUpdate('source', signed(), NOW, opts)).toMatchObject({ ok: false, reason: 'malformed' });
  });

  it('the compiled-in table holds only the owner\'s release key, so a manifest signed with any other key is refused', () => {
    expect(RELEASE_MANIFEST_KEYS).toEqual({ 'srm-2026-12-a': 'R17NgqvhkmtUomcHHlLDSFZS_gEcURBJFIPSDS42TJU' });
    expect(Object.isFrozen(RELEASE_MANIFEST_KEYS)).toBe(true);
    expect(checkUpdate('0.1.0', signed(), NOW, { publicKeys: RELEASE_MANIFEST_KEYS })).toMatchObject({ ok: false, reason: 'unknown-key' });
  });
});

describe('compareVersions (semver 2.0.0 precedence)', () => {
  it('orders the semver.org example and numeric parts as numbers', () => {
    const ordered = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.0.1', '1.2.0', '1.10.0', '2.0.0'];
    for (let i = 0; i < ordered.length; i++) for (let j = 0; j < ordered.length; j++) expect(compareVersions(ordered[i]!, ordered[j]!)).toBe(Math.sign(i - j) as -1 | 0 | 1);
    expect(() => compareVersions('1.0', '1.0.0')).toThrow(/semver/);
    expect(compareVersions('9007199254740993.0.0', '9007199254740992.0.0')).toBe(1);
  });
});

describe('checkInstalled and the binary hash', () => {
  const k = testKey();
  it('a binary matches the release it claims to be, or says why not', async () => {
    const dir = tmp('sy-inst-');
    const file = path.join(dir, 'swayantra');
    writeFileSync(file, 'binary bytes');
    const h = await hashFile(file);
    expect(h).toEqual({ path: h.path, sha256: sha256('binary bytes'), size: 12 });
    expect(hashFileSync(file)).toEqual(h);
    const link = path.join(dir, 'swayantra-link');
    symlinkSync(file, link);
    expect((await hashFile(link)).path).toBe(h.path);
    const m = manifest({ artifacts: { 'darwin-arm64': { sha256: h.sha256, size: h.size, url: 'https://get.swayantra-example.invalid/v0.2.0/governagents-darwin-arm64' } } });
    const s = { manifest: canonicalManifest(m), signature: signManifestWith(k.privateKey, m) };
    const bin = { version: '0.2.0', target: 'darwin-arm64', sha256: h.sha256, size: h.size };
    expect(checkInstalled(s, bin, NOW, { publicKeys: k.keys })).toMatchObject({ ok: true });
    expect(checkInstalled(s, { ...bin, version: '0.2.1' }, NOW, { publicKeys: k.keys })).toMatchObject({ ok: false, reason: 'version-mismatch' });
    expect(checkInstalled(s, { ...bin, target: 'linux-x64' }, NOW, { publicKeys: k.keys })).toMatchObject({ ok: false, reason: 'no-artifact' });
    expect(checkInstalled(s, { ...bin, sha256: hex('0') }, NOW, { publicKeys: k.keys })).toMatchObject({ ok: false, reason: 'hash-mismatch' });
    expect(checkInstalled(s, bin, NOW + 60 * DAY, { publicKeys: k.keys })).toMatchObject({ ok: false, reason: 'expired' });
    expect(checkInstalled(s, bin, NOW, { publicKeys: {} })).toMatchObject({ ok: false, reason: 'unknown-key' });
  });

  it('selfHash hashes realpath(process.execPath)', async () => {
    const h = await selfHash();
    expect(h.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(h.path).toBe((await hashFile(process.execPath)).path);
  });

  it('the site layout and install paths', () => {
    expect(sitePaths.binary('0.2.0', 'linux-x64')).toBe('v0.2.0/governagents-linux-x64');
    expect(sitePaths.binary('0.2.0', 'windows-x64')).toBe('v0.2.0/governagents-windows-x64.exe');
    expect(sitePaths.channelManifest('beta')).toBe('beta/manifest.json');
    expect(siteUrl('https://get.example.invalid/', sitePaths.installScriptSha256)).toBe('https://get.example.invalid/install.sh.sha256');
    expect(installedManifestFiles('/home/u')).toEqual({ manifest: '/home/u/.governagents/release/manifest.json', signature: '/home/u/.governagents/release/manifest.json.sig' });
    expect(userInstallBinary('/home/u')).toBe('/home/u/.governagents/bin/governagents');
  });
});

describe('governagents release verify', () => {
  const k = testKey();

  async function fixture(binaryText = 'the release binary', over: Partial<ReleaseManifest> = {}) {
    const dir = tmp('sy-relv-');
    const binary = path.join(dir, 'swayantra');
    writeFileSync(binary, binaryText);
    const m = manifest({ artifacts: { 'linux-x64': { sha256: sha256(binaryText), size: Buffer.byteLength(binaryText), url: 'https://get.swayantra-example.invalid/v0.2.0/governagents-linux-x64' } }, ...over });
    const mf = path.join(dir, 'manifest.json');
    const sf = path.join(dir, 'manifest.json.sig');
    writeFileSync(mf, `${canonicalManifest(m)}\n`);
    writeFileSync(sf, `${signManifestWith(k.privateKey, m)}\n`);
    return { dir, binary, mf, sf };
  }
  const capture = () => { const out: string[] = []; const err: string[] = []; return { out, err, io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) } }; };
  const compiled = { version: '0.2.0', target: 'linux-x64', compiled: true };

  it('verifies a matching binary and refuses the rest, each with its reason', async () => {
    const f = await fixture();
    const c = capture();
    expect(await releaseMain(['verify', '--manifest', f.mf, '--signature', f.sf], { keys: k.keys, now: () => NOW, build: () => compiled, execPath: f.binary, ...c.io })).toBe(0);
    expect(c.out[0]).toStartWith('release verified: governagents 0.2.0 (linux-x64) sha256 ');
    const refused = async (args: string[], deps: Record<string, unknown> = {}) => {
      const r = capture();
      const code = await releaseMain(args, { keys: k.keys, now: () => NOW, build: () => compiled, execPath: f.binary, ...r.io, ...deps });
      return { code, err: r.err.join('\n') };
    };
    const base = ['verify', '--manifest', f.mf, '--signature', f.sf];
    expect(await refused(base, { keys: {} })).toEqual({ code: 1, err: expect.stringContaining('refused: unknown-key') });
    expect(await refused(base, { now: () => NOW + 90 * DAY })).toEqual({ code: 1, err: expect.stringContaining('refused: expired') });
    expect(await refused(base, { build: () => ({ ...compiled, version: '0.2.1' }) })).toEqual({ code: 1, err: expect.stringContaining('refused: version-mismatch') });
    expect(await refused(base, { build: () => ({ ...compiled, target: 'darwin-arm64' }) })).toEqual({ code: 1, err: expect.stringContaining('refused: no-artifact') });
    writeFileSync(path.join(f.dir, 'other'), 'another binary');
    expect(await refused([...base, '--binary', path.join(f.dir, 'other')])).toEqual({ code: 1, err: expect.stringContaining('refused: hash-mismatch') });
    writeFileSync(path.join(f.dir, 'bad.sig'), signManifestWith(testKey().privateKey, manifest()));
    expect(await refused(['verify', '--manifest', f.mf, '--signature', path.join(f.dir, 'bad.sig')])).toEqual({ code: 1, err: expect.stringContaining('refused: bad-signature') });
    expect(await refused(['verify', '--manifest', path.join(f.dir, 'missing.json'), '--signature', f.sf])).toEqual({ code: 1, err: expect.stringContaining('refused: unreadable') });
    // run from source, the running file is Bun: only an explicit --binary is checked
    expect(await refused(base, { build: () => ({ ...compiled, compiled: false }) })).toEqual({ code: 1, err: expect.stringContaining('refused: not-compiled') });
    expect(await refused([...base, '--binary', f.binary], { build: () => ({ ...compiled, compiled: false }) })).toEqual({ code: 0, err: '' });
    const json = capture();
    expect(await releaseMain([...base, '--json'], { keys: k.keys, now: () => NOW, build: () => compiled, execPath: f.binary, ...json.io })).toBe(0);
    expect(JSON.parse(json.out[0]!)).toMatchObject({ ok: true, version: '0.2.0', target: 'linux-x64', kid: k.kid, channel: 'beta' });
  });

  it('anything but `verify --manifest <f> --signature <f> [--binary <p>] [--json]` is a usage error', async () => {
    for (const args of [[], ['check'], ['verify'], ['verify', '--manifest', 'a'], ['verify', '--signature', 'b'], ['verify', '--manifest', 'a', '--signature'], ['verify', '--manifest', 'a', '--manifest', 'b', '--signature', 'c'], ['verify', '--manifest', 'a', '--signature', 'b', '--key', 'k'], ['verify', '--manifest', '--json', '--signature', 'b']]) {
      expect(await releaseMain(args)).toBe('usage');
    }
  });

  it('is in the command table, loaded lazily, and fails closed with the compiled-in (empty) key table', async () => {
    expect(COMMANDS.release!.run).toBeDefined();
    const f = await fixture();
    const r = await spawnHook(['bun', BIN, 'release', 'verify', '--manifest', f.mf, '--signature', f.sf, '--binary', f.binary], '');
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('governagents release verify: refused: unknown-key');
    expect((await runCommand('release', ['nope'], { out: () => {}, err: () => {} }))).toBe(1);
  });

  it('a compiled release binary checks itself, and trusts no key until keys.ts has one', async () => {
    const built = await compiledHostBinary();
    const bytes = readFileSync(built.file);
    const target = built.target.replace(/^bun-/, '');
    const version = (JSON.parse(readFileSync(path.join(path.dirname(BIN), '..', 'package.json'), 'utf8')) as { version: string }).version;
    const dir = tmp('sy-relc-');
    const m = manifest({ version, artifacts: { [target]: { sha256: sha256(bytes), size: bytes.length, url: `https://get.swayantra-example.invalid/v${version}/governagents-${target}` } } });
    writeFileSync(path.join(dir, 'manifest.json'), canonicalManifest(m));
    writeFileSync(path.join(dir, 'manifest.json.sig'), signManifestWith(k.privateKey, m));
    const r = await spawnHook([built.file, 'release', 'verify', '--manifest', path.join(dir, 'manifest.json'), '--signature', path.join(dir, 'manifest.json.sig')], '');
    expect(r.code).toBe(1);
    expect(r.stderr).toContain(`refused: unknown-key: key "${k.kid}" is not one this build trusts`);
  }, 180_000);
});

describe('the windows-x64 entry (the Authenticode-signed exe may be in the manifest)', () => {
  const k = testKey();
  const winSha = hex('9');
  const withWindows = (over: Partial<ReleaseManifest> = {}) => {
    const m = manifest(over);
    return { ...m, artifacts: { ...m.artifacts, 'windows-x64': { sha256: winSha, size: 4096, url: 'https://get.swayantra-example.invalid/v0.2.0/governagents-windows-x64.exe' } } };
  };

  it('is checked like the others: canonical order last, signed, its hash and size matched, a change is a bad signature', () => {
    const m = withWindows();
    const c = canonicalManifest(m);
    expect(Object.keys(JSON.parse(c).artifacts)).toEqual(['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64', 'windows-x64']);
    expect(RELEASE_TARGETS.at(-1)).toBe('windows-x64');
    const sig = signManifestWith(k.privateKey, m);
    expect(verifyManifest(`${c}\n`, sig, k.keys).ok).toBe(true);
    expect(verifyManifest(`${c.replace(winSha, hex('8'))}\n`, sig, k.keys)).toMatchObject({ ok: false, reason: 'bad-signature' });
    expect(checkArtifact(m, 'windows-x64', { sha256: winSha, size: 4096 }).ok).toBe(true);
    expect(checkArtifact(m, 'windows-x64', { sha256: hex('8') })).toMatchObject({ ok: false, reason: 'hash-mismatch' });
    expect(checkArtifact(m, 'windows-x64', { sha256: winSha, size: 1 })).toMatchObject({ ok: false, reason: 'size-mismatch' });
    const s = { manifest: c, signature: sig };
    expect(checkInstalled(s, { version: '0.2.0', target: 'windows-x64', sha256: winSha, size: 4096 }, NOW, { publicKeys: k.keys })).toMatchObject({ ok: true });
    expect(checkInstalled(s, { version: '0.2.0', target: 'windows-x64', sha256: hex('8'), size: 4096 }, NOW, { publicKeys: k.keys })).toMatchObject({ ok: false, reason: 'hash-mismatch' });
    // a plain https URL, as for the others
    expect(parseManifest(c.replace('https://get.swayantra-example.invalid/v0.2.0/governagents-windows-x64.exe', 'http://get.swayantra-example.invalid/x.exe'))).toEqual({ ok: false, detail: 'windows-x64: url is not a plain https URL' });
  });

  it('A published target (npm and install.ps1), not one install.sh and Homebrew offer', () => {
    expect(PUBLISHED_TARGETS).toContain('windows-x64');
    expect(POSIX_TARGETS).not.toContain('windows-x64');
    expect(sitePaths.binary('0.2.0', 'windows-x64')).toBe('v0.2.0/governagents-windows-x64.exe');
    expect([sitePaths.windowsInstallScript, sitePaths.windowsInstallScriptSha256, sitePaths.versionWindowsInstallScript('0.2.0'), sitePaths.versionWindowsInstallScriptSha256('0.2.0')]).toEqual(['install.ps1', 'install.ps1.sha256', 'v0.2.0/install.ps1', 'v0.2.0/install.ps1.sha256']);
  });
});
