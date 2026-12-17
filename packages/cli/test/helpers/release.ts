/**
 * Fixtures for the release-chain tests: a throwaway Ed25519 release key (never
 * written anywhere but the test's temporary directory), fake release artefacts laid out the way the
 * build run uploads them, and a filled release configuration with obviously fake values.
 */
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { manifestSigningInput, type ReleaseManifest, type ReleaseKeys } from '../../src/release/manifest';
// @ts-expect-error: a plain .mjs script with no type declarations
import { buildRecord as buildAuthenticodeRecord, buildUnsignedRecord as buildUnsignedAuthenticodeRecord, TEST_SUBJECT as AUTHENTICODE_TEST_SUBJECT } from '../../../../scripts/release/authenticode.mjs';

export const tmp = (prefix: string) => mkdtempSync(path.join(tmpdir(), prefix));
export const sha256 = (b: string | Uint8Array) => createHash('sha256').update(b).digest('hex');

export interface TestKey {
  kid: string;
  privateKey: KeyObject;
  publicKey: string;
  keys: ReleaseKeys;
}

export function testKey(kid = 'srm-test-a'): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const x = (publicKey.export({ format: 'jwk' }) as { x: string }).x;
  return { kid, privateKey, publicKey: x, keys: { [kid]: x } };
}

/** The offline signer's job, done in the test: Ed25519 over the signing input, base64url. */
export function signManifestWith(key: KeyObject, manifest: ReleaseManifest | string): string {
  return sign(null, Buffer.from(manifestSigningInput(manifest), 'utf8'), key).toString('base64url');
}

export function writeKeysFile(dir: string, keys: ReleaseKeys): string {
  const file = path.join(dir, 'test-keys.json');
  writeFileSync(file, JSON.stringify(keys));
  return file;
}

export const PLATFORMS = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64'] as const;

/** A stand-in binary: a shell script that records how it was run in `$SWAYANTRA_TEST_MARKER`. */
export function fakeBinary(label: string): string {
  return `#!/bin/sh\n# fake governagents binary: ${label}\nif [ -n "\${SWAYANTRA_TEST_MARKER:-}" ]; then printf '%s\\n' "${label} $*" >> "$SWAYANTRA_TEST_MARKER"; fi\necho "fake governagents ${label} $*"\n`;
}

/**
 * The artefacts a build run uploads, as `actions/download-artifact` lays them out:
 * `<dir>/governagents-<platform>/<platform>/governagents` (+ SHA256SUMS, and on Linux the .sig/.deb/.rpm),
 * plus the Windows CI artefact. A release carries windows-x64, so by default the artefacts also hold
 * the signing-job artefact (`writeWindowsArtefact`): the production one, or for a dry-run suffix the test-signed
 * one. `windows: false` leaves it out (a test that adds its own, or checks the refusal); `version` is its record's.
 */
export function makeArtefacts(dir: string, opts: { suffix?: string; linuxSig?: boolean; contents?: Partial<Record<string, string>>; windows?: 'production' | 'test' | 'npm-unsigned' | false; version?: string } = {}): Record<string, string | Buffer> {
  const out: Record<string, string | Buffer> = {};
  for (const p of PLATFORMS) {
    const pdir = path.join(dir, `governagents-${p}${opts.suffix ?? ''}`, p);
    mkdirSync(pdir, { recursive: true });
    const body = opts.contents?.[p] ?? fakeBinary(p);
    const bin = path.join(pdir, 'governagents');
    writeFileSync(bin, body);
    chmodSync(bin, 0o755);
    writeFileSync(path.join(pdir, 'SHA256SUMS'), `${sha256(body)}  governagents\n`);
    if (p.startsWith('linux-') && opts.linuxSig !== false) {
      writeFileSync(`${bin}.sig`, '-----BEGIN PGP SIGNATURE-----\nFAKE TEST SIGNATURE\n-----END PGP SIGNATURE-----\n');
      writeFileSync(`${bin}.deb.signed`, 'fake deb');
    }
    writeFileSync(path.join(dir, `governagents-${p}${opts.suffix ?? ''}`, 'build.json'), '{}');
    out[p] = body;
  }
  const win = path.join(dir, 'governagents-windows-x64-UNSIGNED-ci-only');
  mkdirSync(win, { recursive: true });
  writeFileSync(path.join(win, 'governagents.exe'), 'MZ fake windows build');
  const mode = opts.windows ?? (/dry-run/i.test(opts.suffix ?? '') ? 'test' : 'production');
  if (mode !== false) out['windows-x64'] = readFileSync(writeWindowsArtefact(dir, { mode, ...(opts.version ? { version: opts.version } : {}) }).exe);
  return out;
}

/** The Authenticode publisher the test configuration pins: obviously fake. */
export const TEST_WINDOWS_PUBLISHER = 'CN=Example Test Co, O=Example Test Co, L=Example City, C=US';

/**
 * A synthetic PE32+ x64 image (Microsoft "PE Format": DOS header, PE signature, COFF header, optional header
 * with 16 data directories, no sections) carrying `body`, and, when `signed`, an attribute certificate table
 * at the end: one WIN_CERTIFICATE whose content starts like PKCS #7 SignedData. Its signature is not a real
 * one: it only has the shape `peAuthenticode` looks for. The options break one part of that shape each.
 */
export function fakePe(opts: { signed?: boolean; body?: string; magic?: number; machine?: number; revision?: number; certType?: number; oid?: number[]; trailing?: number } = {}): Buffer {
  const head = Buffer.alloc(0x58 + 240);
  head.write('MZ', 0, 'latin1');
  head.writeUInt32LE(0x40, 0x3c);
  head.write('PE\0\0', 0x40, 'latin1');
  head.writeUInt16LE(opts.machine ?? 0x8664, 0x44);
  head.writeUInt16LE(240, 0x44 + 16);
  head.writeUInt16LE(0x22, 0x44 + 18);
  head.writeUInt16LE(opts.magic ?? 0x20b, 0x58);
  head.writeUInt32LE(16, 0x58 + 108);
  let image = Buffer.concat([head, Buffer.from(opts.body ?? 'fake windows build', 'utf8')]);
  if (image.length % 8) image = Buffer.concat([image, Buffer.alloc(8 - (image.length % 8))]);
  if (!opts.signed) return image;
  const oid = Buffer.from(opts.oid ?? [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
  const inner = Buffer.concat([oid, Buffer.from([0xa0, 0x81, 0xc8]), Buffer.alloc(200, 0x5a)]);
  const der = Buffer.concat([Buffer.from([0x30, 0x81, inner.length]), inner]);
  let cert = Buffer.concat([Buffer.alloc(8), der]);
  if (cert.length % 8) cert = Buffer.concat([cert, Buffer.alloc(8 - (cert.length % 8))]);
  cert.writeUInt32LE(8 + der.length, 0);
  cert.writeUInt16LE(opts.revision ?? 0x0200, 4);
  cert.writeUInt16LE(opts.certType ?? 0x0002, 6);
  const offset = image.length;
  image.writeUInt32LE(offset, 0x58 + 112 + 4 * 8);
  image.writeUInt32LE(cert.length, 0x58 + 112 + 4 * 8 + 4);
  return Buffer.concat([image, cert, Buffer.alloc(opts.trailing ?? 0)]);
}

/**
 * The artefact the signing job uploads, as `actions/download-artifact` lays it out:
 * `<dir>/<name>/windows-x64/governagents.exe` (a synthetic signed image), `authenticode.json` and `SHA256SUMS`
 * from the record writer the Windows job runs (`scripts/release/authenticode.mjs` `buildRecord`), and
 * `<dir>/<name>/build.json`. `mode` and `subject` are what the job observed.
 */
export async function makeWindowsArtefact(dir: string, opts: WindowsArtefactOptions = {}): Promise<{ exe: string; record: string; sha256: string; dir: string }> {
  return writeWindowsArtefact(dir, opts);
}

export interface WindowsArtefactOptions { name?: string; mode?: 'production' | 'test' | 'npm-unsigned'; subject?: string; version?: string; body?: string; signed?: boolean; record?: Record<string, unknown> }

/** `makeWindowsArtefact`, synchronously (`makeArtefacts` adds one by default). */
export function writeWindowsArtefact(dir: string, opts: WindowsArtefactOptions = {}): { exe: string; record: string; sha256: string; dir: string } {
  const buildRecord = buildAuthenticodeRecord as (o: Record<string, unknown>) => Record<string, unknown>;
  const TEST_SUBJECT = AUTHENTICODE_TEST_SUBJECT as string;
  const mode = opts.mode ?? 'production';
  if (mode === 'npm-unsigned') {
    // npm only: the Windows job's -NPM-ONLY artefact, an unsigned exe and launcher with npm-unsigned records.
    const buildUnsigned = buildUnsignedAuthenticodeRecord as (o: Record<string, unknown>) => Record<string, unknown>;
    const art = path.join(dir, opts.name ?? 'governagents-windows-x64-NPM-ONLY');
    const pdir = path.join(art, 'windows-x64');
    mkdirSync(pdir, { recursive: true });
    const buf = fakePe({ signed: false, body: opts.body ?? 'fake unsigned windows build (npm only)' });
    const exe = path.join(pdir, 'governagents.exe');
    writeFileSync(exe, buf);
    const record = { ...buildUnsigned({ buf, version: opts.version ?? '0.2.0', runId: '43' }), ...(opts.record ?? {}) };
    const recordFile = path.join(pdir, 'authenticode.json');
    writeFileSync(recordFile, `${JSON.stringify(record, null, 2)}\n`);
    writeFileSync(path.join(pdir, 'SHA256SUMS'), `${record.sha256}  governagents.exe\n`);
    const launcher = fakePe({ signed: false, body: 'fake unsigned native hook launcher (npm only)' });
    writeFileSync(path.join(pdir, 'governagents-hook.exe'), launcher);
    writeFileSync(path.join(pdir, 'hook-authenticode.json'), `${JSON.stringify(buildUnsigned({ buf: launcher, version: opts.version ?? '0.2.0', runId: '43', file: 'governagents-hook.exe' }), null, 2)}\n`);
    writeFileSync(path.join(art, 'build.json'), '{}');
    return { exe, record: recordFile, sha256: record.sha256 as string, dir: art };
  }
  const subject = opts.subject ?? (mode === 'test' ? TEST_SUBJECT : TEST_WINDOWS_PUBLISHER);
  const art = path.join(dir, opts.name ?? (mode === 'test' ? 'governagents-windows-x64-TEST-SIGNED-dry-run' : 'governagents-windows-x64'));
  const pdir = path.join(art, 'windows-x64');
  mkdirSync(pdir, { recursive: true });
  const buf = fakePe({ signed: true, body: opts.body ?? `fake signed windows build (${mode})` });
  const exe = path.join(pdir, 'governagents.exe');
  writeFileSync(exe, buf);
  const record = { ...buildRecord({ buf, version: opts.version ?? '0.2.0', mode, observed: { status: 'Valid', subject, thumbprint: 'AB'.repeat(20), timestamper: 'CN=Example Test TSA' }, pinned: subject, runId: '43' }), ...(opts.record ?? {}) };
  if (opts.signed === false) writeFileSync(exe, fakePe({ signed: false, body: 'unsigned' }));
  const recordFile = path.join(pdir, 'authenticode.json');
  writeFileSync(recordFile, `${JSON.stringify(record, null, 2)}\n`);
  writeFileSync(path.join(pdir, 'SHA256SUMS'), `${record.sha256}  governagents.exe\n`);
  const launcher = fakePe({ signed: true, body: `fake native hook launcher (${mode})` });
  writeFileSync(path.join(pdir, 'governagents-hook.exe'), launcher);
  const launcherRecord = buildRecord({ buf: launcher, version: opts.version ?? '0.2.0', mode, observed: { status: 'Valid', subject, thumbprint: 'AB'.repeat(20), timestamper: 'CN=Example Test TSA' }, pinned: subject, runId: '43', file: 'governagents-hook.exe' });
  writeFileSync(path.join(pdir, 'hook-authenticode.json'), `${JSON.stringify(launcherRecord, null, 2)}\n`);
  writeFileSync(path.join(art, 'build.json'), '{}');
  return { exe, record: recordFile, sha256: record.sha256 as string, dir: art };
}

/** A release-config.json with every value filled with an obviously fake one. */
export function writeTestConfig(dir: string, over: { kid?: string; domain?: string; lifetimeDays?: number; windowsPublisher?: string; channels?: string[]; provenance?: unknown; placeholders?: string[] } = {}): string {
  const file = path.join(dir, 'release-config.json');
  writeFileSync(file, JSON.stringify({
    apple: { developerIdIdentity: 'Developer ID Application: Example Test Co (ABCDE12345)', teamId: 'ABCDE12345', notaryKeychainProfile: 'example-notary' },
    linux: { gpgKeyId: 'ABCDEF0123456789', gpgKeyFingerprint: 'F'.repeat(40), packageMaintainer: 'Example <rel@example.invalid>' },
    publish: {
      npmScope: '@swayantra-example-test', installDomain: over.domain ?? 'get.swayantra-example.invalid', homebrewTap: 'example-test/homebrew-example',
      repositoryUrl: 'git+https://github.com/example-test/example-repo.git', siteBucket: 'example-test-bucket', siteRegion: 'eu-west-1', siteRoleArn: 'arn:aws:iam::123456789012:role/example-test',
      ...(over.channels ? { channels: over.channels } : {}),
      ...(over.provenance !== undefined ? { provenance: over.provenance } : {}),
    },
    windows: { publisherSubject: over.windowsPublisher ?? TEST_WINDOWS_PUBLISHER, signingMethod: 'csp', timestampUrl: 'http://timestamp.example.invalid' },
    manifest: { signingKid: over.kid ?? 'srm-test-a', lifetimeDays: over.lifetimeDays ?? 30 },
  }));
  // `placeholders`: dotted keys set back to a placeholder (an npm-only release needs no Apple, GPG or install domain values).
  if (over.placeholders?.length) {
    const c = JSON.parse(readFileSync(file, 'utf8'));
    for (const k of over.placeholders) { const [a, b] = k.split('.'); c[a!][b!] = 'PLACEHOLDER'; }
    writeFileSync(file, JSON.stringify(c));
  }
  return file;
}
