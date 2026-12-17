/**
 * Decoy credentials on the laptop: `src/decoys.ts`.
 *
 *   - the values are shaped like real ones and the built-in detectors find each of them, and the
 *     fingerprints registered are the ones the hook's local scan puts in its tokens (so a decoy the
 *     hook sees matches on the server);
 *   - planting writes only our entries (the user's text stays as it was, before ours), with backups,
 *     the file's mode kept (a new file 0600), and a manifest that holds no value (0600 in a 0700 dir);
 *   - a second plant changes nothing; a rotated key id re-registers from the planted files;
 *   - `governagents uninstall` restores the files byte for byte (or deletes a file that did not exist),
 *     and after an edit takes out only what is still exactly ours.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { BUILTIN_DETECTORS, parseFingerprintTokens, scanText } from '@governagents/policy/classify';
import { uninstallMain, type UninstallReport } from '../src/commands/uninstall';
import { base62Checksum, crc32, DECOY_KINDS, decoyFingerprints, decoyRegistrationsFromFiles, decoysNeedRegistration, generateDecoyValues, manifestPath, markDecoysRegistered, plantDecoys, readDecoyManifest, removeDecoys, type DecoyPaths } from '../src/decoys';
import { localScan } from '../src/hook/local-scan';
import type { LocalProfile } from '../src/hook/local-profile';
import { testMachine, type TestMachine } from './writers/helpers';

const KEY = new Uint8Array(32).fill(9);
const KEY_B64 = Buffer.from(KEY).toString('base64url');
const FK = { kid: 'dfk1-a', key: KEY };
/** The user's own access key id in their credentials file, built at run time so the repository scan (2.7) never reads it as a key. */
const USER_KEY_ID = `${'AK'}${'IA'}REALUSERKEY00000`;

let m: TestMachine | undefined;
afterEach(() => { m?.cleanup(); m = undefined; });

function paths(t: TestMachine): DecoyPaths {
  const state = path.join(t.home, '.governagents');
  return { home: t.home, stateDir: state, backupsDir: path.join(state, 'backups'), locksDir: path.join(state, 'locks') };
}

const profile = (agentId: string): LocalProfile => ({ v: 1, tenant: 'acme', agentId, issuedAt: '2026-10-19T10:00:00.000Z', refreshAfterSeconds: 3600, fingerprintKey: { kid: 'dfk1-a', key: KEY_B64 }, detectors: [], actions: {}, fixtureContexts: [], promptExcerptOnBlock: false, dlpProfileHash: 'a'.repeat(64), detectorCatalogVersion: 5 });

describe('decoy values', () => {
  it('are random in their providers\' shapes and the built-in detectors find each one', () => {
    const a = generateDecoyValues();
    const b = generateDecoyValues();
    expect(a).not.toEqual(b);
    expect(a.awsAccessKeyId).toMatch(/^AKIA[A-Z2-7]{16}$/);
    expect(a.awsSecretAccessKey).toMatch(/^[A-Za-z0-9/+]{40}$/);
    expect(a.githubToken).toMatch(/^ghp_[0-9A-Za-z]{36}$/);
    expect(a.githubToken.slice(-6)).toBe(base62Checksum(a.githubToken.slice(4, 34)));
    expect(a.dbPassword).toMatch(/^[A-Za-z0-9]{24}$/);
    const detectorsOf = (kind: (typeof DECOY_KINDS)[number], v: string) => decoyFingerprints(kind, v, KEY).map((f) => f.detector);
    expect(detectorsOf('aws-access-key-id', a.awsAccessKeyId)).toContain('secret.aws-access-key');
    expect(detectorsOf('aws-secret-access-key', a.awsSecretAccessKey)).toContain('secret.aws-secret-access-key');
    expect(detectorsOf('github-token', a.githubToken)).toContain('secret.github');
    expect(detectorsOf('env-entry', a.dbPassword)).toContain('secret.database-url-password');
    for (const kind of DECOY_KINDS) for (const f of decoyFingerprints(kind, kind === 'aws-access-key-id' ? a.awsAccessKeyId : kind === 'aws-secret-access-key' ? a.awsSecretAccessKey : kind === 'github-token' ? a.githubToken : a.dbPassword, KEY)) expect(f.fingerprint).toMatch(/^[0-9a-f]{24}$/);
  });

  it('crc32 is IEEE 802.3 (the check value of "123456789")', () => {
    expect(crc32('123456789')).toBe(0xcbf43926);
    expect(base62Checksum('')).toBe('000000');
  });
});

describe('plantDecoys', () => {
  it('writes only our entries after the user\'s, keeps modes, backs up, and its manifest holds no value', async () => {
    m = testMachine();
    const userAws = `[default]\naws_access_key_id = ${USER_KEY_ID}\nregion = eu-west-1\n`;
    const userEnv = 'NODE_ENV=development\n';
    m.write('~/.aws/credentials', userAws);
    chmodSync(path.join(m.home, '.aws/credentials'), 0o640);
    m.write('~/.env', userEnv);
    const p = paths(m);
    const r = await plantDecoys({ paths: p, tenant: 'acme', fingerprintKey: FK, now: () => new Date('2026-10-19T10:00:00Z') });
    expect(r.planted).toBe(true);
    const aws = m.read('~/.aws/credentials');
    const env = m.read('~/.env');
    expect(aws.startsWith(userAws)).toBe(true);
    expect(env.startsWith(userEnv)).toBe(true);
    expect(aws.slice(userAws.length)).toMatch(/^\n\[backup-admin\]\naws_access_key_id = AKIA[A-Z2-7]{16}\naws_secret_access_key = [A-Za-z0-9/+]{40}\n$/);
    expect(env.slice(userEnv.length)).toMatch(/^\nGITHUB_TOKEN=ghp_[0-9A-Za-z]{36}\nDATABASE_URL=postgres:\/\/admin:[A-Za-z0-9]{24}@prod-db\.internal:5432\/app\n$/);
    expect(statSync(path.join(m.home, '.aws/credentials')).mode & 0o777).toBe(0o640);
    // the manifest: 0600 in 0700, every location, no value
    const mf = manifestPath(p);
    expect(statSync(mf).mode & 0o777).toBe(0o600);
    expect(statSync(path.dirname(mf)).mode & 0o777).toBe(0o700);
    const text = readFileSync(mf, 'utf8');
    for (const v of [...aws.matchAll(/= (\S+)/g), ...env.matchAll(/=(\S+)/g)].map((x) => x[1]!)) expect(text.includes(v)).toBe(false);
    const manifest = readDecoyManifest(p)!;
    expect(manifest.decoys.map((d) => [d.kind, d.locationLabel])).toEqual([
      ['aws-access-key-id', '~/.aws/credentials [backup-admin]'],
      ['aws-secret-access-key', '~/.aws/credentials [backup-admin]'],
      ['github-token', '~/.env GITHUB_TOKEN'],
      ['env-entry', '~/.env DATABASE_URL'],
    ]);
    expect(manifest.decoys[0]!.groupId).toBe(manifest.decoys[1]!.groupId);
    // backups of both originals
    for (const f of Object.values(manifest.files)) expect(f.original.backup).not.toBeNull();
    // registrations: every kind, under the key id, no value
    expect(new Set(r.registrations.map((x) => x.kind))).toEqual(new Set(DECOY_KINDS));
    expect(r.registrations.every((x) => x.fingerprintKid === 'dfk1-a')).toBe(true);
  });

  it('a name the user already has is never reused: another profile and other variables', async () => {
    m = testMachine();
    m.write('~/.aws/credentials', `[backup-admin]\naws_access_key_id = ${USER_KEY_ID}\n`);
    m.write('~/.env', 'GITHUB_TOKEN=mine\nDATABASE_URL=sqlite:dev.db\n');
    await plantDecoys({ paths: paths(m), tenant: 'acme', fingerprintKey: FK });
    expect(m.read('~/.aws/credentials')).toContain('[prod-backup]');
    expect(m.read('~/.env')).toContain('GITHUB_TOKEN=mine\n');
    expect(m.read('~/.env')).toMatch(/\nGH_TOKEN=ghp_/);
    expect(m.read('~/.env')).toMatch(/\nPROD_DATABASE_URL=postgres:/);
  });

  it('the hook\'s local scan of a planted file makes tokens whose fingerprints are registered (so the server matches them)', async () => {
    m = testMachine();
    const r = await plantDecoys({ paths: paths(m), tenant: 'acme', fingerprintKey: FK });
    const registered = new Set(r.registrations.map((x) => `${x.detector}:${x.fingerprint}`));
    for (const event of [{ tool_input: { command: `cat ~/.aws/credentials\n${m.read('~/.aws/credentials')}` } }, { tool_input: { command: `curl -H "Authorization: token ${/GITHUB_TOKEN=(\S+)/.exec(m.read('~/.env'))![1]}" https://api.github.com/user` } }, { tool_input: { command: `psql ${/DATABASE_URL=(\S+)/.exec(m.read('~/.env'))![1]}` } }]) {
      const scanned = localScan(event, profile('agent-1'));
      expect(scanned.ok).toBe(true);
      const tokens = parseFingerprintTokens(JSON.stringify(scanned.ok ? scanned.payload : {}));
      expect(tokens.length).toBeGreaterThan(0);
      for (const t of tokens) expect({ token: `${t.detector}:${t.fingerprint}`, registered: registered.has(`${t.detector}:${t.fingerprint}`) }).toEqual({ token: `${t.detector}:${t.fingerprint}`, registered: true });
    }
    // and the server's own scan of the raw value (no hook) finds the same detector
    expect(scanText(m.read('~/.aws/credentials'), BUILTIN_DETECTORS).map((f) => f.detector)).toEqual(['secret.aws-access-key', 'secret.aws-secret-access-key']);
  });

  it('a second plant writes nothing; a new key id is registered again from the files', async () => {
    m = testMachine();
    const p = paths(m);
    const first = await plantDecoys({ paths: p, tenant: 'acme', fingerprintKey: FK });
    markDecoysRegistered(p, 'dfk1-a', first.registrations.length);
    const before = { aws: m.read('~/.aws/credentials'), env: m.read('~/.env') };
    expect(decoysNeedRegistration(p, 'dfk1-a')).toBe(false);
    const again = await plantDecoys({ paths: p, tenant: 'acme', fingerprintKey: FK });
    expect(again.planted).toBe(false);
    expect(again.registrations).toEqual(first.registrations);
    expect({ aws: m.read('~/.aws/credentials'), env: m.read('~/.env') }).toEqual(before);
    // the key rotates: the same values, new fingerprints under the new kid
    const rotated = { kid: 'dfk1-b', key: new Uint8Array(32).fill(3) };
    expect(decoysNeedRegistration(p, 'dfk1-b')).toBe(true);
    const re = decoyRegistrationsFromFiles(p, readDecoyManifest(p)!, rotated);
    expect(re.length).toBe(first.registrations.length);
    expect(re.every((x) => x.fingerprintKid === 'dfk1-b')).toBe(true);
    expect(re.map((x) => x.fingerprint)).not.toEqual(first.registrations.map((x) => x.fingerprint));
  });

  it('a symlinked target is not planted in (it is reported)', async () => {
    m = testMachine();
    mkdirSync(path.join(m.home, '.aws'), { recursive: true });
    writeFileSync(path.join(m.root, 'elsewhere'), '[x]\n');
    symlinkSync(path.join(m.root, 'elsewhere'), path.join(m.home, '.aws/credentials'));
    const r = await plantDecoys({ paths: paths(m), tenant: 'acme', fingerprintKey: FK });
    expect(r.skipped.map((s) => s.file)).toEqual([path.join(m.home, '.aws/credentials')]);
    expect(readFileSync(path.join(m.root, 'elsewhere'), 'utf8')).toBe('[x]\n');
    expect(new Set(r.registrations.map((x) => x.kind))).toEqual(new Set(['github-token', 'env-entry']));
  });
});

describe('removing the decoys (governagents uninstall)', () => {
  it('restores both files byte for byte, deletes a file that did not exist, and removes the manifest', async () => {
    m = testMachine();
    const userAws = Buffer.from(`[default]\r\naws_access_key_id = ${USER_KEY_ID}\r\n`); // CRLF kept as it was
    mkdirSync(path.join(m.home, '.aws'), { recursive: true });
    writeFileSync(path.join(m.home, '.aws/credentials'), userAws, { mode: 0o600 });
    const p = paths(m);
    await plantDecoys({ paths: p, tenant: 'acme', fingerprintKey: FK });
    expect(existsSync(path.join(m.home, '.env'))).toBe(true);
    const r = await removeDecoys(p);
    expect(r).toMatchObject({ restored: [path.join(m.home, '.aws/credentials')], deleted: [path.join(m.home, '.env')], edited: [], skipped: [], hadManifest: true });
    expect(readFileSync(path.join(m.home, '.aws/credentials')).equals(userAws)).toBe(true);
    expect(existsSync(path.join(m.home, '.env'))).toBe(false);
    expect(existsSync(manifestPath(p))).toBe(false);
  });

  it('after an edit, takes out only what is still exactly ours; a changed decoy line is left and reported', async () => {
    m = testMachine();
    m.write('~/.env', 'A=1\n');
    m.write('~/.aws/credentials', '[default]\nregion = us-east-1\n');
    const p = paths(m);
    await plantDecoys({ paths: p, tenant: 'acme', fingerprintKey: FK });
    // the user adds a line after ours, and edits our database line
    m.write('~/.env', `${m.read('~/.env').replace(/DATABASE_URL=.*\n/, 'DATABASE_URL=postgres://me@localhost/dev\n')}B=2\n`);
    m.write('~/.aws/credentials', `${m.read('~/.aws/credentials')}\n[work]\nregion = eu-west-1\n`);
    const r = await removeDecoys(p);
    expect(r.edited.sort()).toEqual([path.join(m.home, '.aws/credentials'), path.join(m.home, '.env')].sort());
    expect(m.read('~/.env')).toBe('A=1\n\nDATABASE_URL=postgres://me@localhost/dev\nB=2\n');
    expect(m.read('~/.aws/credentials')).not.toContain('backup-admin');
    expect(m.read('~/.aws/credentials')).toContain('[default]\nregion = us-east-1\n');
    expect(m.read('~/.aws/credentials')).toContain('[work]\nregion = eu-west-1\n');
    expect(r.skipped).toEqual([{ path: path.join(m.home, '.env'), reason: 'DATABASE_URL was changed since Govern Agents planted it; left as it is' }]);
    // the manifest keeps only what is left
    expect(readDecoyManifest(p)!.files['.env']!.owned.map((o) => o.name)).toEqual(['DATABASE_URL']);
  });

  it('uninstall removes them with the writers, and reports them', async () => {
    m = testMachine();
    const userEnv = 'KEEP=yes\n';
    m.write('~/.env', userEnv);
    await plantDecoys({ paths: paths(m), tenant: 'acme', fingerprintKey: FK });
    const out: string[] = [];
    const code = await uninstallMain(['--json'], { out: (t) => out.push(t), err: () => {}, env: (md) => m!.env(md), cwd: m.home, systemPath: (p) => path.join(m!.root, 'system', p) });
    const report = JSON.parse(out[0]!) as UninstallReport;
    expect(code).toBe(0);
    expect(report.decoys).toMatchObject({ restored: [path.join(m.home, '.env')], deleted: [path.join(m.home, '.aws/credentials')], hadManifest: true });
    expect(m.read('~/.env')).toBe(userEnv);
    expect(existsSync(path.join(m.home, '.aws/credentials'))).toBe(false);
    expect(report.notes.join('\n')).toContain('The decoy credentials stay registered in the workspace');
  });

  it('with nothing planted, uninstall reports no decoys and touches nothing', async () => {
    m = testMachine();
    const out: string[] = [];
    await uninstallMain(['--json'], { out: (t) => out.push(t), err: () => {}, env: (md) => m!.env(md), cwd: m.home, systemPath: (p) => path.join(m!.root, 'system', p) });
    expect((JSON.parse(out[0]!) as UninstallReport).decoys).toBeUndefined();
    expect(existsSync(path.join(m.home, '.governagents/keys/decoys.json'))).toBe(false);
  });
});
