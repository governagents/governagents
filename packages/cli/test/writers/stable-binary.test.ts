/**
 * The binary the hook entries name, and who may write them (review fixes):
 *
 *   - a Homebrew keg (`<prefix>/Cellar/swayantra/<version>/bin/swayantra`), which `brew upgrade`
 *     removes, is named by Homebrew's stable `<prefix>/opt/swayantra/bin/swayantra` link;
 *   - a binary inside an npm platform package (`npx governagents init`'s cache, which npm clears) is
 *     copied to the user install path once it matches the npm wrapper's signed manifest, and that
 *     manifest is saved for `doctor`; a binary that does not match is refused and nothing is written;
 *   - run as root into a home that is not root's (`sudo governagents init`), every write is refused.
 *
 * Every layout here is a temporary directory; the release key is a throwaway test key.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { canonicalManifest, utcSeconds, type ReleaseManifest } from '../../src/release/manifest';
import { writerFor } from '../../src/writers/index';
import { sha256, signManifestWith, testKey, type TestKey } from '../helpers/release';
import { claudeEntries, stableHookBinary, testMachine, WriterError, type TestMachine } from './helpers';

let m: TestMachine | undefined;
afterEach(() => { m?.cleanup(); m = undefined; });

const NOW = Date.parse('2026-10-16T10:00:00Z');
const BODY = '#!/bin/sh\n# the npm platform package binary\nexit 0\n';

/** An npm layout as npx leaves it: `<root>/node_modules/swayantra` (the wrapper, with its signed manifest) and the platform package beside it. */
function npmLayout(root: string, key: TestKey, opts: { body?: string; manifestBody?: string; version?: string } = {}): string {
  const nm = path.join(root, '_npx', 'a1b2c3', 'node_modules');
  const bin = path.join(nm, '@placeholder-npm-scope', 'cli-linux-x64', 'bin', 'swayantra');
  mkdirSync(path.dirname(bin), { recursive: true });
  writeFileSync(bin, opts.body ?? BODY, { mode: 0o755 });
  const signed = opts.manifestBody ?? opts.body ?? BODY;
  const manifest: ReleaseManifest = {
    v: 'srm1', kid: key.kid, version: opts.version ?? '0.2.0', channel: 'beta',
    issuedAt: utcSeconds(NOW - 86_400_000), expiresAt: utcSeconds(NOW + 30 * 86_400_000),
    artifacts: { 'linux-x64': { sha256: sha256(signed), size: Buffer.byteLength(signed), url: 'https://get.example.invalid/v0.2.0/swayantra-linux-x64' } },
    installScriptSha256: sha256('install.sh'),
  };
  const wrapper = path.join(nm, 'swayantra');
  mkdirSync(wrapper, { recursive: true });
  writeFileSync(path.join(wrapper, 'manifest.json'), `${canonicalManifest(manifest)}\n`);
  writeFileSync(path.join(wrapper, 'manifest.json.sig'), `${signManifestWith(key.privateKey, manifest)}\n`);
  return bin;
}

describe('stableHookBinary', () => {
  it('maps a linked Homebrew keg to its opt link, and refuses an unlinked one', () => {
    m = testMachine();
    const prefix = path.join(m.root, 'homebrew');
    const keg = path.join(prefix, 'Cellar', 'swayantra', '0.2.0', 'bin', 'swayantra');
    mkdirSync(path.dirname(keg), { recursive: true });
    writeFileSync(keg, BODY, { mode: 0o755 });
    const opts = { userInstallPath: path.join(m.home, '.governagents', 'bin', 'governagents') };
    expect(() => stableHookBinary(keg, opts)).toThrow(/brew link swayantra/);
    mkdirSync(path.join(prefix, 'opt'), { recursive: true });
    symlinkSync(path.join(prefix, 'Cellar', 'swayantra', '0.2.0'), path.join(prefix, 'opt', 'swayantra'));
    expect(stableHookBinary(keg, opts)).toEqual({ kind: 'homebrew', binary: path.join(prefix, 'opt', 'swayantra', 'bin', 'swayantra'), keg });
  });

  it('names the user install path for an npm platform package, and anything else as it is', () => {
    m = testMachine();
    const opts = { userInstallPath: path.join(m.home, '.governagents', 'bin', 'governagents') };
    const npx = '/Users/dev/.npm/_npx/0f1e/node_modules/@acme/cli-darwin-arm64/bin/swayantra';
    expect(stableHookBinary(npx, opts)).toEqual({ kind: 'npm', binary: path.join(m.home, '.governagents', 'bin', 'governagents'), from: npx, target: 'darwin-arm64', nodeModules: '/Users/dev/.npm/_npx/0f1e/node_modules' });
    const global = '/usr/local/lib/node_modules/governagents/node_modules/@acme/cli-linux-x64/bin/governagents';
    expect(stableHookBinary(global, opts)).toMatchObject({ kind: 'npm', target: 'linux-x64', nodeModules: '/usr/local/lib/node_modules/governagents/node_modules' });
    // the wrapper under its earlier name
    const earlier = '/usr/local/lib/node_modules/swayantra/node_modules/@acme/cli-linux-x64/bin/swayantra';
    expect(stableHookBinary(earlier, opts)).toMatchObject({ kind: 'npm', target: 'linux-x64', nodeModules: '/usr/local/lib/node_modules/swayantra/node_modules' });
    expect(stableHookBinary(m.binary, opts)).toEqual({ kind: 'as-is', binary: m.binary });
    expect(stableHookBinary('/usr/local/lib/governagents/governagents', opts)).toEqual({ kind: 'as-is', binary: '/usr/local/lib/governagents/governagents' });
  });
});

describe('the writers name a stable binary', () => {
  it('run from a Homebrew keg, the entries name the opt link (and the plan says why)', async () => {
    m = testMachine();
    const prefix = path.join(m.root, 'homebrew');
    const keg = path.join(prefix, 'Cellar', 'swayantra', '0.2.0', 'bin', 'swayantra');
    mkdirSync(path.dirname(keg), { recursive: true });
    writeFileSync(keg, BODY, { mode: 0o755 });
    mkdirSync(path.join(prefix, 'opt'), { recursive: true });
    symlinkSync(path.join(prefix, 'Cellar', 'swayantra', '0.2.0'), path.join(prefix, 'opt', 'swayantra'));
    const w = writerFor('claude-code', m.env('user', { binary: null, execPath: keg }));
    const plan = await w.plan();
    const opt = path.join(prefix, 'opt', 'swayantra', 'bin', 'swayantra');
    expect(plan.binary).toBe(opt);
    expect(plan.binaryInstall).toBeUndefined();
    expect(plan.notes.join('\n')).toContain(`Homebrew's stable link ${opt}, not the versioned keg ${keg}`);
    await w.apply(plan);
    for (const e of claudeEntries(JSON.parse(m.read('~/.claude/settings.json')))) expect(String(e.handler.command)).toStartWith(`/usr/bin/env -i ${opt} hook claude-code`);
    expect((await w.verify()).ok).toBe(true);
  });

  it('run from npm\'s npx cache, apply copies the checked binary to the user install path, saves the manifest, and the entries name the copy', async () => {
    m = testMachine();
    const key = testKey();
    const npm = npmLayout(m.root, key);
    unlinkSync(m.binary);
    const w = writerFor('cursor', m.env('user', { binary: null, execPath: npm, releaseKeys: key.keys }));
    const plan = await w.plan();
    expect(plan.binary).toBe(m.binary);
    expect(plan.binaryInstall).toEqual({ from: npm, to: m.binary, target: 'linux-x64', nodeModules: path.join(m.root, '_npx', 'a1b2c3', 'node_modules') });
    expect(plan.notes.join('\n')).toContain(`this binary runs from an npm package (${npm})`);
    expect(existsSync(m.binary)).toBe(false); // plan writes nothing
    await w.apply(plan);
    expect(readFileSync(m.binary, 'utf8')).toBe(BODY);
    const saved = path.join(m.home, '.governagents', 'release');
    expect(readFileSync(path.join(saved, 'manifest.json'), 'utf8')).toBe(readFileSync(path.join(path.dirname(path.dirname(path.dirname(path.dirname(npm)))), 'swayantra', 'manifest.json'), 'utf8'));
    const doc = JSON.parse(m.read('~/.cursor/hooks.json')) as { hooks: Record<string, Array<{ command: string }>> };
    for (const list of Object.values(doc.hooks)) for (const e of list) expect(e.command).toStartWith(`/usr/bin/env -i ${m.binary} hook cursor`);
    // npm clears its cache: the hooks still run the copy
    rmSync(path.join(m.root, '_npx'), { recursive: true });
    expect((await w.verify()).ok).toBe(true);
  });

  it('an npm binary that does not match the npm package\'s signed manifest is refused, and nothing is written', async () => {
    m = testMachine();
    const key = testKey();
    const npm = npmLayout(m.root, key, { body: '#!/bin/sh\nexit 0 # swapped\n', manifestBody: BODY });
    const before = readFileSync(m.binary, 'utf8');
    const w = writerFor('claude-code', m.env('user', { binary: null, execPath: npm, releaseKeys: key.keys }));
    const plan = await w.plan();
    await expect(w.apply(plan)).rejects.toThrow(/does not match the npm package's signed manifest \(hash-mismatch/);
    expect(readFileSync(m.binary, 'utf8')).toBe(before);
    expect(existsSync(path.join(m.home, '.claude', 'settings.json'))).toBe(false);
    // and a manifest signed by a key this build does not trust
    const other = writerFor('claude-code', m.env('user', { binary: null, execPath: npmLayout(path.join(m.root, 'b'), testKey('srm-test-other')), releaseKeys: key.keys }));
    await expect(other.apply(await other.plan())).rejects.toThrow(/release manifest .* is refused \(unknown-key/);
  });

  it('a newer verified release already at the user install path is kept (init from an older npm package never downgrades it)', async () => {
    m = testMachine();
    const key = testKey();
    const npm = npmLayout(m.root, key, { version: '0.1.9' });
    // The user install holds 0.2.0 with its own saved manifest.
    const installed = readFileSync(m.binary, 'utf8');
    const manifest: ReleaseManifest = { v: 'srm1', kid: key.kid, version: '0.2.0', channel: 'beta', issuedAt: utcSeconds(NOW - 86_400_000), expiresAt: utcSeconds(NOW + 86_400_000), artifacts: { 'linux-x64': { sha256: sha256(installed), size: Buffer.byteLength(installed), url: 'https://get.example.invalid/v0.2.0/swayantra-linux-x64' } }, installScriptSha256: sha256('install.sh') };
    const saved = path.join(m.home, '.governagents', 'release');
    mkdirSync(saved, { recursive: true });
    writeFileSync(path.join(saved, 'manifest.json'), `${canonicalManifest(manifest)}\n`);
    writeFileSync(path.join(saved, 'manifest.json.sig'), `${signManifestWith(key.privateKey, manifest)}\n`);
    const w = writerFor('claude-code', m.env('user', { binary: null, execPath: npm, releaseKeys: key.keys }));
    await w.apply(await w.plan());
    expect(readFileSync(m.binary, 'utf8')).toBe(installed);
    expect(readFileSync(path.join(saved, 'manifest.json'), 'utf8')).toBe(`${canonicalManifest(manifest)}\n`);
  });
});

describe('run as root into a user\'s home', () => {
  it('apply and remove are refused before anything is written (no lock, no backup)', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('user', { euid: 0 }));
    const plan = await w.plan();
    const err = await w.apply(plan).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WriterError);
    expect((err as WriterError).code).toBe('root');
    expect((err as Error).message).toContain('run it without sudo');
    expect(existsSync(path.join(m.home, '.claude', 'settings.json'))).toBe(false);
    expect(existsSync(path.join(m.home, '.governagents', 'locks'))).toBe(false);
    expect(existsSync(path.join(m.home, '.governagents', 'backups'))).toBe(false);
    await expect(w.remove()).rejects.toThrow(/run it without sudo/);
    // the same writer as the user writes as before
    await writerFor('claude-code', m.env('user', { euid: process.geteuid!() })).apply(plan);
    expect(existsSync(path.join(m.home, '.claude', 'settings.json'))).toBe(true);
  });
});
