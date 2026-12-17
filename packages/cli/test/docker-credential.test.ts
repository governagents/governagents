import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { CredentialClientSource } from '@governagents/broker';
import { mintProxyCredential } from '@governagents/agent-identity/token-family';
import { dockerCredentialMain, type DockerCredentialDeps } from '../src/helpers/docker-credential';
import { readDockerRoutes, removeDockerCredentialConfig, writeDockerCredentialConfig } from '../src/writers/docker-credential';
import type { DaemonCredential } from '../src/daemon/protocol';
import { PLATFORM_TABLES } from '../src/platform';

const now = Date.now(), secret = mintProxyCredential(crypto.randomUUID(), crypto.randomUUID());
const credential: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'ghcr', delivery: 'proxied',
  secret, scope: { proxyEndpoint: 'https://proxy.example' }, expiresAt: new Date(now + 60_000).toISOString() };
function deps(over: Partial<DockerCredentialDeps> = {}) {
  const out: string[] = [], errors: string[] = [], calls: unknown[] = [];
  const d: DockerCredentialDeps = { input: async () => 'proxy.example\n', routes: () => [{ name: 'team-images', host: 'ghcr.io', proxy: 'https://proxy.example' }],
    argv: async () => ['docker', 'pull', 'proxy.example/ghcr.io/acme/image:v1'], nonce: () => 'fixture-nonce', now: () => now,
    fetch: async (request) => { calls.push(request); return credential; }, out: (text) => { out.push(text); }, err: (text) => { errors.push(text); }, ...over };
  return { d, out, errors, calls };
}
describe('Docker lease credential helper', () => {
  it('returns the documented Username/Secret shape for the exact proxy and parent command', async () => {
    const t = deps();
    expect(await dockerCredentialMain(['get'], t.d)).toBe(0);
    expect(JSON.parse(t.out.join(''))).toEqual({ Username: 'swayantra', Secret: secret });
    expect(t.calls).toEqual([{ op: 'fetch', source: 'team-images', argv: ['docker', 'pull', 'proxy.example/ghcr.io/acme/image:v1'], nonce: 'fixture-nonce' }]);
  });
  it('refuses a foreign host, non-proxy image, missing/ambiguous routes and returned credentials without leaking', async () => {
    for (const over of [
      { input: async () => 'https://evil.example' }, { input: async () => 'http://proxy.example' },
      { argv: async () => ['docker', 'pull', 'ghcr.io/acme/image:v1'] }, { routes: () => [] },
      { routes: () => [0, 1].map(() => ({ name: 'team-images', host: 'ghcr.io', proxy: 'https://proxy.example' })) },
      { fetch: async () => ({ ...credential, delivery: 'returned' as const }) },
      { fetch: async () => ({ ...credential, secret: 'provider-secret-never-for-client' }) },
      { fetch: async () => ({ ...credential, scope: { proxyEndpoint: 'https://evil.example' } }) },
      { fetch: async () => ({ ...credential, expiresAt: 'not-a-date' }) },
    ]) {
      const t = deps(over);
      expect(await dockerCredentialMain(['get'], t.d)).toBe(1);
      expect(t.out).toEqual([]); expect(t.errors.join()).not.toContain(secret);
    }
  });
  it('does not persist store/erase inputs or fetch credentials for those operations', async () => {
    const t = deps({ input: async () => JSON.stringify({ Secret: 'not-persisted' }) });
    expect(await dockerCredentialMain(['store'], t.d)).toBe(0);
    expect(await dockerCredentialMain(['erase'], t.d)).toBe(0);
    expect(t.calls).toEqual([]); expect(t.out).toEqual([]);
  });
});

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
describe('Docker config writer and alias ownership', () => {
  const source: CredentialClientSource = { name: 'team-images', provider: 'ghcr', delivery: 'proxied', proxyEndpoint: 'https://proxy.example',
    targets: { hosts: ['ghcr.io'], repoOwner: null, awsProfile: null, awsRegion: null, kubeContexts: [], server: null, caPem: null, namespace: null } };
  function machine() {
    const home = mkdtempSync(join(tmpdir(), 'docker-helper-')); roots.push(home);
    const binary = join(home, 'bin/governagents'); mkdirSync(dirname(binary)); writeFileSync(binary, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const file = join(home, '.docker/config.json'); mkdirSync(dirname(file)); writeFileSync(file, JSON.stringify({ credsStore: 'osxkeychain', credHelpers: { 'elsewhere.example': 'native' }, auths: { 'elsewhere.example': {} } }));
    const env = { mode: 'user' as const, paths: { home, env: {} }, platform: PLATFORM_TABLES.darwin, euid: process.getuid!() };
    return { home, binary, file, env };
  }
  it('installs a real hard-link alias, preserves foreign config, reinitializes and removes only owned entries', async () => {
    const m = machine();
    await writeDockerCredentialConfig(m.env, m.binary, [source]);
    const alias = join(dirname(m.binary), 'docker-credential-governagents');
    expect(statSync(alias).ino).toBe(statSync(m.binary).ino);
    expect(readDockerRoutes(m.home)).toEqual([{ name: source.name, host: 'ghcr.io', proxy: 'https://proxy.example' }]);
    const config = JSON.parse(readFileSync(m.file, 'utf8'));
    expect(config).toMatchObject({ credsStore: 'osxkeychain', credHelpers: { 'elsewhere.example': 'native', 'proxy.example': 'governagents' } });
    await writeDockerCredentialConfig(m.env, m.binary, [source]);
    const edited = JSON.parse(readFileSync(m.file, 'utf8')); edited.currentContext = 'keep-this'; writeFileSync(m.file, JSON.stringify(edited));
    await removeDockerCredentialConfig(m.env);
    expect(existsSync(alias)).toBe(false);
    expect(JSON.parse(readFileSync(m.file, 'utf8'))).toMatchObject({ currentContext: 'keep-this', credsStore: 'osxkeychain', credHelpers: { 'elsewhere.example': 'native' } });
    expect(existsSync(join(m.home, '.governagents/docker-credential.json'))).toBe(false);
  });
  it('takes over a helper written before the rename (docker-credential-swayantra, credHelpers "swayantra") and removes its alias', async () => {
    const m = machine();
    // What the earlier release wrote: the `swayantra` helper, its alias beside the binary and the ownership record.
    const legacyBinary = join(m.home, '.swayantra/bin/swayantra');
    mkdirSync(dirname(legacyBinary), { recursive: true });
    writeFileSync(legacyBinary, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const legacyAlias = join(dirname(legacyBinary), 'docker-credential-swayantra');
    linkSync(legacyBinary, legacyAlias);
    writeFileSync(m.file, JSON.stringify({ credHelpers: { 'elsewhere.example': 'native', 'proxy.example': 'swayantra' } }));
    const record = { routes: [{ name: source.name, host: 'ghcr.io', proxy: 'https://proxy.example' }], alias: legacyAlias, aliasHash: createHash('sha256').update(readFileSync(legacyAlias)).digest('hex') };
    writeFileSync(join(m.home, '.swayantra/docker-credential.json'), JSON.stringify(record), { mode: 0o600 });
    expect(readDockerRoutes(m.home)).toEqual(record.routes);
    // The same install under its new name (the state folder moved and linked): the new helper and alias replace the old.
    renameSync(join(m.home, '.swayantra'), join(m.home, '.governagents'));
    symlinkSync('.governagents', join(m.home, '.swayantra'));
    linkSync(join(m.home, '.governagents/bin/swayantra'), join(m.home, '.governagents/bin/governagents'));
    await writeDockerCredentialConfig(m.env, join(m.home, '.governagents/bin/governagents'), [source]);
    expect(JSON.parse(readFileSync(m.file, 'utf8')).credHelpers).toEqual({ 'elsewhere.example': 'native', 'proxy.example': 'governagents' });
    expect(existsSync(join(m.home, '.governagents/bin/docker-credential-governagents'))).toBe(true);
    expect(existsSync(legacyAlias)).toBe(false);
    await removeDockerCredentialConfig(m.env);
    expect(JSON.parse(readFileSync(m.file, 'utf8')).credHelpers).toEqual({ 'elsewhere.example': 'native' });
  });
  it('refuses foreign helpers or edited owned mappings without overwriting them', async () => {
    const m = machine();
    writeFileSync(m.file, JSON.stringify({ credHelpers: { 'proxy.example': 'other' } }));
    await expect(writeDockerCredentialConfig(m.env, m.binary, [source])).rejects.toThrow('unowned');
    writeFileSync(m.file, '{}');
    await writeDockerCredentialConfig(m.env, m.binary, [source]);
    writeFileSync(m.file, JSON.stringify({ credHelpers: { 'proxy.example': 'changed' } }));
    await expect(removeDockerCredentialConfig(m.env)).rejects.toThrow('edited');
    expect(JSON.parse(readFileSync(m.file, 'utf8')).credHelpers['proxy.example']).toBe('changed');
  });
});
