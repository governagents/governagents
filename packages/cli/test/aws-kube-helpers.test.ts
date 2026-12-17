import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { rootCertificates } from 'node:tls';
import { parse } from 'yaml';
import { parseCredentialClientConfig, publicCaBundle } from '@governagents/broker';
import { awsCredentialsMain } from '../src/helpers/aws-credential-process';
import { kubeCredentialsMain } from '../src/helpers/kube-credential';
import type { NativeCredentialDeps } from '../src/helpers/native-credential';
import { NO_LEASE, type DaemonCredential } from '../src/daemon/protocol';
import { PLATFORM_TABLES } from '../src/platform';
import { removeNativeCredentialConfigs, syncNativeCredentialConfigs, writeNativeCredentialConfigs } from '../src/writers/native-credentials';
import fixture from './fixtures/broker-client-config.json';
import { defaultBrokerSideDoors } from '@governagents/broker';
import { mintProxyCredential } from '@governagents/agent-identity/token-family';

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
function root() {
  const dir = mkdtempSync(join(tmpdir(), 'native-helpers-')); roots.push(dir); return dir;
}
const envFor = (home: string) => ({ mode: 'user' as const, paths: { home, env: {} }, platform: PLATFORM_TABLES.darwin, euid: process.getuid!() });
const now = Date.now(), awsExpiry = new Date(now + 900_000).toISOString(), kubeExpiry = new Date(now + 600_000).toISOString();
const aws: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'aws-sts', expiresAt: awsExpiry, scope: {},
  secret: JSON.stringify({ accessKeyId: 'fixture-access-key', secretAccessKey: 'fixture-secret-key', sessionToken: 'fixture-session-token', expiration: awsExpiry }) };
const kube: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'kubernetes-token', expiresAt: kubeExpiry, scope: {}, secret: 'fixture-kubernetes-token' };
function deps(credential: DaemonCredential, over: Partial<NativeCredentialDeps> = {}) {
  const out: string[] = [], err: string[] = [], requests: unknown[] = [];
  const d: NativeCredentialDeps = { nonce: () => 'fixture-lease', argv: async () => ['aws', '--profile', 'swayantra-team-aws', 'sts', 'get-caller-identity'],
    fetch: async (r) => { requests.push(r); return credential; },
    now: () => now, out: (s) => { out.push(s); }, err: (s) => { err.push(s); }, ...over };
  return { d, out, err, requests };
}

describe('AWS/kubectl native credentials (7.3.2)', () => {
  it('prints AWS Version 1 with the stated 15-minute expiry unchanged', async () => {
    const t = deps(aws);
    expect(await awsCredentialsMain(['--source', 'team-aws'], t.d)).toBe(0);
    expect(JSON.parse(t.out.join(''))).toEqual({ Version: 1, AccessKeyId: 'fixture-access-key', SecretAccessKey: 'fixture-secret-key', SessionToken: 'fixture-session-token', Expiration: awsExpiry });
    expect(t.requests).toEqual([{ op: 'fetch', source: 'team-aws', nonce: 'fixture-lease', argv: ['aws', '--profile', 'swayantra-team-aws', 'sts', 'get-caller-identity'] }]);
    expect(t.err).toEqual([]);
  });
  it('prints a Kubernetes v1 ExecCredential with the stated 10-minute expiry unchanged', async () => {
    const t = deps(kube, { argv: async () => ['kubectl', '--context', 'production', 'get', 'pods'] });
    expect(await kubeCredentialsMain(['--source', 'team-kube'], t.d)).toBe(0);
    expect(JSON.parse(t.out.join(''))).toEqual({ kind: 'ExecCredential', apiVersion: 'client.authentication.k8s.io/v1', status: { token: kube.secret, expirationTimestamp: kubeExpiry } });
  });
  it('fails with the no-lease message, no stdout and a nonzero status; never guesses a provider expiry', async () => {
    for (const main of [awsCredentialsMain, kubeCredentialsMain]) {
      const t = deps(aws, { nonce: () => undefined, fetch: async () => { throw new Error(NO_LEASE); } });
      expect(await main(['--source', 'team'], t.d)).toBe(1);
      expect(t.out).toEqual([]); expect(t.err.join('')).toContain(NO_LEASE);
    }
    for (const expiresAt of [null, 'invalid', new Date(now - 1).toISOString()]) {
      const t = deps({ ...aws, expiresAt });
      expect(await awsCredentialsMain(['--source', 'team'], t.d)).toBe(1);
      expect(t.out).toEqual([]);
    }
    const malformed = deps({ ...aws, secret: 'private-provider-value-not-json' });
    expect(await awsCredentialsMain(['--source', 'team'], malformed.d)).toBe(1);
    expect(malformed.err.join('')).not.toContain('private-provider-value');
  });
  it('projects the recorded client reply to owned AWS profiles and kubeconfig exec users; preserves unrelated YAML comments, current context and settings', async () => {
    const home = root(), env = envFor(home), binary = join(home, 'bin with spaces/swayantra');
    mkdirSync(join(home, '.aws')); mkdirSync(join(home, '.kube'));
    const beforeAws = '[profile personal]\nregion = us-west-2\n';
    const beforeKube = '# keep this comment\napiVersion: v1\nkind: Config\ncurrent-context: personal\npreferences: {colors: true}\nusers:\n- name: personal\n  user: {token: fixture-personal-token}\nclusters: []\ncontexts:\n- name: production\n  context: {cluster: personal, user: personal, namespace: old}\n';
    writeFileSync(join(home, '.aws/config'), beforeAws);
    writeFileSync(join(home, '.kube/config'), beforeKube);
    const calls: string[] = [];
    await syncNativeCredentialConfigs(env, binary, ['claude-code', 'cursor'], { request: async (runtime, method, suffix) => {
      calls.push(`${runtime} ${method} ${suffix}`); return suffix === '/side-doors' ? { sideDoors: defaultBrokerSideDoors(), nonceMaxSeconds: 600 } : fixture;
    } });
    expect(calls).toEqual(['claude-code GET /side-doors', 'claude-code GET /client-config', 'cursor GET /side-doors', 'cursor GET /client-config']);
    const awsText = readFileSync(join(home, '.aws/config'), 'utf8'), kubeText = readFileSync(join(home, '.kube/config'), 'utf8');
    expect(awsText).toContain(`[profile swayantra-team-aws]\ncredential_process = "${binary}" aws-credentials --source "team-aws"`);
    expect(awsText).toStartWith(beforeAws); expect(kubeText).toContain('# keep this comment');
    const config = parse(kubeText);
    expect(config['current-context']).toBe('personal');
    expect(config.users.find((u: { name: string }) => u.name === 'swayantra-team-kube').user.exec).toEqual({
      apiVersion: 'client.authentication.k8s.io/v1', command: binary, args: ['kube-credentials', '--source', 'team-kube'], interactiveMode: 'Never',
    });
    expect(config.contexts.find((c: { name: string }) => c.name === 'production').context).toEqual({ cluster: 'swayantra-team-kube', user: 'swayantra-team-kube', namespace: 'agents' });
    await writeNativeCredentialConfigs(env, binary, parseCredentialClientConfig(fixture));
    expect(readFileSync(join(home, '.kube/config'), 'utf8')).toBe(kubeText);
    expect(readFileSync(join(home, '.aws/config'), 'utf8')).toBe(awsText);
    await removeNativeCredentialConfigs(env);
    expect(readFileSync(join(home, '.aws/config'), 'utf8')).toBe(beforeAws);
    expect(readFileSync(join(home, '.kube/config'), 'utf8')).toBe(beforeKube);
    expect(existsSync(join(home, '.governagents/native-credentials.json'))).toBe(false);
  });
  it('preserves later unrelated edits, refuses edited managed entries, and removes files it created when untouched', async () => {
    const home = root(), env = envFor(home), binary = join(home, 'bin/swayantra'), sources = parseCredentialClientConfig(fixture);
    await writeNativeCredentialConfigs(env, binary, sources);
    writeFileSync(join(home, '.kube/config'), readFileSync(join(home, '.kube/config'), 'utf8') + '\npreferences: {colors: true}\n');
    await removeNativeCredentialConfigs(env);
    expect(parse(readFileSync(join(home, '.kube/config'), 'utf8')).preferences).toEqual({ colors: true });
    await writeNativeCredentialConfigs(env, binary, sources);
    writeFileSync(join(home, '.kube/config'), readFileSync(join(home, '.kube/config'), 'utf8').replace('interactiveMode: Never', 'interactiveMode: Always'));
    await expect(removeNativeCredentialConfigs(env)).rejects.toThrow('edited');
    const clean = root();
    await writeNativeCredentialConfigs(envFor(clean), binary, sources);
    await removeNativeCredentialConfigs(envFor(clean));
    expect(existsSync(join(clean, '.kube/config'))).toBe(false);
  });
  it('refuses unowned profile/user collisions, duplicate YAML keys, and unsafe CA metadata before writing AWS settings', async () => {
    const home = root(), env = envFor(home), binary = join(home, 'bin/swayantra'), sources = parseCredentialClientConfig(fixture);
    mkdirSync(join(home, '.aws')); mkdirSync(join(home, '.kube'));
    writeFileSync(join(home, '.aws/config'), '[profile swayantra-team-aws]\nregion = personal\n');
    await expect(writeNativeCredentialConfigs(env, binary, sources)).rejects.toThrow('not owned');
    writeFileSync(join(home, '.aws/config'), '# original\n');
    writeFileSync(join(home, '.kube/config'), 'apiVersion: v1\nusers: []\nusers: []\n');
    await expect(writeNativeCredentialConfigs(env, binary, sources)).rejects.toThrow('unambiguous');
    expect(readFileSync(join(home, '.aws/config'), 'utf8')).toBe('# original\n');
    const ca = publicCaBundle(rootCertificates[0])!;
    expect(ca).toContain('BEGIN CERTIFICATE');
    expect(() => publicCaBundle(ca + '\n' + ['-----BEGIN', 'PRIVATE KEY-----\nfixture-private\n-----END PRIVATE KEY-----'].join(' '))).toThrow('invalid public');
  });
  it('uses CA data only for cluster trust, never puts a credential or a secret-bearing config object in the client fixture', async () => {
    const home = root(), sources = parseCredentialClientConfig(fixture);
    sources[1]!.targets.caPem = publicCaBundle(rootCertificates[0]);
    await writeNativeCredentialConfigs(envFor(home), join(home, 'bin/swayantra'), sources);
    const config = parse(readFileSync(join(home, '.kube/config'), 'utf8'));
    expect(Buffer.from(config.clusters[0].cluster['certificate-authority-data'], 'base64').toString()).toBe(sources[1]!.targets.caPem);
    expect(JSON.stringify(config)).not.toContain('fixture-session-token');
    expect(JSON.stringify(config)).not.toContain('fixture-kubernetes-token');
  });
  it('A proxied source sends only its lease-bound proxy credential to the proxy, and a cluster never receives one', async () => {
    const proxyKube: DaemonCredential = { ...kube, delivery: 'proxied', secret: mintProxyCredential(crypto.randomUUID(), crypto.randomUUID()) };
    const ok = deps(proxyKube);
    expect(await kubeCredentialsMain(['--source', 'team-kube', '--proxy', 'https://proxy.example.test'], ok.d)).toBe(0);
    expect(JSON.parse(ok.out.join('')).status.token).toBe(proxyKube.secret);
    const toCluster = deps(proxyKube);
    expect(await kubeCredentialsMain(['--source', 'team-kube'], toCluster.d)).toBe(1);
    expect(toCluster.out).toEqual([]); expect(toCluster.err.join('')).toContain('source is proxied');
    const toProxy = deps(kube);
    expect(await kubeCredentialsMain(['--source', 'team-kube', '--proxy', 'https://proxy.example.test'], toProxy.d)).toBe(1);
    expect(toProxy.out).toEqual([]); expect(toProxy.err.join('')).toContain('not proxied');
    for (const bad of ['http://proxy.example.test', 'https://proxy.example.test/x', 'https://u:p@proxy.example.test', 'nope']) {
      const t = deps(proxyKube);
      expect(await kubeCredentialsMain(['--source', 'team-kube', '--proxy', bad], t.d)).toBe(2);
      expect(t.requests).toEqual([]);
    }
    const aws2 = deps(aws);
    expect(await awsCredentialsMain(['--source', 'team', '--proxy', 'https://proxy.example.test'], aws2.d)).toBe(1);
    expect(aws2.out).toEqual([]); expect(aws2.err.join('')).toContain('not proxied');
  });
  it('A proxied AWS source prints the lease dummy keys only for the proxy, and never a session token', async () => {
    const lease = crypto.randomUUID(), tenant = crypto.randomUUID();
    const proxyAws: DaemonCredential = { ...aws, leaseId: lease, delivery: 'proxied', secret: mintProxyCredential(tenant, lease) };
    const ok = deps(proxyAws);
    expect(await awsCredentialsMain(['--source', 'team-aws', '--proxy', 'https://proxy.example.test'], ok.d)).toBe(0);
    const printed = JSON.parse(ok.out.join(''));
    expect(Object.keys(printed).sort()).toEqual(['AccessKeyId', 'Expiration', 'SecretAccessKey', 'Version']);
    expect(printed).toMatchObject({ Version: 1, SecretAccessKey: proxyAws.secret, Expiration: awsExpiry });
    expect(printed.AccessKeyId).toBe(`SWYP${tenant.replace(/-/g, '')}${lease.replace(/-/g, '')}`.toUpperCase());
    const toAws = deps(proxyAws);
    expect(await awsCredentialsMain(['--source', 'team-aws'], toAws.d)).toBe(1);
    expect(toAws.out).toEqual([]); expect(toAws.err.join('')).toContain('source is proxied');
    // A returned-delivery label on a proxy-shaped secret is still refused for a real AWS endpoint.
    const mislabeled = deps({ ...proxyAws, delivery: 'returned' });
    expect(await awsCredentialsMain(['--source', 'team-aws'], mislabeled.d)).toBe(1);
    expect(mislabeled.out).toEqual([]);
  });
  it('A proxied AWS profile points endpoint_url at the proxy path for that source, with its region', async () => {
    const home = root(), sources = parseCredentialClientConfig(fixture);
    const a = sources.find((s) => s.provider === 'aws-sts')!;
    a.delivery = 'proxied'; a.proxyEndpoint = 'https://proxy.example.test'; a.targets.awsRegion = 'eu-west-1';
    await writeNativeCredentialConfigs(envFor(home), join(home, 'bin/swayantra'), sources);
    const text = readFileSync(join(home, '.aws/config'), 'utf8');
    expect(text).toContain(`[profile swayantra-${a.name}]\ncredential_process = "${join(home, 'bin/swayantra')}" aws-credentials --source "${a.name}" --proxy "https://proxy.example.test"\n`
      + `endpoint_url = https://proxy.example.test/aws/${encodeURIComponent(a.name)}\nregion = eu-west-1\ns3 =\n    addressing_style = path\n`);
    expect(text).not.toContain('aws_access_key_id');
    for (const [endpoint, region] of [[null, 'eu-west-1'], ['https://proxy.example.test/path', 'eu-west-1'], ['http://proxy.example.test', 'eu-west-1'], ['https://proxy.example.test', 'eu-west-1\nregion = x']] as const) {
      const h = root(); a.proxyEndpoint = endpoint; a.targets.awsRegion = region;
      await expect(writeNativeCredentialConfigs(envFor(h), join(h, 'bin/swayantra'), sources)).rejects.toThrow();
    }
  });
  it('A proxied Kubernetes source points kubeconfig at the proxy path for that source, with no cluster CA', async () => {
    const home = root(), sources = parseCredentialClientConfig(fixture);
    const k = sources.find((s) => s.provider === 'kubernetes-token')!;
    k.delivery = 'proxied'; k.proxyEndpoint = 'https://proxy.example.test';
    k.targets.caPem = publicCaBundle(rootCertificates[0]);
    await writeNativeCredentialConfigs(envFor(home), join(home, 'bin/swayantra'), sources);
    const config = parse(readFileSync(join(home, '.kube/config'), 'utf8'));
    const cluster = config.clusters.find((c: { name: string }) => c.name === `swayantra-${k.name}`).cluster;
    expect(cluster).toEqual({ server: `https://proxy.example.test/kubernetes/${encodeURIComponent(k.name)}` });
    expect(config.users.find((u: { name: string }) => u.name === `swayantra-${k.name}`).user.exec.args)
      .toEqual(['kube-credentials', '--source', k.name, '--proxy', 'https://proxy.example.test']);
    for (const endpoint of [null, 'https://proxy.example.test/path', 'http://proxy.example.test']) {
      const h = root(); k.proxyEndpoint = endpoint;
      await expect(writeNativeCredentialConfigs(envFor(h), join(h, 'bin/swayantra'), sources)).rejects.toThrow('proxy endpoint');
    }
  });
  it('An EKS source is written only as a proxied kubeconfig user, and kube-credentials accepts only its proxy credential', async () => {
    const home = root(), sources = parseCredentialClientConfig(fixture);
    const base = sources.find((s) => s.provider === 'kubernetes-token')!;
    const eks = { ...base, name: 'team-eks', provider: 'eks', delivery: 'proxied' as const, proxyEndpoint: 'https://proxy.example.test', targets: { ...base.targets, caPem: null } };
    const returned = { ...eks, name: 'returned-eks', delivery: 'returned' as const };
    await writeNativeCredentialConfigs(envFor(home), join(home, 'bin/swayantra'), [eks, returned]);
    const config = parse(readFileSync(join(home, '.kube/config'), 'utf8'));
    expect(config.clusters.map((c: { name: string }) => c.name)).toEqual(['swayantra-team-eks']);
    expect(config.clusters[0].cluster).toEqual({ server: 'https://proxy.example.test/kubernetes/team-eks' });
    expect(config.users[0].user.exec.args).toEqual(['kube-credentials', '--source', 'team-eks', '--proxy', 'https://proxy.example.test']);
    const proxyEks: DaemonCredential = { ...kube, provider: 'eks', delivery: 'proxied', secret: mintProxyCredential(crypto.randomUUID(), crypto.randomUUID()) };
    const ok = deps(proxyEks);
    expect(await kubeCredentialsMain(['--source', 'team-eks', '--proxy', 'https://proxy.example.test'], ok.d)).toBe(0);
    expect(JSON.parse(ok.out.join('')).status.token).toBe(proxyEks.secret);
    const toCluster = deps(proxyEks);
    expect(await kubeCredentialsMain(['--source', 'team-eks'], toCluster.d)).toBe(1);
    expect(toCluster.out).toEqual([]);
    const wrong = deps({ ...kube, provider: 'aws-sts' });
    expect(await kubeCredentialsMain(['--source', 'team-eks'], wrong.d)).toBe(1);
    expect(wrong.out).toEqual([]);
  });
});
