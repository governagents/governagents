import { describe, expect, it } from 'bun:test';
import { rootCertificates } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { parseCredentialClientConfig, publicCaBundle } from '../src/client-config';

const source = { name: 'cluster', provider: 'kubernetes-token', delivery: 'returned', proxyEndpoint: null,
  targets: { hosts: ['cluster.example'], repoOwner: null, awsProfile: null, kubeContexts: ['production'],
    server: 'https://cluster.example', caPem: null, namespace: 'agents' } };

describe('public credential client metadata', () => {
  it('accepts public certificates and normalizes a multi-certificate bundle', () => {
    const cert = rootCertificates[0]!.trim();
    const canonical = new X509Certificate(cert).toString().trim();
    expect(publicCaBundle(`\n${cert}\n\n${cert}\n`)).toBe(`${canonical}\n${canonical}\n`);
    expect(publicCaBundle(undefined)).toBeNull();
  });
  it('refuses adjacent secret data, private keys, malformed certificates and oversized fields', () => {
    for (const bad of [42, 'bearer fixture-token', '-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----',
      rootCertificates[0] + '\nfixture-bearer', rootCertificates[0] + '\n' + ['-----BEGIN', 'PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----'].join(' '), 'x'.repeat(1024 * 1024 + 1)]) {
      expect(() => publicCaBundle(bad)).toThrow('invalid public Kubernetes');
    }
  });
  it('Carries an AWS source region for the proxied profile, or null when the server sends none', () => {
    const aws = { ...source, name: 'team-aws', provider: 'aws-sts', delivery: 'proxied', proxyEndpoint: 'https://proxy.example',
      targets: { ...source.targets, hosts: [], kubeContexts: [], server: null, namespace: null, awsProfile: 'swayantra-team-aws', awsRegion: 'eu-west-1' } };
    expect(parseCredentialClientConfig({ sources: [aws] })[0]!.targets.awsRegion).toBe('eu-west-1');
    expect(parseCredentialClientConfig({ sources: [{ ...aws, targets: { ...aws.targets, awsRegion: null } }] })[0]!.targets.awsRegion).toBeNull();
  });
  it('projects whitelisted fields only and refuses duplicate sources or malformed replies', () => {
    expect(parseCredentialClientConfig({ sources: [{ ...source, config: { token: 'fixture' }, targets: { ...source.targets, bearer: 'fixture' } }] }))
      .toEqual([{ ...source, targets: { ...source.targets, awsRegion: null } }]);
    for (const bad of [null, { sources: {} }, { sources: [source, source] }, { sources: [{ ...source, targets: {} }] },
      { sources: [{ ...source, targets: { ...source.targets, awsRegion: 'eu-west-1\nendpoint_url = https://evil.example' } }] },
      { sources: [{ ...source, targets: { ...source.targets, awsRegion: 42 } }] }]) {
      expect(() => parseCredentialClientConfig(bad)).toThrow('invalid broker');
    }
  });
});
