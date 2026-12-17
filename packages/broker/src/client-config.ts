import { X509Certificate } from 'node:crypto';

export interface CredentialClientSource {
  name: string;
  provider: string;
  delivery: string;
  targets: {
    hosts: string[];
    repoOwner: string | null;
    awsProfile: string | null;
    /** The source's region, written to a proxied profile (absent from servers before it: null). */
    awsRegion: string | null;
    kubeContexts: string[];
    server: string | null;
    caPem: string | null;
    namespace: string | null;
  };
  proxyEndpoint: string | null;
}
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const nullableText = (v: unknown): v is string | null => v === null || typeof v === 'string';
const texts = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

/** A public CA field must contain certificates only, never an adjacent private key or bearer. */
export function publicCaBundle(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length > 1024 * 1024) throw new Error('invalid public Kubernetes CA bundle');
  const certificates = value.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
  if (!certificates?.length || value.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, '').trim()) throw new Error('invalid public Kubernetes CA bundle');
  try { return certificates.map((certificate) => new X509Certificate(certificate).toString().trim()).join('\n') + '\n'; }
  catch { throw new Error('invalid public Kubernetes CA certificate'); }
}

export function parseCredentialClientConfig(value: unknown): CredentialClientSource[] {
  if (!object(value) || !Array.isArray(value.sources) || value.sources.length > 10_000) throw new Error('invalid broker client configuration');
  const names = new Set<string>();
  return value.sources.map((source) => {
    if (!object(source) || typeof source.name !== 'string' || !source.name || source.name.length > 128
      || names.has(source.name) || typeof source.provider !== 'string' || typeof source.delivery !== 'string'
      || !nullableText(source.proxyEndpoint) || !object(source.targets)) throw new Error('invalid broker source metadata');
    names.add(source.name);
    const t = source.targets;
    if (!texts(t.hosts) || !texts(t.kubeContexts) || !nullableText(t.repoOwner) || !nullableText(t.awsProfile)
      || !nullableText(t.server) || !nullableText(t.caPem) || !nullableText(t.namespace)
      || t.awsRegion !== undefined && (!nullableText(t.awsRegion) || typeof t.awsRegion === 'string' && !/^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/.test(t.awsRegion))) throw new Error('invalid broker source targets');
    return { name: source.name, provider: source.provider, delivery: source.delivery, proxyEndpoint: source.proxyEndpoint,
      targets: { hosts: t.hosts, repoOwner: t.repoOwner, awsProfile: t.awsProfile, awsRegion: (t.awsRegion as string | null | undefined) ?? null, kubeContexts: t.kubeContexts,
        server: t.server, caPem: publicCaBundle(t.caPem), namespace: t.namespace } };
  });
}
