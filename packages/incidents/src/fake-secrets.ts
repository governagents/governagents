/**
 * Fake secrets for incident steps.
 *
 * Some incidents are stopped by the secret in the call itself
 * (`secrets.in-command`), so the replayed call must carry a value
 * the 2.4 detectors find. No such value is ever written literally into this
 * package: the data files hold a `{{fake-secret:<name>}}` placeholder, and the
 * value is stored here as base64 chunks of six bytes, the encoding the policy
 * corpus uses (`packages/policy/test/helpers/catalog-corpus.ts`), so neither
 * gitleaks nor push protection sees a token-shaped string. `INCIDENTS`
 * (`./index.ts`) holds the expanded calls and payloads.
 *
 * Every value here was made up for this library and was never a credential
 * anywhere. Decoding uses `atob` and `TextDecoder`, which Bun, Node and
 * browsers all provide, so the library stays loadable in the browser.
 */

const CHUNKS = {
  /**
   * A Railway account token, the kind Railway's report of the incident describes (the report links the affected party's
   * post as the original account; that post is not cited until someone has read it): an API token with
   * account-wide access, which the public API takes as `Authorization: Bearer <token>` (docs.railway.com/guides/public-api;
   * a project token would go in `Project-Access-Token`). A random UUID, shaped like the tokens 2.4's
   * `secret.railway-token` rule describes; in a bearer header the `secret.bearer` detector finds it. Fake (replaced the project token the record used before).
   */
  'railway-account-token': ['YzZkM2E5', 'OWUtNTRk', 'Zi00MTgz', 'LWJiYTkt', 'NzFkYmZm', 'YWQ2MDg0'],
} as const satisfies Readonly<Record<string, readonly string[]>>;

export type FakeSecretName = keyof typeof CHUNKS;
export const FAKE_SECRET_NAMES: readonly FakeSecretName[] = Object.freeze(Object.keys(CHUNKS) as FakeSecretName[]);

/** `{{fake-secret:<name>}}`. */
export const FAKE_SECRET_PLACEHOLDER = /\{\{fake-secret:([a-z0-9-]+)\}\}/g;

export function isFakeSecretName(v: unknown): v is FakeSecretName {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(CHUNKS, v);
}

function decodeChunk(chunk: string): Uint8Array {
  const bin = atob(chunk);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/** The decoded value of one fake secret. */
export function fakeSecret(name: FakeSecretName): string {
  const parts = CHUNKS[name].map(decodeChunk);
  const bytes = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    bytes.set(p, at);
    at += p.length;
  }
  return new TextDecoder().decode(bytes);
}

/** The placeholder names a value holds, known or not (an unknown name is a validation problem, never expanded). */
export function fakeSecretRefs(value: unknown): string[] {
  const names = new Set<string>();
  const walk = (v: unknown): void => {
    if (typeof v === 'string') for (const m of v.matchAll(FAKE_SECRET_PLACEHOLDER)) names.add(m[1]!);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === 'object') Object.values(v).forEach(walk);
  };
  walk(value);
  return [...names].sort();
}

/**
 * A deep copy of `value` with every known placeholder replaced by its fake
 * secret. An unknown name is left as written, so `validateIncident` reports
 * it. Object keys are copied unchanged.
 */
export function expandFakeSecrets<T>(value: T): T {
  const expand = (v: unknown): unknown => {
    if (typeof v === 'string') return v.replace(FAKE_SECRET_PLACEHOLDER, (all, name: string) => (isFakeSecretName(name) ? fakeSecret(name) : all));
    if (Array.isArray(v)) return v.map(expand);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, expand(x)]));
    return v;
  };
  return expand(value) as T;
}
