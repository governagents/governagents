import { describe, expect, it } from 'bun:test';
import {
  HEADER_AGENT,
  HEADER_SIGNATURE,
  generateAgentKeypair,
  generateEnrollmentToken,
  hashEnrollmentToken,
  hashesEqual,
  isAcceptedEnrollmentToken,
  keyFingerprint,
  signedFetch,
  signedHeaders,
  signedPathCandidates,
  spiffeId,
  verifySignedRequest,
} from '../src/index';

const lookup = (h: Record<string, string>) => (name: string) => h[name.toLowerCase()];

describe('agent-identity — keys', () => {
  it('generates an Ed25519 keypair with a 32-byte public key and a stable fingerprint', () => {
    const kp = generateAgentKeypair();
    expect(Buffer.from(kp.publicKey, 'base64url').length).toBe(32);
    expect(kp.privateKeyPem).toContain('BEGIN PRIVATE KEY');
    expect(keyFingerprint(kp.publicKey)).toMatch(/^ed25519:[0-9a-f]{16}$/);
    expect(keyFingerprint(kp.publicKey)).toBe(keyFingerprint(kp.publicKey));
  });
});

describe('agent-identity — signed requests', () => {
  const kp = generateAgentKeypair();
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'github__create_issue' } });
  const base = { agentId: 'agt_123', method: 'POST', path: '/t/acme/mcp/github', body };

  it('verifies a request signed with the matching private key', () => {
    const headers = signedHeaders({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: 1_000_000 });
    const res = verifySignedRequest({ ...base, header: lookup(headers), publicKey: kp.publicKey, nowMs: 1_000_500 });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.agentId).toBe('agt_123');
      expect(res.nonce.length).toBeGreaterThan(10);
      expect(res.signature.startsWith('sy1:')).toBe(true);
    }
  });

  it('rejects a tampered body, path, or method', () => {
    const headers = signedHeaders({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: 1_000_000 });
    for (const mutation of [{ body: body.replace('create_issue', 'delete_repo') }, { path: '/t/other/mcp/github' }, { method: 'DELETE' }]) {
      const res = verifySignedRequest({ ...base, ...mutation, header: lookup(headers), publicKey: kp.publicKey, nowMs: 1_000_000 });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reason).toBe('signature-mismatch');
    }
  });

  it('rejects a signature from a different key', () => {
    const other = generateAgentKeypair();
    const headers = signedHeaders({ ...base, privateKeyPem: other.privateKeyPem, nowMs: 1_000_000 });
    const res = verifySignedRequest({ ...base, header: lookup(headers), publicKey: kp.publicKey, nowMs: 1_000_000 });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe('signature-mismatch');
  });

  it('rejects stale timestamps and malformed headers', () => {
    const headers = signedHeaders({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: 1_000_000 });
    const stale = verifySignedRequest({ ...base, header: lookup(headers), publicKey: kp.publicKey, nowMs: 1_000_000 + 10 * 60_000 });
    expect(stale.ok).toBe(false);
    if (!stale.ok) expect(stale.reason).toBe('stale-timestamp');

    const missing = verifySignedRequest({ ...base, header: lookup({ [HEADER_AGENT]: 'agt_123' }), publicKey: kp.publicKey });
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.reason).toBe('missing-headers');

    const bad = verifySignedRequest({ ...base, header: lookup({ ...headers, [HEADER_SIGNATURE]: 'nope' }), publicKey: kp.publicKey, nowMs: 1_000_000 });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.reason).toBe('bad-signature-format');

    const badKey = verifySignedRequest({ ...base, header: lookup(headers), publicKey: 'not-a-key', nowMs: 1_000_000 });
    expect(badKey.ok).toBe(false);
    if (!badKey.ok) expect(badKey.reason).toBe('bad-public-key');
  });

  it('two signatures of the same request differ by nonce but both verify', () => {
    const a = signedHeaders({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: 1_000_000 });
    const b = signedHeaders({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: 1_000_000 });
    expect(a[HEADER_SIGNATURE]).not.toBe(b[HEADER_SIGNATURE]);
    expect(verifySignedRequest({ ...base, header: lookup(a), publicKey: kp.publicKey, nowMs: 1_000_000 }).ok).toBe(true);
    expect(verifySignedRequest({ ...base, header: lookup(b), publicKey: kp.publicKey, nowMs: 1_000_000 }).ok).toBe(true);
  });
});

describe('agent-identity — enrollment + spiffe', () => {
  it('enrollment tokens are prefixed, only their hash is comparable, comparison is constant-time', () => {
    const t = generateEnrollmentToken();
    
    expect(t.token.startsWith('swye_')).toBe(true);
    expect(isAcceptedEnrollmentToken(t.token)).toBe(true);
    expect(isAcceptedEnrollmentToken('syet_minted-before-the-family')).toBe(true);
    expect(isAcceptedEnrollmentToken(t.token.slice(0, -1) + (t.token.endsWith('A') ? 'B' : 'A'))).toBe(false);
    expect(isAcceptedEnrollmentToken('swya_' + t.token.slice(5))).toBe(false);
    expect(t.tokenHash).toBe(hashEnrollmentToken(t.token));
    expect(hashesEqual(t.tokenHash, hashEnrollmentToken(t.token))).toBe(true);
    expect(hashesEqual(t.tokenHash, hashEnrollmentToken(t.token + 'x'))).toBe(false);
  });
  it('spiffe id uses the tenant slug as trust domain', () => {
    expect(spiffeId('acme', 'agt_1')).toBe('spiffe://acme/agent/agt_1');
  });
});

/**
 * RC1 (matrix group C): a signed request whose path carries a percent-escape. The client signs the URL's path as it
 * is sent (escapes kept); the router decodes it. Verifying only the decoded path refused every such request (401).
 */
describe('agent-identity — signed paths with percent-escapes', () => {
  const kp = generateAgentKeypair();
  const send = async (url: string) => {
    let sent: { url: string; headers: Headers } | null = null;
    const f = signedFetch({ agentId: 'agt_123', privateKeyPem: kp.privateKeyPem, fetchImpl: async (u, init) => { sent = { url: String(u), headers: new Headers(init?.headers) }; return new Response('ok'); } });
    await f(url);
    return sent!;
  };
  const verifies = (path: string, headers: Headers) => verifySignedRequest({ method: 'GET', path, body: '', header: (n) => headers.get(n) ?? undefined, publicKey: kp.publicKey }).ok;

  it('verifies against the raw path signedFetch signed, which the decoded path alone never matched', async () => {
    // The matrix's registry samples (`/npm/%20`); Hono's c.req.path decodes the escape as decodeURI does.
    const sent = await send('https://swayantra.test/t/acme/registry/npm/%20');
    const routerPath = decodeURI(new URL(sent.url).pathname);
    expect(routerPath).toBe('/t/acme/registry/npm/ ');
    expect(verifies(routerPath, sent.headers)).toBe(false);
    const paths = signedPathCandidates(sent.url, routerPath);
    expect(paths).toEqual(['/t/acme/registry/npm/%20', '/t/acme/registry/npm/ ']);
    expect(paths.some((p) => verifies(p, sent.headers))).toBe(true);
  });

  it('keeps one candidate when nothing is escaped, still accepts a client that signed the decoded path, and survives a bad URL', async () => {
    const plain = await send('https://swayantra.test/t/acme/registry/pypi/simple/requests/');
    expect(signedPathCandidates(plain.url, '/t/acme/registry/pypi/simple/requests/')).toEqual(['/t/acme/registry/pypi/simple/requests/']);
    const decodedSigner = signedHeaders({ agentId: 'agt_123', method: 'GET', path: '/t/acme/registry/npm/ ', body: '', privateKeyPem: kp.privateKeyPem });
    const headers = new Headers(decodedSigner);
    expect(signedPathCandidates('https://swayantra.test/t/acme/registry/npm/%20', '/t/acme/registry/npm/ ').some((p) => verifies(p, headers))).toBe(true);
    expect(signedPathCandidates('not a url', '/x')).toEqual(['/x']);
  });
});
