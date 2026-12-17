import { describe, expect, it } from 'bun:test';
import { generateAgentKeypair, mintSwyToken, verifySignedRequest } from '@governagents/agent-identity';
import { httpMain, HTTP_NO_LEASE, type HttpMainDeps } from '../src/helpers/http';
import type { HookConfig } from '../src/hook/config';

const kp = generateAgentKeypair();
const config: HookConfig = { source: 'user', path: '/fake/config', origin: 'https://control.example.com', tenant: 'acme', agentId: 'agent-http', keyPath: '/fake/key', pinnedHost: 'control.example.com', bundlePublicKeys: [], caFile: null, osUser: 'dev' };
const url = 'https://backboard.railway.com/graphql/v2';

function fixture() {
  const nonce = mintSwyToken('lease');
  const out: Uint8Array[] = [], err: string[] = [];
  const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
  const deps: HttpMainDeps = {
    nonce: () => nonce,
    loadConfig: () => ({ ok: true, config }),
    readKey: () => ({ ok: true, pem: kp.privateKeyPem }),
    readBody: async () => Buffer.from('{"query":"{ projectToken { projectId } }"}'),
    stdout: (body) => { out.push(body); },
    stderr: (message) => { err.push(message); },
    fetch: async (target, init) => {
      const body = String(init.body);
      const verified = verifySignedRequest({ method: 'POST', path: '/t/acme/egress', body,       header: (name: string) => new Headers(init.headers).get(name), publicKey: kp.publicKey });
      expect(verified.ok).toBe(true);
      calls.push({ url: target, body: JSON.parse(body) });
      expect(init.redirect).toBe('manual');
      expect(init.tls?.rejectUnauthorized).toBe(true);
      return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ response: { status: 200, body: 'response bytes', bodyEncoding: 'utf8', truncated: false } }) };
    },
  };
  return { deps, nonce, out, err, calls };
}

describe('governagents http (7.3.4)', () => {
  it('signs only the control-plane POST, carries the lease and exact argv, and writes just the body', async () => {
    const f = fixture();
    const argv = ['POST', url, '-H', 'Content-Type: application/json', '--data', '@request.json'];
    expect(await httpMain(argv, f.deps)).toBe(0);
    expect(f.calls).toHaveLength(1);
    expect(f.calls[0]!.url).toBe('https://control.example.com/t/acme/egress');
    expect(f.calls[0]!.body).toMatchObject({ leaseNonce: f.nonce, leaseArgv: ['swayantra', 'http', ...argv], headers: { 'content-type': 'application/json' }, bodyEncoding: 'base64' });
    expect(Buffer.from(f.calls[0]!.body.body as string, 'base64').toString()).toContain('projectToken');
    expect(Buffer.concat(f.out).toString()).toBe('response bytes');
    expect(f.err).toEqual([]);
  });

  it('refuses missing or invalid leases before reading config, input or making a request', async () => {
    const f = fixture();
    for (const nonce of [undefined, 'not-a-lease', mintSwyToken('api')]) {
      expect(await httpMain(['POST', url], { ...f.deps, nonce: () => nonce, loadConfig: () => { throw new Error('should not read'); } })).toBe(1);
    }
    expect(f.err).toEqual([HTTP_NO_LEASE, HTTP_NO_LEASE, HTTP_NO_LEASE]);
    expect(f.calls).toEqual([]);
    expect(f.out).toEqual([]);
  });

  it('reads stdin and forwards arbitrary response bytes, without a provider credential', async () => {
    const f = fixture();
    const bytes = Buffer.from([0, 255, 12, 42]);
    f.deps.readBody = async (input) => { expect(input).toBe('-'); return bytes; };
    f.deps.fetch = async (_url, init) => {
      expect(JSON.parse(String(init.body)).body).toBe(bytes.toString('base64'));
      return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ response: { status: 200, body: bytes.toString('base64'), bodyEncoding: 'base64' } }) };
    };
    expect(await httpMain(['POST', url, '--data', '-'], f.deps)).toBe(0);
    expect(Buffer.concat(f.out)).toEqual(bytes);
    expect(await httpMain(['POST', url, '-H', 'Project-Access-Token: do-not-send'], f.deps)).toBe(2);
    expect(f.err.at(-1)).toContain('control plane injects');
  });

  it('reports gates, HTTP errors, malformed replies and input failures without retrying or printing the lease', async () => {
    for (const status of [202, 400, 403, 409, 502]) {
      const f = fixture();
      let calls = 0;
      f.deps.fetch = async () => { calls++; return { status, headers: new Headers(), text: async () => JSON.stringify({ message: `refused ${f.nonce}` }) }; };
      expect(await httpMain(['POST', url], f.deps)).toBe(1);
      expect(calls).toBe(1);
      expect(f.out).toEqual([]);
      expect(f.err.join('')).not.toContain(f.nonce);
    }
    const f = fixture();
    f.deps.readBody = async () => { throw new Error('file unavailable'); };
    expect(await httpMain(['POST', url, '--data', '@missing'], f.deps)).toBe(1);
    expect(f.calls).toEqual([]);
    expect(f.err.at(-1)).toContain('file unavailable');
  });
});
