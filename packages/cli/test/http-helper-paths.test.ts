import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateAgentKeypair, mintSwyToken } from '@governagents/agent-identity';
import { httpMain, HTTP_NO_LEASE, type HttpMainDeps } from '../src/helpers/http';
import type { HookConfig } from '../src/hook/config';

// `governagents http` (7.3.4): the refusals and the edges http-helper.test.ts does not reach (bad arguments, a private
// CA file, an upstream error status, a failed exchange, and the real dependencies with no lease). Pure.

const kp = generateAgentKeypair();
const base: HookConfig = { source: 'user', path: '/fake/config', origin: 'https://control.example.com', tenant: 'acme', agentId: 'agent-http', keyPath: '/fake/key', pinnedHost: 'control.example.com', bundlePublicKeys: [], caFile: null, osUser: 'dev' };
const url = 'https://api.example.com/v1/items';
const roots: string[] = [];
afterEach(() => { for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });

function fixture(config: HookConfig = base, reply: () => Promise<{ status: number; headers: Headers; text: () => Promise<string> }> = async () => ({ status: 200, headers: new Headers(), text: async () => JSON.stringify({ response: { status: 200, body: 'ok', bodyEncoding: 'utf8', truncated: false } }) })) {
  const err: string[] = [], out: Uint8Array[] = [];
  let tls: unknown;
  const deps: HttpMainDeps = {
    nonce: () => mintSwyToken('lease'),
    loadConfig: () => ({ ok: true, config }),
    readKey: () => ({ ok: true, pem: kp.privateKeyPem }),
    readBody: async () => Buffer.from('{}'),
    stdout: (b) => { out.push(b); },
    stderr: (m) => { err.push(m); },
    fetch: async (_target, init) => { tls = init.tls; return reply(); },
  };
  return { deps, err, out, tls: () => tls };
}

describe('governagents http: refusals and edges', () => {
  it('answers 2 for arguments it cannot parse, before reading the lease', async () => {
    const f = fixture();
    let asked = false;
    f.deps.nonce = () => { asked = true; return undefined; };
    expect(await httpMain(['NOT-A-METHOD'], f.deps)).toBe(2);
    expect(f.err).toHaveLength(1);
    expect(asked).toBe(false);
  });

  it('trusts the configured CA file\'s certificates and refuses a CA file with none', async () => {
    const d = mkdtempSync(join(tmpdir(), 'http-ca-')); roots.push(d);
    const pem = '-----BEGIN CERTIFICATE-----\nTEST-ONLY-NOT-A-CERTIFICATE\n-----END CERTIFICATE-----\n';
    writeFileSync(join(d, 'ca.pem'), `junk before\n${pem}`);
    writeFileSync(join(d, 'empty.pem'), 'no certificate here\n');
    const good = fixture({ ...base, caFile: join(d, 'ca.pem') });
    expect(await httpMain(['GET', url], good.deps)).toBe(0);
    const ca = (good.tls() as { ca: string[] }).ca;
    expect(ca.at(-1)).toBe(pem.trim());
    const bad = fixture({ ...base, caFile: join(d, 'empty.pem') });
    expect(await httpMain(['GET', url], bad.deps)).toBe(1);
    expect(bad.err.join('\n')).toContain('configured CA file contains no PEM certificate');
  });

  it('writes the body and exits 1 when the upstream answers an error status', async () => {
    const f = fixture(base, async () => ({ status: 200, headers: new Headers(), text: async () => JSON.stringify({ response: { status: 404, body: 'missing', bodyEncoding: 'utf8', truncated: false } }) }));
    expect(await httpMain(['GET', url], f.deps)).toBe(1);
    expect(Buffer.concat(f.out).toString()).toBe('missing');
    expect(f.err).toEqual(['upstream answered HTTP 404']);
  });

  it('never retries a failed exchange or an unreadable reply', async () => {
    const thrown = fixture(base, async () => { throw new Error('connection reset'); });
    expect(await httpMain(['GET', url], thrown.deps)).toBe(1);
    expect(thrown.err).toEqual(['control-plane exchange failed or returned an invalid response; the request was not retried']);
    const garbled = fixture(base, async () => ({ status: 200, headers: new Headers(), text: async () => 'not json' }));
    expect(await httpMain(['GET', url], garbled.deps)).toBe(1);
    expect(garbled.err).toEqual(['control-plane exchange failed or returned an invalid response; the request was not retried']);
  });

  it('with its real dependencies and no lease in the environment, refuses before reading any config', async () => {
    const saved = process.env.SWAYANTRA_LEASE;
    delete process.env.SWAYANTRA_LEASE;
    const write = process.stderr.write.bind(process.stderr);
    const lines: string[] = [];
    process.stderr.write = ((chunk: string | Uint8Array) => { lines.push(String(chunk)); return true; }) as typeof process.stderr.write;
    try {
      expect(await httpMain(['GET', url])).toBe(1);
    } finally {
      process.stderr.write = write;
      if (saved !== undefined) process.env.SWAYANTRA_LEASE = saved;
    }
    expect(lines.join('')).toBe(`governagents http: ${HTTP_NO_LEASE}\n`);
  });
});
