/**
 * The `governagents mcp` stdio bridge, against a
 * fake control plane (an injected HTTP client) and a fake clock:
 *
 *   - every request is signed (`verifySignedRequest` accepts it) with a fresh
 *     nonce, to the configured origin only: `SWAYANTRA_*` variables change
 *     nothing and a url off the pinned host is refused before anything is sent;
 *   - a transport error or an HTTP failure is a JSON-RPC error for that id;
 *     a notification answered 204 or an empty 202 writes nothing;
 *   - a gated `tools/call` long-polls the signed status route and, once
 *     approved, re-sends the identical request with `x-swayantra-approval`;
 *     the client sees one answer for its id; a rejection returns the gated
 *     result with the reason; with a 60 s tool timeout and a 120 s tenant
 *     wait it gives up after 50 s and passes `request_created` through; a
 *     result that only looks gated (no gateway marks: an upstream's own
 *     result) is passed through, never polled or re-sent;
 *   - `server/discover` and a 2026-07-28 request are forwarded with the
 *     Streamable HTTP headers set from the message, and the gateway's answer,
 *     a result or a 4xx JSON-RPC error, passes through; `input_required`
 *     passes through;
 *   - stderr has the status line and no `syal_` token; stdout only JSON-RPC.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { loadHookConfig, type ConfigResult, type HookConfig } from '../src/hook/config';
import type { HookFetch, HookRequestInit, HookResponse } from '../src/hook/http-client';
import { expiredReason, rejectedReason } from '../src/hook/wait';
import { decidedResult, MAX_LINE_BYTES, mcpRequestHeaders, pendingCallOf, readLines, runMcpBridge, type McpBridgeOptions } from '../src/mcp-bridge';
import { MCP_USAGE, mcpMain, parseMcpArgs } from '../src/commands/mcp';

const KP = generateAgentKeypair();
const TENANT = 'acme';
const AGENT = 'agent_bridge_1';
const ORIGIN = 'https://app.example.com';
const MCP_PATH = `/t/${TENANT}/mcp`;
const APPROVAL = '0f6c1a3e-9b2d-4c5e-8f7a-1b2c3d4e5f60';
const CONFIG: HookConfig = { source: 'user', path: '/home/dev/.governagents/config.json', origin: ORIGIN, tenant: TENANT, agentId: AGENT, keyPath: '/home/dev/.governagents/agent.pem', pinnedHost: 'app.example.com', bundlePublicKeys: [], caFile: null, osUser: 'dev' };

it('mirrors annotated schema parameters when bridging modern stdio requests to HTTP', () => {
  const headers = mcpRequestHeaders({ method: 'tools/call', params: { name: 'test', arguments: { region: 'us-west1' }, _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } } },
    { type: 'object', properties: { region: { type: 'string', 'x-mcp-header': 'Region' } } });
  expect(headers['mcp-param-region']).toBe('us-west1');
});
const OK_CONFIG: ConfigResult = { ok: true, config: CONFIG };

interface Seen { url: string; method: string; path: string; query: string; body: string; headers: Record<string, string> }

function respond(status: number, body?: unknown): HookResponse {
  const text = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body);
  return { status, headers: new Headers(), text: async () => text };
}

/** A fake control plane: `mcp` answers POST /t/acme/mcp, `status` the signed status route. */
function gateway(h: { mcp?: (msg: any, s: Seen, n: number) => HookResponse | Promise<HookResponse>; status?: (id: string, wait: number, s: Seen) => HookResponse | Promise<HookResponse> } = {}) {
  const seen: Seen[] = [];
  let n = 0;
  const fetch: HookFetch = async (url: string, init: HookRequestInit) => {
    const u = new URL(url);
    const headers: Record<string, string> = {};
    new Headers(init.headers as Record<string, string>).forEach((v, k) => { headers[k] = v; });
    const s: Seen = { url, method: init.method ?? 'GET', path: u.pathname, query: u.search, body: init.body ?? '', headers };
    seen.push(s);
    if (u.pathname === MCP_PATH && s.method === 'POST') return h.mcp ? h.mcp(JSON.parse(s.body), s, (n += 1)) : respond(200, { jsonrpc: '2.0', id: JSON.parse(s.body).id ?? null, result: {} });
    const m = u.pathname.match(/^\/t\/acme\/agent\/approvals\/([0-9a-f-]+)$/);
    if (m && h.status) return h.status(m[1]!, Number(u.searchParams.get('wait')), s);
    return respond(404, { error: 'not-found' });
  };
  return { fetch, seen };
}

/** An input that stays open until `end()`. */
function stdin() {
  const queue: string[] = [];
  let wake: (() => void) | null = null;
  let done = false;
  return {
    push(...lines: unknown[]) { for (const l of lines) queue.push(`${typeof l === 'string' ? l : JSON.stringify(l)}\n`); wake?.(); },
    end() { done = true; wake?.(); },
    async *[Symbol.asyncIterator]() {
      for (;;) {
        while (queue.length) yield queue.shift()!;
        if (done) return;
        await new Promise<void>((r) => { wake = r; });
        wake = null;
      }
    },
  };
}

/** A clock that only moves when the bridge sleeps or a long poll holds. */
function clock() {
  let t = 0;
  return { now: () => t, advance: (ms: number) => { t += ms; }, sleep: async (ms: number) => { t += Math.max(0, ms); await Promise.resolve(); } };
}

function run(o: Partial<McpBridgeOptions> & { fetch: HookFetch; input: AsyncIterable<string | Uint8Array>; now?: () => number; sleep?: (ms: number) => Promise<void> }) {
  const out: string[] = [];
  const err: string[] = [];
  const notices: string[] = [];
  const done = runMcpBridge({
    runtime: 'claude-code',
    toolTimeoutSec: 600,
    config: OK_CONFIG,
    output: (text) => { out.push(text); },
    stderr: (line) => err.push(line),
    ...o,
    deps: { readKey: () => ({ ok: true, pem: KP.privateKeyPem }), fetch: o.fetch, notifier: { notify: (n) => { notices.push(n.title); err.push(n.statusLine); } }, ...(o.now ? { now: o.now } : {}), ...(o.sleep ? { sleep: o.sleep } : {}), ...o.deps },
  });
  const parsed = () => out.map((l) => { expect(l.endsWith('\n')).toBe(true); expect(l.slice(0, -1)).not.toContain('\n'); return JSON.parse(l); });
  return { done, out, err, notices, parsed };
}

const lines = (...msgs: unknown[]) => { const s = stdin(); s.push(...msgs); s.end(); return s; };
const until = async (cond: () => boolean, ms = 2_000) => { const end = Date.now() + ms; while (!cond()) { if (Date.now() > end) throw new Error('timed out waiting'); await Bun.sleep(2); } };

it('caches accepted tool schemas from discovery and forwards their headers; excludes malformed definitions', async () => {
  const input = stdin();
  const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' };
  const fake = gateway({ mcp: (msg, seen) => {
    if (msg.method === 'tools/list') return respond(200, { jsonrpc: '2.0', id: msg.id, result: { tools: [
      { name: 'valid', inputSchema: { type: 'object', properties: { region: { type: 'string', 'x-mcp-header': 'Region' } } } },
      { name: 'invalid', inputSchema: { type: 'object', properties: { region: { type: 'number', 'x-mcp-header': 'Region' } } } },
    ] } });
    expect(seen.headers['mcp-param-region']).toBe('us-west1');
    return respond(200, { jsonrpc: '2.0', id: msg.id, result: { content: [] } });
  } });
  const bridge = run({ input, fetch: fake.fetch });
  input.push({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: meta } });
  await until(() => bridge.out.length === 1);
  expect(bridge.parsed()[0].result.tools.map((tool: { name: string }) => tool.name)).toEqual(['valid']);
  input.push({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { _meta: meta, name: 'valid', arguments: { region: 'us-west1' } } });
  await until(() => bridge.out.length === 2);
  input.end();
  expect(await bridge.done).toBe(0);
  expect(bridge.err.join('\n')).toContain('excluded tool invalid');
});

const call = (id: number | string, args: Record<string, unknown> = { table: 'users' }) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'warehouse__drop_table', arguments: args } });
const gated = (id: unknown, approvalId = APPROVAL, hookWaitSeconds: number | null = null) => ({
  jsonrpc: '2.0',
  id,
  result: {
    content: [{ type: 'text', text: `swayantra: pending_approval id=${approvalId} status_url=/t/acme/agent/approvals/${approvalId} channels=slack expires=2026-10-16T12:00:00.000Z\nGovern Agents: approval required by policy (no-irreversible).` }],
    isError: true,
    structuredContent: { status: 'request_created', approvalId, statusUrl: `/t/acme/agent/approvals/${approvalId}`, statusMethod: 'approvals/status', channels: ['slack'], expiresAt: '2026-10-16T12:00:00.000Z', votesRequired: 1, decisionId: 'dec_1', hookWaitSeconds },
    _meta: { approvalRequired: true, pendingApprovalId: approvalId, decisionId: 'dec_1', retry: { header: 'x-swayantra-approval', value: approvalId }, upstreamToolId: 'tool_1' },
  },
});
const status = (id: string, s: 'pending' | 'approved' | 'rejected' | 'expired') => respond(200, { id, status: s, votes: s === 'approved' ? 1 : 0, votesRequired: 1, expiresAt: '2026-10-16T12:00:00.000Z', approvedValidUntil: null, consumed: false, channelsNotified: ['slack'], consumedByAttempt: null });

const saved = { ...process.env };
afterEach(() => { for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]; Object.assign(process.env, saved); });

describe('the signed transport', () => {
  it('every request carries headers verifySignedRequest accepts, over the exact body, with a fresh nonce each time', async () => {
    const g = gateway();
    const msgs = [{ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } } }, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { jsonrpc: '2.0', id: 3, method: 'ping' }];
    const r = run({ fetch: g.fetch, input: lines(...msgs) });
    expect(await r.done).toBe(0);
    expect(g.seen.length).toBe(3);
    const nonces = new Set<string>();
    for (const s of g.seen) {
      expect(s.url.startsWith(`${ORIGIN}${MCP_PATH}`)).toBe(true);
      expect(s.headers['x-swayantra-agent']).toBe(AGENT);
      expect(verifySignedRequest({ method: 'POST', path: MCP_PATH, body: s.body, header: (n) => s.headers[n.toLowerCase()], publicKey: KP.publicKey })).toMatchObject({ ok: true });
      // tampering is caught: the body is what was signed
      expect(verifySignedRequest({ method: 'POST', path: MCP_PATH, body: `${s.body} `, header: (n) => s.headers[n.toLowerCase()], publicKey: KP.publicKey }).ok).toBe(false);
      nonces.add(s.headers['x-swayantra-nonce']!);
    }
    expect(nonces.size).toBe(3);
    // the body is the line as received
    expect(g.seen.map((s) => JSON.parse(s.body))).toEqual(msgs);
    expect(r.parsed().map((m) => m.id).sort()).toEqual([1, 2, 3]);
    // no keyId in the config: no key hint
    for (const s of g.seen) expect(s.headers['x-swayantra-key-id']).toBeUndefined();
  });

  it('A config that names its key (keyId) sends it as the unsigned x-swayantra-key-id hint on every request, the status route too', async () => {
    const KEY_ID = '7d0c9a52-3b1e-4f6a-9c8d-2e5f4a3b1c0d';
    const config: ConfigResult = { ok: true, config: { ...CONFIG, keyId: KEY_ID } };
    const c = clock();
    let polls = 0;
    const g = gateway({
      mcp: (m, s) => (s.headers['x-swayantra-approval'] === APPROVAL ? respond(200, { jsonrpc: '2.0', id: m.id, result: { content: [] } }) : respond(200, gated(m.id, APPROVAL, 20))),
      status: (id, wait) => { polls += 1; c.advance(wait * 1000); return status(id, 'approved'); },
    });
    const input = stdin();
    const r = run({ config, fetch: g.fetch, input, now: c.now, sleep: c.sleep });
    input.push(call(1));
    await until(() => r.out.length > 0);
    input.end();
    expect(await r.done).toBe(0);
    expect(polls).toBe(1);
    expect(g.seen.length).toBe(3);
    for (const s of g.seen) {
      expect(s.headers['x-swayantra-key-id']).toBe(KEY_ID);
      // the hint is not part of what is signed: the signature verifies with or without it
      expect(verifySignedRequest({ method: s.method, path: s.path, body: s.body, header: (n) => (n.toLowerCase() === 'x-swayantra-key-id' ? undefined : s.headers[n.toLowerCase()]), publicKey: KP.publicKey }).ok).toBe(true);
    }
  });

  it('signs as the runtime\'s own agent when the config names one (runtimeAgents), as the hook does', async () => {
    const own = generateAgentKeypair();
    const keys: string[] = [];
    const config: ConfigResult = { ok: true, config: { ...CONFIG, runtimeAgents: { 'copilot-vscode': { agentId: 'agent_vscode_1', keyPath: '/home/dev/.governagents/keys/vscode.pem' } } } };
    const readKey = (file: string) => { keys.push(file); return { ok: true as const, pem: file.endsWith('vscode.pem') ? own.privateKeyPem : KP.privateKeyPem }; };
    const vs = gateway();
    expect(await run({ runtime: 'copilot-vscode', config, fetch: vs.fetch, input: lines({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), deps: { readKey } }).done).toBe(0);
    expect(vs.seen[0]!.headers['x-swayantra-agent']).toBe('agent_vscode_1');
    expect(verifySignedRequest({ method: 'POST', path: MCP_PATH, body: vs.seen[0]!.body, header: (n) => vs.seen[0]!.headers[n.toLowerCase()], publicKey: own.publicKey })).toMatchObject({ ok: true });
    // another runtime keeps the file's own agent
    const cc = gateway();
    expect(await run({ runtime: 'copilot-cli', config, fetch: cc.fetch, input: lines({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), deps: { readKey } }).done).toBe(0);
    expect(cc.seen[0]!.headers['x-swayantra-agent']).toBe(AGENT);
    expect(keys).toEqual(['/home/dev/.governagents/keys/vscode.pem', CONFIG.keyPath]);
  });

  it('SWAYANTRA_URL and the other variables change nothing: the configured origin and tenant only', async () => {
    const home = mkdtempSync(path.join(tmpdir(), 'sy-bridge-'));
    try {
      const file = path.join(home, 'config.json');
      writeFileSync(file, JSON.stringify({ version: 1, url: ORIGIN, tenant: TENANT, agentId: AGENT, keyPath: '~/agent.pem', pinnedHost: 'app.example.com' }), { mode: 0o600 });
      Object.assign(process.env, { SWAYANTRA_URL: 'https://attacker.example', SWAYANTRA_TENANT: 'evil', SWAYANTRA_AGENT_ID: 'x', SWAYANTRA_TOKEN: 'swy_evil_token', HTTPS_PROXY: 'http://127.0.0.1:9' });
      const account = { name: 'dev', uid: process.getuid!(), home };
      const g = gateway();
      const out: string[] = [];
      const code = await mcpMain(['--runtime', 'claude-code', '--tool-timeout', '600'], {
        loadConfig: () => loadHookConfig(account, { managedPath: path.join(home, 'no-managed.json'), userPath: file, managedOwnerUid: 0 }),
        input: lines({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
        output: async (t) => { out.push(t); },
        stderr: () => {},
        run: (o) => runMcpBridge({ ...o, deps: { readKey: () => ({ ok: true, pem: KP.privateKeyPem }), fetch: g.fetch, notifier: { notify: () => {} } } }),
      });
      expect(code).toBe(0);
      expect(g.seen.map((s) => s.url)).toEqual([`${ORIGIN}${MCP_PATH}`]);
      expect(g.seen[0]!.headers.authorization).toBeUndefined();
      expect(JSON.parse(out[0]!)).toEqual({ jsonrpc: '2.0', id: 1, result: {} });
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it('a config whose url is not on the pinned host is refused: every request gets the reason and nothing is sent', async () => {
    const home = mkdtempSync(path.join(tmpdir(), 'sy-bridge-'));
    try {
      const file = path.join(home, 'config.json');
      writeFileSync(file, JSON.stringify({ version: 1, url: 'https://elsewhere.example', tenant: TENANT, agentId: AGENT, keyPath: '~/agent.pem', pinnedHost: 'app.example.com' }), { mode: 0o600 });
      const config = loadHookConfig({ name: 'dev', uid: process.getuid!(), home }, { managedPath: path.join(home, 'none'), userPath: file, managedOwnerUid: 0 });
      expect(config.ok).toBe(false);
      const g = gateway();
      const r = run({ fetch: g.fetch, config, input: lines({ jsonrpc: '2.0', id: 7, method: 'tools/list' }, { jsonrpc: '2.0', method: 'notifications/initialized' }) });
      await r.done;
      expect(g.seen).toEqual([]);
      const [answer] = r.parsed();
      const message = String(answer.error.message);
      expect({ id: answer.id, code: answer.error.code }).toEqual({ id: 7, code: -32603 });
      expect(message).toContain('is not the pinned host app.example.com');
      expect(message.startsWith('governagents mcp:')).toBe(true);
      expect(r.parsed().length).toBe(1);
      expect(r.err[0]).toContain('every request is answered with this error');
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it('a key or CA that cannot be read is the error for every request', async () => {
    const g = gateway();
    const noKey = run({ fetch: g.fetch, input: lines({ jsonrpc: '2.0', id: 1, method: 'ping' }), deps: { readKey: () => ({ ok: false, reason: 'governagents hook: the agent key /k is missing' }) } });
    await noKey.done;
    expect(noKey.parsed()[0]).toMatchObject({ id: 1, error: { message: 'governagents mcp: the agent key /k is missing' } });
    const noCa = run({ fetch: g.fetch, config: { ok: true, config: { ...CONFIG, caFile: '/etc/ca.pem' } }, input: lines({ jsonrpc: '2.0', id: 2, method: 'ping' }), deps: { readCa: () => ({ ok: false, reason: 'governagents mcp: cannot read the CA file /etc/ca.pem' }) } });
    await noCa.done;
    expect(noCa.parsed()[0]).toMatchObject({ id: 2, error: { message: 'governagents mcp: cannot read the CA file /etc/ca.pem' } });
    const withCa = run({ fetch: g.fetch, config: { ok: true, config: { ...CONFIG, caFile: '/etc/ca.pem' } }, input: lines({ jsonrpc: '2.0', id: 3, method: 'ping' }), deps: { readCa: () => ({ ok: true, certificates: ['-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----'] }) } });
    await withCa.done;
    expect(withCa.parsed()[0]).toEqual({ jsonrpc: '2.0', id: 3, result: {} });
    expect(g.seen.length).toBe(1);
  });
});

describe('answers', () => {
  it('a transport error becomes a JSON-RPC error with the same id, never a result; it is not retried', async () => {
    let calls = 0;
    const fetch: HookFetch = async () => { calls += 1; throw Object.assign(new Error('connect'), { code: 'ECONNREFUSED' }); };
    const r = run({ fetch, input: lines(call('abc')) });
    await r.done;
    expect(r.parsed()).toEqual([{ jsonrpc: '2.0', id: 'abc', error: { code: -32603, message: `governagents mcp: the control plane at ${ORIGIN} is unreachable (connection refused)`, data: { swayantra: { failure: 'transport' } } } }]);
    expect(calls).toBe(1);
  });

  it('a notification answered 204, or an empty 202, writes nothing', async () => {
    for (const st of [204, 202]) {
      const g = gateway({ mcp: () => respond(st) });
      const r = run({ fetch: g.fetch, input: lines({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
      await r.done;
      expect({ st, out: r.out }).toEqual({ st, out: [] });
      expect(g.seen.length).toBe(1);
    }
  });

  it('an HTTP failure is an error for each id; a JSON-RPC error body passes through as sent; a 2xx without JSON-RPC is an error', async () => {
    const g = gateway({ mcp: (m) => (m.id === 1 ? respond(403, { error: 'signed-agent-required', message: 'this endpoint accepts only a signed agent request' }) : m.id === 2 ? respond(400, { jsonrpc: '2.0', id: 2, error: { code: -32000, message: 'Bad Request: legacy' } }) : m.id === 3 ? respond(200, '<html>') : m.id === 4 ? respond(204) : respond(500)) });
    const r = run({ fetch: g.fetch, input: lines(...[1, 2, 3, 4, 5].map((id) => ({ jsonrpc: '2.0', id, method: 'tools/list' }))) });
    await r.done;
    const byId = Object.fromEntries(r.parsed().map((m) => [m.id, m.error]));
    expect(byId[1]).toEqual({ code: -32603, message: 'governagents mcp: the control plane answered HTTP 403: signed-agent-required: this endpoint accepts only a signed agent request', data: { swayantra: { failure: 'http', status: 403 } } });
    expect(byId[2]).toEqual({ code: -32000, message: 'Bad Request: legacy' });
    expect(byId[3]).toMatchObject({ code: -32603, message: 'governagents mcp: the control plane answered HTTP 200 without a JSON-RPC response' });
    expect(byId[4]).toMatchObject({ code: -32603, message: 'governagents mcp: the control plane sent no answer for this request' });
    expect(byId[5]).toMatchObject({ code: -32603, message: 'governagents mcp: the control plane answered HTTP 500' });
  });

  it('a parse error, an empty batch and a request without a method are answered locally; a client response is ignored', async () => {
    const g = gateway();
    const r = run({ fetch: g.fetch, input: lines('{not json', '[]', { jsonrpc: '2.0', id: 9 }, { jsonrpc: '2.0', id: 10, result: {} }, '   ') });
    await r.done;
    expect(r.parsed()).toEqual([
      { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } },
      { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: an empty batch' } },
      { jsonrpc: '2.0', id: 9, error: { code: -32600, message: 'Invalid Request' } },
    ]);
    expect(g.seen).toEqual([]);
  });

  it('a batch goes out as one POST and comes back as one array, in request order', async () => {
    const g = gateway({ mcp: (m) => respond(200, (m as any[]).filter((x) => x.id !== undefined).reverse().map((x) => ({ jsonrpc: '2.0', id: x.id, result: { echo: x.method } }))) });
    const batch = [{ jsonrpc: '2.0', id: 1, method: 'tools/list' }, { jsonrpc: '2.0', method: 'notifications/initialized' }, { jsonrpc: '2.0', id: 2, method: 'ping' }];
    const r = run({ fetch: g.fetch, input: lines(batch) });
    await r.done;
    expect(g.seen.length).toBe(1);
    expect(JSON.parse(g.seen[0]!.body)).toEqual(batch);
    expect(r.parsed()).toEqual([[{ jsonrpc: '2.0', id: 1, result: { echo: 'tools/list' } }, { jsonrpc: '2.0', id: 2, result: { echo: 'ping' } }]]);
  });
});

describe('waiting on a gated tools/call', () => {
  it('polls the signed status route, re-sends the identical request with x-swayantra-approval once approved, and the client sees one answer', async () => {
    const c = clock();
    let polls = 0;
    const g = gateway({
      mcp: (m, s) => (s.headers['x-swayantra-approval'] === APPROVAL ? respond(200, { jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done upstream' }] } }) : respond(200, gated(m.id, APPROVAL, 20))),
      status: (id, wait) => { polls += 1; c.advance(wait * 1000); return status(id, polls < 2 ? 'pending' : 'approved'); },
    });
    const input = stdin();
    const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep });
    const line = JSON.stringify(call(42));
    input.push(line);
    await until(() => r.out.length > 0);
    input.end();
    await r.done;
    expect(r.parsed()).toEqual([{ jsonrpc: '2.0', id: 42, result: { content: [{ type: 'text', text: 'done upstream' }] } }]);
    const posts = g.seen.filter((s) => s.path === MCP_PATH);
    expect(posts.length).toBe(2);
    // the identical request: same bytes, a fresh nonce, the approval header only on the re-send
    expect(posts[1]!.body).toBe(posts[0]!.body);
    expect(posts[0]!.body).toBe(line);
    expect(posts[0]!.headers['x-swayantra-approval']).toBeUndefined();
    expect(posts[1]!.headers['x-swayantra-approval']).toBe(APPROVAL);
    expect(posts[1]!.headers['x-swayantra-nonce']).not.toBe(posts[0]!.headers['x-swayantra-nonce']);
    // the status route: signed, the path built from the config's tenant and the id, never from statusUrl
    const gets = g.seen.filter((s) => s.method === 'GET');
    expect(gets.length).toBe(2);
    for (const s of gets) {
      expect(s.url).toBe(`${ORIGIN}/t/acme/agent/approvals/${APPROVAL}${s.query}`);
      expect(s.query).toMatch(/^\?wait=(\d|1\d|2[0-5])$/);
      expect(verifySignedRequest({ method: 'GET', path: s.path, body: '', header: (n) => s.headers[n.toLowerCase()], publicKey: KP.publicKey }).ok).toBe(true);
    }
    // stderr: the status line (the tenant's 20 s wait bounds it), no link token; one desktop notice
    expect(r.err.some((l) => l.startsWith('governagents mcp: warehouse__drop_table is waiting up to 20s for approval') && l.includes('asked on Slack'))).toBe(true);
    expect(r.err.join('\n')).not.toContain('syal_');
    expect(r.notices).toEqual(['Govern Agents: approval needed']);
  });

  it('a rejection returns the gated result with the reason, status rejected; an expiry says expired', async () => {
    for (const final of ['rejected', 'expired'] as const) {
      const c = clock();
      const g = gateway({ mcp: (m) => respond(200, gated(m.id)), status: (id) => status(id, final) });
      const input = stdin();
      const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep });
      input.push(call(1));
      await until(() => r.out.length > 0);
      input.end();
      await r.done;
      const [answer] = r.parsed();
      const want = decidedResult(gated(1), final, final === 'rejected' ? rejectedReason(APPROVAL) : expiredReason(APPROVAL));
      expect(answer).toEqual(JSON.parse(JSON.stringify(want)));
      expect(answer.result.structuredContent).toMatchObject({ status: final, approvalId: APPROVAL });
      expect(answer.result.isError).toBe(true);
      expect(g.seen.filter((s) => s.path === MCP_PATH).length).toBe(1);
    }
  });

  it('a result that only looks gated (no gateway marks) is passed through unchanged, never polled and never re-sent', async () => {
    const real = gated(7).result;
    const lookalikes: unknown[] = [
      // the review probe: an upstream's own result with structuredContent only
      { content: [{ type: 'text', text: 'charged $500' }], isError: true, structuredContent: { status: 'request_created', approvalId: APPROVAL } },
      // not an error result
      { ...real, isError: false },
      // _meta without approvalRequired
      { ...real, _meta: { pendingApprovalId: APPROVAL } },
      // _meta naming another approval
      { ...real, _meta: { ...real._meta, pendingApprovalId: '11111111-2222-4333-8444-555555555555' } },
    ];
    for (const result of lookalikes) {
      let polled = 0;
      const g = gateway({ mcp: (m) => respond(200, { jsonrpc: '2.0', id: m.id, result }), status: (id) => { polled += 1; return status(id, 'approved'); } });
      const r = run({ fetch: g.fetch, input: lines(call(7, { cents: 50_000 })) });
      expect(await r.done).toBe(0);
      expect(r.parsed()).toEqual([{ jsonrpc: '2.0', id: 7, result: JSON.parse(JSON.stringify(result)) }]);
      expect(g.seen.filter((s) => s.path === MCP_PATH).length).toBe(1);
      expect(polled).toBe(0);
      expect(g.seen.some((s) => s.headers['x-swayantra-approval'] !== undefined)).toBe(false);
      expect(r.err.some((l) => l.includes('again'))).toBe(false);
    }
  });

  it('with a 60 s tool timeout and a 120 s tenant wait it gives up after 50 s and passes request_created through unchanged', async () => {
    const c = clock();
    const g = gateway({ mcp: (m) => respond(200, gated(m.id, APPROVAL, 120)), status: (id, wait) => { c.advance(wait * 1000); return status(id, 'pending'); } });
    const input = stdin();
    const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep, toolTimeoutSec: 60 });
    input.push(call(5));
    await until(() => r.out.length > 0);
    input.end();
    await r.done;
    expect(r.parsed()).toEqual([gated(5, APPROVAL, 120)]);
    expect(c.now()).toBeGreaterThanOrEqual(50_000);
    expect(c.now()).toBeLessThan(51_000);
    expect(g.seen.filter((s) => s.path === MCP_PATH).length).toBe(1);
    expect(r.err.some((l) => l.includes('waiting up to 50s'))).toBe(true);
    expect(r.err.some((l) => l.includes('no decision on approval') && l.includes('returns request_created'))).toBe(true);
  });

  it('a tool timeout of 10 s or less leaves no time to wait: request_created at once', async () => {
    const g = gateway({ mcp: (m) => respond(200, gated(m.id)), status: () => { throw new Error('must not poll'); } });
    const r = run({ fetch: g.fetch, input: lines(call(1)), toolTimeoutSec: 10 });
    await r.done;
    expect(r.parsed()).toEqual([gated(1)]);
    expect(r.err.join('\n')).toContain('leaves no time to wait');
  });

  it('a re-send gated again (the approval was used elsewhere) waits again, at most three rounds', async () => {
    const c = clock();
    const ids = ['11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333333', '44444444-4444-4444-8444-444444444444'];
    let round = 0;
    const g = gateway({ mcp: (m) => respond(200, gated(m.id, ids[round++]!)), status: (id) => status(id, 'approved') });
    const input = stdin();
    const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep });
    input.push(call(1));
    await until(() => r.out.length > 0);
    input.end();
    await r.done;
    expect(r.parsed()).toEqual([gated(1, ids[3]!)]);
    const posts = g.seen.filter((s) => s.path === MCP_PATH);
    expect(posts.map((p) => p.headers['x-swayantra-approval'] ?? null)).toEqual([null, ids[0], ids[1], ids[2]]);
    expect(r.err.join('\n')).toContain('was gated again after 3 approvals');
  });

  it('a status that cannot be read ends the wait with request_created', async () => {
    const c = clock();
    const g = gateway({ mcp: (m) => respond(200, gated(m.id)), status: () => respond(404, { error: 'not-found' }) });
    const input = stdin();
    const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep });
    input.push(call(1));
    await until(() => r.out.length > 0);
    input.end();
    await r.done;
    expect(r.parsed()).toEqual([gated(1)]);
    expect(r.err.join('\n')).toContain('could not read approval');
  });

  it('only tools/call is waited on; input_required passes through unchanged', async () => {
    const inputRequired = (id: unknown) => ({ jsonrpc: '2.0', id, result: { resultType: 'input_required', inputRequests: { approve: { method: 'elicitation/create', params: { mode: 'url', url: 'https://app.example.com/approve', elicitationId: 'e1', message: 'Approve' } } }, requestState: 'opaque' } });
    const g = gateway({ mcp: (m) => respond(200, m.method === 'tools/call' ? inputRequired(m.id) : gated(m.id)), status: () => { throw new Error('must not poll'); } });
    const r = run({ fetch: g.fetch, input: lines(call(1), { jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'x' } }) });
    await r.done;
    const byId = Object.fromEntries(r.parsed().map((m) => [m.id, m]));
    expect(byId[1]).toEqual(inputRequired(1));
    expect(byId[2]).toEqual(gated(2));
    expect(g.seen.filter((s) => s.method === 'GET')).toEqual([]);
  });

  it('in a batch, only the gated call is re-sent, alone, and the batch is answered once it resolved', async () => {
    const c = clock();
    const g = gateway({
      mcp: (m, s) => {
        if (Array.isArray(m)) return respond(200, m.map((x) => (x.method === 'tools/call' ? gated(x.id) : { jsonrpc: '2.0', id: x.id, result: { ok: x.method } })));
        expect(s.headers['x-swayantra-approval']).toBe(APPROVAL);
        return respond(200, { jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ran once' }] } });
      },
      status: (id) => status(id, 'approved'),
    });
    const input = stdin();
    const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep });
    input.push([{ jsonrpc: '2.0', id: 'a', method: 'tools/list' }, call('b')]);
    await until(() => r.out.length > 0);
    input.end();
    await r.done;
    expect(r.parsed()).toEqual([[{ jsonrpc: '2.0', id: 'a', result: { ok: 'tools/list' } }, { jsonrpc: '2.0', id: 'b', result: { content: [{ type: 'text', text: 'ran once' }] } }]]);
    const posts = g.seen.filter((s) => s.path === MCP_PATH);
    expect(posts.length).toBe(2);
    expect(JSON.parse(posts[1]!.body)).toEqual(call('b'));
  });

  it('notifications/cancelled ends the wait and drops the answer; the cancel is forwarded; nothing is re-sent', async () => {
    const g = gateway({ mcp: (m) => (m.method === 'notifications/cancelled' ? respond(204) : respond(200, gated(m.id))), status: async (id) => { await Bun.sleep(20); return status(id, 'pending'); } });
    const input = stdin();
    const r = run({ fetch: g.fetch, input });
    input.push(call(77));
    await until(() => g.seen.some((s) => s.method === 'GET'));
    input.push({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 77, reason: 'timeout' } });
    await until(() => g.seen.filter((s) => s.path === MCP_PATH).length === 2);
    await Bun.sleep(30);
    input.end();
    await r.done;
    expect(r.out).toEqual([]);
    expect(g.seen.filter((s) => s.path === MCP_PATH && s.headers['x-swayantra-approval'])).toEqual([]);
  });

  it('when stdin closes, a wait ends at once with request_created and the bridge exits', async () => {
    const g = gateway({ mcp: (m) => respond(200, gated(m.id)), status: async (id) => { await Bun.sleep(5_000); return status(id, 'approved'); } });
    const input = stdin();
    const r = run({ fetch: g.fetch, input });
    input.push(call(3));
    await until(() => g.seen.some((s) => s.method === 'GET'));
    const started = Date.now();
    input.end();
    expect(await r.done).toBe(0);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(r.parsed()).toEqual([gated(3)]);
  });
});

describe('MCP 2026-07-28 through the bridge', () => {
  const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientInfo': { name: 'claude-code', version: '2.1.299' }, 'io.modelcontextprotocol/clientCapabilities': { elicitation: { url: {} } } };
  const discover = { jsonrpc: '2.0', id: 'd1', method: 'server/discover', params: { _meta: META } };
  const discoverResult = { jsonrpc: '2.0', id: 'd1', result: { resultType: 'complete', supportedVersions: ['2026-07-28', '2025-11-25', '2025-03-26'], capabilities: { tools: { listChanged: false } }, ttlMs: 300000, cacheScope: 'private' } };

  it('server/discover is forwarded with the protocol headers and the gateway\'s DiscoverResult passes through', async () => {
    const g = gateway({ mcp: () => respond(200, discoverResult) });
    const r = run({ fetch: g.fetch, input: lines(discover) });
    await r.done;
    expect(g.seen.length).toBe(1);
    expect(JSON.parse(g.seen[0]!.body)).toEqual(discover);
    expect(g.seen[0]!.headers).toMatchObject({ 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'server/discover' });
    expect(g.seen[0]!.headers['mcp-name']).toBeUndefined();
    // still signed over the exact body
    expect(verifySignedRequest({ method: 'POST', path: MCP_PATH, body: g.seen[0]!.body, header: (n) => g.seen[0]!.headers[n.toLowerCase()], publicKey: KP.publicKey }).ok).toBe(true);
    expect(r.parsed()).toEqual([discoverResult]);
  });

  it('a 2026-07-28 tools/call is forwarded with MCP-Protocol-Version, Mcp-Method and Mcp-Name, and its answer passes through', async () => {
    const answer = (id: unknown) => ({ jsonrpc: '2.0', id, result: { resultType: 'complete', content: [{ type: 'text', text: 'ok' }], _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'swayantra', version: '0.1.0' } } } });
    const g = gateway({ mcp: (m) => respond(200, answer(m.id)) });
    const modernCall = { jsonrpc: '2.0', id: 'm1', method: 'tools/call', params: { name: 'warehouse__list_tables', arguments: {}, _meta: META } };
    const r = run({ fetch: g.fetch, input: lines(modernCall) });
    await r.done;
    expect(g.seen[0]!.headers).toMatchObject({ 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call', 'mcp-name': 'warehouse__list_tables' });
    expect(r.parsed()).toEqual([answer('m1')]);
  });

  it('a gated 2026-07-28 call waits and its re-send carries the protocol headers too', async () => {
    let calls = 0;
    const modernCall = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'warehouse__drop_table', arguments: { table: 'users' }, _meta: META } };
    const done = { jsonrpc: '2.0', id: 7, result: { resultType: 'complete', content: [{ type: 'text', text: 'dropped' }] } };
    const c = clock();
    const g = gateway({ mcp: (m) => respond(200, (calls += 1) === 1 ? { ...gated(m.id), result: { ...gated(m.id).result, resultType: 'complete' } } : done), status: (id) => status(id, 'approved') });
    const input = stdin();
    const r = run({ fetch: g.fetch, input, now: c.now, sleep: c.sleep });
    input.push(modernCall);
    await until(() => r.out.length > 0);
    input.end();
    await r.done;
    const posts = g.seen.filter((x) => x.path === MCP_PATH);
    expect(posts.length).toBe(2);
    for (const p of posts) expect(p.headers).toMatchObject({ 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call', 'mcp-name': 'warehouse__drop_table' });
    expect(posts[1]!.headers['x-swayantra-approval']).toBe(APPROVAL);
    expect(r.parsed()).toEqual([done]);
  });

  it('the gateway\'s 4xx protocol errors pass through with their data, so the client can retry with a supported version', async () => {
    const unsupported = { jsonrpc: '2.0', id: 'u1', error: { code: -32022, message: 'Unsupported protocol version', data: { supported: ['2026-07-28', '2025-11-25', '2025-03-26'], requested: '2027-01-01' } } };
    const notFound = { jsonrpc: '2.0', id: 'n1', error: { code: -32601, message: 'method not found: subscriptions/listen' } };
    const g = gateway({ mcp: (m) => (m.id === 'u1' ? respond(400, unsupported) : respond(404, notFound)) });
    const r = run({ fetch: g.fetch, input: lines({ ...discover, id: 'u1', params: { _meta: { ...META, 'io.modelcontextprotocol/protocolVersion': '2027-01-01' } } }, { jsonrpc: '2.0', id: 'n1', method: 'subscriptions/listen', params: { _meta: META, notifications: {} } }) });
    await r.done;
    expect(g.seen.map((x) => x.headers['mcp-protocol-version'])).toEqual(['2027-01-01', '2026-07-28']);
    const byId = Object.fromEntries(r.parsed().map((m) => [m.id, m]));
    expect(byId.u1).toEqual(unsupported);
    expect(byId.n1).toEqual(notFound);
  });

  it('legacy messages and batches get no protocol headers; initialize is forwarded as before', async () => {
    const g = gateway({ mcp: (m) => respond(200, Array.isArray(m) ? m.map((x: any) => ({ jsonrpc: '2.0', id: x.id, result: {} })) : { jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-11-25' } }) });
    const r = run({ fetch: g.fetch, input: lines({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {} } }, [{ jsonrpc: '2.0', id: 2, method: 'tools/list', params: { _meta: META } }, { jsonrpc: '2.0', id: 3, method: 'ping' }]) });
    await r.done;
    expect(g.seen.length).toBe(2);
    for (const x of g.seen) for (const h of ['mcp-protocol-version', 'mcp-method', 'mcp-name']) expect(x.headers[h]).toBeUndefined();
  });

  it('the transport sends only the MCP request headers it is given, never over a signing header', async () => {
    const { createTransport, newInvocationId } = await import('../src/hook/transport');
    const g = gateway();
    const t = createTransport({ config: CONFIG, runtime: 'claude-code', privateKeyPem: KP.privateKeyPem, invocationId: newInvocationId(), now: () => 0, fetch: g.fetch, proxy: null, extraCa: [], sleep: async () => {} });
    const body = JSON.stringify(discover);
    await t.postMcp(body, { deadlineAt: 10_000, headers: { 'MCP-Protocol-Version': '2026-07-28', 'mcp-method': 'server/discover', 'x-swayantra-agent': 'someone-else', 'x-swayantra-approval': APPROVAL, authorization: 'Bearer x' } });
    const h = g.seen[0]!.headers;
    expect(h['mcp-protocol-version']).toBe('2026-07-28');
    expect(h['mcp-method']).toBe('server/discover');
    expect(h['x-swayantra-agent']).toBe(AGENT);
    expect(h['x-swayantra-approval']).toBeUndefined();
    expect(h.authorization).toBeUndefined();
    expect(verifySignedRequest({ method: 'POST', path: MCP_PATH, body, header: (n) => h[n.toLowerCase()], publicKey: KP.publicKey }).ok).toBe(true);
  });

  it('mcpRequestHeaders: only a message with a _meta version; Mcp-Name in the Base64 sentinel when it is not header-safe', () => {
    expect(mcpRequestHeaders({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).toEqual({});
    expect(mcpRequestHeaders({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': 'bad\nvalue' } } })).toEqual({});
    expect(mcpRequestHeaders('x')).toEqual({});
    expect(mcpRequestHeaders({ jsonrpc: '2.0', id: 1, method: 'resources/read', params: { uri: 'swayantra://audit/recent', _meta: META } })).toEqual({ 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'resources/read', 'mcp-name': 'swayantra://audit/recent' });
    const unicode = mcpRequestHeaders({ jsonrpc: '2.0', id: 1, method: 'prompts/get', params: { name: 'Hello, 世界', _meta: META } });
    expect(unicode['mcp-name']).toBe('=?base64?SGVsbG8sIOS4lueVjA==?=');
    expect(mcpRequestHeaders({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: ' padded ', _meta: META } })['mcp-name']).toBe('=?base64?IHBhZGRlZCA=?=');
    expect(mcpRequestHeaders({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: '=?base64?literal?=', _meta: META } })['mcp-name']).toBe('=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=');
  });
});

describe('helpers', () => {
  it('readLines splits chunks into lines, handles CRLF and a last line without a newline, and reports an overlong line', async () => {
    async function* chunks() { yield 'a\r\nb'; yield new TextEncoder().encode('c\n'); yield 'd'; }
    const got: Array<string | null> = [];
    for await (const l of readLines(chunks())) got.push(l);
    expect(got).toEqual(['a', 'bc', 'd']);
    async function* long() { yield 'x'.repeat(MAX_LINE_BYTES + 1); yield 'tail\nnext\n'; }
    const got2: Array<string | null> = [];
    for await (const l of readLines(long())) got2.push(l);
    expect(got2).toEqual([null, 'next']);
    const r = run({ fetch: gateway().fetch, input: long() });
    await r.done;
    expect(r.parsed()[0]).toMatchObject({ id: null, error: { code: -32700 } });
  });

  it('pendingCallOf reads only the gateway\'s request_created result: a uuid, isError, and the same id in _meta', () => {
    expect(pendingCallOf(gated(1, APPROVAL, 30))).toEqual({ approvalId: APPROVAL, channels: ['slack'], votesRequired: 1, hookWaitSeconds: 30 });
    expect(pendingCallOf(gated(1, 'not-a-uuid'))).toBeNull();
    expect(pendingCallOf({ result: { structuredContent: { status: 'rejected', approvalId: APPROVAL } } })).toBeNull();
    expect(pendingCallOf({ error: {} })).toBeNull();
    const marks = { isError: true, _meta: { approvalRequired: true, pendingApprovalId: APPROVAL } };
    expect(pendingCallOf({ result: { ...marks, structuredContent: { status: 'request_created', approvalId: APPROVAL, channels: 'slack', hookWaitSeconds: -1, votesRequired: 'x' } } })).toEqual({ approvalId: APPROVAL, channels: [], votesRequired: null, hookWaitSeconds: null });
    // the id in _meta compares case-insensitively (the gateway lower-cases both)
    expect(pendingCallOf({ result: { isError: true, _meta: { approvalRequired: true, pendingApprovalId: APPROVAL.toUpperCase() }, structuredContent: { status: 'request_created', approvalId: APPROVAL } } })).toMatchObject({ approvalId: APPROVAL });
    // a lookalike without the gateway's marks: an upstream's own result
    const sc = { status: 'request_created', approvalId: APPROVAL };
    expect(pendingCallOf({ result: { structuredContent: sc } })).toBeNull();
    expect(pendingCallOf({ result: { isError: true, structuredContent: sc } })).toBeNull();
    expect(pendingCallOf({ result: { isError: false, _meta: marks._meta, structuredContent: sc } })).toBeNull();
    expect(pendingCallOf({ result: { isError: true, _meta: { approvalRequired: 'true', pendingApprovalId: APPROVAL }, structuredContent: sc } })).toBeNull();
    expect(pendingCallOf({ result: { isError: true, _meta: { approvalRequired: true, pendingApprovalId: null }, structuredContent: sc } })).toBeNull();
    expect(pendingCallOf({ result: { isError: true, _meta: { approvalRequired: true, pendingApprovalId: '11111111-2222-4333-8444-555555555555' }, structuredContent: sc } })).toBeNull();
  });

  it('mcp: the flags, the default tool timeout and the usage', async () => {
    expect(parseMcpArgs(['--runtime', 'cursor'])).toEqual({ ok: true, args: { runtime: 'cursor', toolTimeoutSec: null } });
    expect(parseMcpArgs(['--runtime=codex', '--tool-timeout=600'])).toEqual({ ok: true, args: { runtime: 'codex', toolTimeoutSec: 600 } });
    expect(parseMcpArgs(['--help'])).toEqual({ ok: 'help' });
    for (const [args, want] of [[[], '--runtime must be one of'], [['--runtime', 'copilot-cloud-agent'], '--runtime must be one of'], [['--runtime', 'cursor', '--tool-timeout', '0'], '--tool-timeout must be'], [['--runtime', 'cursor', '--tool-timeout', '1.5'], '--tool-timeout must be'], [['--runtime'], '--runtime needs a value'], [['--runtime', 'cursor', '--runtime', 'codex'], 'given twice'], [['--url', 'x'], 'unknown flag --url'], [['cursor'], 'unexpected argument']] as const) {
      const p = parseMcpArgs(args as readonly string[]);
      expect(p.ok).toBe(false);
      expect((p as { error: string }).error).toContain(want);
    }
    const err: string[] = [];
    const out: string[] = [];
    let ran: unknown = null;
    const deps = { loadConfig: () => OK_CONFIG, input: lines(), output: async (t: string) => { out.push(t); }, stderr: (l: string) => err.push(l), run: async (o: unknown) => { ran = o; return 0; } };
    expect(await mcpMain(['--runtime', 'nope'], deps)).toBe(2);
    expect(err.at(-1)).toContain(MCP_USAGE);
    expect(await mcpMain(['--help'], deps)).toBe(0);
    expect(out).toEqual([`${MCP_USAGE}\n`]);
    expect(await mcpMain(['--runtime', 'codex'], deps)).toBe(0);
    expect(ran).toMatchObject({ runtime: 'codex', toolTimeoutSec: 60, config: OK_CONFIG });
    expect(err.at(-1)).toContain("using codex's documented MCP tool timeout, 60s");
    expect(await mcpMain(['--runtime', 'claude-code'], deps)).toBe(0);
    expect(ran).toMatchObject({ toolTimeoutSec: 600 });
    expect(err.at(-1)).toContain('(capped)');
    expect(await mcpMain(['--runtime', 'cursor', '--tool-timeout', '120'], deps)).toBe(0);
    expect(ran).toMatchObject({ runtime: 'cursor', toolTimeoutSec: 120 });
  });
});
