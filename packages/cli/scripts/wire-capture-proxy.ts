#!/usr/bin/env bun
/**
 * wire-capture-proxy — the capturing proxy.4c2's network-capture run ("A capture of the hook's network traffic shows no raw secret, file content or tool output";
 * `ops/runbooks/live-harness-staging.md`, section 14). Staging, local and test runs only; it
 * never belongs in front of production.
 *
 *   bun packages/cli/scripts/wire-capture-proxy.ts serve --cert <leaf.pem> --key <leaf-key.pem> \
 *     [--port 18090] [--out /tmp/sy-wire.ndjson] [--upstream-ca <ca.pem>]
 *   bun packages/cli/scripts/wire-capture-proxy.ts check --capture /tmp/sy-wire.ndjson --seeds <file> [--agent-definition-seeds <file>] [--json]
 *
 * `serve`: an HTTP CONNECT proxy that terminates the hook's TLS with `--cert`/`--key` (a leaf for
 * the control plane's host, signed by a CA the hook's config trusts through `caFile`), records
 * every request it decrypts (method, host, path, headers, body) as one NDJSON line in `--out`,
 * and forwards it over TLS to the real control plane (verified against the system roots, or
 * `--upstream-ca`), passing the answer back unchanged. Point the hook at it with
 * `"proxy": "http://127.0.0.1:18090"` and `"caFile": "<ca.pem>"` in the hook's config. One request
 * per tunnel (the hook sends `connection: close`).
 *
 * `check`: reads a capture and the seeds (one value per line: the fake secrets, file-content and
 * tool-output markers the run planted) and fails (exit 1) when any seed appears in any request's
 * body or headers, when a hook POST carries a never-sent field (`WIRE_NEVER_SENT`, workspace roots,
 * attachments), or when an excerpt is over 512 bytes. It prints one line per problem, then the
 * counts. The CLI's `hook-wire-payload.test.ts` runs the same `checkCapture` against the compiled
 * hook through this proxy. `--agent-definition-seeds` names the markers of
 * the agent definition files the run wrote whole; they may appear only inside a hook POST's
 * `swayantra_agent_definitions`, the one exception to the criterion (`hook-agent-definitions.test.ts`).
 */
import { appendFileSync, readFileSync } from 'node:fs';
import * as https from 'node:https';
import * as net from 'node:net';
import * as tls from 'node:tls';
import { createServer, type IncomingMessage } from 'node:http';
import { isWireContentSummary, parseWireAgentDefinitions, WIRE_AGENT_DEFINITIONS_FIELD, WIRE_EXCERPT_MAX_BYTES, WIRE_NEVER_SENT } from '@governagents/connectors/hooks';

/** One request the proxy decrypted. */
export interface CapturedRequest {
  ts: string;
  method: string;
  /** `host:port` of the CONNECT. */
  host: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}

export interface CaptureProxy {
  /** `http://127.0.0.1:<port>`, for the hook's `proxy`. */
  url: string;
  port: number;
  stop(): void;
}

/** The largest request the proxy reads (a hook body is far smaller). */
const MAX_REQUEST_BYTES = 8 * 1024 * 1024;

interface ParsedRequest { method: string; path: string; headers: Record<string, string>; body: Buffer }

/** One HTTP/1.1 request read from a socket: the head up to CRLF CRLF, then `content-length` bytes. */
function readRequest(sock: tls.TLSSocket): Promise<ParsedRequest> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    let head: { method: string; path: string; headers: Record<string, string>; bodyStart: number; length: number } | null = null;
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > MAX_REQUEST_BYTES) { cleanup(); reject(new Error('request too large')); return; }
      if (!head) {
        const end = buf.indexOf('\r\n\r\n');
        if (end < 0) return;
        const lines = buf.subarray(0, end).toString('latin1').split('\r\n');
        const [method = '', path = ''] = lines[0]!.split(' ');
        const headers: Record<string, string> = {};
        for (const l of lines.slice(1)) {
          const i = l.indexOf(':');
          if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
        }
        head = { method, path, headers, bodyStart: end + 4, length: Number(headers['content-length'] ?? '0') || 0 };
      }
      if (buf.length - head.bodyStart >= head.length) {
        cleanup();
        resolve({ method: head.method, path: head.path, headers: head.headers, body: buf.subarray(head.bodyStart, head.bodyStart + head.length) });
      }
    };
    const onError = (err: Error) => { cleanup(); reject(err); };
    const cleanup = () => { sock.off('data', onData); sock.off('error', onError); };
    sock.on('data', onData);
    sock.on('error', onError);
  });
}

/** Forward one request to `host:port` over verified TLS; the answer's status, headers and body. */
function forward(host: string, port: number, req: ParsedRequest, ca: string[] | undefined): Promise<{ status: number; headers: Record<string, string | string[]>; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const headers = { ...req.headers, connection: 'close' };
    const out = https.request({ host, port, method: req.method, path: req.path, headers, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: true, agent: false, ...(ca ? { ca } : {}) }, (res: IncomingMessage) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 502, headers: res.headers as Record<string, string | string[]>, body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    out.on('error', reject);
    out.end(req.body);
  });
}

/** Start the proxy (see the file comment). `onRequest` gets every decrypted request, before it is forwarded. */
export async function startCaptureProxy(opts: { cert: string; key: string; port?: number; upstreamCa?: string[]; onRequest(r: CapturedRequest): void }): Promise<CaptureProxy> {
  const terminators = new Map<string, tls.Server>();
  // One TLS terminator per CONNECT target, so each knows where its requests go.
  const terminatorFor = async (target: string): Promise<number> => {
    let srv = terminators.get(target);
    if (!srv) {
      const [host, portText] = target.split(':');
      const upstreamPort = Number(portText || 443);
      srv = tls.createServer({ cert: opts.cert, key: opts.key }, (sock) => {
        void (async () => {
          try {
            const req = await readRequest(sock);
            opts.onRequest({ ts: new Date().toISOString(), method: req.method, host: target, path: req.path, headers: req.headers, body: req.body.toString('utf8') });
            const res = await forward(host!, upstreamPort, req, opts.upstreamCa);
            const lines = [`HTTP/1.1 ${res.status} ${res.status < 400 ? 'OK' : 'Error'}`];
            for (const [k, v] of Object.entries(res.headers)) {
              if (k === 'transfer-encoding' || k === 'connection' || k === 'content-length') continue;
              for (const one of Array.isArray(v) ? v : [v]) lines.push(`${k}: ${one}`);
            }
            lines.push(`content-length: ${res.body.length}`, 'connection: close', '', '');
            sock.end(Buffer.concat([Buffer.from(lines.join('\r\n'), 'latin1'), res.body]));
          } catch {
            sock.destroy();
          }
        })();
      });
      await new Promise<void>((r) => srv!.listen(0, '127.0.0.1', () => r()));
      terminators.set(target, srv);
    }
    return (srv.address() as net.AddressInfo).port;
  };
  const server = createServer((_req, res) => { res.writeHead(405).end('CONNECT only\n'); });
  server.on('connect', (req, client: net.Socket, head: Buffer) => {
    const target = String(req.url ?? '');
    void terminatorFor(target).then((port) => {
      const inner = net.connect(port, '127.0.0.1', () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) inner.write(head);
        client.pipe(inner);
        inner.pipe(client);
      });
      const close = () => { client.destroy(); inner.destroy(); };
      inner.on('error', close);
      client.on('error', close);
    }, () => client.destroy());
  });
  await new Promise<void>((r) => server.listen(opts.port ?? 0, '127.0.0.1', () => r()));
  const port = (server.address() as net.AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    stop: () => {
      server.close();
      for (const t of terminators.values()) t.close();
    },
  };
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

export interface CaptureCheck {
  ok: boolean;
  problems: string[];
  requests: number;
  hookPosts: number;
}

/** Every key anywhere in a JSON value. */
function keysOf(v: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(v)) for (const x of v) keysOf(x, out);
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.add(k); keysOf(x, out); }
  return out;
}

function excerptsOf(v: unknown, out: string[] = []): string[] {
  if (isWireContentSummary(v)) out.push(...(v.excerpts ?? []));
  else if (Array.isArray(v)) for (const x of v) excerptsOf(x, out);
  else if (v && typeof v === 'object') for (const x of Object.values(v)) excerptsOf(x, out);
  return out;
}

export interface CaptureCheckOptions {
  /**
   * Markers planted in the agent
   * definition files the run writes whole. Such a marker may appear only in a hook POST, and only inside
   * `swayantra_agent_definitions` (the one place a file's text leaves the laptop whole), whose report must parse
   * (`parseWireAgentDefinitions`). Anywhere else (another field, a header, any other request) is a problem. The ordinary
   * seeds stay forbidden everywhere, that field included: an agent definition holding a secret is never sent.
   */
  agentDefinitionSeeds?: readonly string[];
}

/**
 * The assertion over a capture: no seed in any request's body or headers; no never-sent field
 * (nor `workspace_roots`, `attachments`) in a hook POST; every excerpt within 512 bytes. Seeds
 * shorter than 8 characters are refused (they would match by chance). `agentDefinitionSeeds`
 * may appear only inside a hook POST's well-formed `swayantra_agent_definitions` field.
 */
export function checkCapture(records: readonly CapturedRequest[], seeds: readonly string[], opts: CaptureCheckOptions = {}): CaptureCheck {
  const problems: string[] = [];
  const usable = seeds.filter((s) => s.length >= 8);
  if (usable.length !== seeds.length) problems.push(`${seeds.length - usable.length} seed(s) shorter than 8 characters were refused`);
  const definitionSeeds = (opts.agentDefinitionSeeds ?? []).filter((s) => s.length >= 8);
  if (definitionSeeds.length !== (opts.agentDefinitionSeeds ?? []).length) problems.push(`${(opts.agentDefinitionSeeds ?? []).length - definitionSeeds.length} agent definition seed(s) shorter than 8 characters were refused`);
  let hookPosts = 0;
  const dropped = [...WIRE_NEVER_SENT, 'workspace_roots', 'attachments'];
  for (const [i, r] of records.entries()) {
    const where = `request ${i + 1} (${r.method} ${r.path})`;
    const headers = Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
    for (const s of usable) {
      if (r.body.includes(s)) problems.push(`${where}: the body holds a seed (${s.slice(0, 6)}…)`);
      if (headers.includes(s)) problems.push(`${where}: a header holds a seed (${s.slice(0, 6)}…)`);
    }
    const hookPost = r.method === 'POST' && /\/hooks\/[^/]+$/.test(r.path);
    let json: unknown;
    let parsed = false;
    if (hookPost) { try { json = JSON.parse(r.body); parsed = true; } catch { /* reported below */ } }
    // What of the request lies outside the agent definition report (the whole body when it has none).
    let outside = r.body;
    if (parsed && json && typeof json === 'object' && !Array.isArray(json) && Object.prototype.hasOwnProperty.call(json, WIRE_AGENT_DEFINITIONS_FIELD)) {
      const { [WIRE_AGENT_DEFINITIONS_FIELD]: report, ...rest } = json as Record<string, unknown>;
      outside = JSON.stringify(rest);
      if (!parseWireAgentDefinitions(report).ok) problems.push(`${where}: the agent definition report is malformed`);
    }
    for (const s of definitionSeeds) {
      if (outside.includes(s)) problems.push(`${where}: an agent definition seed is outside ${WIRE_AGENT_DEFINITIONS_FIELD} (${s.slice(0, 6)}…)`);
      if (headers.includes(s)) problems.push(`${where}: a header holds an agent definition seed (${s.slice(0, 6)}…)`);
    }
    if (hookPost) {
      hookPosts += 1;
      if (!parsed) { problems.push(`${where}: the body is not JSON`); continue; }
      const keys = keysOf(json);
      for (const k of dropped) if (keys.has(k)) problems.push(`${where}: a never-sent field was sent (${k})`);
      for (const e of excerptsOf(json)) if (Buffer.byteLength(e, 'utf8') > WIRE_EXCERPT_MAX_BYTES) problems.push(`${where}: an excerpt is ${Buffer.byteLength(e, 'utf8')} bytes, over ${WIRE_EXCERPT_MAX_BYTES}`);
    }
  }
  return { ok: problems.length === 0, problems, requests: records.length, hookPosts };
}

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const mode = argv[0];
  if (mode === 'serve') {
    const cert = arg(argv, 'cert');
    const key = arg(argv, 'key');
    if (!cert || !key) { console.error('wire-capture-proxy serve: --cert and --key are required'); process.exit(2); }
    const out = arg(argv, 'out') ?? '/tmp/sy-wire.ndjson';
    const ca = arg(argv, 'upstream-ca');
    const proxy = await startCaptureProxy({
      cert: readFileSync(cert, 'utf8'),
      key: readFileSync(key, 'utf8'),
      port: Number(arg(argv, 'port') ?? '18090'),
      ...(ca ? { upstreamCa: [readFileSync(ca, 'utf8')] } : {}),
      onRequest: (r) => {
        appendFileSync(out, `${JSON.stringify(r)}\n`, { mode: 0o600 });
        process.stderr.write(`wire-capture-proxy: ${r.method} ${r.host}${r.path} ${Buffer.byteLength(r.body)} bytes\n`);
      },
    });
    process.stderr.write(`wire-capture-proxy: listening on ${proxy.url}, writing ${out}\n`);
  } else if (mode === 'check') {
    const capture = arg(argv, 'capture');
    const seedsFile = arg(argv, 'seeds');
    if (!capture || !seedsFile) { console.error('wire-capture-proxy check: --capture and --seeds are required'); process.exit(2); }
    const records = readFileSync(capture, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l) as CapturedRequest);
    const seeds = readFileSync(seedsFile, 'utf8').split('\n').map((s) => s.trim()).filter(Boolean);
    // Markers of the agent definition files the run wrote whole, allowed only inside swayantra_agent_definitions.
    const definitionsFile = arg(argv, 'agent-definition-seeds');
    const agentDefinitionSeeds = definitionsFile ? readFileSync(definitionsFile, 'utf8').split('\n').map((s) => s.trim()).filter(Boolean) : [];
    const r = checkCapture(records, seeds, { agentDefinitionSeeds });
    if (argv.includes('--json')) console.log(JSON.stringify(r, null, 2));
    else {
      for (const p of r.problems) console.error(`wire-capture-proxy: ${p}`);
      console.log(`wire-capture-proxy: ${r.requests} request(s), ${r.hookPosts} hook POST(s), ${r.problems.length} problem(s): ${r.ok ? 'ok' : 'FAILED'}`);
    }
    process.exit(r.ok ? 0 : 1);
  } else {
    console.error('usage: wire-capture-proxy.ts serve --cert <pem> --key <pem> [--port 18090] [--out file] [--upstream-ca <pem>] | check --capture <file> --seeds <file> [--agent-definition-seeds <file>] [--json]');
    process.exit(2);
  }
}
