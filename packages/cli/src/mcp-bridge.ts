/**
 * `governagents mcp --runtime <runtime>`: the stdio MCP bridge ("MCP from coding agents" and "The bridge waits like
 * the hook does").
 *
 * A coding-agent runtime starts the bridge as a stdio MCP server (the
 * installer writes the entry, `@governagents/connectors` `mcpBridgeInstall`).
 * The bridge reads newline-delimited JSON-RPC from stdin and POSTs each
 * message or batch, as received, to `<url>/t/<tenant>/mcp`, signed with the
 * agent's Ed25519 key and a fresh nonce (`../hook/transport.ts`, the hook's
 * own signing and its proxy and TLS rules). So every MCP decision carries
 * (agent, key, signature) instead of an unattributed bearer token. Each
 * answer goes back on its own line on stdout; a notification gets none (the
 * gateway answers 202, 204 before; both are no output). A
 * transport failure or an HTTP answer that is not a JSON-RPC response becomes
 * a JSON-RPC error for that id: the bridge never makes up a result. A
 * JSON-RPC error the gateway sends with a 4xx (the MCP 2026-07-28 protocol
 * errors) is passed through as sent: its code, message and data.
 *
 * Configuration comes only from `../hook/config.ts`'s files
 * (`/etc/governagents/config.json`, else the account's `~/.swayantra/config.json`):
 * no `SWAYANTRA_*` variable changes anything, and a url whose host is not the
 * pinned host is refused. A broken configuration answers every request with
 * the reason.
 *
 * Waiting (the hook's wait, `../hook/wait.ts`). When a `tools/call` result
 * carries `structuredContent.status: "request_created"` (1.11) with the
 * gateway's marks (`isError: true`, `_meta.approvalRequired` and the same
 * `_meta.pendingApprovalId`; `pendingCallOf`; a lookalike is passed through
 * and never re-sent), the bridge
 * long-polls the signed status route `GET /t/{slug}/agent/approvals/{id}?wait=25`
 * (1.3) until the shorter of the tenant's wait (`hookWaitSeconds` in the
 * result) and the runtime's MCP tool timeout less 10 s, counted from when the
 * call arrived. Then:
 *   - approved: it re-sends the identical request (same method, params and
 *     id) with `x-swayantra-approval: <id>`, signed with a fresh nonce; the
 *     full pipeline runs again and 1.2's single-use matching consumes the
 *     approval. The client sees only that call's answer. A re-send that is
 *     gated again (the approval was used by another call) waits again, at
 *     most `MAX_WAIT_ROUNDS` times in all;
 *   - rejected or expired: the gated result with the reason, in the 1.11
 *     shape, its `structuredContent.status` now `rejected` or `expired`;
 *   - the deadline, or a status it cannot read: the `request_created` result
 *     unchanged, so the agent can re-run the identical call once approved.
 * While it waits it writes one status line on stderr (never a link token)
 * and a desktop notification; stdout carries only JSON-RPC. Only `tools/call`
 * results are waited on; a batch is answered once every gated call in it has
 * resolved. An `input_required` result (MCP 2026-07-28) passes through
 * unchanged. A `notifications/cancelled` for a
 * call ends its wait and drops its answer (it is still forwarded). When stdin
 * closes, waits end at once with `request_created`, every answer in flight is
 * written, and the bridge exits.
 *
 * The tool timeout is `--tool-timeout` (what the installer writes), else the
 * runtime's recorded default (`mcpToolTimeoutDefault` in
 * `@governagents/connectors/hooks`).
 *
 * MCP 2026-07-28. The gateway negotiates it, so the bridge forwards
 * `server/discover` and every 2026-07-28 request like any other and passes
 * the gateway's answer through (a dual-era client's stdio probe then gets a
 * `DiscoverResult` and stays modern). stdio carries no HTTP headers, so for a
 * single message whose `_meta["io.modelcontextprotocol/protocolVersion"]` is
 * set, the bridge sets the Streamable HTTP request headers from the message
 * itself (`mcpRequestHeaders`): `MCP-Protocol-Version`, `Mcp-Method`, and
 * `Mcp-Name` for `tools/call`, `resources/read` and `prompts/get`. A batch is
 * 2025-03-26 traffic and gets none. The declared client capabilities ride in
 * `_meta` unchanged.
 *
 * Import rule: this file and what it imports are walked by
 * `scripts/lint-hook-imports.mjs` from `./commands/mcp.ts`, with the hook's
 * allowlist: no cedar-wasm, no `@governagents/connectors` or `@governagents/policy`
 * main entry.
 */
import { readFileSync } from 'node:fs';
import { McpHeaderError, mcpHeaderParameters, mcpParameterHeaders, pendingApprovalChannels, REQUEST_CREATED_STATUS, type McpBridgeRuntime } from '@governagents/connectors/hooks';
import { buildTestOverrides, configForRuntime, readAgentKey, type ConfigResult, type HookConfig, type KeyResult } from './hook/config';
import { hookFetch, type HookFetch } from './hook/http-client';
import { composeWaitNotice, processNotifier, whoWasAsked, type Notifier } from './hook/notify';
import { createTransport, MCP_SESSION_HEADER, newInvocationId, oneLine, type McpPostResult, type StatusResult, type Transport } from './hook/transport';
import { expiredReason, rejectedReason, waitDeadlineMs, waitForApproval, type WaitOutcome } from './hook/wait';

export const PROTOCOL_VERSION_META_KEY = 'io.modelcontextprotocol/protocolVersion';
/** A transport failure, an HTTP failure or a broken configuration, for one id. */
export const BRIDGE_ERROR_CODE = -32603;
export const PARSE_ERROR_CODE = -32700;
export const INVALID_REQUEST_CODE = -32600;
/** The largest answer read in full (a larger one is an error, never half a result). */
export const MCP_MAX_BODY_BYTES = 16 * 1024 * 1024;
/** The longest line read from stdin. */
export const MAX_LINE_BYTES = 16 * 1024 * 1024;
/** At most this many waits for one call (an approved re-send can be gated again). */
export const MAX_WAIT_ROUNDS = 3;
/** Requests end this long before the runtime's tool timeout, so their error arrives first. */
export const RESPONSE_MARGIN_MS = 500;

type Id = string | number | null;
type Json = Record<string, unknown>;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isObject = (v: unknown): v is Json => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const hasId = (m: Json): m is Json & { id: string | number } => typeof m.id === 'string' || typeof m.id === 'number';
const idKey = (id: string | number) => JSON.stringify(id);

/** The methods whose `Mcp-Name` header mirrors `params.name` or `params.uri` (2026-07-28 Streamable HTTP, "Standard Request Headers"). */
const NAMED_METHODS: Record<string, 'name' | 'uri'> = { 'tools/call': 'name', 'prompts/get': 'name', 'resources/read': 'uri' };
/** A value that can go in a header as it is: visible ASCII and inner spaces, no edge whitespace, not the Base64 sentinel. */
const headerSafe = (v: string) => /^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(v) && !(v.startsWith('=?base64?') && v.endsWith('?='));
const utf8Base64 = (v: string) => { let bin = ''; for (const b of new TextEncoder().encode(v)) bin += String.fromCharCode(b); return btoa(bin); };

/**
 * The MCP 2026-07-28 Streamable HTTP request headers for one message, from the message itself:
 * none unless it is a single request or notification whose `_meta` names a protocol version. Then
 * `mcp-protocol-version` (that version), `mcp-method`, and for `tools/call`, `resources/read` and
 * `prompts/get` `mcp-name` (`params.name` or `params.uri`; in the `=?base64?…?=` sentinel when the value
 * is not header-safe, "Value Encoding"). A value that cannot be a header is left out, and the gateway
 * answers the request's -32020 itself.
 */
export function mcpRequestHeaders(msg: unknown, inputSchema?: unknown): Record<string, string> {
  if (!isObject(msg) || typeof msg.method !== 'string') return {};
  const params = isObject(msg.params) ? msg.params : null;
  const version = params && isObject(params._meta) ? params._meta[PROTOCOL_VERSION_META_KEY] : undefined;
  if (typeof version !== 'string' || !headerSafe(version)) return {};
  const out: Record<string, string> = { 'mcp-protocol-version': version };
  if (msg.method === 'tools/call') Object.assign(out, mcpParameterHeaders(inputSchema, params?.arguments));
  if (headerSafe(msg.method)) out['mcp-method'] = msg.method;
  const field = NAMED_METHODS[msg.method];
  const name = field && params ? params[field] : undefined;
  if (typeof name === 'string' && name !== '') out['mcp-name'] = headerSafe(name) ? name : `=?base64?${utf8Base64(name)}?=`;
  return out;
}

export function rpcError(id: Id, code: number, message: string, data?: Json): Json {
  return { jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } };
}

/** What a gated `tools/call` result says (1.11's `structuredContent`), or null when it is not one. */
export interface PendingCall {
  approvalId: string;
  channels: string[];
  votesRequired: number | null;
  /** The tenant's wait (`hookWaitSeconds`), null for none. */
  hookWaitSeconds: number | null;
}

/**
 * The pending approval a `tools/call` response carries, or null. Only the gateway's own gated result
 * (1.11, `packages/mcp-gateway/src/pending-result.ts`) is waited on: `isError: true`,
 * `structuredContent.status: "request_created"` with a uuid `approvalId`, and the gateway's legacy
 * `_meta.approvalRequired: true` with `_meta.pendingApprovalId` the same id. A result that only looks
 * like it (an upstream MCP server's own result, which the gateway passes through, and from which it
 * also strips these marks) is passed through, never polled or re-sent: re-sending an allowed call
 * that already ran would run the tool twice.
 */
export function pendingCallOf(response: unknown): PendingCall | null {
  if (!isObject(response) || !isObject(response.result)) return null;
  const result = response.result;
  const sc = result.structuredContent;
  if (!isObject(sc) || sc.status !== REQUEST_CREATED_STATUS || typeof sc.approvalId !== 'string' || !UUID_RE.test(sc.approvalId)) return null;
  const meta = result._meta;
  if (result.isError !== true || !isObject(meta) || meta.approvalRequired !== true || typeof meta.pendingApprovalId !== 'string' || meta.pendingApprovalId.toLowerCase() !== sc.approvalId.toLowerCase()) return null;
  const wait = sc.hookWaitSeconds;
  return {
    approvalId: sc.approvalId.toLowerCase(),
    channels: Array.isArray(sc.channels) ? pendingApprovalChannels(sc.channels.filter((c): c is string => typeof c === 'string')) : [],
    votesRequired: typeof sc.votesRequired === 'number' && Number.isFinite(sc.votesRequired) ? sc.votesRequired : null,
    hookWaitSeconds: typeof wait === 'number' && Number.isFinite(wait) && wait > 0 ? wait : null,
  };
}

/** The gated result after a person decided: the reason as its text, `status` `rejected` or `expired`, the rest of 1.11's shape kept. */
export function decidedResult(response: Json, status: 'rejected' | 'expired', reason: string): Json {
  const result = response.result as Json;
  const sc = result.structuredContent as Json;
  return { ...response, result: { ...result, content: [{ type: 'text', text: reason }], isError: true, structuredContent: { ...sc, status } } };
}

// ---------------------------------------------------------------------------

export interface McpBridgeDeps {
  readKey(keyPath: string): KeyResult;
  readCa(caFile: string): { ok: true; certificates: string[] } | { ok: false; reason: string };
  /** The HTTP client; null is `./hook/http-client.ts` through the config's `proxy` (never the environment's). */
  fetch: HookFetch | null;
  /** Milliseconds on a monotonic clock. */
  now(): number;
  sleep(ms: number): Promise<void>;
  notifier: Notifier | null;
}

export interface McpBridgeOptions {
  runtime: McpBridgeRuntime;
  /** stdin: chunks or lines of newline-delimited JSON-RPC. */
  input: AsyncIterable<string | Uint8Array>;
  /** Writes one line to stdout (the newline included). */
  output: (text: string) => void | Promise<void>;
  /** Writes one status line to stderr. */
  stderr?: (line: string) => void;
  /** `../hook/config.ts`'s `loadHookConfig` result. */
  config: ConfigResult;
  /** The runtime's MCP tool timeout, in seconds. */
  toolTimeoutSec: number;
  deps?: Partial<McpBridgeDeps>;
}

const PEM_CERT = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

function defaultReadCa(caFile: string): { ok: true; certificates: string[] } | { ok: false; reason: string } {
  try {
    const certificates = readFileSync(caFile, 'utf8').match(PEM_CERT) ?? [];
    return certificates.length ? { ok: true, certificates } : { ok: false, reason: `governagents mcp: ${caFile} holds no PEM certificate` };
  } catch {
    return { ok: false, reason: `governagents mcp: cannot read the CA file ${caFile}` };
  }
}

/** The hook's reasons, said by the bridge. */
const asBridge = (reason: string) => reason.replace(/^(?:governagents|swayantra) hook:/, 'governagents mcp:');

/** Splits chunks into lines; a line longer than `MAX_LINE_BYTES` is reported as `null` (a parse error) and skipped. */
export async function* readLines(input: AsyncIterable<string | Uint8Array>): AsyncGenerator<string | null> {
  const decoder = new TextDecoder();
  let buf = '';
  let skipping = false;
  for await (const chunk of input) {
    buf += typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
    for (;;) {
      const nl = buf.indexOf('\n');
      if (nl < 0) break;
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (skipping) { skipping = false; continue; }
      yield line.replace(/\r$/, '');
    }
    if (buf.length > MAX_LINE_BYTES) {
      if (!skipping) yield null;
      skipping = true;
      buf = '';
    }
  }
  buf += decoder.decode();
  if (buf.length > 0 && !skipping) yield buf.replace(/\r$/, '');
}

interface CallState {
  cancelled: boolean;
  abort: AbortController;
}

type Ready = { ok: true; transport: Transport; config: HookConfig } | { ok: false; reason: string };
type Exchange = { ok: true; responses: unknown[] } | { ok: false; error: { code: number; message: string; data?: Json } };

/** Run the bridge until stdin ends; resolves to the exit code (0) once every answer is written. Never throws. */
export async function runMcpBridge(opts: McpBridgeOptions): Promise<number> {
  const stderr = opts.stderr ?? ((line: string) => { try { process.stderr.write(`${line}\n`); } catch { /* stderr closed */ } });
  const deps: McpBridgeDeps = {
    readKey: (p) => readAgentKey(p),
    readCa: defaultReadCa,
    fetch: null,
    now: () => performance.now(),
    sleep: (ms) => new Promise<void>((r) => setTimeout(r, Math.max(0, ms))),
    notifier: null,
    ...opts.deps,
  };
  const notifier = deps.notifier ?? processNotifier({ status: stderr, desktop: buildTestOverrides()?.desktopNotifications !== false });
  const toolTimeoutMs = opts.toolTimeoutSec * 1000;
  const closing = new AbortController();
  const states = new Map<string, CallState[]>();
  const inflight = new Set<Promise<void>>();
  const toolSchemas = new Map<string, unknown>();
  const headersFor = (request: unknown) => {
    const name = isObject(request) && isObject(request.params) ? request.params.name : undefined;
    return mcpRequestHeaders(request, typeof name === 'string' ? toolSchemas.get(name) : undefined);
  };

  // Writes are serialized, one message per line, and awaited before the bridge exits.
  let writing: Promise<void> = Promise.resolve();
  const write = (msg: unknown) => {
    const line = `${JSON.stringify(msg)}\n`;
    writing = writing.then(() => opts.output(line)).catch(() => { /* stdout closed: the client is gone */ });
  };

  const ready: Ready = (() => {
    if (!opts.config.ok) return { ok: false, reason: asBridge(opts.config.reason) };
    // Signed as the runtime's own agent when the config names one (`runtimeAgents`), as `governagents hook` signs.
    const config = configForRuntime(opts.config.config, opts.runtime);
    const key = deps.readKey(config.keyPath);
    if (!key.ok) return { ok: false, reason: asBridge(key.reason) };
    let extraCa: string[] = [];
    if (config.caFile) {
      const ca = deps.readCa(config.caFile);
      if (!ca.ok) return { ok: false, reason: asBridge(ca.reason) };
      extraCa = ca.certificates;
    }
    const fetch = deps.fetch ?? hookFetch(config.proxy ?? null, { maxBodyBytes: MCP_MAX_BODY_BYTES + 1 });
    const transport = createTransport({ config, runtime: opts.runtime, privateKeyPem: key.pem, invocationId: newInvocationId(), now: () => deps.now(), fetch, proxy: config.proxy ?? null, extraCa, sleep: (ms) => deps.sleep(ms) });
    return { ok: true, transport, config };
  })();
  if (!ready.ok) stderr(`${ready.reason}; every request is answered with this error`);

  // One bridge is one session of the client that started it.
  const sessionId = `mcp-${newInvocationId()}`;

  /** POST one body (with the 2026-07-28 headers of its message, `mcpRequestHeaders`); the answer as JSON-RPC responses, or the error every id of it gets. */
  async function exchange(transport: Transport, body: string, deadlineAt: number, approvalId: string | null = null, headers: Record<string, string> = {}): Promise<Exchange> {
    let r: McpPostResult;
    try { r = await transport.postMcp(body, { approvalId, deadlineAt, headers: { ...headers, [MCP_SESSION_HEADER]: sessionId } }); } catch { r = { ok: false, failure: { class: 'local', reason: 'governagents mcp: the request failed' } }; }
    if (!r.ok) return { ok: false, error: { code: BRIDGE_ERROR_CODE, message: asBridge(r.failure.reason), data: { swayantra: { failure: r.failure.class } } } };
    if ((r.status === 202 || r.status === 204) && r.text.trim() === '') return { ok: true, responses: [] };
    let parsed: unknown;
    const tooLarge = r.text.length > MCP_MAX_BODY_BYTES;
    try { parsed = tooLarge ? undefined : JSON.parse(r.text); } catch { parsed = undefined; }
    if (r.status >= 200 && r.status <= 299) {
      if (Array.isArray(parsed)) return { ok: true, responses: parsed };
      if (isObject(parsed)) return { ok: true, responses: [parsed] };
      return { ok: false, error: { code: BRIDGE_ERROR_CODE, message: `governagents mcp: the control plane answered HTTP ${r.status} ${tooLarge ? `with more than ${MCP_MAX_BODY_BYTES} bytes` : 'without a JSON-RPC response'}`, data: { swayantra: { failure: 'http', status: r.status } } } };
    }
    // A JSON-RPC error body (the gateway's 400 and 404 MCP 2026-07-28 errors: -32020, -32022 with its
    // `supported` list, -32602, -32601) is passed through as sent, so a stdio client reads the same error an
    // HTTP client would and retries with a supported version.
    if (isObject(parsed) && parsed.jsonrpc === '2.0' && isObject(parsed.error) && typeof parsed.error.code === 'number' && typeof parsed.error.message === 'string') {
      const e = parsed.error;
      return { ok: false, error: { code: e.code as number, message: e.message as string, ...(e.data !== undefined ? { data: e.data as Json } : {}) } };
    }
    const detail = isObject(parsed) ? oneLine([parsed.error, parsed.message].filter((x) => typeof x === 'string' && x).join(': ')) : '';
    return { ok: false, error: { code: BRIDGE_ERROR_CODE, message: `governagents mcp: the control plane answered HTTP ${r.status}${detail ? `: ${detail}` : ''}`, data: { swayantra: { failure: 'http', status: r.status } } } };
  }

  /** The answer for one request out of an exchange: its response by id, else the exchange's error. */
  function answerFor(req: Json & { id: string | number }, x: Exchange, only: boolean): Json {
    if (!x.ok) return rpcError(req.id, x.error.code, x.error.message, x.error.data);
    const byId = x.responses.find((r) => isObject(r) && (r.id === req.id));
    if (isObject(byId)) return byId;
    // One request, one response (a server that echoed a null id): it is that request's answer.
    if (only && x.responses.length === 1 && isObject(x.responses[0])) return { ...(x.responses[0] as Json), id: req.id };
    return rpcError(req.id, BRIDGE_ERROR_CODE, 'governagents mcp: the control plane sent no answer for this request', { swayantra: { failure: 'http' } });
  }

  const raced = <T>(p: Promise<T>, signal: AbortSignal, onAbort: T): Promise<T> => {
    if (signal.aborted) return Promise.resolve(onAbort);
    return new Promise<T>((resolve) => {
      const stop = () => resolve(onAbort);
      signal.addEventListener('abort', stop, { once: true });
      p.then((v) => { signal.removeEventListener('abort', stop); resolve(v); }, () => { signal.removeEventListener('abort', stop); resolve(onAbort); });
    });
  };

  /** Wait on a gated `tools/call`, re-send it once approved; the answer to write, or null when the client cancelled it. */
  async function settle(transport: Transport, req: Json & { id: string | number }, body: string, first: Json, receivedAt: number, state: CallState): Promise<Json | null> {
    const params = isObject(req.params) ? req.params : {};
    const tool = oneLine(typeof params.name === 'string' ? params.name : 'tools/call', 80);
    const signal = AbortSignal.any([state.abort.signal, closing.signal]);
    let current = first;
    for (let round = 0; round < MAX_WAIT_ROUNDS; round++) {
      const p = pendingCallOf(current);
      if (!p) return current;
      const deadlineAt = receivedAt + waitDeadlineMs(opts.toolTimeoutSec, p.hookWaitSeconds);
      const left = deadlineAt - deps.now();
      if (left <= 0) {
        stderr(`governagents mcp: ${tool} needs approval ${p.approvalId} (${whoWasAsked(p.channels, p.votesRequired)}); the ${opts.toolTimeoutSec}s tool timeout leaves no time to wait, so the call returns request_created`);
        return current;
      }
      const notice = composeWaitNotice({ runtime: opts.runtime, toolName: tool, approvalId: p.approvalId, channels: p.channels, votesRequired: p.votesRequired, waitSeconds: left / 1000 });
      try {
        notifier.notify({ ...notice, statusLine: `governagents mcp: ${tool} is waiting up to ${Math.max(0, Math.round(left / 1000))}s for approval ${p.approvalId} (${whoWasAsked(p.channels, p.votesRequired)})` });
      } catch { /* a notice never fails the call */ }
      const aborted: StatusResult = { ok: false, failure: { class: 'local', reason: 'governagents mcp: the wait ended' } };
      const outcome: WaitOutcome = await waitForApproval({
        approvalId: p.approvalId,
        deadlineAt,
        // Once the client cancelled the call or stdin closed, the clock reads "past the deadline", so the loop ends.
        now: () => (signal.aborted ? Number.POSITIVE_INFINITY : deps.now()),
        sleep: (ms) => raced(deps.sleep(ms), signal, undefined),
        poll: (id, o) => raced(transport.approvalStatus(id, o), signal, aborted),
      });
      if (state.cancelled) return null;
      if (closing.signal.aborted) return current;
      switch (outcome.kind) {
        case 'approved': {
          stderr(`governagents mcp: approval ${p.approvalId} approved; sending the identical ${tool} call again`);
          const x = await exchange(transport, body, receivedAt + toolTimeoutMs - RESPONSE_MARGIN_MS, p.approvalId, headersFor(req));
          if (state.cancelled) return null;
          current = answerFor(req, x, true);
          continue;
        }
        case 'rejected':
          stderr(`governagents mcp: approval ${p.approvalId} was rejected; ${tool} did not run`);
          return decidedResult(current, 'rejected', rejectedReason(p.approvalId, outcome.status.rejectionReason));
        case 'expired':
          stderr(`governagents mcp: approval ${p.approvalId} expired; ${tool} did not run`);
          return decidedResult(current, 'expired', expiredReason(p.approvalId));
        case 'deadline':
          stderr(`governagents mcp: no decision on approval ${p.approvalId} before the tool timeout; ${tool} returns request_created`);
          return current;
        case 'failed':
          stderr(`governagents mcp: could not read approval ${p.approvalId} (${asBridge(outcome.failure.reason)}); ${tool} returns request_created`);
          return current;
      }
    }
    if (pendingCallOf(current)) stderr(`governagents mcp: ${tool} was gated again after ${MAX_WAIT_ROUNDS} approvals; it returns request_created`);
    return current;
  }

  function track(id: string | number): CallState {
    const s: CallState = { cancelled: false, abort: new AbortController() };
    const k = idKey(id);
    states.set(k, [...(states.get(k) ?? []), s]);
    return s;
  }
  function untrack(id: string | number, s: CallState) {
    const k = idKey(id);
    const left = (states.get(k) ?? []).filter((x) => x !== s);
    if (left.length) states.set(k, left);
    else states.delete(k);
  }
  function cancel(params: unknown) {
    const id = isObject(params) ? params.requestId : undefined;
    if (typeof id !== 'string' && typeof id !== 'number') return;
    for (const s of states.get(idKey(id)) ?? []) { s.cancelled = true; s.abort.abort(); }
  }

  /** One line: a message or a batch. Everything synchronous happens before the first await, so a later cancel finds the call. */
  async function handle(text: string | null, receivedAt: number): Promise<void> {
    if (text === null) { write(rpcError(null, PARSE_ERROR_CODE, `Parse error: a line longer than ${MAX_LINE_BYTES} bytes`)); return; }
    if (text.trim() === '') return;
    let msg: unknown;
    try { msg = JSON.parse(text); } catch { write(rpcError(null, PARSE_ERROR_CODE, 'Parse error')); return; }
    const batch = Array.isArray(msg);
    const items: unknown[] = batch ? (msg as unknown[]) : [msg];
    if (items.length === 0) { write(rpcError(null, INVALID_REQUEST_CODE, 'Invalid Request: an empty batch')); return; }
    const answers: Array<Json | null | undefined> = new Array(items.length);
    const forward: number[] = [];
    items.forEach((it, i) => {
      if (!isObject(it) || typeof it.method !== 'string') {
        // A response from the client (the bridge sends no requests) or junk: an error for a request-shaped item only.
        if (!(isObject(it) && ('result' in it || 'error' in it))) answers[i] = rpcError(isObject(it) && hasId(it) ? it.id : null, INVALID_REQUEST_CODE, 'Invalid Request');
        return;
      }
      if (it.method === 'notifications/cancelled') cancel(it.params);
      forward.push(i);
    });
    const tracked = new Map<number, CallState>();
    for (const i of forward) { const it = items[i] as Json; if (hasId(it)) tracked.set(i, track(it.id)); }
    try {
      if (forward.length > 0) {
        if (!ready.ok) {
          for (const i of forward) { const it = items[i] as Json; if (hasId(it)) answers[i] = rpcError(it.id, BRIDGE_ERROR_CODE, ready.reason, { swayantra: { failure: 'config' } }); }
        } else {
          const subset = forward.map((i) => items[i]);
          const body = forward.length === items.length ? text.trim() : JSON.stringify(batch ? subset : subset[0]);
          // A single message carries its own 2026-07-28 headers; a batch is 2025-03-26 traffic and gets none.
          let x: Exchange;
          try { x = await exchange(ready.transport, body, receivedAt + toolTimeoutMs - RESPONSE_MARGIN_MS, null, batch ? {} : headersFor(items[0])); }
          catch (error) {
            if (!(error instanceof McpHeaderError)) throw error;
            stderr(`governagents mcp: ${error.reason}`);
            x = { ok: false, error: { code: -32602, message: error.reason } };
          }
          const only = forward.filter((i) => hasId(items[i] as Json)).length === 1;
          await Promise.all(forward.map(async (i) => {
            const it = items[i] as Json;
            if (!hasId(it)) return;
            const answer = answerFor(it, x, only);
            if (it.method === 'tools/list' && isObject(answer.result) && Array.isArray(answer.result.tools)) {
              answer.result.tools = answer.result.tools.filter((tool: unknown) => {
                if (!isObject(tool) || typeof tool.name !== 'string') return false;
                try { mcpHeaderParameters(tool.inputSchema); toolSchemas.set(tool.name, tool.inputSchema); return true; }
                catch (error) {
                  if (!(error instanceof McpHeaderError)) throw error;
                  toolSchemas.delete(tool.name);
                  stderr(`governagents mcp: excluded tool ${oneLine(tool.name)}: ${error.reason}`);
                  return false;
                }
              });
            }
            const state = tracked.get(i)!;
            if (it.method === 'tools/call' && pendingCallOf(answer)) {
              // The identical request, alone: a batch's other items must not run again.
              const single = batch ? JSON.stringify(it) : text.trim();
              answers[i] = await settle(ready.transport, it, single, answer, receivedAt, state);
            } else answers[i] = answer;
            if (state.cancelled) answers[i] = null;
          }));
        }
      }
    } finally {
      for (const [i, s] of tracked) untrack((items[i] as Json & { id: string | number }).id, s);
    }
    const out = answers.filter((a): a is Json => isObject(a));
    if (out.length === 0) return;
    write(batch ? out : out[0]);
  }

  try {
    for await (const line of readLines(opts.input)) {
      const task = handle(line, deps.now()).catch(() => { /* handle never throws; a bug here must not end the bridge */ });
      inflight.add(task);
      void task.finally(() => inflight.delete(task));
    }
  } catch {
    // stdin failed: treat it as closed.
  }
  // stdin closed: end every wait now (each returns request_created), write what is in flight, exit.
  closing.abort();
  while (inflight.size > 0) await Promise.allSettled([...inflight]);
  await writing;
  return 0;
}
