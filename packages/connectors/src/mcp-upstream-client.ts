/**
 * JSON-RPC client for upstream MCP servers.
 *
 * Two callers, two paths:
 *
 * - The control plane's governed gateway (`callGovernedUpstreamTool`) calls a
 *   URL a tenant admin stored, so it uses `callUpstreamToolGuarded`: every call
 *   goes through the outbound destination guard. The name is
 *   resolved once per hop, the connection is pinned to the vetted address,
 *   redirects are re-checked hop by hop (same origin only), and a failure is a
 *   fixed `UpstreamCallError` reason: never the upstream's text, so an upstream
 *   error body or JSON-RPC error message reaches no caller, call record, audit
 *   entry or action bundle.
 * - The single-tenant OSS proxy (`apps/proxy`) calls upstreams its operator
 *   listed in its own config file (often on localhost), so it keeps
 *   `callUpstreamTool` / `listUpstreamTools` with a plain `fetch`.
 *
 * Open boundary: `apps/proxy` imports this module, so it imports only open
 * packages (`@governagents/policy`), never tenant or integrations code.
 */
import { guardedFetch, type GuardedFetchOptions, type GuardedFetchReason } from '@governagents/policy/destination';
import { encodeMcpHeaderValue, McpHeaderError, mcpHeaderParameters, mcpParameterHeaders } from '@governagents/connectors/mcp-headers';

export interface UpstreamJsonRpcRequest {
  jsonrpc: '2.0';
  id: string;
  method: string;
  params?: unknown;
}

export interface UpstreamJsonRpcResponse<T = unknown> {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: T;
  error?: { code: number; message: string; data?: unknown };
}

export interface UpstreamToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export interface UpstreamCallOptions {
  inputSchema?: unknown;
  url: string;
  toolName: string;
  arguments: Record<string, unknown>;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export async function listUpstreamTools(
  url: string,
  headers: Record<string, string> = {},
  fetchImpl: typeof fetch = fetch,
): Promise<UpstreamToolDescriptor[]> {
  const result = await invokeJsonRpc<{ tools?: UpstreamToolDescriptor[] }>(
    url,
    { jsonrpc: '2.0', id: crypto.randomUUID(), method: 'tools/list' },
    headers,
    fetchImpl,
  );
  return Array.isArray(result.tools) ? result.tools.filter((tool) => {
    try { mcpHeaderParameters(tool.inputSchema); return true; }
    catch (error) {
      if (!(error instanceof McpHeaderError)) throw error;
      console.warn(`[mcp-client] excluded invalid x-mcp-header tool: ${error.reason}`);
      return false;
    }
  }) : [];
}

export async function callUpstreamTool(options: UpstreamCallOptions): Promise<unknown> {
  return invokeJsonRpc(
    options.url,
    {
      jsonrpc: '2.0',
      id: crypto.randomUUID(),
      method: 'tools/call',
      params: { name: options.toolName, arguments: options.arguments },
    },
    { ...options.headers, 'mcp-method': 'tools/call', 'mcp-name': encodeMcpHeaderValue(options.toolName), ...mcpParameterHeaders(options.inputSchema, options.arguments) },
    options.fetchImpl ?? fetch,
  );
}

async function invokeJsonRpc<T>(
  url: string,
  request: UpstreamJsonRpcRequest,
  headers: Record<string, string>,
  fetchImpl: typeof fetch,
): Promise<T> {
  const response = await fetchImpl(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      ...headers,
    },
    body: JSON.stringify(request),
  });
  if (!response.ok) {
    throw new Error(`upstream HTTP ${response.status}`);
  }
  const body = await response.json() as UpstreamJsonRpcResponse<T>;
  if (body.error) {
    throw new Error(`upstream MCP error ${body.error.code}: ${body.error.message}`);
  }
  return body.result as T;
}

// ---------------------------------------------------------------------------
// The guarded path (the control plane's gateway)
// ---------------------------------------------------------------------------

/** How long one guarded upstream call may take, resolution and redirects included. */
export const UPSTREAM_TIMEOUT_MS = 60_000;
/** The largest upstream answer read; a larger one is refused (`response-too-large`), never cut. */
export const UPSTREAM_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

/**
 * Why a guarded upstream call failed. Fixed strings: safe to return to the
 * caller and to store. The guard's reasons, a non-2xx status, an answer too
 * large or not a JSON-RPC object, or a JSON-RPC error's numeric code. The
 * upstream's own text never appears.
 */
export type UpstreamFailure = GuardedFetchReason | 'response-too-large' | 'invalid-response' | 'streaming-unsupported' | `HTTP ${number}` | `MCP error ${number}` | 'MCP error';

export class UpstreamCallError extends Error {
  /** `sent` is false only when nothing of the call left this server, so it cannot have taken effect. */
  constructor(readonly reason: UpstreamFailure, readonly sent?: false) {
    super(`upstream ${reason}`);
    this.name = 'UpstreamCallError';
  }
}

export interface GuardedUpstreamCallOptions {
  inputSchema?: unknown;
  url: string;
  toolName: string;
  arguments: Record<string, unknown>;
  headers?: Record<string, string>;
  /** The guard's switches and network (`allowHttp`, `allowPrivate`, `resolve`, `transport`). Omitted fields are the strict default. */
  guard?: Omit<GuardedFetchOptions, 'timeoutMs' | 'maxBodyBytes'>;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

/** `tools/call` on a tenant-set upstream, through the outbound destination guard. Every upstream failure is an `UpstreamCallError`. */
export async function callUpstreamToolGuarded(options: GuardedUpstreamCallOptions): Promise<unknown> {
  return invokeJsonRpcGuarded(
    options.url,
    { jsonrpc: '2.0', id: crypto.randomUUID(), method: 'tools/call', params: { name: options.toolName, arguments: options.arguments } },
    { ...options, headers: { ...options.headers, 'mcp-method': 'tools/call', 'mcp-name': encodeMcpHeaderValue(options.toolName), ...mcpParameterHeaders(options.inputSchema, options.arguments) } },
  );
}

/** The most pages of a tenant-set server's tool list read in one go; a server that keeps paging is cut there. */
export const UPSTREAM_TOOL_LIST_PAGES = 50;
/** How long reading a whole tool list may take, every page included. */
export const UPSTREAM_LIST_TIMEOUT_MS = 10_000;

/** `tools/list` on a tenant-set upstream, every page, through the outbound destination guard. Every upstream failure is an `UpstreamCallError`. */
export async function listUpstreamToolsGuarded(options: Pick<GuardedUpstreamCallOptions, 'url' | 'headers' | 'guard' | 'timeoutMs' | 'maxResponseBytes'>): Promise<UpstreamToolDescriptor[]> {
  const tools: UpstreamToolDescriptor[] = [];
  const deadline = Date.now() + (options.timeoutMs ?? UPSTREAM_LIST_TIMEOUT_MS);
  let cursor: string | undefined;
  for (let page = 0; page < UPSTREAM_TOOL_LIST_PAGES; page++) {
    const result = await invokeJsonRpcGuarded<{ tools?: unknown; nextCursor?: unknown }>(
      options.url,
      { jsonrpc: '2.0', id: crypto.randomUUID(), method: 'tools/list', ...(cursor ? { params: { cursor } } : {}) },
      { ...options, toolName: '', arguments: {}, timeoutMs: Math.max(1, deadline - Date.now()), headers: { ...options.headers, 'mcp-method': 'tools/list' } },
    );
    if (!result || !Array.isArray(result.tools)) throw new UpstreamCallError('invalid-response');
    for (const t of result.tools as Array<Partial<UpstreamToolDescriptor> | null>) if (t && typeof t.name === 'string') tools.push({ name: t.name, description: t.description, inputSchema: t.inputSchema });
    if (typeof result.nextCursor !== 'string' || !result.nextCursor || result.nextCursor === cursor) break;
    cursor = result.nextCursor;
  }
  return tools;
}

async function invokeJsonRpcGuarded<T>(url: string, request: UpstreamJsonRpcRequest, options: GuardedUpstreamCallOptions): Promise<T> {
  const maxBodyBytes = Math.max(1, options.maxResponseBytes ?? UPSTREAM_MAX_RESPONSE_BYTES);
  const res = await guardedFetch(
    url,
    { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json', ...(options.headers ?? {}) }, body: JSON.stringify(request) },
    { ...(options.guard ?? {}), timeoutMs: options.timeoutMs ?? UPSTREAM_TIMEOUT_MS, maxBodyBytes },
  );
  if (!res.ok) throw new UpstreamCallError(res.reason, res.sent);
  if (res.status < 200 || res.status >= 300) throw new UpstreamCallError(`HTTP ${res.status}`);
  if (res.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase() === 'text/event-stream') throw new UpstreamCallError('streaming-unsupported');
  if (res.bodyTruncated) throw new UpstreamCallError('response-too-large');
  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder().decode(res.body ?? new Uint8Array(0)));
  } catch {
    throw new UpstreamCallError('invalid-response');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new UpstreamCallError('invalid-response');
  const rpc = body as UpstreamJsonRpcResponse<T>;
  if (rpc.jsonrpc !== '2.0' || rpc.id !== request.id
    || Object.prototype.hasOwnProperty.call(rpc, 'result') === Object.prototype.hasOwnProperty.call(rpc, 'error')) throw new UpstreamCallError('invalid-response');
  if (rpc.error !== undefined && rpc.error !== null) {
    const code = (rpc.error as { code?: unknown }).code;
    throw new UpstreamCallError(typeof code === 'number' && Number.isInteger(code) ? `MCP error ${code}` : 'MCP error');
  }
  return rpc.result as T;
}
