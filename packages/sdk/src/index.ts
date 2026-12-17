/**
 * @governagents/sdk — talk to the control plane as an agent.
 *
 *   const sy = new GovernAgentsClient({ baseUrl, tenantSlug, agent: { agentId, privateKeyPem } });
 *   const tools = await sy.listTools();
 *   const result = await sy.callTool('up_<32 hex>', { repo: 'acme/app' }, { waitForApproval: { timeoutMs: 600_000 } });
 *   const res = await sy.fetch('https://api.github.com/repos/acme/app');   // governed egress, a real Response
 *   const verdict = await sy.check('up_<32 hex>', args);                    // dry run: records tool.check, raises no approval
 *
 * Every request is signed with the agent's Ed25519 key (or sent with a
 * tenant API token). A gated call surfaces as ApprovalPendingError unless
 * you ask the client to wait. Then it long-polls that one
 * approval's status until a person decides or the timeout passes, and
 * retries the call once with the approval header: a signed client polls
 * `GET /t/{slug}/agent/approvals/{id}?wait=25`, a token client the MCP
 * method `approvals/wait`. The approval is single-use and valid 15 minutes
 * after it is approved, and the client never adopts a second pending id.
 * A gated tool result is `isError: true` with
 * `structuredContent.status: "request_created"`; the client reads that first
 * (`pendingApprovalOf`) and falls back to the older `_meta` fields.
 */
import { generateAgentKeypair, signedHeaders, createDelegationToken, formatDelegationHeader, HEADER_DELEGATION, type DelegationScope } from '@governagents/agent-identity';

export { generateAgentKeypair, createDelegationToken, HEADER_DELEGATION, type DelegationScope };

export interface AgentAuth {
  agentId: string;
  privateKeyPem: string;
}
export interface TokenAuth {
  token: string;
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface SamplingMessage { role: 'user' | 'assistant'; content: { type: 'text'; text: string } }
export interface CreateMessageParams { messages: SamplingMessage[]; systemPrompt?: string; maxTokens?: number; temperature?: number; modelPreferences?: { hints?: Array<{ name?: string }> } }
export interface CreateMessageResult { role: 'assistant'; content: { type: 'text'; text: string }; model: string | null; stopReason: string | null; _meta?: { decisionId?: string; forwarded?: boolean; wouldDeny?: boolean; approvalRequired?: boolean; pendingApprovalId?: string | null } }
export interface A2AMessagePart { kind: 'text'; text: string }
export interface A2AAgentCard { name?: string; description?: string; url?: string; version?: string; skills?: Array<{ id: string; name?: string; description?: string }>; [k: string]: unknown }
export interface A2ASendResult { decisionId: string; result: unknown; error: { code: number; message: string } | null; status: number }

export interface GovernAgentsClientOptions {
  /** e.g. https://app.example.com */
  baseUrl: string;
  tenantSlug: string;
  agent?: AgentAuth;
  token?: string;
  fetchImpl?: FetchLike;
  /** Delegation tokens this agent acts under (root first). Sent as x-swayantra-delegation on every call. */
  delegation?: string[];
  /** Header used to retry a gated call; defaults to the control plane's. */
  approvalHeader?: string;
}

export interface WaitForApproval {
  /** How long to wait for a person to decide, in total. */
  timeoutMs: number;
  /**
   * The client long-polls the approval's status (up to
   * 25 s per poll) instead of re-sending the call. This is only the pause
   * before the next poll when one returns early still pending (default 1 s).
   */
  intervalMs?: number;
}

/** The status of an approval this client raised. It never names the people who decide it. */
export interface ApprovalStatus {
  id: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired';
  votes: number;
  votesRequired: number;
  expiresAt: string;
  approvedValidUntil: string | null;
  consumed: boolean;
  channelsNotified: string[];
  consumedByAttempt: string | null;
  /** Why a person said no, in their own words; only on a rejected approval whose approver wrote a reason. */
  rejectionReason?: string;
}

/** The longest single long poll the status endpoints hold, in seconds. */
export const MAX_APPROVAL_POLL_SECONDS = 25;

export interface McpTool {
  name: string;
  description: string;
  inputSchema: unknown;
}

export interface CheckResult {
  outcome: 'allowed' | 'gated' | 'denied';
  reason: string;
  decisionId: string | null;
  policies: string[];
  dataClasses: string[];
  wouldDeny: boolean;
  mode: string;
}

export interface EgressReply {
  decisionId: string;
  responseHash: string;
  wouldDeny: boolean;
  response: { status: number; headers: Record<string, string>; body: string; bodyEncoding: 'utf8' | 'base64'; truncated: boolean; bytes: number };
}

export class GovernAgentsError extends Error {
  constructor(message: string, public readonly details: Record<string, unknown> = {}) {
    super(message);
    this.name = 'GovernAgentsError';
  }
}
export class PolicyDeniedError extends GovernAgentsError {
  constructor(message: string, public readonly decisionId: string | null, public readonly policies: string[], details: Record<string, unknown> = {}) {
    super(message, details);
    this.name = 'PolicyDeniedError';
  }
}
/**
 * The proxy answered 200 with the decision but sent nothing, because the
 * tenant's plan does not include egress forwarding (`entitlement.code` is
 * `egress_forwarding_not_included`). Governed endpoints never answer 402.
 */
export class NotForwardedError extends GovernAgentsError {
  constructor(message: string, public readonly decisionId: string | null, public readonly entitlement: { code: string; feature: string | null } | null, details: Record<string, unknown> = {}) {
    super(message, details);
    this.name = 'NotForwardedError';
  }
}

/**
 * What a gated MCP tool result says in `structuredContent`
 * (`status: "request_created"`). `statusUrl` is the signed-agent route
 * `/t/{slug}/agent/approvals/{id}` (a path on the control plane); a token
 * client reads the status with `statusMethod` (`approvals/status`) instead.
 */
export interface PendingApproval {
  status: 'request_created';
  approvalId: string;
  statusUrl: string | null;
  statusMethod: string | null;
  channels: string[];
  expiresAt: string | null;
  votesRequired: number | null;
  decisionId: string | null;
}

/**
 * The pending approval a tool result carries, or null when it is not gated.
 * `structuredContent` first (1.11); then the `_meta` fields older control
 * planes send (`approvalRequired`, `pendingApprovalId`), kept for one release.
 */
export function pendingApprovalOf(result: unknown): PendingApproval | null {
  if (!result || typeof result !== 'object') return null;
  const r = result as { structuredContent?: unknown; _meta?: unknown };
  const sc = r.structuredContent && typeof r.structuredContent === 'object' ? (r.structuredContent as Record<string, unknown>) : null;
  const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
  if (sc && sc.status === 'request_created' && str(sc.approvalId)) {
    return {
      status: 'request_created',
      approvalId: sc.approvalId as string,
      statusUrl: str(sc.statusUrl),
      statusMethod: str(sc.statusMethod),
      channels: Array.isArray(sc.channels) ? sc.channels.filter((c): c is string => typeof c === 'string') : [],
      expiresAt: str(sc.expiresAt),
      votesRequired: typeof sc.votesRequired === 'number' ? sc.votesRequired : null,
      decisionId: str(sc.decisionId),
    };
  }
  const meta = r._meta && typeof r._meta === 'object' ? (r._meta as Record<string, unknown>) : null;
  if (meta && meta.approvalRequired === true) {
    return { status: 'request_created', approvalId: str(meta.pendingApprovalId) ?? '', statusUrl: null, statusMethod: null, channels: [], expiresAt: null, votesRequired: null, decisionId: str(meta.decisionId) };
  }
  return null;
}

export class ApprovalPendingError extends GovernAgentsError {
  constructor(message: string, public readonly approvalId: string | null, public readonly decisionId: string | null, public readonly retryHeader: string, public readonly pending: PendingApproval | null = null) {
    super(message);
    this.name = 'ApprovalPendingError';
  }
}

interface JsonRpcResponse<T = unknown> {
  jsonrpc: '2.0';
  id: number;
  result?: T;
  error?: { code: number; message: string; data?: { decisionId?: string; policies?: string[]; dataClasses?: string[] } };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class GovernAgentsClient {
  private readonly fetchImpl: FetchLike;
  private readonly approvalHeader: string;
  private rpcId = 0;

  constructor(private readonly opts: GovernAgentsClientOptions) {
    if (!opts.agent && !opts.token) throw new GovernAgentsError('GovernAgentsClient needs either agent (Ed25519) or token auth');
    this.fetchImpl = opts.fetchImpl ?? ((i, n) => fetch(i, n));
    this.approvalHeader = opts.approvalHeader ?? 'x-swayantra-approval';
  }

  get mcpUrl(): string {
    return `${this.opts.baseUrl.replace(/\/+$/, '')}/t/${this.opts.tenantSlug}/mcp`;
  }
  get egressUrl(): string {
    return `${this.opts.baseUrl.replace(/\/+$/, '')}/t/${this.opts.tenantSlug}/egress`;
  }
  /** The signed-agent routes (approval status). */
  get agentUrl(): string {
    return `${this.opts.baseUrl.replace(/\/+$/, '')}/t/${this.opts.tenantSlug}/agent`;
  }

  /** Signed (or bearer) POST of a JSON body. */
  async post(url: string, body: string, extraHeaders: Record<string, string> = {}): Promise<Response> {
    const path = new URL(url).pathname;
    const headers: Record<string, string> = { 'content-type': 'application/json', ...extraHeaders };
    if (this.opts.agent) Object.assign(headers, signedHeaders({ agentId: this.opts.agent.agentId, method: 'POST', path, body, privateKeyPem: this.opts.agent.privateKeyPem }));
    else headers.authorization = `Bearer ${this.opts.token}`;
    if (this.opts.delegation?.length) headers[HEADER_DELEGATION] = formatDelegationHeader(this.opts.delegation);
    return this.fetchImpl(url, { method: 'POST', headers, body });
  }

  /** Signed GET (an empty body is what is signed; the query string is not part of the signature). */
  private async signedGet(url: string): Promise<Response> {
    if (!this.opts.agent) throw new GovernAgentsError('a signed GET needs agent (Ed25519) auth');
    const path = new URL(url).pathname;
    const headers: Record<string, string> = signedHeaders({ agentId: this.opts.agent.agentId, method: 'GET', path, body: '', privateKeyPem: this.opts.agent.privateKeyPem });
    if (this.opts.delegation?.length) headers[HEADER_DELEGATION] = formatDelegationHeader(this.opts.delegation);
    return this.fetchImpl(url, { method: 'GET', headers });
  }

  

  /**
   * The status of an approval this client raised. With `waitSeconds` (0 to
   * 25) the server holds the request until the approval changes or the wait
   * ends. A signed client reads `GET /t/{slug}/agent/approvals/{id}`, a token
   * client the MCP method (`approvals/wait`, or `approvals/status` with no
   * wait). Another principal's approval reads as not found.
   */
  async approvalStatus(approvalId: string, opts: { waitSeconds?: number } = {}): Promise<ApprovalStatus> {
    const wait = Math.max(0, Math.min(MAX_APPROVAL_POLL_SECONDS, Math.floor(opts.waitSeconds ?? 0)));
    if (!this.opts.agent) {
      return wait > 0
        ? this.rpc<ApprovalStatus>('approvals/wait', { approvalId, wait })
        : this.rpc<ApprovalStatus>('approvals/status', { approvalId });
    }
    const res = await this.signedGet(`${this.agentUrl}/approvals/${encodeURIComponent(approvalId)}${wait > 0 ? `?wait=${wait}` : ''}`);
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status === 200) return json as unknown as ApprovalStatus;
    throw new GovernAgentsError(res.status === 404 ? `approval ${approvalId} not found` : `approval status answered HTTP ${res.status}: ${String(json.message ?? json.error ?? '')}`, { status: res.status, ...json });
  }

  /**
   * Long-poll one approval until it is no longer pending or `timeoutMs`
   * passes; returns the last status read. It follows this one id only.
   */
  async waitForApprovalDecision(approvalId: string, wait: WaitForApproval): Promise<ApprovalStatus> {
    const deadline = Date.now() + wait.timeoutMs;
    for (;;) {
      const remainingMs = deadline - Date.now();
      const pollStarted = Date.now();
      const status = await this.approvalStatus(approvalId, { waitSeconds: Math.max(0, Math.min(MAX_APPROVAL_POLL_SECONDS, Math.floor(remainingMs / 1_000))) });
      if (status.status !== 'pending') return status;
      const left = deadline - Date.now();
      if (left <= 0) return status;
      // A poll that came back early and still pending (a short final wait): pause before the next one.
      if (Date.now() - pollStarted < 1_000) await sleep(Math.min(wait.intervalMs ?? 1_000, left));
      if (Date.now() >= deadline) return status;
    }
  }

  

  /**
   * Mint a delegation token for another agent: it may then act for this one,
   * within `scope`, until the token expires. Hand it over out of band (an A2A
   * message, a task payload); the child presents it with `withDelegation`.
   */
  delegate(input: { toAgentId: string; ttlMs?: number; scope?: DelegationScope; purpose?: string }): string {
    if (!this.opts.agent) throw new GovernAgentsError('delegate() needs agent (Ed25519) auth: the token is signed with this agent\'s key');
    return createDelegationToken({ issuerAgentId: this.opts.agent.agentId, subjectAgentId: input.toAgentId, privateKeyPem: this.opts.agent.privateKeyPem, ttlMs: input.ttlMs, scope: input.scope, purpose: input.purpose });
  }

  /** A client that acts under a delegation chain (tokens root first; this agent must be the last subject). */
  withDelegation(tokens: string[]): GovernAgentsClient {
    return new GovernAgentsClient({ ...this.opts, delegation: [...(this.opts.delegation ?? []), ...tokens] });
  }

  /** MCP sampling as an action: `sampling/createMessage` goes through policy; the completion comes back when the tenant forwards sampling. */
  async createMessage(params: CreateMessageParams, opts: { approvalId?: string | null } = {}): Promise<CreateMessageResult> {
    const result = await this.rpc<CreateMessageResult>('sampling/createMessage', params, opts.approvalId ? { [this.approvalHeader]: opts.approvalId } : {});
    if (result._meta?.approvalRequired) throw new ApprovalPendingError(`approval required; retry with ${this.approvalHeader}: ${result._meta.pendingApprovalId ?? ''}`, result._meta.pendingApprovalId ?? null, result._meta.decisionId ?? null, this.approvalHeader);
    return result;
  }

  /** A2A: fetch a remote agent's card through governed egress. */
  async agentCard(agentBaseUrl: string): Promise<A2AAgentCard> {
    const reply = await this.egress({ method: 'GET', url: `${agentBaseUrl.replace(/\/+$/, '')}/.well-known/agent.json`, headers: { accept: 'application/json' } });
    return JSON.parse(reply.response.body) as A2AAgentCard;
  }

  /**
   * A2A: send a task (`message/send`) to a remote agent through governed
   * egress. Delegation tokens for the remote agent ride in the message
   * metadata under `swayantra/delegation`, so the remote agent can act for this
   * one against the same control plane.
   */
  async sendA2ATask(agentUrl: string, input: { text: string; parts?: A2AMessagePart[]; delegation?: string[]; taskId?: string; contextId?: string; metadata?: Record<string, unknown> }, opts: { approvalId?: string | null; waitForApproval?: WaitForApproval } = {}): Promise<A2ASendResult> {
    const id = ++this.rpcId;
    const message = { role: 'user', parts: input.parts ?? [{ kind: 'text', text: input.text }], messageId: crypto.randomUUID(), ...(input.taskId ? { taskId: input.taskId } : {}), ...(input.contextId ? { contextId: input.contextId } : {}), metadata: { ...(input.metadata ?? {}), ...(input.delegation?.length ? { 'swayantra/delegation': input.delegation } : {}) } };
    const reply = await this.egress({ method: 'POST', url: agentUrl, headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id, method: 'message/send', params: { message } }) }, opts);
    const json = (reply.response.body ? JSON.parse(reply.response.body) : {}) as { result?: unknown; error?: { code: number; message: string } };
    return { decisionId: reply.decisionId, result: json.result ?? null, error: json.error ?? null, status: reply.response.status };
  }

  async rpc<T>(method: string, params: unknown, extraHeaders: Record<string, string> = {}): Promise<T> {
    const id = ++this.rpcId;
    const res = await this.post(this.mcpUrl, JSON.stringify({ jsonrpc: '2.0', id, method, params }), extraHeaders);
    if (!res.ok) {
      const text = await res.text();
      throw new GovernAgentsError(`MCP endpoint answered HTTP ${res.status}: ${text.slice(0, 200)}`, { status: res.status });
    }
    const json = (await res.json()) as JsonRpcResponse<T>;
    if (json.error) {
      const data = json.error.data ?? {};
      if (/denied by policy|disabled or blocked|withheld by DLP|denied: /.test(json.error.message)) throw new PolicyDeniedError(json.error.message, data.decisionId ?? null, data.policies ?? [], { dataClasses: data.dataClasses ?? [] });
      throw new GovernAgentsError(json.error.message, { code: json.error.code, ...data });
    }
    return json.result as T;
  }

  async listTools(): Promise<McpTool[]> {
    return (await this.rpc<{ tools: McpTool[] }>('tools/list', {})).tools;
  }

  /** What policy would say, without doing anything. */
  async check(name: string, args: Record<string, unknown> = {}): Promise<CheckResult> {
    return this.rpc<CheckResult>('policy/check', { name, arguments: args });
  }

  /**
   * Call a tool. A gated call throws ApprovalPendingError, unless
   * `waitForApproval` is set: then the client long-polls that approval until
   * a person decides or the timeout passes, and retries the call once with
   * the approval header. The retry's answer is final: the result, a
   * PolicyDeniedError (rejected), or ApprovalPendingError (still pending, or
   * gated again because the approval expired or was already used).
   */
  async callTool<T = unknown>(name: string, args: Record<string, unknown> = {}, opts: { approvalId?: string | null; waitForApproval?: WaitForApproval } = {}): Promise<T> {
    const call = (approvalId: string | null) => this.rpc<T>('tools/call', { name, arguments: args }, approvalId ? { [this.approvalHeader]: approvalId } : {});
    const first = await call(opts.approvalId ?? null);
    // `structuredContent.status === "request_created"` first, then the older `_meta` fields.
    const pending = pendingApprovalOf(first);
    if (!pending) return first;
    const approvalId = pending.approvalId || opts.approvalId || null;
    if (!opts.waitForApproval || !approvalId) throw new ApprovalPendingError(`approval required; retry with ${this.approvalHeader}: ${approvalId}`, approvalId, pending.decisionId, this.approvalHeader, pending);
    const status = await this.waitForApprovalDecision(approvalId, opts.waitForApproval);
    const retried = await call(approvalId);
    const again = pendingApprovalOf(retried);
    if (!again) return retried;
    const still = again.approvalId || approvalId;
    throw new ApprovalPendingError(`approval ${status.status}; the call is still waiting for approval ${still}`, still, again.decisionId, this.approvalHeader, again);
  }

  /**
   * Governed HTTP egress. Throws PolicyDeniedError / ApprovalPendingError;
   * otherwise the proxied reply. With `waitForApproval`, a gated request
   * waits on its approval and is retried once, as `callTool` does.
   */
  async egress(input: { method?: string; url: string; headers?: Record<string, string>; body?: string | null; bodyEncoding?: 'utf8' | 'base64' }, opts: { approvalId?: string | null; waitForApproval?: WaitForApproval } = {}): Promise<EgressReply> {
    const send = async (approvalId: string | null): Promise<{ reply: EgressReply } | { pending: { approvalId: string | null; decisionId: string | null; message: string } }> => {
      const res = await this.post(this.egressUrl, JSON.stringify({ method: input.method ?? 'GET', url: input.url, headers: input.headers, body: input.body ?? null, bodyEncoding: input.bodyEncoding ?? 'utf8' }), approvalId ? { [this.approvalHeader]: approvalId } : {});
      const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (res.status === 200 && json.forwarded === false) throw new NotForwardedError(String(json.message ?? 'egress forwarding is not included in this plan'), (json.decisionId as string) ?? null, (json.entitlement as { code: string; feature: string | null }) ?? null, json);
      if (res.status === 200) return { reply: json as unknown as EgressReply };
      if (res.status === 403) throw new PolicyDeniedError(String(json.message ?? 'denied by policy'), (json.decisionId as string) ?? null, (json.policies as string[]) ?? [], { dataClasses: json.dataClasses });
      if (res.status === 202) return { pending: { approvalId: (json.pendingApprovalId as string) ?? approvalId, decisionId: (json.decisionId as string) ?? null, message: String(json.message ?? 'approval required') } };
      throw new GovernAgentsError(`egress proxy answered HTTP ${res.status}: ${String(json.message ?? json.error ?? '')}`, { status: res.status, ...json });
    };
    const first = await send(opts.approvalId ?? null);
    if ('reply' in first) return first.reply;
    const approvalId = first.pending.approvalId;
    if (!opts.waitForApproval || !approvalId) throw new ApprovalPendingError(first.pending.message, approvalId, first.pending.decisionId, this.approvalHeader);
    await this.waitForApprovalDecision(approvalId, opts.waitForApproval);
    const retried = await send(approvalId);
    if ('reply' in retried) return retried.reply;
    throw new ApprovalPendingError(retried.pending.message, retried.pending.approvalId ?? approvalId, retried.pending.decisionId, this.approvalHeader);
  }

  /** A `fetch`-shaped egress: returns a real Response built from the proxied reply. */
  async fetch(url: string, init: { method?: string; headers?: Record<string, string>; body?: string; waitForApproval?: WaitForApproval; approvalId?: string | null } = {}): Promise<Response> {
    const reply = await this.egress({ method: init.method ?? 'GET', url, headers: init.headers, body: init.body ?? null }, { approvalId: init.approvalId, waitForApproval: init.waitForApproval });
    const body = reply.response.bodyEncoding === 'base64' ? Buffer.from(reply.response.body, 'base64') : reply.response.body;
    return new Response(body, { status: reply.response.status, headers: { ...reply.response.headers, 'x-swayantra-decision': reply.decisionId, 'x-swayantra-response-hash': reply.responseHash } });
  }
}

// ---- framework wrappers (no framework dependency). Each takes the name of a tool Govern Agents serves
// (a registered upstream tool, `up_<32 hex>`); none decides a framework's own function tools
// (docs/connectors/). ----

/**
 * LangChain: pass to `new DynamicStructuredTool(...)` / `tool(func, {...})`, or use `.invoke` directly.
 * Wraps a registered upstream tool (forwarded through `callTool`, decided before it runs); it cannot
 * wrap a local function and passes no argument schema.
 */
export function asLangChainTool(client: GovernAgentsClient, toolName: string, opts: { name?: string; description?: string; waitForApproval?: WaitForApproval } = {}) {
  const invoke = async (input: Record<string, unknown> | string) => {
    const args = typeof input === 'string' ? { input } : input;
    const result = (await client.callTool<{ content?: Array<{ type: string; text?: string }>; isError?: boolean }>(toolName, args, { waitForApproval: opts.waitForApproval }));
    const text = (result?.content ?? []).map((c) => c.text ?? '').join('\n');
    if (result?.isError) throw new GovernAgentsError(text || 'tool error');
    return text || JSON.stringify(result);
  };
  return { name: opts.name ?? toolName, description: opts.description ?? `Governed Govern Agents tool ${toolName}`, invoke, func: invoke, call: invoke };
}

/**
 * OpenAI Agents SDK helper: { name, run(toolName, args) } — trips when policy denies, and on a gate
 * unless `tripOnGate: false`. Not an Agents SDK guardrail and not a tool-call hook: do not register it in
 * `inputGuardrails` (those run on the first agent's user input). It is a `policy/check` dry run on a
 * registered upstream tool name: it records `tool.check`, raises no approval, and executes nothing.
 */
export function openAiAgentsGuardrail(client: GovernAgentsClient, opts: { tripOnGate?: boolean } = {}) {
  return {
    name: 'swayantra-policy',
    async run(toolName: string, args: Record<string, unknown>): Promise<{ tripwireTriggered: boolean; outputInfo: CheckResult }> {
      const verdict = await client.check(toolName, args);
      const trip = verdict.outcome === 'denied' || (verdict.outcome === 'gated' && (opts.tripOnGate ?? true));
      return { tripwireTriggered: trip, outputInfo: verdict };
    },
  };
}

/** Anthropic tool use: turn a `tool_use` content block into a `tool_result` block through the control plane (`callTool`: only tools Govern Agents serves; a local function is not covered). */
export function anthropicToolUseMiddleware(client: GovernAgentsClient, opts: { waitForApproval?: WaitForApproval } = {}) {
  return async (block: { type: 'tool_use'; id: string; name: string; input: Record<string, unknown> }): Promise<{ type: 'tool_result'; tool_use_id: string; content: string; is_error?: boolean }> => {
    try {
      const result = await client.callTool<{ content?: Array<{ type: string; text?: string }>; isError?: boolean }>(block.name, block.input, { waitForApproval: opts.waitForApproval });
      const text = (result?.content ?? []).map((c) => c.text ?? '').join('\n') || JSON.stringify(result);
      return { type: 'tool_result', tool_use_id: block.id, content: text, ...(result?.isError ? { is_error: true } : {}) };
    } catch (err) {
      if (err instanceof PolicyDeniedError) return { type: 'tool_result', tool_use_id: block.id, content: `Blocked by policy: ${err.message}`, is_error: true };
      if (err instanceof ApprovalPendingError) return { type: 'tool_result', tool_use_id: block.id, content: `Waiting for human approval (${err.approvalId}). Retry later.`, is_error: true };
      throw err;
    }
  };
}
