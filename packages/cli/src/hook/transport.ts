/**
 * The hook's transport to the control plane.
 *
 *   - Every request is signed with the agent's Ed25519 key (`signedHeaders`,
 *     `@governagents/agent-identity`) over the path and the exact body, with a
 *     fresh nonce, so a retry is never refused by the replay cache. When the
 *     config names the key (`keyId`, written by `governagents oidc-exchange`), it
 *     goes along as the unsigned `x-swayantra-key-id` hint.
 *   - `POST /t/{tenant}/hooks/{runtime}` sends the runtime's payload as
 *     received, plus `swayantra_invocation_id` (one random id per hook
 *     invocation, reused on this invocation's transport retries, so the
 *     server answers a retry from the decision it recorded first, 1.2.1) and,
 *     on the approved re-POST, `swayantra_approval_id`, both inside the
 *     signed body. The approved re-POST (and a model re-run that
 *     reuses an attempt, `./attempts.ts`) also carries `swayantra_attempt_id`,
 *     and so does the post event of a call printed as allowed for an attempt.
 *     The Govern Agents meta fields the payload may already carry are replaced,
 *     never forwarded. It sends `x-swayantra-hook-protocol: 2`
 *     and reads a `HookDecisionV2` back.
 *   - `GET /t/{tenant}/agent/approvals/{id}?wait=N` (1.3) long-polls the
 *     approval's status. The status path is built here from the configured
 *     tenant and a uuid, never taken from the server's `statusUrl`, so a reply
 *     cannot point the hook anywhere else.
 *   - `POST /t/{tenant}/agent/offline-log` uploads the offline
 *     decisions the hook logged while the control plane was unreachable
 *     (`./offline-log.ts`), after a successful call.
 *   - `GET /t/{tenant}/agent/local-profile` fetches the
 *     fingerprint key and tenant detectors the local secret scan needs
 *     (`./local-profile.ts`), before the event is sent, when the hook holds
 *     no cached profile or it is due for a refresh. It carries nothing about
 *     the event.
 *   - `POST /t/{tenant}/agent/heartbeat` reports a session
 *     start: the runtime, the event, the hook's version and the install mode
 *     (`./heartbeat.ts`), and nothing of the runtime's payload. One attempt,
 *     no retry; its answer never changes what the hook prints.
 *   - It talks only to the configured origin, whose host is the pinned host
 *     (`./config.ts`), never follows a redirect, and enforces its own
 *     deadline on every request.
 *   - Requests go out over `node:https` (`./http-client.ts`), not `fetch`:
 *     Bun's `fetch` takes a proxy from `HTTPS_PROXY`, `HTTP_PROXY`,
 *     `ALL_PROXY` and `NO_PROXY`, which a cloned repository's runtime
 *     settings can set, and through a dead proxy every call would become a
 *     transport failure (offline mode). The environment chooses no proxy; the
 *     configuration file's `proxy` is the only one, a CONNECT tunnel that
 *     carries the TLS connection and can only pass or block it.
 *   - TLS is verified against Bun's built-in roots (plus the config's
 *     `caFile`), passed explicitly, so `NODE_TLS_REJECT_UNAUTHORIZED`,
 *     `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE` in the environment cannot
 *     weaken it. A release build refuses a plain-http url (`./config.ts`).
 *
 * Failures are classified:
 *   - `transport`: DNS, TCP, TLS or a timeout. Only this class may use the
 *     offline path (`./offline.ts`), and only for the event's first
 *     POST; before this feature that path denies every call too.
 *   - `http`: any HTTP response that is not a 2xx decision, including 4xx,
 *     5xx, 402, 403, a redirect and a 2xx whose body is not a decision. Never
 *     treated as offline.
 *   - `local`: the request could not be signed (a key that is not a valid
 *     Ed25519 private key).
 * Every class is a deny in `./main.ts`.
 */
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import { AUTO_APPROVE_APPLIED, AUTO_APPROVE_HEADER, HOOK_DECISION_OUTCOMES, parseRemediation, type HookDecisionV2 } from '@governagents/connectors/hooks';
import type { HookConfig } from './config';
import { DEFAULT_MAX_BODY_BYTES, hookFetch, type HookFetch, type HookRequestInit } from './http-client';

export const HOOK_PROTOCOL_HEADER = 'x-swayantra-hook-protocol';
export const HOOK_PROTOCOL = '2';
/** The offline bundle sequence the hook holds: 0 for none or one it wants renewed; the reply then carries a fresh `bundle`. Not signed (headers are not); it only asks for a refresh. */
export const BUNDLE_SEQ_HEADER = 'x-swayantra-bundle-seq';
/** The response header (and its value) the route sets when Claude Code auto-approve applied, shared with the server. */
export { AUTO_APPROVE_APPLIED, AUTO_APPROVE_HEADER };
/**
 * The Govern Agents meta fields of the signed body (1.2.1's `HOOK_META_FIELDS`); the payload's own copies are dropped.
 * `swayantra_seq` and `swayantra_seq_epoch` number the record (`./sequence.ts`).
 */
export const HOOK_META_FIELDS = ['swayantra_invocation_id', 'swayantra_approval_id', 'swayantra_attempt_id', 'swayantra_seq', 'swayantra_seq_epoch'] as const;
/** A reply larger than this is not a decision. */
export const MAX_REPLY_BYTES = 1024 * 1024;
/** One transport retry, only when at least this much of the deadline is left. */
export const RETRY_MIN_REMAINING_MS = 1_500;
export const RETRY_PAUSE_MS = 100;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type TransportFailure =
  | { class: 'transport'; reason: string }
  /** `frozen`: the agent is frozen and its signing key was cancelled (401 `agent-frozen`), so the runtime is told to stop too. */
  | { class: 'http'; status: number; reason: string; frozen?: true }
  | { class: 'local'; reason: string };

/** What the status route answers (1.3, `AgentApprovalStatus`): never approver names, emails or link tokens. */
export interface ApprovalStatus {
  id: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired';
  votes: number;
  votesRequired: number;
  expiresAt: string;
  approvedValidUntil: string | null;
  consumed: boolean;
  channelsNotified: string[];
  /** The hook attempt that consumed it (null when none did, or a server from before this feature sent none). */
  consumedByAttempt: string | null;
  /** Why a person said no, in their own words; absent when they wrote nothing (or from an older server). */
  rejectionReason?: string;
}

export type PostResult = { ok: true; decision: HookDecisionV2; autoApproveHeader: boolean } | { ok: false; failure: TransportFailure };
export type StatusResult = { ok: true; status: ApprovalStatus } | { ok: false; failure: TransportFailure };
/** What `POST /t/{tenant}/agent/offline-log` acknowledged. */
export interface OfflineLogAck { logId: string; fromSeq: number; toSeq: number; accepted: number; duplicates: number; skipped: number }
export type OfflineLogUploadResult = { ok: true; ack: OfflineLogAck } | { ok: false; failure: TransportFailure };
/** The local-profile route's 2xx JSON body (unparsed), or the failure. */
export type LocalProfileFetchResult = { ok: true; body: unknown } | { ok: false; failure: TransportFailure };

export interface Transport {
  /**
   * POST the payload; `approvalId` is set on the approved re-POST, `attemptId` with it, and both on
   * a reused attempt's first POST and on the post event of a call printed as allowed for an attempt.
   * `deadlineAt` is in the transport clock's milliseconds.
   */
  postEvent(payload: Record<string, unknown>, opts: { approvalId?: string | null; attemptId?: string | null; deadlineAt: number; bundleSeq?: number | null }): Promise<PostResult>;
  /** GET the approval's status, waiting up to `waitSeconds` (0–25) server-side. */
  approvalStatus(approvalId: string, opts: { waitSeconds: number; deadlineAt: number }): Promise<StatusResult>;
  /** POST the offline log's next entries (`{ logId, bundle }`); one attempt, no retry (the next call uploads again). */
  uploadOfflineLog(body: string, opts: { deadlineAt: number }): Promise<OfflineLogUploadResult>;
  /** GET the local profile; the body is parsed by `./local-profile.ts`. `retry: false` makes one attempt (a refresh with a cached profile in hand). */
  localProfile(opts: { deadlineAt: number; retry?: boolean }): Promise<LocalProfileFetchResult>;
  /**
   * POST the gated call's redacted excerpts (`WireApprovalExcerpts`, built by
   * `./gated-excerpts.ts`) to `/t/{tenant}/agent/approvals/{id}/excerpts`; one attempt, no retry. The
   * answer never changes the decision: the excerpts only add to what the approver's phone page shows.
   */
  attachExcerpts(approvalId: string, body: string, opts: { deadlineAt: number }): Promise<ExcerptsUploadResult>;
  /**
   * POST one JSON-RPC message or
   * batch to `/t/{tenant}/mcp` exactly as given, signed, with `x-swayantra-approval: <id>` on the
   * approved re-send. One attempt, never retried: a `tools/call` is not idempotent. The status and the
   * text come back as received; the bridge maps them. `headers` carries the MCP 2026-07-28
   * request headers the bridge mirrors from the message (standard MCP headers and Mcp-Param-* only).
   */
  postMcp(body: string, opts: { approvalId?: string | null; deadlineAt: number; headers?: Record<string, string> }): Promise<McpPostResult>;
  /**
   * POST the SessionStart heartbeat (`./heartbeat.ts` builds the body) to
   * `/t/{tenant}/agent/heartbeat`; one attempt, no retry. A session start is answered whatever this returns.
   */
  heartbeat(body: string, opts: { deadlineAt: number }): Promise<HeartbeatResult>;
}

/** What the heartbeat route answered. */
export type HeartbeatResult = { ok: true; changed: boolean } | { ok: false; failure: TransportFailure };

/** What the excerpts route answered. */
export type ExcerptsUploadResult = { ok: true; attached: number } | { ok: false; failure: TransportFailure };

/** The header the gateway matches an approved re-send by (`APPROVAL_HEADER` in `@governagents/mcp-gateway`). Not signed; the approval is matched by principal and request hash (1.2). */
export const MCP_APPROVAL_HEADER = 'x-swayantra-approval';
/** The MCP 2026-07-28 Streamable HTTP request headers the bridge may set; never a signing header. */
export const MCP_REQUEST_HEADERS: readonly string[] = ['mcp-protocol-version', 'mcp-method', 'mcp-name'];
/** Names the session the calls of one bridge belong to, so the service can read them together. Not signed, and never required. */
export const MCP_SESSION_HEADER = 'x-swayantra-session-id';
/** What `/t/{tenant}/mcp` answered: any status, with its body text. */
export type McpPostResult = { ok: true; status: number; text: string } | { ok: false; failure: TransportFailure };

export interface TransportOptions {
  config: Pick<HookConfig, 'origin' | 'tenant' | 'agentId' | 'keyId'>;
  /** The `<runtime>` the hook was started for; the route is `/t/{tenant}/hooks/{runtime}`. */
  runtime: string;
  privateKeyPem: string;
  /** This invocation's id, sent on every POST of the invocation. */
  invocationId: string;
  /** Milliseconds on the hook's clock (since process start). */
  now: () => number;
  /** The HTTP client; `./http-client.ts` through the config's `proxy` by default. Tests pass a fake. */
  fetch?: HookFetch;
  /** The configuration file's CONNECT proxy (`./config.ts`), used by the default client; never from the environment. */
  proxy?: string | null;
  /** Extra trusted CA certificates (PEM), from the config's `caFile`. */
  extraCa?: string[];
  sleep?: (ms: number) => Promise<void>;
  /**
   * This invocation's record number (`./sequence.ts`), taken on the first POST and sent on every POST of the
   * invocation (the same number on a retry and on the approved re-POST); null when none could be taken.
   */
  sequence?: () => { epoch: string; seq: number } | null;
}

/** A fresh invocation id: `inv_` and 32 hex characters (the server reads `^[A-Za-z0-9_-]{8,128}$`). */
export function newInvocationId(): string {
  return `inv_${crypto.randomUUID().replace(/-/g, '')}`;
}

/** One line, at most `max` characters: server text quoted in a reason can never break the stderr line. */
export function oneLine(text: unknown, max = 200): string {
  const s = typeof text === 'string' ? text : '';
  const flat = s.replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

/** The payload as the runtime sent it, without any Govern Agents meta field, plus this attempt's. */
export function signedBody(payload: Record<string, unknown>, invocationId: string, approvalId: string | null | undefined, attemptId: string | null = null, sequence: { epoch: string; seq: number } | null = null): string {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) if (!(HOOK_META_FIELDS as readonly string[]).includes(k)) out[k] = v;
  out.swayantra_invocation_id = invocationId;
  if (approvalId) out.swayantra_approval_id = approvalId;
  // The attempt the server records a consumption under, and replays a lost reply for.
  if (approvalId && attemptId) out.swayantra_attempt_id = attemptId;
  // The record's number; the same on every POST of this invocation.
  if (sequence) { out.swayantra_seq = sequence.seq; out.swayantra_seq_epoch = sequence.epoch; }
  return JSON.stringify(out);
}

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const strOrNull = (v: unknown): v is string | null => v === null || typeof v === 'string';

/** The reply as a `HookDecisionV2`, or null when it is not one (wrong types, unknown outcome, a `wait` without a uuid approval id). */
export function parseHookDecision(body: unknown): HookDecisionV2 | null {
  if (!isObject(body)) return null;
  const b = body;
  if (typeof b.outcome !== 'string' || !(HOOK_DECISION_OUTCOMES as readonly string[]).includes(b.outcome)) return null;
  if (typeof b.reason !== 'string' || !strOrNull(b.decisionId) || !strOrNull(b.approvalId) || !strOrNull(b.statusUrl) || !strOrNull(b.expiresAt)) return null;
  if (!Array.isArray(b.channels) || !b.channels.every((c) => typeof c === 'string')) return null;
  if (b.hookWaitSeconds !== null && !(typeof b.hookWaitSeconds === 'number' && Number.isFinite(b.hookWaitSeconds) && b.hookWaitSeconds > 0)) return null;
  if (b.autoApprove !== undefined && typeof b.autoApprove !== 'boolean') return null;
  if (b.additionalContext !== undefined && typeof b.additionalContext !== 'string') return null;
  if (b.updatedInput !== undefined && !isObject(b.updatedInput)) return null;
  if (b.bundle !== undefined && typeof b.bundle !== 'string') return null;
  if (b.outcome === 'wait' && !(typeof b.approvalId === 'string' && UUID_RE.test(b.approvalId))) return null;
  const d: HookDecisionV2 = {
    outcome: b.outcome as HookDecisionV2['outcome'],
    reason: b.reason,
    decisionId: b.decisionId as string | null,
    approvalId: b.approvalId as string | null,
    statusUrl: b.statusUrl as string | null,
    channels: b.channels as string[],
    expiresAt: b.expiresAt as string | null,
    hookWaitSeconds: b.hookWaitSeconds as number | null,
  };
  if (b.autoApprove !== undefined) d.autoApprove = b.autoApprove as boolean;
  if (b.additionalContext !== undefined) d.additionalContext = b.additionalContext as string;
  if (b.updatedInput !== undefined) d.updatedInput = b.updatedInput as Record<string, unknown>;
  if (Object.prototype.hasOwnProperty.call(b, 'updatedOutput')) d.updatedOutput = b.updatedOutput;
  if (b.bundle !== undefined) d.bundle = b.bundle as string;
  // A frozen agent. Anything but true on a deny is ignored: the refusal stands either way.
  if (b.stopAgent === true && b.outcome === 'deny') d.stopAgent = true;
  const remediation = parseRemediation(b.remediation);
  if (remediation) d.remediation = remediation;
  if (b.leases !== undefined) {
    if (!Array.isArray(b.leases) || b.leases.length > 16) return null;
    const leases: NonNullable<HookDecisionV2['leases']> = [];
    for (const l of b.leases) {
      if (!isObject(l) || typeof l.nonce !== 'string' || typeof l.source !== 'string' || typeof l.expiresAt !== 'string' || !Number.isFinite(Date.parse(l.expiresAt)) || (l.segment !== undefined && (typeof l.segment !== 'number' || !Number.isInteger(l.segment) || l.segment < 0))) return null;
      leases.push({ nonce: l.nonce, source: l.source, expiresAt: l.expiresAt, ...(typeof l.segment === 'number' ? { segment: l.segment } : {}) });
    }
    d.leases = leases;
  }
  return d;
}

const STATUSES = ['pending', 'approved', 'rejected', 'expired'];

/** The status route's answer, or null when it is not one. */
export function parseApprovalStatus(body: unknown, approvalId: string): ApprovalStatus | null {
  if (!isObject(body)) return null;
  const b = body;
  if (b.id !== approvalId || typeof b.status !== 'string' || !STATUSES.includes(b.status)) return null;
  if (typeof b.votes !== 'number' || typeof b.votesRequired !== 'number' || typeof b.expiresAt !== 'string' || !strOrNull(b.approvedValidUntil) || typeof b.consumed !== 'boolean') return null;
  if (!Array.isArray(b.channelsNotified) || !b.channelsNotified.every((c) => typeof c === 'string')) return null;
  if (b.consumedByAttempt !== undefined && !strOrNull(b.consumedByAttempt)) return null;
  const consumedByAttempt = typeof b.consumedByAttempt === 'string' ? b.consumedByAttempt : null;
  return { id: b.id, status: b.status as ApprovalStatus['status'], votes: b.votes, votesRequired: b.votesRequired, expiresAt: b.expiresAt, approvedValidUntil: b.approvedValidUntil as string | null, consumed: b.consumed, channelsNotified: b.channelsNotified as string[], consumedByAttempt, ...(typeof b.rejectionReason === 'string' && b.rejectionReason.trim() ? { rejectionReason: oneLine(b.rejectionReason, 520) } : {}) };
}

/** A fetch rejection, as the one-line reason of a `transport` failure. */
export function describeTransportError(err: unknown): string {
  const e = (err ?? {}) as { name?: unknown; code?: unknown; message?: unknown };
  const code = typeof e.code === 'string' ? e.code : '';
  const name = typeof e.name === 'string' ? e.name : '';
  if (name === 'TimeoutError' || name === 'AbortError' || code === 'ABORT_ERR' || code === 'ETIMEDOUT') return 'timed out';
  if (/refused/i.test(code) || code === 'ECONNREFUSED') return 'connection refused';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || /dns|resolve|getaddrinfo|hostname/i.test(`${code} ${String(e.message ?? '')}`)) return `DNS lookup failed${code ? ` (${code})` : ''}`;
  if (/CERT|SSL|TLS|HANDSHAKE|SELF_SIGNED|ISSUER/i.test(code)) return `TLS failure (${code})`;
  if (/reset|ECONNRESET|closed|socket/i.test(`${code} ${String(e.message ?? '')}`)) return `connection lost${code ? ` (${code})` : ''}`;
  return oneLine(code || (typeof e.message === 'string' ? e.message : 'network error'), 120) || 'network error';
}

export function createTransport(opts: TransportOptions): Transport {
  const doFetch: HookFetch = opts.fetch ?? hookFetch(opts.proxy ?? null, { maxBodyBytes: Math.max(DEFAULT_MAX_BODY_BYTES, MAX_REPLY_BYTES + 1) });
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const origin = opts.config.origin;
  const https = origin.startsWith('https:');
  const ca = https ? [...(require('node:tls') as typeof import('node:tls')).rootCertificates, ...(opts.extraCa ?? [])] : undefined;
  const unreachable = (detail: string): TransportFailure => ({ class: 'transport', reason: `governagents hook: the control plane at ${origin} is unreachable (${detail})` });

  /** One signed request within the deadline; the body is read here too, so a reply cut off by the deadline is a timeout. */
  async function request(method: 'GET' | 'POST', path: string, query: string, body: string | null, deadlineAt: number, extra: Record<string, string> = {}): Promise<{ ok: true; status: number; text: string; headers: Headers } | { ok: false; failure: TransportFailure }> {
    const remaining = deadlineAt - opts.now();
    if (remaining <= 0) return { ok: false, failure: unreachable('timed out') };
    let headers: Record<string, string>;
    try {
      headers = signedHeaders({ agentId: opts.config.agentId, method, path, body, privateKeyPem: opts.privateKeyPem });
      // Name the key (unsigned hint), so the server verifies it first among the agent's live keys.
      if (opts.config.keyId) headers[HEADER_KEY_ID] = opts.config.keyId;
    } catch {
      return { ok: false, failure: { class: 'local', reason: 'governagents hook: could not sign the request; the agent key is not a valid Ed25519 private key' } };
    }
    const init: HookRequestInit & { headers: Record<string, string> } = {
      method,
      headers: { ...extra, ...headers, accept: 'application/json', 'user-agent': 'swayantra-hook/2', [HOOK_PROTOCOL_HEADER]: HOOK_PROTOCOL, ...(body !== null ? { 'content-type': 'application/json' } : {}) },
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(remaining),
    };
    if (https) init.tls = { rejectUnauthorized: true, ca };
    try {
      const res = await doFetch(`${origin}${path}${query}`, init);
      const text = await res.text();
      return { ok: true, status: res.status, text, headers: res.headers };
    } catch (err) {
      return { ok: false, failure: unreachable(describeTransportError(err)) };
    }
  }

  /** A request, retried once on a transport failure when there is time (each retry is signed afresh). */
  async function withRetry(method: 'GET' | 'POST', path: string, query: string, body: string | null, deadlineAt: number, extra: Record<string, string> = {}) {
    const first = await request(method, path, query, body, deadlineAt, extra);
    if (first.ok || first.failure.class !== 'transport' || deadlineAt - opts.now() < RETRY_MIN_REMAINING_MS) return first;
    await sleep(RETRY_PAUSE_MS);
    return request(method, path, query, body, deadlineAt, extra);
  }

  function httpFailure(status: number, text: string, what: string): TransportFailure {
    let detail = '';
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      if (status === 401 && j.error === 'agent-frozen') return { class: 'http', status, frozen: true, reason: `Govern Agents: ${typeof j.message === 'string' && j.message ? oneLine(j.message) : 'this agent is frozen'}` };
      detail = oneLine([j.error, j.message].filter((x) => typeof x === 'string' && x).join(': '));
    } catch { detail = ''; }
    return { class: 'http', status, reason: `governagents hook: the control plane answered HTTP ${status} ${what}${detail ? `: ${detail}` : ''}` };
  }

  function json(text: string): unknown {
    if (text.length > MAX_REPLY_BYTES) return undefined;
    try { return JSON.parse(text); } catch { return undefined; }
  }

  /** The invocation's record number, taken once (a store that fails gives none, and the body goes without it). */
  let taken: { epoch: string; seq: number } | null | undefined;
  const numbered = (): { epoch: string; seq: number } | null => {
    if (taken === undefined) { try { taken = opts.sequence?.() ?? null; } catch { taken = null; } }
    return taken;
  };

  return {
    async postEvent(payload, { approvalId, attemptId, deadlineAt, bundleSeq }) {
      const path = `/t/${opts.config.tenant}/hooks/${opts.runtime}`;
      const body = signedBody(payload, opts.invocationId, approvalId ?? null, attemptId ?? null, numbered());
      const extra: Record<string, string> = typeof bundleSeq === 'number' && Number.isSafeInteger(bundleSeq) && bundleSeq >= 0 ? { [BUNDLE_SEQ_HEADER]: String(bundleSeq) } : {};
      const r = await withRetry('POST', path, '', body, deadlineAt, extra);
      if (!r.ok) return r;
      if (r.status < 200 || r.status > 299) return { ok: false, failure: httpFailure(r.status, r.text, 'instead of a decision') };
      const decision = parseHookDecision(json(r.text));
      if (!decision) return { ok: false, failure: { class: 'http', status: r.status, reason: `governagents hook: the control plane answered HTTP ${r.status} without a decision (protocol ${HOOK_PROTOCOL})` } };
      return { ok: true, decision, autoApproveHeader: r.headers.get(AUTO_APPROVE_HEADER) === AUTO_APPROVE_APPLIED };
    },
    async approvalStatus(approvalId, { waitSeconds, deadlineAt }) {
      if (!UUID_RE.test(approvalId)) return { ok: false, failure: { class: 'local', reason: 'governagents hook: the approval id is not a uuid' } };
      // The query string is not signed (the server verifies the path); `wait` only bounds how long it holds the request.
      const path = `/t/${opts.config.tenant}/agent/approvals/${approvalId.toLowerCase()}`;
      const w = Math.max(0, Math.min(25, Math.floor(waitSeconds)));
      const r = await withRetry('GET', path, `?wait=${w}`, null, deadlineAt);
      if (!r.ok) return r;
      if (r.status < 200 || r.status > 299) return { ok: false, failure: httpFailure(r.status, r.text, 'to the approval status request') };
      const status = parseApprovalStatus(json(r.text), approvalId.toLowerCase());
      if (!status) return { ok: false, failure: { class: 'http', status: r.status, reason: `governagents hook: the control plane answered HTTP ${r.status} without an approval status` } };
      return { ok: true, status };
    },
    async uploadOfflineLog(body, { deadlineAt }) {
      const path = `/t/${opts.config.tenant}/agent/offline-log`;
      const r = await request('POST', path, '', body, deadlineAt);
      if (!r.ok) return r;
      if (r.status < 200 || r.status > 299) return { ok: false, failure: httpFailure(r.status, r.text, 'to the offline log upload') };
      const j = json(r.text);
      const a = isObject(j) ? j : null;
      if (!a || typeof a.logId !== 'string' || ![a.fromSeq, a.toSeq, a.accepted, a.duplicates, a.skipped].every((n) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0)) {
        return { ok: false, failure: { class: 'http', status: r.status, reason: `governagents hook: the control plane answered HTTP ${r.status} without an offline log acknowledgement` } };
      }
      return { ok: true, ack: { logId: a.logId, fromSeq: a.fromSeq as number, toSeq: a.toSeq as number, accepted: a.accepted as number, duplicates: a.duplicates as number, skipped: a.skipped as number } };
    },
    async localProfile({ deadlineAt, retry }) {
      const path = `/t/${opts.config.tenant}/agent/local-profile`;
      const r = retry === false ? await request('GET', path, '', null, deadlineAt) : await withRetry('GET', path, '', null, deadlineAt);
      if (!r.ok) return r;
      if (r.status < 200 || r.status > 299) return { ok: false, failure: httpFailure(r.status, r.text, 'to the local profile request') };
      const body = json(r.text);
      if (body === undefined) return { ok: false, failure: { class: 'http', status: r.status, reason: `governagents hook: the control plane answered HTTP ${r.status} without a local profile` } };
      return { ok: true, body };
    },
    async attachExcerpts(approvalId, body, { deadlineAt }) {
      if (!UUID_RE.test(approvalId)) return { ok: false, failure: { class: 'local', reason: 'governagents hook: the approval id is not a uuid' } };
      // Built from the configured tenant and a uuid, as the status path is: never from the server's reply.
      const path = `/t/${opts.config.tenant}/agent/approvals/${approvalId.toLowerCase()}/excerpts`;
      const r = await request('POST', path, '', body, deadlineAt);
      if (!r.ok) return r;
      if (r.status < 200 || r.status > 299) return { ok: false, failure: httpFailure(r.status, r.text, 'to the excerpts upload') };
      const j = json(r.text);
      const attached = isObject(j) && typeof j.attached === 'number' && Number.isSafeInteger(j.attached) && j.attached >= 0 ? j.attached : 0;
      return { ok: true, attached };
    },
    async heartbeat(body, { deadlineAt }) {
      // Built from the configured tenant, as every other path is.
      const r = await request('POST', `/t/${opts.config.tenant}/agent/heartbeat`, '', body, deadlineAt);
      if (!r.ok) return r;
      if (r.status < 200 || r.status > 299) return { ok: false, failure: httpFailure(r.status, r.text, 'to the heartbeat') };
      const j = json(r.text);
      return { ok: true, changed: isObject(j) && j.changed === true };
    },
    async postMcp(body, { approvalId, deadlineAt, headers }) {
      // The path is built from the configured tenant; the approval header only when it is a uuid.
      const extra: Record<string, string> = approvalId && UUID_RE.test(approvalId) ? { [MCP_APPROVAL_HEADER]: approvalId.toLowerCase() } : {};
      // The 2026-07-28 request headers, by an allowlist (the signed headers are set after these and win).
      for (const [k, v] of Object.entries(headers ?? {})) if (MCP_REQUEST_HEADERS.includes(k.toLowerCase()) || k.toLowerCase() === MCP_SESSION_HEADER || /^mcp-param-[!#$%&'*+\-.^_`|~0-9a-z]+$/i.test(k)) extra[k.toLowerCase()] = v;
      const r = await request('POST', `/t/${opts.config.tenant}/mcp`, '', body, deadlineAt, extra);
      if (!r.ok) return r;
      return { ok: true, status: r.status, text: r.text };
    },
  };
}
