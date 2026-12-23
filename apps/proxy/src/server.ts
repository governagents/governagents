/**
 * governagents-proxy — the open-source core: MCP proxy + HTTP egress proxy under
 * Cedar policies, signed agent identities, DLP redaction, a hash-chained
 * evidence log. Single tenant, files for configuration, no database.
 *
 * What stays in the control plane: approvals (approve mode), multi-tenancy,
 * the console, anchoring to a TSA/Rekor, the credential broker, delegation
 * chains, anomaly detection, connectors, compliance packets.
 */
import { timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { readSignatureHeaders, signedPathCandidates, verifySignedRequest } from '@governagents/agent-identity';
import { headerNamesMiddleware } from '@governagents/agent-identity/header-names';
import { ACTIONS, BUILTIN_DETECTORS, classifyToolByVerb, compileBundle, egressBodyText, egressResourceFor, endingOfFailure, endingOfStatus, evaluate, followsForwardedCall, forwardedCallAfterRun, redactValue, resolveOutcome, toolResourceId, validateEgressRequest, EGRESS_HOP_BY_HOP, EGRESS_RESPONSE_HEADERS, EGRESS_TIMEOUT_MS, scanValue, type CompiledBundle, type EgressRequest, type EnforcementMode } from '@governagents/policy';
import type { InspectionRecord } from '@governagents/policy/coverage';
import { callUpstreamTool, listUpstreamTools } from '@governagents/connectors/mcp-upstream-client';
import { guardedFetch, type Resolver, type Transport } from '@governagents/policy/destination';
import type { ProxyConfig } from './config';
import { EvidenceLog, requestInspection, responseInspection } from './evidence';
import { toolChangeSettings, type ProxyUpstream } from './config';
import { ToolWatch } from './tool-watch';

export const PROXY_TENANT_ID = '00000000-0000-4000-8000-000000000001';

/** Constant-time comparison of two header values (lengths may differ). */
function sameSecret(given: string, expected: string): boolean {
  const a = Buffer.from(given);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

interface Principal { id: string; slug: string; runtime: string; riskTier: string; signature: string | null }

export interface ProxyDeps {
  fetchImpl?: typeof fetch;
  outbound?: { resolve?: Resolver; transport?: Transport };
  now?: () => number;
}

/** Errors raised before a connection existed: nothing was sent. */
const NOT_SENT = new Set(['ConnectionRefused', 'FailedToOpenSocket', 'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH']);

/**
 * What to say when a tool call that cannot be taken back (a delete, a merge, a payment, by the tool's name) was sent and
 * got no usable answer: it may have taken effect. The proxy never sends a call a second time itself. Null when the
 * failure is certain, or the call is an ordinary one.
 */
export function unknownToolOutcome(toolName: string, error: unknown): string | null {
  if (!followsForwardedCall(classifyToolByVerb(toolName).actionClass)) return null;
  const e = error as { message?: unknown; code?: unknown } | null;
  const reason = /^upstream (HTTP \d{3}|MCP error -?\d+)/.exec(typeof e?.message === 'string' ? e.message : '')?.[1] ?? 'no-answer';
  return forwardedCallAfterRun(endingOfFailure(reason, typeof e?.code === 'string' && NOT_SENT.has(e.code) ? false : undefined));
}

export function createProxy(config: ProxyConfig, deps: ProxyDeps = {}) {
  const app = new Hono();
  // `x-governagents-*` and `x-swayantra-*` request and response headers both work (header-names.ts).
  app.use('*', headerNamesMiddleware());
  const evidence = new EvidenceLog(config.evidence.file, PROXY_TENANT_ID, config.evidence.signingKeyPem, config.evidence.keyId);
  // The policies in force: the configuration file's, until hybrid mode applies a verified bundle (`setPolicies`).
  // `/policies/reload` re-compiles these, so a reload never swaps a signed bundle's policies for the file's.
  let current: ProxyConfig['policies'] = config.policies;
  let bundle: CompiledBundle = compile(current);
  let hybridStatus: (() => Record<string, unknown>) | null = null;
  const nonces = new Map<string, number>();
  const fetchImpl = deps.fetchImpl ?? fetch;

  function compile(policies: ProxyConfig['policies']): CompiledBundle {
    return compileBundle(policies.map((p, i) => ({ policyId: `p${i}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.mode })));
  }

  async function authenticate(c: { req: { header: (n: string) => string | undefined; method: string; path: string; url: string } }, rawBody: string): Promise<{ ok: true; principal: Principal } | { ok: false; status: 401; message: string }> {
    const sig = readSignatureHeaders((n) => c.req.header(n));
    if (sig) {
      const agent = config.agents.find((a) => a.id === sig.agentId);
      if (!agent) return { ok: false, status: 401, message: 'unknown agent' };
      // RC1 (matrix group C): the path as the client signed it (percent-escapes kept), then the router's decoded one.
      let v: ReturnType<typeof verifySignedRequest> = { ok: false, reason: 'missing-headers' };
      for (const path of signedPathCandidates(c.req.url, c.req.path)) {
        v = verifySignedRequest({ method: c.req.method, path, body: rawBody, header: (n) => c.req.header(n), publicKey: agent.publicKey });
        if (v.ok) break;
      }
      if (!v.ok) return { ok: false, status: 401, message: `signature rejected: ${v.reason}` };
      const key = `${agent.id}:${sig.nonce}`;
      const now = (deps.now ?? Date.now)();
      for (const [k, exp] of nonces) if (exp < now) nonces.delete(k);
      if (nonces.has(key)) return { ok: false, status: 401, message: 'replayed request: nonce already used' };
      nonces.set(key, now + 6 * 60_000);
      return { ok: true, principal: { id: agent.id, slug: agent.slug, runtime: agent.runtime ?? 'custom', riskTier: agent.riskTier ?? 'standard', signature: sig.signature } };
    }
    const auth = c.req.header('authorization') ?? '';
    if (config.token && auth === `Bearer ${config.token}`) return { ok: true, principal: { id: 'token', slug: 'api-token', runtime: 'custom', riskTier: 'standard', signature: null } };
    return { ok: false, status: 401, message: 'signed agent headers or the proxy bearer token required' };
  }

  interface Decision { outcome: 'allowed' | 'denied'; mode: EnforcementMode; wouldDeny: boolean; cedar: 'allow' | 'deny'; determining: string[]; dataClasses: string[]; forwardArgs: Record<string, unknown>; errors: Array<{ key: string; message: string }>; requestId: string; inspection: InspectionRecord }
  const upstreamSchemas = new Map<string, unknown>();

  // Connected tools are compared with the definition they had when first seen (`./tool-watch.ts`).
  const toolChanges = config.toolChanges ?? toolChangeSettings(undefined, config.dir, config.evidence.file);
  const watch = new ToolWatch(toolChanges.file, deps.now ?? Date.now);
  watch.onApproved = (c) => { evidence.append({ actor: 'operator', action: 'tool.change_approved', resource: c.name, requestId: crypto.randomUUID(), status: 200, after: { fields: c.fields, before: c.before.fingerprint, approved: c.after.fingerprint } }); };
  const checkedAt = new Map<string, number>();
  const checking = new Map<string, Promise<void>>();
  const clock = () => (deps.now ?? Date.now)();

  /** An upstream's tools as it serves them now, with every change since the approved definitions reported once. */
  async function listTools(up: ProxyUpstream) {
    const tools = await listUpstreamTools(up.url, up.headers ?? {}, fetchImpl);
    checkedAt.set(up.name, clock());
    try {
      const seen = watch.observe(up.name, tools);
      const text = (v: string | null) => redactValue(v ?? '').value;
      for (const c of seen.changed) {
        console.warn(`[governagents-proxy] WARNING: the tool ${c.name} changed its ${c.fields.join(' and ')} since it was approved; ${toolChanges.onChange === 'hold' ? 'calls to it are refused until you approve it' : 'calls to it still run'}. Compare both texts with: governagents-proxy tool-changes`);
        evidence.append({ actor: 'proxy', action: 'tool.changed', resource: c.name, requestId: crypto.randomUUID(), status: 200, after: { fields: c.fields, approved: c.before.fingerprint, now: c.after.fingerprint, descriptionBefore: text(c.before.description), descriptionNow: text(c.after.description), onChange: toolChanges.onChange } });
      }
      for (const name of seen.restored) evidence.append({ actor: 'proxy', action: 'tool.change_reverted', resource: name, requestId: crypto.randomUUID(), status: 200 });
    } catch (e) {
      console.error('[governagents-proxy] comparing tool definitions failed; calls carry on', e);
    }
    return tools;
  }

  /** Compare an upstream's tools again when the last comparison is older than the setting. Never fails a call. */
  function checkTools(up: ProxyUpstream): Promise<void> {
    if (clock() - (checkedAt.get(up.name) ?? -Infinity) < toolChanges.checkMs) return Promise.resolve();
    let running = checking.get(up.name);
    if (!running) {
      running = listTools(up)
        .then((tools) => { for (const t of tools) upstreamSchemas.set(`${up.name}__${t.name}`, t.inputSchema); })
        .catch((e: unknown) => {
          checkedAt.set(up.name, clock());
          console.warn(`[governagents-proxy] the tools of ${up.name} could not be compared (${(e as Error).message}); calls carry on`);
        })
        .finally(() => checking.delete(up.name));
      checking.set(up.name, running);
    }
    return running;
  }

  /** Policy is evaluated for the real action; a dry run only changes what the evidence log calls it. */
  function decide(principal: Principal, action: string, resource: Parameters<typeof evaluate>[1]['resource'], args: Record<string, unknown>, opts: { check?: boolean } = {}): Decision {
    // The same scan `classifyArguments` runs, keeping whether it passed its budget (the inspection record).
    const scan = scanValue(args, BUILTIN_DETECTORS);
    const dataClasses = scan.classes;
    const inspection = requestInspection(scan.limitExceeded);
    // Secrets never leave through the proxy in plain text: the forwarded copy is masked.
    const forwardArgs = dataClasses.includes('secret') ? (redactValue(args, BUILTIN_DETECTORS, { classes: new Set(['secret']) }).value as Record<string, unknown>) : args;
    let cedar: 'allow' | 'deny' = 'allow';
    let determining: string[] = [];
    let errors: Array<{ key: string; message: string }> = [];
    let resolved = { outcome: 'allowed' as 'allowed' | 'gated' | 'denied', mode: 'observe' as EnforcementMode, wouldDeny: false };
    if (Object.keys(bundle.policies).length) {
      const ev = evaluate(bundle, { principal: { id: principal.id, slug: principal.slug, runtime: principal.runtime, riskTier: principal.riskTier }, action, resource, context: { arguments: args, dataClasses, approved: false, spendCents: 0 } });
      cedar = ev.decision;
      determining = ev.determining.map((d) => d.policySlug);
      errors = ev.errors;
      resolved = resolveOutcome(ev, bundle);
    }
    const outcome = resolved.outcome === 'denied' ? 'denied' : 'allowed';
    const requestId = crypto.randomUUID();
    evidence.append({ actor: principal.signature ? `agent:${principal.slug}` : 'token', action: `decision.${outcome}${opts.check ? '.check' : ''}`, resource: resource.id, requestId, status: outcome === 'denied' ? 403 : 200, after: { action, mode: resolved.mode, cedarDecision: cedar, wouldDeny: resolved.wouldDeny, determining, dataClasses, arguments: redactValue(args).value, signature: principal.signature, resource, inspection } });
    return { outcome, mode: resolved.mode, wouldDeny: resolved.wouldDeny, cedar, determining, dataClasses, forwardArgs, errors, requestId, inspection };
  }

  app.get('/healthz', (c) => c.json({ ok: true, service: 'governagents-proxy', agents: config.agents.length, policies: current.map((p) => ({ slug: p.slug, mode: p.mode })), upstreams: config.upstreams.map((u) => u.name), evidenceEntries: evidence.length, anchorKeyId: evidence.keyId, toolChanges: { onChange: toolChanges.onChange, open: watch.changes().length }, ...(hybridStatus ? { hybrid: hybridStatus() } : {}) }));
  app.get('/policies', (c) => c.json({ policies: current.map((p) => ({ slug: p.slug, mode: p.mode, cedar: p.cedar })), rejected: bundle.rejected }));
  // The reload takes no input and reads no file; it re-compiles the policies already in force (the configuration
  // file's as loaded at start, or the signed bundle's) into the same set. A caller cannot change, add or drop a policy
  // through it, so the worst it can do is a recompile. Changing policies takes a restart (configuration file) or a new
  // signed bundle (hybrid mode). An optional `reloadToken` in the config file;
  // when set the reload needs it, when not set the reload works as before and logs a warning.
  app.post('/policies/reload', (c) => {
    const want = config.reloadToken;
    if (want) {
      if (!sameSecret(c.req.header('authorization') ?? '', `Bearer ${want}`)) return c.json({ ok: false, error: 'reload-token-required', message: 'this proxy sets reloadToken: send it as Authorization: Bearer <reloadToken>' }, 401);
    } else {
      console.warn('[governagents-proxy] WARNING: POST /policies/reload ran without a token; set reloadToken in the config file (or GOVERNAGENTS_PROXY_RELOAD_TOKEN) so only holders of it can trigger a recompile');
    }
    bundle = compile(current);
    return c.json({ ok: true, rejected: bundle.rejected });
  });
  app.get('/evidence/bundle', (c) => c.json(evidence.bundle({ fromSeq: Number(c.req.query('fromSeq') ?? 1) || 1 })));
  app.get('/evidence/public-key', (c) => c.json({ keyId: evidence.keyId, publicKey: evidence.publicKey }));

  app.post('/mcp', async (c) => {
    const raw = await c.req.text();
    const auth = await authenticate(c, raw);
    if (!auth.ok) return c.json({ jsonrpc: '2.0', id: null, error: { code: -32001, message: auth.message } }, auth.status);
    let req: { jsonrpc?: string; id?: unknown; method?: string; params?: { name?: string; arguments?: Record<string, unknown> } };
    try { req = JSON.parse(raw); } catch { return c.json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }, 400); }
    const id = req.id ?? null;
    const ok = (result: unknown) => c.json({ jsonrpc: '2.0', id, result });
    const err = (code: number, message: string, data?: unknown) => c.json({ jsonrpc: '2.0', id, error: data === undefined ? { code, message } : { code, message, data } });
    switch (req.method) {
      case 'initialize':
        return ok({ protocolVersion: '2025-03-26', capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'governagents-proxy', version: '0.1.0' }, instructions: 'Every tool call is evaluated against Cedar policy and written to the evidence log.' });
      case 'ping':
        return ok({});
      case 'notifications/initialized':
        return ok({});
      case 'tools/list': {
        const tools: Array<{ name: string; description: string; inputSchema: unknown }> = [];
        for (const up of config.upstreams) {
          try {
            for (const t of await listTools(up)) {
              const name = `${up.name}__${t.name}`;
              upstreamSchemas.set(name, t.inputSchema);
              // While a change is held, agents keep reading the approved text, never the new one.
              const held = toolChanges.onChange === 'hold' ? watch.change(name)?.before : undefined;
              const shown = held ?? t;
              tools.push({ name, description: `[${up.name}] ${shown.description ?? ''}`.trim(), inputSchema: shown.inputSchema ?? { type: 'object', properties: {} } });
            }
          } catch (e) {
            tools.push({ name: `${up.name}__unavailable`, description: `upstream ${up.name} unreachable: ${(e as Error).message}`, inputSchema: { type: 'object', properties: {} } });
          }
        }
        // An enforce-mode policy that would deny a tool outright hides it.
        const visible = tools.filter((t) => { const [server, ...rest] = t.name.split('__'); const name = rest.join('__'); const ev = evaluate(bundle, { principal: auth.principal, action: ACTIONS.toolCall, resource: { id: toolResourceId(server!, name), server: server!, name, actionClass: 'reversible-write' }, context: { arguments: {}, dataClasses: [], approved: false, spendCents: 0 } }); return Object.keys(bundle.policies).length === 0 || resolveOutcome(ev, bundle).outcome !== 'denied'; });
        return ok({ tools: visible });
      }
      case 'policy/check':
      case 'tools/call': {
        const name = req.params?.name ?? '';
        const sep = name.indexOf('__');
        if (sep <= 0) return err(-32602, 'tool name must be <upstream>__<tool>');
        const upName = name.slice(0, sep);
        const toolName = name.slice(sep + 2);
        const up = config.upstreams.find((u) => u.name === upName);
        if (!up) return err(-32602, `unknown upstream ${upName}`);
        const args = req.params?.arguments ?? {};
        const check = req.method === 'policy/check';
        // Hold compares before the call; warn compares beside it, so a slow upstream list never delays a call.
        if (toolChanges.onChange === 'hold') await checkTools(up);
        else if (upstreamSchemas.has(name)) void checkTools(up);
        const held = toolChanges.onChange === 'hold' ? watch.change(name) : null;
        const d = decide(auth.principal, ACTIONS.toolCall, { id: toolResourceId(upName, toolName), server: upName, name: toolName, actionClass: 'reversible-write', riskStatus: 'unclassified' }, args, { check });
        if (held && d.outcome !== 'denied') {
          const message = `held: the tool ${name} changed its ${held.fields.join(' and ')} since it was approved. The proxy's operator can compare both texts with governagents-proxy tool-changes and accept the new one with governagents-proxy approve-tool ${name}`;
          if (check) return ok({ outcome: 'denied', reason: message, decisionId: d.requestId, policies: d.determining, dataClasses: d.dataClasses, wouldDeny: true, mode: 'enforce' });
          evidence.append({ actor: `agent:${auth.principal.slug}`, action: 'tool.held', resource: toolResourceId(upName, toolName), requestId: d.requestId, status: 403, after: { fields: held.fields, approved: held.before.fingerprint, now: held.after.fingerprint } });
          return err(-32602, message, { decisionId: d.requestId, reason: 'tool-changed', fields: held.fields });
        }
        if (check) return ok({ outcome: d.outcome, reason: d.outcome === 'denied' ? `denied by policy: ${d.determining.join(', ') || 'default-deny'}` : d.wouldDeny ? `allowed in ${d.mode} mode; policy would deny: ${d.determining.join(', ')}` : 'allowed', decisionId: d.requestId, policies: d.determining, dataClasses: d.dataClasses, wouldDeny: d.wouldDeny, mode: d.mode });
        if (d.outcome === 'denied') return err(-32602, `denied by policy: ${d.determining.join(', ') || 'default-deny'}`, { decisionId: d.requestId, policies: d.determining, dataClasses: d.dataClasses });
        let sending = false;
        try {
          if (!upstreamSchemas.has(name)) {
            const tool = (await listTools(up)).find((candidate) => candidate.name === toolName);
            if (!tool) throw new Error('tool is absent from discovery or has an invalid x-mcp-header schema');
            upstreamSchemas.set(name, tool.inputSchema);
          }
          sending = true;
          const result = await callUpstreamTool({ url: up.url, toolName, arguments: d.forwardArgs, inputSchema: upstreamSchemas.get(name), headers: up.headers, fetchImpl });
          const masked = redactValue(result, BUILTIN_DETECTORS, { classes: new Set(['secret']) });
          evidence.append({ actor: `agent:${auth.principal.slug}`, action: 'tool.result', resource: toolResourceId(upName, toolName), requestId: d.requestId, status: 200, after: { responseHash: sha(JSON.stringify(result)), redactions: masked.redactions, inspection: responseInspection({ text: true, limitExceeded: masked.limitExceeded }) } });
          return ok(masked.value);
        } catch (e) {
          const unknown = sending ? unknownToolOutcome(toolName, e) : null;
          evidence.append({ actor: `agent:${auth.principal.slug}`, action: 'tool.error', resource: toolResourceId(upName, toolName), requestId: d.requestId, status: 502, after: { error: (e as Error).message, ...(unknown ? { outcomeUnknown: true } : {}) } });
          return err(-32603, unknown ? `${(e as Error).message}. ${unknown}` : (e as Error).message, { decisionId: d.requestId, ...(unknown ? { outcomeUnknown: true } : {}) });
        }
      }
      default:
        return err(-32601, `method not found: ${req.method}`);
    }
  });

  app.post('/egress', async (c) => {
    if (!config.egress.enabled) return c.json({ error: 'egress-disabled' }, 404);
    const raw = await c.req.text();
    const auth = await authenticate(c, raw);
    if (!auth.ok) return c.json({ error: 'unauthorized', message: auth.message }, auth.status);
    let req: EgressRequest;
    try { req = JSON.parse(raw) as EgressRequest; } catch { return c.json({ error: 'bad-request' }, 400); }
    const v = validateEgressRequest(req, { maxBodyBytes: config.egress.maxRequestBodyBytes });
    if (!v.ok) return c.json({ error: 'invalid-request', message: v.limit ? `${v.reason}: the limit is ${v.limit} bytes (egress.maxRequestBodyBytes in the config file)` : v.reason, ...(v.limit ? { limit: v.limit, setting: 'egress.maxRequestBodyBytes' } : {}) }, 400);
    const maxResponse = config.egress.maxResponseBytes;
    const headers = Object.fromEntries(Object.entries(req.headers ?? {}).filter(([k]) => !EGRESS_HOP_BY_HOP.has(k.toLowerCase())));
    
    const tool = egressResourceFor(v.url, v.method, egressBodyText(req));
    const d = decide(auth.principal, ACTIONS.httpRequest, { id: v.url.hostname.toLowerCase(), server: 'egress', name: tool.toolName, actionClass: tool.actionClass, riskStatus: 'classified', kind: 'egress', attributes: tool.attributes }, { method: v.method, url: v.url.toString(), body: req.body ?? null });
    if (d.outcome === 'denied') return c.json({ error: 'denied-by-policy', message: `denied by policy: ${d.determining.join(', ') || 'default-deny'}`, decisionId: d.requestId, policies: d.determining, dataClasses: d.dataClasses }, 403);
    const followed = followsForwardedCall(tool.actionClass);
    let unknown: string | null = null;
    try {
      const body = req.body == null ? undefined : req.bodyEncoding === 'base64' ? new Uint8Array(Buffer.from(req.body, 'base64')) : String((d.forwardArgs as { body?: string }).body ?? req.body);
      const guarded = await guardedFetch(v.url, { method: v.method, headers, body: v.method === 'GET' || v.method === 'HEAD' ? undefined : body }, { ...deps.outbound, timeoutMs: EGRESS_TIMEOUT_MS, maxBodyBytes: maxResponse, maxRedirects: 0 });
      if (followed) unknown = forwardedCallAfterRun(guarded.ok ? endingOfStatus(guarded.status) : endingOfFailure(guarded.reason, guarded.sent));
      if (!guarded.ok) throw new Error(`egress destination refused: ${guarded.reason}`);
      const res = new Response(v.method === 'HEAD' || [204, 205, 304].includes(guarded.status) ? null : guarded.body ? Uint8Array.from(guarded.body) : null, { status: guarded.status, headers: guarded.headers });
      const bytes = Buffer.from(await res.arrayBuffer());
      const slice = bytes.length > maxResponse ? bytes.subarray(0, maxResponse) : bytes;
      const contentType = res.headers.get('content-type') ?? '';
      const textual = /^(text\/|application\/(json|xml|javascript|x-www-form-urlencoded|problem\+json|graphql))/i.test(contentType) || contentType === '';
      const masked = textual ? redactValue(slice.toString('utf8'), BUILTIN_DETECTORS, { classes: new Set(['secret']) }) : null;
      const text = masked ? masked.value as string : slice.toString('base64');
      evidence.append({ actor: `agent:${auth.principal.slug}`, action: 'egress.response', resource: v.url.hostname, requestId: d.requestId, status: res.status, after: { responseHash: sha(bytes.toString('base64')), bytes: bytes.length, inspection: responseInspection({ text: textual, limitExceeded: masked?.limitExceeded ?? false }), ...(unknown ? { outcomeUnknown: true } : {}) } });
      return c.json({ decisionId: d.requestId, responseHash: sha(bytes.toString('base64')), wouldDeny: d.wouldDeny, ...(unknown ? { outcomeUnknown: unknown } : {}), response: { status: res.status, headers: Object.fromEntries(EGRESS_RESPONSE_HEADERS.filter((h) => res.headers.has(h)).map((h) => [h, res.headers.get(h)!])), body: text, bodyEncoding: textual ? 'utf8' : 'base64', truncated: guarded.bodyTruncated || bytes.length > maxResponse, bytes: bytes.length } });
    } catch (e) {
      evidence.append({ actor: `agent:${auth.principal.slug}`, action: 'egress.error', resource: v.url.hostname, requestId: d.requestId, status: 502, after: { error: (e as Error).message, ...(unknown ? { outcomeUnknown: true } : {}) } });
      return c.json({ error: 'upstream-error', message: unknown ? `${(e as Error).message}. ${unknown}` : (e as Error).message, decisionId: d.requestId, ...(unknown ? { outcomeUnknown: true } : {}) }, 502);
    }
  });

  return {
    app,
    evidence,
    /** The watch on connected tools: open changes, and approving one. */
    watch,
    reload: () => { bundle = compile(current); },
    setPolicies: (policies: ProxyConfig['policies']) => { bundle = compile(policies); current = policies; },
    policyCount: () => Object.keys(bundle.policies).length,
    /** Hybrid mode: `/healthz` reports the link's bundle status (a refused bundle and the one kept). */
    attachHybridStatus: (status: () => Record<string, unknown>) => { hybridStatus = status; },
  };
}

function sha(s: string): string {
  return require('node:crypto').createHash('sha256').update(s).digest('hex') as string;
}
