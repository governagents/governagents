/**
 * The SDK against a stub control plane: signed headers on every call,
 * approval wait/retry on gated calls, policy checks, governed egress as a
 * Response, and the three framework wrappers.
 *
 * `waitForApproval` long-polls the one approval it was given
 * (`GET /t/{slug}/agent/approvals/{id}?wait=…` signed, or MCP
 * `approvals/wait` for a token client), then retries the call once with the
 * approval header. It never adopts a second pending id, even when the stub
 * hands out a new one on every un-approved call.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { ApprovalPendingError, NotForwardedError, PolicyDeniedError, GovernAgentsClient, GovernAgentsError, anthropicToolUseMiddleware, asLangChainTool, openAiAgentsGuardrail, pendingApprovalOf } from '../src/index';

describe('@governagents/sdk', () => {
  const kp = generateAgentKeypair();
  const agentId = crypto.randomUUID();
  let server: ReturnType<typeof Bun.serve>;
  let gatedPolls = 0;
  const seen: Array<{ path: string; verified: boolean; approval: string | null }> = [];
  /** What each approval reads as on the next status poll (`pending` until a test decides it). */
  const decided = new Map<string, 'approved' | 'rejected'>();
  const statusPolls: Array<{ id: string; wait: string | null; via: 'agent-route' | 'mcp'; verified: boolean }> = [];
  let nextGateId = 9;
  const statusOf = (id: string) => ({ id, status: decided.get(id) ?? 'pending', votes: decided.get(id) === 'approved' ? 1 : 0, votesRequired: 1, expiresAt: new Date(Date.now() + 3_600_000).toISOString(), approvedValidUntil: null, consumed: false, channelsNotified: ['slack'], consumedByAttempt: null });

  beforeAll(() => {
    server = Bun.serve({
      port: 0,
      fetch: async (req) => {
        const url = new URL(req.url);
        const body = await req.text();
        const verified = verifySignedRequest({ method: req.method, path: url.pathname, body, header: (n) => req.headers.get(n) ?? undefined, publicKey: kp.publicKey }).ok;
        const approval = req.headers.get('x-swayantra-approval');
        seen.push({ path: url.pathname, verified, approval });
        const statusMatch = /^\/t\/acme\/agent\/approvals\/([^/]+)$/.exec(url.pathname);
        if (statusMatch) {
          const id = decodeURIComponent(statusMatch[1]!);
          statusPolls.push({ id, wait: url.searchParams.get('wait'), via: 'agent-route', verified: req.method === 'GET' && verified });
          if (!id.startsWith('apr-')) return Response.json({ error: 'not-found', message: 'approval not found' }, { status: 404 });
          // hold a pending poll briefly, as the long poll does
          if (!decided.has(id) && url.searchParams.get('wait')) await Bun.sleep(30);
          return Response.json(statusOf(id));
        }
        if (url.pathname.endsWith('/egress')) {
          const j = JSON.parse(body) as { url: string; method: string };
          if (j.url.includes('evil')) return Response.json({ error: 'denied-by-policy', message: 'denied by policy: egress', decisionId: 'd-e', policies: ['egress'] }, { status: 403 });
          // A plan without egress forwarding answers 200 with the decision, nothing sent
          if (j.url.includes('unforwarded')) return Response.json({ outcome: 'allowed', forwarded: false, message: 'egress forwarding is not included in this plan; the request was not sent', decisionId: 'd-nf', wouldDeny: false, entitlement: { code: 'egress_forwarding_not_included', feature: 'egress.forwarding' } });
          if (j.method === 'DELETE' && !approval) return Response.json({ error: 'approval-required', message: 'approval required', decisionId: 'd-g', pendingApprovalId: 'apr-1', retry: { header: 'x-swayantra-approval', value: 'apr-1' } }, { status: 202 });
          return Response.json({ decisionId: 'd-ok', responseHash: 'h', wouldDeny: false, response: { status: 200, headers: { 'content-type': 'application/json' }, body: '{"pong":true}', bodyEncoding: 'utf8', truncated: false, bytes: 13 } });
        }
        const rpc = JSON.parse(body) as { id: number; method: string; params: { name?: string; arguments?: Record<string, unknown> } };
        const ok = (result: unknown) => Response.json({ jsonrpc: '2.0', id: rpc.id, result });
        if (rpc.method === 'tools/list') return ok({ tools: [{ name: 'gw__t1', description: 'one', inputSchema: {} }] });
        if (rpc.method === 'approvals/wait' || rpc.method === 'approvals/status') {
          const p = rpc.params as unknown as { approvalId: string; wait?: number };
          statusPolls.push({ id: p.approvalId, wait: p.wait === undefined ? null : String(p.wait), via: 'mcp', verified });
          return ok(statusOf(p.approvalId));
        }
        if (rpc.method === 'tools/call' && rpc.params.name === 'gw__wait') {
          // every un-approved call raises a new pending id; only the approved retry runs
          if (approval && decided.get(approval) === 'approved') return ok({ content: [{ type: 'text', text: `ran with ${approval}` }] });
          if (approval && decided.get(approval) === 'rejected') return Response.json({ jsonrpc: '2.0', id: rpc.id, error: { code: -32602, message: 'denied: a person rejected this exact request; change the request or retry after the rejection cooldown', data: { decisionId: 'd-r', policies: [] } } });
          const id = approval ?? `apr-${nextGateId++}`;
          return ok({ content: [{ type: 'text', text: 'held' }], _meta: { approvalRequired: true, pendingApprovalId: id, decisionId: `d-${id}`, retry: { header: 'x-swayantra-approval', value: id } } });
        }
        if (rpc.method === 'tools/call' && (rpc.params.name === 'gw__new' || rpc.params.name === 'gw__sconly')) {
          // The request_created result (isError, structuredContent), with or without the older _meta fields
          if (approval && decided.get(approval) === 'approved') return ok({ content: [{ type: 'text', text: `ran with ${approval}` }] });
          const id = approval ?? `apr-${nextGateId++}`;
          const sc = { status: 'request_created', approvalId: id, statusUrl: `/t/acme/agent/approvals/${id}`, statusMethod: 'approvals/status', channels: ['slack'], expiresAt: '2026-10-16T12:00:00.000Z', votesRequired: 1, decisionId: `d-${id}` };
          const text = `swayantra: pending_approval id=${id} status_url=/t/acme/agent/approvals/${id} channels=slack expires=2026-10-16T12:00:00.000Z\nWaiting for approval.`;
          return ok({ content: [{ type: 'text', text }], isError: true, structuredContent: sc, ...(rpc.params.name === 'gw__new' ? { _meta: { approvalRequired: true, pendingApprovalId: id, decisionId: `d-${id}`, retry: { header: 'x-swayantra-approval', value: id } } } : {}) });
        }
        if (rpc.method === 'policy/check') return ok({ outcome: rpc.params.name === 'gw__bad' ? 'denied' : rpc.params.name === 'gw__gate' ? 'gated' : 'allowed', reason: 'x', decisionId: 'd', policies: [], dataClasses: [], wouldDeny: false, mode: 'observe' });
        if (rpc.method === 'tools/call') {
          if (rpc.params.name === 'gw__bad') return Response.json({ jsonrpc: '2.0', id: rpc.id, error: { code: -32602, message: 'denied by policy: no-irreversible', data: { decisionId: 'd-x', policies: ['no-irreversible'] } } });
          if (rpc.params.name === 'gw__gate') {
            if (approval === 'apr-9' && gatedPolls >= 2) return ok({ content: [{ type: 'text', text: 'done after approval' }] });
            gatedPolls += 1;
            return ok({ content: [{ type: 'text', text: 'held' }], _meta: { approvalRequired: true, pendingApprovalId: 'apr-9', decisionId: 'd-9', retry: { header: 'x-swayantra-approval', value: 'apr-9' } } });
          }
          return ok({ content: [{ type: 'text', text: `ran ${rpc.params.name} with ${JSON.stringify(rpc.params.arguments)}` }] });
        }
        return Response.json({ jsonrpc: '2.0', id: rpc.id, error: { code: -32601, message: 'method not found' } });
      },
    });
  });
  afterAll(() => server.stop(true));

  const client = () => new GovernAgentsClient({ baseUrl: `http://127.0.0.1:${server.port}`, tenantSlug: 'acme', agent: { agentId, privateKeyPem: kp.privateKeyPem } });

  it('signs every request and lists, calls, and checks tools', async () => {
    const sy = client();
    expect((await sy.listTools())[0]!.name).toBe('gw__t1');
    const r = await sy.callTool<{ content: Array<{ text: string }> }>('gw__t1', { a: 1 });
    expect(r.content[0]!.text).toBe('ran gw__t1 with {"a":1}');
    expect((await sy.check('gw__bad')).outcome).toBe('denied');
    expect(seen.every((s) => s.verified)).toBe(true);
    await expect(sy.callTool('gw__bad')).rejects.toBeInstanceOf(PolicyDeniedError);
    try { await sy.callTool('gw__bad'); } catch (e) { expect((e as PolicyDeniedError).policies).toEqual(['no-irreversible']); }
  });

  it('a gated call throws by default', async () => {
    const sy = client();
    await expect(sy.callTool('gw__gate')).rejects.toBeInstanceOf(ApprovalPendingError);
    try { await sy.callTool('gw__gate'); } catch (e) { expect((e as ApprovalPendingError).approvalId).toBe('apr-9'); }
  });

  it('waitForApproval long-polls the one approval on the signed status route, then retries once with the header', async () => {
    const sy = client();
    const callsBefore = seen.filter((s) => s.path.endsWith('/mcp')).length;
    const pollsBefore = statusPolls.length;
    const first = `apr-${nextGateId}`;
    // a person approves while the client waits
    setTimeout(() => decided.set(first, 'approved'), 150);
    const done = await sy.callTool<{ content: Array<{ text: string }> }>('gw__wait', {}, { waitForApproval: { timeoutMs: 10_000, intervalMs: 20 } });
    expect(done.content[0]!.text).toBe(`ran with ${first}`);
    const calls = seen.filter((s) => s.path.endsWith('/mcp')).slice(callsBefore);
    // the first call and exactly one retry, which carries the approval id
    expect(calls.map((c) => c.approval)).toEqual([null, first]);
    const polls = statusPolls.slice(pollsBefore);
    expect(polls.length).toBeGreaterThanOrEqual(1);
    // one approval id throughout: it never adopted another pending id
    expect([...new Set(polls.map((p) => p.id))]).toEqual([first]);
    expect(polls.every((p) => p.via === 'agent-route' && p.verified && Number(p.wait) > 0 && Number(p.wait) <= 25)).toBe(true);
  });

  it('a rejected approval ends the wait: the one retry is denied with the reason', async () => {
    const sy = client();
    const id = `apr-${nextGateId}`;
    setTimeout(() => decided.set(id, 'rejected'), 100);
    const err = await sy.callTool('gw__wait', {}, { waitForApproval: { timeoutMs: 10_000, intervalMs: 20 } }).catch((e) => e);
    expect(err).toBeInstanceOf(PolicyDeniedError);
    expect((err as PolicyDeniedError).message).toContain('rejected');
  });

  it('a timeout ends the wait: the one retry is still gated on the same approval', async () => {
    const sy = client();
    const id = `apr-${nextGateId}`;
    const callsBefore = seen.filter((s) => s.path.endsWith('/mcp')).length;
    const err = await sy.callTool('gw__wait', {}, { waitForApproval: { timeoutMs: 1_200, intervalMs: 50 } }).catch((e) => e);
    expect(err).toBeInstanceOf(ApprovalPendingError);
    expect((err as ApprovalPendingError).approvalId).toBe(id);
    expect(seen.filter((s) => s.path.endsWith('/mcp')).slice(callsBefore).map((c) => c.approval)).toEqual([null, id]);
  });

  it('a token client waits through the MCP approvals/wait method', async () => {
    const sy = new GovernAgentsClient({ baseUrl: `http://127.0.0.1:${server.port}`, tenantSlug: 'acme', token: 'swy_x' });
    const pollsBefore = statusPolls.length;
    const id = `apr-${nextGateId}`;
    setTimeout(() => decided.set(id, 'approved'), 100);
    const done = await sy.callTool<{ content: Array<{ text: string }> }>('gw__wait', {}, { waitForApproval: { timeoutMs: 10_000 } });
    expect(done.content[0]!.text).toBe(`ran with ${id}`);
    const polls = statusPolls.slice(pollsBefore);
    expect(polls.length).toBeGreaterThanOrEqual(1);
    expect(polls.every((p) => p.via === 'mcp' && p.id === id)).toBe(true);
    expect(await sy.approvalStatus(id)).toMatchObject({ id, status: 'approved' });
  });

  it('1.11: both result shapes: structuredContent request_created is read first, the older _meta still works', async () => {
    const sy = client();
    // the new shape, with and without the _meta fields older SDKs read
    for (const tool of ['gw__new', 'gw__sconly']) {
      const id = `apr-${nextGateId}`;
      const err = await sy.callTool(tool).catch((e) => e);
      expect(err).toBeInstanceOf(ApprovalPendingError);
      expect((err as ApprovalPendingError).approvalId).toBe(id);
      expect((err as ApprovalPendingError).decisionId).toBe(`d-${id}`);
      expect((err as ApprovalPendingError).pending).toEqual({ status: 'request_created', approvalId: id, statusUrl: `/t/acme/agent/approvals/${id}`, statusMethod: 'approvals/status', channels: ['slack'], expiresAt: '2026-10-16T12:00:00.000Z', votesRequired: 1, decisionId: `d-${id}` });
    }
    // the older shape (only _meta.approvalRequired)
    const old = await sy.callTool('gw__gate').catch((e) => e);
    expect(old).toBeInstanceOf(ApprovalPendingError);
    expect((old as ApprovalPendingError).approvalId).toBe('apr-9');
    expect(pendingApprovalOf({ content: [], _meta: { approvalRequired: true, pendingApprovalId: 'apr-9', decisionId: 'd-9' } })).toMatchObject({ status: 'request_created', approvalId: 'apr-9', decisionId: 'd-9', statusUrl: null });
    // not gated: an ordinary result, an error result without request_created, nothing
    expect(pendingApprovalOf({ content: [{ type: 'text', text: 'ok' }] })).toBeNull();
    expect(pendingApprovalOf({ content: [], isError: true, structuredContent: { status: 'failed' } })).toBeNull();
    expect(pendingApprovalOf(null)).toBeNull();
    // with waitForApproval: waits on that id, then the identical call again with the header runs it
    const id = `apr-${nextGateId}`;
    setTimeout(() => decided.set(id, 'approved'), 100);
    const done = await sy.callTool<{ content: Array<{ text: string }> }>('gw__sconly', {}, { waitForApproval: { timeoutMs: 10_000, intervalMs: 20 } });
    expect(done.content[0]!.text).toBe(`ran with ${id}`);
  });

  it('approvalStatus reads one approval; a missing one is a GovernAgentsError with status 404', async () => {
    const sy = client();
    expect(await sy.approvalStatus('apr-1')).toMatchObject({ id: 'apr-1', status: 'pending', channelsNotified: ['slack'] });
    const err = await sy.approvalStatus('nope').catch((e) => e);
    expect(err).toBeInstanceOf(GovernAgentsError);
    expect((err as GovernAgentsError).details.status).toBe(404);
  });

  it('egress returns a Response, denies and gates like the proxy', async () => {
    const sy = client();
    const res = await sy.fetch('https://api.github.com/ping');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ pong: true });
    expect(res.headers.get('x-swayantra-decision')).toBe('d-ok');
    await expect(sy.fetch('https://evil.example/')).rejects.toBeInstanceOf(PolicyDeniedError);
    // Not forwarded is an error the caller can tell apart, carrying the decision and the flag
    const notForwarded = await sy.fetch('https://unforwarded.example/').catch((e) => e);
    expect(notForwarded).toBeInstanceOf(NotForwardedError);
    expect(notForwarded).toMatchObject({ decisionId: 'd-nf', entitlement: { code: 'egress_forwarding_not_included', feature: 'egress.forwarding' } });
    await expect(sy.egress({ method: 'DELETE', url: 'https://api.github.com/x' })).rejects.toBeInstanceOf(ApprovalPendingError);
    const after = await sy.egress({ method: 'DELETE', url: 'https://api.github.com/x' }, { approvalId: 'apr-1' });
    expect(after.decisionId).toBe('d-ok');
    // A gated egress waits on its approval and retries once with the header
    decided.delete('apr-1');
    setTimeout(() => decided.set('apr-1', 'approved'), 100);
    const egressBefore = seen.filter((s) => s.path.endsWith('/egress')).length;
    const waited = await sy.egress({ method: 'DELETE', url: 'https://api.github.com/x' }, { waitForApproval: { timeoutMs: 10_000 } });
    expect(waited.decisionId).toBe('d-ok');
    expect(seen.filter((s) => s.path.endsWith('/egress')).slice(egressBefore).map((c) => c.approval)).toEqual([null, 'apr-1']);
  });

  it('wrappers: LangChain tool, OpenAI Agents guardrail, Anthropic tool_result', async () => {
    const sy = client();
    const lc = asLangChainTool(sy, 'gw__t1', { description: 'desc' });
    expect(await lc.invoke({ repo: 'a' })).toBe('ran gw__t1 with {"repo":"a"}');
    const guard = openAiAgentsGuardrail(sy);
    expect((await guard.run('gw__bad', {})).tripwireTriggered).toBe(true);
    expect((await guard.run('gw__t1', {})).tripwireTriggered).toBe(false);
    expect((await openAiAgentsGuardrail(sy, { tripOnGate: false }).run('gw__gate', {})).tripwireTriggered).toBe(false);
    const mw = anthropicToolUseMiddleware(sy);
    expect(await mw({ type: 'tool_use', id: 'tu1', name: 'gw__t1', input: { x: 1 } })).toMatchObject({ type: 'tool_result', tool_use_id: 'tu1', content: 'ran gw__t1 with {"x":1}' });
    expect(await mw({ type: 'tool_use', id: 'tu2', name: 'gw__bad', input: {} })).toMatchObject({ is_error: true });
    expect((await mw({ type: 'tool_use', id: 'tu3', name: 'gw__gate', input: {} })).content).toContain('apr-9');
  });

  it('token auth sends a bearer header instead of signatures', async () => {
    const sy = new GovernAgentsClient({ baseUrl: `http://127.0.0.1:${server.port}`, tenantSlug: 'acme', token: 'swy_x' });
    await sy.listTools();
    expect(seen.at(-1)!.verified).toBe(false);
    expect(() => new GovernAgentsClient({ baseUrl: 'x', tenantSlug: 'y' })).toThrow();
  });
});
