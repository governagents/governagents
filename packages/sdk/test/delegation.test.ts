/**
 * Delegation, sampling and A2A in the SDK: tokens minted by delegate() verify
 * with the parent's key; withDelegation() sends the header on every call;
 * createMessage() maps gates to ApprovalPendingError; A2A tasks and agent
 * cards go through governed egress.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { generateAgentKeypair, verifyDelegationToken } from '@governagents/agent-identity';
import { ApprovalPendingError, GovernAgentsClient } from '../src/index';

describe('@governagents/sdk delegation + A2A', () => {
  const parent = { id: crypto.randomUUID(), kp: generateAgentKeypair() };
  const child = { id: crypto.randomUUID(), kp: generateAgentKeypair() };
  let server: ReturnType<typeof Bun.serve>;
  const seen: Array<{ path: string; delegation: string | null; body: unknown }> = [];

  beforeAll(() => {
    server = Bun.serve({
      port: 0,
      fetch: async (req) => {
        const url = new URL(req.url);
        const body = JSON.parse(await req.text()) as Record<string, unknown>;
        seen.push({ path: url.pathname, delegation: req.headers.get('x-swayantra-delegation'), body });
        if (url.pathname.endsWith('/egress')) {
          const e = body as { url: string; method: string; body?: string };
          if (e.url.endsWith('/.well-known/agent.json')) return Response.json({ decisionId: 'd-card', responseHash: 'h', wouldDeny: false, response: { status: 200, headers: {}, body: JSON.stringify({ name: 'Remote', skills: [{ id: 'summarise' }] }), bodyEncoding: 'utf8', truncated: false, bytes: 40 } });
          const rpc = JSON.parse(e.body ?? '{}') as { id: number; method: string; params: { message: { parts: unknown[]; metadata: Record<string, unknown> } } };
          return Response.json({ decisionId: 'd-a2a', responseHash: 'h', wouldDeny: false, response: { status: 200, headers: {}, body: JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { id: 'task-1', status: { state: 'completed' }, echo: rpc.params.message } }), bodyEncoding: 'utf8', truncated: false, bytes: 10 } });
        }
        const rpc = body as { id: number; method: string; params: { messages?: Array<{ content: { text: string } }> } };
        if (rpc.method === 'tools/list') return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { tools: [] } });
        if (rpc.method === 'sampling/createMessage') {
          const text = rpc.params.messages?.[0]?.content.text ?? '';
          if (text.includes('gate')) return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { role: 'assistant', content: { type: 'text', text: '' }, model: null, stopReason: 'approval_required', _meta: { approvalRequired: true, pendingApprovalId: 'apr-s', decisionId: 'd-s' } } });
          return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { role: 'assistant', content: { type: 'text', text: `echo: ${text}` }, model: 'stub', stopReason: 'stop', _meta: { forwarded: true, decisionId: 'd-ok' } } });
        }
        return Response.json({ jsonrpc: '2.0', id: rpc.id, error: { code: -32601, message: 'method not found' } });
      },
    });
  });
  afterAll(() => server.stop(true));

  const client = (agent: { id: string; kp: ReturnType<typeof generateAgentKeypair> }, delegation?: string[]) => new GovernAgentsClient({ baseUrl: `http://127.0.0.1:${server.port}`, tenantSlug: 'acme', agent: { agentId: agent.id, privateKeyPem: agent.kp.privateKeyPem }, delegation });

  it('delegate() mints a token the parent key verifies; withDelegation() sends the header; sampling and A2A go through', async () => {
    const parentClient = client(parent);
    const token = parentClient.delegate({ toAgentId: child.id, ttlMs: 60_000, scope: { hosts: ['agents.example'] }, purpose: 'summarise' });
    expect(verifyDelegationToken(token, { publicKeys: [parent.kp.publicKey], subjectAgentId: child.id }).ok).toBe(true);
    expect(() => new GovernAgentsClient({ baseUrl: 'http://x', tenantSlug: 'acme', token: 't' }).delegate({ toAgentId: child.id })).toThrow(/agent/);
    const worker = client(child).withDelegation([token]);
    await worker.listTools();
    expect(seen.at(-1)).toMatchObject({ path: '/t/acme/mcp', delegation: token });
    const msg = await worker.createMessage({ messages: [{ role: 'user', content: { type: 'text', text: 'hello' } }], maxTokens: 16 });
    expect(msg).toMatchObject({ content: { text: 'echo: hello' }, model: 'stub', _meta: { forwarded: true } });
    await expect(worker.createMessage({ messages: [{ role: 'user', content: { type: 'text', text: 'please gate' } }] })).rejects.toBeInstanceOf(ApprovalPendingError);
    const card = await parentClient.agentCard('https://agents.example/remote/');
    expect(card).toMatchObject({ name: 'Remote' });
    expect((seen.at(-1)!.body as { url: string }).url).toBe('https://agents.example/remote/.well-known/agent.json');
    const sent = await parentClient.sendA2ATask('https://agents.example/remote/a2a', { text: 'summarise Q3', delegation: [token] });
    expect(sent.decisionId).toBe('d-a2a');
    expect(sent.result).toMatchObject({ id: 'task-1', echo: { parts: [{ kind: 'text', text: 'summarise Q3' }], metadata: { 'swayantra/delegation': [token] } } });
    expect(sent.error).toBeNull();
  });
});
