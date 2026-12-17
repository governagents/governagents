/**
 * OpenAI Agents SDK: decided before the action only for tools registered as MCP
 * upstreams (callTool) and HTTP through the egress proxy. The SDK helper
 * (openAiAgentsGuardrail / policy_guardrail) is a policy/check dry run on an
 * upstream tool name, not a tool-call hook. Function tools are evidence only,
 * imported after they ran from Agents SDK trace exports (spans with
 * span_data.type "function"). docs/connectors/openai-agents.md.
 */
import { actionClassFor, argKeys, argumentPreview, get, parseRecords, sha256, str, toDate } from '../parse';
import type { ConnectorDefinition, ExternalPrincipal, ImportedAction } from '../types';

function principalOf(r: Record<string, unknown>): ExternalPrincipal | null {
  const agent = str(get(r, 'metadata.swayantra_agent') ?? get(r, 'trace.metadata.swayantra_agent'));
  const workflow = str(r.workflow_name ?? get(r, 'trace.workflow_name') ?? get(r, 'span_data.agent') ?? r.agent_name);
  if (!agent && !workflow) return null;
  return { externalId: agent || `openai-workflow:${workflow}`, display: agent || workflow, attributes: { workflow, groupId: str(r.group_id), traceId: str(r.trace_id) } };
}

export function parseOpenAiAgentSpans(input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  const records = parseRecords(input);
  // Traces carry the workflow name; spans reference them by trace_id.
  const workflows = new Map<string, Record<string, unknown>>();
  for (const rec of records) {
    const r = rec as Record<string, unknown>;
    if (r && typeof r === 'object' && str(r.object) === 'trace' && str(r.id)) workflows.set(str(r.id), r);
  }
  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    const data = (r.span_data ?? {}) as Record<string, unknown>;
    if (str(data.type) !== 'function') continue;
    const trace = workflows.get(str(r.trace_id));
    const principal = principalOf({ ...r, workflow_name: r.workflow_name ?? trace?.workflow_name, metadata: r.metadata ?? trace?.metadata, group_id: r.group_id ?? trace?.group_id });
    if (!principal) continue;
    const name = str(data.name, 'function');
    let args: Record<string, unknown> = {};
    try { args = typeof data.input === 'string' ? (JSON.parse(data.input) as Record<string, unknown>) : ((data.input ?? {}) as Record<string, unknown>); } catch { args = { input: str(data.input) }; }
    const err = r.error ? str((r.error as { message?: unknown }).message ?? r.error) : null;
    out.push({
      importRef: str(r.id) ? `span:${str(r.id)}` : sha256({ n: name, a: args, t: str(r.started_at) }),
      principal,
      occurredAt: toDate(r.started_at),
      server: 'openai-agents',
      toolName: name,
      action: 'tool.call',
      actionClass: actionClassFor(name),
      outcome: err ? 'error' : 'allowed',
      argKeys: argKeys(args),
      argumentPreview: argumentPreview(args),
      responseHash: data.output === undefined ? null : sha256(data.output),
      traceId: str(r.trace_id) || null,
      costCents: 0,
      error: err,
    });
  }
  return out;
}

const FIXTURE = [
  { object: 'trace', id: 'trace_1', workflow_name: 'support-agent', group_id: 'g1', metadata: {} },
  { object: 'trace.span', id: 'span_1', trace_id: 'trace_1', started_at: '2026-09-10T12:00:00Z', span_data: { type: 'function', name: 'get_order', input: '{"order_id": 7}', output: '{"status":"shipped"}' } },
  { object: 'trace.span', id: 'span_2', trace_id: 'trace_1', started_at: '2026-09-10T12:00:03Z', span_data: { type: 'function', name: 'issue_refund', input: '{"order_id": 7, "amount": 30}' }, error: { message: 'guardrail tripped' } },
  { object: 'trace.span', id: 'span_3', trace_id: 'trace_1', started_at: '2026-09-10T12:00:04Z', span_data: { type: 'generation' } },
].map((r) => JSON.stringify(r)).join('\n');

export const openaiAgents: ConnectorDefinition = {
  kind: 'openai-agents',
  name: 'OpenAI Agents SDK',
  runtime: 'openai',
  description: 'Decided before the action only for tools registered as MCP upstreams (the SDK\'s callTool) and HTTP through the egress proxy. Function tools are not decided: the SDK guardrail helper is a dry run that raises no approval, and function calls appear only in imported trace spans, after they ran, as evidence.',
  enforcement: ['sdk', 'egress-proxy', 'mcp-proxy'],
  identity: { describe: 'The `swayantra_agent` trace metadata, else the workflow name.', extract: (r) => (r && typeof r === 'object' ? principalOf(r as Record<string, unknown>) : null) },
  evidence: { format: 'openai-agents-spans', description: 'Agents SDK trace export: trace objects plus function spans (span_data.type "function"), NDJSON or an array.', parse: parseOpenAiAgentSpans },
  policyPack: {
    slug: 'openai-agents-guarded',
    name: 'OpenAI Agents guarded',
    description: 'Function tools flow unless they are financial, customer-facing or irreversible, which need an approval.',
    cedar: `permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "openai-agents" && !resource.irreversible };

permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "openai-agents" && resource.irreversible && context.approved };`,
  },
  setupGuide: 'docs/connectors/openai-agents.md',
  conformance: {
    fixture: FIXTURE,
    expect: { imported: 2, principals: ['openai-workflow:support-agent'], tools: ['openai-agents/get_order', 'openai-agents/issue_refund'] },
    policyChecks: [
      { title: 'a read flows', action: 'tool.call', resource: { id: 'openai-agents/get_order', server: 'openai-agents', name: 'get_order', actionClass: 'informational' }, expect: 'allow' },
      { title: 'a refund needs approval', action: 'tool.call', resource: { id: 'openai-agents/issue_refund', server: 'openai-agents', name: 'issue_refund', actionClass: 'financial' }, expect: 'deny' },
    ],
  },
};
