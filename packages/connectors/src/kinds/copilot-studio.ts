/**
 * Microsoft Copilot Studio / Azure AI Foundry: enforcement through the egress
 * proxy (HTTP actions, connectors) and the MCP proxy; identity mapped from
 * Entra (object id / app id); evidence from OpenTelemetry GenAI tool spans.
 */
import { actionClassFor, argKeys, argumentPreview, get, otlpAttributes, parseRecords, sha256, str, toDate } from '../parse';
import type { ConnectorDefinition, ExternalPrincipal, ImportedAction } from '../types';

function principalOf(r: Record<string, unknown>): ExternalPrincipal | null {
  const a = otlpAttributes(r);
  const oid = str(a['enduser.id'] ?? a['azure.entra.object_id'] ?? a['appid'] ?? a['azure.client.id'] ?? get(r, 'resource.attributes.appid'));
  const botId = str(a['gen_ai.agent.id'] ?? a['copilot.bot.id'] ?? get(r, 'resource.attributes.service.name'));
  if (!oid && !botId) return null;
  return { externalId: oid ? `entra:${oid}` : `foundry-agent:${botId}`, display: str(a['gen_ai.agent.name']) || botId || oid, attributes: { tenantId: str(a['azure.tenant.id']), agentId: botId, environment: str(a['copilot.environment.id']) } };
}

export function parseFoundrySpans(input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  for (const rec of parseRecords(input)) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    const a = otlpAttributes(r);
    const op = str(a['gen_ai.operation.name']);
    if (op !== 'execute_tool') continue;
    const principal = principalOf(r);
    if (!principal) continue;
    const name = str(a['gen_ai.tool.name'], 'tool');
    let args: Record<string, unknown> = {};
    try { args = typeof a['gen_ai.tool.call.arguments'] === 'string' ? (JSON.parse(str(a['gen_ai.tool.call.arguments'])) as Record<string, unknown>) : ((a['gen_ai.tool.call.arguments'] ?? {}) as Record<string, unknown>); } catch { args = {}; }
    const statusCode = str(get(r, 'status.code') ?? r.status_code);
    const err = statusCode === 'ERROR' || statusCode === 'STATUS_CODE_ERROR' ? str(get(r, 'status.message'), 'error') : null;
    out.push({
      importRef: str(r.span_id ?? r.spanId) ? `span:${str(r.span_id ?? r.spanId)}` : sha256({ n: name, a: args, t: str(r.start_time ?? r.startTimeUnixNano) }),
      principal,
      occurredAt: toDate(r.start_time ?? (typeof r.startTimeUnixNano === 'string' ? Number(r.startTimeUnixNano) / 1e6 : undefined)),
      server: 'foundry',
      toolName: name,
      action: 'tool.call',
      actionClass: actionClassFor(name),
      outcome: err ? 'error' : 'allowed',
      argKeys: argKeys(args),
      argumentPreview: argumentPreview(args),
      responseHash: a['gen_ai.tool.call.result'] === undefined ? null : sha256(a['gen_ai.tool.call.result']),
      traceId: str(r.trace_id ?? r.traceId) || null,
      costCents: 0,
      error: err,
    });
  }
  return out;
}

const FIXTURE = JSON.stringify({ spans: [
  { trace_id: 't1', span_id: 's1', start_time: '2026-09-10T13:00:00Z', attributes: { 'gen_ai.operation.name': 'execute_tool', 'gen_ai.tool.name': 'lookup_ticket', 'gen_ai.tool.call.arguments': '{"id":"T-1"}', 'gen_ai.tool.call.result': '{"state":"open"}', 'enduser.id': '00000000-aaaa-bbbb-cccc-000000000001', 'azure.tenant.id': 'contoso', 'gen_ai.agent.name': 'helpdesk' } },
  { trace_id: 't1', span_id: 's2', start_time: '2026-09-10T13:00:02Z', status: { code: 'ERROR', message: 'connector refused' }, attributes: { 'gen_ai.operation.name': 'execute_tool', 'gen_ai.tool.name': 'send_email', 'gen_ai.tool.call.arguments': '{"to":"cust@example.com"}', 'enduser.id': '00000000-aaaa-bbbb-cccc-000000000001' } },
  { trace_id: 't1', span_id: 's3', attributes: { 'gen_ai.operation.name': 'chat' } },
] });

export const copilotStudio: ConnectorDefinition = {
  kind: 'copilot-studio',
  name: 'Copilot Studio / Azure AI Foundry',
  runtime: 'copilot-studio',
  description: 'Copilot Studio agents and Azure AI Foundry agents. Map the Entra identity of the agent (object id or app id) to a Govern Agents agent, send HTTP actions through the egress proxy so they are decided before they run, and import GenAI tool spans from Application Insights / OpenTelemetry. Native Power Platform connectors are not decided: they appear only in imported spans, after they ran, as evidence.',
  enforcement: ['egress-proxy', 'mcp-proxy'],
  identity: { describe: 'The Entra object id (enduser.id) or application id, else the Foundry agent id.', extract: (r) => (r && typeof r === 'object' ? principalOf(r as Record<string, unknown>) : null) },
  evidence: { format: 'otel-genai-tool-spans', description: 'OpenTelemetry spans following the GenAI semantic conventions (gen_ai.operation.name = execute_tool), exported from Application Insights or an OTLP collector, JSON or NDJSON.', parse: parseFoundrySpans },
  policyPack: {
    slug: 'copilot-external-actions',
    name: 'Copilot external actions',
    description: 'Lookups flow; customer-facing and irreversible actions (sending mail, posting, deleting) need an approval; egress is limited to Microsoft Graph unless approved.',
    cedar: `permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "foundry" && !resource.irreversible };

permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "foundry" && resource.irreversible && context.approved };

permit(principal, action == SwaYantra::Action::"http.request", resource)
when { resource.host == "graph.microsoft.com" || context.approved };`,
  },
  setupGuide: 'docs/connectors/copilot-studio.md',
  conformance: {
    fixture: FIXTURE,
    expect: { imported: 2, principals: ['entra:00000000-aaaa-bbbb-cccc-000000000001'], tools: ['foundry/lookup_ticket', 'foundry/send_email'] },
    policyChecks: [
      { title: 'a lookup flows', action: 'tool.call', resource: { id: 'foundry/lookup_ticket', server: 'foundry', name: 'lookup_ticket', actionClass: 'informational' }, expect: 'allow' },
      { title: 'sending mail needs approval', action: 'tool.call', resource: { id: 'foundry/send_email', server: 'foundry', name: 'send_email', actionClass: 'customer-facing' }, expect: 'deny' },
      { title: 'Graph egress flows, other hosts do not', action: 'http.request', resource: { id: 'graph.microsoft.com', server: 'egress', name: 'GET graph.microsoft.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'graph.microsoft.com', method: 'GET' } }, expect: 'allow' },
      { title: 'unknown egress host is refused', action: 'http.request', resource: { id: 'evil.example', server: 'egress', name: 'GET evil.example', actionClass: 'informational', kind: 'egress', attributes: { host: 'evil.example', method: 'GET' } }, expect: 'deny' },
    ],
  },
};
