/**
 * AWS Bedrock (Agents and AgentCore): enforcement through the MCP proxy
 * (AgentCore Gateway targets point at the proxy) and the egress proxy;
 * evidence from Bedrock agent traces (InvokeAgent trace events, CloudWatch).
 */
import { actionClassFor, argKeys, argumentPreview, get, parseRecords, sha256, str, toDate } from '../parse';
import type { ConnectorDefinition, ExternalPrincipal, ImportedAction } from '../types';

function principalOf(r: Record<string, unknown>): ExternalPrincipal | null {
  const arn = str(r.agentArn ?? get(r, 'agent.arn') ?? r.roleArn);
  const agentId = str(r.agentId ?? get(r, 'agent.id'));
  if (!arn && !agentId) return null;
  return { externalId: arn || `bedrock-agent:${agentId}`, display: str(r.agentName) || agentId || arn, attributes: { agentId, aliasId: str(r.agentAliasId), sessionId: str(r.sessionId), region: str(r.region) } };
}

export function parseBedrockTraces(input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  for (const rec of parseRecords(input)) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    const principal = principalOf(r);
    if (!principal) continue;
    const inv = (get(r, 'trace.orchestrationTrace.invocationInput.actionGroupInvocationInput') ?? get(r, 'actionGroupInvocationInput')) as Record<string, unknown> | undefined;
    if (!inv) continue;
    const group = str(inv.actionGroupName, 'action-group');
    const fn = str(inv.function ?? inv.apiPath, 'invoke');
    const params = Array.isArray(inv.parameters) ? Object.fromEntries((inv.parameters as Array<{ name?: string; value?: unknown }>).map((p) => [str(p.name, 'param'), p.value])) : {};
    const obs = get(r, 'trace.orchestrationTrace.observation.actionGroupInvocationOutput') as Record<string, unknown> | undefined;
    const failure = get(r, 'trace.failureTrace.failureReason');
    const at = toDate(r.timestamp ?? r.eventTime ?? get(r, 'trace.orchestrationTrace.invocationInput.traceId'));
    out.push({
      importRef: sha256({ s: str(r.sessionId), tr: str(get(r, 'trace.orchestrationTrace.invocationInput.traceId')), g: group, f: fn, p: params }),
      principal,
      occurredAt: at,
      server: `bedrock:${group}`,
      toolName: fn,
      action: 'tool.call',
      actionClass: actionClassFor(fn.replace(/^\//, '').replace(/\//g, '_')),
      outcome: failure ? 'error' : 'allowed',
      argKeys: argKeys(params),
      argumentPreview: argumentPreview(params),
      responseHash: obs ? sha256(obs) : null,
      traceId: str(get(r, 'trace.orchestrationTrace.invocationInput.traceId')) || str(r.sessionId) || null,
      costCents: 0,
      error: failure ? str(failure) : null,
    });
  }
  return out;
}

const FIXTURE = JSON.stringify([
  { agentId: 'AGT1', agentArn: 'arn:aws:bedrock:us-east-1:123456789012:agent/AGT1', agentAliasId: 'TSTALIASID', sessionId: 'sess-1', timestamp: '2026-09-10T10:00:00Z', trace: { orchestrationTrace: { invocationInput: { traceId: 't-1', actionGroupInvocationInput: { actionGroupName: 'crm', function: 'lookup_customer', parameters: [{ name: 'email', value: 'jane@example.com' }] } }, observation: { actionGroupInvocationOutput: { text: '{"id":1}' } } } } },
  { agentId: 'AGT1', agentArn: 'arn:aws:bedrock:us-east-1:123456789012:agent/AGT1', sessionId: 'sess-1', timestamp: '2026-09-10T10:00:05Z', trace: { orchestrationTrace: { invocationInput: { traceId: 't-2', actionGroupInvocationInput: { actionGroupName: 'crm', apiPath: '/refund', parameters: [{ name: 'orderId', value: '99' }, { name: 'amount', value: 120 }] } } }, failureTrace: { failureReason: 'Lambda timed out' } } },
  { agentId: 'AGT1', sessionId: 'sess-2', timestamp: '2026-09-10T10:01:00Z', trace: { preProcessingTrace: {} } },
]);

export const bedrockAgentcore: ConnectorDefinition = {
  kind: 'bedrock-agentcore',
  name: 'AWS Bedrock AgentCore',
  runtime: 'bedrock',
  description: 'Bedrock Agents and AgentCore. Point AgentCore Gateway targets (or agent action groups) at the MCP proxy for enforcement; import InvokeAgent traces for what ran outside it. The agent\'s IAM role or agent ARN is its identity.',
  enforcement: ['mcp-proxy', 'egress-proxy'],
  identity: { describe: 'The agent ARN (or agentId), so one Bedrock agent maps to one Govern Agents agent regardless of session.', extract: (r) => (r && typeof r === 'object' ? principalOf(r as Record<string, unknown>) : null) },
  evidence: { format: 'bedrock-agent-traces', description: 'InvokeAgent trace events (orchestrationTrace with actionGroupInvocationInput / observation), from the response stream or CloudWatch, as JSON or NDJSON.', parse: parseBedrockTraces },
  policyPack: {
    slug: 'bedrock-action-groups',
    name: 'Bedrock action groups',
    description: 'Reads on any action group flow; writes flow; financial and irreversible action-group calls need an approval.',
    cedar: `permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server like "bedrock:*" && !(resource.actionClass == "financial" || resource.actionClass == "irreversible-write") };

permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server like "bedrock:*" && (resource.actionClass == "financial" || resource.actionClass == "irreversible-write") && context.approved };`,
  },
  setupGuide: 'docs/connectors/bedrock-agentcore.md',
  conformance: {
    fixture: FIXTURE,
    expect: { imported: 2, principals: ['arn:aws:bedrock:us-east-1:123456789012:agent/AGT1'], tools: ['bedrock:crm/lookup_customer', 'bedrock:crm//refund'] },
    policyChecks: [
      { title: 'a lookup flows', action: 'tool.call', resource: { id: 'bedrock:crm/lookup_customer', server: 'bedrock:crm', name: 'lookup_customer', actionClass: 'informational' }, expect: 'allow' },
      { title: 'a refund needs approval', action: 'tool.call', resource: { id: 'bedrock:crm/refund', server: 'bedrock:crm', name: 'refund', actionClass: 'financial' }, expect: 'deny' },
      { title: 'an approved refund flows', action: 'tool.call', resource: { id: 'bedrock:crm/refund', server: 'bedrock:crm', name: 'refund', actionClass: 'financial' }, context: { approved: true }, expect: 'allow' },
    ],
  },
};
