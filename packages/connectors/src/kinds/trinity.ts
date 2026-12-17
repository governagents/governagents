/**
 * Trinity (ability.ai): enforcement through the MCP proxy (Trinity's tool
 * servers are MCP; register them as upstreams), evidence from Trinity's audit
 * log export. The log shape below is the documented JSON-lines format we
 * target; a field-mapping note in the guide covers versions that differ.
 */
import { actionClassFor, argKeys, argumentPreview, parseRecords, sha256, str, toDate } from '../parse';
import type { ConnectorDefinition, ExternalPrincipal, ImportedAction } from '../types';

function principalOf(r: Record<string, unknown>): ExternalPrincipal | null {
  const agent = str(r.agent ?? r.agent_id ?? r.agentId);
  if (!agent) return null;
  return { externalId: `trinity-agent:${agent}`, display: agent, attributes: { session: str(r.session ?? r.session_id), workspace: str(r.workspace) } };
}

export function parseTrinityAudit(input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  for (const rec of parseRecords(input)) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    const principal = principalOf(r);
    const tool = str(r.tool ?? r.tool_name);
    if (!principal || !tool) continue;
    const [server, name] = tool.includes('/') ? [tool.split('/', 1)[0]!, tool.slice(tool.indexOf('/') + 1)] : ['trinity', tool];
    const args = (r.args ?? r.arguments ?? {}) as Record<string, unknown>;
    const status = str(r.status ?? r.result_status, 'ok').toLowerCase();
    const err = status === 'error' || status === 'failed' ? str(r.error, status) : null;
    out.push({
      importRef: str(r.id) ? `audit:${str(r.id)}` : sha256({ a: principal.externalId, t: tool, ts: str(r.ts ?? r.timestamp), args }),
      principal,
      occurredAt: toDate(r.ts ?? r.timestamp),
      server,
      toolName: name!,
      action: 'tool.call',
      actionClass: actionClassFor(name!),
      outcome: err ? 'error' : status === 'blocked' || status === 'denied' ? 'denied' : 'allowed',
      argKeys: argKeys(args),
      argumentPreview: argumentPreview(args),
      responseHash: r.result === undefined ? null : sha256(r.result),
      traceId: str(r.session ?? r.session_id) || null,
      costCents: typeof r.cost_cents === 'number' ? r.cost_cents : 0,
      error: err,
    });
  }
  return out;
}

const FIXTURE = [
  { id: 'a1', ts: '2026-09-10T17:00:00Z', agent: 'researcher', session: 'sess-9', tool: 'web/search', args: { q: 'agent governance' }, result: { hits: 3 }, status: 'ok' },
  { id: 'a2', ts: '2026-09-10T17:00:10Z', agent: 'researcher', session: 'sess-9', tool: 'fs/delete_file', args: { path: '/tmp/x' }, status: 'blocked' },
  { id: 'a3', ts: '2026-09-10T17:00:11Z', session: 'sess-9', tool: 'web/search' },
].map((r) => JSON.stringify(r)).join('\n');

export const trinity: ConnectorDefinition = {
  kind: 'trinity',
  name: 'Trinity',
  runtime: 'trinity',
  description: 'ability.ai\'s Trinity. Register its MCP tool servers as upstreams so calls go through the proxy, and import its audit log for what ran before or beside it.',
  enforcement: ['mcp-proxy', 'egress-proxy'],
  identity: { describe: 'The Trinity agent name.', extract: (r) => (r && typeof r === 'object' ? principalOf(r as Record<string, unknown>) : null) },
  evidence: { format: 'trinity-audit-log', description: 'Trinity audit log lines: { id, ts, agent, session, tool, args, result, status }, NDJSON or an array.', parse: parseTrinityAudit },
  policyPack: {
    slug: 'trinity-observe-then-guard',
    name: 'Trinity observe, then guard',
    description: 'Everything flows in observe mode; bind in enforce mode to hold file deletions and shell commands for approval.',
    cedar: `permit(principal, action == SwaYantra::Action::"tool.call", resource) when { !resource.irreversible };

permit(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.irreversible && context.approved };`,
  },
  setupGuide: 'docs/connectors/trinity.md',
  conformance: {
    fixture: FIXTURE,
    expect: { imported: 2, principals: ['trinity-agent:researcher'], tools: ['web/search', 'fs/delete_file'] },
    policyChecks: [
      { title: 'a search flows', action: 'tool.call', resource: { id: 'web/search', server: 'web', name: 'search', actionClass: 'informational' }, expect: 'allow' },
      { title: 'a delete needs approval', action: 'tool.call', resource: { id: 'fs/delete_file', server: 'fs', name: 'delete_file', actionClass: 'irreversible-write' }, expect: 'deny' },
    ],
  },
};
