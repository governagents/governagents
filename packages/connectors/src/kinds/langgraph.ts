/**
 * LangGraph / LangChain: decided before the action only for tools registered as
 * MCP upstreams (the SDK's tool wrapper calls tools/call) and HTTP through the
 * egress proxy; local function tools are evidence only, imported after they ran
 * from LangSmith run exports (run_type "tool"). docs/connectors/langgraph.md.
 */
import { actionClassFor, argKeys, argumentPreview, get, parseRecords, sha256, str, toDate } from '../parse';
import type { ConnectorDefinition, ExternalPrincipal, ImportedAction } from '../types';

function principalOf(r: Record<string, unknown>): ExternalPrincipal | null {
  const agent = str(get(r, 'extra.metadata.swayantra_agent') ?? get(r, 'metadata.swayantra_agent'));
  const project = str(r.session_name ?? r.project_name ?? get(r, 'extra.metadata.project'));
  if (!agent && !project) return null;
  return { externalId: agent || `langsmith-project:${project}`, display: agent || project, attributes: { project, sessionId: str(r.session_id), traceId: str(r.trace_id) } };
}

export function parseLangsmithRuns(input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  for (const rec of parseRecords(input)) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    if (str(r.run_type) !== 'tool') continue;
    const principal = principalOf(r);
    if (!principal) continue;
    const name = str(r.name, 'tool');
    const inputs = (r.inputs ?? {}) as Record<string, unknown>;
    const args = (inputs.input && typeof inputs.input === 'object' ? inputs.input : inputs) as Record<string, unknown>;
    const err = r.error ? str(r.error) : null;
    out.push({
      importRef: str(r.id) ? `run:${str(r.id)}` : sha256({ n: name, i: inputs, t: str(r.start_time) }),
      principal,
      occurredAt: toDate(r.start_time),
      server: 'langchain',
      toolName: name,
      action: 'tool.call',
      actionClass: actionClassFor(name),
      outcome: err ? 'error' : 'allowed',
      argKeys: argKeys(args),
      argumentPreview: argumentPreview(args),
      responseHash: r.outputs === undefined ? null : sha256(r.outputs),
      traceId: str(r.trace_id) || null,
      costCents: typeof r.total_cost === 'number' ? Math.round(r.total_cost * 100) : 0,
      error: err,
    });
  }
  return out;
}

const FIXTURE = JSON.stringify({ runs: [
  { id: 'r1', run_type: 'tool', name: 'search_issues', inputs: { input: { query: 'flaky' } }, outputs: { output: '[...]' }, start_time: '2026-09-10T11:00:00Z', session_name: 'triage-bot', trace_id: 'tr1', extra: { metadata: {} } },
  { id: 'r2', run_type: 'tool', name: 'delete_branch', inputs: { input: { branch: 'old' } }, error: 'forbidden', start_time: '2026-09-10T11:00:30Z', session_name: 'triage-bot', trace_id: 'tr1' },
  { id: 'r3', run_type: 'llm', name: 'ChatOpenAI', inputs: {}, start_time: '2026-09-10T11:00:31Z', session_name: 'triage-bot' },
] });

export const langgraph: ConnectorDefinition = {
  kind: 'langgraph',
  name: 'LangGraph / LangChain',
  runtime: 'langgraph',
  description: 'Decided before the action only for tools registered as MCP upstreams (wrapped with the SDK\'s asLangChainTool / as_langchain_tool) and HTTP through the egress proxy. Local function tools are not decided: they appear only in imported LangSmith runs, after they ran, as evidence.',
  enforcement: ['sdk', 'egress-proxy', 'mcp-proxy'],
  identity: { describe: 'The `swayantra_agent` run metadata, else the LangSmith project (session_name).', extract: (r) => (r && typeof r === 'object' ? principalOf(r as Record<string, unknown>) : null) },
  evidence: { format: 'langsmith-runs', description: 'LangSmith run export (list_runs / export): runs with run_type "tool", as JSON or NDJSON.', parse: parseLangsmithRuns },
  policyPack: {
    slug: 'langchain-tools-guarded',
    name: 'LangChain tools guarded',
    description: 'Informational and reversible tools flow; irreversible, financial and customer-facing tools need an approval; calls carrying secrets are refused.',
    cedar: `permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "langchain" && !resource.irreversible };

permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "langchain" && resource.irreversible && context.approved };

forbid(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server == "langchain" && context.dataClasses.contains("secret") };`,
  },
  setupGuide: 'docs/connectors/langgraph.md',
  conformance: {
    fixture: FIXTURE,
    expect: { imported: 2, principals: ['langsmith-project:triage-bot'], tools: ['langchain/search_issues', 'langchain/delete_branch'] },
    policyChecks: [
      { title: 'a search flows', action: 'tool.call', resource: { id: 'langchain/search_issues', server: 'langchain', name: 'search_issues', actionClass: 'informational' }, expect: 'allow' },
      { title: 'a delete needs approval', action: 'tool.call', resource: { id: 'langchain/delete_branch', server: 'langchain', name: 'delete_branch', actionClass: 'irreversible-write' }, expect: 'deny' },
      { title: 'a call carrying a secret is refused', action: 'tool.call', resource: { id: 'langchain/search_issues', server: 'langchain', name: 'search_issues', actionClass: 'informational' }, context: { dataClasses: ['secret'] }, expect: 'deny' },
    ],
  },
};
