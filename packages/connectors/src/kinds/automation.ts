/**
 * n8n, Zapier, Make: workflow automation runtimes. Enforcement through the
 * egress proxy (HTTP nodes point at it, credentials come from the broker);
 * evidence from execution / task-history exports.
 */
import { actionClassFor, argKeys, argumentPreview, classifyHttp, get, parseRecords, sha256, str, toDate } from '../parse-http';
import type { ConnectorDefinition, ExternalPrincipal, ImportedAction } from '../types';

function n8nPrincipal(r: Record<string, unknown>): ExternalPrincipal | null {
  const wf = str(r.workflowId ?? get(r, 'workflowData.id'));
  if (!wf) return null;
  return { externalId: `n8n-workflow:${wf}`, display: str(get(r, 'workflowData.name')) || `workflow ${wf}`, attributes: { workflowId: wf, mode: str(r.mode) } };
}

export function parseN8nExecutions(input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  for (const rec of parseRecords(input)) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    const principal = n8nPrincipal(r);
    if (!principal) continue;
    const nodes = (get(r, 'workflowData.nodes') ?? []) as Array<{ name?: string; type?: string; parameters?: Record<string, unknown> }>;
    const runData = (get(r, 'data.resultData.runData') ?? {}) as Record<string, Array<Record<string, unknown>>>;
    for (const [nodeName, runs] of Object.entries(runData)) {
      const node = nodes.find((n) => n.name === nodeName);
      const type = str(node?.type, 'node').replace(/^n8n-nodes-base\./, '');
      if (/^(manualTrigger|scheduleTrigger|webhook|start|noOp|set|code|if|merge|splitInBatches)$/i.test(type)) continue;
      runs.forEach((run, i) => {
        const params = (node?.parameters ?? {}) as Record<string, unknown>;
        const isHttp = /httpRequest/i.test(type);
        const method = str(params.method ?? params.requestMethod, 'GET').toUpperCase();
        let host = '';
        try { host = params.url ? new URL(str(params.url)).hostname : ''; } catch { host = ''; }
        const err = run.error ? str((run.error as { message?: unknown }).message ?? run.error) : null;
        out.push({
          importRef: sha256({ e: str(r.id), n: nodeName, i }),
          principal,
          occurredAt: toDate(run.startTime ?? r.startedAt),
          server: isHttp ? 'egress' : `n8n:${type}`,
          toolName: isHttp ? `${method} ${host || 'unknown-host'}` : nodeName,
          action: isHttp ? 'http.request' : 'tool.call',
          actionClass: isHttp ? classifyHttp(method) : actionClassFor(`${type}_${str(params.operation ?? params.resource ?? '')}`),
          outcome: err ? 'error' : 'allowed',
          argKeys: argKeys(params),
          argumentPreview: argumentPreview(params),
          responseHash: run.data === undefined ? null : sha256(run.data),
          traceId: str(r.id) || null,
          costCents: 0,
          error: err,
        });
      });
    }
  }
  return out;
}

const N8N_FIXTURE = JSON.stringify([
  { id: 'exec-1', workflowId: 'wf-9', mode: 'trigger', startedAt: '2026-09-10T14:00:00Z', status: 'success', workflowData: { id: 'wf-9', name: 'Lead router', nodes: [{ name: 'Webhook', type: 'n8n-nodes-base.webhook' }, { name: 'Fetch lead', type: 'n8n-nodes-base.httpRequest', parameters: { method: 'GET', url: 'https://api.hubspot.com/crm/v3/objects/contacts/1' } }, { name: 'Slack', type: 'n8n-nodes-base.slack', parameters: { resource: 'message', operation: 'post' } }] }, data: { resultData: { runData: { Webhook: [{ startTime: 1789400000000 }], 'Fetch lead': [{ startTime: 1789400001000, data: { main: [[{ json: { id: 1 } }]] } }], Slack: [{ startTime: 1789400002000, error: { message: 'channel_not_found' } }] } } } },
]);

export const n8n: ConnectorDefinition = {
  kind: 'n8n',
  name: 'n8n',
  runtime: 'n8n',
  description: 'Point HTTP Request nodes at the egress proxy (a header credential from the broker replaces per-node secrets) so they are decided before they run, and import execution exports for the history. Native n8n nodes are not decided: they appear only in imported executions, after they ran, as evidence. Each workflow is an agent.',
  enforcement: ['egress-proxy', 'mcp-proxy'],
  identity: { describe: 'The workflow id.', extract: (r) => (r && typeof r === 'object' ? n8nPrincipal(r as Record<string, unknown>) : null) },
  evidence: { format: 'n8n-executions', description: 'Execution export (GET /executions?includeData=true or the UI download): workflowData plus resultData.runData, JSON or NDJSON.', parse: parseN8nExecutions },
  policyPack: {
    slug: 'n8n-http-allowlist',
    name: 'n8n HTTP allowlist',
    description: 'Workflows may call the listed APIs through the egress proxy; DELETEs need an approval. Edit the hosts.',
    cedar: `permit(principal, action == SwaYantra::Action::"http.request", resource)
when { ["api.hubspot.com", "api.stripe.com", "hooks.slack.com"].contains(resource.host) && !resource.irreversible };

permit(principal, action == SwaYantra::Action::"http.request", resource)
when { ["api.hubspot.com", "api.stripe.com", "hooks.slack.com"].contains(resource.host) && resource.irreversible && context.approved };

permit(principal, action == SwaYantra::Action::"tool.call", resource)
when { resource.server like "n8n:*" && !resource.irreversible };`,
  },
  setupGuide: 'docs/connectors/n8n.md',
  conformance: {
    fixture: N8N_FIXTURE,
    expect: { imported: 2, principals: ['n8n-workflow:wf-9'], tools: ['egress/GET api.hubspot.com', 'n8n:slack/Slack'] },
    policyChecks: [
      { title: 'a GET to HubSpot flows', action: 'http.request', resource: { id: 'api.hubspot.com', server: 'egress', name: 'GET api.hubspot.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'api.hubspot.com', method: 'GET' } }, expect: 'allow' },
      { title: 'a DELETE needs approval', action: 'http.request', resource: { id: 'api.hubspot.com', server: 'egress', name: 'DELETE api.hubspot.com', actionClass: 'irreversible-write', kind: 'egress', attributes: { host: 'api.hubspot.com', method: 'DELETE' } }, expect: 'deny' },
      { title: 'an unlisted host is refused', action: 'http.request', resource: { id: 'evil.example', server: 'egress', name: 'GET evil.example', actionClass: 'informational', kind: 'egress', attributes: { host: 'evil.example', method: 'GET' } }, expect: 'deny' },
    ],
  },
};

function taskPrincipal(kind: 'zapier' | 'make', r: Record<string, unknown>): ExternalPrincipal | null {
  const id = str(r.zap_id ?? r.zapId ?? r.scenario_id ?? r.scenarioId ?? get(r, 'zap.id') ?? get(r, 'scenario.id'));
  if (!id) return null;
  const name = str(r.zap_name ?? r.title ?? get(r, 'zap.title') ?? get(r, 'scenario.name'));
  return { externalId: `${kind}:${id}`, display: name || `${kind} ${id}`, attributes: { accountId: str(r.account_id ?? r.teamId) } };
}

/** Zapier task history and Make scenario execution exports share a shape: one row per step with app, action, status. */
export function parseTaskHistory(kind: 'zapier' | 'make', input: string | unknown): ImportedAction[] {
  const out: ImportedAction[] = [];
  for (const rec of parseRecords(input)) {
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    const principal = taskPrincipal(kind, r);
    if (!principal) continue;
    const steps = Array.isArray(r.steps) ? (r.steps as Array<Record<string, unknown>>) : [r];
    steps.forEach((step, i) => {
      const app = str(step.app ?? step.module ?? step.app_name, kind);
      const actionName = str(step.action ?? step.operation ?? step.type, 'run');
      // The first step of a Zap or scenario is its trigger, not an action the agent took.
      if (i === 0 && /trigger|webhook|hook|watch|schedule|poll/i.test(`${app} ${actionName}`)) return;
      const status = str(step.status ?? r.status, 'success').toLowerCase();
      const err = status === 'error' || status === 'failed' || status === 'halted' ? str(step.error ?? r.error, status) : null;
      out.push({
        importRef: sha256({ k: kind, id: str(r.id ?? r.execution_id ?? r.executionId), i }),
        principal,
        occurredAt: toDate(step.timestamp ?? r.timestamp ?? r.created_at ?? r.started_at),
        server: `${kind}:${app.toLowerCase().replace(/\s+/g, '-')}`,
        toolName: actionName,
        action: 'tool.call',
        actionClass: actionClassFor(actionName),
        outcome: err ? 'error' : status === 'filtered' || status === 'skipped' ? 'denied' : 'allowed',
        argKeys: argKeys(step.input ?? step.params),
        argumentPreview: argumentPreview(step.input ?? step.params ?? null),
        responseHash: step.output === undefined ? null : sha256(step.output),
        traceId: str(r.id ?? r.execution_id) || null,
        costCents: 0,
        error: err,
      });
    });
  }
  return out;
}

const ZAPIER_FIXTURE = JSON.stringify({ data: [
  { id: 'task-1', zap_id: '1234', zap_name: 'New lead → CRM', status: 'success', timestamp: '2026-09-10T15:00:00Z', steps: [{ app: 'Webhooks by Zapier', action: 'Catch Hook' }, { app: 'HubSpot', action: 'Create Contact', input: { email: 'a@b.co' }, output: { id: 9 } }, { app: 'Gmail', action: 'Send Email', status: 'error', error: 'quota' }] },
] });
const MAKE_FIXTURE = JSON.stringify([
  { executionId: 'ex-7', scenarioId: '77', scenario: { name: 'Invoice sync' }, started_at: '2026-09-10T16:00:00Z', steps: [{ module: 'Stripe', operation: 'Watch Invoices' }, { module: 'QuickBooks', operation: 'Create Invoice', input: { total: 10 } }] },
]);

export const zapier: ConnectorDefinition = {
  kind: 'zapier',
  name: 'Zapier',
  runtime: 'custom',
  description: 'Zap steps rebuilt as Webhooks by Zapier calls to the egress proxy (with a broker credential) are decided before they run. Native Zapier app steps are not: they appear only in the imported task history, after they ran, as evidence. Each Zap is an agent.',
  enforcement: ['egress-proxy'],
  identity: { describe: 'The Zap id.', extract: (r) => (r && typeof r === 'object' ? taskPrincipal('zapier', r as Record<string, unknown>) : null) },
  evidence: { format: 'zapier-task-history', description: 'Task history export (Zap runs with steps: app, action, status), JSON or NDJSON.', parse: (input) => parseTaskHistory('zapier', input) },
  policyPack: { slug: 'automation-egress-allowlist', name: 'Automation egress allowlist', description: 'Automation platforms may reach only the listed APIs through the egress proxy; irreversible methods need an approval. Edit the hosts.', cedar: n8n.policyPack.cedar },
  setupGuide: 'docs/connectors/zapier-make.md',
  conformance: {
    fixture: ZAPIER_FIXTURE,
    expect: { imported: 2, principals: ['zapier:1234'], tools: ['zapier:hubspot/Create Contact', 'zapier:gmail/Send Email'] },
    policyChecks: n8n.conformance.policyChecks,
  },
};

export const make: ConnectorDefinition = {
  ...zapier,
  kind: 'make',
  name: 'Make',
  description: 'Scenario steps rebuilt as HTTP module calls to the egress proxy (with a broker credential) are decided before they run. Native Make modules are not: they appear only in the imported execution history, after they ran, as evidence. Each scenario is an agent.',
  identity: { describe: 'The scenario id.', extract: (r) => (r && typeof r === 'object' ? taskPrincipal('make', r as Record<string, unknown>) : null) },
  evidence: { format: 'make-execution-history', description: 'Scenario execution export (executions with steps: module, operation, status), JSON or NDJSON.', parse: (input) => parseTaskHistory('make', input) },
  conformance: { fixture: MAKE_FIXTURE, expect: { imported: 1, principals: ['make:77'], tools: ['make:quickbooks/Create Invoice'] }, policyChecks: n8n.conformance.policyChecks },
};
