/**
 * Irreversibility by verb. Tools and HTTP requests arrive
 * unclassified; the name or the method says a lot about what they do. These
 * heuristics propose an action class with a confidence so a person can
 * confirm or override it; a proposal is never silently treated as reviewed.
 *
 * Guardrails this adds `classifyHttpRequest`, shared by the command
 * classifier's HTTP sub-classifier (`commands/http.ts`: `curl`, `wget`,
 * `httpie`, `xh`) and egress (`egressResourceFor`): method, host, path, the
 * GraphQL operations in the body (aliases resolved, across a batch) and the
 * vendor rules' risk ids (`commands/http-rules.ts`).
 */
import type { RiskId } from './commands/catalog';
import { graphqlFromRequest, graphqlTopType, isGraphqlPath, type GraphqlOperationType } from './commands/graphql';
import { httpRuleRiskIds, PAAS_RULES } from './commands/http-rules';

export type ActionClass = 'informational' | 'reversible-write' | 'irreversible-write' | 'customer-facing' | 'bulk-send' | 'financial' | 'legal';

export interface VerbClassification {
  actionClass: ActionClass;
  confidence: 'high' | 'medium' | 'low';
  matched: string | null;
  source: 'heuristic';
}

const RULES: Array<{ actionClass: ActionClass; confidence: 'high' | 'medium'; verbs: string[] }> = [
  { actionClass: 'financial', confidence: 'high', verbs: ['pay', 'charge', 'refund', 'transfer', 'payout', 'invoice', 'bill', 'purchase', 'checkout', 'wire', 'settle'] },
  { actionClass: 'legal', confidence: 'high', verbs: ['sign', 'esign', 'contract', 'notarize', 'consent', 'agreement'] },
  { actionClass: 'bulk-send', confidence: 'high', verbs: ['broadcast', 'bulk', 'batch_send', 'mass', 'campaign', 'blast'] },
  { actionClass: 'customer-facing', confidence: 'medium', verbs: ['send_email', 'send_message', 'reply', 'post_comment', 'publish', 'tweet', 'notify_customer', 'send_sms', 'email'] },
  { actionClass: 'irreversible-write', confidence: 'high', verbs: ['delete', 'remove', 'destroy', 'drop', 'purge', 'wipe', 'truncate', 'terminate', 'revoke', 'force_push', 'merge', 'deploy', 'rollback', 'release', 'shutdown', 'kill', 'archive'] },
  { actionClass: 'reversible-write', confidence: 'medium', verbs: ['create', 'update', 'write', 'set', 'put', 'patch', 'edit', 'add', 'insert', 'upsert', 'rename', 'move', 'tag', 'label', 'assign', 'upload', 'enable', 'disable', 'start', 'stop', 'restart', 'open', 'close', 'comment', 'push', 'commit', 'schedule', 'submit', 'save'] },
  { actionClass: 'informational', confidence: 'high', verbs: ['get', 'list', 'read', 'search', 'find', 'fetch', 'query', 'describe', 'show', 'view', 'lookup', 'check', 'count', 'head', 'browse', 'inspect', 'status', 'ping', 'preview', 'render', 'summarize', 'analyze', 'diff', 'compare', 'validate', 'lint', 'test', 'explain'] },
];

function tokens(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** Classify a tool by its name (and, at lower confidence, its description). */
export function classifyToolByVerb(name: string, description?: string | null): VerbClassification {
  const nameTokens = tokens(name);
  const joined = nameTokens.join('_');
  for (const rule of RULES) {
    for (const verb of rule.verbs) {
      if (verb.includes('_') ? joined.includes(verb) : nameTokens.includes(verb)) return { actionClass: rule.actionClass, confidence: rule.confidence, matched: verb, source: 'heuristic' };
    }
  }
  if (description) {
    const descTokens = new Set(tokens(description).slice(0, 40));
    for (const rule of RULES) {
      for (const verb of rule.verbs) {
        if (!verb.includes('_') && descTokens.has(verb)) return { actionClass: rule.actionClass, confidence: 'low', matched: verb, source: 'heuristic' };
      }
    }
  }
  return { actionClass: 'reversible-write', confidence: 'low', matched: null, source: 'heuristic' };
}

/** HTTP egress: the method is the verb. */
export function classifyHttpMethod(method: string): VerbClassification {
  const m = method.toUpperCase();
  if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return { actionClass: 'informational', confidence: 'high', matched: m, source: 'heuristic' };
  if (m === 'DELETE') return { actionClass: 'irreversible-write', confidence: 'high', matched: m, source: 'heuristic' };
  return { actionClass: 'reversible-write', confidence: 'medium', matched: m, source: 'heuristic' };
}

// ---------------------------------------------------------------------------
// Whole requests
// ---------------------------------------------------------------------------

/** Longest body `classifyHttpRequest` reads; past it the GraphQL document is cut (and its fallback scan reads the cut text). */
export const HTTP_CLASSIFY_MAX_BODY = 1_048_576;

export interface HttpRequestInput {
  /** Any case; `GET` when absent. */
  method?: string | null;
  /** Absolute, or scheme-less as `curl` takes it (`example.com/x` is `http://example.com/x`). */
  url: string | URL;
  /** The body as text, when it is known. */
  body?: string | null;
}

export interface HttpRequestClassification extends VerbClassification {
  /** Upper case. */
  method: string;
  /** Lower case, no trailing dot; `""` when the URL does not parse. */
  host: string;
  /** The path without the query string (a query can carry a secret). */
  path: string;
  /** GraphQL root fields across a batch, aliases resolved (`a: volumeDelete(…)` gives `volumeDelete`), unique, first seen first. */
  graphqlOperations: string[];
  /** The operation types found, unique. */
  graphqlTypes: GraphqlOperationType[];
  /** The vendor rules' risk ids (`paas.delete`, `backup.delete`, `dns-tls.change`, `repo.exposure`, database ids), unique and sorted. */
  riskIds: RiskId[];
}

const ACTION_RANK: Readonly<Record<ActionClass, number>> = { informational: 0, 'reversible-write': 1, 'customer-facing': 2, 'bulk-send': 3, legal: 4, financial: 5, 'irreversible-write': 6 };

/** The more consequential of two classifications (ties keep the first). */
export function moreSevere(a: VerbClassification, b: VerbClassification): VerbClassification {
  return ACTION_RANK[b.actionClass] > ACTION_RANK[a.actionClass] ? b : a;
}

/** Parse a request URL the way `curl` does: no scheme means `http://`. `null` when it does not parse. */
export function parseRequestUrl(url: string | URL): URL | null {
  if (url instanceof URL) return url;
  const s = url.trim();
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `http://${s}`);
  } catch {
    return null;
  }
}

/**
 * Classify one HTTP request by what it does. The method alone decides
 * unless the body holds GraphQL: then a request with only queries is
 * informational, and a mutation takes the most consequential verb among its
 * root fields (`volumeDelete` is irreversible). Never throws.
 */
export function classifyHttpRequest(req: HttpRequestInput): HttpRequestClassification {
  const method = (req.method || 'GET').toUpperCase();
  const url = parseRequestUrl(req.url);
  const host = url ? url.hostname.toLowerCase().replace(/\.+$/, '') : '';
  const path = url ? url.pathname : '';
  const cut = !!req.body && req.body.length > HTTP_CLASSIFY_MAX_BODY;
  const body = req.body ? (cut ? req.body.slice(0, HTTP_CLASSIFY_MAX_BODY) : req.body) : '';
  const graphqlEndpoint = url !== null && (isGraphqlPath(url.pathname) || PAAS_RULES.some((r) => r.graphql && r.host.test(host)));
  const graphql = graphqlFromRequest(body, url, { endpoint: graphqlEndpoint });
  const top = graphqlTopType(graphql);
  let cls: VerbClassification = classifyHttpMethod(method);
  if (top === 'query' || top === 'subscription') cls = { actionClass: 'informational', confidence: 'high', matched: top, source: 'heuristic' };
  if (top === 'mutation') {
    const fields = graphql.operations.filter((o) => o.type === 'mutation').flatMap((o) => o.fields.map((f) => f.name));
    cls = fields.map((f) => classifyToolByVerb(f)).reduce<VerbClassification>((a, b) => moreSevere(a, b), { actionClass: 'reversible-write', confidence: 'medium', matched: 'mutation', source: 'heuristic' });
  }
  let riskIds = httpRuleRiskIds({ method, host, path, body, graphql, query: url ? url.search.slice(1) : '' });
  // A GraphQL request the classifier could not read in full (a document past `GRAPHQL_MAX_DOCUMENT`, a batch past
  // `GRAPHQL_MAX_BATCH`, a body past `HTTP_CLASSIFY_MAX_BODY`, or text that does not parse) may hide a mutation the
  // vendor rules would stop (`volumeDelete` after 300 KB of padding): `shell.opaque`, the approve tier, never clean.
  const unread = graphql.found ? !graphql.parsed || graphql.truncated || cut   : graphqlEndpoint && (cut || Boolean(body.trim()));
  if (unread && !riskIds.includes('shell.opaque')) riskIds = [...riskIds, 'shell.opaque' as RiskId].sort();
  return {
    ...cls,
    method,
    host,
    path,
    graphqlOperations: graphql.rootFields,
    graphqlTypes: [...new Set(graphql.operations.map((o) => o.type))],
    riskIds,
  };
}
