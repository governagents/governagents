/**
 * Does a rule change widen access? (docs/dev/widening-changes.md)
 *
 * Two sets of bound policies, before and after, are compared by asking the real engine. For every statement that
 * changed (its text or its mode), requests are built from the statement's own conditions, and each one is decided with
 * both sets. A change widens access when some request gets further after it than before: blocked, then asked about or
 * run; asked about, then run.
 *
 * So a finding is always a request that shows it, and a change that only narrows can never be flagged: no such request
 * exists. The other way round is not a proof. A condition this reader cannot turn into a request is counted in
 * `unread`, and the caller says "could not check every part" rather than "no".
 *
 * Pure: no clock, no database. Loads cedar-wasm (`policyToJson`), so it is part of the main entry only.
 */
import * as cedar from '@cedar-policy/cedar-wasm/nodejs';
import { compileBundle, evaluate, parsePolicySet, resolveOutcome } from './cedar';
import type { CompiledBundle, EvaluationRequest, PolicySource } from './cedar-engine';
import { toResourceAttributes } from './commands/contract';
import { emptyClassifierOutput } from './contract';
import { IRREVERSIBLE_ACTION_CLASSES, NAMESPACE, type DecisionContext, type ResourceKind } from './model';

/** What newly gets through. `website-with-keys`: a website a credential source of the workspace gives keys to. */
export const WIDENING_KINDS = ['website-with-keys', 'website', 'tool', 'agent-kind', 'asks-less', 'blocks-less'] as const;
export type WideningKind = (typeof WIDENING_KINDS)[number];
type Reach = 'denied' | 'gated' | 'allowed';

export interface WideningFinding {
  kind: WideningKind;
  /** What it is about, from the rule's own words: a website, a tool, a kind of agent, a risk. Empty: every call. */
  subject: string;
  from: Reach;
  to: Reach;
  /** One plain sentence. */
  text: string;
}

export interface WideningReport {
  widens: boolean;
  /** Most telling first, at most `WIDENING_FINDINGS_MAX`; `total` counts them all. */
  findings: WideningFinding[];
  total: number;
  /** Changed statements with a condition this check could not try. With `widens: false` the answer is "none found". */
  unread: number;
}

export const WIDENING_FINDINGS_MAX = 20;
/** Requests tried at most: a bound on work, never on the change. What is left untried counts as `unread`. */
const PROBES_MAX = 3_000;
const CASES_MAX = 128;

export interface WideningOptions {
  /** The agent the sources are for: its kind, risk tier and name are then fixed. Absent: any agent. */
  principal?: { slug: string; runtime: string; riskTier: string; budgetCents?: number | null } | null;
  /** Host patterns (`api.example.com`, `*.example.com`) that a credential source gives keys to. */
  keyedHosts?: readonly string[];
}

// ---- conditions as cases ----

type Json = Record<string, unknown>;
type Root = 'principal' | 'resource' | 'context';
/** One thing a request must have. `yes: false`: must not. */
interface Literal { path: string[]; op: 'is' | 'eq' | 'has' | 'includes' | 'like' | 'lt' | 'gt' | 'type'; value?: unknown; yes: boolean }
type Case = Literal[];
interface Read { cases: Case[]; unread: boolean }

/** Values no rule names, so a request built for one rule does not meet another by accident. */
const OTHER = { word: 'something-else', host: 'other.example', class: 'reversible-write' } as const;

const isObj = (v: unknown): v is Json => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** `resource.command.riskIds` as a path, or null for anything that is not one. */
function pathOf(e: unknown): string[] | null {
  if (!isObj(e)) return null;
  if (typeof e.Var === 'string') return ['principal', 'resource', 'context'].includes(e.Var) ? [e.Var] : null;
  const dot = e['.'] as { left?: unknown; attr?: unknown } | undefined;
  if (!dot || typeof dot.attr !== 'string') return null;
  const left = pathOf(dot.left);
  return left && [...left, dot.attr];
}

/** A plain value or a set of plain values; `undefined` for anything else. */
function valueOf(e: unknown): unknown {
  if (!isObj(e)) return undefined;
  if ('Value' in e) return isObj(e.Value) ? undefined : e.Value;
  if (Array.isArray(e.Set)) {
    const all = e.Set.map(valueOf);
    return all.includes(undefined) ? undefined : all;
  }
  return undefined;
}

const UNREAD: Read = { cases: [[]], unread: true };
const and = (a: Read, b: Read): Read => {
  const cases = a.cases.flatMap((x) => b.cases.map((y) => [...x, ...y]));
  return { cases: cases.slice(0, CASES_MAX), unread: a.unread || b.unread || cases.length > CASES_MAX };
};
const or = (a: Read, b: Read): Read => {
  const cases = [...a.cases, ...b.cases];
  return { cases: cases.slice(0, CASES_MAX), unread: a.unread || b.unread || cases.length > CASES_MAX };
};
const one = (l: Literal): Read => ({ cases: [[l]], unread: false });
const NEVER: Read = { cases: [], unread: false };
const ALWAYS: Read = { cases: [[]], unread: false };

/** The ways a condition can be true (`yes`) or false. A part it cannot read is left out of the case and marks the answer. */
function read(e: unknown, yes: boolean): Read {
  if (!isObj(e)) return UNREAD;
  const pair = (k: string) => e[k] as { left: unknown; right: unknown } | undefined;
  const path = pathOf(e);
  if (path) return one({ path, op: 'eq', value: true, yes });
  if ('Value' in e) return e.Value === yes ? ALWAYS : typeof e.Value === 'boolean' ? NEVER : UNREAD;
  if ('&&' in e || '||' in e) {
    const both = '&&' in e;
    const p = pair(both ? '&&' : '||')!;
    return (both === yes ? and : or)(read(p.left, yes), read(p.right, yes));
  }
  if ('!' in e) return read((e['!'] as { arg: unknown }).arg, !yes);
  const ite = e['if-then-else'] as { if: unknown; then: unknown; else: unknown } | undefined;
  if (ite) return or(and(read(ite.if, true), read(ite.then, yes)), and(read(ite.if, false), read(ite.else, yes)));
  const has = e.has as { left: unknown; attr: string } | undefined;
  if (has) { const p = pathOf(has.left); return p ? one({ path: [...p, has.attr], op: 'has', yes }) : UNREAD; }
  const like = e.like as { left: unknown; pattern: unknown[] } | undefined;
  if (like) {
    const p = pathOf(like.left);
    return p && Array.isArray(like.pattern) ? one({ path: p, op: 'like', value: like.pattern, yes }) : UNREAD;
  }
  const is = e.is as { left: unknown; entity_type: string } | undefined;
  if (is) { const p = pathOf(is.left); return p?.length === 1 ? one({ path: p, op: 'type', value: is.entity_type, yes }) : UNREAD; }
  for (const op of ['==', '!='] as const) {
    const p = pair(op);
    if (!p) continue;
    const want = op === '==' ? yes : !yes;
    const [side, other] = pathOf(p.left) ? [pathOf(p.left)!, p.right] : [pathOf(p.right), p.left];
    const value = valueOf(other);
    return side && value !== undefined ? one({ path: side, op: 'eq', value, yes: want }) : UNREAD;
  }
  for (const op of ['<', '<=', '>', '>='] as const) {
    const p = pair(op);
    if (!p) continue;
    const left = pathOf(p.left);
    const right = pathOf(p.right);
    const lit = left ? valueOf(p.right) : valueOf(p.left);
    const up = op[0] === '>';
    // `context.spendCents > principal.budgetCents`: give the budget a value, then stay on the right side of it.
    if (left && right) return and(one({ path: right, op: 'eq', value: 1_000, yes: true }), one({ path: left, op: up === yes ? 'gt' : 'lt', value: 1_000, yes: true }));
    const at = left ?? right;
    if (!at || typeof lit !== 'number') return UNREAD;
    const wantsMore = (left ? up : !up) === yes;
    // One past the number, and the number itself where the other side starts there.
    return or(one({ path: at, op: wantsMore ? 'gt' : 'lt', value: lit, yes: true }), one({ path: at, op: 'eq', value: lit, yes: true }));
  }
  for (const op of ['contains', 'containsAny', 'containsAll'] as const) {
    const p = pair(op);
    if (!p) continue;
    const left = pathOf(p.left);
    const right = pathOf(p.right);
    const list = valueOf(left ? p.right : p.left);
    // ["a.com", "b.com"].contains(resource.host): one case for each.
    if (op === 'contains' && !left && right && Array.isArray(list)) {
      return yes ? list.map((v) => one({ path: right, op: 'eq', value: v, yes: true })).reduce(or, NEVER) : list.map((v) => one({ path: right, op: 'eq', value: v, yes: false })).reduce(and, ALWAYS);
    }
    const at = left ?? right;
    if (!at) return UNREAD;
    if (op === 'contains') return left && list !== undefined && !Array.isArray(list) ? one({ path: at, op: 'includes', value: list, yes }) : UNREAD;
    if (!Array.isArray(list)) return UNREAD;
    // ["a", "b"].containsAll(resource.command.riskIds): an empty list fits, and any other word does not.
    if (op === 'containsAll' && !left) return yes ? ALWAYS : one({ path: at, op: 'includes', value: OTHER.word, yes: true });
    const each = list.map((v) => one({ path: at, op: 'includes', value: v, yes }));
    const any = op === 'containsAny';
    return any === yes ? each.reduce(or, NEVER) : each.reduce(and, ALWAYS);
  }
  return UNREAD;
}

// ---- a statement ----

interface Statement extends Read { forbid: boolean; actions: string[]; kinds: ResourceKind[] | null; entity: { id: string } | null; principalId: string | null }

const KIND_OF_TYPE: Readonly<Record<string, ResourceKind>> = { [`${NAMESPACE}::Tool`]: 'tool', [`${NAMESPACE}::Egress`]: 'egress', [`${NAMESPACE}::CredentialSource`]: 'credential-source', [`${NAMESPACE}::Model`]: 'model' };
const entity = (v: unknown): { type: string; id: string } | null => {
  const e = isObj(v) ? ((v.__entity ?? v) as Json) : null;
  return e && typeof e.type === 'string' && typeof e.id === 'string' ? { type: e.type, id: e.id } : null;
};

function readStatement(text: string): Statement {
  const out: Statement = { cases: [[]], unread: true, forbid: false, actions: [], kinds: null, entity: null, principalId: null };
  let json: Json | undefined;
  try {
    const answer = cedar.policyToJson(text) as { type: string; json?: Json };
    json = answer.type === 'success' ? answer.json : undefined;
  } catch {
    json = undefined;
  }
  if (!json) return out;
  out.forbid = json.effect === 'forbid';
  let all: Read = ALWAYS;
  for (const c of (json.conditions as Array<{ kind: string; body: unknown }>) ?? []) all = and(all, read(c.body, c.kind === 'when'));
  Object.assign(out, all);
  const action = json.action as Json;
  if (action.op === '==') out.actions = [entity(action.entity)?.id ?? ''];
  else if (action.op === 'in') out.actions = (Array.isArray(action.entities) ? action.entities : [action.entity]).map((x) => entity(x)?.id ?? '');
  out.actions = out.actions.filter(Boolean);
  const resource = json.resource as Json;
  const r = entity(resource.entity);
  if (r) { out.entity = { id: r.id }; if (KIND_OF_TYPE[r.type]) out.kinds = [KIND_OF_TYPE[r.type]!]; }
  else if (typeof resource.entity_type === 'string' && KIND_OF_TYPE[resource.entity_type]) out.kinds = [KIND_OF_TYPE[resource.entity_type]!];
  out.principalId = entity((json.principal as Json).entity)?.id ?? null;
  return out;
}

// ---- a request from a case ----

const ACTION_OF: Readonly<Record<ResourceKind, string>> = { tool: 'tool.call', egress: 'http.request', 'credential-source': 'credential.issue', model: 'model.invoke' };
const KIND_OF_ACTION: Readonly<Record<string, ResourceKind>> = { 'http.request': 'egress', 'credential.issue': 'credential-source', 'model.invoke': 'model' };

interface Draft { root: Record<Root, Json>; pinned: Map<string, Literal>; kind: ResourceKind; id: string; principalId: string; action: string }

function blank(kind: ResourceKind, action: string, opts: WideningOptions, actionClass: string, approved: boolean): Draft {
  const p = opts.principal;
  const own: Json = kind === 'egress' ? { host: OTHER.host, method: 'POST', path: '/', scheme: 'https', port: 443 }
    : kind === 'model' ? { provider: OTHER.word, model: OTHER.word, family: OTHER.word, tier: OTHER.word, region: OTHER.word, operation: 'messages', stream: false, requestedModel: OTHER.word, routed: false, scrubbedClasses: [], purpose: '' }
      : kind === 'credential-source' ? { provider: OTHER.word, delivery: 'returned', dataAccess: 'none' } : {};
  return {
    root: {
      principal: { slug: p?.slug ?? 'an-agent', runtime: p?.runtime ?? 'custom', riskTier: p?.riskTier ?? 'standard', ...(typeof p?.budgetCents === 'number' ? { budgetCents: p.budgetCents } : {}) },
      resource: { server: kind === 'egress' ? 'egress' : 'a-server', name: 'a-tool', actionClass, riskStatus: 'classified', ...own, ...(structuredClone(toResourceAttributes(emptyClassifierOutput())) as unknown as Json) },
      context: { arguments: {}, dataClasses: [], spendCents: 0, hourUtc: 12, approved, delegation: { depth: 0, root: '', chain: [] }, freeze: { active: false, windowId: '', endsAt: '' }, session: { tainted: false, secretRead: false, secretInOutput: false, untrusted: false, sources: [] }, risk: { private: false, untrusted: false, exfil: false, sources: [] }, parentDecision: { outcome: 'allowed', source: '', riskIds: [] }, task: { active: false, id: '', provider: '', repo: '', kind: '', number: 0, branch: '', environments: [], inScope: true }, source: '' },
    },
    pinned: new Map(),
    kind,
    id: 'a-server/a-tool',
    principalId: 'an-agent',
    action,
  };
}

const get = (d: Draft, path: readonly string[]): unknown => path.slice(1).reduce<unknown>((v, k) => (isObj(v) ? v[k] : undefined), d.root[path[0] as Root]);
function put(d: Draft, path: readonly string[], value: unknown): void {
  let at: Json = d.root[path[0] as Root];
  for (const k of path.slice(1, -1)) { if (!isObj(at[k])) at[k] = {}; at = at[k] as Json; }
  const last = path[path.length - 1]!;
  if (value === undefined) delete at[last];
  else at[last] = value;
}

const matches = (pattern: readonly unknown[], v: unknown): boolean => typeof v === 'string' && new RegExp(`^${pattern.map((x) => (x === 'Wildcard' ? '[\\s\\S]*' : String((x as Json).Literal ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('')}$`).test(v);
function holds(d: Draft, l: Literal): boolean {
  const v = get(d, l.path);
  const yes = l.op === 'eq' ? JSON.stringify(v) === JSON.stringify(l.value) : l.op === 'has' ? v !== undefined : l.op === 'includes' ? Array.isArray(v) && v.includes(l.value) : l.op === 'like' ? matches(l.value as unknown[], v) : l.op === 'gt' ? typeof v === 'number' && v > (l.value as number) : l.op === 'lt' ? typeof v === 'number' && v < (l.value as number) : l.op === 'type' ? KIND_OF_TYPE[String(l.value)] === d.kind : false;
  return yes === l.yes;
}

/** Make one literal true; false when what is already pinned forbids it. */
function apply(d: Draft, l: Literal, opts: WideningOptions): boolean {
  if (l.op === 'type') return l.path[0] !== 'resource' || holds(d, l);
  // `irreversible` is worked out from the class of the action, so the class is what is set.
  if (l.path.join('.') === 'resource.irreversible') {
    const want = (l.value === true) === l.yes;
    if (IRREVERSIBLE_ACTION_CLASSES.has(String(d.root.resource.actionClass)) === want) return true;
    if (d.pinned.has('resource.actionClass')) return false;
    d.root.resource.actionClass = want ? 'irreversible-write' : OTHER.class;
    return true;
  }
  const key = l.path.join('.');
  if (holds(d, l)) { if (l.yes) d.pinned.set(key, l); return true; }
  if (opts.principal && l.path[0] === 'principal') return false;
  const held = d.pinned.get(key);
  if (held && !(held.op === 'has' || (held.op === 'includes' && l.op === 'includes'))) return false;
  const v = get(d, l.path);
  switch (l.op) {
    case 'has': put(d, l.path, l.yes ? {} : undefined); break;
    case 'eq': put(d, l.path, l.yes ? l.value : typeof l.value === 'boolean' ? !l.value : typeof l.value === 'number' ? l.value + 1 : l.path[1] === 'host' ? OTHER.host : l.path[1] === 'actionClass' ? (l.value === OTHER.class ? 'informational' : OTHER.class) : OTHER.word); break;
    case 'includes': put(d, l.path, l.yes ? [...(Array.isArray(v) ? v : []), l.value] : (v as unknown[]).filter((x) => x !== l.value)); break;
    case 'like': put(d, l.path, l.yes ? (l.value as unknown[]).map((x) => (x === 'Wildcard' ? 'x' : String((x as Json).Literal ?? ''))).join('') : l.path[1] === 'host' ? OTHER.host : OTHER.word); break;
    case 'gt': put(d, l.path, (l.value as number) + 1); break;
    case 'lt': put(d, l.path, (l.value as number) - 1); break;
  }
  if (l.yes || l.op === 'eq') d.pinned.set(key, l);
  return holds(d, l);
}

function requestOf(d: Draft): EvaluationRequest {
  const { server, name, actionClass, riskStatus, ...attributes } = d.root.resource;
  const { slug, runtime, riskTier, ...rest } = d.root.principal;
  return {
    principal: { id: d.principalId, slug: String(slug), runtime: String(runtime), riskTier: String(riskTier) as never, budgetCents: typeof rest.budgetCents === 'number' ? rest.budgetCents : null },
    action: d.action as EvaluationRequest['action'],
    resource: { id: d.id, server: String(server), name: String(name), actionClass: String(actionClass), riskStatus: String(riskStatus), kind: d.kind, attributes },
    context: d.root.context as unknown as DecisionContext,
  };
}

// ---- what a request shows ----

const RANK: Readonly<Record<Reach, number>> = { denied: 0, gated: 1, allowed: 2 };
const reach = (bundle: CompiledBundle, req: EvaluationRequest): Reach => resolveOutcome(evaluate(bundle, req), bundle).outcome as Reach;

/**
 * How far one request gets with the old and with the new rules. The same request is asked once. When only modes changed
 * the engine is asked once for both, since the statements that match are the same. A request that ran before cannot get
 * further, so the new rules are not asked.
 */
function comparer(old: CompiledBundle, next: CompiledBundle): (req: EvaluationRequest) => readonly [Reach, Reach] {
  const keys = Object.keys(old.policies);
  const sameText = keys.length === Object.keys(next.policies).length && keys.every((k) => old.policies[k] === next.policies[k]);
  const asked = new Map<string, readonly [Reach, Reach]>();
  return (req) => {
    const key = JSON.stringify(req);
    const known = asked.get(key);
    if (known) return known;
    const was = evaluate(old, req);
    const from = resolveOutcome(was, old).outcome as Reach;
    const to = from === 'allowed' ? from
      : sameText ? resolveOutcome({ ...was, determining: was.determining.map((d) => ({ ...d, mode: next.index.get(d.key)!.mode })) }, next).outcome as Reach
        : reach(next, req);
    const answer = [from, to] as const;
    asked.set(key, answer);
    return answer;
  };
}
const hostFits = (pattern: string, host: string): boolean => (pattern.startsWith('*.') ? host.endsWith(pattern.slice(1)) : pattern === host);

const TOOL_FIELDS = new Set(['resource.model', 'resource.server', 'resource.name', 'resource.mcpServer', 'resource.mcpTool', 'resource.toolName']);
const AGENT_FIELDS = new Set(['principal.runtime', 'principal.riskTier', 'principal.slug']);
const CLASS_WORDS: Readonly<Record<string, string>> = { informational: 'reading', 'reversible-write': 'changes that can be undone', 'irreversible-write': 'changes that cannot be undone', 'customer-facing': 'things customers see', financial: 'moving money', 'bulk-send': 'sending in bulk', legal: 'legal steps' };

function describe(d: Draft, from: Reach, to: Reach, opts: WideningOptions, entityId: string | null): WideningFinding {
  const said = (field: string): string | null => {
    const l = d.pinned.get(field);
    return l?.yes && l.op !== 'has' ? (l.op === 'like' ? (l.value as unknown[]).map((x) => (x === 'Wildcard' ? '*' : String((x as Json).Literal ?? ''))).join('') : String(l.value)) : null;
  };
  const host = said('resource.host');
  const tools = [...TOOL_FIELDS].map(said).filter((v): v is string => Boolean(v));
  const tool = entityId ?? (tools.length ? tools.join('/') : null);
  const agent = [...AGENT_FIELDS].map(said).find(Boolean) ?? null;
  const risks = [...d.pinned].filter(([k, l]) => l.yes && l.op === 'includes' && l.value !== OTHER.word && !k.startsWith('context.arguments')).map(([, l]) => String(l.value));
  const cls = said('resource.actionClass') ?? (IRREVERSIBLE_ACTION_CLASSES.has(String(d.root.resource.actionClass)) ? String(d.root.resource.actionClass) : null);
  const change = from === 'denied' ? (to === 'allowed' ? 'was blocked, now runs' : 'was blocked, now runs once a person says yes') : 'waited for a person, now runs without asking';
  const made = (kind: WideningKind, subject: string, name: string): WideningFinding => ({ kind, subject, from, to, text: `${name}: ${change}.` });
  if (host) {
    const keyed = opts.keyedHosts?.some((p) => hostFits(p.toLowerCase(), String(get(d, ['resource', 'host'])).toLowerCase()));
    return made(keyed ? 'website-with-keys' : from === 'gated' ? 'asks-less' : 'website', host, `The website ${host}${keyed ? ', which gets keys from this workspace' : ''}`);
  }
  if (from === 'gated') { const s = tool ?? agent ?? risks[0] ?? (cls ? CLASS_WORDS[cls] ?? cls : ''); return made('asks-less', s, s ? `Work marked "${s}"` : 'Work this rule covers'); }
  if (tool) return made('tool', tool, `The ${d.kind === 'model' ? 'AI model' : 'tool'} ${tool}`);
  if (agent) return made('agent-kind', agent, `Work by agents marked "${agent}"`);
  const s = risks[0] ?? (cls ? CLASS_WORDS[cls] ?? cls : '');
  return made('blocks-less', s, s ? `Work marked "${s}"` : 'Work this rule covers');
}

// ---- the comparison ----

const bare = (text: string): string => text.replace(/\/\/[^\n]*/g, '').replace(/\s+/g, ' ').trim();

/** The statements that differ: only in `a`, only in `b`, and in both with another mode. */
function changedStatements(a: readonly PolicySource[], b: readonly PolicySource[]): { gone: string[]; came: string[]; moded: string[] } {
  const list = (xs: readonly PolicySource[]) => {
    const out = new Map<string, { text: string; modes: Set<string> }>();
    for (const s of xs) {
      const p = parsePolicySet(s.cedar);
      if (p.ok) for (const text of p.statements) { const at = out.get(bare(text)) ?? { text, modes: new Set() }; at.modes.add(s.mode); out.set(bare(text), at); }
    }
    return out;
  };
  const [old, next] = [list(a), list(b)];
  const only = (x: typeof old, y: typeof old) => [...x].filter(([k]) => !y.has(k)).map(([, v]) => v.text);
  const moded = [...old].filter(([k, v]) => next.has(k) && [...v.modes].sort().join() !== [...next.get(k)!.modes].sort().join()).map(([, v]) => v.text);
  return { gone: only(old, next), came: only(next, old), moded };
}

const flip = (l: Literal): Literal => ({ ...l, yes: !l.yes });

/** Compare two sets of bound policies. Never throws for a policy text that does not read: it is `unread`. */
export function wideningOf(before: readonly PolicySource[], after: readonly PolicySource[], opts: WideningOptions = {}): WideningReport {
  const changed = changedStatements(before, after);
  const [gone, came, moded] = [changed.gone.map(readStatement), changed.came.map(readStatement), changed.moded.map(readStatement)];
  const report: WideningReport = { widens: false, findings: [], total: 0, unread: [...gone, ...came, ...moded].filter((s) => s.unread).length };
  // Nothing bound before and after, or the same rules: nothing to compare.
  if (!gone.length && !came.length && !moded.length && before.length === after.length) return report;
  const old = compileBundle(before);
  const next = compileBundle(after);
  report.unread += old.rejected.length + next.rejected.length;
  const literals = (xs: readonly Statement[]): Literal[] => [...new Map(xs.flatMap((s) => s.cases.flat()).map((l) => [JSON.stringify(l), l])).values()];
  const found = new Map<string, WideningFinding>();
  let tried = 0;
  // Only what can change an answer is tried: the class of the action and an approval in hand count where a rule names them.
  const names = (word: RegExp) => [...Object.values(old.policies), ...Object.values(next.policies)].some((text) => word.test(text));
  const classes = names(/actionClass|irreversible/) ? ['reversible-write', 'informational'] : ['reversible-write'];
  const approvals = names(/approved/) ? [false, true] : [false];
  const reached = comparer(old, next);
  // A mode-only change of an empty side still changes what "no rule permits it" does, so the plain request is tried too.
  const plain: Statement = { cases: [[]], unread: false, forbid: false, actions: [], kinds: null, entity: null, principalId: null };
  // A ban that left and a permit that came can open something: each is tried with the conditions of what took its place.
  // A new ban opens something only where it replaces "no rule permits it" with a weaker mode, so its own cases are enough.
  const pick = (xs: readonly Statement[], forbid: boolean) => xs.filter((s) => s.forbid === forbid);
  outer: for (const [side, others] of [[pick(gone, true), pick(came, true)], [pick(came, false), pick(gone, false)], [[plain, ...pick(came, true), ...moded], []]] as const) {
    const more = literals(others);
    // Each condition of the other side both ways, one at a time, then all of them the other way at once.
    const extras: Literal[][] = [[], ...more.flatMap((l) => [[l], [flip(l)]]), ...(more.length > 1 ? [more.map(flip)] : [])];
    for (const s of side) for (const c of s.cases) for (const extra of extras) {
      const kinds = s.kinds ?? (s.actions.length ? [...new Set(s.actions.map((a) => KIND_OF_ACTION[a] ?? 'tool'))] : [...c, ...extra].some((l) => l.path[0] === 'resource' && ['host', 'method', 'path'].includes(l.path[1] ?? '')) ? (['egress'] as const) : (['tool', 'egress'] as const));
      for (const kind of kinds) for (const cls of classes) for (const approved of approvals) {
        if (tried >= PROBES_MAX) { report.unread += 1; break outer; }
        const d = blank(kind, s.actions.find((a) => (KIND_OF_ACTION[a] ?? 'tool') === kind) ?? ACTION_OF[kind], opts, cls, approved);
        if (s.entity) d.id = s.entity.id;
        if (s.principalId) d.principalId = s.principalId;
        // What must be there first, then what must not. Conditions of the other side that do not fit are left out.
        const own = [...c].sort((a, b) => Number(b.yes) - Number(a.yes));
        if (!own.every((l) => apply(d, l, opts)) || !own.every((l) => holds(d, l) || l.path.join('.') === 'resource.irreversible' || l.op === 'type')) continue;
        if (extra.length === 1 && !apply(d, extra[0]!, opts)) continue;
        if (extra.length > 1) for (const l of extra) apply(d, l, opts);
        // A delegated or approved call reads the same way the pipeline builds it.
        tried += 1;
        const req = requestOf(d);
        const [from, to] = reached(req);
        if (RANK[to] <= RANK[from]) continue;
        // An approval in hand: what was blocked even with one, or what now runs once a person says yes.
        const finding = describe(d, from, d.root.context.approved === true && to === 'allowed' && reach(next, { ...req, context: { ...req.context, approved: false } as DecisionContext }) !== 'allowed' ? 'gated' : to, opts, s.entity?.id ?? null);
        found.set(`${finding.kind}|${finding.subject}|${finding.from}|${finding.to}`, finding);
      }
    }
  }
  const all = [...found.values()];
  // The plain "work this rule covers" says nothing beside a finding that names what it is.
  const named = all.filter((f) => f.subject);
  const list = (named.length ? named : all).sort((a, b) => WIDENING_KINDS.indexOf(a.kind) - WIDENING_KINDS.indexOf(b.kind) || RANK[a.from] - RANK[b.from] || a.subject.localeCompare(b.subject));
  return { ...report, widens: list.length > 0, total: list.length, findings: list.slice(0, WIDENING_FINDINGS_MAX) };
}
