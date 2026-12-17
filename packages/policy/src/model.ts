/**
 * The Govern Agents entity model for Cedar.
 *
 *   principal  SwaYantra::Agent::"<agent id>"   { slug, runtime, riskTier, ownerId?, budgetCents? }
 *   action     SwaYantra::Action::"tool.call" | "tool.list" | "tool.check" | "http.request"
 *              | "sampling.create" | "prompt.submit" | "credential.issue" | "model.invoke"
 *   resource   SwaYantra::Tool::"<server>/<tool>" { server, name, actionClass, irreversible, riskStatus }
 *              SwaYantra::Egress::"<host>"        { host, method, path, scheme, actionClass, irreversible }
 *              SwaYantra::CredentialSource::"<source name>" { provider, delivery, sourceName, actionClass, … }
 *              SwaYantra::Model::"<provider>/<model>"  { provider, model, family, tier, region, operation, stream, … }
 *   context    { arguments, argumentKeys, dataClasses, spendCents, hourUtc, approved, mode,
 *                delegation: { depth, root, chain }, freeze: { active, windowId, endsAt },
 *                session: { tainted, secretRead, secretInOutput, untrusted, sources },
 *                parentDecision: { outcome, source, riskIds },
 *                risk: { private, untrusted, exfil, sources },
 *                task: { active, id, provider, repo, kind, number, branch, environments, inScope } }
 *
 * Cedar is default-deny: a request is allowed only if at least one permit
 * matches and no forbid does. Bind the `allow-all-baseline` starter pack (or
 * your own permit) and carve out with forbids.
 */
export const ENFORCEMENT_MODES = ['observe', 'warn', 'approve', 'enforce'] as const;
export type EnforcementMode = (typeof ENFORCEMENT_MODES)[number];
export const MODE_RANK: Record<EnforcementMode, number> = { observe: 0, warn: 1, approve: 2, enforce: 3 };

export function isEnforcementMode(v: unknown): v is EnforcementMode {
  return typeof v === 'string' && (ENFORCEMENT_MODES as readonly string[]).includes(v);
}

export function strictestMode(modes: readonly EnforcementMode[]): EnforcementMode {
  let best: EnforcementMode = 'observe';
  for (const m of modes) if (MODE_RANK[m] > MODE_RANK[best]) best = m;
  return best;
}

/**
 * `prompt.submit`: a submitted user prompt (Claude Code `UserPromptSubmit`, Cursor `beforeSubmitPrompt`), which this sends through the pipeline on the prompt surface.
 * `credential.issue`: the broker minting a credential for a lease, on a `SwaYantra::CredentialSource`.
 * `model.invoke`: a model request through the LLM gateway, on a `SwaYantra::Model`.
 */
export const ACTIONS = { toolCall: 'tool.call', toolList: 'tool.list', toolCheck: 'tool.check', httpRequest: 'http.request', samplingCreate: 'sampling.create', promptSubmit: 'prompt.submit', credentialIssue: 'credential.issue', modelInvoke: 'model.invoke' } as const;
export type PolicyAction = (typeof ACTIONS)[keyof typeof ACTIONS];

export const NAMESPACE = 'SwaYantra';
export const AGENT_TYPE = `${NAMESPACE}::Agent`;
export const ACTION_TYPE = `${NAMESPACE}::Action`;
export const TOOL_TYPE = `${NAMESPACE}::Tool`;
/** HTTP egress through the proxy: resource id is the host, attributes carry method/path/scheme. */
export const EGRESS_TYPE = `${NAMESPACE}::Egress`;
/**
 * A credential source the broker mints from. The resource id is the source name; the attributes
 * are `provider`, `delivery` (`returned`, `inject-only` or `proxied`) and `sourceName` (the 2.1 output contract: no
 * nulls, at most three levels deep).
 */
export const CREDENTIAL_SOURCE_TYPE = `${NAMESPACE}::CredentialSource`;
/**
 * A model behind the LLM gateway. The resource id is `<provider>/<model>`; the
 * attributes are `provider` (`anthropic`, `openai`, `bedrock`, `vertex`, `azure-openai`, `custom`), `model`,
 * `family` (`claude`, `gpt`, …), `tier` (`cheap`, `strong` or `standard`, from the tenant's model catalog),
 * `region` (`""` when the provider has none), `operation`, `stream`, `requestedModel` (what the agent asked
 * for, before the router) and `scrubbedClasses` (what the gateway masked). Model and region rules are Cedar
 * policy on this entity, e.g. `forbid(principal, action == SwaYantra::Action::"model.invoke", resource is
 * SwaYantra::Model) unless { ["eu-west-1", "europe-west4"].contains(resource.region) };`.
 */
export const MODEL_TYPE = `${NAMESPACE}::Model`;

/**
 * The attributes the LLM gateway sets on every `SwaYantra::Model` (`packages/mcp-gateway/src/llm/gateway.ts`), and so
 * the ones a pack may read (`MODEL_RESOURCE_ATTRIBUTES` in ./pack-contract.ts). The gateway's test checks it sets
 * exactly these.
 */
export const LLM_MODEL_RESOURCE_ATTRIBUTES = Object.freeze(['provider', 'model', 'family', 'tier', 'region', 'operation', 'stream', 'requestedModel', 'routed', 'scrubbedClasses', 'purpose'] as const);

/** The resource kinds a policy can see; each selects its Cedar entity type. */
export type ResourceKind = 'tool' | 'egress' | 'credential-source' | 'model';

export interface AgentPrincipal {
  id: string;
  slug: string;
  runtime: string;
  riskTier: string;
  ownerId?: string | null;
  budgetCents?: number | null;
}

export interface ToolResource {
  /** `<server>/<tool>`, or the host for egress. */
  id: string;
  server: string;
  name: string;
  actionClass: string;
  riskStatus?: string;
  /** `tool` (default), `egress`, `credential-source` or `model` — selects the Cedar entity type. */
  kind?: ResourceKind;
  /** Extra entity attributes (egress: host, method, path, scheme, port; a credential source: provider, delivery, sourceName). */
  attributes?: Record<string, unknown>;
}

/** Who the principal is acting for. depth 0 means "on its own behalf". */
export interface DelegationContextValue {
  depth: number;
  /** Slug of the root agent (the principal itself at depth 0). */
  root: string;
  /** Slugs of every agent in the chain, root first, the principal last (empty at depth 0). */
  chain: string[];
}

/**
 * The tenant's freeze window at decision time
 * (`freezeContext` in `./freeze.ts`). `context.freeze` is always present in
 * Cedar; without an active window it is the sentinel
 * `{ active: false, windowId: "", endsAt: "" }`, so a policy may read it
 * without a missing-attribute error.
 */
export interface FreezeContextValue {
  active: boolean;
  /** The active window's id; `""` when none is active. */
  windowId: string;
  /** When the active window ends (ISO 8601, UTC); `""` when none is active. */
  endsAt: string;
}

/** One thing that tainted the session (`kind` is `secret-read`, `secret-in-output` or `untrusted`; `ref` is redacted, never content). */
export interface SessionTaintSourceValue {
  kind: string;
  ref: string;
}

/**
 * What the session did before this call (`sessionContext` in
 * `./session.ts`). `context.session` is always present in Cedar; for a call
 * with no session, or a clean one, it is the sentinel `{ tainted: false,
 * secretRead: false, secretInOutput: false, untrusted: false, sources: [] }`.
 * Nesting is three levels (`sources` is a set of records).
 */
export interface SessionContextValue {
  /** Any of the three below. */
  tainted: boolean;
  /** A call in the session raised `secrets.read`. */
  secretRead: boolean;
  /** A tool output in the session held a secret. */
  secretInOutput: boolean;
  /** The session took in untrusted content (web results, issues and READMEs, an untrusted MCP server's results). */
  untrusted: boolean;
  /** The first sources, at most `SESSION_CONTEXT_SOURCES_MAX`. */
  sources: SessionTaintSourceValue[];
}

/**
 * The decision a `credential.issue` request is for (the allowed or approved call that opened the
 * lease). `context.parentDecision` is always present in Cedar; for any other call it is the sentinel
 * `{ outcome: "", source: "", riskIds: [] }`, so a policy may read it without a missing-attribute error.
 */
export interface ParentDecisionContextValue {
  /** `allowed`, `gated` or `denied`; `""` when the call has no parent decision. */
  outcome: string;
  /** Where the parent decision was made (`gateway`, `egress`, `hook`, …); `""` when none. */
  source: string;
  /** The parent decision's risk ids. */
  riskIds: string[];
}

/** The three prompt-injection signals. */
export const RISK_SIGNALS = ['private', 'untrusted', 'exfil'] as const;
export type RiskSignal = (typeof RISK_SIGNALS)[number];

/**
 * One source of a prompt-injection signal. `kind` is the session taint kind
 * (`secret-read`, `secret-in-output`, `private-data`, `untrusted`) for `private` and `untrusted`,
 * and the exfil kind (`network-send`, `public-write`, `cross-repo-write`, `user-visible-write`,
 * `dns`) for `exfil`; `ref` names where it came from, never content.
 */
export interface RiskSourceValue {
  signal: RiskSignal;
  kind: string;
  ref: string;
}

/**
 * The prompt-injection signals for this call (`riskContext` in `./session.ts`),
 * computed by heuristics in the pipeline's taint step for every call. `context.risk` is always
 * present in Cedar; with no signal raised it is the sentinel `{ private: false, untrusted: false,
 * exfil: false, sources: [] }`. Nesting is three levels (`sources` is a set of records).
 *   - `private`: the session has read or holds data in a protected class (secrets, PII, sensitive
 *     paths, tables in `tenants.settings.taint.privateTables`), this call included;
 *   - `untrusted`: the session took in content from outside the team before this call;
 *   - `exfil`: this call sends data out (`exfilSourcesOf`).
 */
export interface RiskContextValue {
  private: boolean;
  untrusted: boolean;
  exfil: boolean;
  /** Each signal's first sources (at most `RISK_SOURCES_PER_SIGNAL` each). */
  sources: RiskSourceValue[];
}

/**
 * Task-scoped sessions: the task (a GitHub issue or pull request) the agent's session is bound to.
 * `context.task` is always present in Cedar; with no task it is the sentinel `INACTIVE_TASK`
 * (`active: false`, empty strings, `number: 0`, `environments: []`, `inScope: true`), so a policy may read it on any call.
 *   - `repo` is `owner/name`, `kind` is `pull` or `issue`, `branch` the task's branch;
 *   - `environments` the environments the task may touch (`development`, `staging`, `test`, `production`);
 *   - `inScope` is false when this call's repository, branch or environment is outside the task.
 */
export interface TaskContextValue {
  active: boolean;
  id: string;
  provider: string;
  repo: string;
  kind: string;
  number: number;
  branch: string;
  environments: string[];
  inScope: boolean;
}

/** The task sentinel: no task is bound, and nothing is outside one. */
export const INACTIVE_TASK: Readonly<TaskContextValue> = Object.freeze({ active: false, id: '', provider: '', repo: '', kind: '', number: 0, branch: '', environments: [] as string[], inScope: true });

export interface DecisionContext {
  /**
   * Which path made the call (`hook`, `gateway`, `egress`, `proxy`, `broker`, `llm`, `scan`,
   * `console`, …), set by the pipeline. `console` is a person's governed action (an incident step); no agent, token
   * or hook path can set it, so a permit for a person's step keys on it rather than on a name an upstream can carry.
   */
  source?: string;
  arguments?: Record<string, unknown>;
  dataClasses?: string[];
  spendCents?: number;
  hourUtc?: number;
  approved?: boolean;
  mode?: EnforcementMode;
  delegation?: DelegationContextValue;
  /** The freeze window in effect (the sentinel when absent). */
  freeze?: FreezeContextValue;
  /** The session's taint before this call (the sentinel when absent). */
  session?: SessionContextValue;
  /** The decision a credential issuance is for (the sentinel when absent). */
  parentDecision?: ParentDecisionContextValue;
  /** The prompt-injection signals (the sentinel when absent). */
  risk?: RiskContextValue;
  /** The task the session is bound to (the sentinel when absent). */
  task?: TaskContextValue;
}

/** Action classes whose effect cannot be undone by a follow-up call. */
export const IRREVERSIBLE_ACTION_CLASSES = new Set(['irreversible-write', 'customer-facing', 'bulk-send', 'financial', 'legal']);

export function irreversibleFor(actionClass: string): boolean {
  return IRREVERSIBLE_ACTION_CLASSES.has(actionClass);
}

export function toolResourceId(server: string, tool: string): string {
  return `${server}/${tool}`;
}
