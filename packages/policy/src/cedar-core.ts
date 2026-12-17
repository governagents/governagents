/**
 * Cedar policy set compilation + evaluation.
 *
 * Each bound policy version is split into statements and keyed
 * `<policy slug>@v<version>#<n>` so a decision's determining policies map
 * back to (policy, version, binding, mode). Evaluation never throws: parse
 * failures are reported at compile time, runtime errors (a policy touching a
 * missing attribute) come back in `errors` and that statement simply does
 * not match — Cedar's default-deny does the rest.
 */
import type * as CedarWeb from '@cedar-policy/cedar-wasm/web';
import {
  ACTION_TYPE,
  AGENT_TYPE,
  TOOL_TYPE,
  EGRESS_TYPE,
  CREDENTIAL_SOURCE_TYPE,
  MODEL_TYPE,
  irreversibleFor,
  strictestMode,
  type DecisionContext,
  type EnforcementMode,
} from './model';
import type { CedarEngine, CompiledBundle, CompiledStatement, Evaluation, EvaluationRequest, ParseResult, PolicySource, ResolvedOutcome } from './cedar-engine';

type CedarModule = Pick<typeof CedarWeb, 'checkParsePolicySet' | 'policySetTextToParts' |
  'preparsePolicySet' | 'statefulIsAuthorized' | 'isAuthorized' | 'getCedarVersion'>;

export interface SimulationSummary {
  total: number;
  allow: number;
  deny: number;
  evaluations: Evaluation[];
}

export interface SimulationDiff {
  changed: number;
  newlyDenied: number;
  newlyAllowed: number;
}

// Factories over the same wasm instance share its bounded policy cache and slot ownership.
const caches = new WeakMap<CedarModule, {
  slotOf: WeakMap<CompiledBundle, number>;
  owners: Array<WeakRef<CompiledBundle> | undefined>;
  nextSlot: number;
}>();

export function createCedar(cedar: CedarModule) {
  let slots = caches.get(cedar);
  if (!slots) {
    slots = { slotOf: new WeakMap(), owners: [], nextSlot: 0 };
    caches.set(cedar, slots);
  }
  const cache = slots;

  /** Syntax-check a policy text and split it into statements. */
  function parsePolicySet(text: string): ParseResult {
    const check = cedar.checkParsePolicySet({ staticPolicies: text }) as { type: string; errors?: Array<{ message: string; sourceLocations?: Array<{ start: number; end: number }> }> };
    if (check.type !== 'success') {
      return {
        ok: false,
        errors: (check.errors ?? []).map((e) => ({ message: e.message, start: e.sourceLocations?.[0]?.start, end: e.sourceLocations?.[0]?.end })),
      };
    }
    const parts = cedar.policySetTextToParts(text) as { type: string; policies?: string[] };
    if (parts.type !== 'success') return { ok: false, errors: [{ message: 'could not split policy set' }] };
    return { ok: true, statements: parts.policies ?? [] };
  }

  /** Effect of each statement in a policy text: 'permit' | 'forbid' (annotations and comments skipped). */
  function statementEffects(text: string): Array<'permit' | 'forbid'> {
    const parsed = parsePolicySet(text);
    if (!parsed.ok) return [];
    return parsed.statements.map((st) => {
      const body = st.replace(/\/\/[^\n]*/g, '').replace(/@\w+\([^)]*\)/g, '').trimStart();
      return body.startsWith('forbid') ? 'forbid' : 'permit';
    });
  }

  function compileBundle(sources: readonly PolicySource[]): CompiledBundle {
    const policies: Record<string, string> = {};
    const index = new Map<string, CompiledStatement>();
    const rejected: CompiledBundle['rejected'] = [];
    const modes: EnforcementMode[] = [];
    for (const src of sources) {
      const parsed = parsePolicySet(src.cedar);
      if (!parsed.ok) {
        rejected.push({ policySlug: src.policySlug, version: src.version, errors: parsed.errors });
        continue;
      }
      modes.push(src.mode);
      parsed.statements.forEach((statement, i) => {
        const key = `${src.policySlug}@v${src.version}#${i}`;
        // The same policy version can come twice: bound to every agent and to this one (policy_bindings_unique_idx
        // allows both). Its statements are one Cedar policy each, so one binding must own the key: the strictest,
        // whatever the order of the sources, or a per-agent enforce on top of a tenant-wide observe would resolve as
        // observe. On a tie the first source keeps it (loadPolicySources lists the agent's own binding first).
        const prev = index.get(key);
        if (prev && strictestMode([prev.mode, src.mode]) === prev.mode) return;
        policies[key] = statement;
        index.set(key, { ...src, key, statementIndex: i });
      });
    }
    // Frozen: evaluate() caches the parsed set per bundle (preparsedPolicySetId), so a bundle never changes after compile.
    return { policies: Object.freeze(policies) as Record<string, string>, index, rejected, modes };
  }

  type CedarValue = string | number | boolean | CedarValue[] | { [k: string]: CedarValue };

  /** Cedar values: strings, longs, bools, sets, records. Non-integers become strings; nulls are dropped. */
  function toCedarValue(v: unknown, depth = 0): CedarValue | undefined {
    if (v === null || v === undefined) return undefined;
    if (typeof v === 'string' || typeof v === 'boolean') return v;
    if (typeof v === 'number') return Number.isInteger(v) ? v : String(v);
    if (depth >= 4) return String(JSON.stringify(v)).slice(0, 200);
    if (Array.isArray(v)) return v.map((x) => toCedarValue(x, depth + 1)).filter((x): x is CedarValue => x !== undefined);
    if (typeof v === 'object') {
      const out: Record<string, CedarValue> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        const c = toCedarValue(val, depth + 1);
        if (c !== undefined) out[k] = c;
      }
      return out;
    }
    return String(v);
  }

  /** At most this many taint sources reach Cedar's `context.session.sources`. */
  const CEDAR_SESSION_SOURCES_MAX = 16;

  /** `context.session` with every field set (the sentinel without a session), sources capped and stringified. */
  function cedarSession(s: DecisionContext['session']): Record<string, CedarValue> {
    if (!s) return { tainted: false, secretRead: false, secretInOutput: false, untrusted: false, sources: [] };
    const sources = (Array.isArray(s.sources) ? s.sources : []).slice(0, CEDAR_SESSION_SOURCES_MAX).map((x) => ({ kind: String(x?.kind ?? ''), ref: String(x?.ref ?? '') }));
    const secretRead = s.secretRead === true;
    const secretInOutput = s.secretInOutput === true;
    const untrusted = s.untrusted === true;
    return { tainted: s.tainted === true || secretRead || secretInOutput || untrusted, secretRead, secretInOutput, untrusted, sources };
  }

  /** At most this many signal sources reach Cedar's `context.risk.sources`. */
  const CEDAR_RISK_SOURCES_MAX = 16;

  /** `context.risk` with every field set (the sentinel when no signal was computed), sources capped and stringified. A flag is true only when it is `true`. */
  function cedarRisk(r: DecisionContext['risk']): Record<string, CedarValue> {
    if (!r) return { private: false, untrusted: false, exfil: false, sources: [] };
    const sources = (Array.isArray(r.sources) ? r.sources : []).slice(0, CEDAR_RISK_SOURCES_MAX).map((x) => ({ signal: String(x?.signal ?? ''), kind: String(x?.kind ?? ''), ref: String(x?.ref ?? '') }));
    return { private: r.private === true, untrusted: r.untrusted === true, exfil: r.exfil === true, sources };
  }

  /** `context.parentDecision` with every field set (the sentinel for a call with no parent decision), risk ids capped. */
  function cedarParentDecision(p: DecisionContext['parentDecision']): Record<string, CedarValue> {
    if (!p) return { outcome: '', source: '', riskIds: [] };
    const riskIds = (Array.isArray(p.riskIds) ? p.riskIds : []).slice(0, 64).map((r) => String(r));
    return { outcome: String(p.outcome ?? ''), source: String(p.source ?? ''), riskIds };
  }

  /** `context.task` with every field set (the sentinel when no task is bound), environments capped. */
  function cedarTask(t: DecisionContext['task']): Record<string, CedarValue> {
    if (!t || t.active !== true) return { active: false, id: '', provider: '', repo: '', kind: '', number: 0, branch: '', environments: [], inScope: true };
    const environments = (Array.isArray(t.environments) ? t.environments : []).slice(0, 16).map((e) => String(e));
    const n = typeof t.number === 'number' && Number.isSafeInteger(t.number) && t.number >= 0 ? t.number : 0;
    return { active: true, id: String(t.id ?? ''), provider: String(t.provider ?? ''), repo: String(t.repo ?? ''), kind: String(t.kind ?? ''), number: n, branch: String(t.branch ?? ''), environments, inScope: t.inScope !== false };
  }

  function buildCedarRequest(req: EvaluationRequest) {
    const args = req.context?.arguments ?? {};
    const agentAttrs: Record<string, CedarValue> = {
      slug: req.principal.slug,
      runtime: req.principal.runtime,
      riskTier: req.principal.riskTier,
    };
    if (req.principal.ownerId) agentAttrs.ownerId = req.principal.ownerId;
    if (typeof req.principal.budgetCents === 'number') agentAttrs.budgetCents = req.principal.budgetCents;
    const toolAttrs: Record<string, CedarValue> = {
      server: req.resource.server,
      name: req.resource.name,
      actionClass: req.resource.actionClass,
      irreversible: irreversibleFor(req.resource.actionClass),
      riskStatus: req.resource.riskStatus ?? 'unclassified',
    };
    for (const [k, v] of Object.entries(req.resource.attributes ?? {})) {
      const c = toCedarValue(v);
      if (c !== undefined) toolAttrs[k] = c;
    }
    // A credential source the broker mints from (`credential.issue`).
    // A model behind the LLM gateway (`model.invoke`).
    const resourceType = req.resource.kind === 'egress' ? EGRESS_TYPE : req.resource.kind === 'credential-source' ? CREDENTIAL_SOURCE_TYPE : req.resource.kind === 'model' ? MODEL_TYPE : TOOL_TYPE;
    const context: Record<string, CedarValue> = {
      arguments: (toCedarValue(args) as Record<string, CedarValue>) ?? {},
      argumentKeys: Object.keys(args),
      dataClasses: req.context?.dataClasses ?? [],
      spendCents: req.context?.spendCents ?? 0,
      hourUtc: req.context?.hourUtc ?? new Date().getUTCHours(),
      approved: req.context?.approved ?? false,
      mode: req.context?.mode ?? 'observe',
      // Always present so a policy may read context.delegation.depth without a missing-attribute error.
      delegation: req.context?.delegation
        ? { depth: req.context.delegation.depth, root: req.context.delegation.root, chain: [...req.context.delegation.chain] }
        : { depth: 0, root: req.principal.slug, chain: [] },
      // Always present, with sentinels, so a policy may read context.freeze.active on any call.
      freeze: req.context?.freeze
        ? { active: req.context.freeze.active === true, windowId: String(req.context.freeze.windowId ?? ''), endsAt: String(req.context.freeze.endsAt ?? '') }
        : { active: false, windowId: '', endsAt: '' },
      // Always present, with sentinels, so a policy may read context.session.tainted on any call.
      session: cedarSession(req.context?.session),
      // Always present, with sentinels, so a policy may read context.parentDecision.outcome on any call.
      parentDecision: cedarParentDecision(req.context?.parentDecision),
      // Always present, with sentinels, so a policy may read context.risk.exfil on any call.
      risk: cedarRisk(req.context?.risk),
      // Always present, with sentinels, so a policy may read context.task.inScope on any call.
      task: cedarTask(req.context?.task),
      // Always present (`""` when the caller set none), so a permit may key on the path that made the
      // call: `console` is a person's governed step, which no agent, token or hook path can set.
      source: typeof req.context?.source === 'string' ? req.context.source : '',
    };
    return {
      principal: { type: AGENT_TYPE, id: req.principal.id },
      action: { type: ACTION_TYPE, id: req.action },
      resource: { type: resourceType, id: req.resource.id },
      context,
      entities: [
        { uid: { type: AGENT_TYPE, id: req.principal.id }, attrs: agentAttrs, parents: [] },
        { uid: { type: resourceType, id: req.resource.id }, attrs: toolAttrs, parents: [] },
      ],
    };
  }

  /**
   * Preparsed policy sets. `cedar.isAuthorized` parses the whole policy text on
   * every call (about 0.2 ms for one starter pack and over 1 ms for a large
   * bundle, on the governed request path). A bundle is immutable once compiled,
   * so its policy set is parsed into the engine's cache once
   * (`preparsePolicySet`) and evaluated with `statefulIsAuthorized`, which gives
   * the same answer (decision, determining policy ids, errors) without the parse.
   *
   * The engine's cache cannot be cleared entry by entry, so it holds at most
   * `PREPARSED_SLOTS` sets under the ids `swy-bundle-<n>`, reused round robin: a
   * slot belongs to the bundle its `WeakRef` points to, and a bundle whose slot
   * was taken by another is parsed again on its next evaluation. JavaScript is
   * single-threaded per isolate and both calls are synchronous, so a slot is
   * never read while another bundle is being written to it.
   */
  const PREPARSED_SLOTS = 256;
  const preparsedSlotOf = cache.slotOf;
  const preparsedOwners = cache.owners;

  /** The engine cache id holding this bundle's policy set, or null when it could not be preparsed (then the call parses it). */
  function preparsedPolicySetId(bundle: CompiledBundle): string | null {
    const held = preparsedSlotOf.get(bundle);
    if (held !== undefined && preparsedOwners[held]?.deref() === bundle) return `swy-bundle-${held}`;
    const slot = cache.nextSlot;
    cache.nextSlot = (cache.nextSlot + 1) % PREPARSED_SLOTS;
    const id = `swy-bundle-${slot}`;
    // The slot is released before it is overwritten, so a failed parse never leaves it pointing at the old set.
    preparsedOwners[slot] = undefined;
    const parsed = cedar.preparsePolicySet(id, { staticPolicies: bundle.policies }) as { type: string };
    if (parsed.type !== 'success') return null;
    preparsedSlotOf.set(bundle, slot);
    preparsedOwners[slot] = new WeakRef(bundle);
    return id;
  }

  function evaluate(bundle: CompiledBundle, req: EvaluationRequest): Evaluation {
    const start = performance.now();
    if (Object.keys(bundle.policies).length === 0) {
      return { decision: 'deny', determining: [], errors: [], durationMs: performance.now() - start };
    }
    const call = buildCedarRequest(req);
    const preparsedId = preparsedPolicySetId(bundle);
    const result = (preparsedId
      ? cedar.statefulIsAuthorized({ ...call, preparsedPolicySetId: preparsedId } as never)
      : cedar.isAuthorized({ ...call, policies: { staticPolicies: bundle.policies } } as never)) as {
      type: string;
      response?: { decision: 'allow' | 'deny'; diagnostics: { reason: string[]; errors: Array<{ policyId: string; error: { message: string } }> } };
      errors?: Array<{ message: string }>;
    };
    if (result.type !== 'success' || !result.response) {
      return {
        decision: 'deny',
        determining: [],
        errors: (result.errors ?? [{ message: 'authorization failed' }]).map((e) => ({ key: '*', message: e.message })),
        durationMs: performance.now() - start,
      };
    }
    const determining = result.response.diagnostics.reason
      .map((key) => bundle.index.get(key))
      .filter((s): s is CompiledStatement => Boolean(s))
      .map((s) => ({ key: s.key, policyId: s.policyId, policySlug: s.policySlug, version: s.version, bindingId: s.bindingId, mode: s.mode }));
    return {
      decision: result.response.decision,
      determining,
      errors: result.response.diagnostics.errors.map((e) => ({ key: e.policyId, message: e.error.message })),
      durationMs: performance.now() - start,
    };
  }

  /**
   * Enforcement mode is a property of the binding, not the policy: on a deny,
   * the strictest mode among the determining forbids applies. A default-deny
   * (no permit matched) is attributed to the strictest bound mode so a tenant
   * that is still in observe mode only observes.
   */
  function resolveOutcome(evaluation: Evaluation, bundle: CompiledBundle): ResolvedOutcome {
    if (evaluation.decision === 'allow') return { outcome: 'allowed', mode: 'observe', wouldDeny: false };
    const modes = evaluation.determining.length ? evaluation.determining.map((d) => d.mode) : bundle.modes;
    const mode = strictestMode(modes.length ? modes : ['observe']);
    if (mode === 'enforce') return { outcome: 'denied', mode, wouldDeny: true };
    if (mode === 'approve') return { outcome: 'gated', mode, wouldDeny: true };
    return { outcome: 'allowed', mode, wouldDeny: true };
  }

  function simulate(bundle: CompiledBundle, samples: readonly EvaluationRequest[]): SimulationSummary {
    const evaluations = samples.map((s) => evaluate(bundle, s));
    const allow = evaluations.filter((e) => e.decision === 'allow').length;
    return { total: evaluations.length, allow, deny: evaluations.length - allow, evaluations };
  }

  /** How many sample decisions would change if `draft` replaced `current`. */
  function diffSimulation(current: SimulationSummary, draft: SimulationSummary): SimulationDiff {
    let newlyDenied = 0;
    let newlyAllowed = 0;
    const n = Math.min(current.evaluations.length, draft.evaluations.length);
    for (let i = 0; i < n; i += 1) {
      const a = current.evaluations[i]!.decision;
      const b = draft.evaluations[i]!.decision;
      if (a === 'allow' && b === 'deny') newlyDenied += 1;
      else if (a === 'deny' && b === 'allow') newlyAllowed += 1;
    }
    return { changed: newlyDenied + newlyAllowed, newlyDenied, newlyAllowed };
  }

  function cedarVersion(): string {
    return String((cedar as { getCedarVersion?: () => string }).getCedarVersion?.() ?? 'unknown');
  }

  return {
    parsePolicySet, statementEffects, compileBundle, evaluate, resolveOutcome,
    preparsedPolicySetId, simulate, diffSimulation, cedarVersion,
  } satisfies CedarEngine & Record<string, unknown>;
}
