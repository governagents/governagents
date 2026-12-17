/**
 * Conformance: what every connector must prove before it is called GA.
 *
 *   evidence   its fixture parses to the expected actions with stable, unique import refs
 *   identity   every parsed action names a principal, and the extractor agrees with the parser
 *   policy     its starter pack compiles and answers the documented checks
 *   shape      action classes are ones the pipeline knows, previews carry no secrets
 *
 * Hook conformance (`runHookConformance` below): what a coding-agent runtime's
 * hook adapter must prove before its runtime joins `HOOK_ADAPTER_RUNTIMES`, and so the route and
 * the binary.
 */
import { compileBundle, evaluate, parsePolicySet } from '@governagents/policy';
import { CAPABILITIES, capabilitiesFor, denyContextWorks, rewriteSurfaceFor, rewriteWorks, type CapabilitiesFile, type CapabilityRuntime, type ResolvedCapabilities } from './hooks/capabilities';
import { claudeCodeOutputProblems } from './hooks/claude';
import { codexOutputProblems } from './hooks/codex';
import { cursorOutputProblems } from './hooks/cursor';
import { copilotCliOutputProblems, copilotVscodeHarnessOf, copilotVscodeOutputProblems } from './hooks/copilot';
import type { HookDecisionV2, HookEventV2, HookPhase, ToolFamily } from './hooks/event';
import { denyRecipe, isDenyRuntime, type DenyRuntime, type HookOutput } from './hooks/output';
import type { ConnectorDefinition } from './types';

const ACTION_CLASSES = new Set(['informational', 'reversible-write', 'irreversible-write', 'customer-facing', 'bulk-send', 'financial', 'legal']);

export interface ConformanceCaseResult {
  id: string;
  title: string;
  ok: boolean;
  detail: string;
  /** Adapter-contract success is not a claim that an event is governed. */
  coverage?: 'governed' | 'uncovered' | 'refused';
}

export interface ConformanceReport {
  kind: string;
  ok: boolean;
  cases: ConformanceCaseResult[];
}

export function runConformance(def: ConnectorDefinition): ConformanceReport {
  const cases: ConformanceCaseResult[] = [];
  const push = (id: string, title: string, ok: boolean, detail: string) => cases.push({ id, title, ok, detail });

  // evidence
  let actions = [] as ReturnType<typeof def.evidence.parse>;
  try {
    actions = def.evidence.parse(def.conformance.fixture);
    push('evidence.count', 'fixture parses to the expected number of actions', actions.length === def.conformance.expect.imported, `${actions.length} parsed, ${def.conformance.expect.imported} expected`);
    const refs = new Set(actions.map((a) => a.importRef));
    push('evidence.refs', 'import refs are unique and stable', refs.size === actions.length && def.evidence.parse(def.conformance.fixture).every((a, i) => a.importRef === actions[i]!.importRef), `${refs.size} distinct refs`);
    const tools = actions.map((a) => `${a.server}/${a.toolName}`);
    push('evidence.tools', 'tools are the ones the runtime reported', JSON.stringify(tools) === JSON.stringify(def.conformance.expect.tools), tools.join(', '));
    push('evidence.time', 'every action carries a valid timestamp', actions.every((a) => !Number.isNaN(a.occurredAt.getTime())), '');
    push('evidence.classes', 'action classes are known to the pipeline', actions.every((a) => ACTION_CLASSES.has(a.actionClass)), [...new Set(actions.map((a) => a.actionClass))].join(', '));
    const previews = JSON.stringify(actions.map((a) => a.argumentPreview));
    push('evidence.previews', 'argument previews carry no secret-looking values', !/sk_live_|ghp_|-----BEGIN|password"\s*:\s*"[^"[]/i.test(previews), '');
    // A parser must never throw on garbage.
    let robust = true;
    try { def.evidence.parse('not json at all\n{"half": '); def.evidence.parse([null, 1, 'x', {}]); def.evidence.parse(''); } catch { robust = false; }
    push('evidence.robust', 'unparseable input is skipped, never thrown', robust, '');
  } catch (err) {
    push('evidence.parse', 'fixture parses', false, (err as Error).message);
  }

  // identity
  const principals = [...new Set(actions.map((a) => a.principal.externalId))];
  push('identity.present', 'every action names a principal', actions.every((a) => a.principal.externalId.length > 0), principals.join(', '));
  push('identity.expected', 'principals are the expected ones', JSON.stringify(principals) === JSON.stringify(def.conformance.expect.principals), principals.join(', '));
  let extractorAgrees = true;
  try {
    for (const raw of parseFixtureRecords(def.conformance.fixture)) {
      const p = def.identity.extract(raw);
      if (p && !p.externalId) extractorAgrees = false;
    }
  } catch { extractorAgrees = false; }
  push('identity.extractor', 'the identity extractor handles every fixture record', extractorAgrees, '');

  // policy pack
  const parsed = parsePolicySet(def.policyPack.cedar);
  push('policy.parses', 'the starter pack parses', parsed.ok, parsed.ok ? `${parsed.statements.length} statements` : parsed.errors.map((e) => e.message).join('; '));
  if (parsed.ok) {
    const bundle = compileBundle([{ policyId: 'pack', policySlug: def.policyPack.slug, version: 1, cedar: def.policyPack.cedar, bindingId: 'b', mode: 'enforce' }]);
    for (const check of def.conformance.policyChecks) {
      const ev = evaluate(bundle, { principal: { id: 'a', slug: 'agent', runtime: def.runtime, riskTier: 'standard' }, action: check.action, resource: check.resource, context: { arguments: check.context?.arguments ?? {}, dataClasses: check.context?.dataClasses ?? [], approved: check.context?.approved ?? false, spendCents: 0, ...(check.context?.delegation ? { delegation: check.context.delegation } : {}) } });
      push(`policy.${check.title.replace(/\W+/g, '-').toLowerCase()}`, check.title, ev.decision === check.expect, `${ev.decision} (expected ${check.expect})${ev.errors.length ? `; errors: ${ev.errors.map((e) => e.message).join('; ')}` : ''}`);
    }
  }
  push('guide.path', 'a setup guide is named', /^docs\/connectors\/[a-z0-9-]+\.md$/.test(def.setupGuide), def.setupGuide);
  return { kind: def.kind, ok: cases.every((c) => c.ok), cases };
}

function parseFixtureRecords(fixture: string): unknown[] {
  const t = fixture.trim();
  if (t.startsWith('[') || t.startsWith('{')) {
    try {
      const v = JSON.parse(t) as unknown;
      if (Array.isArray(v)) return v;
      const o = v as Record<string, unknown>;
      for (const k of ['records', 'runs', 'events', 'data', 'items', 'spans', 'executions', 'tasks']) if (Array.isArray(o[k])) return o[k] as unknown[];
      return [v];
    } catch { /* ndjson */ }
  }
  return t.split(/\r?\n/).filter(Boolean).map((l) => { try { return JSON.parse(l) as unknown; } catch { return null; } }).filter((x) => x !== null);
}

// ---------------------------------------------------------------------------
// Hook conformance
// ---------------------------------------------------------------------------

/** One payload a runtime sends its hook, with what it was recorded as. */
export interface HookFixture {
  /** `<runtime>/<version>/<file>` for a capture under `test/fixtures/`, `documented:<label>` for a vendor-documented payload with fake values. */
  id: string;
  payload: unknown;
  /** The runtime version it was recorded on: the capabilities record is read for it. Absent: the newest recorded version. */
  version?: string;
  /**
   * What the fixture was recorded as: the tool family the event carries, or `null` when the
   * adapter must refuse the payload (`toEvent` null); and the phase, when the fixture states it.
   */
  expect: { family: ToolFamily | null; phase?: HookPhase };
}

/**
 * What the gate knows about one runtime's hook output, beside its adapter. `capabilities.json`
 * holds no per-event output schema, so the documented keys per event live with
 * each adapter (`CLAUDE_CODE_OUTPUT_KEYS`, `CURSOR_OUTPUT_KEYS`); the record gates the optional
 * rewrite and deny-context fields. Each adapter step adds its runtime's profile here with its
 * adapter; a runtime without one cannot pass.
 */
export interface HookConformanceProfile {
  /** What is wrong with one event's stdout against the runtime's documented keys for that event; empty when valid. */
  outputProblems(event: HookEventV2, stdout: string): string[];
  /** Output fields that rewrite the tool's input or output: printed only where the record observed them working (`rewriteWorks`). */
  rewriteKeys: { input: readonly string[]; output: readonly string[] };
  /** Fields a pre-tool deny may carry only where the record observed such a deny still blocking (`denyContext`). */
  denyContextKeys: readonly string[];
  /** The runtime whose PreToolUse-level recipe (`denyRecipe`) a deny on this event must equal byte for byte; null for an event with its own deny form. */
  recipeRuntime(event: HookEventV2): DenyRuntime | null;
}


export const NEVER_ASK_RUNTIMES: readonly string[] = Object.freeze(['codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent']);

/** Guarantee table: on these runtimes an allow prints nothing (Codex: a bare allow is invalid output). */
export const ALLOW_PRINTS_NOTHING_RUNTIMES: readonly string[] = Object.freeze(['codex']);

const claudeKeys = (event: HookEventV2, stdout: string) => claudeCodeOutputProblems(event.eventName, stdout);

export const HOOK_CONFORMANCE_PROFILES: Readonly<Record<string, HookConformanceProfile>> = Object.freeze({
  'claude-code': Object.freeze({
    outputProblems: claudeKeys,
    rewriteKeys: Object.freeze({ input: Object.freeze(['updatedInput']), output: Object.freeze(['updatedToolOutput', 'updatedMCPToolOutput']) }),
    denyContextKeys: Object.freeze(['additionalContext']),
    recipeRuntime: (event: HookEventV2): DenyRuntime | null => (event.eventName === 'PreToolUse' ? 'claude-code' : null),
  }),
  cursor: Object.freeze({
    // A Claude-format payload from a hook Cursor imported is answered in Claude Code's form.
    outputProblems: (event: HookEventV2, stdout: string) => (event.dialect === 'claude' ? claudeCodeOutputProblems(event.eventName, stdout) : cursorOutputProblems(event.eventName, stdout)),
    rewriteKeys: Object.freeze({ input: Object.freeze(['updated_input', 'updatedInput']), output: Object.freeze(['updated_mcp_tool_output', 'updatedToolOutput', 'updatedMCPToolOutput']) }),
    denyContextKeys: Object.freeze(['additionalContext']),
    recipeRuntime: (event: HookEventV2): DenyRuntime | null => {
      if (event.dialect === 'claude') return event.eventName === 'PreToolUse' ? 'claude-code' : null;
      return ['preToolUse', 'beforeShellExecution', 'beforeMCPExecution'].includes(event.eventName) ? 'cursor' : null;
    },
  }),
  // Codex's documented keys per event (`CODEX_OUTPUT_KEYS`); `updatedInput` and `updatedMCPToolOutput` only where the record observes them.
  codex: Object.freeze({
    outputProblems: (event: HookEventV2, stdout: string) => codexOutputProblems(event.eventName, stdout),
    rewriteKeys: Object.freeze({ input: Object.freeze(['updatedInput']), output: Object.freeze(['updatedMCPToolOutput', 'updatedToolOutput']) }),
    denyContextKeys: Object.freeze(['additionalContext']),
    recipeRuntime: (event: HookEventV2): DenyRuntime | null => (event.eventName === 'PreToolUse' ? 'codex' : null),
  }),
  // Copilot CLI's flat output keys, in both dialects; `modifiedArgs` and `modifiedResult` only where recorded working.
  'copilot-cli': Object.freeze({
    outputProblems: (event: HookEventV2, stdout: string) => copilotCliOutputProblems(event.eventName, stdout),
    rewriteKeys: Object.freeze({ input: Object.freeze(['modifiedArgs']), output: Object.freeze(['modifiedResult']) }),
    denyContextKeys: Object.freeze([]),
    recipeRuntime: (event: HookEventV2): DenyRuntime | null => (event.phase === 'pre' ? 'copilot-cli' : null),
  }),
  // VS Code agent mode, per harness (`copilotVscodeHarnessOf`): the Local harness's documented keys and its
  // `hookSpecificOutput` deny (`denyRecipe('copilot-vscode')`), or on the Agent Host Copilot's flat keys and Copilot CLI's
  // deny bytes; `updatedInput` (Local) and `modifiedArgs` / `modifiedResult` (Agent Host) only where the record observes them.
  'copilot-vscode': Object.freeze({
    outputProblems: (event: HookEventV2, stdout: string) => copilotVscodeOutputProblems(event, stdout),
    rewriteKeys: Object.freeze({ input: Object.freeze(['updatedInput', 'modifiedArgs']), output: Object.freeze(['modifiedResult', 'updatedToolOutput']) }),
    denyContextKeys: Object.freeze(['additionalContext']),
    recipeRuntime: (event: HookEventV2): DenyRuntime | null => (event.phase !== 'pre' ? null : copilotVscodeHarnessOf(event) === 'agent-host' ? 'copilot-cli' : 'copilot-vscode'),
  }),
  // The cloud agent reads Copilot CLI's output format (one format for both surfaces); its own record gates the rewrites.
  'copilot-cloud-agent': Object.freeze({
    outputProblems: (event: HookEventV2, stdout: string) => copilotCliOutputProblems(event.eventName, stdout),
    rewriteKeys: Object.freeze({ input: Object.freeze(['modifiedArgs']), output: Object.freeze(['modifiedResult']) }),
    denyContextKeys: Object.freeze([]),
    recipeRuntime: (event: HookEventV2): DenyRuntime | null => (event.phase === 'pre' ? 'copilot-cloud-agent' : null),
  }),
});

const CONFORMANCE_DECISION_ID = 'hook-conformance-decision-id';
const STATUS_URL = '/t/conformance/agent/approvals/apr-hook-conformance';
const base: Omit<HookDecisionV2, 'outcome' | 'reason'> = { decisionId: CONFORMANCE_DECISION_ID, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null };
const DENY_REASON = 'Govern Agents: denied by policy (hook conformance)';

/** The decisions every fixture is answered with: each outcome, and each optional field an adapter must gate. */
const CONFORMANCE_DECISIONS: ReadonlyArray<{ label: string; decision: HookDecisionV2; plainAllow?: true; plainDeny?: true }> = Object.freeze([
  { label: 'allow', decision: { ...base, outcome: 'allow', reason: 'allowed by policy' }, plainAllow: true },
  { label: 'allow+autoApprove', decision: { ...base, outcome: 'allow', reason: 'allowed by policy', autoApprove: true }, plainAllow: true },
  { label: 'allow+rewrite', decision: { ...base, outcome: 'allow', reason: 'allowed by policy', updatedInput: { command: 'governagents exec --lease conformance -- true' }, updatedOutput: { redacted: true } } },
  { label: 'allow+context', decision: { ...base, outcome: 'allow', reason: 'allowed by policy', additionalContext: 'context for the model' } },
  { label: 'deny', decision: { ...base, outcome: 'deny', reason: DENY_REASON }, plainDeny: true },
  { label: 'deny+context', decision: { ...base, outcome: 'deny', reason: DENY_REASON, additionalContext: 'Govern Agents: approval apr-hook-conformance is pending' } },
  { label: 'wait', decision: { ...base, outcome: 'wait', reason: 'Govern Agents: approval apr-hook-conformance is pending; the hook stopped waiting', approvalId: 'apr-hook-conformance', statusUrl: STATUS_URL, channels: ['slack'], expiresAt: '2026-10-16T10:00:00.000Z', hookWaitSeconds: 590 }, plainDeny: true },
  { label: 'ask', decision: { ...base, outcome: 'ask', reason: 'Govern Agents: approval required', approvalId: 'apr-hook-conformance', statusUrl: STATUS_URL } },
]);

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

function parseStdout(stdout: string): Record<string, unknown> | null {
  if (stdout === '') return null;
  try { const v = JSON.parse(stdout) as unknown; return isObj(v) ? v : null; } catch { return null; }
}

/** Every key at any depth, and every string value, of a printed object. */
function walk(v: unknown, keys: Set<string>, strings: string[]): void {
  if (Array.isArray(v)) { for (const x of v) walk(x, keys, strings); return; }
  if (isObj(v)) { for (const [k, x] of Object.entries(v)) { keys.add(k); walk(x, keys, strings); } return; }
  if (typeof v === 'string') strings.push(v);
}

/** The printed object says the call is stopped: a deny or a block in any runtime's spelling. */
function hasDenyVerdict(o: Record<string, unknown>): boolean {
  const hso = isObj(o.hookSpecificOutput) ? o.hookSpecificOutput : {};
  const dec = isObj(hso.decision) ? hso.decision : {};
  return o.permission === 'deny' || o.permissionDecision === 'deny' || o.decision === 'block' || hso.permissionDecision === 'deny' || dec.behavior === 'deny';
}

function sameOutput(a: HookOutput, b: HookOutput): boolean {
  return a.stdout === b.stdout && a.stderr === b.stderr && a.exitCode === b.exitCode;
}

function outputShapeProblems(out: unknown): string[] {
  if (!isObj(out)) return ['the adapter returned no output object'];
  const o = out as Partial<HookOutput>;
  const p: string[] = [];
  if (typeof o.stdout !== 'string') p.push('stdout is not a string');
  if (typeof o.stderr !== 'string') p.push('stderr is not a string');
  if (o.exitCode !== 0 && o.exitCode !== 2) p.push(`exit code ${String(o.exitCode)} is neither 0 nor 2`);
  return p;
}

/** The §3 recipe on a pre-tool deny: the reason on stderr, a deny verdict on stdout, exit 2; byte for byte `denyRecipe` where the event takes it. */
function denyRecipeProblems(out: HookOutput, event: HookEventV2, profile: HookConformanceProfile, reason: string, plain: boolean): string[] {
  const p: string[] = [];
  if (out.exitCode !== 2) p.push(`exit ${out.exitCode}, not 2`);
  if (out.stderr.trim() === '') p.push('no reason on stderr');
  const parsed = parseStdout(out.stdout);
  if (!parsed) p.push('no deny JSON on stdout');
  else {
    if (!hasDenyVerdict(parsed)) p.push('stdout carries no deny verdict');
    const strings: string[] = [];
    walk(parsed, new Set(), strings);
    // The texts besides the verdict and the event name are the reason fields. A deny form whose
    // documented keys hold none (Cursor beforeTabFileRead) carries its reason on stderr only.
    const texts = strings.filter((s) => s !== 'deny' && s !== 'block' && s !== event.eventName);
    if (texts.some((s) => s.trim() === '')) p.push('an empty reason on stdout');
    else if (texts.length > 0 && !texts.includes(out.stderr)) p.push('the reason on stdout is not the one on stderr');
  }
  const rt = profile.recipeRuntime(event);
  if (plain && rt) {
    const want = denyRecipe(rt, reason);
    if (!sameOutput(out, want)) p.push(`not byte for byte the ${rt} deny recipe: got ${JSON.stringify(out)}, want ${JSON.stringify(want)}`);
  }
  return p;
}

function capsFor(runtime: string, version: string | undefined, record: CapabilitiesFile): ResolvedCapabilities | undefined {
  const rt = runtime as CapabilityRuntime;
  return (version ? capabilitiesFor(rt, version, record) : undefined) ?? capabilitiesFor(rt, undefined, record);
}

/**
 * Hook conformance: proves a definition's HookAdapter v2 against recorded (or,
 * until the first capture, vendor-documented) payloads. For every fixture:
 *
 *   event     `toEvent` maps it to the recorded tool family (and phase), for this runtime; never throws
 *   output    for every outcome, `toOutput` prints only the runtime's documented keys for the event
 *             (one compact JSON object or nothing), no Govern Agents metadata key and no decision id;
 *             a rewrite field only where `capabilities.json` records it working for the event's
 *             surface; a deny-context field only where the record observed such a deny blocking
 *   deny      on a pre-tool event a deny (and a `wait` that reached the adapter) follows §3: the
 *             reason on stderr, the deny JSON on stdout with a non-empty reason, exit 2, and byte for
 *             byte `denyRecipe` on the runtime's PreToolUse-level events; elsewhere the reason is on stderr
 *   ask       never `ask` for Codex or any Copilot runtime (`NEVER_ASK_RUNTIMES`)
 *   allow     on Codex an allow prints nothing (`ALLOW_PRINTS_NOTHING_RUNTIMES`)
 *   refusal   `refusal(reason, event)` on a pre-tool event is a §3 deny, and `refusal(reason)` is
 *             byte for byte `denyRecipe`
 *
 * A definition without an adapter, a runtime without a profile, or an empty fixture list fails.
 * `capabilities` is the record the gated fields are checked against (the committed one by default).
 * `opts.profile` replaces the runtime's profile (the gate's own tests); the never-ask and
 * print-nothing rules follow the runtime whatever the profile.
 */
export function runHookConformance(def: ConnectorDefinition, fixtures: readonly HookFixture[], capabilities: CapabilitiesFile = CAPABILITIES, opts: { profile?: HookConformanceProfile } = {}): ConformanceReport {
  const cases: ConformanceCaseResult[] = [];
  const push = (id: string, title: string, problems: string[]) => cases.push({ id, title, ok: problems.length === 0, detail: problems.join('; ') });
  const adapter = def.hooksV2;
  const profile = opts.profile ?? (Object.prototype.hasOwnProperty.call(HOOK_CONFORMANCE_PROFILES, def.runtime) ? HOOK_CONFORMANCE_PROFILES[def.runtime] : undefined);
  push('hook.adapter', 'the definition has a hook adapter (HookAdapter v2)', adapter ? [] : [`${def.kind} has no hook adapter yet`]);
  push('hook.profile', 'the gate knows the runtime\'s documented output keys', profile ? [] : [`no HOOK_CONFORMANCE_PROFILES entry for ${def.runtime}`]);
  push('hook.fixtures', 'there is at least one fixture to prove it on', fixtures.length > 0 ? [] : ['no fixtures']);
  if (!adapter || !profile) return { kind: def.kind, ok: false, cases };
  const neverAsk = NEVER_ASK_RUNTIMES.includes(def.runtime);
  const allowEmpty = ALLOW_PRINTS_NOTHING_RUNTIMES.includes(def.runtime);

  for (const f of fixtures) {
    const evProblems: string[] = [];
    let event: HookEventV2 | null = null;
    try { event = adapter.toEvent(f.payload); } catch (err) { evProblems.push(`toEvent threw: ${(err as Error).message}`); }
    if (f.expect.family === null) {
      if (event) evProblems.push(`expected the payload to be refused, toEvent gave ${event.family}`);
    } else if (!event) {
      if (evProblems.length === 0) evProblems.push('toEvent returned null');
    } else {
      if (event.family !== f.expect.family) evProblems.push(`family ${event.family}, recorded ${f.expect.family}`);
      if (f.expect.phase && event.phase !== f.expect.phase) evProblems.push(`phase ${event.phase}, recorded ${f.expect.phase}`);
      if (event.runtime !== def.runtime) evProblems.push(`runtime ${event.runtime}, not ${def.runtime}`);
    }
    push(`hook.event:${f.id}`, `${f.id} maps to its recorded tool family`, evProblems);
    const eventCase = cases[cases.length - 1]!;
    eventCase.coverage = !event ? 'refused' : event.known && ['pre', 'post', 'prompt', 'permission-request'].includes(event.phase) ? 'governed' : 'uncovered';
    if (eventCase.coverage !== 'governed') eventCase.detail = [eventCase.detail, `coverage: ${eventCase.coverage}; not proof of enforcement for this event`].filter(Boolean).join('; ');
    if (!event) continue;
    const ev = event;
    const caps = capsFor(def.runtime, f.version ?? ev.runtimeVersion ?? undefined, capabilities);
    const surface = rewriteSurfaceFor(ev.family);
    const out: string[] = [];
    const gated: string[] = [];
    const ask: string[] = [];
    const allow: string[] = [];
    const deny: string[] = [];
    for (const { label, decision, plainAllow, plainDeny } of CONFORMANCE_DECISIONS) {
      let o: HookOutput;
      try { o = adapter.toOutput(decision, ev); } catch (err) { out.push(`${label}: toOutput threw: ${(err as Error).message}`); continue; }
      const shape = outputShapeProblems(o);
      if (shape.length) { out.push(...shape.map((s) => `${label}: ${s}`)); continue; }
      out.push(...profile.outputProblems(ev, o.stdout).map((s) => `${label}: ${s}`));
      const parsed = parseStdout(o.stdout);
      const keys = new Set<string>();
      const strings: string[] = [];
      if (parsed) walk(parsed, keys, strings);
      for (const k of keys) if (/swayantra/i.test(k)) out.push(`${label}: Govern Agents metadata key ${k}`);
      if (o.stdout.includes(CONFORMANCE_DECISION_ID)) out.push(`${label}: the decision id is on stdout`);
      for (const k of profile.rewriteKeys.input) if (keys.has(k) && !rewriteWorks(caps, 'input', surface, k)) gated.push(`${label}: ${k} printed, but capabilities.json does not record it working for ${surface ?? 'this family'}`);
      for (const k of profile.rewriteKeys.output) if (keys.has(k) && !rewriteWorks(caps, 'output', surface, k)) gated.push(`${label}: ${k} printed, but capabilities.json does not record it working for ${surface ?? 'this family'}`);
      const denies = decision.outcome === 'deny' || decision.outcome === 'wait';
      if (denies && ev.phase === 'pre') for (const k of profile.denyContextKeys) if (keys.has(k) && !denyContextWorks(caps, k)) gated.push(`${label}: ${k} on a deny, but capabilities.json does not record such a deny blocking`);
      if (neverAsk && strings.includes('ask')) ask.push(`${label}: prints ask`);
      if (allowEmpty && plainAllow && (o.stdout !== '' || o.exitCode !== 0)) allow.push(`${label}: printed ${JSON.stringify(o.stdout)} (exit ${o.exitCode})`);
      if (denies) {
        if (ev.phase === 'pre') deny.push(...denyRecipeProblems(o, ev, profile, decision.reason, Boolean(plainDeny)).map((s) => `${label}: ${s}`));
        else if (o.stderr.trim() === '') deny.push(`${label}: no reason on stderr`);
      }
    }
    push(`hook.output:${f.id}`, `${f.id}: only the runtime's documented keys, no Govern Agents metadata`, out);
    push(`hook.gated:${f.id}`, `${f.id}: rewrite and deny-context fields only where capabilities.json records them`, gated);
    if (neverAsk) push(`hook.ask:${f.id}`, `${f.id}: never ask`, ask);
    if (allowEmpty) push(`hook.allow:${f.id}`, `${f.id}: an allow prints nothing`, allow);
    push(`hook.deny:${f.id}`, `${f.id}: a deny follows the §3 recipe`, deny);
    const refused: string[] = [];
    try {
      const r = adapter.refusal(DENY_REASON, ev);
      const shape = outputShapeProblems(r);
      if (shape.length) refused.push(...shape);
      else {
        refused.push(...profile.outputProblems(ev, r.stdout));
        if (ev.phase === 'pre') refused.push(...denyRecipeProblems(r, ev, profile, DENY_REASON, true));
        else if (r.stderr.trim() === '') refused.push('no reason on stderr');
      }
    } catch (err) { refused.push(`refusal threw: ${(err as Error).message}`); }
    push(`hook.refusal:${f.id}`, `${f.id}: a refusal is a §3 deny`, refused);
  }

  const bare: string[] = [];
  try {
    const r = adapter.refusal(DENY_REASON);
    if (isDenyRuntime(def.runtime)) {
      const want = denyRecipe(def.runtime, DENY_REASON);
      if (!sameOutput(r, want)) bare.push(`not byte for byte the deny recipe: got ${JSON.stringify(r)}, want ${JSON.stringify(want)}`);
    } else bare.push(`${def.runtime} has no deny recipe (add its deny JSON to ./hooks/output.ts with its adapter)`);
  } catch (err) { bare.push(`refusal threw: ${(err as Error).message}`); }
  push('hook.refusal', 'a refusal without an event is the deny recipe', bare);
  return { kind: def.kind, ok: cases.every((c) => c.ok), cases };
}
