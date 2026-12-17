/**
 * The Cedar engine as a value.
 *
 * `CedarEngine` is the three functions an incident replay needs from Cedar
 * (`compileBundle`, `evaluate`, `resolveOutcome`), with today's signatures from
 * `./cedar.ts`. The offline replay engine (`@swayantra/incidents/offline`)
 * takes one as a parameter instead of importing Cedar, so the same engine runs
 * in Node (`nodeCedar` from `./cedar.ts`, bound to
 * `@cedar-policy/cedar-wasm/nodejs`) and in the browser
 * (`createCedar(wasm)` over the cedar-wasm web build returns the same type).
 *
 * This module is types only and imports no cedar-wasm build: the bundle,
 * request and evaluation shapes moved here from `./cedar.ts`, which re-exports
 * every one of them, so no caller changes. Subpath:
 * `@swayantra/policy/cedar-engine`.
 */
import type { AgentPrincipal, DecisionContext, EnforcementMode, ToolResource } from './model';

export interface ParseError {
  message: string;
  start?: number;
  end?: number;
}

export type ParseResult = { ok: true; statements: string[] } | { ok: false; errors: ParseError[] };

export interface PolicySource {
  policyId: string;
  policySlug: string;
  version: number;
  cedar: string;
  bindingId: string;
  mode: EnforcementMode;
}

export interface CompiledStatement extends PolicySource {
  key: string;
  statementIndex: number;
}

export interface CompiledBundle {
  /** Cedar static policies keyed by statement key. */
  policies: Record<string, string>;
  index: Map<string, CompiledStatement>;
  /** Sources that failed to parse (skipped, never silently widened). */
  rejected: Array<{ policySlug: string; version: number; errors: ParseError[] }>;
  /** All modes present, for default-deny attribution. */
  modes: EnforcementMode[];
}

export interface EvaluationRequest {
  principal: AgentPrincipal;
  action: string;
  resource: ToolResource;
  context?: DecisionContext;
}

export interface DeterminingPolicy {
  key: string;
  policyId: string;
  policySlug: string;
  version: number;
  bindingId: string;
  mode: EnforcementMode;
}

export interface Evaluation {
  decision: 'allow' | 'deny';
  determining: DeterminingPolicy[];
  errors: Array<{ key: string; message: string }>;
  durationMs: number;
}

export type Outcome = 'allowed' | 'gated' | 'denied';

export interface ResolvedOutcome {
  outcome: Outcome;
  /** The mode that produced the outcome (strictest determining binding on deny). */
  mode: EnforcementMode;
  /** True when Cedar denied but the mode let the call proceed (observe/warn). */
  wouldDeny: boolean;
}

/**
 * The Cedar functions a replay needs, as a value: `nodeCedar` in Node
 * (`./cedar.ts`), `createCedar(wasm)` in the browser.
 */
export interface CedarEngine {
  compileBundle(sources: readonly PolicySource[]): CompiledBundle;
  evaluate(bundle: CompiledBundle, req: EvaluationRequest): Evaluation;
  resolveOutcome(evaluation: Evaluation, bundle: CompiledBundle): ResolvedOutcome;
}
