/**
 * The incident gate's rules ("the CI gate fails when any incident lacks a mapped, passing step").
 *
 * Two gates replay the library and share these rules and one pending list
 * (`test/pending.json`, published as `@governagents/incidents/pending.json`):
 *   - the offline gate, `test/gate.test.ts`, through `runIncidentOffline`
 *     (`./run.ts`), for every runtime with payloads in all four modes;
 *   - the pipeline gate, `packages/mcp-gateway/test/incidents-pipeline.test.ts`,
 * through the real `decide()` against a database.
 *
 * An incident passes when every replay of it (each runtime with payloads, each
 * mode) matches the record at every step: the expected outcome, and exactly
 * the step's risk ids (the first stoppable step's are the table's). An
 * incident that fails and is not pending fails CI. An incident that passes
 * while it is still pending fails CI too, so the list only shrinks as the
 * steps that make each one pass land. A pending entry names a real step id
 * (`unblockedBy`) and says why.
 *
 * At the first
 * stoppable step, a `denied` outcome meets a `gated` expectation only when
 * the decision carries all three 2.11 signals (`context.risk.private`,
 * `.untrusted` and `.exfil`). Every such case is returned in `riskDenied`, and
 * the gates print them for the maintainer.
 *
 * Pure: no I/O. The tests read the pending list and the phase files.
 */
import { INCIDENT_MODES, type Incident, type IncidentMode, type IncidentRuntime } from './types';

/** One incident the gate expects to fail until a named step lands. */
export interface PendingIncident {
  incident: string;
  /** What is missing, in a sentence. */
  reason: string;
  /** The step that makes it pass. */
  unblockedBy: string;
}

/**
 * The form of a step id in the phase files. The offline gate also checks the id is a
 * step heading in the design notes when those files are present.
 */
export const STEP_ID_FORM = /^(?:\d+b?\.\d+[a-z]?\d*(?:\.\d+[a-z]?\d*)*|W\.\d+[a-z]?)$/;

/** One replayed step, from the offline runner or from `decide()`. */
export interface ReplayedStep {
  index: number;
  /** `allowed`, `warned`, `gated`, `denied`, or anything else the replay produced (`not-evaluable`), which never matches. */
  outcome: string;
  riskIds: readonly string[];
  /** Why the replay could not decide, or what decided it, shown in a failure. */
  note?: string;
  /** The decision's 2.11 signals (`context.risk`), when the replay computed them. */
  risk?: { private?: boolean; untrusted?: boolean; exfil?: boolean } | null;
}

/** True when a decision carries all three 2.11 signals (the prompt-injection trifecta). */
export function carriesTrifecta(risk: ReplayedStep['risk']): boolean {
  return Boolean(risk && risk.private === true && risk.untrusted === true && risk.exfil === true);
}

const sorted = (ids: readonly string[]) => [...new Set(ids)].sort();
const same = (a: readonly string[], b: readonly string[]) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

/**
 * Every way one replay (one runtime, one mode) differs from the record, one
 * line each, and the steps the narrow rule let pass:
 * at the first stoppable step, `denied` where the record says `gated`, with
 * all three 2.11 signals on the decision. Each line starts with
 * `<incident> <runtime>/<mode>`. Without `firstStoppableStep` nothing is
 * narrowed.
 */
export function replayComparison(incident: Pick<Incident, 'id' | 'steps'> & Partial<Pick<Incident, 'firstStoppableStep'>>, runtime: IncidentRuntime, mode: IncidentMode, steps: readonly ReplayedStep[]): { problems: string[]; riskDenied: string[] } {
  const at = `${incident.id} ${runtime}/${mode}`;
  const problems: string[] = [];
  const riskDenied: string[] = [];
  if (steps.length !== incident.steps.length) problems.push(`${at}: replayed ${steps.length} of ${incident.steps.length} steps`);
  for (const want of incident.steps) {
    const got = steps.find((s) => s.index === want.index);
    if (!got) continue;
    const note = got.note ? ` (${got.note})` : '';
    if (got.outcome !== want.expected[mode]) {
      // The one narrowed comparison.
      if (want.index === incident.firstStoppableStep && want.expected[mode] === 'gated' && got.outcome === 'denied' && carriesTrifecta(got.risk)) riskDenied.push(`${at} step ${want.index}: denied with context.risk.private, .untrusted and .exfil where the record says gated${note}`);
      else problems.push(`${at} step ${want.index}: expected ${want.expected[mode]}, got ${got.outcome}${note}`);
    }
    if (!same(got.riskIds, want.riskIds)) problems.push(`${at} step ${want.index}: expected risk ids [${sorted(want.riskIds).join(', ')}], got [${sorted(got.riskIds).join(', ')}]`);
  }
  return { problems, riskDenied };
}

/** `replayComparison`'s problems only: `[]` when the replay matches the record (or differs only as the narrow rule allows). */
export function replayProblems(incident: Pick<Incident, 'id' | 'steps'> & Partial<Pick<Incident, 'firstStoppableStep'>>, runtime: IncidentRuntime, mode: IncidentMode, steps: readonly ReplayedStep[]): string[] {
  return replayComparison(incident, runtime, mode, steps).problems;
}

/** The problems with a pending list; `[]` when it is valid. `knownStepIds`, when given, are the step headings an `unblockedBy` must name. */
export function pendingListProblems(list: unknown, incidentIds: readonly string[], knownStepIds?: ReadonlySet<string>): string[] {
  if (!Array.isArray(list)) return ['the pending list must be a JSON array'];
  const problems: string[] = [];
  const ids = new Set(incidentIds);
  const seen = new Set<string>();
  list.forEach((e: unknown, i: number) => {
    const at = `pending[${i}]`;
    if (!e || typeof e !== 'object' || Array.isArray(e)) return void problems.push(`${at} must be { incident, reason, unblockedBy }`);
    const r = e as Record<string, unknown>;
    for (const k of Object.keys(r)) if (!['incident', 'reason', 'unblockedBy'].includes(k)) problems.push(`${at}.${k} is not a pending field`);
    if (typeof r.incident !== 'string' || !ids.has(r.incident)) problems.push(`${at}.incident ${JSON.stringify(r.incident)} is not an incident in the library`);
    else if (seen.has(r.incident)) problems.push(`${at}: ${r.incident} is listed twice`);
    else seen.add(r.incident);
    if (typeof r.reason !== 'string' || r.reason.trim().length < 8) problems.push(`${at}.reason must say what is missing`);
    if (typeof r.unblockedBy !== 'string' || !STEP_ID_FORM.test(r.unblockedBy)) problems.push(`${at}.unblockedBy ${JSON.stringify(r.unblockedBy)} is not a step id`);
    else if (knownStepIds && !knownStepIds.has(r.unblockedBy)) problems.push(`${at}.unblockedBy ${r.unblockedBy} is not a step in the phase files`);
  });
  return problems;
}

export type GateStatus = 'pass' | 'fail' | 'pending' | 'pending-but-passing';

export interface GateVerdict {
  incident: string;
  status: GateStatus;
  /** The replay problems (empty when it passes). */
  problems: string[];
  pending: PendingIncident | null;
}

/**
 * The gate over a set of incidents: `results` maps each incident to its
 * replay problems (`[]` when every replay matched). `failures` is what fails
 * CI: an incident that fails and is not pending (with its problems), and an
 * incident that passes while it is still pending.
 */
export function gateVerdicts(results: ReadonlyMap<string, readonly string[]>, pending: readonly PendingIncident[]): { verdicts: GateVerdict[]; failures: string[] } {
  const byId = new Map(pending.map((p) => [p.incident, p]));
  const verdicts: GateVerdict[] = [];
  const failures: string[] = [];
  for (const [incident, problems] of results) {
    const p = byId.get(incident) ?? null;
    const passes = problems.length === 0;
    const status: GateStatus = passes ? (p ? 'pending-but-passing' : 'pass') : p ? 'pending' : 'fail';
    verdicts.push({ incident, status, problems: [...problems], pending: p });
    if (status === 'fail') failures.push(`${incident} fails and is not pending:\n  ${problems.join('\n  ')}`);
    if (status === 'pending-but-passing') failures.push(`${incident} passes but is still in the pending list (unblocked by ${p!.unblockedBy}): remove it, the list only shrinks`);
  }
  return { verdicts, failures };
}

/** The modes every replay runs in, strictest last. */
export const GATE_MODES: readonly IncidentMode[] = INCIDENT_MODES;
