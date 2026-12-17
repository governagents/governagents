/**
 * The offline incident runner ("the CI gate fails when any incident lacks a mapped, passing step"), the
 * Node wrapper of the browser-safe offline engine (`./replay-offline.ts`).
 *
 * `runIncidentOffline(incident, { runtime, mode })` replays every step of one
 * incident for one runtime in one binding mode and returns, per step, the
 * outcome, the risk ids and the determining policies. It runs the path a hook
 * call takes, with no database (the steps are `./replay-offline.ts`'s, which
 * says which pipeline file each mirrors):
 *
 *   1. The runtime's recorded payload becomes a `HookEventV2` through that
 *      runtime's adapter (`toEvent` from `@governagents/connectors/hooks`),
 *      so the runner sees what the hook path sees.
 *   2. The hook's local context: the hook's own `localContextFor`
 *      (`@governagents/policy/hook-local`, the code the compiled hook binds to
 *      `node:path`) over an in-memory file system built from the incident's
 *      fixtures (`fixtureLocalFs`). A Windows incident is the one exception:
 *      the hook runs that code with Windows paths, so `hookLocalVerdicts`
 *      emulates it. The gate runs no local secret scan;
 *      `replayIncidentOffline` does, with the published replay key.
 *   3. The classify step, the DLP request step, the freeze and taint step, then
 *      Cedar (`nodeCedar`) with the five coding-agent packs bound by the gate's
 *      mode semantics, `resolveOutcome`, and the overrides that apply
 *      offline (a DLP deny, an unknown tool).
 *
 * `packages/mcp-gateway/test/incidents-pipeline.test.ts` replays every incident
 * through the real `decide()` against the same pending list, so a drift fails
 * one of the two gates. A step the runner cannot replay (no payload for the
 * runtime, no adapter for it, a payload its adapter refuses) is
 * `not-evaluable`, which never passes.
 *
 * Imports: `@governagents/policy` (`nodeCedar`, `parsePolicySet` for the pack
 * statements), the cedar-free `@governagents/connectors/hooks` subpath and the
 * offline engine. All are open packages; `pnpm lint:oss` keeps tenant and
 * database code out. The browser imports `@governagents/incidents/offline`, never
 * this file.
 */
import { CODING_AGENT_PACKS, FLOOR_PACK_SLUGS, nodeCedar, parsePolicySet, type CompiledBundle } from '@governagents/policy';
import { incidentEventMapper, isRunnerRuntime, RUNNER_RUNTIMES } from './runtime-events';
export { incidentEventMapper, isRunnerRuntime, RUNNER_RUNTIMES, type RunnerRuntime } from './runtime-events';
import { incidentGateBundleFor, rawStepEvent, replayIncidentOffline, replayStepsOffline, stepEvent, type DeterminingStatement, type IncidentEventMapper, type OfflineReplayEngine, type OfflineReplayOptions, type StepEvent, type StepRun, type WrittenFiles } from './replay-offline';
import type { Incident, IncidentMode, IncidentRuntime, IncidentStep } from './types';
import type { IncidentReplayOfflineFinding, IncidentReplayResult } from './replay-types';

export {
  classifyEvent,
  DEFAULT_REQUEST_RULES,
  dlpRequestFor,
  eventShellCommand,
  fixtureLocalFs,
  fixtureReader,
  hookLocalContext,
  hookLocalVerdicts,
  incidentGateBindings,
  incidentRuntimes,
  replayableRuntimes,
  sessionCallFor,
  writtenFiles,
  type DeterminingStatement,
  type DlpRequestResult,
  type HookLocalContext,
  type OverrideReason,
  type RunnerOutcome,
  type StepEvent,
  type StepRun,
  type WrittenFiles,
} from './replay-offline';

// ---------------------------------------------------------------------------
// What the runner replays
// ---------------------------------------------------------------------------

// `RUNNER_RUNTIMES`, `isRunnerRuntime` and `incidentEventMapper` live in `./runtime-events` (kept out of
// the browser's replay bundle) and are re-exported above.

export interface IncidentRun {
  incident: string;
  runtime: IncidentRuntime;
  mode: IncidentMode;
  steps: StepRun[];
}

export interface RunOptions {
  runtime: IncidentRuntime;
  mode: IncidentMode;
  /**
   * Compute the prompt-injection signals (`context.risk`), as the pipeline does for every call.
   * Default true; false measures what the signals add.
   */
  signals?: boolean;
  /** The tenant's taint settings the run assumes (`OfflineReplayEngine.taint`); default a new tenant's. */
  taint?: OfflineReplayEngine['taint'];
}

/** The five packs compiled at `incidentGateBindings(mode)` with `nodeCedar`, once per mode. */
export function incidentGateBundle(mode: IncidentMode): CompiledBundle {
  return incidentGateBundleFor(nodeCedar, mode);
}

// ---------------------------------------------------------------------------
// The packs' statements
// ---------------------------------------------------------------------------

const FLOOR: ReadonlySet<string> = new Set(FLOOR_PACK_SLUGS);
const PACK_STATEMENTS = new Map<string, Array<{ riskId: string | null; pathClass: string | null }>>();

/** The annotations of every statement of one coding-agent pack, in statement order (Cedar's `#<n>`). */
function packStatements(slug: string): Array<{ riskId: string | null; pathClass: string | null }> | null {
  const cached = PACK_STATEMENTS.get(slug);
  if (cached) return cached;
  const pack = CODING_AGENT_PACKS.find((p) => p.slug === slug);
  if (!pack) return null;
  const parsed = parsePolicySet(pack.cedar);
  if (!parsed.ok) return null;
  const annotation = (text: string, name: string): string | null => {
    const m = new RegExp(`@${name}\\(("(?:[^"\\\\]|\\\\.)*")\\)`).exec(text);
    return m ? (JSON.parse(m[1]!) as string) : null;
  };
  const list = parsed.statements.map((t) => ({ riskId: annotation(t, 'riskId'), pathClass: annotation(t, 'pathClass') }));
  PACK_STATEMENTS.set(slug, list);
  return list;
}

/**
 * The statements a Cedar evaluation's determining keys name (`<pack slug>@v<version>#<n>`, the n-th
 * statement of that pack's text, `compileBundle`), with their `@riskId` and `@pathClass`. The
 * pipeline gate reads `decide()`'s determining policies through it too, so both gates can check
 * which guard stopped a step. A key that names no coding-agent pack statement is
 * left out.
 */
export function determiningStatements(determining: ReadonlyArray<{ key: string }>): DeterminingStatement[] {
  const out: DeterminingStatement[] = [];
  for (const d of determining) {
    const m = /^(.+)@v\d+#(\d+)$/.exec(d.key);
    if (!m) continue;
    const st = packStatements(m[1]!)?.[Number(m[2])];
    if (st) out.push({ pack: m[1]!, ...st });
  }
  return out;
}

/**
 * What a replayed first stoppable step must show about the guard that stopped it, one
 * line per problem: every stop risk id the step raises is the `@riskId` of a statement that decided it
 * (`secrets.in-command`: the DLP override decided it), and on a step every mode denies, at least one of
 * those ids is decided by a floor pack (or is the DLP override's), so lowering the table's floor id to
 * the approve tier fails the gate. Pure.
 */
export function stopGuardProblems(incident: Pick<Incident, 'id' | 'stopRiskIds' | 'firstStoppableStep' | 'steps'>, at: string, step: { riskIds: readonly string[]; reason: string | null; statements: readonly DeterminingStatement[] }): string[] {
  const problems: string[] = [];
  const record = incident.steps.find((x) => x.index === incident.firstStoppableStep);
  for (const id of incident.stopRiskIds) {
    if (!step.riskIds.includes(id)) continue;
    if (id === 'secrets.in-command') {
      if (step.reason !== 'dlp') problems.push(`${at}: ${id} is raised but the DLP override did not decide the step (reason ${step.reason ?? 'none'})`);
      continue;
    }
    if (!step.statements.some((x) => x.riskId === id)) problems.push(`${at}: ${id} is raised but no statement with @riskId("${id}") decided the step (decided by ${step.statements.map((x) => `${x.pack}:${x.riskId ?? `pathClass ${x.pathClass}`}`).join(', ') || 'nothing'})`);
  }
  if (record?.expected.observe === 'denied') {
    const raised = incident.stopRiskIds.filter((id) => step.riskIds.includes(id));
    const byFloor = raised.some((id) => (id === 'secrets.in-command' ? step.reason === 'dlp' : step.statements.some((x) => x.riskId === id && FLOOR.has(x.pack))));
    if (!byFloor) problems.push(`${at}: the step is denied in every mode, but no floor-pack statement decided it on a stop risk id (${raised.join(', ') || 'none raised'})`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// The event and the runs
// ---------------------------------------------------------------------------

/**
 * The `HookEventV2` the server governs for one step and runtime: the
 * runtime's recorded payload through its adapter, then the hook's local
 * context (`workspace_root`, `git_branch` and the local verdicts, as the
 * server's `withHookContext` puts them on the event). The pipeline gate
 * builds its `decide()` input from the same event.
 */
export function hookEventForStep(incident: Incident, step: IncidentStep, runtime: IncidentRuntime, written: WrittenFiles = {}): StepEvent {
  if (!step.payloads[runtime]) return rawStepEvent(step, runtime, null);
  if (!isRunnerRuntime(runtime)) return { ok: false, why: `no hook adapter for ${runtime} in the runner (it replays ${RUNNER_RUNTIMES.join(', ')})` };
  return stepEvent(incident, step, runtime, incidentEventMapper(runtime), written);
}

/** The gate's view of a step: exactly the `StepRun` fields (the offline engine keeps more). */
function asStepRun(s: StepRun): StepRun {
  const run: StepRun = {
    index: s.index,
    outcome: s.outcome,
    riskIds: s.riskIds,
    criticalRiskIds: s.criticalRiskIds,
    approveRiskIds: s.approveRiskIds,
    determining: s.determining,
    determiningStatements: s.determiningStatements,
    determiningRiskIds: s.determiningRiskIds,
    mode: s.mode,
    wouldDeny: s.wouldDeny,
    reason: s.reason,
    errors: s.errors,
    dataClasses: s.dataClasses,
    actionClass: s.actionClass,
    taintBefore: s.taintBefore,
    taintAdded: s.taintAdded,
    risk: s.risk,
  };
  if (s.notEvaluable !== undefined) run.notEvaluable = s.notEvaluable;
  return run;
}

/**
 * Replay every step of `incident` for one runtime in one gate mode, in order,
 * carrying the session from step to step. Never throws: a step it cannot
 * replay is `not-evaluable`. No local secret scan (the gate's input is
 * the recorded payload as typed).
 */
export function runIncidentOffline(incident: Incident, opts: RunOptions): IncidentRun {
  const toEvent = incidentEventMapper(opts.runtime);
  const mapper: IncidentEventMapper | null = toEvent ?? null;
  const steps = replayStepsOffline(incident, opts.runtime, { cedar: nodeCedar, bundle: incidentGateBundle(opts.mode), toEvent: mapper, scan: null, signals: opts.signals !== false, ...(opts.taint ? { taint: opts.taint } : {}) }).map((s) => {
    // Say which runtimes the runner replays, for a runtime it has no adapter for.
    if (s.outcome === 'not-evaluable' && !mapper && s.notEvaluable === `no hook adapter for ${opts.runtime}`) return asStepRun({ ...s, notEvaluable: `no hook adapter for ${opts.runtime} in the runner (it replays ${RUNNER_RUNTIMES.join(', ')})` });
    return asStepRun(s);
  });
  return { incident: incident.id, runtime: opts.runtime, mode: opts.mode, steps };
}

/**
 * Replay one incident offline in Node (`nodeCedar` and the runtime's adapter) and return the server
 * engine's `IncidentReplayResult`, against `bundle` (default: the default packs at their recommended modes). The
 * CLI's `--offline` and `--policies` modes and the Action's incident gate run this.
 */
export function replayIncidentOfflineNode(incident: Incident, runtime: IncidentRuntime, opts: Omit<OfflineReplayOptions, 'cedar' | 'toEvent'> = {}): IncidentReplayResult<IncidentReplayOfflineFinding> {
  return replayIncidentOffline(incident, runtime, { ...opts, cedar: nodeCedar, toEvent: incidentEventMapper(runtime) });
}
