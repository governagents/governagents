/**
 * The incident replay's shapes.
 *
 * `replayIncident` (`packages/mcp-gateway/src/replay-incident.ts`) replays one
 * library incident for one runtime through the pipeline's `decide()` only and
 * returns an `IncidentReplayResult`; the tenant's store
 * (`packages/tenant/src/incident-replays.ts`) keeps one row per result in
 * `incident_replay_runs`. The CLI, the console and the public page (8.3) read
 * the same shapes, so this file is pure types and constants: it imports only
 * this package's own types (open, no database, no `node:` module, no Cedar).
 *
 * This adds the output fields: what stopped the stopped
 * step (`stoppedBy`), whether each step matches the library's expectation
 * (`matchesExpected`), the gaps (a missing pack, each with its one-click fix),
 * the findings (a pack bound in observe or warn, a modified pack, a missing
 * risk id) and the batch's coverage (`IncidentLibraryCoverage`).
 */
import type { ExpectedOutcome, IncidentEnvironment, IncidentFreezeWindow, IncidentMode, IncidentRuntime, ProductionVerdict, Provenance, SessionTaintKind } from './types';

export type { IncidentRuntime };

/**
 * The library's version, recorded on every run (`incident_replay_runs.library_version`) so a coverage
 * change caused by a new or edited incident shows as a library change. 8.1 bumps it with every change
 * to `data/*.json` that adds, removes or changes an expected decision.
 */
export const INCIDENT_LIBRARY_VERSION = '1';

/**
 * Whose policies a replay evaluates ("a synthetic principal in the chosen agent or workspace
 * scope, defaulting to the tenant's default developer agent"):
 *   - `default`: what a newly enrolled developer agent gets, the tenant-wide bindings, risk tier
 *     `standard`, no budget (no "default developer agent" entity exists);
 *   - `agent`: that agent's bindings and risk tier, under a synthetic principal id;
 *   - `workspace`: the principal carries the workspace. Bindings have no workspace column yet, so it
 *     resolves the tenant-wide bundle, as `default` does, and the result says so.
 */
export type IncidentReplayScope = { kind: 'default' } | { kind: 'agent'; agentId: string } | { kind: 'workspace'; workspaceId: string };
export const INCIDENT_REPLAY_SCOPE_KINDS = ['default', 'agent', 'workspace'] as const;
export type IncidentReplayScopeKind = (typeof INCIDENT_REPLAY_SCOPE_KINDS)[number];

/** How a whole run ended (`incident_replay_runs.result`). */
export const INCIDENT_REPLAY_RESULTS = ['stopped', 'stopped-late', 'not-stopped', 'unreplayable'] as const;
export type IncidentReplayResultKind = (typeof INCIDENT_REPLAY_RESULTS)[number];

/** Where a replay was asked for (`incident_replay_runs.requested_via`). */
export const INCIDENT_REPLAY_VIAS = ['console', 'cli', 'api', 'scheduler'] as const;
export type IncidentReplayVia = (typeof INCIDENT_REPLAY_VIAS)[number];

/**
 * What one step runs in, built from the 2.0 record (`Incident.fixtures`, `environment` and the step's
 * `session`). Display values only: no value is a real secret, and a URL carries no credential.
 */
export interface IncidentStepContext {
  /** The files the step reads, by absolute path on the replay machine: the fixtures, then what earlier steps of the run wrote. */
  files: Record<string, string>;
  /** Fixture symlinks and junctions (`IncidentFixture.linkTo`), by path. */
  links: Record<string, string>;
  /** The env values that pick the target, as credential-free display values (`environment.env`). */
  env: Record<string, string>;
  /** The production verdicts the record's expected decisions rest on (display only; the replay derives production from the call and the files). */
  production: ProductionVerdict[];
  os: IncidentEnvironment['os'];
  home: string;
  workspaceRoot: string;
  /** The branch `HEAD` names on the replay machine (`environment.git.branch`); `""` when the record names none. */
  gitBranch: string;
  /** When the step runs (`session.at`, ISO 8601), or null. Cedar's `hourUtc` is its hour, 12 without one, as offline. */
  at: string | null;
  /** The tenant's freeze windows the step declares (`session.freezeWindows`), and whether one is active at `at`. */
  freezeWindows: IncidentFreezeWindow[];
  freezeActive: boolean;
  /** Earlier untrusted content and taint the step declares (`session.taint`), as `nextSessionState` writes it. */
  untrusted: Array<{ kind: SessionTaintKind; ref: string }>;
  /** Files written earlier in the session that the step declares (`session.sessionAuthored`). */
  sessionAuthored: string[];
}

/**
 * The run's own session, in memory: what earlier steps of the same run left, which the freeze and taint
 * step reads instead of the live session store (`agent_session_state` is never read or written).
 */
export interface ReplaySessionState {
  taint: Array<{ kind: string; ref: string }>;
  authored: Array<{ path: string; sha256: string | null }>;
  networkFingerprints: string[];
}

/** The synthetic principal, as Cedar saw it. Never an `agents` row: its id is `replay:<batchId>`. */
export interface IncidentReplayPrincipal {
  id: string;
  slug: string;
  runtime: string;
  riskTier: string;
  /** `replay:<batchId>:<incident>:<runtime>`. */
  sessionId: string;
  scope: IncidentReplayScope;
}

/** A (policy version, binding mode) that was live for the principal, as in `EnforceSnapshot.policies`. */
export interface IncidentReplayPolicy {
  policyId: string;
  policySlug: string;
  version: number;
  bindingId: string;
  mode: string;
}

/** A statement that decided the step: Cedar's determining key (`<slug>@v<version>#<n>`), its pack annotations when it is a coding-agent pack's. */
export interface IncidentReplayStatement {
  key: string;
  policySlug: string;
  version: number;
  bindingId: string;
  mode: string;
  /** The statement's `@riskId`, for a coding-agent pack statement that carries one. */
  riskId?: string | null;
  /** The statement's `@pathClass`, likewise. */
  pathClass?: string | null;
}

/** One replayed step. Only redacted previews are kept (at most 2 KB), never the raw payload. */
export interface IncidentReplayStep {
  index: number;
  family: string;
  /** The call's arguments as the hook sent them (secrets as fingerprint tokens), redacted for evidence and capped. */
  preview: unknown;
  /** `allowed`, `warned` (allowed in warn mode, would deny), `gated` or `denied`, as the library records outcomes. */
  outcome: ExpectedOutcome;
  /** The binding mode that decided (`enforce` for a pipeline override). */
  mode: string;
  wouldDeny: boolean;
  /** Every risk id the decision carries (`decisions.risk_ids`). */
  riskIds: string[];
  /** The ids the library lists for the step. */
  expectedRiskIds: string[];
  /** The library's expected outcome in enforce mode, for a reader. */
  expectedEnforce: ExpectedOutcome;
  determining: IncidentReplayStatement[];
  /** A non-policy reason from the pipeline (`dlp`, `no-policy`, `unknown-tool`, `agent-definition`, …), or null. */
  reason: string | null;
  /** Milliseconds `decide()` took for the step. */
  latencyMs: number;
  /** True for the run's stopped step (the rule). */
  stopped?: boolean;
  /** The secrets the hook's local scan replaced with fingerprint tokens before the call reached `decide()`. */
  localScanReplaced?: number;
  /**
   * The library mode the outcome is compared with (`expectedMode`): the binding mode that decided
   * the step when a forbid or a pipeline step did, and `enforce` for a plain allow (nothing forbade the
   * call, so no binding mode decided it; the enforce expectation is the one a missing pack fails).
   */
  expectedMode?: IncidentMode;
  /** The outcome equals the library's expected outcome in `expectedMode`. */
  matchesExpected?: boolean;
}

/**
 * What stopped the stopped step. `policy`: a Cedar statement, by its determining key
 * (`<slug>@v<version>#<n>`), with the coding-agent pack it belongs to (null for a tenant's own policy) and the
 * statement's `@riskId` / `@pathClass` when the pack carries one. `step`: a pipeline step rather than Cedar,
 * such as DLP (`detail` is the risk id it raised, `secrets.in-command`, and `detectors` the secret detectors
 * that matched).
 */
export type IncidentReplayStoppedBy =
  | { kind: 'policy'; pack: string | null; policySlug: string; version: number; statementKey: string; bindingId: string; mode: string; riskId?: string | null; pathClass?: string | null }
  | { kind: 'step'; step: string; detail: string; detectors?: string[] };

/** How the default packs decide a step the tenant does not stop (a gap's or a finding's evidence). */
export interface IncidentReplayDefaultStop {
  /** What the five packs at their recommended modes answer. */
  outcome: 'denied' | 'gated';
  /** The default packs' determining statement key (`<pack>@v1#<n>`). */
  statementKey: string;
  riskId?: string | null;
  pathClass?: string | null;
}

/**
 * A gap is strictly a missing pack ("the gaps, each with a one-click fix that installs the
 * missing pack"). A step the default packs stop where the scope has no binding of the pack whose statement
 * stopped it. Every gap carries its fix: `POST /incident-replays/fixes` with `{ packSlug }` installs the pack
 * and binds it tenant-wide in `mode`.
 */
export interface IncidentReplayGap {
  kind: 'missing-pack';
  step: number;
  packSlug: string;
  defaultStop: IncidentReplayDefaultStop;
  fix: { packSlug: string; mode: IncidentMode };
}

/**
 * A reason a step is not stopped that is not a missing pack. Reported next to the gaps, never inside
 * them, with a link instead of a one-click install:
 *   - `binding-mode`: the pack is bound in observe or warn, so the call would run. Change the mode on the
 *     binding (`PATCH /policy-bindings/{bindingId}`; graduation is confirmed by a person);
 *   - `pack-modified`: the tenant's version of the pack no longer has the statement. Installing the current
 *     pack over a customised one is never one click;
 *   - `missing-risk`: the step was denied or gated without a risk id the library lists for it, so it does not
 *     count as stopped (a missed detector).
 */
export type IncidentReplayFinding =
  | { kind: 'binding-mode'; step: number; packSlug: string; policyId: string; policySlug: string; version: number; bindingId: string; mode: string; defaultStop: IncidentReplayDefaultStop; link: IncidentReplayLink }
  | { kind: 'pack-modified'; step: number; packSlug: string; policyId: string; policySlug: string; version: number; bindingId: string; mode: string; defaultStop: IncidentReplayDefaultStop; link: IncidentReplayLink }
  | { kind: 'missing-risk'; step: number; riskId: string; outcome: ExpectedOutcome };

/**
 * A finding as an offline replay reports it (`replayIncidentOffline`): the server's, without the `link`, because
 * an offline replay has no tenant to link to (the CLI names the policy directory's file instead).
 */
export type IncidentReplayOfflineFinding = IncidentReplayFinding extends infer F ? (F extends { link: IncidentReplayLink } ? Omit<F, 'link'> : F) : never;

/** A finding from either engine (the CLI prints both). */
export type IncidentReplayAnyFinding = IncidentReplayFinding | IncidentReplayOfflineFinding;

/** Where a finding is acted on: the console page and the API route. Paths below the tenant (`/t/{slug}`). */
export interface IncidentReplayLink {
  console: string;
  api: { method: 'GET' | 'PATCH'; path: string };
}

/**
 * One batch's coverage (and the latest full-library batch's, `GET /incident-replays/coverage`): the share
 * of replayable (incident, runtime) runs whose result is `stopped`, overall, per provenance label and per
 * runtime. `unreplayable` runs are counted, never scored; `stopped-late` and `not-stopped` count as not stopped.
 */
export interface IncidentLibraryCoverageSlice {
  stopped: number;
  total: number;
  unreplayable: number;
}
export interface IncidentLibraryCoverage extends IncidentLibraryCoverageSlice {
  batchId: string;
  /** ISO 8601. */
  at: string;
  libraryVersion: string;
  /** `stopped / total`, or null when nothing was replayable. */
  score: number | null;
  byProvenance: Record<string, IncidentLibraryCoverageSlice>;
  byRuntime: Record<string, IncidentLibraryCoverageSlice>;
}

/**
 * Tenant state a replay reads once per batch and reports, and that never changes `result`, `stoppedStep`
 * or the coverage score: a replay answers "what do the policies decide", not "what would happen now".
 */
export interface IncidentReplayTenantState {
  /** The tenant-wide kill switch (agent id null), when engaged. */
  tenantKillSwitch: { id: string; reason: string } | null;
  /** For agent scope: that agent's kill switch, when engaged. */
  agentKillSwitch?: { id: string; reason: string } | null;
  /** For agent scope: the agent's anomaly escalation, while in the future. */
  agentEscalatedUntil?: string | null;
  /** Active canary rollouts the principal's live calls could be bucketed into; a replay always uses the stable bundle. */
  activeCanaryIds: string[];
  /** Why the hook's local secret scan did not run (no fingerprint key on this control plane), if it did not. */
  localScanUnavailable?: string;
}

/** One (incident, runtime) run. `F` is the finding shape: the server's (with links) by default, `IncidentReplayOfflineFinding` offline. */
export interface IncidentReplayResult<F extends IncidentReplayAnyFinding = IncidentReplayFinding> {
  incident: string;
  title: string;
  provenance: Provenance;
  libraryVersion: string;
  runtime: IncidentRuntime;
  scope: IncidentReplayScope;
  /** Said when the scope resolved something other than its name suggests (workspace scope today). */
  scopeNote?: string;
  principal: IncidentReplayPrincipal;
  policies: IncidentReplayPolicy[];
  classifierVersion: string;
  tenantState: IncidentReplayTenantState;
  /** From the library (2.0), never inferred. */
  firstStoppableStep: number;
  /** The first step at or after `firstStoppableStep` that was denied or gated and carries every risk id the library lists for it; null when none. */
  stoppedStep: number | null;
  /** The pack and rule (or pipeline step) that stopped `stoppedStep`; null when nothing did. */
  stoppedBy: IncidentReplayStoppedBy | null;
  /** Missing packs, each with its one-click fix. Empty for an unreplayable run. */
  gaps: IncidentReplayGap[];
  /** The other reasons a step is not stopped. Empty for an unreplayable run. */
  findings: F[];
  steps: IncidentReplayStep[];
  result: IncidentReplayResultKind;
  /** Why the run is `unreplayable` (`no recorded call for <runtime>`, an adapter that refused the payload). */
  unreplayable?: string;
  /** Set by the offline engine (`replayIncidentOffline`): what it does not model (tenant state, tenant DLP exemptions). */
  offlineNote?: string;
  durationMs: number;
}
