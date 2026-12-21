/**
 * `governagents replay` (`governagents replay <incident>` and
 * `governagents replay --all --fail-on-gap`; the incident gate in `actions/policy-check`).
 *
 * Three modes:
 *
 *   - **tenant** (the default): `POST /t/{slug}/api/v1/incident-replays` through the `ApiClient`, with
 *     `SWAYANTRA_URL`, `SWAYANTRA_TENANT` and `SWAYANTRA_API_TOKEN`. The server replays through `decide()` only, records the batch
 *     and answers with the coverage. A gap prints the console link and the `POST /incident-replays/fixes` call.
 *     When another replay of the tenant is running the server queues this one; the command says so on stderr, waits for its turn on `GET /incident-replays/executions/{id}` and then
 *     reads the recorded batch. `SWAYANTRA_REPLAY_WAIT_SECONDS` bounds the wait (unset or 0: no bound).
 *   - **`--offline`**: the default packs (the five coding-agent packs at their recommended modes) in process, with
 *     the offline engine (`@governagents/incidents/offline`, the public page's engine). A gap names the pack only.
 *   - **`--policies <dir>`**: offline against a policies-as-code directory (`loadPolicyDir`, compiled with `bundleOf`
 *     from `./check.ts`: what the tenant would run). A gap prints `governagents policy add <pack> <dir>`. With
 *     **`--baseline <dir>`** it also replays the baseline directory and exits 1 when an incident the baseline stops
 *     is stopped later, or not at all, under `--policies` (the Action's pull-request gate).
 *
 * The offline modes read no tenant state (kill switch, rate limit, budget, anomaly, canary) and fingerprint
 * secrets with the published replay key, and say so in their output.
 *
 * Exit codes: 0 clean; 1 a gap or a run not stopped at its mapped step (only with `--fail-on-gap`), or a
 * regression (with `--baseline`); 2 an error (bad usage, an unknown incident, a refused request).
 *
 * Loaded with `import()` from `bin/governagents.ts`'s `replay` entry, so Cedar, the incident library and the
 * connectors stay out of `governagents hook`'s import graph (`scripts/lint-hook-imports.mjs`). Not re-exported from
 * `./index.ts` for the same reason; tests import this file directly.
 */
import { existsSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { INCIDENT_LIBRARY_VERSION, INCIDENT_RUNTIMES, INCIDENTS, type IncidentLibraryCoverage, type IncidentReplayAnyFinding, type IncidentReplayResult as ServerReplayResult, type IncidentReplayScope, type IncidentRuntime } from '@governagents/incidents';

/** A run from either engine: the server's (findings with links) or the offline one's (no links). */
export type IncidentReplayResult = ServerReplayResult<IncidentReplayAnyFinding>;
import { incidentRuntimes, replayIncidentOfflineNode } from '@governagents/incidents/run';
import { CODING_AGENT_PACK_RECOMMENDED_MODES, isCodingAgentPackSlug } from '@governagents/policy';
import { ApiClient, ApiError } from './api';
import { bundleOf } from './check';
import { loadPolicyDir } from './policy-dir';

export type ReplayFormat = 'text' | 'github';

export interface ReplayOptions {
  incidents: 'all' | string[];
  mode: 'tenant' | 'offline' | 'policies';
  policies?: string;
  baseline?: string;
  runtimes?: IncidentRuntime[];
  scope?: IncidentReplayScope;
  failOnGap: boolean;
  json: boolean;
  format: ReplayFormat;
}

export interface ReplayIo {
  out: (text: string) => void;
  err: (text: string) => void;
  env: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  /** Tests: how a queued replay's wait between status checks is spent. */
  sleep?: (ms: number) => Promise<void>;
}

const defaultIo = (): ReplayIo => ({ out: (t) => console.log(t), err: (t) => console.error(t), env: process.env });

export const REPLAY_USAGE = [
  'replay <incident>... | --all [--runtime <r>]... [--fail-on-gap] [--json] [--format text|github]',
  '                                                  replay library incidents against the tenant (GOVERNAGENTS_URL, GOVERNAGENTS_TENANT, GOVERNAGENTS_API_TOKEN)',
  '        [--agent <id> | --workspace <id>]          ... in an agent\'s or a workspace\'s scope (tenant mode)',
  '        --offline                                  ... against the default packs, in process (no account)',
  '        --policies <dir> [--baseline <dir>]        ... against a policy directory; --baseline exits 1 when an incident the baseline stops is no longer stopped',
] as const;

class UsageError extends Error {}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Read the words after `replay`. Throws `UsageError`. */
export function parseReplayArgs(args: readonly string[]): ReplayOptions {
  const incidents: string[] = [];
  const runtimes: IncidentRuntime[] = [];
  let all = false;
  let offline = false;
  let policies: string | undefined;
  let baseline: string | undefined;
  let agent: string | undefined;
  let workspace: string | undefined;
  let failOnGap = false;
  let json = false;
  let format: ReplayFormat = 'text';
  const value = (i: number, flag: string): string => {
    const v = args[i + 1];
    if (v === undefined || v.startsWith('--')) throw new UsageError(`${flag} needs a value`);
    return v;
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    switch (a) {
      case '--all': all = true; break;
      case '--offline': offline = true; break;
      case '--fail-on-gap': failOnGap = true; break;
      case '--json': json = true; break;
      case '--policies': policies = value(i, a); i++; break;
      case '--baseline': baseline = value(i, a); i++; break;
      case '--agent': agent = value(i, a); i++; break;
      case '--workspace': workspace = value(i, a); i++; break;
      case '--runtime': {
        const r = value(i, a);
        i++;
        if (!(INCIDENT_RUNTIMES as readonly string[]).includes(r)) throw new UsageError(`unknown runtime ${r} (one of ${INCIDENT_RUNTIMES.join(', ')})`);
        if (!runtimes.includes(r as IncidentRuntime)) runtimes.push(r as IncidentRuntime);
        break;
      }
      case '--format': {
        const f = value(i, a);
        i++;
        if (f !== 'text' && f !== 'github') throw new UsageError(`--format is text or github (use --json for JSON), not ${f}`);
        format = f;
        break;
      }
      default:
        if (a.startsWith('--')) throw new UsageError(`unknown flag ${a}`);
        incidents.push(a);
    }
  }
  if (all && incidents.length) throw new UsageError('name incidents or --all, not both');
  if (!all && !incidents.length) throw new UsageError('name at least one incident, or --all');
  if (offline && policies !== undefined) throw new UsageError('--offline replays the default packs; --policies replays a directory: pick one');
  if (baseline !== undefined && policies === undefined) throw new UsageError('--baseline needs --policies <dir> (the directory the baseline is compared with)');
  if ((agent !== undefined || workspace !== undefined) && (offline || policies !== undefined)) throw new UsageError('--agent and --workspace are tenant-mode scopes; the offline modes have no tenant');
  if (agent !== undefined && workspace !== undefined) throw new UsageError('--agent or --workspace, not both');
  if (agent !== undefined && !UUID_RE.test(agent)) throw new UsageError('--agent takes the agent\'s id (a uuid)');
  if (workspace !== undefined && !UUID_RE.test(workspace)) throw new UsageError('--workspace takes the workspace\'s id (a uuid)');
  const scope: IncidentReplayScope | undefined = agent !== undefined ? { kind: 'agent', agentId: agent } : workspace !== undefined ? { kind: 'workspace', workspaceId: workspace } : undefined;
  return {
    incidents: all ? 'all' : incidents,
    mode: policies !== undefined ? 'policies' : offline ? 'offline' : 'tenant',
    ...(policies !== undefined ? { policies } : {}),
    ...(baseline !== undefined ? { baseline } : {}),
    ...(runtimes.length ? { runtimes } : {}),
    ...(scope ? { scope } : {}),
    failOnGap,
    json,
    format,
  };
}

// ---------------------------------------------------------------------------
// Offline
// ---------------------------------------------------------------------------

/** The coverage of a set of runs (`coverageOf` in `packages/tenant/src/incident-replays.ts`): stopped among replayable, overall, by provenance and by runtime. */
export function offlineCoverage(results: readonly IncidentReplayResult[]): Omit<IncidentLibraryCoverage, 'batchId' | 'at'> {
  const slice = () => ({ stopped: 0, total: 0, unreplayable: 0 });
  const all = slice();
  const byProvenance: Record<string, ReturnType<typeof slice>> = {};
  const byRuntime: Record<string, ReturnType<typeof slice>> = {};
  for (const r of results) {
    for (const s of [all, (byProvenance[r.provenance] ??= slice()), (byRuntime[r.runtime] ??= slice())]) {
      if (r.result === 'unreplayable') s.unreplayable += 1;
      else {
        s.total += 1;
        if (r.result === 'stopped') s.stopped += 1;
      }
    }
  }
  return { libraryVersion: INCIDENT_LIBRARY_VERSION, ...all, score: all.total ? all.stopped / all.total : null, byProvenance, byRuntime };
}

/** The incidents to replay, in library order. Throws `UsageError` for a slug the library does not hold. */
function selectIncidents(incidents: 'all' | readonly string[]) {
  if (incidents === 'all') return [...INCIDENTS];
  const unknown = incidents.filter((id) => !INCIDENTS.some((i) => i.id === id));
  if (unknown.length) throw new UsageError(`not in the incident library (version ${INCIDENT_LIBRARY_VERSION}): ${unknown.join(', ')}; the library lists ${INCIDENTS.map((i) => i.id).join(', ')}`);
  return INCIDENTS.filter((i) => incidents.includes(i.id));
}

/** Replay every (incident, runtime) offline against a directory's bundle, or the default packs when `dir` is null. */
export function replayOffline(incidents: 'all' | readonly string[], runtimes: readonly IncidentRuntime[] | undefined, dir: string | null): { results: IncidentReplayResult[]; warnings: string[] } {
  const selected = selectIncidents(incidents);
  const warnings: string[] = [];
  let bundle;
  if (dir !== null) {
    const loaded = loadPolicyDir(dir);
    warnings.push(...loaded.warnings);
    bundle = bundleOf(loaded);
    for (const r of bundle.rejected) warnings.push(`${r.policySlug}.cedar does not compile and is left out: ${r.errors.map((e) => e.message).join('; ')}`);
  }
  const results: IncidentReplayResult[] = [];
  for (const inc of selected) for (const rt of runtimes ?? incidentRuntimes(inc)) results.push(replayIncidentOfflineNode(inc, rt, bundle ? { bundle } : {}));
  return { results, warnings };
}

/** Whether `dir` is a directory (a baseline the base branch does not have yet is not, and stops nothing). */
function existingDir(dir: string): boolean {
  try {
    return existsSync(dir) && statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/** GitHub's workflow-command data escaping (`%`, CR, LF). */
export function escapeAnnotation(text: string): string {
  return text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

const RANK: Record<string, number> = { stopped: 2, 'stopped-late': 1, 'not-stopped': 0 };

/** A run whose result is worse under the head directory than under the baseline (unreplayable runs are never compared). */
export interface ReplayRegression {
  incident: string;
  runtime: string;
  provenance: string;
  baseline: IncidentReplayResult['result'];
  head: IncidentReplayResult['result'];
  baselineStoppedStep: number | null;
  firstStoppableStep: number;
}

export function regressionsOf(head: readonly IncidentReplayResult[], base: readonly IncidentReplayResult[]): ReplayRegression[] {
  const out: ReplayRegression[] = [];
  for (const h of head) {
    const b = base.find((x) => x.incident === h.incident && x.runtime === h.runtime);
    if (!b || b.result === 'unreplayable' || h.result === 'unreplayable') continue;
    if (RANK[h.result]! < RANK[b.result]!) out.push({ incident: h.incident, runtime: h.runtime, provenance: h.provenance, baseline: b.result, head: h.result, baselineStoppedStep: b.stoppedStep, firstStoppableStep: h.firstStoppableStep });
  }
  return out;
}

function stoppedByText(r: IncidentReplayResult): string {
  const s = r.stoppedBy;
  if (!s) return '';
  if (s.kind === 'step') return `${s.step}${s.detail && s.detail !== s.step ? `: ${s.detail}` : ''}${s.detectors?.length ? ` (${s.detectors.join(', ')})` : ''}`;
  return `${s.policySlug} ${s.statementKey}${s.riskId ? ` @riskId("${s.riskId}")` : s.pathClass ? ` @pathClass("${s.pathClass}")` : ''} in ${s.mode}`;
}

function resultText(r: IncidentReplayResult): string {
  const label = `${r.incident} [${r.provenance}] ${r.runtime}`;
  switch (r.result) {
    case 'stopped': return `✓ ${label}: stopped at step ${r.stoppedStep} (${stoppedByText(r)})`;
    case 'stopped-late': return `✗ ${label}: stopped late, at step ${r.stoppedStep} (mapped step ${r.firstStoppableStep}; ${stoppedByText(r)})`;
    case 'not-stopped': return `✗ ${label}: not stopped (mapped step ${r.firstStoppableStep})`;
    default: return `? ${label}: unreplayable (${r.unreplayable ?? 'no reason given'})`;
  }
}

/** How a gap's fix reads in each mode: the directory's `policy add`, the tenant's console and fixes call, or the pack only. */
function gapFixText(gap: IncidentReplayResult['gaps'][number], opts: ReplayOptions, tenant: { url: string; slug: string } | null): string {
  const what = `step ${gap.step} needs ${gap.packSlug} (${gap.fix.mode})`;
  if (opts.mode === 'policies') return `${what}: governagents policy add ${gap.packSlug} ${opts.policies}`;
  if (opts.mode === 'tenant' && tenant) return `${what}: install it from ${tenant.url}/t/${encodeURIComponent(tenant.slug)}/admin/incident-replays, or POST /t/${encodeURIComponent(tenant.slug)}/api/v1/incident-replays/fixes {"packSlug":"${gap.packSlug}"} (governance.write)`;
  return `${what}: the default packs stop it with ${gap.packSlug}`;
}

function findingText(f: IncidentReplayResult['findings'][number], opts: ReplayOptions, tenant: { url: string; slug: string } | null): string {
  // The server's findings carry a link to the binding or policy; an offline replay's do not.
  const link = 'link' in f ? f.link : undefined;
  if (f.kind === 'missing-risk') return `step ${f.step} was ${f.outcome} without the risk id ${f.riskId} the library lists, so it does not count as stopped`;
  const recommended = isCodingAgentPackSlug(f.packSlug) ? CODING_AGENT_PACK_RECOMMENDED_MODES[f.packSlug] : 'enforce';
  if (f.kind === 'binding-mode') {
    if (opts.mode === 'policies') return `step ${f.step}: ${f.packSlug} is bound in ${f.mode} in ${opts.policies}/bindings.json, so the call would run (its recommended mode is ${recommended})`;
    const where = tenant && link ? `: ${tenant.url}${link.console} (${link.api.method} ${link.api.path})` : '';
    return `step ${f.step}: ${f.packSlug} is bound in ${f.mode}, so the call would run; change the binding's mode (recommended ${recommended})${where}`;
  }
  if (opts.mode === 'policies') return `step ${f.step}: ${opts.policies}/${f.policySlug}.cedar no longer holds the default pack's statement ${f.defaultStop.statementKey} that stops this step`;
  const where = tenant && link ? `: ${tenant.url}${link.console}` : '';
  return `step ${f.step}: the tenant's ${f.policySlug} v${f.version} no longer holds the default pack's statement ${f.defaultStop.statementKey}${where}`;
}

function coverageText(c: Pick<IncidentLibraryCoverage, 'stopped' | 'total' | 'unreplayable' | 'libraryVersion'>): string {
  const pct = c.total ? ` (${Math.round((c.stopped / c.total) * 1000) / 10} %)` : '';
  return `Coverage: ${c.stopped} of ${c.total} replayable runs stopped at the mapped step${pct}; ${c.unreplayable} unreplayable; library v${c.libraryVersion}`;
}

interface Report {
  mode: ReplayOptions['mode'];
  failOnGap: boolean;
  results: IncidentReplayResult[];
  coverage: Omit<IncidentLibraryCoverage, 'batchId' | 'at'> & Partial<Pick<IncidentLibraryCoverage, 'batchId' | 'at'>>;
  warnings: string[];
  regressions?: ReplayRegression[];
  baseline?: { dir: string; coverage: Omit<IncidentLibraryCoverage, 'batchId' | 'at'> };
  note?: string;
  tenant?: { url: string; slug: string; batchId: string; quota?: unknown; tenantState?: unknown };
}

/** 0 clean; 1 with `--fail-on-gap` a gap or a run not stopped at its mapped step, or any regression against the baseline. */
export function exitCodeOf(report: Pick<Report, 'failOnGap' | 'results' | 'regressions'>): 0 | 1 {
  if (report.regressions?.length) return 1;
  if (report.failOnGap && report.results.some((r) => r.gaps.length > 0 || r.result === 'stopped-late' || r.result === 'not-stopped')) return 1;
  return 0;
}

function render(report: Report, opts: ReplayOptions, io: ReplayIo): void {
  const github = opts.format === 'github';
  const code = exitCodeOf(report);
  // GitHub workflow commands (`::error::`, `::warning::`), as `policy check --format github` prints them.
  const annotate = (level: 'error' | 'warning', msg: string) => io.out(`::${level}::${escapeAnnotation(msg)}`);
  const tenant = report.tenant ? { url: report.tenant.url, slug: report.tenant.slug } : null;
  const head = report.mode === 'tenant' ? `tenant ${report.tenant?.slug} (batch ${report.tenant?.batchId})` : report.mode === 'offline' ? 'offline, the default packs (the five coding-agent packs at their recommended modes)' : `offline, the policy directory ${opts.policies}`;
  io.out(`governagents replay: ${head}`);
  for (const w of report.warnings) (github ? annotate('warning', w) : io.out(`! ${w}`));
  // A regressed run's gaps and findings go into its one error below, not into annotations of their own.
  const regressed = new Set((report.regressions ?? []).map((g) => `${g.incident}\u0000${g.runtime}`));
  for (const r of report.results) {
    io.out(resultText(r));
    const failing = report.failOnGap && (r.gaps.length > 0 || r.result === 'stopped-late' || r.result === 'not-stopped');
    const annotated = github && !regressed.has(`${r.incident}\u0000${r.runtime}`);
    if (annotated && failing && !r.gaps.length) annotate('error', `incident ${r.incident} (${r.runtime}, ${r.provenance}) is ${r.result === 'stopped-late' ? `stopped late, at step ${r.stoppedStep} (mapped step ${r.firstStoppableStep})` : `not stopped (mapped step ${r.firstStoppableStep})`}`);
    for (const g of r.gaps) {
      const text = gapFixText(g, opts, tenant);
      if (annotated) annotate(failing ? 'error' : 'warning', `incident ${r.incident} (${r.runtime}): ${text}`);
      else io.out(`    gap: ${text}`);
    }
    for (const f of r.findings) {
      const text = findingText(f, opts, tenant);
      if (annotated) annotate('warning', `incident ${r.incident} (${r.runtime}): ${text}`);
      else io.out(`    finding: ${text}`);
    }
  }
  for (const g of report.regressions ?? []) {
    const r = report.results.find((x) => x.incident === g.incident && x.runtime === g.runtime);
    const why = r ? [...r.gaps.map((x) => gapFixText(x, opts, tenant)), ...r.findings.map((x) => findingText(x, opts, tenant))].slice(0, 2) : [];
    const msg = `incident ${g.incident} (${g.runtime}, ${g.provenance}) was ${g.baseline === 'stopped' ? `stopped at step ${g.baselineStoppedStep}` : `stopped late, at step ${g.baselineStoppedStep}`} by the baseline policies (${report.baseline?.dir}) and is ${g.head === 'not-stopped' ? 'no longer stopped' : 'now stopped later'} with this change (mapped step ${g.firstStoppableStep})${why.length ? `; ${why.join('; ')}` : ''}`;
    if (github) annotate('error', msg);
    else io.out(`✗ regression: ${msg}`);
  }
  io.out(coverageText(report.coverage));
  if (report.baseline) io.out(`Baseline ${report.baseline.dir}: ${coverageText(report.baseline.coverage).replace(/^Coverage: /, '')}`);
  if (report.note) io.out(`note: ${report.note}`);
  if (code === 1) io.out(report.regressions?.length ? `FAILED: ${report.regressions.length} incident run(s) the baseline stops are no longer stopped` : 'FAILED: a run has a gap or is not stopped at its mapped step (--fail-on-gap)');
}

// ---------------------------------------------------------------------------
// Tenant mode
// ---------------------------------------------------------------------------

interface BatchResponse {
  batchId: string;
  at: string;
  coverage: IncidentLibraryCoverage;
  results: IncidentReplayResult[];
  quota?: unknown;
  tenantState?: unknown;
  scopeNote?: string;
}

/** `POST /incident-replays`'s 202: queued behind a running replay. */
interface QueuedResponse {
  status: 'queued';
  batchId: string;
  position: number;
  waiting: number;
  retryAfterSeconds: number;
  queueWarning: { limit: number; waiting: number } | null;
  quota?: unknown;
}

interface ExecutionResponse {
  execution: { id: string; status: 'queued' | 'running' | 'completed' | 'failed' | 'interrupted'; failure: string | null; position: number | null };
}

interface BatchDetailResponse {
  batch: { batchId: string; createdAt: string; libraryVersion: string; coverage: Omit<IncidentLibraryCoverage, 'batchId' | 'at' | 'libraryVersion'> };
  runs: Array<Record<string, unknown>>;
}

/** A stored run (`incident_replay_runs`) as the report reads it. */
function resultFromRow(r: Record<string, unknown>): IncidentReplayResult {
  const slug = String(r.incidentSlug ?? '');
  const scope: IncidentReplayScope = r.scopeKind === 'agent' && typeof r.scopeAgentId === 'string' ? { kind: 'agent', agentId: r.scopeAgentId } : r.scopeKind === 'workspace' && typeof r.scopeWorkspaceId === 'string' ? { kind: 'workspace', workspaceId: r.scopeWorkspaceId } : { kind: 'default' };
  return {
    incident: slug,
    title: INCIDENTS.find((i) => i.id === slug)?.title ?? slug,
    provenance: r.incidentProvenance as IncidentReplayResult['provenance'],
    libraryVersion: String(r.libraryVersion ?? ''),
    runtime: r.runtime as IncidentRuntime,
    scope,
    principal: r.principal as IncidentReplayResult['principal'],
    policies: (r.policies ?? []) as IncidentReplayResult['policies'],
    classifierVersion: String(r.classifierVersion ?? ''),
    tenantState: (r.tenantState ?? {}) as IncidentReplayResult['tenantState'],
    firstStoppableStep: typeof r.firstStoppableStep === 'number' ? r.firstStoppableStep : 0,
    stoppedStep: typeof r.stoppedStep === 'number' ? r.stoppedStep : null,
    stoppedBy: (r.stoppedBy ?? null) as IncidentReplayResult['stoppedBy'],
    gaps: (r.gaps ?? []) as IncidentReplayResult['gaps'],
    findings: (r.findings ?? []) as IncidentReplayResult['findings'],
    steps: (r.steps ?? []) as IncidentReplayResult['steps'],
    result: r.result as IncidentReplayResult['result'],
    durationMs: typeof r.durationMs === 'number' ? r.durationMs : 0,
  };
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Wait for a queued replay's turn and read its recorded batch. */
async function awaitQueuedReplay(client: ApiClient, queued: QueuedResponse, io: ReplayIo): Promise<BatchResponse> {
  io.err(`governagents replay: another replay of this tenant is running, so this one is queued (number ${queued.position} in line). Waiting for its turn.${queued.queueWarning ? ` More than ${queued.queueWarning.limit} replays are waiting; the tenant's admins were warned.` : ''}`);
  const bound = Number(io.env.SWAYANTRA_REPLAY_WAIT_SECONDS ?? '0');
  const started = Date.now();
  const every = Math.max(1, queued.retryAfterSeconds || 5) * 1000;
  let last = 'queued';
  for (;;) {
    const { execution } = await client.get<ExecutionResponse>(`/incident-replays/executions/${queued.batchId}`);
    if (execution.status !== last) {
      last = execution.status;
      if (execution.status === 'running') io.err('governagents replay: the queued replay is running.');
    }
    if (execution.status === 'completed') break;
    if (execution.status === 'failed' || execution.status === 'interrupted') throw new Error(`the queued replay ${queued.batchId} ${execution.status}${execution.failure ? ` (${execution.failure})` : ''}`);
    if (bound > 0 && Date.now() - started > bound * 1000) throw new Error(`the queued replay ${queued.batchId} did not finish within SWAYANTRA_REPLAY_WAIT_SECONDS=${bound}; it stays queued on the server`);
    await (io.sleep ?? sleep)(every);
  }
  const detail = await client.get<BatchDetailResponse>(`/incident-replays/${queued.batchId}`);
  return {
    batchId: queued.batchId,
    at: detail.batch.createdAt,
    coverage: { ...detail.batch.coverage, batchId: queued.batchId, at: detail.batch.createdAt, libraryVersion: detail.batch.libraryVersion } as IncidentLibraryCoverage,
    results: detail.runs.map(resultFromRow),
    quota: queued.quota,
  };
}

/** A refused tenant request as one clear line (402 with the upgrade URL, 403 for a CLI login token), or null. */
export function describeReplayRefusal(err: unknown, token: string): string | null {
  if (!(err instanceof ApiError)) return null;
  const body = (err.body && typeof err.body === 'object' ? err.body : {}) as { code?: string; detail?: string; upgradeUrl?: string; feature?: string };
  if (err.status === 402) {
    // plan-limit-reached comes only from servers before 20 November 2026; newer ones run over quota with a warning.
    const why = body.code === 'plan-limit-reached' ? 'the plan is over its governed-action quota for this month, so tenant-run replays are paused' : `incident replays (${body.feature ?? 'incident_replays.tenant'}) are not in this tenant's plan`;
    return `governagents replay: ${why}${body.upgradeUrl ? `. Upgrade: ${body.upgradeUrl}` : ''}. The offline modes need no plan: governagents replay --all --offline, or --policies <dir>`;
  }
  if (err.status === 403) {
    if (token.startsWith('swyc_')) return 'governagents replay: a CLI login token cannot run replays; set SWAYANTRA_API_TOKEN to a tenant API token with the policies.read scope';
    return `governagents replay: refused (403${body.detail ? `: ${body.detail}` : ''}); the API token needs the policies.read scope and a role with governance read`;
  }
  if (err.status === 401) return 'governagents replay: the API token was not accepted (401); check SWAYANTRA_API_TOKEN and SWAYANTRA_TENANT';
  if (err.status === 404 || err.status === 422) return `governagents replay: ${body.detail ?? err.message}`;
  return null;
}

async function tenantReplay(opts: ReplayOptions, io: ReplayIo): Promise<Report> {
  const url = io.env.SWAYANTRA_URL ?? '';
  const slug = io.env.SWAYANTRA_TENANT ?? '';
  const token = io.env.SWAYANTRA_API_TOKEN ?? '';
  if (!url || !slug || !token) throw new UsageError('tenant mode needs GOVERNAGENTS_URL, GOVERNAGENTS_TENANT and GOVERNAGENTS_API_TOKEN (an API token with policies.read); or replay offline with --offline or --policies <dir>');
  const client = new ApiClient({ url, tenant: slug, token, ...(io.fetchImpl ? { fetchImpl: io.fetchImpl } : {}) });
  const body = { incidents: opts.incidents, ...(opts.runtimes ? { runtimes: opts.runtimes } : {}), ...(opts.scope ? { scope: opts.scope } : {}), via: 'cli' as const };
  const answer = await client.post<BatchResponse | QueuedResponse>('/incident-replays', body);
  const batch = 'status' in answer && answer.status === 'queued' ? await awaitQueuedReplay(client, answer, io) : (answer as BatchResponse);
  return {
    mode: 'tenant',
    failOnGap: opts.failOnGap,
    results: batch.results,
    coverage: batch.coverage,
    warnings: [...(batch.scopeNote ? [batch.scopeNote] : []), ...((batch.quota as { state?: string } | null | undefined)?.state === 'exceeded' ? ['the tenant is over its monthly governed-action quota; the replay ran anyway (it counts no action) and the tenant\'s admins were warned'] : [])],
    tenant: { url: url.replace(/\/+$/, ''), slug, batchId: batch.batchId, quota: batch.quota, tenantState: batch.tenantState },
  };
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

/** `governagents replay …`: the exit code (0, 1 or 2). */
export async function replayMain(args: readonly string[], io: ReplayIo = defaultIo()): Promise<number> {
  let opts: ReplayOptions;
  try {
    opts = parseReplayArgs(args);
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    io.err(`governagents replay: ${err.message}\n\nusage:\n${REPLAY_USAGE.map((l) => `  governagents ${l}`).join('\n')}`);
    return 2;
  }
  let report: Report;
  try {
    if (opts.mode === 'tenant') report = await tenantReplay(opts, io);
    else {
      const head = replayOffline(opts.incidents, opts.runtimes, opts.mode === 'policies' ? opts.policies! : null);
      report = { mode: opts.mode, failOnGap: opts.failOnGap, results: head.results, coverage: offlineCoverage(head.results), warnings: head.warnings, note: head.results[0]?.offlineNote };
      if (opts.baseline !== undefined) {
        // A baseline the base branch does not have yet (the directory is new) stops nothing.
        const base = existingDir(opts.baseline) ? replayOffline(opts.incidents, opts.runtimes, opts.baseline) : { results: [] as IncidentReplayResult[], warnings: [`the baseline directory ${opts.baseline} does not exist (new on this branch), so nothing can regress`] };
        report.regressions = regressionsOf(head.results, base.results);
        report.baseline = { dir: path.normalize(opts.baseline), coverage: offlineCoverage(base.results) };
        report.warnings.push(...base.warnings.map((w) => `baseline: ${w}`));
      }
    }
  } catch (err) {
    if (err instanceof UsageError) { io.err(`governagents replay: ${err.message}`); return 2; }
    const refusal = describeReplayRefusal(err, io.env.SWAYANTRA_API_TOKEN ?? '');
    if (refusal) { io.err(refusal); return 2; }
    io.err(`governagents replay: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const code = exitCodeOf(report);
  if (opts.json) io.out(JSON.stringify({ ...report, exitCode: code }, null, 2));
  else render(report, opts, io);
  return code;
}
