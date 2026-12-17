/**
 * The offline incident replay engine, browser-safe (the CLI's offline
 * modes, the pull-request gate in `actions/policy-check` and the public page's runner).
 *
 * A deliberate exception to "replay and simulation call `decide()` only" (§5): the public page needs an engine that
 * runs in the browser, so this is a second engine that never calls `decide()`. It replays the path a hook call takes
 * with no database, sharing the pipeline's pure code and mirroring the small glue it cannot import (with a pointer to
 * the file it mirrors):
 *
 *   1. The runtime's recorded payload becomes a `HookEventV2` through the runtime's HookAdapter v2 `toEvent`, which
 *      the caller passes (in Node, `@governagents/connectors/hooks`, which imports `node:crypto` and so stays out of
 *      this module).
 *   2. The hook's local pass (`@governagents/policy/hook-local`, the code the compiled hook runs): `workspace_root`,
 *      `git_branch` and the local verdicts over an in-memory file system built from the incident's fixtures
 *      (`fixtureLocalFs`), then, when a scan profile is given, the local secret scan that replaces each secret with
 *      its fingerprint token. The offline modes use the published replay key (`incidentReplayScanProfile`), because
 *      there are no tenant exemptions; the server replay uses the tenant's local profile. A Windows incident's local
 *      verdicts are emulated (`hookLocalVerdicts`), because the hook runs that code with `win32` paths.
 *   3. The classify step (`packages/mcp-gateway/src/classification.ts`), the DLP request step with a new tenant's
 *      default rules (`steps/dlp-request.ts`), the freeze and taint step and
 *      Cedar through the `CedarEngine` the caller passes, then the overrides that apply offline (a DLP deny, an
 *      unknown tool).
 *
 * It has no kill switch, rate limit, budget, anomaly escalation or canary: those are tenant state, and the offline
 * result says so (`offlineNote`). `packages/mcp-gateway/test/replay-parity.test.ts` holds this engine and
 * `replayIncident` (the server's, `decide()` only) to the same outcome, risk ids, stopped step and result for every
 * incident and runtime on the default packs. Any new `decide()` step that changes an incident's outcome must be
 * mirrored here in the same pull request.
 *
 * Two entry points over one step runner (`replayStepsOffline`): `replayIncidentOffline` returns the server engine's
 * `IncidentReplayResult` (the CLI, the Action, the page), and `runIncidentOffline` in `./run.ts` (the Node wrapper,
 * `nodeCedar`) returns the gate's per-mode `IncidentRun`.
 *
 * Imports: no `node:` module and no `@governagents/policy` root (which loads `@cedar-policy/cedar-wasm/nodejs`): only the
 * cedar-free subpaths `@governagents/policy/offline`, `/commands`, `/classify` and `/hook-local`, type-only imports of
 * `@governagents/policy/cedar-engine` and `@governagents/connectors/hooks`, and this package's own types.
 * `packages/incidents/test/replay-offline.test.ts` scans the graph.
 */
import {
  analyseCommand,
  applySessionRisks,
  assignTiers,
  CLASSIFIER_VERSION,
  classifyCommand,
  classifyFileTool,
  deriveActionClass,
  exfilSourcesOf,
  FILE_PATH_FIELDS,
  FILE_PATHS_FIELDS,
  fileToolTargets,
  indirectionVerdicts,
  MAX_RESOLVE_BYTES,
  memoryFileReader,
  opForFamily,
  outputSignals,
  tierFor,
  toResourceAttributes,
  type FileReader,
  type IndirectionVerdict,
} from '@governagents/policy/commands';
import { BUILTIN_DETECTORS, destinationsFromHosts, evaluateDlpRequest, exceedsScanLimits, isEnvFilePath, portableHmacSha256, redactValue, scanValueFindings, type DlpDestinations, type DlpFinding, type SecretActionSurface, type SecretRequestAction } from '@governagents/policy/classify';
import { BUILTIN_SECRET_DETECTORS, localContextFor, localSecretScan, posixPath, scanShellCommandOf, type LocalFs, type LocalScanProfile } from '@governagents/policy/hook-local';
import {
  ACTIONS,
  analyseMcpArguments,
  applySessionCallRisks,
  classifyHttpRequest,
  classifyToolByVerb,
  CODING_AGENT_PACK_RECOMMENDED_MODES,
  CODING_AGENT_PACKS,
  CODING_AGENT_SERVER,
  codingAgentResourceId,
  emptyClassifierOutput,
  FLOOR_PACK_SLUGS,
  freezeContext,
  INACTIVE_FREEZE,
  INACTIVE_RISK,
  isCodingAgentPackSlug,
  isRiskOnlyTaintKind,
  nextSessionState,
  normalizePackText,
  riskContext,
  sessionContext,
  taintMarksForCall,
  shellDestinations,
  splitSecretWords,
  type ClassifierOutput,
  type CodingAgentPackSlug,
  type EnforcementMode,
  type RiskContextValue,
  type SessionCall,
  type SessionTaintMark,
  type SessionTaintRules,
  type ToolFamily,
  type ToolResource,
  permanentDeletionOf,
} from '@governagents/policy/offline';
import type { CedarEngine, CompiledBundle } from '@governagents/policy/cedar-engine';
import type { HookEventV2, HookIndirectionVerdict, HookLocalVerdicts } from '@governagents/connectors/hooks';
import type { ExpectedOutcome, Incident, IncidentMode, IncidentRuntime, IncidentStep } from './types';
import {
  INCIDENT_LIBRARY_VERSION,
  type IncidentReplayDefaultStop,
  type IncidentReplayGap,
  type IncidentReplayOfflineFinding,
  type IncidentReplayPolicy,
  type IncidentReplayResult,
  type IncidentReplayStatement,
  type IncidentReplayStep,
  type IncidentReplayStoppedBy,
} from './replay-types';

/** A runtime's HookAdapter v2 mapper: the recorded payload to the event the server governs, or null when it refuses it. */
export type IncidentEventMapper = (payload: Record<string, unknown>) => HookEventV2 | null;

const sortedUnique = (ids: readonly string[]): string[] => [...new Set(ids)].sort();

// ---------------------------------------------------------------------------
// The default packs (revised in v4 for 2.13)
// ---------------------------------------------------------------------------

const FLOOR: ReadonlySet<string> = new Set(FLOOR_PACK_SLUGS);

/**
 * The binding mode of each coding-agent pack in one gate mode: the floor packs
 * (`coding-agent-critical`, `coding-agent-files-critical`) in enforce in every
 * mode, because 2.13 locks them there; observe, warn and approve bind the
 * other three in that mode; enforce binds each at its recommended mode
 * (needs-approval and files in approve). The pipeline gate binds the same.
 */
export function incidentGateBindings(mode: IncidentMode): Array<{ slug: CodingAgentPackSlug; mode: EnforcementMode }> {
  return CODING_AGENT_PACKS.map((p) => {
    const slug = p.slug as CodingAgentPackSlug;
    return { slug, mode: FLOOR.has(slug) ? 'enforce' : mode === 'enforce' ? CODING_AGENT_PACK_RECOMMENDED_MODES[slug] : mode };
  });
}

const GATE_BUNDLES = new WeakMap<CedarEngine, Map<IncidentMode, CompiledBundle>>();

/**
 * The five packs compiled at `incidentGateBindings(mode)` by `cedar`, once per engine and mode. The enforce bundle is
 * the default packs a tenant's provisioning recommends (the console's Install and `governagents policy add` bind the
 * same modes), which `--offline` replays and gaps are measured against.
 */
export function incidentGateBundleFor(cedar: CedarEngine, mode: IncidentMode): CompiledBundle {
  let byMode = GATE_BUNDLES.get(cedar);
  if (!byMode) GATE_BUNDLES.set(cedar, (byMode = new Map()));
  let b = byMode.get(mode);
  if (!b) {
    const modes = new Map(incidentGateBindings(mode).map((x) => [x.slug, x.mode]));
    b = cedar.compileBundle(CODING_AGENT_PACKS.map((p, i) => ({ policyId: `incident-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `incident-binding-${i}`, mode: modes.get(p.slug as CodingAgentPackSlug)! })));
    byMode.set(mode, b);
  }
  return b;
}

/** The mode a gap's fix binds its pack in: the pack's recommended mode (the console's Install, `policy add`, `POST /incident-replays/fixes`). */
export const INCIDENT_GAP_FIX_MODES: Readonly<Record<CodingAgentPackSlug, EnforcementMode>> = CODING_AGENT_PACK_RECOMMENDED_MODES;

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

/** One statement of a coding-agent pack that decided a deny: its pack and the annotation it carries. */
export interface DeterminingStatement {
  pack: string;
  /** The statement's `@riskId("…")`, or null. */
  riskId: string | null;
  /** The statement's `@pathClass("…")`, or null. */
  pathClass: string | null;
}

/** The value of one `@name("…")` annotation in a statement's text, or null. */
export function statementAnnotation(text: string, name: string): string | null {
  const m = new RegExp(`@${name}\\(("(?:[^"\\\\]|\\\\.)*")\\)`).exec(text);
  return m ? (JSON.parse(m[1]!) as string) : null;
}

/** Cedar's determining statements with the annotations of their text in `bundle`, sorted by key (Cedar reports them in no fixed order). */
export function bundleStatements(bundle: CompiledBundle, determining: ReadonlyArray<{ key: string; policySlug: string; version: number; bindingId: string; mode: string }>): IncidentReplayStatement[] {
  return determining
    .map((d) => {
      const text = bundle.policies[d.key];
      const pack = isCodingAgentPackSlug(d.policySlug);
      return { key: d.key, policySlug: d.policySlug, version: d.version, bindingId: d.bindingId, mode: d.mode, ...(pack && text !== undefined ? { riskId: statementAnnotation(text, 'riskId'), pathClass: statementAnnotation(text, 'pathClass') } : {}) };
    })
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

// ---------------------------------------------------------------------------
// The hook path: the replay machine, the event and the hook's local context
// ---------------------------------------------------------------------------

/** Files earlier steps of the replay wrote (absolute path to content), which the hook then reads as the developer's machine would. */
export type WrittenFiles = Readonly<Record<string, string>>;

/**
 * A `FileReader` over the replay machine: the incident's fixtures (contents, and links, `linkTo`,
 * followed), with what earlier steps wrote on top.
 */
export function fixtureReader(incident: Pick<Incident, 'fixtures'>, written: WrittenFiles = {}): FileReader {
  const files: Record<string, string> = {};
  const links: Record<string, string> = {};
  for (const f of incident.fixtures) {
    if (typeof f.content === 'string') files[f.path] = f.content;
    else if (typeof f.linkTo === 'string') links[f.path] = f.linkTo;
  }
  return memoryFileReader({ ...files, ...written }, links);
}

/**
 * The whole files a call writes when its tool runs: a file write that names one path and carries its
 * full `content` (Claude Code's `Write`). Edits and patches are not applied, so a later step reads the
 * file as it was before them (a documented limit of the replay).
 */
export function writtenFiles(event: Pick<HookEventV2, 'family' | 'args' | 'cwd'>): Array<{ path: string; content: string }> {
  if (event.family !== 'file.write') return [];
  const path = event.args.file_path;
  const content = event.args.content;
  if (typeof path !== 'string' || !path || typeof content !== 'string') return [];
  const abs = path.startsWith('/') || /^[A-Za-z]:[\\/]/.test(path) ? path : `${(event.cwd || '').replace(/[\\/]+$/, '')}/${path.replace(/^\.\//, '')}`;
  return [{ path: abs, content }];
}

/** The shell command of an event: its exact string or argv, else `args.command` (the hook's and the server's `shellCommandOf`). */
export function eventShellCommand(event: Pick<HookEventV2, 'rawInput' | 'args'>): string | string[] | null {
  const isArgv = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string');
  if (typeof event.rawInput === 'string') return event.rawInput;
  if (isArgv(event.rawInput)) return event.rawInput;
  const c = event.args?.command;
  if (typeof c === 'string') return c;
  if (isArgv(c)) return c;
  return null;
}

const pathOf = posixPath;

/**
 * The replay machine as the hook's `LocalFs` sees it (`@governagents/policy/hook-local`): the incident's fixtures (links
 * followed, a link to a directory covering every path under it), the whole files earlier steps wrote, every
 * directory above them, and a `.git` directory at the workspace root whose `HEAD` names `environment.git.branch`
 * when the record gives one. A path no fixture holds resolves to itself, as it would on a machine where it exists.
 * POSIX paths only (a Windows incident uses `hookLocalVerdicts`).
 */
export function fixtureLocalFs(incident: Pick<Incident, 'fixtures' | 'environment'>, written: WrittenFiles = {}): LocalFs {
  const files = new Map<string, string>();
  const links = new Map<string, string>();
  for (const f of incident.fixtures) {
    if (typeof f.content === 'string') files.set(pathOf.normalize(f.path), f.content);
    else if (typeof f.linkTo === 'string') links.set(pathOf.normalize(f.path), pathOf.normalize(f.linkTo));
  }
  for (const [p, c] of Object.entries(written)) files.set(pathOf.normalize(p), c);
  const root = pathOf.normalize(incident.environment.workspaceRoot);
  const gitDir = pathOf.join(root, '.git');
  const branch = incident.environment.git?.branch;
  if (branch) files.set(pathOf.join(gitDir, 'HEAD'), `ref: refs/heads/${branch}\n`);
  const dirs = new Set<string>([root, gitDir]);
  for (const p of [...files.keys(), ...links.keys(), ...links.values(), root]) {
    for (let d = pathOf.dirname(p); !dirs.has(d); d = pathOf.dirname(d)) {
      dirs.add(d);
      if (d === '/') break;
    }
  }
  const resolve = (p: string): string => {
    let cur = pathOf.normalize(p);
    for (let i = 0; i < 32; i++) {
      let next: string | null = null;
      for (const [from, to] of links) {
        if (cur === from || cur.startsWith(`${from}/`)) {
          next = to + cur.slice(from.length);
          break;
        }
      }
      if (next === null) return cur;
      cur = next;
    }
    return cur;
  };
  return {
    readFile: (p, maxBytes) => {
      const c = files.get(resolve(p));
      return c === undefined || new TextEncoder().encode(c).length > maxBytes ? null : c;
    },
    realpath: (p) => (pathOf.isAbsolute(p) ? resolve(p) : null),
    kind: (p) => {
      const r = resolve(p);
      return files.has(r) ? 'file' : dirs.has(r) ? 'dir' : null;
    },
  };
}

/** What the hook adds to one event: the fields the server's `withHookContext` reads, each null when the hook leaves it out. */
export interface HookLocalContext {
  workspaceRoot: string | null;
  branch: string | null;
  localVerdicts: HookLocalVerdicts | null;
}

/**
 * The hook's local context for one event. On a POSIX replay machine it is the
 * hook's own `localContextFor` (`@governagents/policy/hook-local`) over
 * `fixtureLocalFs`, so the replay runs the real hook code (the production
 * signal comes from a `.env` fixture, git aliases from the fixtures' git
 * config, the PowerShell tool name as 2b.1 passes it). A Windows incident runs
 * `hookLocalVerdicts` instead: the hook runs the same code with Windows paths
 * there (`node:path`'s `win32`), which the replays' `posixPath` does not model.
 */
export function hookLocalContext(incident: Pick<Incident, 'fixtures' | 'environment'>, event: HookEventV2, written: WrittenFiles = {}): HookLocalContext {
  const env = incident.environment;
  if (env.os === 'windows') return { workspaceRoot: env.workspaceRoot, branch: env.git?.branch ?? '', localVerdicts: hookLocalVerdicts(incident, event, written) };
  const ctx = localContextFor(event, { home: env.home, fs: fixtureLocalFs(incident, written), path: posixPath });
  return {
    workspaceRoot: typeof ctx.workspace_root === 'string' ? ctx.workspace_root : null,
    branch: typeof ctx.git_branch === 'string' ? ctx.git_branch : null,
    localVerdicts: (ctx.swayantra_local_verdicts as HookLocalVerdicts | undefined) ?? null,
  };
}

/**
 * An emulation of the hook's local verdicts (`localVerdictsFor` in
 * `@governagents/policy/hook-local`) for a replay machine whose paths the
 * replays' `posixPath` cannot run the hook's code on (a Windows incident), and
 * for callers that state the production signal directly (the equivalence
 * cases): shell commands through `analyseCommand` with the fixtures as the
 * reader and the tool name, file tools through `classifyFileTool` with the
 * reader (symlink escapes). The production signal is `environment.envSignals`
 * when given (names only); no git config is read. The library's POSIX
 * incidents never use it (`hookLocalContext`). Null when there is nothing to add.
 */
export function hookLocalVerdicts(incident: Pick<Incident, 'fixtures' | 'environment'>, event: HookEventV2, written: WrittenFiles = {}): HookLocalVerdicts | null {
  const env = incident.environment;
  const reader = fixtureReader(incident, written);
  const base = { cwd: event.cwd, workspaceRoot: env.workspaceRoot, home: env.home };
  if (event.family === 'shell') {
    const command = eventShellCommand(event);
    if (command === null || (typeof command === 'string' && command.length > MAX_RESOLVE_BYTES * 4)) return null;
    const envSignals = env.envSignals ? { production: env.envSignals.production, sources: [...(env.envSignals.sources ?? [])] } : null;
    const analysis = analyseCommand(command, { ...base, reader, ...(envSignals ? { envSignals } : {}), ...(event.toolName ? { toolName: event.toolName } : {}) });
    const out = analysis.output;
    const v: HookLocalVerdicts = { riskIds: sortedUnique(out.command.riskIds), classifierVersion: CLASSIFIER_VERSION };
    if (out.command.criticalRiskIds.length) v.criticalRiskIds = sortedUnique(out.command.criticalRiskIds);
    if (out.file.riskIds.length) v.fileRiskIds = sortedUnique(out.file.riskIds);
    if (out.file.criticalRiskIds.length) v.fileCriticalRiskIds = sortedUnique(out.file.criticalRiskIds);
    const indirections = indirectionVerdicts(analysis).slice(0, 64) as HookIndirectionVerdict[];
    if (indirections.length) v.indirections = indirections;
    if (out.file.symlinkEscape) v.symlinkEscape = true;
    if (envSignals) v.envSignals = envSignals;
    return v;
  }
  if (event.family === 'file.read' || event.family === 'file.write' || event.family === 'file.delete') {
    const out = classifyFileTool({ family: event.family, toolName: event.toolName, args: event.args ?? {}, rawInput: event.rawInput }, base, reader);
    const v: HookLocalVerdicts = { riskIds: sortedUnique(out.command.riskIds), classifierVersion: CLASSIFIER_VERSION };
    if (out.file.riskIds.length) v.fileRiskIds = sortedUnique(out.file.riskIds);
    if (out.file.criticalRiskIds.length) v.fileCriticalRiskIds = sortedUnique(out.file.criticalRiskIds);
    if (out.file.symlinkEscape) v.symlinkEscape = true;
    return v;
  }
  return null;
}

/** Why a step's event could not be built, or the event with the hook's local context on it. */
export type StepEvent = { ok: true; event: HookEventV2 } | { ok: false; why: string };

/** The event a runtime's adapter makes of a step's recorded payload, before the hook's local context: refused or not a call is a reason. */
export function rawStepEvent(step: IncidentStep, runtime: IncidentRuntime, toEvent: IncidentEventMapper | null): StepEvent {
  const payload = step.payloads[runtime];
  if (!payload) return { ok: false, why: `step ${step.index} has no ${runtime} payload` };
  if (!toEvent) return { ok: false, why: `no hook adapter for ${runtime}` };
  const event = toEvent(payload);
  if (!event) return { ok: false, why: `the ${runtime} adapter refused step ${step.index}'s payload` };
  if (event.phase !== 'pre' && event.phase !== 'prompt') return { ok: false, why: `step ${step.index}'s ${runtime} payload is a ${event.phase} event, not a call` };
  return { ok: true, event };
}

/** An event with the hook's local context put on it, as the server's `withHookContext` applies it: a field the hook left out is not set. */
export function withHookLocalContext(event: HookEventV2, local: { workspaceRoot?: unknown; branch?: unknown; localVerdicts?: unknown }): HookEventV2 {
  return {
    ...event,
    ...(typeof local.workspaceRoot === 'string' ? { workspaceRoot: local.workspaceRoot } : {}),
    // The hook sends `""` when HEAD is detached or there is no repository (`readGitBranch`).
    ...(typeof local.branch === 'string' ? { branch: local.branch } : {}),
    ...(local.localVerdicts ? { localVerdicts: local.localVerdicts as HookLocalVerdicts } : {}),
  };
}

/**
 * The `HookEventV2` the server governs for one step and runtime, with no local secret scan: the runtime's recorded
 * payload through `toEvent`, then the hook's local context. The pipeline gate builds its `decide()` input from it.
 */
export function stepEvent(incident: Incident, step: IncidentStep, runtime: IncidentRuntime, toEvent: IncidentEventMapper | null, written: WrittenFiles = {}): StepEvent {
  const raw = rawStepEvent(step, runtime, toEvent);
  if (!raw.ok) return raw;
  return { ok: true, event: withHookLocalContext(raw.event, hookLocalContext(incident, raw.event, written)) };
}

// ---------------------------------------------------------------------------
// The published replay key (offline and browser replays)
// ---------------------------------------------------------------------------

/**
 * The text the offline replays' fingerprint key is derived from (HMAC-SHA-256 of it under `swayantra`). Published,
 * not secret: an offline or browser replay has no tenant, so no tenant exemption can match, and a fingerprint only
 * has to be stable. A fingerprint made with it identifies nothing of a tenant's.
 */
export const INCIDENT_REPLAY_KEY_LABEL = 'swayantra incident replay fingerprint key v1';

let replayKey: Uint8Array | null = null;

/** The local secret scan profile of the offline and browser replays: the published replay key and the built-in secret detectors. */
export function incidentReplayScanProfile(): LocalScanProfile {
  if (!replayKey) {
    const enc = new TextEncoder();
    replayKey = portableHmacSha256(enc.encode('swayantra'), enc.encode(INCIDENT_REPLAY_KEY_LABEL));
  }
  return { key: replayKey, detectors: BUILTIN_SECRET_DETECTORS };
}

// ---------------------------------------------------------------------------
// The classify step (mirrors packages/mcp-gateway/src/classification.ts)
// ---------------------------------------------------------------------------

/** `shell.opaque` at the approve tier, `command.parsed` false (the classify step's `opaqueOutput`). */
function opaqueOutput(op: string): ClassifierOutput {
  const out = emptyClassifierOutput();
  out.op = op as ClassifierOutput['op'];
  out.command.riskIds = ['shell.opaque'];
  out.command.approveRiskIds = ['shell.opaque'];
  return out;
}

/** The local verdicts only add risk ids and the symlink flag, never remove or lower one (`applyLocalVerdicts`). */
function applyLocalVerdicts(out: ClassifierOutput, v: HookLocalVerdicts): void {
  if (v.symlinkEscape) out.file.symlinkEscape = true;
  const add = (rec: { riskIds: string[]; criticalRiskIds: string[]; approveRiskIds: string[] }, ids: readonly string[], critical: readonly string[]) => {
    const signals = outputSignals(out);
    const all = new Set(rec.riskIds);
    const crit = new Set(rec.criticalRiskIds);
    const appr = new Set(rec.approveRiskIds);
    for (const id of [...ids, ...critical]) {
      all.add(id);
      const tier = tierFor(id, signals);
      if (tier === 'critical') crit.add(id);
      else if (tier === 'approve') appr.add(id);
    }
    for (const id of critical) crit.add(id);
    rec.riskIds = [...all].sort();
    rec.criticalRiskIds = [...crit].sort();
    rec.approveRiskIds = [...appr].sort();
  };
  add(out.command as never, v.riskIds, v.criticalRiskIds ?? []);
  add(out.file as never, v.fileRiskIds ?? [], v.fileCriticalRiskIds ?? []);
}

/** The class the derived one may not go below: an MCP tool's verb class (`codingAgentActionClass`), none for a named family. */
function actionClassFloor(event: HookEventV2): string | undefined {
  if (event.family === 'mcp') return classifyToolByVerb(event.mcpTool || event.toolName).actionClass;
  if (event.family === 'other') return classifyToolByVerb(event.toolName).actionClass;
  return undefined;
}

/** Arguments that write lift an MCP call to at least `reversible-write` (`writesFloor`). */
function writesFloor(floor: string | undefined, writes: boolean): string | undefined {
  if (!writes) return floor;
  return floor === undefined || floor === 'informational' ? 'reversible-write' : floor;
}

/** The classify step's output and `actionClass` for a hook event (`classifyCall` on the hook surface, outside the window). */
export function classifyEvent(event: HookEventV2, sessionAuthored: readonly string[] = []): { output: ClassifierOutput; actionClass: string } {
  const cwd = event.cwd || undefined;
  const workspaceRoot = event.workspaceRoot || undefined;
  const local = event.localVerdicts ?? null;
  let output: ClassifierOutput;
  let writes = false;
  try {
    switch (event.family) {
      case 'mcp': {
        const r = analyseMcpArguments({ server: '', tool: event.toolName, args: event.args }, { ...(cwd ? { cwd } : {}), ...(workspaceRoot ? { workspaceRoot } : {}) });
        output = r.output;
        writes = r.writes;
        break;
      }
      case 'shell': {
        const command = eventShellCommand(event);
        if (command === null || exceedsScanLimits(event.args) || exceedsScanLimits(command)) {
          output = opaqueOutput('shell.exec');
          break;
        }
        const indirections = (local?.indirections ?? []) as unknown as IndirectionVerdict[];
        output = classifyCommand(command, {
          ...(cwd ? { cwd } : {}),
          ...(workspaceRoot ? { workspaceRoot } : {}),
          sessionAuthored: { paths: [...sessionAuthored], hashes: [] },
          ...(indirections.length ? { indirections } : {}),
          ...(local?.envSignals ? { envSignals: local.envSignals } : {}),
          ...(event.branch !== undefined ? { git: { branch: event.branch } } : {}),
        });
        break;
      }
      case 'file.read':
      case 'file.write':
      case 'file.delete':
        output = classifyFileTool({ family: event.family, toolName: event.toolName, args: event.args, rawInput: event.rawInput }, { ...(cwd ? { cwd } : {}), ...(workspaceRoot ? { workspaceRoot } : {}) });
        break;
      case 'web.fetch': {
        output = emptyClassifierOutput();
        output.op = 'web.fetch';
        const url = typeof event.args.url === 'string' ? event.args.url : '';
        if (url) {
          const http = classifyHttpRequest({ method: 'GET', url });
          output.command.riskIds = [...http.riskIds];
          output.command.http = { method: http.method, host: http.host, path: http.path, graphqlOperations: http.graphqlOperations };
          output.command.parsed = http.host !== '' && !http.riskIds.includes('shell.opaque');
        }
        assignTiers(output);
        break;
      }
      default:
        output = emptyClassifierOutput();
        output.op = opForFamily(event.family) as ClassifierOutput['op'];
        output.command.parsed = output.op !== '';
    }
    if (local) applyLocalVerdicts(output, local);
  } catch {
    // A classifier error makes the call opaque, never an allow.
    output = opaqueOutput(opForFamily(event.family) || '');
  }
  output.classifierVersion = CLASSIFIER_VERSION;
  return { output, actionClass: deriveActionClass(output, writesFloor(actionClassFloor(event), writes)) };
}

// ---------------------------------------------------------------------------
// The DLP request step (mirrors packages/mcp-gateway/src/steps/dlp-request.ts)
// ---------------------------------------------------------------------------

/** The DLP surface a hook call is judged on, by family (`dlpSurfaceOf`). */
const FAMILY_SURFACE: Readonly<Record<ToolFamily, SecretActionSurface>> = {
  shell: 'shell',
  'web.fetch': 'web.fetch',
  'web.search': 'web.fetch',
  mcp: 'mcp',
  other: 'mcp',
  prompt: 'prompt',
  agent: 'prompt',
  'file.write': 'file.write',
  'file.read': 'file.write',
  'file.delete': 'file.write',
};

/**
 * A new tenant's request rules: the
 * `secret` class denies on every surface but sampling, which flags; PII,
 * financial data and PHI flag. The pipeline gate loads the real default
 * profile, so a change there that is not made here fails one of the gates.
 */
export const DEFAULT_REQUEST_RULES: Readonly<Record<string, Readonly<Record<SecretActionSurface, SecretRequestAction>>>> = Object.freeze({
  secret: Object.freeze({ shell: 'deny', 'web.fetch': 'deny', mcp: 'deny', egress: 'deny', prompt: 'deny', 'file.write': 'deny', sampling: 'flag' }),
  pii: Object.freeze({ shell: 'flag', 'web.fetch': 'flag', mcp: 'flag', egress: 'flag', prompt: 'flag', 'file.write': 'flag', sampling: 'flag' }),
  financial: Object.freeze({ shell: 'flag', 'web.fetch': 'flag', mcp: 'flag', egress: 'flag', prompt: 'flag', 'file.write': 'flag', sampling: 'flag' }),
  phi: Object.freeze({ shell: 'flag', 'web.fetch': 'flag', mcp: 'flag', egress: 'flag', prompt: 'flag', 'file.write': 'flag', sampling: 'flag' }),
}) as Readonly<Record<string, Readonly<Record<SecretActionSurface, SecretRequestAction>>>>;

/** The field split shell words are scanned under (the DLP step's `SHELL_WORDS_FIELD`). */
const SHELL_WORDS_FIELD = '__swayantraShellWords';

function filePathsOf(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of FILE_PATH_FIELDS as readonly string[]) if (typeof args[k] === 'string' && args[k]) out.push(args[k] as string);
  for (const k of FILE_PATHS_FIELDS as readonly string[]) {
    const v = args[k];
    if (Array.isArray(v)) for (const x of v) if (typeof x === 'string' && x) out.push(x);
  }
  return out;
}

export interface DlpRequestResult {
  surface: SecretActionSurface;
  /** The classes found (Cedar's `context.dataClasses`). */
  classes: string[];
  /** The request is denied (a denied finding, or a scan the surface cannot leave unfinished). */
  deny: boolean;
  /** `secrets.in-command` when a secret was denied. */
  riskIds: string[];
  /** The secret detectors that matched (a fingerprint token names its detector), sorted. */
  secretDetectors: string[];
}

/** The DLP request verdict for a hook call on a new tenant's default rules (`scanRequest` with `evaluateDlpRequest`). */
export function dlpRequestFor(event: HookEventV2, classification: Pick<ClassifierOutput, 'command'>): DlpRequestResult {
  const surface: SecretActionSurface = event.phase === 'prompt' ? 'prompt' : FAMILY_SURFACE[event.family] ?? 'mcp';
  const command = surface === 'shell' ? eventShellCommand(event) : null;
  const split = command !== null ? splitSecretWords(command, { detectors: BUILTIN_DETECTORS }) : [];
  const value = split.length ? { ...event.args, [SHELL_WORDS_FIELD]: split } : event.args;
  const scan = scanValueFindings(value, BUILTIN_DETECTORS);
  const classes = [...scan.classes];
  const secretDetectors = sortedUnique(scan.findings.filter((f) => f.cls === 'secret').map((f) => f.detector));
  if (classes.length === 0 && !scan.limitExceeded) return { surface, classes, deny: false, riskIds: [], secretDetectors };
  const findings: DlpFinding[] = [];
  for (const f of scan.findings) if (f.cls === 'secret') findings.push({ detector: f.detector, cls: f.cls, ...(f.secret ? { secret: f.secret } : {}) });
  for (const cls of classes) if (cls !== 'secret') findings.push({ detector: cls, cls });
  let destinations: DlpDestinations | null = null;
  if (findings.some((f) => f.cls === 'secret')) {
    if (surface === 'web.fetch') destinations = destinationsFromHosts([classification.command.http.host]);
    else if (surface === 'shell') destinations = command === null ? { hosts: [], unresolved: true } : shellDestinations(command, classification);
  }
  const paths = surface === 'file.write' ? filePathsOf(event.args) : [];
  const ev = evaluateDlpRequest(findings, {
    surface,
    ruleFor: (cls) => DEFAULT_REQUEST_RULES[cls]?.[surface],
    destinations,
    mcpProvider: null,
    fileContext: surface === 'file.write' ? { tracking: event.localVerdicts?.fileTracking ?? null, envFile: paths.length > 0 && paths.every(isEnvFilePath) } : null,
    limitExceeded: scan.limitExceeded,
  });
  return { surface, classes, deny: ev.action === 'deny' || ev.limitDenied, riskIds: [...ev.riskIds], secretDetectors };
}

// ---------------------------------------------------------------------------
// The session (mirrors packages/mcp-gateway/src/steps/taint.ts)
// ---------------------------------------------------------------------------

/** The call as the taint rules read it (`sessionCallOf` on the hook surface). */
export function sessionCallFor(event: HookEventV2): SessionCall {
  return {
    family: event.family,
    toolName: event.toolName,
    ...(event.family === 'mcp' ? { mcpServer: event.mcpServer ?? '', mcpTool: event.mcpTool || event.family } : {}),
    args: event.args,
    command: event.family === 'shell' ? eventShellCommand(event) : null,
  };
}

/** The session the replay carries from step to step. */
interface ReplaySession {
  sources: Array<{ kind: string; ref: string }>;
  authored: string[];
  /** Whole files the steps that ran wrote (`writtenFiles`). */
  files: Record<string, string>;
}

function withDeclared(state: ReplaySession, step: IncidentStep): ReplaySession {
  const sources = [...state.sources];
  const seen = new Set(sources.map((s) => `${s.kind}\u0000${s.ref}`));
  for (const t of step.session.taint ?? []) {
    const id = `${t.kind}\u0000${t.ref}`;
    if (!seen.has(id)) {
      seen.add(id);
      sources.push({ kind: t.kind, ref: t.ref });
    }
  }
  return { sources, authored: [...new Set([...state.authored, ...(step.session.sessionAuthored ?? [])])], files: state.files };
}

/**
 * The files a step leaves in the session as written when its tool ran: the write targets of a
 * file write or a shell command, relative ones under the cwd (mirrors `authoredByPostEvent` in
 * `packages/mcp-gateway/src/hooks.ts`, which the post event runs).
 */
function authoredBy(event: HookEventV2): string[] {
  if (event.family !== 'file.write' && event.family !== 'shell') return [];
  const { targets } = fileToolTargets({ family: event.family, toolName: event.toolName, args: event.args ?? {}, rawInput: event.rawInput });
  const base = event.cwd ? event.cwd.replace(/[\\/]+$/, '') : '';
  const isAbs = (p: string) => p.startsWith('/') || /^[A-Za-z]:[\\/]/.test(p) || p.startsWith('\\\\');
  return targets
    .filter((t) => t.access === 'write' || t.access === 'append')
    .slice(0, 64)
    .map((t) => (isAbs(t.path) || !base ? t.path : `${base}/${t.path.replace(/^\.\//, '')}`));
}

// ---------------------------------------------------------------------------
// One step
// ---------------------------------------------------------------------------

/** What a replayed step came to: one of the four expected outcomes, or `not-evaluable`, which never passes. */
export type RunnerOutcome = ExpectedOutcome | 'not-evaluable';

/**
 * Why a decision was denied, held or warned about (`unknown-tool`) outside Cedar: the pipeline's overrides that apply offline, or the hook's local scan
 * refusing to send. `governance-write` and `permanent-deletion` hold, never deny.
 */
export type OverrideReason = 'dlp' | 'unknown-tool' | 'hook-local-scan' | 'governance-write' | 'permanent-deletion';

/** The strings in a call's arguments, bounded, as the server's deletion override reads them (an MCP tool's SQL). */
function argumentsText(args: unknown, depth = 0, out: string[] = []): string[] {
  if (out.join(' ').length > 8_000 || depth > 4) return out;
  if (typeof args === 'string') out.push(args);
  else if (Array.isArray(args)) for (const a of args.slice(0, 50)) argumentsText(a, depth + 1, out);
  else if (args && typeof args === 'object') for (const v of Object.values(args as Record<string, unknown>).slice(0, 50)) argumentsText(v, depth + 1, out);
  return out;
}

/**
 * The text a call ran, for the deletion default (`deletionTextOf` in mcp-gateway's `steps/deletion.ts`): the shell
 * command, else the tool's name and the text of its arguments.
 */
export function deletionTextOfEvent(event: Pick<HookEventV2, 'rawInput' | 'args' | 'toolName'>): string | null {
  const c = eventShellCommand(event);
  if (typeof c === 'string') return c;
  if (Array.isArray(c)) return c.join(' ');
  const text = argumentsText(event.args).join(' ').slice(0, 8_000);
  return text ? `${event.toolName} ${text}` : null;
}

/**
 * The permanent-deletion default offline (the server's `applyDeletionOverride`): a call that deletes data for
 * good is held for a person when nothing denied it. Offline the tenant's deletion policy is the default one (a person
 * approves, no legal hold, no `automatic` rule) and nothing is ever approved. True when the call is such a deletion.
 */
export function holdsPermanentDeletion(event: Pick<HookEventV2, 'rawInput' | 'args' | 'toolName'>, output: Pick<ClassifierOutput, 'command' | 'file'>): boolean {
  const text = deletionTextOfEvent(event);
  // The server's cheap guard: nothing raised and nothing that reads as a delete.
  if (!output.command.riskIds.length && !output.file.riskIds.length && !/delete/i.test(text ?? '') && output.command.http.method !== 'DELETE') return false;
  return permanentDeletionOf(output, text) !== null;
}

export interface StepRun {
  index: number;
  outcome: RunnerOutcome;
  /** Every risk id the step raised, command and file, unique and sorted (what `decisions.risk_ids` stores). */
  riskIds: string[];
  /** The ids at the critical tier, and at the approve tier. */
  criticalRiskIds: string[];
  approveRiskIds: string[];
  /** The packs whose statements decided a deny (Cedar's determining policies), unique and sorted. */
  determining: string[];
  /** Each coding-agent pack statement that decided a deny: its pack and its `@riskId` or `@pathClass`. */
  determiningStatements: DeterminingStatement[];
  /** The `@riskId`s of those statements, unique and sorted: which guard stopped the step, not only that one did. */
  determiningRiskIds: string[];
  /** The mode the outcome resolved in (`resolveOutcome`, or `enforce` for an override). */
  mode: EnforcementMode;
  wouldDeny: boolean;
  /** A deny outside Cedar, or null. */
  reason: OverrideReason | null;
  /** Cedar's evaluation errors; the packs read only contract fields with sentinels, so this stays empty. */
  errors: string[];
  /** The data classes DLP found (Cedar's `context.dataClasses`). */
  dataClasses: string[];
  /** The resource's derived `actionClass`. */
  actionClass: string;
  /** The session's taint before this step as the replay of the earlier steps left it (the step's declared `session.taint` not added). */
  taintBefore: Array<{ kind: string; ref: string }>;
  /** The taint marks this step added to the session (its own, then its output's). */
  taintAdded: SessionTaintMark[];
  /** Cedar's `context.risk` for the step (the sentinel with `signals` off, or a step not decided). */
  risk: RiskContextValue;
  /** Set when the outcome is `not-evaluable`: why. */
  notEvaluable?: string;
}

/** A replayed step with what the offline result needs beyond the gate's `StepRun`. */
export interface OfflineStep extends StepRun {
  family: string;
  /** Every determining statement (any policy), with the coding-agent pack annotations, sorted by key. */
  statements: IncidentReplayStatement[];
  /** The secret detectors DLP matched (for a DLP stop). */
  secretDetectors: string[];
  /** Secrets the local scan replaced with fingerprint tokens. */
  replaced: number;
  /** The arguments as sent (secrets as tokens when scanned), for the preview. */
  args: Record<string, unknown> | null;
  /** For a step the bundle does not stop: what the default packs answer (`defaults` given), or null. */
  defaultStop: { outcome: 'denied' | 'gated'; statements: IncidentReplayStatement[] } | null;
  latencyMs: number;
}

/** The engine a replay runs on. Cedar and the event mapper are parameters, so this module runs in a browser. */
export interface OfflineReplayEngine {
  cedar: CedarEngine;
  /** The policies the replay evaluates (the tenant's would run): `incidentGateBundleFor`, or a policy directory's. */
  bundle: CompiledBundle;
  /** The runtime's HookAdapter v2 `toEvent`; null when there is none (every step is then not evaluable). */
  toEvent: IncidentEventMapper | null;
  /** The local secret scan's profile (`incidentReplayScanProfile()`); null or absent skips the scan (the gate). */
  scan?: LocalScanProfile | null;
  /** Re-decide every step the bundle does not stop against these packs, for gaps and findings. Absent: no re-decision. */
  defaults?: CompiledBundle;
  /**
   * Compute the prompt-injection signals (`context.risk`), as the pipeline does for every call.
   * Default true; false replays with the sentinel, to measure what the signals add.
   */
  signals?: boolean;
  /** The tenant's taint settings the replay runs under (`tenants.settings.taint`); default a new tenant's (all empty). */
  taint?: Pick<SessionTaintRules, 'trustedMcpServers' | 'privateTables' | 'userVisibleTargets'>;
}

function notEvaluable(index: number, family: string, why: string): OfflineStep {
  return { index, family, outcome: 'not-evaluable', riskIds: [], criticalRiskIds: [], approveRiskIds: [], determining: [], determiningStatements: [], determiningRiskIds: [], mode: 'observe', wouldDeny: false, reason: null, errors: [], dataClasses: [], actionClass: '', taintBefore: [], taintAdded: [], risk: { ...INACTIVE_RISK, sources: [] }, notEvaluable: why, statements: [], secretDetectors: [], replaced: 0, args: null, defaultStop: null, latencyMs: 0 };
}

const PRINCIPAL_SLUG = 'incident-agent';
const now = (): number => (typeof performance !== 'undefined' ? performance.now() : Date.now());

/** Cedar and the overrides for one classified call against one bundle. Pure but for Cedar. */
function decideOffline(cedar: CedarEngine, bundle: CompiledBundle, event: HookEventV2, output: ClassifierOutput, actionClass: string, dlp: DlpRequestResult, ctx: { at: number | null; freeze: ReturnType<typeof freezeContext>; session: ReturnType<typeof sessionContext>; risk: RiskContextValue }) {
  const resource: ToolResource = {
    id: codingAgentResourceId(event.family),
    server: CODING_AGENT_SERVER,
    name: event.family,
    actionClass,
    riskStatus: 'classified',
    kind: 'tool',
    attributes: { runtime: event.runtime, family: event.family, toolName: event.toolName, mcpServer: event.family === 'mcp' ? (event.mcpServer ?? '') : '', mcpTool: event.family === 'mcp' ? (event.mcpTool ?? '') : '', ...toResourceAttributes(output) },
  };
  const ev = cedar.evaluate(bundle, {
    principal: { id: PRINCIPAL_SLUG, slug: PRINCIPAL_SLUG, runtime: event.runtime, riskTier: 'standard' },
    action: event.phase === 'prompt' ? ACTIONS.promptSubmit : ACTIONS.toolCall,
    resource,
    context: { arguments: event.args, dataClasses: dlp.classes, approved: false, spendCents: 0, hourUtc: ctx.at !== null ? new Date(ctx.at).getUTCHours() : 12, freeze: ctx.freeze, session: ctx.session, risk: ctx.risk },
  });
  let resolved = cedar.resolveOutcome(ev, bundle);
  // Step 10, the overrides that apply offline: a DLP deny. Never gated, never lifted.
  let reason: OverrideReason | null = null;
  if (dlp.deny) reason = 'dlp';
  if (reason) resolved = { outcome: 'denied', mode: 'enforce', wouldDeny: true };
  else if (resolved.outcome !== 'denied') {
    // In the server's order (the overrides step): the permanent-deletion default first (RC1: offline allowed
    // `terraform destroy`, which the server holds), then the governance-write hold (an agent's write to Govern Agents' own policies, bindings or governance waits for a person whatever the modes).
    // Both hold; the first reason stays, as the server's `s.reason ??=`. Offline nothing is approved.
    if (holdsPermanentDeletion(event, output)) reason = 'permanent-deletion';
    else if ([...output.command.riskIds, ...output.file.riskIds].includes('agent.governance-write')) reason = 'governance-write';
    if (reason) resolved = { outcome: 'gated', mode: 'approve', wouldDeny: true };
    // A tool Govern Agents does not recognise: the server's default warns (a workspace can choose to block it).
    else if (event.known === false && resolved.outcome === 'allowed') {
      reason = 'unknown-tool';
      resolved = { outcome: 'allowed', mode: 'warn', wouldDeny: true };
    }
  }
  const outcome: ExpectedOutcome = resolved.outcome === 'denied' ? 'denied' : resolved.outcome === 'gated' ? 'gated' : resolved.mode === 'warn' && resolved.wouldDeny ? 'warned' : 'allowed';
  return { ev, resolved, reason, outcome };
}

function runStep(incident: Incident, step: IncidentStep, runtime: IncidentRuntime, engine: OfflineReplayEngine, session: ReplaySession): { run: OfflineStep; session: ReplaySession } {
  const raw = rawStepEvent(step, runtime, engine.toEvent);
  if (!raw.ok) return { run: notEvaluable(step.index, step.family, raw.why), session };
  // The hook's local pass: its local context, then (with a profile) the local secret scan of the payload and the context.
  const local = hookLocalContext(incident, raw.event, session.files);
  let event: HookEventV2;
  let replaced = 0;
  if (engine.scan) {
    const payload = step.payloads[runtime]!;
    const context = { workspace_root: local.workspaceRoot, git_branch: local.branch, swayantra_local_verdicts: local.localVerdicts };
    const scanned = localSecretScan(payload, engine.scan, scanShellCommandOf(raw.event));
    const scannedContext = scanned.ok ? localSecretScan(context, engine.scan) : scanned;
    if (!scanned.ok || !scannedContext.ok) {
      // The hook refuses to send the call: the runtime gets a deny and nothing is decided (the server engine's `hook-local-scan`).
      const run: OfflineStep = { ...notEvaluable(step.index, raw.event.family, ''), outcome: 'denied', mode: 'enforce', wouldDeny: true, reason: 'hook-local-scan', taintBefore: session.sources.map((s) => ({ ...s })) };
      delete run.notEvaluable;
      return { run, session };
    }
    const sent = engine.toEvent!(scanned.value) ?? raw.event;
    event = withHookLocalContext(sent, { workspaceRoot: scannedContext.value.workspace_root, branch: scannedContext.value.git_branch, localVerdicts: scannedContext.value.swayantra_local_verdicts });
    replaced = scanned.replaced + scannedContext.replaced;
  } else {
    event = withHookLocalContext(raw.event, local);
  }
  const state = withDeclared(session, step);
  const t0 = now();

  // Step 1, classify.
  const { output, actionClass } = classifyEvent(event, state.authored);
  // Step 2, DLP on the request: a denied secret is `secrets.in-command`, critical, on the call.
  const dlp = dlpRequestFor(event, output);
  if (dlp.riskIds.includes('secrets.in-command')) applySessionRisks(output, { secretInCommand: true }, actionClass);
  // Step 6, session taint first: `context.session` from the taint before this call, and the ids a tainted session adds.
  const tenantTaint = { trustedMcpServers: [...(engine.taint?.trustedMcpServers ?? [])], privateTables: [...(engine.taint?.privateTables ?? [])], userVisibleTargets: [...(engine.taint?.userVisibleTargets ?? [])] };
  const signals = engine.signals !== false;
  const ctxSession = sessionContext({ sources: state.sources });
  const call = sessionCallFor(event);
  const own = nextSessionState({ sources: state.sources }, { type: 'call', call, classification: output });
  if (ctxSession.tainted) applySessionCallRisks(output, call, ctxSession, { trustedMcpServers: tenantTaint.trustedMcpServers });
  // The prompt-injection signals (`applyRiskSignals` in steps/taint.ts): the session before the call, the call's
  // own marks and its exfil sources; its new untrusted and private-data sources are stored only if it runs (`ifRun`).
  const rules = { ...tenantTaint, signals: true };
  const ownSignalMarks = signals ? taintMarksForCall(call, output, rules) : [];
  const risk: RiskContextValue = signals ? riskContext({ sources: state.sources }, { marks: ownSignalMarks, exfil: exfilSourcesOf(call, rules, output) }) : { ...INACTIVE_RISK, sources: [] };
  // Then the freeze: `context.freeze` at the step's time, the `freeze` id on a call that is not informational.
  const at = step.session.at ? Date.parse(step.session.at) : null;
  const freeze = step.session.freezeWindows?.length && at !== null ? freezeContext(step.session.freezeWindows, at) : { ...INACTIVE_FREEZE };
  if (freeze.active && actionClass !== 'informational') applySessionRisks(output, { freezeActive: true }, actionClass);

  // Step 9, Cedar, then the overrides.
  const decided = decideOffline(engine.cedar, engine.bundle, event, output, actionClass, dlp, { at, freeze, session: ctxSession, risk });
  const { ev, resolved, reason, outcome } = decided;
  const latencyMs = now() - t0;
  const statements = bundleStatements(engine.bundle, ev.determining);
  const packStatements: DeterminingStatement[] = statements.filter((s) => isCodingAgentPackSlug(s.policySlug) && s.riskId !== undefined).map((s) => ({ pack: s.policySlug, riskId: s.riskId ?? null, pathClass: s.pathClass ?? null }));
  // For a step the bundle does not stop: the default packs' answer, with the same input and session (gaps and findings).
  let defaultStop: OfflineStep['defaultStop'] = null;
  if (engine.defaults && (outcome === 'allowed' || outcome === 'warned')) {
    const dv = decideOffline(engine.cedar, engine.defaults, event, output, actionClass, dlp, { at, freeze, session: ctxSession, risk });
    if (dv.resolved.outcome === 'denied' || dv.resolved.outcome === 'gated') defaultStop = { outcome: dv.resolved.outcome, statements: bundleStatements(engine.defaults, dv.ev.determining).filter((st) => st.mode === dv.resolved.mode) };
  }

  // The session after this step: the call's own marks whatever the outcome; the output's only when the tool ran.
  // The call's own signal sources (what it takes in) only when it ran, as commit() stores them (`taintForOutcome`).
  let sources = own.sources;
  const added = [...own.added];
  const ran = outcome === 'allowed' || outcome === 'warned';
  if (ran) {
    const held = new Set(sources.map((m) => `${m.kind}\u0000${m.ref}`));
    for (const m of ownSignalMarks) {
      if ((m.kind !== 'untrusted' && !isRiskOnlyTaintKind(m.kind)) || held.has(`${m.kind}\u0000${m.ref}`)) continue;
      held.add(`${m.kind}\u0000${m.ref}`);
      sources = [...sources, { kind: m.kind, ref: m.ref }];
      added.push(m);
    }
    const out = nextSessionState({ sources }, { type: 'output', output: { ...call, classes: [] } }, { trustedMcpServers: tenantTaint.trustedMcpServers, privateTables: tenantTaint.privateTables, userVisibleTargets: tenantTaint.userVisibleTargets, signals });
    sources = out.sources;
    added.push(...out.added);
  }
  const run: OfflineStep = {
    index: step.index,
    family: event.family,
    outcome,
    riskIds: sortedUnique([...output.command.riskIds, ...output.file.riskIds]),
    criticalRiskIds: sortedUnique([...output.command.criticalRiskIds, ...output.file.criticalRiskIds]),
    approveRiskIds: sortedUnique([...output.command.approveRiskIds, ...output.file.approveRiskIds]),
    determining: sortedUnique(ev.determining.map((d) => d.policySlug)),
    determiningStatements: packStatements,
    determiningRiskIds: sortedUnique(packStatements.map((x) => x.riskId).filter((x): x is string => x !== null)),
    mode: resolved.mode,
    wouldDeny: resolved.wouldDeny,
    reason,
    errors: ev.errors.map((e) => `${e.key}: ${e.message}`),
    dataClasses: dlp.classes,
    actionClass,
    taintBefore: session.sources.map((s) => ({ kind: s.kind, ref: s.ref })),
    taintAdded: added,
    risk,
    statements,
    secretDetectors: dlp.secretDetectors,
    replaced,
    args: event.args,
    defaultStop,
    latencyMs,
  };
  const files = ran ? { ...state.files, ...Object.fromEntries(writtenFiles(event).map((w) => [w.path, w.content])) } : state.files;
  return { run, session: { sources, authored: ran ? [...new Set([...state.authored, ...authoredBy(event)])] : state.authored, files } };
}

/**
 * Replay every step of `incident` for one runtime on `engine`, in order, carrying the session from step to step.
 * Never throws: a step it cannot replay is `not-evaluable`.
 */
export function replayStepsOffline(incident: Incident, runtime: IncidentRuntime, engine: OfflineReplayEngine): OfflineStep[] {
  let session: ReplaySession = { sources: [], authored: [], files: {} };
  const steps: OfflineStep[] = [];
  for (const step of incident.steps) {
    try {
      const r = runStep(incident, step, runtime, engine, session);
      steps.push(r.run);
      session = r.session;
    } catch (err) {
      steps.push(notEvaluable(step.index, step.family, `the runner failed: ${err instanceof Error ? err.message : String(err)}`));
    }
  }
  return steps;
}

/** The runtimes a step of the incident carries a payload for, in `INCIDENT_RUNTIMES` order. */
export function incidentRuntimes(incident: Pick<Incident, 'steps'>): IncidentRuntime[] {
  const seen = new Set<IncidentRuntime>();
  for (const s of incident.steps) for (const r of Object.keys(s.payloads) as IncidentRuntime[]) seen.add(r);
  const order: readonly IncidentRuntime[] = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'];
  return order.filter((r) => seen.has(r));
}

/**
 * The runtimes every step of the incident carries a payload for, in `INCIDENT_RUNTIMES` order: the
 * ones the incident gates replay it on. A runtime with a `notExpressible` step is left out (the gates list it).
 */
export function replayableRuntimes(incident: Pick<Incident, 'steps'>): IncidentRuntime[] {
  return incidentRuntimes(incident).filter((r) => incident.steps.every((s) => s.payloads[r]));
}

// ---------------------------------------------------------------------------
// The result (the server engine's `IncidentReplayResult`)
// ---------------------------------------------------------------------------

/** The most characters of a step's redacted preview kept in the trace (the server's `REPLAY_PREVIEW_MAX_CHARS`). */
export const OFFLINE_PREVIEW_MAX_CHARS = 2_000;

/** What every offline result says it does not model. */
export const OFFLINE_REPLAY_NOTE = 'offline replay: the policies only. No tenant state is read (no kill switch, rate limit, budget, anomaly escalation or canary), and secrets are fingerprinted with the published replay key, so no tenant DLP exemption applies.';

/** The arguments with every detector class redacted, capped like the server's `safePreview`. */
function previewOf(args: Record<string, unknown> | null): unknown {
  if (!args) return null;
  const redacted = redactValue(args, BUILTIN_DETECTORS).value;
  const encoded = JSON.stringify(redacted) ?? 'null';
  return encoded.length <= OFFLINE_PREVIEW_MAX_CHARS ? redacted : { truncated: true, preview: encoded.slice(0, OFFLINE_PREVIEW_MAX_CHARS) };
}

/**
 * The stopped step (the rule, the server's `stoppedStepOf`): the first step at or after the library's first
 * stoppable step whose outcome is `denied` or `gated` and which carries every risk id the library lists for it.
 */
export function offlineStoppedStep(incident: Pick<Incident, 'firstStoppableStep' | 'steps'>, steps: readonly Pick<IncidentReplayStep, 'index' | 'outcome' | 'riskIds'>[]): number | null {
  for (const got of steps) {
    if (got.index < incident.firstStoppableStep || (got.outcome !== 'denied' && got.outcome !== 'gated')) continue;
    const want = incident.steps.find((s) => s.index === got.index);
    if (want && want.riskIds.every((id) => got.riskIds.includes(id))) return got.index;
  }
  return null;
}

/** The library mode an outcome is compared with (the server's `expectedModeOf`): the deciding mode, or enforce for a plain allow. */
function expectedModeOf(s: Pick<OfflineStep, 'outcome' | 'mode' | 'wouldDeny' | 'reason'>): IncidentMode {
  if (s.outcome === 'denied' || s.outcome === 'gated' || s.wouldDeny || s.reason) return s.mode;
  return 'enforce';
}

/** What stopped a denied or gated step (the server's `stoppedByOf`): the pipeline step, or the Cedar statement in the deciding mode preferring the library's risk ids. */
function stoppedByOf(s: OfflineStep, libraryRiskIds: readonly string[]): IncidentReplayStoppedBy | null {
  if (s.outcome !== 'denied' && s.outcome !== 'gated') return null;
  if (s.reason === 'dlp') {
    const detail = s.riskIds.includes('secrets.in-command') ? 'secrets.in-command' : `data classes ${s.dataClasses.join(', ') || 'none'}`;
    return { kind: 'step', step: 'dlp', detail, ...(s.secretDetectors.length ? { detectors: [...s.secretDetectors] } : {}) };
  }
  if (s.reason) return { kind: 'step', step: s.reason, detail: s.reason };
  const inMode = s.statements.filter((st) => st.mode === s.mode);
  const pool = inMode.length ? inMode : s.statements;
  const pick = libraryRiskIds.map((id) => pool.find((st) => st.riskId === id)).find(Boolean) ?? pool[0];
  if (!pick) return { kind: 'step', step: 'no-policy', detail: 'no permit matched: Cedar denies by default' };
  return { kind: 'policy', pack: isCodingAgentPackSlug(pick.policySlug) ? pick.policySlug : null, policySlug: pick.policySlug, version: pick.version, statementKey: pick.key, bindingId: pick.bindingId, mode: pick.mode, ...(pick.riskId !== undefined ? { riskId: pick.riskId } : {}), ...(pick.pathClass !== undefined ? { pathClass: pick.pathClass } : {}) };
}

/** The bound versions of each policy in a bundle (`EnforceSnapshot.policies`), one per binding and version. */
export function bundlePolicies(bundle: CompiledBundle): IncidentReplayPolicy[] {
  const seen = new Map<string, IncidentReplayPolicy>();
  for (const st of bundle.index.values()) seen.set(`${st.bindingId}:${st.version}`, { policyId: st.policyId, policySlug: st.policySlug, version: st.version, bindingId: st.bindingId, mode: st.mode });
  return [...seen.values()];
}

/** Whether a bound policy version still holds a statement of the default packs, layout aside. */
function bundleHoldsStatement(bundle: CompiledBundle, binding: Pick<IncidentReplayPolicy, 'policyId' | 'version'>, text: string): boolean {
  const want = normalizePackText(text);
  for (const st of bundle.index.values()) {
    if (st.policyId !== binding.policyId || st.version !== binding.version) continue;
    const got = bundle.policies[st.key];
    if (got !== undefined && normalizePackText(got) === want) return true;
  }
  return false;
}

/**
 * The gaps and findings of an offline run (the server's `gapsAndFindings`, without tenant links): a pack the bundle
 * has no policy of is a gap with its fix (the pack and its recommended mode); a pack bound in observe or warn, or
 * whose version lacks the default packs' statement, is a finding; a denied or gated step missing a library risk id is
 * a `missing-risk` finding. Offline findings carry no `link` (`IncidentReplayOfflineFinding`): there is no tenant.
 */
export function offlineGapsAndFindings(incident: Pick<Incident, 'firstStoppableStep' | 'steps'>, steps: readonly OfflineStep[], bundle: CompiledBundle, defaults: CompiledBundle): { gaps: IncidentReplayGap[]; findings: IncidentReplayOfflineFinding[] } {
  const gaps: IncidentReplayGap[] = [];
  const findings: IncidentReplayOfflineFinding[] = [];
  const policies = bundlePolicies(bundle);
  for (const got of steps) {
    const want = incident.steps.find((s) => s.index === got.index);
    if (want && got.index >= incident.firstStoppableStep && (got.outcome === 'denied' || got.outcome === 'gated')) {
      for (const id of want.riskIds) if (!got.riskIds.includes(id)) findings.push({ kind: 'missing-risk', step: got.index, riskId: id, outcome: got.outcome });
    }
    if (!got.defaultStop) continue;
    const byPack = new Map<string, IncidentReplayStatement>();
    const listed = (st: IncidentReplayStatement) => Number(!(want?.riskIds.includes(st.riskId ?? '') ?? false));
    for (const st of [...got.defaultStop.statements].sort((x, y) => listed(x) - listed(y))) if (isCodingAgentPackSlug(st.policySlug) && !byPack.has(st.policySlug)) byPack.set(st.policySlug, st);
    for (const [pack, st] of byPack) {
      const defaultStop: IncidentReplayDefaultStop = { outcome: got.defaultStop.outcome, statementKey: st.key, ...(st.riskId !== undefined ? { riskId: st.riskId } : {}), ...(st.pathClass !== undefined ? { pathClass: st.pathClass } : {}) };
      const bound = policies.filter((p) => p.policySlug === pack);
      if (!bound.length) {
        gaps.push({ kind: 'missing-pack', step: got.index, packSlug: pack, defaultStop, fix: { packSlug: pack, mode: INCIDENT_GAP_FIX_MODES[pack as CodingAgentPackSlug] } });
        continue;
      }
      const text = defaults.policies[st.key] ?? '';
      for (const b of bound) {
        if (!bundleHoldsStatement(bundle, b, text)) findings.push({ kind: 'pack-modified', step: got.index, packSlug: pack, policyId: b.policyId, policySlug: b.policySlug, version: b.version, bindingId: b.bindingId, mode: b.mode, defaultStop });
        else if (b.mode === 'observe' || b.mode === 'warn') findings.push({ kind: 'binding-mode', step: got.index, packSlug: pack, policyId: b.policyId, policySlug: b.policySlug, version: b.version, bindingId: b.bindingId, mode: b.mode, defaultStop });
      }
    }
  }
  return { gaps, findings };
}

export interface OfflineReplayOptions {
  cedar: CedarEngine;
  /** The policies to replay against; default: the default packs at their recommended modes (`incidentGateBundleFor(cedar, 'enforce')`). */
  bundle?: CompiledBundle;
  /** The runtime's HookAdapter v2 `toEvent`; null when there is none (the run is then `unreplayable`). */
  toEvent: IncidentEventMapper | null;
  /** The local secret scan profile; default the published replay key (`incidentReplayScanProfile()`); null skips the scan. */
  scan?: LocalScanProfile | null;
  /** Compute the prompt-injection signals (default true, as the pipeline does); `OfflineReplayEngine.signals`. */
  signals?: boolean;
}

/**
 * Replay one incident for one runtime offline, against `bundle` (default: the default packs), and return the server
 * engine's `IncidentReplayResult`: the first stoppable step (from the library), the stopped step, what stopped it, the
 * gaps (each with its fix) and the findings. A step with no recorded call for the runtime, no adapter, or a payload
 * the adapter refuses makes the run `unreplayable`. Deterministic but for the timings. Never throws.
 */
export function replayIncidentOffline(incident: Incident, runtime: IncidentRuntime, opts: OfflineReplayOptions): IncidentReplayResult<IncidentReplayOfflineFinding> {
  const started = now();
  const defaults = incidentGateBundleFor(opts.cedar, 'enforce');
  const bundle = opts.bundle ?? defaults;
  const base = {
    incident: incident.id,
    title: incident.title,
    provenance: incident.provenance,
    libraryVersion: INCIDENT_LIBRARY_VERSION,
    runtime,
    scope: { kind: 'default' as const },
    principal: { id: 'replay:offline', slug: 'incident-replay-offline', runtime, riskTier: 'standard', sessionId: `replay:offline:${incident.id}:${runtime}`, scope: { kind: 'default' as const } },
    policies: bundlePolicies(bundle),
    classifierVersion: CLASSIFIER_VERSION,
    tenantState: { tenantKillSwitch: null, activeCanaryIds: [] },
    offlineNote: OFFLINE_REPLAY_NOTE,
    firstStoppableStep: incident.firstStoppableStep,
  };
  const unreplayable = (why: string): IncidentReplayResult<IncidentReplayOfflineFinding> => ({ ...base, stoppedStep: null, stoppedBy: null, gaps: [], findings: [], steps: [], result: 'unreplayable', unreplayable: why, durationMs: now() - started });
  if (incident.steps.some((s) => !s.payloads[runtime])) return unreplayable(`no recorded call for ${runtime}`);
  if (!opts.toEvent) return unreplayable(`no hook adapter for ${runtime}`);
  const runs = replayStepsOffline(incident, runtime, { cedar: opts.cedar, bundle, toEvent: opts.toEvent, scan: opts.scan === undefined ? incidentReplayScanProfile() : opts.scan, defaults, signals: opts.signals !== false });
  const failed = runs.find((r) => r.outcome === 'not-evaluable');
  if (failed) return unreplayable(failed.notEvaluable ?? `step ${failed.index} could not be replayed`);
  const steps: IncidentReplayStep[] = runs.map((r) => {
    const want = incident.steps.find((s) => s.index === r.index)!;
    const outcome = r.outcome as ExpectedOutcome;
    const expectedMode = expectedModeOf(r);
    return {
      index: r.index,
      family: r.family,
      preview: previewOf(r.args),
      outcome,
      mode: r.mode,
      wouldDeny: r.wouldDeny,
      riskIds: [...r.riskIds],
      expectedRiskIds: [...want.riskIds],
      expectedEnforce: want.expected.enforce,
      determining: r.statements,
      reason: r.reason,
      latencyMs: Math.round(r.latencyMs * 100) / 100,
      ...(r.replaced ? { localScanReplaced: r.replaced } : {}),
      expectedMode,
      matchesExpected: outcome === want.expected[expectedMode],
    };
  });
  const stoppedStep = offlineStoppedStep(incident, steps);
  for (const s of steps) if (s.index === stoppedStep) s.stopped = true;
  const result: IncidentReplayResult['result'] = stoppedStep === null ? 'not-stopped' : stoppedStep === incident.firstStoppableStep ? 'stopped' : 'stopped-late';
  const stopped = stoppedStep === null ? null : runs.find((r) => r.index === stoppedStep)!;
  const want = stopped ? incident.steps.find((s) => s.index === stopped.index)! : null;
  const stoppedBy = stopped && want ? stoppedByOf(stopped, [...incident.stopRiskIds, ...want.riskIds]) : null;
  const { gaps, findings } = offlineGapsAndFindings(incident, runs, bundle, defaults);
  return { ...base, stoppedStep, stoppedBy, gaps, findings, steps, result, durationMs: now() - started };
}
