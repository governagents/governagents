import { CAPABILITIES, CAPABILITY_OS, CAPABILITY_RUNTIMES, FAILURE_MODES, parseFailureKey, type CapabilitiesFile, type CapabilityOs, type CapabilityRuntime, type FailureMode } from './capabilities';

export const PROTECTION_SCHEMA_VERSION = 1;
export const HOOK_HEARTBEAT_STALE_AFTER_DAYS = 7;
export const PROTECTION_CHECKS = ['hook-config', 'hook-registration', 'managed-config', 'daemon', 'credential-helpers', 'credential-restrictions', 'project-overrides'] as const;
export const PROTECTION_CONFIG_STATES = ['present', 'missing', 'invalid', 'unknown', 'unsupported'] as const;
export const PROTECTION_INSTALL_MODES = ['user', 'project', 'managed', 'plugin', 'unknown'] as const;
export type ProtectionCheck = typeof PROTECTION_CHECKS[number];
export type ProtectionConfigState = typeof PROTECTION_CONFIG_STATES[number];
export type ProtectionInstallMode = typeof PROTECTION_INSTALL_MODES[number];
export type ProtectionPolicyMode = 'observe' | 'warn' | 'approve' | 'enforce';

export interface ProtectionSnapshot {
  schemaVersion: 1;
  collectedAt: string;
  runtime: CapabilityRuntime;
  runtimeVersion: string | null;
  surface: 'cli' | 'ide' | 'unknown';
  os: CapabilityOs;
  installMode: ProtectionInstallMode;
  swayantraVersion: string;
  configurationDigest: string | null;
  checks: Record<ProtectionCheck, ProtectionConfigState>;
}

/**
 * How the agent's recent decisions were inspected, as the server counted them from each decision's
 * `resource_snapshot.inspection` (`listProtectionReports`). The newest `lookback` decisions recorded at or after `since`.
 */
export interface ProtectionInspectionCounts {
  since: string;
  lookback: number;
  decisions: number;
  /** Decisions that carry an inspection record (recorded); the rest predate it. */
  recorded: number;
  partiallyInspected: number;
  uninspected: number;
  /** The newest decision in the window that was not inspected in full. */
  lastGapAt: string | null;
}

/**
 * And C2: what the report says about inspection. Never "inspected" unless every counted decision says so.
 *   - `unknown`: not counted (the doctor's own report, or the server did not count it);
 *   - `no-decisions`: no decision in the window, so nothing was inspected (missing input, never clean);
 *   - `gaps`: at least one decision was partially inspected or uninspected;
 *   - `not-recorded`: no gap, but some decisions predate the inspection record, so "inspected in full" is not established;
 *   - `inspected`: every decision counted says it was inspected in full.
 */
export interface ProtectionInspection {
  state: 'unknown' | 'no-decisions' | 'gaps' | 'not-recorded' | 'inspected';
  counts: ProtectionInspectionCounts | null;
  /** The window held more decisions than were counted (`decisions` reached `lookback`). */
  capped: boolean;
  meaning: string;
}

const INSPECTION_MEANING = 'Counted from each recent decision\'s inspection record. Inspected means the request scans and the classifier read all of the call; it does not prove enforcement.';

/** The report's inspection summary from the server's counts (none: `unknown`). Pure. */
export function protectionInspection(counts: ProtectionInspectionCounts | null | undefined): ProtectionInspection {
  if (!counts) return { state: 'unknown', counts: null, capped: false, meaning: 'Not counted for this report.' };
  const capped = counts.lookback > 0 && counts.decisions >= counts.lookback;
  const state = counts.decisions <= 0 ? 'no-decisions'
    : counts.partiallyInspected + counts.uninspected > 0 ? 'gaps'
    : counts.recorded < counts.decisions ? 'not-recorded'
    : 'inspected';
  return { state, counts, capped, meaning: INSPECTION_MEANING };
}

export interface ProtectionReport {
  schemaVersion: 1;
  generatedAt: string;
  snapshot: ProtectionSnapshot | null;
  freshness: 'current' | 'stale' | 'unknown';
  observation: { state: 'seen' | 'stale' | 'unknown'; at: string | null; meaning: string };
  verification: 'untested';
  bindingMode: ProtectionPolicyMode | 'mixed' | 'none' | 'unknown';
  configurationDrift: 'unknown';
  credentialBypass: 'unknown';
  networkBypass: 'unknown';
  failureModes: Array<{
    event: string;
    mode: FailureMode;
    result: 'blocks' | 'proceeds' | 'unverified';
    testedAt: string | null;
    evidence: string | null;
    applicability: 'runtime-reference-only';
    freshness: 'current' | 'stale' | 'unknown';
  }>;
  /** How the agent's recent decisions were inspected (`unknown` when not counted). */
  inspection: ProtectionInspection;
  limitations: string[];
}

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const exactKeys = (value: Record<string, unknown>, keys: readonly string[]) => Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
const member = <T extends string>(value: unknown, values: readonly T[]): value is T => typeof value === 'string' && values.some((v) => v === value);
// A version label: a dotted version (`1.2.3`) or a service release name (copilot-cloud-agent's `service-2026-10-15`, the
// form the pinned release matrix lists).
const version = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9.+_-]{0,95}$/.test(value);
export const isProtectionDate = (value: unknown): value is string => typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

/** Deliberately excludes paths, messages, credentials, arbitrary evidence and configuration contents. */
export function parseProtectionSnapshot(value: unknown): ProtectionSnapshot {
  const keys = ['schemaVersion', 'collectedAt', 'runtime', 'runtimeVersion', 'surface', 'os', 'installMode', 'swayantraVersion', 'configurationDigest', 'checks'];
  if (!isRecord(value) || !exactKeys(value, keys) || value.schemaVersion !== PROTECTION_SCHEMA_VERSION
    || !isProtectionDate(value.collectedAt) || !member(value.runtime, CAPABILITY_RUNTIMES)
    || !(value.runtimeVersion === null || version(value.runtimeVersion))
    || !member(value.surface, ['cli', 'ide', 'unknown'] as const) || !member(value.os, CAPABILITY_OS)
    || !member(value.installMode, PROTECTION_INSTALL_MODES) || !version(value.swayantraVersion)
    || !(value.configurationDigest === null || typeof value.configurationDigest === 'string' && /^[a-f0-9]{64}$/.test(value.configurationDigest))
    || !isRecord(value.checks) || !exactKeys(value.checks, PROTECTION_CHECKS)) {
    throw new Error('Invalid or unsupported protection snapshot');
  }
  const checks = {} as Record<ProtectionCheck, ProtectionConfigState>;
  for (const id of PROTECTION_CHECKS) {
    const state = value.checks[id];
    if (!member(state, PROTECTION_CONFIG_STATES)) throw new Error(`Invalid protection check: ${id}`);
    checks[id] = state;
  }
  return {
    schemaVersion: 1, collectedAt: value.collectedAt, runtime: value.runtime, runtimeVersion: value.runtimeVersion,
    surface: value.surface, os: value.os, installMode: value.installMode, swayantraVersion: value.swayantraVersion,
    configurationDigest: value.configurationDigest, checks,
  };
}

export interface ProtectionReportOptions {
  now: Date;
  /** Reuse the caller's existing heartbeat freshness policy; no new business default. */
  freshnessMs: number;
  observedAt?: string | null;
  capabilities?: CapabilitiesFile;
  bindingModes?: readonly ProtectionPolicyMode[];
  /** The server's count of the agent's recent decisions by inspection state; absent: `unknown`. */
  inspection?: ProtectionInspectionCounts | null;
}

export function deriveProtectionReport(snapshot: ProtectionSnapshot | null, options: ProtectionReportOptions): ProtectionReport {
  const now = options.now.getTime();
  if (!Number.isFinite(now) || !Number.isFinite(options.freshnessMs) || options.freshnessMs <= 0) throw new Error('Invalid protection report clock or freshness');
  const recent = (at: string) => isProtectionDate(at) && Date.parse(at) <= now && now - Date.parse(at) <= options.freshnessMs;
  const freshness = !snapshot || Date.parse(snapshot.collectedAt) > now ? 'unknown' : recent(snapshot.collectedAt) ? 'current' : 'stale';
  const observed = options.observedAt;
  const validObserved = isProtectionDate(observed) && Date.parse(observed) <= now;
  const modes = new Set(options.bindingModes);
  const bindingMode = options.bindingModes === undefined ? 'unknown' : modes.size === 0 ? 'none' : modes.size === 1 ? options.bindingModes[0]! : 'mixed';
  const report: ProtectionReport = {
    schemaVersion: 1, generatedAt: options.now.toISOString(), snapshot, freshness,
    observation: {
      state: validObserved ? recent(observed) ? 'seen' : 'stale' : 'unknown',
      at: validObserved ? observed : null,
      meaning: 'A control-plane heartbeat or signed request was seen; this does not prove a tool call was enforced.',
    },
    verification: 'untested', bindingMode, configurationDrift: 'unknown', credentialBypass: 'unknown', networkBypass: 'unknown', failureModes: [],
    inspection: protectionInspection(options.inspection),
    limitations: [
      'Doctor findings are device self-reports, not hardware attestation or proof against the same OS user.',
      'Configured controls and observed heartbeats do not prove blocking. Binding modes, when known by the server, still depend on resource/workspace context and do not prove an execution outcome. Observe and warn do not block.',
      'Credential restrictions do not prove absence of alternate credentials; direct network access has not been tested.',
      'Runtime reference measurements do not certify this installation: the recorded tests lack an exact Govern Agents binary and configuration binding.',
      'Disconnection and offline-bundle expiry behavior on this installation are untested.',
      'Only calls reaching configured hooks, the MCP gateway or the egress endpoint are governed; alternate execution paths are not proven covered.',
      'Configuration drift is unknown: this latest-only snapshot does not establish a trusted previous baseline.',
      'Missing-binary, crash, signal, timeout, invalid-output and explicit-deny behavior is unknown unless an exact runtime-reference measurement is listed.',
    ],
  };
  
  const inspectionLine = inspectionLimitation(report.inspection);
  if (inspectionLine) report.limitations.push(inspectionLine);
  if (!snapshot) { report.limitations.unshift('No doctor snapshot has been submitted for this agent.'); return report; }
  if (freshness !== 'current') report.limitations.unshift('The snapshot is stale or has an invalid future timestamp; rerun doctor.');
  const mode = snapshot.installMode;
  if (mode === 'unknown' || snapshot.runtimeVersion === null || snapshot.surface === 'unknown') return report;
  const runtime = (options.capabilities ?? CAPABILITIES).runtimes[snapshot.runtime];
  const entry = snapshot.surface === 'ide' ? runtime?.ide?.versions[snapshot.runtimeVersion] : runtime?.versions[snapshot.runtimeVersion];
  // In-range or newest-version fallback would misrepresent the installed version.
  const observations = entry?.failureModes?.[mode];
  for (const [key, modes] of Object.entries(observations ?? {})) {
    const event = parseFailureKey(key);
    if (!event || event.os !== snapshot.os || event.harness !== null) continue;
    for (const failure of FAILURE_MODES) {
      const observation = modes[failure];
      const measured = observation && observation.os === snapshot.os && isProtectionDate(`${observation.date}T00:00:00.000Z`)
        && Date.parse(`${observation.date}T00:00:00.000Z`) <= now && observation.evidence && observation.measuredBy
        && (observation.value === 'blocks' || observation.value === 'proceeds');
      report.failureModes.push({
        event: event.eventId, mode: failure, result: measured ? observation.value as 'blocks' | 'proceeds' : 'unverified',
        testedAt: measured ? observation.date : null, evidence: measured ? observation.evidence! : null,
        applicability: 'runtime-reference-only',
        freshness: measured ? recent(`${observation.date}T00:00:00.000Z`) ? 'current' : 'stale' : 'unknown',
      });
    }
  }
  return report;
}

/** The limitation line for an inspection summary that is not a clean, complete count (null otherwise). */
function inspectionLimitation(i: ProtectionInspection): string | null {
  const c = i.counts;
  if (!c) return null;
  const scope = `the ${i.capped ? `newest ${c.lookback}` : `${c.decisions}`} decisions since ${c.since}`;
  if (i.state === 'no-decisions') return `No decision was recorded for this agent since ${c.since}, so nothing was inspected; inspection coverage is unknown, not clean.`;
  if (i.state === 'gaps') return `${c.partiallyInspected + c.uninspected} of ${scope} were not inspected in full (${c.partiallyInspected} partially inspected, ${c.uninspected} uninspected; the latest at ${c.lastGapAt ?? 'an unknown time'}): a scan passed its budget or the classifier could not read part of the call. Each decision's inspection record names why.`;
  if (i.state === 'not-recorded') return `${c.decisions - c.recorded} of ${scope} were recorded before the inspection record existed, so whether they were inspected in full is not recorded.`;
  return null;
}
