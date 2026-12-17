/**
 * Fleet verification ("Fleet verification"): the pure half.
 *
 * It extends the protection report (M1, ./protection.ts) from one snapshot per agent to a verdict per install
 * (device, runtime, install mode). The rules, after an earlier product's "no data never reads as healthy":
 *
 *   missing             an enrolled coding agent that never sent a protection snapshot;
 *   expired             the last measurement is older than the expiry window, or the agent can no longer report (no
 *                       active, unexpired signing key);
 *   unknown             a snapshot that cannot be judged: no runtime version, an unknown surface or install mode, a
 *                       future timestamp, or a runtime other than the agent's;
 *   stale               the last measurement is older than the staleness window;
 *   drifted             the runtime (or Govern Agents) version changed since the previous measurement and the new version
 *                       is not in the pinned release matrix (the capability registry's exact versions);
 *   mismatched-version  the measured runtime version is not in the pinned release matrix, or Govern Agents is not the
 *                       version the tenant expects (when it set one);
 *   needs-attention     a protection check reads missing or invalid;
 *   current             measured within the window, on a qualified version, with no failing check. Still a device
 *                       self-report, never proof of enforcement (`verification: 'untested'` stays).
 *
 * Every applicable flag is listed; `status` is the most severe. The windows are tenant settings with plan-catalog
 * defaults and only ever warn: nothing here blocks an agent.
 *
 * Remediation reuses the M5 contract's rules (./hooks/remediation.ts): a closed list of steps, each offered only when
 * the caller has established it is available, fixed text, explicit limitations, never a command line, URL or token
 * taken from input. `repair-install` and `contact-admin` keep M5's meaning; the fleet steps add who acts.
 *
 * Pure: no I/O. The managed-inventory (MDM) source is an interface for later (`ManagedInventorySource`).
 */
import { CAPABILITIES, type CapabilitiesFile, type CapabilityRuntime } from './capabilities';
import { isProtectionDate, PROTECTION_CHECKS, type ProtectionSnapshot } from './protection';
import type { RemediationStep } from './hooks/remediation';

export const FLEET_STATUSES = ['missing', 'expired', 'unknown', 'stale', 'drifted', 'mismatched-version', 'needs-attention', 'current'] as const;
export type FleetStatus = (typeof FLEET_STATUSES)[number];

/** Most severe first; `current` only when nothing else applies. */
const SEVERITY: Readonly<Record<FleetStatus, number>> = Object.freeze({
  missing: 0, expired: 1, unknown: 2, stale: 3, drifted: 4, 'mismatched-version': 5, 'needs-attention': 6, current: 7,
});

export interface FleetThresholds {
  /** A measurement older than this is stale (warns only). */
  staleAfterHours: number;
  /** A measurement older than this has expired (warns only). */
  expireAfterDays: number;
  /** The Govern Agents version the tenant expects every install to run; null checks nothing. */
  expectedSwayantraVersion: string | null;
}

/** What the server keeps per install between measurements (the previous versions, for drift). */
export interface FleetInstallHistory {
  previousRuntimeVersion: string | null;
  previousSwayantraVersion: string | null;
  /** When the runtime or Govern Agents version last changed between two measurements. */
  versionChangedAt: string | null;
  /** The version a requalification was requested for, when one was. */
  requalificationVersion: string | null;
}

export interface FleetAssessmentInput {
  /** The agent's runtime (an enrolled coding agent's `runtime_kind`). */
  runtime: CapabilityRuntime;
  snapshot: ProtectionSnapshot | null;
  /** A stored snapshot exists but no longer parses: `unknown`, never `missing` and never healthy. */
  unreadable?: boolean;
  history: FleetInstallHistory | null;
  /** The agent still holds an active, unexpired signing key (it can report). */
  canReport: boolean;
  /**
   * Whether the key that signed the stored snapshot is still active and unexpired. false: the snapshot
   * no longer counts (`expired`, `signer-revoked`), even when the agent was re-enrolled with a new key. Absent or null:
   * not known (an older caller); ignored.
   */
  signerActive?: boolean | null;
  now: Date;
  thresholds: FleetThresholds;
  capabilities?: CapabilitiesFile;
  /** What the caller established is available for remediation (default: no reachable owner). */
  availability?: FleetRemediationAvailability;
  /** The machine record's install mode (`managed` for an MDM install), to tell a managed install from an unknown one. */
  machineInstallMode?: string | null;
}

/** Why `unknown` applies, when it does. */
export const FLEET_UNKNOWN_REASONS = ['unreadable', 'invalid-time', 'runtime-mismatch', 'no-version', 'surface-not-measured', 'install-mode', 'managed-install-not-measured'] as const;
export type FleetUnknownReason = (typeof FLEET_UNKNOWN_REASONS)[number];
/**
 * Reasons that are the measurement's limits today, not a fault on the device: the doctor cannot yet prove an IDE
 * surface's version or a runtime's managed hooks. An install unknown only for these is
 * `notMeasurable`: still `unknown` (never current), but no owner is asked to fix it.
 */
const NOT_MEASURABLE_REASONS: ReadonlySet<FleetUnknownReason> = new Set(['surface-not-measured', 'managed-install-not-measured', 'no-version']);

export const FLEET_DRIFT_KINDS = ['runtime-version', 'swayantra-version'] as const;
export interface FleetDrift {
  kind: (typeof FLEET_DRIFT_KINDS)[number];
  from: string;
  to: string;
  at: string | null;
  /** The new version is in the pinned release matrix (an update to a qualified version is not a problem). */
  qualified: boolean;
}

export interface FleetAssessment {
  status: FleetStatus;
  flags: FleetStatus[];
  /** Why `expired` applies, when it does. */
  expiredBecause: Array<'measurement-age' | 'cannot-report' | 'signer-revoked'>;
  /** Why `unknown` applies, when it does. */
  unknownBecause: FleetUnknownReason[];
  /** Unknown only because the measurement cannot yet cover this install (a managed install, an IDE surface); see F2. */
  notMeasurable: boolean;
  measuredAt: string | null;
  /** Hours since the measurement; null without one. */
  ageHours: number | null;
  runtimeVersion: string | null;
  swayantraVersion: string | null;
  /** The runtime version is one the pinned release matrix lists for this runtime and surface; null when unknown. */
  qualifiedVersion: boolean | null;
  drift: FleetDrift[];
  /** Protection checks that read missing or invalid. */
  failingChecks: string[];
  remediation: FleetRemediation;
}

/** The exact versions the pinned release matrix lists for a runtime and surface. No nearest-version fallback. */
export function qualifiedVersions(runtime: CapabilityRuntime, surface: 'cli' | 'ide' | 'unknown', capabilities: CapabilitiesFile = CAPABILITIES): string[] {
  const entry = capabilities.runtimes[runtime];
  if (!entry || surface === 'unknown') return [];
  const versions = surface === 'ide' ? entry.ide?.versions : entry.versions;
  return Object.keys(versions ?? {});
}

export function isQualifiedVersion(runtime: CapabilityRuntime, surface: 'cli' | 'ide' | 'unknown', version: string | null, capabilities: CapabilitiesFile = CAPABILITIES): boolean | null {
  if (version === null || surface === 'unknown') return null;
  return qualifiedVersions(runtime, surface, capabilities).includes(version);
}

const HOUR = 3_600_000;

/** The verdict for one install (see the header). */
export function assessFleetInstall(input: FleetAssessmentInput): FleetAssessment {
  const now = input.now.getTime();
  const { thresholds } = input;
  const flags = new Set<FleetStatus>();
  const expiredBecause: FleetAssessment['expiredBecause'] = [];
  const unknownBecause: FleetUnknownReason[] = [];
  const unknownFor = (reason: FleetUnknownReason) => { flags.add('unknown'); unknownBecause.push(reason); };
  const drift: FleetDrift[] = [];
  const failingChecks: string[] = [];
  const s = input.snapshot;
  let measuredAt: string | null = null;
  let ageHours: number | null = null;
  let qualified: boolean | null = null;

  if (!input.canReport) {
    flags.add('expired');
    expiredBecause.push('cannot-report');
  }
  if (!s) {
    if (input.unreadable) unknownFor('unreadable');
    else flags.add('missing');
  } else {
    // F1: a snapshot signed by a key that was revoked or expired since no longer speaks for the install.
    if (input.signerActive === false) {
      flags.add('expired');
      expiredBecause.push('signer-revoked');
    }
    const valid = isProtectionDate(s.collectedAt) && Date.parse(s.collectedAt) <= now;
    if (!valid) unknownFor('invalid-time');
    else {
      measuredAt = s.collectedAt;
      ageHours = Math.max(0, (now - Date.parse(s.collectedAt)) / HOUR);
      if (thresholds.expireAfterDays > 0 && ageHours > thresholds.expireAfterDays * 24) {
        flags.add('expired');
        expiredBecause.push('measurement-age');
      } else if (thresholds.staleAfterHours > 0 && ageHours > thresholds.staleAfterHours) flags.add('stale');
    }
    if (s.runtime !== input.runtime) unknownFor('runtime-mismatch');
    if (s.runtimeVersion === null) unknownFor('no-version');
    if (s.surface === 'unknown') unknownFor('surface-not-measured');
    if (s.installMode === 'unknown') unknownFor(input.machineInstallMode === 'managed' ? 'managed-install-not-measured' : 'install-mode');
    qualified = s.runtime === input.runtime ? isQualifiedVersion(s.runtime, s.surface, s.runtimeVersion, input.capabilities) : null;
    if (qualified === false) flags.add('mismatched-version');
    if (thresholds.expectedSwayantraVersion && s.swayantraVersion !== thresholds.expectedSwayantraVersion) flags.add('mismatched-version');
    const h = input.history;
    if (h?.previousRuntimeVersion && s.runtimeVersion && h.previousRuntimeVersion !== s.runtimeVersion) {
      drift.push({ kind: 'runtime-version', from: h.previousRuntimeVersion, to: s.runtimeVersion, at: h.versionChangedAt, qualified: qualified === true });
    }
    if (h?.previousSwayantraVersion && h.previousSwayantraVersion !== s.swayantraVersion) {
      const ok = !thresholds.expectedSwayantraVersion || s.swayantraVersion === thresholds.expectedSwayantraVersion;
      drift.push({ kind: 'swayantra-version', from: h.previousSwayantraVersion, to: s.swayantraVersion, at: h.versionChangedAt, qualified: ok });
    }
    if (drift.some((d) => !d.qualified)) flags.add('drifted');
    for (const id of PROTECTION_CHECKS) if (s.checks[id] === 'missing' || s.checks[id] === 'invalid') failingChecks.push(id);
    if (failingChecks.length) flags.add('needs-attention');
  }
  if (!flags.size) flags.add('current');
  const ordered = [...flags].sort((a, b) => SEVERITY[a] - SEVERITY[b]);
  const notMeasurable = ordered.length === 1 && ordered[0] === 'unknown' && unknownBecause.length > 0
    && unknownBecause.every((r) => NOT_MEASURABLE_REASONS.has(r))
    && unknownBecause.some((r) => r === 'surface-not-measured' || r === 'managed-install-not-measured');
  const assessment: Omit<FleetAssessment, 'remediation'> = {
    status: ordered[0]!,
    flags: ordered,
    expiredBecause,
    unknownBecause,
    notMeasurable,
    measuredAt,
    ageHours: ageHours === null ? null : Math.round(ageHours * 10) / 10,
    runtimeVersion: s?.runtimeVersion ?? null,
    swayantraVersion: s?.swayantraVersion ?? null,
    qualifiedVersion: qualified,
    drift,
    failingChecks,
  };
  return { ...assessment, remediation: buildFleetRemediation(assessment, input.availability ?? { ownerReachable: false }) };
}

// ---------------------------------------------------------------------------
// Remediation (the M5 contract's rules, for installs)
// ---------------------------------------------------------------------------

/**
 * The closed list of fleet steps. Who acts: the install's owner on the device (`rerun-doctor`, `reinstall`), an admin in
 * the console (`requalify-version`, `notify-owner`), or anyone (`contact-admin`, M5's own step).
 */
export const FLEET_REMEDIATION_STEPS = ['notify-owner', 'rerun-doctor', 'reinstall', 'requalify-version', 'contact-admin'] as const;
export type FleetRemediationStep = (typeof FLEET_REMEDIATION_STEPS)[number];

/** The M5 step each fleet step corresponds to, so surfaces that already render M5 can show it. */
export const FLEET_STEP_M5: Readonly<Record<FleetRemediationStep, RemediationStep | null>> = Object.freeze({
  'notify-owner': null,
  'rerun-doctor': 'repair-install',
  reinstall: 'repair-install',
  'requalify-version': 'contact-admin',
  'contact-admin': 'contact-admin',
});

/** Steps an admin can run from the console with one click (each owner step is delivered as a notice to the owner). */
export const FLEET_ONE_CLICK_STEPS: readonly FleetRemediationStep[] = Object.freeze(['notify-owner', 'rerun-doctor', 'reinstall', 'requalify-version']);

export const FLEET_REMEDIATION_LIMITATIONS = [
  'device-action-required',
  'self-report-not-attestation',
  'requalification-is-a-lab-run',
  'not-measurable-yet',
] as const;
export type FleetRemediationLimitation = (typeof FLEET_REMEDIATION_LIMITATIONS)[number];

export interface FleetRemediation {
  schemaVersion: 1;
  status: FleetStatus;
  safeSummary: string;
  nextSteps: FleetRemediationStep[];
  limitations: FleetRemediationLimitation[];
}

const SUMMARIES: Readonly<Record<FleetStatus, string>> = Object.freeze({
  missing: 'No protection snapshot has ever arrived from this install, so its protection is unknown.',
  expired: 'The last measurement is too old to count, its signing key was revoked since, or this install can no longer report.',
  unknown: 'The last snapshot cannot be judged (no version, surface or install mode, or an invalid time).',
  stale: 'The last measurement is older than the staleness window.',
  drifted: 'The runtime or Govern Agents version changed since the last measurement to one that is not qualified.',
  'mismatched-version': 'This install runs a version the pinned release matrix does not list, or not the expected Govern Agents version.',
  'needs-attention': 'A protection check on this install reads missing or invalid.',
  current: 'Measured recently on a qualified version with no failing check. This is a device self-report, not proof of enforcement.',
});

const NOT_MEASURABLE_SUMMARY = 'Not measurable yet: Govern Agents cannot yet prove the protection of a managed (MDM) install or an IDE surface from a device self-report, so this install reads unknown by design, not as a fault.';

const STEP_TEXT: Readonly<Record<FleetRemediationStep, string>> = Object.freeze({
  'notify-owner': 'send the install\'s owner a notice with what to do',
  'rerun-doctor': 'the owner runs `governagents doctor --upload-protection` on the device',
  reinstall: 'the owner reinstalls or repairs Govern Agents (`governagents init`, `governagents update`, or the managed package)',
  'requalify-version': 'request a requalification run for this runtime version',
  'contact-admin': 'contact an administrator',
});

/** The steps each status calls for, before availability is applied. */
const STEPS_FOR: Readonly<Record<FleetStatus, readonly FleetRemediationStep[]>> = Object.freeze({
  missing: ['rerun-doctor', 'notify-owner'],
  expired: ['rerun-doctor', 'reinstall', 'notify-owner'],
  unknown: ['rerun-doctor', 'reinstall', 'notify-owner'],
  stale: ['rerun-doctor', 'notify-owner'],
  drifted: ['requalify-version', 'reinstall', 'notify-owner'],
  'mismatched-version': ['requalify-version', 'reinstall', 'notify-owner'],
  'needs-attention': ['reinstall', 'rerun-doctor', 'notify-owner'],
  current: [],
});

export interface FleetRemediationAvailability {
  /** The install has an active owner with an address the notice can reach. */
  ownerReachable: boolean;
  /** A requalification is already requested for the measured version (not offered twice). */
  requalificationPending?: boolean;
}

/**
 * The remediation for an assessment: the union of the steps its flags call for, intersected with what the caller
 * established is available. Without a reachable owner, the owner steps fall back to `contact-admin`.
 */
export function buildFleetRemediation(a: Pick<FleetAssessment, 'status' | 'flags' | 'qualifiedVersion' | 'drift'> & { notMeasurable?: boolean }, availability: FleetRemediationAvailability): FleetRemediation {
  if (a.notMeasurable) {
    // F2: nothing on the device to fix; the measurement does not cover this install yet.
    return { schemaVersion: 1, status: a.status, safeSummary: NOT_MEASURABLE_SUMMARY, nextSteps: [], limitations: ['not-measurable-yet', 'self-report-not-attestation'] };
  }
  const wanted = new Set<FleetRemediationStep>();
  for (const flag of a.flags) for (const step of STEPS_FOR[flag]) wanted.add(step);
  const versionProblem = a.qualifiedVersion === false || a.drift.some((d) => d.kind === 'runtime-version' && !d.qualified);
  if (!versionProblem || availability.requalificationPending) wanted.delete('requalify-version');
  if (!availability.ownerReachable) {
    const hadOwnerStep = wanted.delete('notify-owner') || wanted.has('rerun-doctor') || wanted.has('reinstall');
    wanted.delete('rerun-doctor');
    wanted.delete('reinstall');
    if (hadOwnerStep) wanted.add('contact-admin');
  }
  const nextSteps = FLEET_REMEDIATION_STEPS.filter((s) => wanted.has(s));
  const limitations: FleetRemediationLimitation[] = [];
  if (nextSteps.some((s) => s === 'rerun-doctor' || s === 'reinstall' || s === 'notify-owner')) limitations.push('device-action-required');
  if (nextSteps.includes('requalify-version')) limitations.push('requalification-is-a-lab-run');
  limitations.push('self-report-not-attestation');
  return { schemaVersion: 1, status: a.status, safeSummary: SUMMARIES[a.status], nextSteps, limitations };
}

/** One line per step, fixed text only. */
export function formatFleetRemediation(r: FleetRemediation): string[] {
  return [r.safeSummary, ...r.nextSteps.map((s) => `- ${STEP_TEXT[s]}`)];
}

export function fleetStepText(step: FleetRemediationStep): string {
  return STEP_TEXT[step];
}

// ---------------------------------------------------------------------------
// The managed inventory (MDM), for later
// ---------------------------------------------------------------------------

/** One device a managed-inventory source lists (an MDM's device record, minimized). */
export interface ManagedInventoryDevice {
  /** The source's own stable device id. */
  deviceId: string;
  /** The Govern Agents machine this device is, when the source can say (`agent_machines.id`). */
  machineId: string | null;
  os: 'linux' | 'darwin' | 'windows' | 'unknown';
  /** Runtimes the source reports as installed, by capability id. */
  runtimes: CapabilityRuntime[];
  lastCheckIn: string | null;
}

/**
 * A source of the devices a company manages (Intune, Jamf, Kandji, …). Not connected yet: fleet verification reads
 * enrolled agents and their snapshots only, and reports `inventory: 'not-connected'`. Once a source is approved, a
 * device it lists with no enrolled install is the "expected but missing" case the report will show.
 */
export interface ManagedInventorySource {
  kind: 'mdm';
  name: string;
  listDevices(): Promise<ManagedInventoryDevice[]>;
}
