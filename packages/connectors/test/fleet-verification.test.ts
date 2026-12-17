/**
 * Fleet verification: the per-install verdict and its remediation (pure). The cases the plan
 * names: stale and expired status, mismatched version, unavailable data, drift after update, and the remediation each
 * state offers. No data never reads as current.
 */
import { describe, expect, it } from 'bun:test';
import {
  assessFleetInstall,
  buildFleetRemediation,
  CAPABILITIES,
  FLEET_STATUSES,
  formatFleetRemediation,
  isQualifiedVersion,
  parseProtectionSnapshot,
  qualifiedVersions,
  type FleetAssessmentInput,
  type ProtectionSnapshot,
} from '../src/index';

const now = new Date('2026-11-20T12:00:00.000Z');
const QUALIFIED = qualifiedVersions('claude-code', 'cli')[0]!;
const hoursAgo = (h: number) => new Date(now.getTime() - h * 3_600_000).toISOString();
const snapshot = (over: Partial<ProtectionSnapshot> = {}): ProtectionSnapshot => ({
  schemaVersion: 1, collectedAt: hoursAgo(1), runtime: 'claude-code', runtimeVersion: QUALIFIED,
  surface: 'cli', os: 'darwin', installMode: 'user', swayantraVersion: '0.4.2', configurationDigest: null,
  checks: { 'hook-config': 'present', 'hook-registration': 'present', 'managed-config': 'unknown', daemon: 'unknown', 'credential-helpers': 'unknown', 'credential-restrictions': 'unknown', 'project-overrides': 'unknown' },
  ...over,
});
const thresholds = { staleAfterHours: 168, expireAfterDays: 30, expectedSwayantraVersion: null };
const assess = (over: Partial<FleetAssessmentInput> = {}) => assessFleetInstall({ runtime: 'claude-code', snapshot: snapshot(), history: null, canReport: true, now, thresholds, availability: { ownerReachable: true }, ...over });

describe('the pinned release matrix', () => {
  it('lists exact versions only, per runtime and surface', () => {
    expect(qualifiedVersions('claude-code', 'cli')).toEqual(Object.keys(CAPABILITIES.runtimes['claude-code'].versions));
    expect(isQualifiedVersion('claude-code', 'cli', QUALIFIED)).toBe(true);
    expect(isQualifiedVersion('claude-code', 'cli', `${QUALIFIED}9`)).toBe(false);
    expect(isQualifiedVersion('claude-code', 'unknown', QUALIFIED)).toBeNull();
    expect(isQualifiedVersion('claude-code', 'cli', null)).toBeNull();
  });
});

describe('fleet states', () => {
  it('current: measured recently on a qualified version with no failing check', () => {
    const a = assess();
    expect(a).toMatchObject({ status: 'current', flags: ['current'], qualifiedVersion: true, drift: [], failingChecks: [] });
    expect(a.ageHours).toBe(1);
    expect(a.remediation.nextSteps).toEqual([]);
  });

  it('stale and expired by the measurement\'s age, and expired when the agent can no longer report', () => {
    expect(assess({ snapshot: snapshot({ collectedAt: hoursAgo(169) }) })).toMatchObject({ status: 'stale', flags: ['stale'] });
    expect(assess({ snapshot: snapshot({ collectedAt: hoursAgo(31 * 24) }) })).toMatchObject({ status: 'expired', expiredBecause: ['measurement-age'] });
    expect(assess({ canReport: false })).toMatchObject({ status: 'expired', expiredBecause: ['cannot-report'] });
    // The windows are the tenant's: a shorter one turns the same measurement stale.
    expect(assess({ thresholds: { ...thresholds, staleAfterHours: 1 }, snapshot: snapshot({ collectedAt: hoursAgo(2) }) }).status).toBe('stale');
  });

  it('a snapshot signed by a key revoked since no longer counts, even after re-enrolling (F1)', () => {
    // K1 signed the snapshot, then was revoked; the agent was re-enrolled with K2 (it can report).
    expect(assess({ signerActive: false })).toMatchObject({ status: 'expired', expiredBecause: ['signer-revoked'] });
    expect(assess({ signerActive: false }).remediation.nextSteps).toContain('rerun-doctor');
    expect(assess({ signerActive: true }).status).toBe('current');
    // Not known (an older caller): unchanged.
    expect(assess({ signerActive: null }).status).toBe('current');
    expect(assess().status).toBe('current');
  });

  it('says why an install is unknown, and marks a managed install or IDE surface not measurable yet, never current (F2)', () => {
    const ide = assess({ snapshot: snapshot({ surface: 'unknown', runtimeVersion: null }) });
    expect(ide).toMatchObject({ status: 'unknown', unknownBecause: ['no-version', 'surface-not-measured'], notMeasurable: true });
    expect(ide.remediation).toMatchObject({ nextSteps: [], limitations: ['not-measurable-yet', 'self-report-not-attestation'] });
    const managed = assess({ snapshot: snapshot({ installMode: 'unknown' }), machineInstallMode: 'managed' });
    expect(managed).toMatchObject({ status: 'unknown', unknownBecause: ['managed-install-not-measured'], notMeasurable: true });
    // The same unknown install mode on a non-managed machine is a fault the owner can fix.
    const unmanaged = assess({ snapshot: snapshot({ installMode: 'unknown' }), machineInstallMode: 'user' });
    expect(unmanaged).toMatchObject({ status: 'unknown', unknownBecause: ['install-mode'], notMeasurable: false });
    expect(unmanaged.remediation.nextSteps).toContain('rerun-doctor');
    // Any other problem as well: measurable and acted on.
    expect(assess({ snapshot: snapshot({ installMode: 'unknown', checks: { ...snapshot().checks, daemon: 'missing' } }), machineInstallMode: 'managed' }).notMeasurable).toBe(false);
    expect(assess().notMeasurable).toBe(false);
  });

  it('accepts a service release name as a runtime version, as the pinned matrix lists it (F2)', () => {
    expect(parseProtectionSnapshot({ ...snapshot({ runtime: 'copilot-cloud-agent' }), runtimeVersion: 'service-2026-10-15' }).runtimeVersion).toBe('service-2026-10-15');
    expect(() => parseProtectionSnapshot({ ...snapshot(), runtimeVersion: '-1' })).toThrow();
  });

  it('unavailable data is missing or unknown, never current', () => {
    expect(assess({ snapshot: null })).toMatchObject({ status: 'missing', measuredAt: null, ageHours: null, qualifiedVersion: null });
    expect(assess({ snapshot: null, unreadable: true }).status).toBe('unknown');
    expect(assess({ snapshot: snapshot({ collectedAt: '2026-11-21T12:00:00.000Z' }) }).flags).toContain('unknown');
    expect(assess({ snapshot: snapshot({ runtimeVersion: null }) }).status).toBe('unknown');
    expect(assess({ snapshot: snapshot({ surface: 'unknown' }) }).status).toBe('unknown');
    expect(assess({ snapshot: snapshot({ installMode: 'unknown' }) }).status).toBe('unknown');
    expect(assess({ snapshot: snapshot({ runtime: 'cursor' }) }).status).toBe('unknown');
    for (const input of [{ snapshot: null }, { snapshot: null, unreadable: true }, { canReport: false }, { snapshot: snapshot({ runtimeVersion: null }) }]) {
      expect(assess(input).flags).not.toContain('current');
    }
  });

  it('mismatched version: a runtime version the matrix does not list, or not the expected Govern Agents version', () => {
    expect(assess({ snapshot: snapshot({ runtimeVersion: '9.9.9' }) })).toMatchObject({ status: 'mismatched-version', qualifiedVersion: false });
    expect(assess({ thresholds: { ...thresholds, expectedSwayantraVersion: '0.5.0' } })).toMatchObject({ status: 'mismatched-version', qualifiedVersion: true });
    expect(assess({ thresholds: { ...thresholds, expectedSwayantraVersion: '0.4.2' } }).status).toBe('current');
  });

  it('drift after an update: flagged when the new version is not qualified, recorded but fine when it is', () => {
    const history = { previousRuntimeVersion: QUALIFIED, previousSwayantraVersion: '0.4.2', versionChangedAt: hoursAgo(2), requalificationVersion: null };
    const drifted = assess({ snapshot: snapshot({ runtimeVersion: '9.9.9' }), history });
    expect(drifted).toMatchObject({ status: 'drifted', flags: ['drifted', 'mismatched-version'], drift: [{ kind: 'runtime-version', from: QUALIFIED, to: '9.9.9', qualified: false }] });
    const back = assess({ snapshot: snapshot(), history: { ...history, previousRuntimeVersion: '9.9.9' } });
    expect(back).toMatchObject({ status: 'current', drift: [{ kind: 'runtime-version', from: '9.9.9', to: QUALIFIED, qualified: true }] });
    const cli = assess({ snapshot: snapshot({ swayantraVersion: '0.5.0' }), history, thresholds: { ...thresholds, expectedSwayantraVersion: '0.4.2' } });
    expect(cli.flags).toEqual(['drifted', 'mismatched-version']);
    expect(cli.drift).toEqual([{ kind: 'swayantra-version', from: '0.4.2', to: '0.5.0', at: history.versionChangedAt, qualified: false }]);
  });

  it('needs attention when a protection check reads missing or invalid', () => {
    const a = assess({ snapshot: snapshot({ checks: { ...snapshot().checks, 'hook-config': 'missing', 'hook-registration': 'invalid' } }) });
    expect(a).toMatchObject({ status: 'needs-attention', failingChecks: ['hook-config', 'hook-registration'] });
  });

  it('lists every flag, most severe first', () => {
    const a = assess({ canReport: false, snapshot: snapshot({ collectedAt: hoursAgo(200), runtimeVersion: '9.9.9', checks: { ...snapshot().checks, daemon: 'missing' } }) });
    expect(a.flags).toEqual(['expired', 'stale', 'mismatched-version', 'needs-attention']);
    expect(a.status).toBe('expired');
    expect(FLEET_STATUSES[0]).toBe('missing');
  });

  it('an install that never reported and can no longer report: missing (the more severe), expired flagged too, no age (RC2 FV-01)', () => {
    const a = assess({ snapshot: null, canReport: false });
    expect(a).toMatchObject({ status: 'missing', flags: ['missing', 'expired'], expiredBecause: ['cannot-report'], ageHours: null, measuredAt: null });
    // Both flags' steps are offered: reinstall (a new signing key) as well as the missing install's steps.
    expect(a.remediation.nextSteps).toEqual(['notify-owner', 'rerun-doctor', 'reinstall']);
  });
});

describe('remediation (the M5 rules: closed steps, only what is available)', () => {
  it('offers the steps each state calls for', () => {
    expect(assess({ snapshot: null }).remediation.nextSteps).toEqual(['notify-owner', 'rerun-doctor']);
    expect(assess({ snapshot: snapshot({ collectedAt: hoursAgo(200) }) }).remediation.nextSteps).toEqual(['notify-owner', 'rerun-doctor']);
    expect(assess({ canReport: false }).remediation.nextSteps).toEqual(['notify-owner', 'rerun-doctor', 'reinstall']);
    expect(assess({ snapshot: snapshot({ runtimeVersion: '9.9.9' }) }).remediation.nextSteps).toEqual(['notify-owner', 'reinstall', 'requalify-version']);
    expect(assess({ snapshot: snapshot({ checks: { ...snapshot().checks, 'hook-config': 'missing' } }) }).remediation.nextSteps).toEqual(['notify-owner', 'rerun-doctor', 'reinstall']);
  });

  it('falls back to contact-admin without a reachable owner, and never asks twice for one requalification', () => {
    const noOwner = assess({ snapshot: null, availability: { ownerReachable: false } }).remediation;
    expect(noOwner.nextSteps).toEqual(['contact-admin']);
    const pending = assess({ snapshot: snapshot({ runtimeVersion: '9.9.9' }), availability: { ownerReachable: true, requalificationPending: true } }).remediation;
    expect(pending.nextSteps).not.toContain('requalify-version');
    // An expected-GovernAgents mismatch alone is not a runtime requalification.
    expect(assess({ thresholds: { ...thresholds, expectedSwayantraVersion: '0.5.0' } }).remediation.nextSteps).toEqual(['notify-owner', 'reinstall']);
  });

  it('says what it is and is not, in fixed text', () => {
    const r = buildFleetRemediation({ status: 'drifted', flags: ['drifted'], qualifiedVersion: false, drift: [{ kind: 'runtime-version', from: '1', to: '2', at: null, qualified: false }] }, { ownerReachable: true });
    expect(r).toMatchObject({ schemaVersion: 1, limitations: ['device-action-required', 'requalification-is-a-lab-run', 'self-report-not-attestation'] });
    expect(formatFleetRemediation(r)[1]).toBe('- send the install\'s owner a notice with what to do');
    expect(assess().remediation.limitations).toEqual(['self-report-not-attestation']);
  });
});
