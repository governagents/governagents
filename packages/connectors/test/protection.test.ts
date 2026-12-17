import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, PROTECTION_CHECKS, deriveProtectionReport, parseProtectionSnapshot, protectionInspection, type ProtectionInspectionCounts, type ProtectionSnapshot } from '../src/index';

const now = new Date('2026-11-01T12:00:00.000Z');
const options = { now, freshnessMs: 7 * 86_400_000 };
const snapshot = (over: Partial<ProtectionSnapshot> = {}): ProtectionSnapshot => ({
  schemaVersion: 1, collectedAt: now.toISOString(), runtime: 'claude-code', runtimeVersion: '2.1.299',
  surface: 'cli', os: 'linux', installMode: 'user', swayantraVersion: '0.1.0', configurationDigest: null,
  checks: { 'hook-config': 'present', 'hook-registration': 'present', 'managed-config': 'unknown', daemon: 'unknown', 'credential-helpers': 'unknown', 'credential-restrictions': 'unknown', 'project-overrides': 'unknown' },
  ...over,
});

describe('protection snapshot privacy and schema', () => {
  it('accepts and copies only a bounded, versioned set of facts', () => {
    const input = snapshot();
    expect(parseProtectionSnapshot(input)).toEqual(input);
    expect(parseProtectionSnapshot(input)).not.toBe(input);
    expect(Object.keys(input.checks)).toEqual([...PROTECTION_CHECKS]);
  });
  it('rejects unknown schemas, fields, secrets, malformed dates and version strings', () => {
    for (const over of [
      { schemaVersion: 2 }, { keyPath: '/private/key.pem' }, { message: 'SECRET' }, { collectedAt: '2026-11-01' },
      { collectedAt: '2026-02-31T12:00:00.000Z' }, { runtime: 'unknown' }, { os: 'macos' },
      { runtimeVersion: '1.2.3\nSECRET' }, { configurationDigest: 'secret' }, { surface: 'both' },
      { swayantraVersion: 'a'.repeat(100) },
      { checks: { ...snapshot().checks, password: 'SECRET' } }, { checks: { ...snapshot().checks, daemon: 'healthy' } },
    ]) expect(() => parseProtectionSnapshot({ ...snapshot(), ...over })).toThrow();
    for (const value of [null, [], 'report', {}, { ...snapshot(), checks: null }]) expect(() => parseProtectionSnapshot(value)).toThrow();
  });
});

describe('protection report evidence boundaries', () => {
  it('distinguishes missing, stale, future and current reports and observations', () => {
    expect(deriveProtectionReport(null, options)).toMatchObject({ freshness: 'unknown', verification: 'untested', observation: { state: 'unknown' } });
    expect(deriveProtectionReport(snapshot(), { ...options, observedAt: now.toISOString() })).toMatchObject({ freshness: 'current', observation: { state: 'seen' } });
    const old = '2026-10-01T12:00:00.000Z';
    expect(deriveProtectionReport(snapshot({ collectedAt: old }), { ...options, observedAt: old })).toMatchObject({ freshness: 'stale', observation: { state: 'stale' } });
    expect(deriveProtectionReport(snapshot({ collectedAt: '2026-11-02T12:00:00.000Z' }), { ...options, observedAt: '2026-11-02T12:00:00.000Z' })).toMatchObject({ freshness: 'unknown', observation: { state: 'unknown' } });
    expect(() => deriveProtectionReport(null, { ...options, freshnessMs: 0 })).toThrow();
    expect(() => deriveProtectionReport(null, { ...options, now: new Date('invalid') })).toThrow();
  });
  it('uses only server-supplied binding modes, without converting them into verified enforcement', () => {
    for (const [bindingModes, bindingMode] of [[[], 'none'], [['observe'], 'observe'], [['approve', 'approve'], 'approve'], [['observe', 'enforce'], 'mixed']] as const) {
      expect(deriveProtectionReport(snapshot(), { ...options, bindingModes })).toMatchObject({ bindingMode, verification: 'untested' });
    }
    expect(deriveProtectionReport(snapshot(), options).bindingMode).toBe('unknown');
  });
  it('joins only exact version, OS, install mode and surface; registry measurements never verify an installation', () => {
    const capabilities = structuredClone(CAPABILITIES);
    const entry = Object.values(capabilities.runtimes['claude-code']!.versions)[0]!;
    entry.failureModes = { user: { 'PreToolUse:shell@linux': {
      'explicit-deny': { value: 'blocks', os: 'linux', date: '2026-10-20', measuredBy: 'synthetic-unit-fixture', evidence: 'synthetic-run' },
      timeout: { value: 'proceeds', os: 'linux', date: '2026-10-20', measuredBy: 'synthetic-unit-fixture', evidence: 'synthetic-run' },
      crash: { value: 'blocks', os: 'linux', date: '2026-10-20', documented: { value: 'blocks', source: 'vendor documentation' } },
    } }, project: {}, managed: {} };
    capabilities.runtimes['claude-code']!.versions = { '2.1.299': entry };
    const derive = (over: Partial<ProtectionSnapshot>) => deriveProtectionReport(snapshot(over), { ...options, capabilities });
    const report = derive({});
    expect(report.failureModes.find((f) => f.mode === 'explicit-deny')).toMatchObject({ result: 'blocks', applicability: 'runtime-reference-only' });
    expect(report.failureModes.find((f) => f.mode === 'timeout')?.result).toBe('proceeds');
    expect(report.failureModes.find((f) => f.mode === 'crash')?.result).toBe('unverified');
    for (const over of [{ runtimeVersion: '2.1.300' }, { runtimeVersion: null }, { os: 'darwin' }, { installMode: 'project' }, { installMode: 'unknown' }, { surface: 'ide' }, { surface: 'unknown' }] as const) {
      expect(derive(over).failureModes).toEqual([]);
    }
    expect(report).toMatchObject({ verification: 'untested', bindingMode: 'unknown', credentialBypass: 'unknown', networkBypass: 'unknown' });
    expect(report.limitations.join(' ')).toContain('same OS user');
    expect(report.observation.meaning).toContain('does not prove');
  });
});


describe('protection report: how recent decisions were inspected', () => {
  const counts = (over: Partial<ProtectionInspectionCounts> = {}): ProtectionInspectionCounts => ({ since: '2026-10-25T12:00:00.000Z', lookback: 1000, decisions: 20, recorded: 20, partiallyInspected: 0, uninspected: 0, lastGapAt: null, ...over });

  it('negative control: not counted (the doctor\'s own report) is unknown, never inspected', () => {
    expect(deriveProtectionReport(snapshot(), options).inspection).toMatchObject({ state: 'unknown', counts: null });
    expect(protectionInspection(null).state).toBe('unknown');
  });

  it('negative control: no decision in the window is "no-decisions", never inspected, and the limitations say so', () => {
    const report = deriveProtectionReport(snapshot(), { ...options, inspection: counts({ decisions: 0, recorded: 0 }) });
    expect(report.inspection.state).toBe('no-decisions');
    expect(report.limitations.join(' ')).toContain('nothing was inspected');
  });

  it('negative control: any partially inspected or uninspected decision is a gap, with the counts in the limitations', () => {
    const report = deriveProtectionReport(null, { ...options, inspection: counts({ partiallyInspected: 2, uninspected: 1, lastGapAt: '2026-10-31T00:00:00.000Z' }) });
    expect(report.inspection.state).toBe('gaps');
    expect(report.limitations.join(' ')).toContain('3 of the 20 decisions since 2026-10-25T12:00:00.000Z were not inspected in full (2 partially inspected, 1 uninspected');
  });

  it('negative control: decisions recorded before the inspection record existed are not counted as inspected', () => {
    const report = deriveProtectionReport(snapshot(), { ...options, inspection: counts({ recorded: 15 }) });
    expect(report.inspection.state).toBe('not-recorded');
    expect(report.limitations.join(' ')).toContain('5 of the 20 decisions');
  });

  it('positive control: every counted decision inspected in full reads inspected, adds no limitation, and says when the window was capped', () => {
    const report = deriveProtectionReport(snapshot(), { ...options, inspection: counts() });
    expect(report.inspection).toMatchObject({ state: 'inspected', capped: false });
    expect(report.limitations.join(' ')).not.toContain('inspect');
    expect(protectionInspection(counts({ decisions: 1000, recorded: 1000 })).capped).toBe(true);
  });
});
