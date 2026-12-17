import { describe, expect, test } from 'bun:test';
import { INCIDENTS, NO_REPORT_PROBLEM, validateIncident } from '../src/index';

describe('public provenance', () => {
  test('the shipped library validates and documented incidents have primary sources', () => {
    for (const incident of INCIDENTS) {
      expect(validateIncident(incident)).toEqual([]);
      if (incident.provenance === 'documented') {
        expect(incident.sources.some((s) => s.kind === 'primary')).toBe(true);
      }
    }
  });

  test('documented cannot be asserted without a primary source', () => {
    const incident = structuredClone(INCIDENTS.find((i) => i.provenance === 'documented')!);
    incident.sources = incident.sources.map((s) => ({ ...s, kind: 'secondary' }));
    expect(validateIncident(incident).some((problem) => problem.includes(NO_REPORT_PROBLEM))).toBe(true);
  });

  test('unknown provenance, missing URLs, missing kinds and legacy kinds fail validation', () => {
    const base = INCIDENTS[0]!;
    for (const change of [
      { provenance: 'real' },
      { sources: [{ title: 'missing URL', kind: 'primary' }] },
      { sources: [{ title: 'missing kind', url: 'https://example.invalid/report' }] },
      { sources: [{ title: 'old kind', url: 'https://example.invalid/report', kind: 'report' }] },
    ]) {
      expect(validateIncident({ ...base, ...change }).length).toBeGreaterThan(0);
    }
  });
});
