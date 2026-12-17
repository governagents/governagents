import { describe, expect, it } from 'bun:test';
import { baselineProblems, launchGaps, newTierTotals, PUBLISHED_VECTOR_FILES, readBaselines, renderTiers, TIER3, tierFamily, tierGateProblems, tierMeasures, tieringChange, validateTier3 } from '../scripts/secret-quality-tiers';

describe('approved secret quality tiers', () => {
  const baseline = readBaselines();
  const measured = () => {
    const c = newTierTotals();
    c.structured = { ...baseline.ratchets.structured };
    c['url-command'] = { tp: baseline.ratchets.tier1.tp - c.structured.tp, fn: baseline.ratchets.tier1.fn - c.structured.fn, fp: baseline.ratchets.tier1.fp - c.structured.fp };
    c.generic = { ...baseline.ratchets.tier2 };
    return c;
  };
  it('uses specific categories before generic labels and identifiers, and rejects unknown or absent labels', () => {
    expect(tierFamily(['Key', 'AWS Multi', 'AWS Client ID'], 'src/f')).toBe('structured');
    expect(tierFamily(['Auth', 'Bearer Authorization'], 'src/f')).toBe('structured');
    expect(tierFamily(['Key', 'URL Credentials'], 'src/f')).toBe('url-command');
    expect(tierFamily(['Token', 'UUID'], 'src/f')).toBe('identifier');
    expect(tierFamily(['Password', 'Secret'], 'src/f')).toBe('generic');
    expect(() => tierFamily(['New format'], 'src/f')).toThrow('unclassified');
    expect(() => tierFamily([], 'src/f')).toThrow('unclassified');
  });
  it('reports the explicit reviewed published vectors, while keeping structured credentials on those files in Tier 1', () => {
    const vector = [...PUBLISHED_VECTOR_FILES][0]!;
    expect(tierFamily(['Key'], vector)).toBe('published-vector');
    expect(tierFamily(['PEM Private Key', 'Key'], vector)).toBe('structured');
    expect(tierFamily(['URL Credentials'], vector)).toBe('url-command');
    expect(tierFamily(['Key'], 'data/2ba83c6a/test/unreviewed.txt')).toBe('generic');
    expect(tierFamily(['Key'], vector.replace('2ba83c6a', 'another-repo'))).toBe('generic');
  });
  it('requires a reason for every explicit file and identifier, refuses broad paths, and exposes changes in tier counts', () => {
    expect(TIER3.files).toHaveLength(43);
    expect(TIER3.identifierRules).toHaveLength(7);
    for (const entry of [...TIER3.files, ...TIER3.identifierRules]) expect(entry.reason.length).toBeGreaterThan(20);
    const noReason = structuredClone(TIER3); noReason.files[0]!.reason = '';
    expect(() => validateTier3(noReason)).toThrow('exact reviewed path and reason');
    const broad = structuredClone(TIER3); broad.files[0]!.path = 'data/2ba83c6a/test/*';
    expect(() => validateTier3(broad)).toThrow('exact reviewed path and reason');
    const duplicate = structuredClone(TIER3); duplicate.identifierRules.push(duplicate.identifierRules[0]!);
    expect(() => validateTier3(duplicate)).toThrow('reviewed category and reason');
    const previous = structuredClone(TIER3); previous.files.shift();
    const before = newTierTotals(), after = newTierTotals();
    before.generic.tp = 2; after['published-vector'].tp = 2;
    const change = tieringChange(previous, before, after);
    expect(change.changed).toBe(true);
    expect(change.membership).toMatchObject({ filesBefore: 42, filesAfter: 43 });
    expect(change.delta.generic.tp).toBe(-2);
    expect(change.delta['published-vector'].tp).toBe(2);
    expect(tieringChange(TIER3, after, after).changed).toBe(false);
  });
  it('gates the own corpus separately and both Tier 1 ratchets and Tier 2 ratios without rounding', () => {
    expect(tierGateProblems({ tp: 95, fn: 5, fp: 10 }, measured(), baseline)).toEqual([]);
    expect(tierGateProblems({ tp: 94, fn: 6, fp: 0 }, measured(), baseline).join()).toContain('labelled corpus');
    for (const [family, field, expected] of [['structured', 'fn', 'structured: recall'], ['url-command', 'fn', 'tier1: recall'], ['generic', 'fn', 'tier2: recall'], ['structured', 'fp', 'structured: precision'], ['url-command', 'fp', 'tier1: precision'], ['generic', 'fp', 'tier2: precision']] as const) {
      const c = measured(); c[family][field] += 1;
      expect(tierGateProblems({ tp: 95, fn: 5, fp: 10 }, c, baseline).join()).toContain(expected);
    }
    const c = measured(); c.identifier.fn = 100000; c['published-vector'].fp = 100000;
    expect(tierGateProblems({ tp: 95, fn: 5, fp: 10 }, c, baseline)).toEqual([]);
    expect(tierGateProblems({ tp: 95, fn: 5, fp: 10 }, newTierTotals(), baseline).join()).toContain('empty measured denominator');
  });
  it('rejects decreases in the checked-in baselines and accepts increases; invalid counts fail closed', () => {
    for (const key of ['tier1', 'structured', 'tier2'] as const) {
      for (const metric of ['fn', 'fp'] as const) {
        const next = structuredClone(baseline); next.ratchets[key][metric]++;
        expect(baselineProblems(next, baseline).join()).toContain('may only move up');
      }
      const raised = structuredClone(baseline); raised.ratchets[key].tp++;
      expect(baselineProblems(raised, baseline)).toEqual([]);
      const broken = structuredClone(baseline); broken.ratchets[key].tp = Number.NaN;
      expect(baselineProblems(broken, baseline).join()).toContain('invalid baseline counts');
    }
    const weakened = structuredClone(baseline); weakened.ratchets.tier1.fn++;
    expect(baselineProblems(weakened).join()).toContain('may only move up');
  });
  it('keeps launch targets and reports the full Tier 1 gaps in both human and JSON reports', () => {
    const c = measured(), gaps = launchGaps(c);
    expect(gaps.targets.tier1).toEqual({ recall: 0.95, precision: 0.95 });
    expect(gaps.targets.tier2).toEqual({ precision: 0.8 });
    expect(gaps.percentagePoints.tier1.recall).toBeGreaterThan(18);
    expect(gaps.percentagePoints.tier1.precision).toBeGreaterThan(1);
    expect(renderTiers(c, baseline).join('\n')).toContain('FULL Tier 1 launch target: recall >= 95%, precision >= 95%; gap');
    expect(tierMeasures(c).tier1).toEqual(baseline.ratchets.tier1);
  });
});
