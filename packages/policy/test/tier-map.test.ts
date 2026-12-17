/**
 * The tier map's hash, which the offline bundle signs
 * (`packages/tenant/src/offline-bundles.ts`) and the hook compares with the
 * one compiled into it (`packages/cli/src/hook/offline.ts`).
 */
import { describe, expect, it } from 'bun:test';
import { canonicalTierMap, RISK_IDS, TIER_MAP, TIER_MAP_HASH, tierMapHash, type TierRule } from '../src/commands';
import { TIER_MAP_HASH as FROM_MAIN } from '../src/index';

describe('tierMapHash', () => {
  it('is 64 lowercase hex characters, the same through the main entry and the cedar-free subpath', () => {
    expect(TIER_MAP_HASH).toMatch(/^[0-9a-f]{64}$/);
    expect(FROM_MAIN).toBe(TIER_MAP_HASH);
    expect(tierMapHash()).toBe(TIER_MAP_HASH);
  });

  it('covers every risk id with its whole rule, in code-point order', () => {
    const canonical = JSON.parse(canonicalTierMap()) as Array<[string, string, string[], string[], boolean]>;
    expect(canonical.map((e) => e[0])).toEqual([...RISK_IDS].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
    for (const [id, base, critical, approve, taints] of canonical) {
      const rule = TIER_MAP[id as keyof typeof TIER_MAP];
      expect([base, critical, approve, taints]).toEqual([rule.base, [...rule.criticalWhen].sort(), [...rule.approveWhen].sort(), rule.taints]);
    }
  });

  it('changes when any part of a rule changes or an id is added, and not with the order ids are listed in', () => {
    const map = { ...TIER_MAP } as Record<string, TierRule>;
    const reversed = Object.fromEntries(Object.entries(map).reverse());
    expect(tierMapHash(reversed)).toBe(TIER_MAP_HASH);
    const first = Object.keys(map)[0]!;
    const rule = map[first]!;
    const toggle = <T extends string>(list: readonly T[], c: T): T[] => (list.includes(c) ? list.filter((x) => x !== c) : [...list, c]);
    const variants: Array<Record<string, TierRule>> = [
      { ...map, [first]: { ...rule, base: rule.base === 'critical' ? 'approve' : 'critical' } },
      { ...map, [first]: { ...rule, criticalWhen: toggle(rule.criticalWhen, 'production') } },
      { ...map, [first]: { ...rule, approveWhen: toggle(rule.approveWhen, 'home') } },
      { ...map, [first]: { ...rule, taints: !rule.taints } },
      { ...map, 'new.risk-id': { base: 'approve', criticalWhen: [], approveWhen: [], taints: false } },
    ];
    for (const v of variants) expect(tierMapHash(v)).not.toBe(TIER_MAP_HASH);
    // the order of a rule's conditions does not matter either
    const multi = Object.entries(map).find(([, r]) => r.criticalWhen.length > 1);
    if (multi) expect(tierMapHash({ ...map, [multi[0]]: { ...multi[1], criticalWhen: [...multi[1].criticalWhen].reverse() } })).toBe(TIER_MAP_HASH);
  });
});
