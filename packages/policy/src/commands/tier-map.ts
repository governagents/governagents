/**
 * The tier map's hash ("the
 * tier-map hash" claim, and 1.9, "the offline bundle's embedded classifier
 * and tier map").
 *
 * The compiled hook embeds the classifier and `TIER_MAP` (`./catalog.ts`)
 * through `@swayantra/policy/commands`; the server signs, in every offline
 * bundle (`syb1`), the hash of the tier map it decides with. The hook compares
 * the two before it lets the bundle's offline-safe writes through
 * (`packages/cli/src/hook/offline.ts`): a hook whose tier map is not the
 * server's labels calls with rules the server no longer uses, so it allows
 * informational reads only, as for an expired bundle.
 *
 * The hash covers every risk id with its whole rule, in a fixed form: ids in
 * code-point order, each as `[id, base, criticalWhen sorted, approveWhen
 * sorted, taints]`, JSON-encoded, then SHA-256 of the UTF-8 bytes, as 64
 * lowercase hex characters. Adding an id, or changing any part of a rule,
 * changes it; the order the catalog lists ids in does not.
 *
 * Pure: imports only `./catalog` (types and data) and `./sha256`, so the
 * subpath stays free of Cedar and the hook can embed it.
 */
import { TIER_MAP, type TierRule } from './catalog';
import { sha256Hex } from './sha256';

/** The tier map in its canonical form (the bytes the hash covers). */
export function canonicalTierMap(map: Readonly<Record<string, TierRule>> = TIER_MAP): string {
  const ids = Object.keys(map).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return JSON.stringify(ids.map((id) => {
    const r = map[id]!;
    return [id, r.base, [...r.criticalWhen].sort(), [...r.approveWhen].sort(), r.taints === true];
  }));
}

/** SHA-256 (hex) of the canonical tier map. */
export function tierMapHash(map: Readonly<Record<string, TierRule>> = TIER_MAP): string {
  return sha256Hex(canonicalTierMap(map));
}

/** The hash of the tier map compiled into this build: what the server signs into a bundle, and what the hook compares it with. */
export const TIER_MAP_HASH: string = tierMapHash();
