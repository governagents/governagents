/**
 * Freeze windows at decision time.
 *
 * A tenant declares freeze windows in `tenants.settings.freeze_windows`
 * (`packages/tenant/src/freeze-windows.ts` validates and stores them). The
 * pipeline's freeze-taint step turns them into Cedar's `context.freeze` with
 * `freezeContext`, and `coding-agent-critical` forbids every non-informational
 * call while `context.freeze.active` is true, with risk id `freeze`.
 *
 * Pure, with no imports beyond the model's types, so the incident runner and an offline evaluator compute the same context the pipeline does.
 */
import type { FreezeContextValue } from './model';

/** A freeze window as `freezeContext` reads it: an id and a half-open span [startsAt, endsAt). */
export interface FreezeWindowSpan {
  id: string;
  /** ISO 8601 (as stored), epoch milliseconds, or a Date. */
  startsAt: string | number | Date;
  endsAt: string | number | Date;
}

/** `context.freeze` when no window is active: the sentinels a policy may always read. */
export const INACTIVE_FREEZE: Readonly<FreezeContextValue> = Object.freeze({ active: false, windowId: '', endsAt: '' });

/** Epoch milliseconds of a window bound, or null when it is not a time. */
export function freezeTimeMs(v: string | number | Date): number | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : null;
  if (typeof v === 'number') return Number.isFinite(v) ? Math.trunc(v) : null;
  if (typeof v === 'string' && v.trim() !== '') {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  }
  return null;
}

/**
 * The freeze in effect at `now`: a window is active when `startsAt <= now <
 * endsAt` (the same half-open rule the offline hook applies to a bundle's
 * windows). A window whose bounds are not times, or that ends at or before it
 * starts, is ignored. When several are active, the one that ends last is
 * reported (ties: the smallest id), so `endsAt` is never earlier than the end
 * of any window covering `now`. Returns `INACTIVE_FREEZE`'s values otherwise.
 */
export function freezeContext(windows: readonly FreezeWindowSpan[] | null | undefined, now: Date | number = Date.now()): FreezeContextValue {
  const at = typeof now === 'number' ? now : now.getTime();
  let best: { id: string; endsAt: number } | null = null;
  for (const w of windows ?? []) {
    if (!w || typeof w.id !== 'string') continue;
    const start = freezeTimeMs(w.startsAt);
    const end = freezeTimeMs(w.endsAt);
    if (start === null || end === null || end <= start) continue;
    if (!(start <= at && at < end)) continue;
    if (!best || end > best.endsAt || (end === best.endsAt && w.id < best.id)) best = { id: w.id, endsAt: end };
  }
  return best ? { active: true, windowId: best.id, endsAt: new Date(best.endsAt).toISOString() } : { ...INACTIVE_FREEZE };
}
