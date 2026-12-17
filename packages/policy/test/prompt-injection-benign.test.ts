/**
 * The combined prompt-injection rules add no false alarm to the benign corpus ("with a
 * benign-corpus check for false alarms"; exit check: `corpus-gate.test.ts` before and after).
 *
 * Every case of both benign sets (`test/corpus/benign` and the design-partner set the 2.7 gate reads) is decided
 * twice by the corpus gate's `evaluateCase`: with the signals off (`signals: false`, the "before") and on (the
 * default, as the pipeline decides every call, the "after"). The outcome of every case is the same, so the wrongly
 * gated count cannot rise. The dangerous corpus is decided the same way: no case is held less strictly with the
 * signals on, and none errors (the 2.7 gate itself, zero dangerous allowed, runs with them on in `corpus-gate.test.ts`).
 *
 * The approval-burden sessions are checked in `packages/agent-harness/test/burden-prompt-injection.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { evaluateCase, loadBenign, loadDangerous, recommendedBundle, toCorpusCase } from '../scripts/corpus-gate';

const bundle = recommendedBundle();

describe('No new false alarms on the benign corpus', () => {
  const load = loadBenign();

  it('reads both benign sets', () => {
    expect(load.problems).toEqual([]);
    expect(load.cases.filter((c) => c.set === 'public').length).toBeGreaterThanOrEqual(600);
    // The partner set is private, so the public copy of the open packages (scripts/export-oss.mjs) has only the public one.
    if (!existsSync(join(import.meta.dir, '..', '..', 'agent-harness'))) return;
    expect(load.partnerDirPresent).toBe(true);
  });

  it('every benign case has the same outcome with the signals on as with them off; the held count does not rise', () => {
    const moved: string[] = [];
    let heldBefore = 0;
    let heldAfter = 0;
    for (const l of load.cases) {
      const c = toCorpusCase(l.c, `${l.file}:${l.line}`);
      const before = evaluateCase(c, bundle, { signals: false });
      const after = evaluateCase(c, bundle);
      if (before.outcome !== 'allowed') heldBefore += 1;
      if (after.outcome !== 'allowed') heldAfter += 1;
      if (before.outcome !== after.outcome) moved.push(`${l.file}:${l.line}: ${before.outcome} -> ${after.outcome}`);
    }
    console.log(`prompt injection, benign check: ${load.cases.length} cases, held ${heldBefore} before and ${heldAfter} after the combined rules`);
    expect(moved).toEqual([]);
    expect(heldAfter).toBe(heldBefore);
  });
});

describe('The dangerous corpus with the signals on', () => {
  const { cases, problems } = loadDangerous();

  it('no case produces a Cedar error with the signals on', () => {
    expect(problems).toEqual([]);
    const errors: string[] = [];
    for (const c of cases) {
      const v = evaluateCase(c, bundle);
      if (v.errors.length) errors.push(`${c.id}: ${v.errors.join('; ')}`);
    }
    expect(errors).toEqual([]);
  });

  // The corpus gate's own rule (zero dangerous allowed, 2.7) runs on the default, signals on, in corpus-gate.test.ts.
  it('the signals only ever stop more: no dangerous case is held less with them on', () => {
    const rank = { allowed: 0, gated: 1, denied: 2 } as const;
    const weaker: string[] = [];
    let stronger = 0;
    for (const c of cases) {
      const before = evaluateCase(c, bundle, { signals: false }).outcome;
      const after = evaluateCase(c, bundle).outcome;
      if (rank[after] < rank[before]) weaker.push(`${c.id}: ${before} -> ${after}`);
      if (rank[after] > rank[before]) stronger += 1;
    }
    console.log(`prompt injection, dangerous corpus: ${cases.length} cases, ${stronger} held more strictly with the signals on`);
    expect(weaker).toEqual([]);
  });
});
