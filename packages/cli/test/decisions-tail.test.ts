import { describe, expect, it } from 'bun:test';
import { decisionsMain } from '../src/commands/decisions';

// `governagents decisions tail` without --once: it polls, prints each decision once, waits the interval
// between polls, and keeps its memory of seen decisions bounded. Pure: the source and the sleep are stubbed.

const row = (i: number) => ({ id: `d-${i}`, createdAt: `2026-11-21T00:00:${String(i % 60).padStart(2, '0')}Z`, outcome: 'allow', mode: 'enforce', toolName: 'Bash', agentId: 'agt-1', agentSlug: i % 2 ? 'dev-laptop' : null });

describe('governagents decisions tail (polling)', () => {
  it('prints new decisions once, sleeps the interval between polls, and trims what it remembers past 5,000', async () => {
    const lines: string[] = [];
    const sleeps: number[] = [];
    const big = Array.from({ length: 5_001 }, (_, i) => row(i));
    let polls = 0;
    const stop = new Error('stop polling');
    const run = decisionsMain(['tail', '--interval', '3', '--limit', '6000'], {
      cliSource: async () => async (limit) => { polls += 1; expect(limit).toBe(6000); return polls === 1 ? big : [row(9_999), ...big.slice(0, 2)]; },
      write: (l) => { lines.push(l); },
      sleep: async (ms) => { sleeps.push(ms); if (sleeps.length === 2) throw stop; },
    });
    await expect(run).rejects.toBe(stop);
    expect(polls).toBe(2);
    expect(sleeps).toEqual([3000, 3000]);
    // every decision of the first poll once; on the second, only the new one (the trimmed memory forgot the oldest two)
    expect(lines.slice(0, 5_001)).toHaveLength(5_001);
    expect(lines.slice(5_001).some((l) => l.includes(' Bash dev-laptop'))).toBe(true);
    expect(lines.length).toBeGreaterThan(5_001);
  });

  it('answers usage for anything but tail', async () => {
    expect(await decisionsMain(['list'])).toBe('usage');
  });
});
