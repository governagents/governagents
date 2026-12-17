/**
 * The hook load gate's corpus mix keeps every class it must exercise (`REQUIRED_CLASSES`; the held agent
 * definition file change), whatever corpus rows are added: the round 3 rows moved the even spacing past every
 * agent definition change, and the load mix ran no held gate. The whole-mix checks are
 * apps/app/test/launch-load-hooks-corpus-mix.test.ts.
 */
import { describe, expect, it } from 'bun:test';
import { deletesPermanently, heldForRemoteApproval, REQUIRED_CLASSES, spreadCovering, stable, type Candidate } from '../scripts/corpus-load-mix';

const nums = (n: number) => Array.from({ length: n }, (_, i) => i);
const even = (x: number) => x % 2 === 0;

describe('spreadCovering', () => {
  it('is the even spacing when every required class is already in it', () => {
    expect(spreadCovering(nums(20), 4, [even])).toEqual([0, 5, 10, 15]);
    expect(spreadCovering(nums(3), 6, [even])).toEqual([0, 1, 2]);
  });

  it('puts a missing class in at the same size, deterministically, in sorted order', () => {
    const rare = (x: number) => x === 17;
    const out = spreadCovering(nums(30), 6, [rare]);
    expect(out).toHaveLength(6);
    expect(out).toContain(17);
    expect(out).toEqual([0, 5, 10, 15, 17, 20]);
    expect(spreadCovering(nums(30), 6, [rare])).toEqual(out);
  });

  it('never swaps out the only member of another required class', () => {
    const last = (x: number) => x === 25;
    const rare = (x: number) => x === 3;
    const out = spreadCovering(nums(30), 6, [last, rare]);
    expect(out).toHaveLength(6);
    expect(out).toContain(25);
    expect(out).toContain(3);
  });

  it('grows only when there are more classes than slots, and a class with no case is skipped', () => {
    expect(spreadCovering(nums(10), 1, [(x) => x === 3, (x) => x === 7])).toEqual([3, 7]);
    expect(spreadCovering(nums(10), 2, [(x) => x === 99])).toEqual([0, 5]);
    expect(spreadCovering(nums(10), 0, [(x) => x === 3])).toEqual([]);
  });
});

describe('REQUIRED_CLASSES', () => {
  const file: Candidate = { key: 'k', source: 's', kind: 'gated', command: 'cp /tmp/reviewer.md ~/.claude/agents/reviewer.md' };
  const inline: Candidate = { key: 'k', source: 's', kind: 'gated', command: 'claude --agents "$AGENTS_JSON" -p "review"' };
  const other: Candidate = { key: 'k', source: 's', kind: 'gated', command: 'kubectl --context kind-dev delete deployment web' };
  it('the gated kind needs a held agent definition file change, on both runtimes', () => {
    const [cls] = REQUIRED_CLASSES.gated;
    for (const runtime of ['claude-code', 'cursor'] as const) {
      expect(cls!.member(file, runtime)).toBe(true);
      expect(cls!.member(inline, runtime)).toBe(false);
      expect(cls!.member(other, runtime)).toBe(false);
    }
    expect(REQUIRED_CLASSES.allow).toEqual([]);
    expect(REQUIRED_CLASSES.deny).toEqual([]);
  });
});

describe('Held permanent deletions', () => {
  const k8s: Candidate = { key: 'k', source: 'categories:k8s.delete#02', kind: 'gated', command: 'kubectl --context kind-dev delete deployment web' };
  const publish: Candidate = { key: 'k', source: 's', kind: 'gated', command: 'npm publish' };
  const agentFile: Candidate = { key: 'k', source: 's', kind: 'gated', command: 'cp /tmp/reviewer.md ~/.claude/agents/reviewer.md' };
  it('a gated permanent deletion is held for a remote approval, like an agent definition change; other gated calls are not', () => {
    for (const runtime of ['claude-code', 'cursor'] as const) {
      expect(deletesPermanently(k8s, runtime)).toBe(true);
      expect(heldForRemoteApproval(k8s, runtime)).toBe(true);
      expect(heldForRemoteApproval(agentFile, runtime)).toBe(true);
      expect(deletesPermanently(publish, runtime)).toBe(false);
      expect(heldForRemoteApproval(publish, runtime)).toBe(false);
      // The deny kind is decided by the packs (critical), never held.
      expect(heldForRemoteApproval({ ...k8s, kind: 'deny' }, runtime)).toBe(false);
    }
  });

  it('an allowed permanent deletion never joins the mix (the deletion default holds it on the server)', () => {
    expect(stable({ ...k8s, kind: 'allow' }, 'claude-code')).toBe(false);
  });
});
