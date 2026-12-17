/** Reading `rules sync --json` into the managed install's per-account summary. */
import { describe, expect, it } from 'bun:test';
import { managedRulesLines, summarizeRulesSync, writeManagedUserRules } from '../../src/managed/rules';

const run = (stdout: string, extra: Partial<{ status: number; stderr: string; error: string }> = {}) => ({ status: 0, stdout, stderr: '', ...extra });

describe('summarizeRulesSync', () => {
  it('applied, unchanged, partial and failed', () => {
    const files = [{ path: '.codex/AGENTS.md', state: 'created' }];
    expect(summarizeRulesSync('dev', run(JSON.stringify({ agents: [{ digest: 'x', status: 'applied', files }] })))).toMatchObject({ status: 'applied', digests: ['x'] });
    expect(summarizeRulesSync('dev', run(JSON.stringify({ agents: [{ digest: 'x', status: 'applied', files: [{ path: 'a', state: 'unchanged' }] }] }))).status).toBe('unchanged');
    expect(summarizeRulesSync('dev', run(JSON.stringify({ agents: [{ digest: 'x', status: 'applied', files }, { error: 'HTTP 503' }] })))).toMatchObject({ status: 'partial', detail: 'HTTP 503' });
    expect(summarizeRulesSync('dev', run(JSON.stringify({ agents: [{ error: 'not enrolled' }] })))).toMatchObject({ status: 'failed' });
    expect(summarizeRulesSync('dev', run(JSON.stringify({ agents: [] })))).toMatchObject({ status: 'skipped', detail: 'no enrolled agent' });
    expect(summarizeRulesSync('dev', run('', { status: 1, stderr: 'boom' }))).toMatchObject({ status: 'failed', detail: expect.stringContaining('boom') });
  });

  it('one account failing to start does not stop the others', () => {
    const rows = writeManagedUserRules({
      binary: '/usr/local/lib/governagents/governagents',
      accounts: [{ name: 'a', uid: 1, gid: 1, home: '/home/a' }, { name: 'b', uid: 2, gid: 2, home: '/home/b' }],
      runAs: (_f, _a, o) => { if (o.uid === 1) throw new Error('EPERM'); return run(JSON.stringify({ agents: [{ digest: 'd', status: 'applied', files: [{ path: '.claude/CLAUDE.md', state: 'updated' }] }] })); },
    });
    expect(rows.map((r) => [r.osUser, r.status])).toEqual([['a', 'failed'], ['b', 'applied']]);
    expect(managedRulesLines(rows)[1]).toBe('- agent rules for b: applied (updated ~/.claude/CLAUDE.md)');
  });
});
