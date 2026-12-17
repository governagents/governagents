/**
 * Rule sync never writes outside the folder it owns. A slug the
 * server would never issue (`../../../outside`), an unknown kind or a glob with a line break is skipped at planning;
 * a plan or state-file path that escapes the root is skipped at writing; an absolute path is written only when it is
 * one of Govern Agents' own machine-wide paths. Uses a temporary directory only.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { planRuleFiles, unsafeRuleEntryReason, type AgentRulesBundleEntry } from '@governagents/connectors/agent-rules';
import { applyRulePlan, realRulesFs } from '../src/commands/rules';

let tmp = '';
let home = '';
beforeEach(() => {
  tmp = mkdtempSync(path.join(os.tmpdir(), 'sy-rules-safety-'));
  home = path.join(tmp, 'home', 'dev');
  mkdirSync(home, { recursive: true });
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const entry = (over: Partial<AgentRulesBundleEntry>): AgentRulesBundleEntry => ({
  ruleSetId: 's1', slug: 'payments', name: 'Payments', kind: 'skill', scope: 'user', runtimes: [], repoPatterns: [], versionId: 'v1', version: 1,
  content: 'Ask before production changes.', contentHash: 'h', description: null, globs: [], alwaysApply: false, ...over,
});

describe('M4: rule sync stays inside its folder', () => {
  it('planning skips a slug, kind or glob the server would never issue', () => {
    expect(unsafeRuleEntryReason(entry({}))).toBeNull();
    for (const bad of [entry({ slug: '../../../outside' }), entry({ slug: 'a/b' }), entry({ slug: 'UPPER' }), entry({ kind: 'weird' as never }), entry({ kind: 'cursor-rule', scope: 'repo', globs: ['src/**\nalwaysApply: true'] })]) {
      expect(unsafeRuleEntryReason(bad)).not.toBeNull();
      const plan = planRuleFiles({ v: 1, digest: 'd', entries: [bad] }, { scope: bad.scope, repo: 'acme/app' });
      expect(plan.files).toEqual([]);
      expect(plan.skipped.length).toBeGreaterThan(0);
    }
  });

  it('writing skips a plan path that escapes the root, and nothing appears outside it', () => {
    const plan = [{ path: '../outside/SKILL.md', mode: 'file' as const, content: '<!-- swayantra:rules:file x -->\nx\n', ruleSetIds: ['s1'], runtimes: ['claude-code' as const] }];
    const out = applyRulePlan(plan, [], home, realRulesFs);
    expect(out.files[0]).toMatchObject({ state: 'skipped' });
    expect(out.written).toEqual([]);
    expect(existsSync(path.join(tmp, 'home', 'outside', 'SKILL.md'))).toBe(false);
  });

  it('an absolute path is written only when it is one of Govern Agents\' machine-wide paths', () => {
    const elsewhere = path.join(tmp, 'elsewhere.md');
    const out = applyRulePlan([{ path: elsewhere, mode: 'block' as const, content: 'R', ruleSetIds: ['s1'], runtimes: ['claude-code' as const] }], [], home, realRulesFs);
    expect(out.files[0]).toMatchObject({ state: 'skipped' });
    expect(existsSync(elsewhere)).toBe(false);
  });

  it('a state-file entry that escapes the root is never removed or rewritten', () => {
    const victim = path.join(tmp, 'home', 'victim.md');
    writeFileSync(victim, '<!-- swayantra:rules:file x -->\nmine\n');
    applyRulePlan([], [{ path: '../victim.md', mode: 'file' }], home, realRulesFs);
    expect(existsSync(victim)).toBe(true);
  });
});
