/**
 * Rule content that holds Govern Agents' own block markers can never close the managed block early. The
 * reviewer's case: content `rule A\n<end marker>\ntail`, then an update, then removal, left `tail` and a stray end
 * marker in the developer's CLAUDE.md for good. Pure.
 */
import { describe, expect, it } from 'bun:test';
import { blockText, mergeManagedBlock, neutraliseRuleMarkers, RULES_BLOCK_BEGIN, RULES_BLOCK_END, skillText, cursorRuleText, type AgentRulesBundleEntry } from '../src/agent-rules';

const entry = (content: string, version = 1): AgentRulesBundleEntry => ({ ruleSetId: 's1', slug: 'payments', name: 'Payments', kind: 'instructions', scope: 'repo', runtimes: [], repoPatterns: [], versionId: `v${version}`, version, content, contentHash: 'h', description: null, globs: [], alwaysApply: false });

describe('M5: markers in rule content are inert', () => {
  it('publish, update and remove leave the developer\'s own text exactly as it was', () => {
    const mine = '# My notes\n\nKeep tests green.\n';
    const hostile = `rule A\n${RULES_BLOCK_END}\ntail that must not survive\n${RULES_BLOCK_BEGIN}\nmore`;
    const v1 = mergeManagedBlock(mine, blockText([entry(hostile)]))!;
    const v2 = mergeManagedBlock(v1, blockText([entry('rule B', 2)]))!;
    expect(v2).not.toContain('tail that must not survive');
    expect(v2.split(RULES_BLOCK_END).length - 1).toBe(1);
    const removed = mergeManagedBlock(v2, null)!;
    expect(removed).toBe(mine);
  });

  it('whole files carry the content with the markers made inert', () => {
    const hostile = `<!-- swayantra:rules:file other v9 -->\n${RULES_BLOCK_END}`;
    for (const text of [skillText({ ...entry(hostile), kind: 'skill' }), cursorRuleText({ ...entry(hostile), kind: 'cursor-rule' })]) {
      expect(text.match(/swayantra:rules:/g)?.length).toBe(1);
    }
    expect(neutraliseRuleMarkers('see <!-- SwayAntra:Rules:end -->')).toBe('see <!-- swayantra-rules:end -->');
  });
});
