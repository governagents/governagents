/** Where each runtime reads managed rules and skills, and the managed block. Pure. */
import { describe, expect, it } from 'bun:test';
import {
  agentRulesDigest,
  agentRulesMdmPayloads,
  isManagedRuleFile,
  mergeManagedBlock,
  planRuleFiles,
  repoMatches,
  ruleContentHash,
  ruleRuntimeOf,
  RULES_BLOCK_BEGIN,
  RULES_BLOCK_END,
  type AgentRulesBundle,
  type AgentRulesBundleEntry,
} from '../src/agent-rules';

const entry = (over: Partial<AgentRulesBundleEntry>): AgentRulesBundleEntry => ({
  ruleSetId: over.ruleSetId ?? 'set-1', slug: 'payments', name: 'Payments rules', kind: 'instructions', scope: 'repo', runtimes: [], repoPatterns: [],
  versionId: 'v-1', version: 1, content: 'Never run migrations on prod without approval.', contentHash: ruleContentHash('x'), description: null, globs: [], alwaysApply: false,
  ...over,
});
const bundle = (entries: AgentRulesBundleEntry[]): AgentRulesBundle => ({ v: 1, digest: agentRulesDigest(entries), entries });

describe('planRuleFiles', () => {
  it('instructions at repo scope: a managed block in CLAUDE.md, AGENTS.md and Copilot instructions; an always-applied Cursor rule', () => {
    const plan = planRuleFiles(bundle([entry({})]), { scope: 'repo', repo: 'acme/payments' });
    expect(plan.files.map((f) => [f.path, f.mode])).toEqual([
      ['.cursor/rules/payments.mdc', 'file'],
      ['.github/copilot-instructions.md', 'block'],
      ['AGENTS.md', 'block'],
      ['CLAUDE.md', 'block'],
    ]);
    expect(plan.files.find((f) => f.path === '.cursor/rules/payments.mdc')!.content).toContain('alwaysApply: true');
    expect(plan.skipped).toEqual([]);
  });

  it('user scope writes the files each runtime reads in the home directory and says what it cannot reach', () => {
    const plan = planRuleFiles(bundle([entry({ scope: 'user' })]), { scope: 'user' });
    expect(plan.files.map((f) => f.path)).toEqual(['.claude/CLAUDE.md', '.codex/AGENTS.md']);
    expect(plan.skipped.map((s) => s.runtime).sort()).toEqual(['copilot', 'cursor']);
  });

  it('managed scope writes Claude Code\'s machine-wide CLAUDE.md for the OS', () => {
    const b = bundle([entry({ scope: 'managed' })]);
    expect(planRuleFiles(b, { scope: 'managed', platform: 'darwin' }).files.map((f) => f.path)).toEqual(['/Library/Application Support/ClaudeCode/CLAUDE.md']);
    expect(planRuleFiles(b, { scope: 'managed', platform: 'linux' }).files.map((f) => f.path)).toEqual(['/etc/claude-code/CLAUDE.md']);
    const payloads = agentRulesMdmPayloads(b);
    expect(payloads.map((p) => p.os)).toEqual(['macos', 'linux', 'windows']);
    expect(payloads[0]!.content).toContain(RULES_BLOCK_BEGIN);
  });

  it('skills land in each runtime\'s own skills folder with name and description frontmatter', () => {
    const plan = planRuleFiles(bundle([entry({ kind: 'skill', slug: 'deploy-safely', description: 'How we deploy' })]), { scope: 'repo', repo: 'acme/x', runtimes: ['claude-code', 'codex'] });
    expect(plan.files.map((f) => f.path)).toEqual(['.agents/skills/deploy-safely/SKILL.md', '.claude/skills/deploy-safely/SKILL.md']);
    expect(plan.files[0]!.content).toMatch(/^---\nname: deploy-safely\ndescription: "How we deploy"\n---\n<!-- swayantra:rules:file deploy-safely v1/);
    expect(isManagedRuleFile(plan.files[0]!.content)).toBe(true);
  });

  it('repository patterns and runtimes narrow who gets what', () => {
    const b = bundle([entry({ repoPatterns: ['acme/pay*'] }), entry({ ruleSetId: 'set-2', slug: 'web', repoPatterns: ['acme/web'], runtimes: ['codex'] })]);
    expect(planRuleFiles(b, { scope: 'repo', repo: 'acme/payments', runtimes: ['claude-code'] }).files.map((f) => f.ruleSetIds)).toEqual([['set-1']]);
    expect(planRuleFiles(b, { scope: 'repo', repo: 'acme/web', runtimes: ['claude-code'] }).files).toEqual([]);
    expect(planRuleFiles(b, { scope: 'repo', repo: 'acme/web', runtimes: ['codex'] }).files.map((f) => f.ruleSetIds)).toEqual([['set-2']]);
    // An unknown repository matches only rule sets without patterns.
    expect(planRuleFiles(b, { scope: 'repo', repo: null }).files).toEqual([]);
    expect(repoMatches('acme/**', 'acme/a/b')).toBe(true);
    expect(repoMatches('acme/*', 'acme/a/b')).toBe(false);
  });

  it('several instruction sets share one block, sorted by slug', () => {
    const plan = planRuleFiles(bundle([entry({ slug: 'zeta', content: 'Z' }), entry({ ruleSetId: 'set-2', slug: 'alpha', content: 'A' })]), { scope: 'repo', repo: 'a/b', runtimes: ['claude-code'] });
    expect(plan.files).toHaveLength(1);
    expect(plan.files[0]!.content).toBe('<!-- alpha v1 -->\nA\n\n<!-- zeta v1 -->\nZ');
  });
});

describe('mergeManagedBlock', () => {
  it('adds a block after the team\'s own text, replaces it in place, and removes it leaving the rest', () => {
    const team = '# Our rules\n\nUse pnpm.\n';
    const added = mergeManagedBlock(team, 'Rule one')!;
    expect(added).toBe(`# Our rules\n\nUse pnpm.\n\n${RULES_BLOCK_BEGIN}\nRule one\n${RULES_BLOCK_END}\n`);
    const edited = `${added}\nMore team text.\n`;
    const replaced = mergeManagedBlock(edited, 'Rule two')!;
    expect(replaced).toContain('Rule two');
    expect(replaced).not.toContain('Rule one');
    expect(replaced).toContain('More team text.');
    expect(replaced.indexOf('Use pnpm.')).toBeLessThan(replaced.indexOf('Rule two'));
    const removed = mergeManagedBlock(replaced, null)!;
    expect(removed).not.toContain(RULES_BLOCK_BEGIN);
    expect(removed).toContain('Use pnpm.');
    expect(removed).toContain('More team text.');
  });

  it('a file that held only our block goes away; a new file is just the block', () => {
    expect(mergeManagedBlock(null, 'R')).toBe(`${RULES_BLOCK_BEGIN}\nR\n${RULES_BLOCK_END}\n`);
    expect(mergeManagedBlock(`${RULES_BLOCK_BEGIN}\nR\n${RULES_BLOCK_END}\n`, null)).toBeNull();
  });
});

describe('bundle digest and runtimes', () => {
  it('the digest changes with a version or reach, not with order', () => {
    const a = entry({});
    const b = entry({ ruleSetId: 'set-2', versionId: 'v-9' });
    expect(agentRulesDigest([a, b])).toBe(agentRulesDigest([b, a]));
    expect(agentRulesDigest([a])).not.toBe(agentRulesDigest([{ ...a, versionId: 'v-2' }]));
    expect(agentRulesDigest([a])).not.toBe(agentRulesDigest([{ ...a, repoPatterns: ['x/y'] }]));
  });

  it('agents\' runtime kinds map to the runtime whose files they read', () => {
    expect(ruleRuntimeOf('copilot-vscode')).toBe('copilot');
    expect(ruleRuntimeOf('claude-code')).toBe('claude-code');
    expect(ruleRuntimeOf('custom')).toBeNull();
  });
});
