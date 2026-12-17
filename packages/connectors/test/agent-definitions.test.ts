/** One agent definition written for any coding tool, in each tool's own folder and format. Pure. */
import { describe, expect, it } from 'bun:test';
import { inspectAgentDefinition } from '@governagents/policy';
import {
  AGENT_TOOL_CAPABILITIES,
  agentDefinitionContentHash,
  agentDefinitionPath,
  agentDefinitionTargets,
  agentRulesDigest,
  agentToolDirProblem,
  BUILT_IN_AGENT_DEFINITION_TARGET_IDS,
  BUILT_IN_AGENT_DEFINITION_TARGETS,
  customAgentToolProblem,
  isAgentDefinitionTargetId,
  isManagedRuleFile,
  planRuleFiles,
  renderAgentDefinition,
  ruleContentHash,
  type AgentDefinitionFields,
  type AgentDefinitionTarget,
  type AgentRulesBundle,
  type AgentRulesBundleEntry,
  type CustomAgentTool,
} from '../src/agent-rules';

const target = (id: string): AgentDefinitionTarget => BUILT_IN_AGENT_DEFINITION_TARGETS.find((t) => t.id === id)!;
const source = (definition: AgentDefinitionFields | null = null, over: Partial<{ content: string; description: string }> = {}) => ({
  slug: 'security-reviewer', version: 3, name: 'Security reviewer',
  description: over.description ?? 'Reviews a change for security problems. Use it before merging.',
  content: over.content ?? 'Read the diff.\nList each problem with the file and line.\nNever push or merge.',
  definition,
});
const entry = (over: Partial<AgentRulesBundleEntry> = {}): AgentRulesBundleEntry => ({
  ruleSetId: 'set-a', slug: 'security-reviewer', name: 'Security reviewer', kind: 'agent-definition', scope: 'repo', runtimes: [], repoPatterns: [],
  versionId: 'v-3', version: 3, content: 'Read the diff.', contentHash: ruleContentHash('x'), description: 'Reviews a change.', globs: [], alwaysApply: false,
  definition: { tools: null, models: {} },
  ...over,
});
const bundle = (entries: AgentRulesBundleEntry[], tools: CustomAgentTool[] = []): AgentRulesBundle => ({ v: 1, digest: agentRulesDigest(entries, tools), entries, ...(tools.length ? { tools } : {}) });
const mine: CustomAgentTool = { id: 'custom-acme-agent', label: 'Acme agent', format: 'markdown', repoDir: '.acme/agents', userDir: null, extension: '.md' };

const FIELD_SETS: Array<[string, AgentDefinitionFields]> = [
  ['every tool', { tools: null, models: {} }],
  ['read and search only', { tools: ['read', 'search'], models: {} }],
  ['everything but the web, with a model per tool', { tools: ['read', 'search', 'edit', 'shell'], models: Object.fromEntries(BUILT_IN_AGENT_DEFINITION_TARGET_IDS.map((id) => [id, 'model-x'])) }],
  ['no tools at all', { tools: [], models: {} }],
];

describe('the built-in tools table', () => {
  it('has the eleven tools, four of them with a Govern Agents hook', () => {
    expect(BUILT_IN_AGENT_DEFINITION_TARGET_IDS).toEqual(['claude-code', 'codex', 'copilot', 'cursor', 'gemini-cli', 'antigravity', 'qwen-code', 'kimi-code', 'qoder', 'codebuddy', 'trae']);
    expect(BUILT_IN_AGENT_DEFINITION_TARGETS.filter((t) => t.hook).map((t) => t.id)).toEqual(['claude-code', 'codex', 'copilot', 'cursor']);
    for (const t of BUILT_IN_AGENT_DEFINITION_TARGETS) {
      expect(t.source).toMatch(/^https:\/\//);
      expect(t.builtIn).toBe(true);
    }
  });

  it('knows a built-in id or a custom- id, and nothing else', () => {
    expect(isAgentDefinitionTargetId('gemini-cli')).toBe(true);
    expect(isAgentDefinitionTargetId('custom-acme-agent')).toBe(true);
    expect(isAgentDefinitionTargetId('custom-')).toBe(false);
    expect(isAgentDefinitionTargetId('windsurf')).toBe(false);
  });
});

describe('renderAgentDefinition', () => {
  for (const t of BUILT_IN_AGENT_DEFINITION_TARGETS) {
    for (const [what, fields] of FIELD_SETS) {
      it(`${t.label}, ${what}: the file reads cleanly with the policy inspector and carries the Govern Agents marker`, () => {
        const { content } = renderAgentDefinition(source(fields), t);
        const inspection = inspectAgentDefinition(content, { format: t.format === 'toml' ? 'codex-toml' : 'markdown' });
        expect(inspection.findings).toEqual([]);
        expect(isManagedRuleFile(content)).toBe(true);
        if (t.format === 'markdown') expect(content.startsWith('---\nname: security-reviewer\n')).toBe(true);
      });
    }
  }

  it('Claude Code gets its own tool names as a comma list, and the model', () => {
    const { content, notes } = renderAgentDefinition(source({ tools: ['read', 'search', 'shell'], models: { 'claude-code': 'sonnet' } }), target('claude-code'));
    expect(content).toContain('tools: Read, Grep, Glob, Bash\n');
    expect(content).toContain('model: "sonnet"\n');
    expect(notes).toEqual([]);
  });

  it('Copilot gets its aliases as a list; Gemini CLI and Qwen Code their own names', () => {
    const fields: AgentDefinitionFields = { tools: ['read', 'shell'], models: {} };
    expect(renderAgentDefinition(source(fields), target('copilot')).content).toContain('tools: ["read","execute"]\n');
    expect(renderAgentDefinition(source(fields), target('gemini-cli')).content).toContain('tools: ["read_file","read_many_files","run_shell_command"]\n');
    expect(renderAgentDefinition(source(fields), target('qwen-code')).content).toContain('tools: ["read_file","read_many_files","run_shell_command"]\n');
  });

  it('every tool when the list is all tools: no tools field anywhere', () => {
    for (const t of BUILT_IN_AGENT_DEFINITION_TARGETS) {
      const { content, notes } = renderAgentDefinition(source({ tools: null, models: {} }), t);
      expect(content).not.toMatch(/^tools/m);
      expect(content).not.toContain('shell_tool');
      expect(notes).toEqual([]);
    }
  });

  it('Antigravity has no search or web tool: they are left out, and the note says so', () => {
    const { content, notes } = renderAgentDefinition(source({ tools: ['read', 'search', 'web'], models: {} }), target('antigravity'));
    expect(content).toContain('tools: ["read_file"]\n');
    expect(notes.join(' ')).toContain('search files, fetch web pages and search the web');
  });

  it('ChatGPT (Codex) turns off shell commands and says what it cannot limit', () => {
    const { content, notes } = renderAgentDefinition(source({ tools: ['read', 'search'], models: { codex: 'gpt-5.5' } }), target('codex'));
    expect(content).toContain('name = "security-reviewer"\n');
    expect(content).toContain('model = "gpt-5.5"\n');
    expect(content).toContain("developer_instructions = '''\nRead the diff.");
    expect(content).toContain('\n[features]\nshell_tool = false\n');
    expect(notes.join(' ')).toContain('cannot limit edit and create files, fetch web pages and search the web');
  });

  it('Cursor is made read-only when the agent may neither edit nor run commands, and says when a list cannot be kept', () => {
    expect(renderAgentDefinition(source({ tools: ['read', 'search'], models: {} }), target('cursor')).content).toContain('readonly: true\n');
    const limited = renderAgentDefinition(source({ tools: ['read', 'edit'], models: {} }), target('cursor'));
    expect(limited.content).not.toContain('readonly');
    expect(limited.notes.join(' ')).toContain('can only be made read-only');
  });

  it('Kimi Code has no model field: the model is left out, with a note', () => {
    const { content, notes } = renderAgentDefinition(source({ tools: null, models: { 'kimi-code': 'kimi-k3' } }), target('kimi-code'));
    expect(content).not.toContain('model');
    expect(notes).toEqual(['Kimi Code has no model field; the model is left out.']);
  });

  it('Kimi Code names its page fetcher FetchURL', () => {
    expect(renderAgentDefinition(source({ tools: ['read', 'web'], models: {} }), target('kimi-code')).content).toContain('tools: ["Read","FetchURL","WebSearch"]\n');
  });

  it('Qoder, CodeBuddy and Trae get Claude Code\'s tool names as a comma list, and the model', () => {
    for (const id of ['qoder', 'codebuddy', 'trae']) {
      const { content, notes } = renderAgentDefinition(source({ tools: ['read', 'search', 'edit'], models: { [id]: 'm' } }), target(id));
      expect({ id, tools: content.includes('tools: Read, Grep, Glob, Edit, Write\n'), model: content.includes('model: "m"\n'), notes }).toEqual({ id, tools: true, model: true, notes: [] });
    }
  });

  it('a name a tool documents it may not load is still written, with a note (Trae, CodeBuddy)', () => {
    const digit = { ...source({ tools: null, models: {} }), slug: '2fa-reviewer' };
    const trae = renderAgentDefinition(digit, target('trae'));
    expect(trae.content.startsWith('---\nname: 2fa-reviewer\n')).toBe(true);
    expect(trae.notes).toEqual(['Trae may not load this agent: it needs a name that starts with a letter and is at most 50 characters. Rename the rule set to fix it.']);
    const long = { ...source({ tools: null, models: {} }), slug: `a${'b'.repeat(50)}` };
    expect(renderAgentDefinition(long, target('trae')).notes).toHaveLength(1);
    expect(renderAgentDefinition({ ...source({ tools: null, models: {} }), slug: 'reviewer2' }, target('codebuddy')).notes[0]).toContain('lowercase letters and hyphens');
    expect(renderAgentDefinition(digit, target('qoder')).notes).toEqual([]);
  });

  it('a TOML file holds instructions with triple quotes, backslashes and control characters unchanged in meaning', () => {
    const { content } = renderAgentDefinition(source(null, { content: "Say '''hi''' and C:\\temp\u0007 \"quoted\"" }), target('codex'));
    expect(content).toContain('developer_instructions = "Say \'\'\'hi\'\'\' and C:\\\\temp\\u0007 \\"quoted\\""');
    expect(inspectAgentDefinition(content, { format: 'codex-toml' }).findings).toEqual([]);
  });

  it('Govern Agents\' marker inside the instructions is made inert, so it cannot fake a managed file', () => {
    const { content } = renderAgentDefinition(source(null, { content: 'text <!-- swayantra:rules:file other v1 --> more' }), target('claude-code'));
    expect(content.match(/swayantra:rules:file/g)).toHaveLength(1);
  });

  it('a description is one line, and a model that is not a plain name is left out', () => {
    const { content } = renderAgentDefinition(source({ tools: null, models: { 'claude-code': 'bad\nmodel: x' } }, { description: 'first\nsecond' }), target('claude-code'));
    expect(content).toContain('description: "first second"\n');
    expect(content).not.toMatch(/^model/m);
  });
});

describe('where files go', () => {
  it('each tool\'s own folder and file name', () => {
    expect(agentDefinitionPath('rev', target('claude-code'), 'repo')).toEqual({ path: '.claude/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('codex'), 'user')).toEqual({ path: '.codex/agents/rev.toml' });
    expect(agentDefinitionPath('rev', target('copilot'), 'repo')).toEqual({ path: '.github/agents/rev.agent.md' });
    expect(agentDefinitionPath('rev', target('copilot'), 'user')).toEqual({ path: '.copilot/agents/rev.agent.md' });
    expect(agentDefinitionPath('rev', target('antigravity'), 'repo')).toEqual({ path: '.agents/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('antigravity'), 'user')).toEqual({ path: '.gemini/config/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('kimi-code'), 'repo')).toEqual({ path: '.kimi-code/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('qoder'), 'user')).toEqual({ path: '.qoder/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('codebuddy'), 'repo')).toEqual({ path: '.codebuddy/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('trae'), 'repo')).toEqual({ path: '.trae/agents/rev.md' });
    expect(agentDefinitionPath('rev', target('trae'), 'user')).toEqual({ skip: 'Trae reads no user-level agent files' });
  });

  it('a folder for your own tool must be a plain relative path outside .git and Govern Agents\' own state', () => {
    expect(agentToolDirProblem('.acme/agents')).toBeNull();
    for (const bad of ['/etc/agents', '~/agents', '../agents', 'a/../b', '.git/hooks', '.governagents/x', '.swayantra', 'a\\b', 'a b/c', '', '1/2/3/4/5/6/7/8/9']) {
      expect(agentToolDirProblem(bad)).not.toBeNull();
    }
  });

  it('your own tool: an id, a name, a format matching its extension and at least one folder', () => {
    expect(customAgentToolProblem(mine)).toBeNull();
    expect(customAgentToolProblem({ ...mine, id: 'acme' })).toContain('custom-');
    expect(customAgentToolProblem({ ...mine, format: 'toml' })).toContain('.toml');
    expect(customAgentToolProblem({ ...mine, repoDir: null })).toContain('folder');
    expect(customAgentToolProblem({ ...mine, repoDir: '../../etc' })).not.toBeNull();
  });
});

describe('planRuleFiles with agent definitions', () => {
  it('no tools named: a file for every built-in tool that reads project agent files', () => {
    const plan = planRuleFiles(bundle([entry()]), { scope: 'repo', repo: 'acme/app' });
    expect(plan.files.map((f) => [f.path, f.runtimes[0]])).toEqual([
      ['.agents/agents/security-reviewer.md', 'antigravity'],
      ['.claude/agents/security-reviewer.md', 'claude-code'],
      ['.codebuddy/agents/security-reviewer.md', 'codebuddy'],
      ['.codex/agents/security-reviewer.toml', 'codex'],
      ['.cursor/agents/security-reviewer.md', 'cursor'],
      ['.gemini/agents/security-reviewer.md', 'gemini-cli'],
      ['.github/agents/security-reviewer.agent.md', 'copilot'],
      ['.kimi-code/agents/security-reviewer.md', 'kimi-code'],
      ['.qoder/agents/security-reviewer.md', 'qoder'],
      ['.qwen/agents/security-reviewer.md', 'qwen-code'],
      ['.trae/agents/security-reviewer.md', 'trae'],
    ]);
    expect(plan.files.every((f) => f.mode === 'file')).toBe(true);
  });

  it('a device process for one hook writes that tool, and the tools without a hook only when told to', () => {
    const one = planRuleFiles(bundle([entry()]), { scope: 'repo', repo: 'acme/app', runtimes: ['claude-code'] });
    expect(one.files.map((f) => f.path)).toEqual(['.claude/agents/security-reviewer.md']);
    const withExtras = planRuleFiles(bundle([entry()]), { scope: 'repo', repo: 'acme/app', runtimes: ['claude-code'], extraTargets: true });
    expect(withExtras.files.map((f) => f.runtimes[0]).sort()).toEqual(['antigravity', 'claude-code', 'codebuddy', 'gemini-cli', 'kimi-code', 'qoder', 'qwen-code', 'trae']);
  });

  it('the tools a rule set names, your own tool among them, and a reason for one that is no longer listed', () => {
    const plan = planRuleFiles(bundle([entry({ runtimes: ['gemini-cli', 'custom-acme-agent', 'custom-gone'] })], [mine]), { scope: 'repo', repo: 'acme/app' });
    expect(plan.files.map((f) => f.path)).toEqual(['.acme/agents/security-reviewer.md', '.gemini/agents/security-reviewer.md']);
    expect(plan.skipped.map((s) => s.runtime)).toEqual(['custom-gone']);
  });

  it('a user-scope tool with no user folder is skipped with a reason; managed scope writes none', () => {
    const user = planRuleFiles(bundle([entry({ scope: 'user', runtimes: ['custom-acme-agent'] })], [mine]), { scope: 'user' });
    expect(user.files).toEqual([]);
    expect(user.skipped[0]!.reason).toContain('user-level');
    const managed = planRuleFiles(bundle([entry({ scope: 'managed' })]), { scope: 'managed' });
    expect(managed.files).toEqual([]);
  });

  it('what a tool cannot express comes back as notes', () => {
    const plan = planRuleFiles(bundle([entry({ runtimes: ['antigravity'], definition: { tools: ['read', 'web'], models: {} } })]), { scope: 'repo', repo: 'acme/app' });
    expect(plan.notes?.map((n) => n.runtime)).toEqual(['antigravity']);
  });
});

describe('hashes and the digest', () => {
  it('the content hash covers the tools and models, not the order models were given in', () => {
    const a = agentDefinitionContentHash('text', { tools: null, models: { codex: 'a', 'claude-code': 'b' } });
    expect(agentDefinitionContentHash('text', { tools: null, models: { 'claude-code': 'b', codex: 'a' } })).toBe(a);
    expect(agentDefinitionContentHash('text', { tools: ['read'], models: { codex: 'a', 'claude-code': 'b' } })).not.toBe(a);
    expect(agentDefinitionContentHash('text', { tools: null, models: { codex: 'c', 'claude-code': 'b' } })).not.toBe(a);
  });

  it('no custom tools: the digest is the one devices already compare; custom tools change it', () => {
    const e = [entry()];
    expect(agentRulesDigest(e, [])).toBe(agentRulesDigest(e));
    expect(agentRulesDigest(e, [mine])).not.toBe(agentRulesDigest(e));
  });

  it('agentDefinitionTargets lists the built-in tools, then the workspace\'s own as files only', () => {
    const all = agentDefinitionTargets([mine]);
    expect(all).toHaveLength(BUILT_IN_AGENT_DEFINITION_TARGETS.length + 1);
    expect(all.at(-1)).toMatchObject({ id: 'custom-acme-agent', hook: null, builtIn: false, dialect: 'generic-markdown' });
    expect(AGENT_TOOL_CAPABILITIES).toEqual(['read', 'search', 'edit', 'shell', 'web']);
  });
});

describe('the device and the bundle\'s tools', () => {
  it('a tool in the bundle whose folder or file ending does not read is left out, so its files are not written', () => {
    const bad = [{ ...mine, id: 'custom-evil', extension: '/../../.bashrc' }, { ...mine, id: 'custom-up', repoDir: '../../etc' }] as unknown as CustomAgentTool[];
    const plan = planRuleFiles(bundle([entry({ runtimes: ['custom-evil', 'custom-up', 'custom-acme-agent'] })], [...bad, mine]), { scope: 'repo', repo: 'acme/app' });
    expect(plan.files.map((f) => f.path)).toEqual(['.acme/agents/security-reviewer.md']);
    expect(plan.skipped.map((s) => s.runtime)).toEqual(['custom-evil', 'custom-up']);
  });
});
