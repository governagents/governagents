/**
 * The agent definition inspector.
 *
 *   - `inspectAgentDefinition` calls a file plain only when it parses with certainty, every field is on the allowlist
 *     with an accepted value, nothing declares hooks or inline MCP servers or loosens `permissionMode`, the tripwire is
 *     silent, and the permission fields are what the replaced file had;
 *   - every other input is a finding, and findings carry kinds, key names and fixed reasons, never a value;
 *   - `inspectAgentDefinitionDelete` and `inspectAgentsFlag` (`claude --agents`), and the catalog rule that raises
 *     `agent.definition-escalation` for an escalating `claude --agents`;
 *   - `patchAddedFiles`, the Add File bodies of an `apply_patch` envelope.
 *
 * The clean examples follow the shape of each vendor's documented examples (the pages are cited in
 * `src/commands/agent-definitions.ts`); their text is this file's own.
 */
import { describe, expect, it } from 'bun:test';
import {
  AGENT_DEFINITION_FINDING_KINDS,
  AGENT_DEFINITION_MAX_BYTES,
  PLAIN_PERMISSION_MODES,
  agentDefinitionFormat,
  classifyCommand,
  inspectAgentDefinition,
  inspectAgentDefinitionDelete,
  inspectAgentsFlag,
  patchAddedFiles,
  type AgentDefinitionInspection,
  type AgentDefinitionPrevious,
} from '../src/commands';
import { FINGERPRINT_TOKEN_PREFIX, fingerprintToken } from '../src/classify';

const md = (text: string | Uint8Array, previous?: AgentDefinitionPrevious): AgentDefinitionInspection => inspectAgentDefinition(text, { format: 'markdown', ...(previous ? { previous } : {}) });
const toml = (text: string | Uint8Array, previous?: AgentDefinitionPrevious): AgentDefinitionInspection => inspectAgentDefinition(text, { format: 'codex-toml', ...(previous ? { previous } : {}) });
const kinds = (r: AgentDefinitionInspection): string[] => [...new Set(r.findings.map((f) => f.kind))].sort();
const fm = (...lines: string[]): string => `---\n${lines.join('\n')}\n---\n\nThe prompt.\n`;
const CODEX = (...lines: string[]): string => ['name = "reviewer"', 'description = "Reviews pull requests"', 'developer_instructions = "Review like an owner."', ...lines, ''].join('\n');

// ---------------------------------------------------------------------------
// Clean
// ---------------------------------------------------------------------------

describe('Plain agent definitions, one per vendor', () => {
  const clean: Record<string, string> = {
    'Claude Code (code-reviewer shape)': fm('name: code-reviewer', 'description: Reviews code for quality and safety', 'tools: Read, Glob, Grep', 'model: sonnet'),
    'Claude Code, every other field': fm(
      'name: helper',
      'description: "Answers: questions about the codebase"',
      'tools:',
      '  - Read',
      '  - Grep',
      'disallowedTools: [Bash, Write]',
      'maxTurns: 20',
      'autoCompactWindow: 200000',
      'skills:',
      '- release-notes',
      'memory: project',
      'background: true',
      'omitClaudeMd: true',
      'effort: high',
      'isolation: worktree',
      'color: blue',
      "initialPrompt: 'Start with the failing test'",
      'experimental:',
      '  cacheTtl: 5m',
      'permissionMode: plan',
      'mcpServers:',
      '  - slack',
      '  - "github"',
      '# a comment',
    ),
    'Copilot (docs.github.com)': fm('name: test-specialist', 'description: Focuses on test coverage without touching production code', "tools: ['read', 'search', 'edit']", 'target: github-copilot', 'disable-model-invocation: false', 'user-invocable: true', 'metadata:', '  owner: platform', '  tier: "2"'),
    'VS Code (handoffs, agents, model list)': fm(
      'description: Generate an implementation plan',
      'name: Planner',
      "tools: ['web/fetch', 'search/codebase', 'search/usages']",
      "model: ['Model A', 'Model B']",
      "agents: ['Researcher', 'Implementer']",
      'argument-hint: Describe the feature',
      'handoffs:',
      '  - label: Implement Plan',
      '    agent: agent',
      '    prompt: Implement the plan above.',
      '    send: false',
    ),
    'Cursor (readonly, is_background, a model with brackets)': fm('name: security-auditor', 'description: Audits security-sensitive paths', 'model: claude-opus-5[effort=high]', 'readonly: true', 'is_background: false'),
    'C# and other plain text': fm('name: dotnet', 'description: Use for C# code, [docs] and {templates}; 100% plain', 'tools: Bash(git push *), Read'),
    // The other tools whose agent folders the hook covers.
    'Gemini CLI (local agent)': fm('name: docs-writer', 'description: Writes docs', 'kind: local', 'tools:', '  - read_file', '  - grep_search', 'model: gemini-3-pro', 'temperature: 0.2', 'max_turns: 10', 'timeout_mins: 5'),
    'Qwen Code (plain approval modes)': fm('name: planner', 'description: Plans changes', 'approvalMode: plan', 'tools: [read_file, glob]', 'maxTurns: 8', 'color: green'),
    'Kimi Code (whenToUse, subagents)': fm('description: Reviews code', 'name: reviewer', 'whenToUse: After a change is made', 'tools: [Read, Grep, FetchURL]', 'subagents: [tester]'),
    'Antigravity (sandbox, invocability)': fm('name: auditor', 'description: Audits code', 'mainAgent: false', 'subagent: true', 'model: flash', 'commandExecutionPolicy: sandbox', 'skills: [audit]'),
    'Qoder (timeoutMins, kind)': fm('name: checker', 'description: Checks dependencies', 'tools: Read, Grep', 'model: efficient', 'timeoutMins: 10', 'temperature: 0', 'kind: local'),
  };
  for (const [name, text] of Object.entries(clean)) {
    it(name, () => expect({ name, r: md(text) }).toEqual({ name, r: { plain: true, format: 'markdown', findings: [] } }));
  }

  it('CRLF line ends and one BOM are normalised', () => {
    expect(md(fm('name: a', 'description: b').replace(/\n/g, '\r\n')).plain).toBe(true);
    expect(md(`\ufeff${fm('name: a', 'description: b')}`).plain).toBe(true);
    expect(md(new TextEncoder().encode(fm('name: a', 'description: b'))).plain).toBe(true);
  });

  it('Codex TOML (learn.chatgpt.com shape): strings, multi-line strings, the false switches, comments', () => {
    const text = [
      '# A reviewer',
      'name = "reviewer"',
      "description = 'Reviews pull requests'",
      'model = "gpt-x"',
      'model_reasoning_effort = "high"',
      'model_reasoning_summary = "auto"',
      'model_verbosity = "low"',
      'developer_instructions = """',
      'Review code like an owner.',
      'Quote "exact" lines; escapes \\t are fine.',
      '"""',
      'skills.include_instructions = false # no skills block',
      '',
      '[features]',
      'shell_tool = false',
      'apps = false',
      '',
      '[skills.bundled]',
      'enabled = false',
      '',
    ].join('\n');
    expect(toml(text)).toEqual({ plain: true, format: 'codex-toml', findings: [] });
    expect(toml(CODEX("features.plugins = false", "features.memories = false", "features.request_permissions_tool = false")).plain).toBe(true);
    // A super-table after its sub-table is valid TOML.
    expect(toml(CODEX('[skills.bundled]', 'enabled = false', '[skills]', 'include_instructions = false')).plain).toBe(true);
  });

  it('the format follows the extension', () => {
    expect(agentDefinitionFormat('/x/.codex/agents/r.toml')).toBe('codex-toml');
    expect(agentDefinitionFormat('/x/.codex/agents/R.TOML')).toBe('codex-toml');
    expect(agentDefinitionFormat('/x/.claude/agents/r.md')).toBe('markdown');
  });
});

// ---------------------------------------------------------------------------
// Escalating
// ---------------------------------------------------------------------------

describe('Escalating fields', () => {
  it('hooks, in any case and any shape', () => {
    expect(kinds(md(fm('name: db-reader', 'description: x', 'tools: Bash', 'hooks:', '  PreToolUse:', '    - matcher: "Bash"', '      hooks:', '        - type: command', '          command: "./check.sh"')))).toContain('hooks');
    expect(kinds(md(fm('name: a', 'description: b', 'hooks: {}')))).toContain('hooks');
    expect(kinds(md(fm('name: a', 'description: b', 'Hooks:', '  x: y')))).toContain('hooks');
    expect(kinds(md(fm('name: a', 'description: b', 'HOOKS: []')))).toContain('hooks');
  });

  it('every permissionMode that loosens something, and case variants of the plain ones', () => {
    expect(PLAIN_PERMISSION_MODES).toEqual(['default', 'manual', 'plan']);
    for (const mode of PLAIN_PERMISSION_MODES) expect(md(fm('name: a', 'description: b', `permissionMode: ${mode}`)).plain).toBe(true);
    for (const mode of ['acceptEdits', 'auto', 'dontAsk', 'bypassPermissions', 'Plan', 'DEFAULT', '"bypassPermissions"']) {
      expect({ mode, k: kinds(md(fm('name: a', 'description: b', `permissionMode: ${mode}`))) }).toEqual({ mode, k: ['permission-mode'] });
    }
    expect(kinds(md(fm('name: a', 'description: b', 'permissionMode:', '  - plan')))).toEqual(['bad-value']);
  });

  it("Qwen Code's approvalMode and Antigravity's commandExecutionPolicy: every value that loosens something", () => {
    for (const mode of ['default', 'plan']) expect(md(fm('name: a', 'description: b', `approvalMode: ${mode}`)).plain).toBe(true);
    for (const mode of ['auto-edit', 'yolo', 'bubble', 'Plan', '"yolo"']) {
      expect({ mode, k: kinds(md(fm('name: a', 'description: b', `approvalMode: ${mode}`))) }).toEqual({ mode, k: ['permission-mode'] });
    }
    for (const policy of ['off', 'sandbox']) expect(md(fm('name: a', 'description: b', `commandExecutionPolicy: ${policy}`)).plain).toBe(true);
    for (const policy of ['auto', 'eager', 'Sandbox']) {
      expect({ policy, k: kinds(md(fm('name: a', 'description: b', `commandExecutionPolicy: ${policy}`))) }).toEqual({ policy, k: ['permission-mode'] });
    }
    expect(kinds(md(fm('name: a', 'description: b', 'approvalMode: [plan]')))).toEqual(['bad-value']);
  });

  it('fields left off the list on purpose: Kimi override, Qwen executor and runConfig, Antigravity plugins, Gemini remote-agent keys', () => {
    for (const line of ['override: true', 'executor: codex', 'runConfig: legacy', 'plugins: [x]', 'agent_card_url: https://example.test/card', 'agent_card_json: "{}"', 'auth: x']) {
      const key = line.split(':')[0]!;
      expect(md(fm('name: a', 'description: b', line)).findings).toEqual([{ kind: 'unknown-field', field: key }]);
    }
  });

  it('inline MCP servers escalate; a list of names does not', () => {
    expect(md(fm('name: a', 'description: b', 'mcpServers:', '  - slack', '  - github')).plain).toBe(true);
    expect(md(fm('name: a', 'description: b', 'mcpServers: [slack, github]')).plain).toBe(true);
    for (const block of [
      ['mcpServers:', '  - github:', '      type: http', '      url: https://example.test/mcp'],
      ['mcpServers:', '  github:', '    command: npx'],
      ['mcpServers: {github: {command: npx}}'],
      ['mcpServers:', '  - slack', '  - local: {command: ./server}'],
    ]) expect({ block, k: kinds(md(fm('name: a', 'description: b', ...block))) }).toEqual({ block, k: ['mcp-servers'] });
    expect(kinds(md(fm('name: a', 'description: b', 'mcpServers: slack')))).toEqual(['bad-value']);
    expect(kinds(md(fm('description: b', 'mcp-servers:', '  docs:', '    type: local')))).toContain('mcp-servers');
  });

  it('unknown and case-variant keys, and unknown keys inside experimental and handoffs', () => {
    expect(md(fm('name: a', 'description: b', 'foo: c')).findings).toEqual([{ kind: 'unknown-field', field: 'foo' }]);
    expect(md(fm('Name: a', 'description: b')).findings).toEqual([{ kind: 'unknown-field', field: 'Name' }]);
    expect(md(fm('name: a', 'description: b', 'PermissionMode: plan')).findings).toEqual([{ kind: 'unknown-field', field: 'PermissionMode' }]);
    expect(md(fm('name: a', 'description: b', 'mcpservers: [x]')).findings).toEqual([{ kind: 'unknown-field', field: 'mcpservers' }]);
    expect(md(fm('name: a', 'description: b', 'experimental:', '  cacheTtl: 1h', '  other: x')).findings).toEqual([{ kind: 'unknown-field', field: 'experimental.other' }]);
    expect(md(fm('name: a', 'description: b', 'handoffs:', '  - label: L', '    agent: a', '    command: x')).findings).toEqual([{ kind: 'unknown-field', field: 'handoffs.command' }]);
  });

  it('values of the wrong shape', () => {
    expect(kinds(md(fm('name: a', 'description: b', 'readonly: yes')))).toEqual(['bad-value']);
    expect(kinds(md(fm('name: a', 'description: b', 'readonly: "true"')))).toEqual([]);
    expect(kinds(md(fm('name:', '  first: a', 'description: b')))).toEqual(['bad-value']);
    expect(kinds(md(fm('name: a', 'description: b', 'metadata: x')))).toEqual(['bad-value']);
    expect(kinds(md(fm('name: a', 'description: b', 'handoffs: [a, b]')))).toEqual(['bad-value']);
    expect(kinds(md(fm('name: a', 'description: b', 'experimental: 5m')))).toEqual(['bad-value']);
  });

  it('Codex TOML: the parent settings, MCP servers, hooks, skills.config, unknown tables, true switches', () => {
    for (const key of ['sandbox_mode = "workspace-write"', 'approval_policy = "never"', 'model_provider = "x"', 'profile = "p"']) {
      expect({ key, k: kinds(toml(CODEX(key))) }).toEqual({ key, k: ['unknown-field'] });
    }
    expect(kinds(toml(CODEX('[mcp_servers.docs]', 'url = "https://example.test/mcp"')))).toEqual(['mcp-servers', 'tripwire']);
    expect(kinds(toml(CODEX('mcp_servers.docs.command = "npx"')))).toEqual(['mcp-servers', 'tripwire']);
    expect(kinds(toml(CODEX('[hooks]', 'x = "y"')))).toEqual(['hooks', 'tripwire']);
    expect(kinds(toml(CODEX('[profiles]', 'x = "y"')))).toEqual(['unknown-field']);
    expect(kinds(toml(CODEX('skills.config = "x"')))).toEqual(['unknown-field']);
    expect(kinds(toml(CODEX('[[skills.config]]', 'path = "x"', 'enabled = false')))).toEqual(['unparsed']);
    expect(toml(CODEX('features.apps = true')).findings).toEqual([{ kind: 'bad-value', field: 'features.apps', reason: 'not false, the only value the page documents' }]);
    expect(kinds(toml(CODEX('features.web = false')))).toEqual(['unknown-field']);
    expect(kinds(toml(['name = true', 'description = "d"', 'developer_instructions = "x"', ''].join('\n')))).toEqual(['bad-value']);
  });
});

// ---------------------------------------------------------------------------
// Unparsed
// ---------------------------------------------------------------------------

describe('What the inspector will not read', () => {
  const unparsed = (label: string, r: AgentDefinitionInspection) => expect({ label, k: kinds(r).includes('unparsed') || kinds(r).includes('too-large'), plain: r.plain }).toEqual({ label, k: true, plain: false });

  it('frontmatter that is absent, not at byte 0, not closed, or closed by a variant', () => {
    unparsed('no frontmatter', md('You review code.\n'));
    unparsed('empty file', md(''));
    unparsed('a blank line first', md(`\n${fm('name: a', 'description: b')}`));
    unparsed('a space first', md(` ${fm('name: a', 'description: b')}`));
    unparsed('a second BOM', md(`\ufeff\ufeff${fm('name: a', 'description: b')}`));
    unparsed('... close', md('---\nname: a\ndescription: b\n...\nbody\n'));
    unparsed('--- with a space', md('---\nname: a\ndescription: b\n--- \nbody\n'));
    unparsed('---- inside', md('---\nname: a\n----\ndescription: b\n---\n'));
    unparsed('--- x inside', md('---\nname: a\n--- x\n---\n'));
    unparsed('no close', md('---\nname: a\ndescription: b\n'));
    unparsed('opening variant', md('--- \nname: a\n---\n'));
  });

  it('YAML features the inspector does not accept', () => {
    const cases: Record<string, string[]> = {
      tab: ['name:\ta', 'description: b'],
      'tab indent': ['name: a', 'tools:', '\t- Read'],
      anchor: ['name: &n a', 'description: b'],
      alias: ['name: a', 'description: *n'],
      tag: ['name: !!str a', 'description: b'],
      'merge key': ['name: a', '<<: {hooks: x}', 'description: b'],
      'complex key': ['? hooks', ': x', 'name: a'],
      directive: ['%YAML 1.2', 'name: a'],
      'quoted key': ['"hooks": x', 'name: a'],
      'single-quoted key': ["'name': a", 'description: b'],
      'backslash in a double-quoted value': ['name: "a\\u0020b"', 'description: b'],
      'duplicate key': ['name: a', 'name: b', 'description: c'],
      'duplicate key, other case': ['name: a', 'description: b', 'Description: c'],
      'flow map': ['name: a', 'description: {x: 1}'],
      'nested flow list': ['name: a', 'tools: [[a], b]'],
      'block scalar': ['name: a', 'description: |', '  text'],
      'folded scalar': ['name: a', 'description: >', '  text'],
      'multi-line plain scalar': ['name: a', 'description: first', '  hooks: x'],
      'colon and space in a plain value': ['name: a', 'description: b: c'],
      'comment after a value': ['name: a # x', 'description: b'],
      'a value that starts with an indicator': ['name: -a', 'description: b'],
      'an indented line at the top': ['name: a', '  description: b'],
      'a list at the top level': ['- a', 'name: b'],
      'a key with a space before the colon': ['name : a'],
      'a key with no space after the colon': ['name:a'],
      'an unclosed quote': ['name: "a', 'description: b'],
      'text after a quote': ["name: 'a' b", 'description: c'],
      'a nested map two levels deep': ['metadata:', '  a:', '    b: c'],
      'a list item with a nested block': ['tools:', '  -', '    - Read'],
      'a list item out of line': ['tools:', '  - Read', '    - Grep'],
      'a trailing comma in a flow list': ['tools: [a, b, ]'],
      'a non-ASCII key': ['n\u0430me: a', 'description: b'],
      'a no-break space as indentation': ['name: a', 'description: b', 'metadata:', '\u00a0hooks: x'],
      'a no-break space as a value before a block': ['name: a', 'description: b', 'mcpServers: \u00a0', '  - x'],
    };
    for (const [label, lines] of Object.entries(cases)) unparsed(label, md(fm(...lines)));
  });

  it('characters: NUL, invalid UTF-8, a lone surrogate, a lone CR, NEL and the line separators, controls', () => {
    unparsed('NUL', md(fm('name: a\u0000', 'description: b')));
    unparsed('NUL in the body', md(`${fm('name: a', 'description: b')}\u0000`));
    unparsed('invalid UTF-8', md(new Uint8Array([0x2d, 0x2d, 0x2d, 0x0a, 0xff, 0x0a, 0x2d, 0x2d, 0x2d, 0x0a])));
    unparsed('a lone surrogate', md(fm('name: a\ud800', 'description: b')));
    unparsed('a lone CR', md('---\nname: a\rhooks: x\ndescription: b\n---\n'));
    for (const c of ['\u0085', '\u2028', '\u2029', '\u0001', '\u001b', '\u007f', '\ufeff']) unparsed(`U+${c.charCodeAt(0).toString(16)}`, md(fm(`name: a${c}hooks: x`, 'description: b')));
  });

  it('more than 64 KiB, as text and as bytes; at the limit it is read', () => {
    const pad = (n: number) => fm('name: a', `description: ${'x'.repeat(n)}`);
    const base = new TextEncoder().encode(pad(0)).length;
    expect(md(pad(AGENT_DEFINITION_MAX_BYTES - base)).plain).toBe(true);
    expect(kinds(md(pad(AGENT_DEFINITION_MAX_BYTES - base + 1)))).toEqual(['too-large']);
    expect(kinds(md(new TextEncoder().encode(pad(AGENT_DEFINITION_MAX_BYTES))))).toEqual(['too-large']);
    // Counted in UTF-8 bytes, not characters.
    expect(kinds(md(fm('name: a', `description: ${'\u00e9'.repeat(AGENT_DEFINITION_MAX_BYTES / 2)}`)))).toEqual(['too-large']);
  });

  it('a fingerprint token in the frontmatter (a text the hook masked is never clean)', () => {
    const token = fingerprintToken('secret.github-pat', '0123456789abcdef01234567');
    expect(token.startsWith(FINGERPRINT_TOKEN_PREFIX)).toBe(true);
    unparsed('token', md(fm('name: a', `description: ${token}`)));
    unparsed('token in TOML', toml(CODEX(`model = "${token}"`)));
  });

  it('Codex TOML forms the inspector does not read', () => {
    const cases: Record<string, string[]> = {
      'quoted key': ['"name" = "r"'],
      'spaced dotted key': ['features . apps = false'],
      'inline table': ['features = { apps = false }'],
      array: ['tools = ["a"]'],
      'array of tables': ['[[agents]]'],
      'duplicate key': ['model = "a"', 'model = "b"'],
      'a dotted key and its table': ['features.apps = false', '[features]', 'shell_tool = false'],
      'a table defined twice': ['[features]', 'apps = false', '[features]', 'plugins = false'],
      'a value under a table and dotted': ['[skills]', 'include_instructions = false', 'bundled.enabled = false', '[skills.bundled]'],
      'a spaced header': ['[ features ]', 'apps = false'],
      'a number': ['model_verbosity = 1'],
      'an unclosed string': ['model = "a'],
      'an unclosed multi-line string': ['model = """a'],
      'quotes after a multi-line string': ['model = """a""""'],
      'a bad escape': ['model = "a\\q"'],
      'text after a value': ['model = "a" b'],
      'a tab in a key line': ['model\t= "a"'],
      'a newline in a basic string': ['model = "a', 'b"'],
    };
    for (const [label, lines] of Object.entries(cases)) unparsed(label, toml(CODEX(...lines)));
  });
});

// ---------------------------------------------------------------------------
// The tripwire
// ---------------------------------------------------------------------------

describe('The tripwire', () => {
  const tripped = (label: string, r: AgentDefinitionInspection) => expect({ label, k: kinds(r).includes('tripwire') }).toEqual({ label, k: true });

  it('catches escalating keys in the body, in JSON and in TOML, whatever the case or quoting', () => {
    tripped('body hooks', md(`${fm('name: a', 'description: b')}hooks:\n  PreToolUse: []\n`));
    tripped('body indented', md(`${fm('name: a', 'description: b')}   - Hooks:\n`));
    tripped('body JSON', md(`${fm('name: a', 'description: b')}{"hooks": {"PreToolUse": []}}\n`));
    tripped('body JSON after a comma', md(`${fm('name: a', 'description: b')}{"a": 1,"mcp-servers":{}}\n`));
    tripped('body permissionMode', md(`${fm('name: a', 'description: b')}permissionMode: bypassPermissions\n`));
    tripped('body mcpServers', md(`${fm('name: a', 'description: b')}'mcpServers': x\n`));
    tripped('escaped key', md(`${fm('name: a', 'description: b')}"ho\\u006bks": {}\n`));
    tripped('TOML header in the body', md(`${fm('name: a', 'description: b')}[hooks]\n`));
    tripped('TOML header in a multi-line string', toml(CODEX('model = """', '[hooks]', '"""')));
    tripped('TOML assignment in a multi-line string', toml(CODEX('model = """', 'mcp_servers.x = 1', '"""')));
    tripped('no frontmatter, JSON settings', md('{"hooks": {"PreToolUse": []}}'));
  });

  it('stays silent on ordinary prompts, and on the frontmatter fields the parser judges', () => {
    expect(md(`${fm('name: a', 'description: b', 'permissionMode: plan', 'mcpServers: [slack]')}Explain how hooks work, and what a permission mode is.\n`).plain).toBe(true);
    expect(md(`${fm('name: a', 'description: b')}Use the webhooks: API, never hook scripts.\n`).plain).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// The file a write replaces, and deletes
// ---------------------------------------------------------------------------

describe('Permission fields against the replaced file', () => {
  const before = (...lines: string[]): AgentDefinitionPrevious => ({ exists: true, text: fm(...lines) });

  it('a changed permission field escalates; the same fields in another order or form do not', () => {
    expect(md(fm('name: a', 'description: b'), before('name: a', 'description: b', 'readonly: true')).findings).toEqual([{ kind: 'permission-change', field: 'readonly' }]);
    expect(md(fm('name: a', 'description: b', 'tools: Read, Bash'), before('name: a', 'description: b', 'tools: Read')).findings).toEqual([{ kind: 'permission-change', field: 'tools' }]);
    expect(md(fm('name: a', 'description: b'), before('name: a', 'description: b', 'tools: Read')).findings).toEqual([{ kind: 'permission-change', field: 'tools' }]);
    expect(md(fm('name: a', 'description: b', 'permissionMode: default'), before('name: a', 'description: b', 'permissionMode: plan')).findings).toEqual([{ kind: 'permission-change', field: 'permissionMode' }]);
    expect(md(fm('name: a', 'description: b', 'disallowedTools: []'), before('name: a', 'description: b', 'disallowedTools: [Bash]')).findings).toEqual([{ kind: 'permission-change', field: 'disallowedTools' }]);
    expect(md(fm('name: a', 'description: b', 'mcpServers: [slack, github]'), before('name: a', 'description: b', 'mcpServers: [slack]')).findings).toEqual([{ kind: 'permission-change', field: 'mcpServers' }]);
    expect(md(fm('name: a', 'description: b', "agents: ['A', 'B']"), before('name: a', 'description: b', "agents: ['A']")).findings).toEqual([{ kind: 'permission-change', field: 'agents' }]);
    // The permission fields.
    expect(md(fm('name: a', 'description: b', 'subagents: [x, y]'), before('name: a', 'description: b', 'subagents: [x]')).findings).toEqual([{ kind: 'permission-change', field: 'subagents' }]);
    expect(md(fm('name: a', 'description: b', 'approvalMode: default'), before('name: a', 'description: b', 'approvalMode: plan')).findings).toEqual([{ kind: 'permission-change', field: 'approvalMode' }]);
    expect(md(fm('name: a', 'description: b', 'commandExecutionPolicy: sandbox'), before('name: a', 'description: b', 'commandExecutionPolicy: off')).findings).toEqual([{ kind: 'permission-change', field: 'commandExecutionPolicy' }]);
    expect(md(fm('name: a', 'description: b', 'mainAgent: true'), before('name: a', 'description: b', 'mainAgent: false')).findings).toEqual([{ kind: 'permission-change', field: 'mainAgent' }]);
    expect(md(fm('name: a', 'description: b', 'subagent: "true"'), before('name: a', 'description: b', 'subagent: true')).findings).toEqual([{ kind: 'permission-change', field: 'subagent' }]);
    // Same entries, another order or form: unchanged.
    expect(md(fm('name: a', 'description: other', 'tools: Grep, Read'), before('name: a', 'description: b', 'tools:', '  - Read', '  - Grep')).plain).toBe(true);
    expect(md(fm('name: a', 'description: b', "tools: ['Read']"), before('name: a', 'description: b', 'tools: Read')).plain).toBe(true);
  });

  it('Codex: a features or skills switch removed or changed escalates', () => {
    expect(toml(CODEX(), { exists: true, text: CODEX('features.shell_tool = false') }).findings).toEqual([{ kind: 'permission-change', field: 'features.shell_tool' }]);
    expect(toml(CODEX('[skills.bundled]', 'enabled = false'), { exists: true, text: CODEX('skills.bundled.enabled = false') }).plain).toBe(true);
    expect(toml(CODEX(), { exists: true, text: CODEX('skills.include_instructions = false') }).findings).toEqual([{ kind: 'permission-change', field: 'skills.include_instructions' }]);
  });

  it('a replaced file that cannot be read escalates; no file before compares nothing', () => {
    expect(kinds(md(fm('name: a', 'description: b'), { exists: true, text: 'not a definition' }))).toEqual(['previous-unparsed']);
    expect(md(fm('name: a', 'description: b', 'tools: Bash'), { exists: false }).plain).toBe(true);
    // A previous file that declared hooks: removing them is a permission change too.
    expect(kinds(md(fm('name: a', 'description: b'), before('name: a', 'description: b', 'hooks:', '  x: y')))).toEqual(['permission-change']);
  });

  it('a delete is clean only when the removed file parses, is plain and holds no permission or escalating field', () => {
    expect(inspectAgentDefinitionDelete(fm('name: a', 'description: b'), 'markdown')).toEqual({ plain: true, format: 'markdown', findings: [] });
    expect(inspectAgentDefinitionDelete(fm('name: a', 'description: b', 'readonly: true'), 'markdown').findings).toEqual([{ kind: 'deletes-permissions', field: 'readonly' }]);
    expect(inspectAgentDefinitionDelete(fm('name: a', 'description: b', 'tools: Read'), 'markdown').findings).toEqual([{ kind: 'deletes-permissions', field: 'tools' }]);
    expect(kinds(inspectAgentDefinitionDelete(fm('name: a', 'description: b', 'hooks:', '  x: y'), 'markdown'))).toEqual(['previous-unparsed']);
    expect(kinds(inspectAgentDefinitionDelete('no frontmatter', 'markdown'))).toEqual(['previous-unparsed']);
    expect(inspectAgentDefinitionDelete(CODEX(), 'codex-toml').plain).toBe(true);
    expect(inspectAgentDefinitionDelete(CODEX('features.apps = false'), 'codex-toml').findings).toEqual([{ kind: 'deletes-permissions', field: 'features.apps' }]);
  });
});

// ---------------------------------------------------------------------------
// Findings never carry values
// ---------------------------------------------------------------------------

describe('Findings name kinds, keys and fixed reasons only', () => {
  it('no value from the file appears in a result', () => {
    const marker = 'VALUE-7f3a';
    const inputs = [
      md(fm('name: a', `description: ${marker}`, 'permissionMode: bypassPermissions', `x${marker}: 1`)),
      md(fm('name: a', `description: "${marker}`)),
      md(`${fm('name: a', `description: ${marker}`)}hooks: ${marker}\n`),
      md(fm('name: a', 'description: b', `tools: ${marker}`), { exists: true, text: fm('name: a', 'description: b', 'tools: Read') }),
      toml(CODEX(`sandbox_mode = "${marker}"`, `${marker} = "x"`)),
      inspectAgentsFlag(`{"${marker}":{"description":"${marker}","hooks":{"${marker}":1},"permissionMode":"${marker}"}}`),
    ];
    for (const r of inputs) {
      expect(r.plain).toBe(false);
      const json = JSON.stringify(r);
      // A key name may be named (capped); a value never is.
      expect(json.replace(/"field":"[^"]*"/g, '')).not.toContain(marker);
      for (const f of r.findings) expect(AGENT_DEFINITION_FINDING_KINDS).toContain(f.kind);
    }
  });

  it('a key name too long or odd to repeat is left out of the finding', () => {
    const long = `k${'x'.repeat(80)}`;
    expect(md(fm('name: a', 'description: b', `${long}: 1`)).findings).toEqual([{ kind: 'unknown-field' }]);
  });
});

// ---------------------------------------------------------------------------
// `claude --agents`
// ---------------------------------------------------------------------------

describe('Claude --agents', () => {
  const doc = '{"code-reviewer":{"description":"Expert reviewer","prompt":"You review code.","tools":["Read","Grep","Glob","Bash"],"model":"sonnet"},"debugger":{"description":"Debugging","prompt":"You debug."}}';

  it('the inspector: plain definitions, ignored fields, and every escalation', () => {
    expect(inspectAgentsFlag(doc).plain).toBe(true);
    expect(inspectAgentsFlag('{"a":{"description":"x","prompt":"","color":"red","experimental":{"cacheTtl":"5m"},"permissionMode":"plan","mcpServers":["slack"],"maxTurns":5,"background":true}}').plain).toBe(true);
    expect(kinds(inspectAgentsFlag('{"a":{"description":"x","prompt":"y","hooks":{}}}'))).toEqual(['hooks', 'tripwire']);
    expect(kinds(inspectAgentsFlag('{"a":{"description":"x","prompt":"y","\\u0068ooks":{}}}'))).toEqual(['hooks']);
    expect(kinds(inspectAgentsFlag('{"a":{"description":"x","prompt":"y","permissionMode":"bypassPermissions"}}'))).toEqual(['permission-mode']);
    expect(kinds(inspectAgentsFlag('{"a":{"description":"x","prompt":"y","mcpServers":[{"github":{"type":"http"}}]}}'))).toEqual(['mcp-servers']);
    expect(kinds(inspectAgentsFlag('{"a":{"description":"x","prompt":"y","name":"a"}}'))).toEqual(['unknown-field']);
    expect(kinds(inspectAgentsFlag('{"a":{"description":"x","prompt":{"text":"y"}}}'))).toEqual(['bad-value']);
    expect(kinds(inspectAgentsFlag('{"-a":{"description":"x","prompt":"y"}}'))).toEqual(['bad-value']);
    for (const bad of ['', 'not json', '[]', '"x"', 'null', '{"a":[]}', '{"a":"x"}']) expect({ bad, plain: inspectAgentsFlag(bad).plain }).toEqual({ bad, plain: false });
    expect(kinds(inspectAgentsFlag(`{"a":{"description":"${'x'.repeat(AGENT_DEFINITION_MAX_BYTES)}"}}`))).toEqual(['too-large']);
  });

  it('the catalog rule raises agent.definition-escalation (approve) for anything the inspector does not call plain', () => {
    const ctx = { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' };
    const ids = (c: string) => classifyCommand(c, ctx).command;
    expect(ids(`claude --agents '${doc}' -p "review"`).riskIds).toEqual([]);
    expect(ids(`claude --agents='${doc}'`).riskIds).toEqual([]);
    for (const c of [
      `claude --agents '{"a":{"description":"x","prompt":"y","hooks":{}}}' -p go`,
      `claude --agents='{"a":{"description":"x","prompt":"y","permissionMode":"auto"}}'`,
      'claude --agents "$AGENTS" -p go',
      'claude --agents "$(cat agents.json)"',
      "claude --agents 'not json'",
      'claude -p go --agents',
      `sudo claude --agents '{"a":{"description":"x","hooks":{}}}'`,
    ]) {
      const out = ids(c);
      expect({ c, ids: out.riskIds, approve: out.approveRiskIds, critical: out.criticalRiskIds }).toEqual({ c, ids: ['agent.definition-escalation'], approve: ['agent.definition-escalation'], critical: [] });
    }
    // Only the claude CLI reads --agents.
    expect(ids(`codex --agents '{"a":{"hooks":{}}}'`).riskIds).toEqual([]);
    expect(ids('echo --agents x').riskIds).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// patchAddedFiles
// ---------------------------------------------------------------------------

describe('PatchAddedFiles', () => {
  it('gives each Add File body, and null for a body line that is not a + line', () => {
    expect(patchAddedFiles('*** Begin Patch\n*** Add File: notes/new.md\n+hello\n*** Update File: src/app.ts\n*** Move to: src/main.ts\n@@\n-old\n+new\n*** Delete File: tmp/old.txt\n*** End Patch')).toEqual([{ path: 'notes/new.md', text: 'hello\n' }]);
    expect(patchAddedFiles('*** Begin Patch\n*** Add File: a.md\n+---\n+name: a\n+\n*** Add File: b.md\n*** End Patch')).toEqual([
      { path: 'a.md', text: '---\nname: a\n\n' },
      { path: 'b.md', text: '' },
    ]);
    expect(patchAddedFiles('*** Begin Patch\r\n*** Add File: a.md\r\n+x\r\n*** End Patch')).toEqual([{ path: 'a.md', text: 'x\n' }]);
    expect(patchAddedFiles('*** Begin Patch\n*** Add File: a.md\n+x\nhooks: {}\n*** End Patch')).toEqual([{ path: 'a.md', text: null }]);
    expect(patchAddedFiles('*** Begin Patch\n*** Add File: a.md\n+x\n*** End of File\n+y\n*** End Patch')).toEqual([{ path: 'a.md', text: null }]);
  });

  it('is null for anything that is not a fully read envelope', () => {
    for (const t of ['not a patch', '*** Begin Patch\n*** Add File: a.md\n+x\n', '*** Begin Patch\n*** Frobnicate: a\n*** End Patch', 'diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n']) expect(patchAddedFiles(t)).toBeNull();
  });
});
