/**
 * The `agent-definition` path class and its
 * locations. A Markdown file in the `agents` folder of `.claude`, `.github`, `.copilot`, `.cursor` or `.codex` (or a TOML
 * file in `.codex/agents`) is `agent-definition`, in every POSIX, Windows, Git Bash, `%USERPROFILE%`, case and root-alias
 * spelling. Every path that is agent config for another reason (managed folders, installed plugins, hooks, settings, MCP
 * files, look-alike, unresolved, glob, short-name, trailing-dot and directory spellings) stays `agent-config`.
 *
 * The locations are the vendors' (read 17 October 2026; `src/commands/agent-definitions.ts` quotes them):
 * code.claude.com/docs/en/sub-agents (recursive), code.visualstudio.com/docs/copilot/customization/custom-agents,
 * Copilot CLI's cli-config-dir-reference, cursor.com/docs/agent/subagents and learn.chatgpt.com/docs/agent-configuration/
 * subagents.
 *
 * the risk ids: every change to a documented location raises `agent.definition-write` and no `agent.config-tamper`;
 * a change whose full content the call does not carry (anything but a Claude Code `Write` and a Codex `apply_patch`
 * Add File or Delete File) also raises `agent.definition-escalation`; every floor case still raises
 * `agent.config-tamper`, as before.
 */
import { describe, expect, it } from 'bun:test';
import {
  AGENT_DEFINITION_ESCALATION_FLOOR,
  AGENT_DEFINITION_FOLDERS,
  AGENT_DEFINITION_WRITE_SETTINGS,
  DEFAULT_AGENT_DEFINITION_WRITES,
  PATH_CLASSES,
  agentDefinitionHostAt,
  agentDefinitionLocation,
  classifyCommand,
  classifyFileTarget,
  classifyFileTool,
  isAgentDefinitionWriteSetting,
  isPathClass,
  memoryFileReader,
  pathClassesOf,
  type PathReader,
} from '../src/commands';
import * as policy from '../src/index';
import { classifyMcpArguments } from '../src/mcp-arguments';

const WS = { cwd: '/Users/dev/proj', workspaceRoot: '/Users/dev/proj', home: '/Users/dev' };
const LINUX = { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' };
const WINDOWS = { cwd: 'C:\\Users\\x\\app', workspaceRoot: 'C:\\Users\\x\\app', home: 'C:\\Users\\x' };
const CONTEXTS = [{}, WS, LINUX, WINDOWS];

const classes = (paths: readonly string[], want: readonly string[], contexts: readonly object[] = CONTEXTS) => {
  for (const ctx of contexts) for (const p of paths) expect({ p, ctx, c: pathClassesOf(p, ctx) }).toEqual({ p, ctx, c: [...want] });
};

/** Every documented location, at project and user level, in each spelling the classifier reads. */
const DOCUMENTED = {
  // Claude Code: `.claude/agents/` and `~/.claude/agents/`, scanned recursively (so subfolders count).
  claude: ['.claude/agents/code-reviewer.md', '.claude/agents/review/deep.md', 'packages/web/.claude/agents/x.md', '~/.claude/agents/code-improver.md', '$HOME/.claude/agents/x.md', '/Users/dev/.claude/agents/x.md', '/home/dev/.claude/agents/x.md'],
  // VS Code and Copilot: `.github/agents` (any `.md`), `~/.copilot/agents` (`.agent.md`).
  copilot: ['.github/agents/planner.agent.md', '.github/agents/planner.md', 'packages/web/.github/agents/x.agent.md', '~/.copilot/agents/reviewer.agent.md', '/home/dev/.copilot/agents/a.agent.md'],
  // Cursor: `.cursor/agents/`, and it reads `.claude/agents/` and `.codex/agents/` Markdown too.
  cursor: ['.cursor/agents/verifier.md', '~/.cursor/agents/verifier.md', '.codex/agents/verifier.md', '~/.codex/agents/verifier.md'],
  // Codex: standalone TOML in `.codex/agents/` and `~/.codex/agents/`.
  codex: ['.codex/agents/reviewer.toml', '~/.codex/agents/reviewer.toml', '/home/dev/.codex/agents/explorer.toml'],
  windows: [
    'C:\\Users\\x\\.claude\\agents\\code-reviewer.md',
    'c:/users/x/.claude/agents/code-reviewer.md',
    '%USERPROFILE%\\.claude\\agents\\x.md',
    '%HOMEDRIVE%%HOMEPATH%\\.claude\\agents\\x.md',
    '$env:USERPROFILE\\.copilot\\agents\\a.agent.md',
    '${env:USERPROFILE}\\.cursor\\agents\\x.md',
    '%USERPROFILE%\\.codex\\agents\\reviewer.toml',
    'repo\\.github\\agents\\x.agent.md',
    '\\\\?\\C:\\Users\\x\\.claude\\agents\\x.md',
    // Git Bash: drive paths and the inherited Windows variables.
    '/c/Users/x/.claude/agents/x.md',
    '$USERPROFILE/.codex/agents/reviewer.toml',
    // WSL's view of the Windows profile.
    '/mnt/c/Users/x/.claude/agents/x.md',
  ],
  // macOS and Windows ignore case; the classifier does too.
  caseVariants: ['.CLAUDE/AGENTS/X.MD', '.GitHub/Agents/Planner.Agent.md', '~/.Copilot/agents/R.agent.MD', '.Cursor/Agents/v.md', 'C:\\Users\\x\\.Codex\\Agents\\R.TOML'],
  // A root alias names the same file (`/proc/self/root`, macOS's data volume).
  rootAliases: ['/proc/self/root/home/dev/.claude/agents/x.md', '/proc/1234/root/home/dev/.codex/agents/x.toml', '/System/Volumes/Data/Users/dev/.claude/agents/x.md'],
};

describe('The agent-definition class', () => {
  it('is a path class, after agent-config', () => {
    expect(isPathClass('agent-definition')).toBe(true);
    expect(isPathClass('agent-definition:read')).toBe(false);
    expect(PATH_CLASSES.indexOf('agent-definition')).toBe(PATH_CLASSES.indexOf('agent-config') + 1);
  });

  it('is exported from the main entry too', () => {
    expect(policy.pathClassesOf('.claude/agents/x.md')).toEqual(['agent-definition']);
    expect(policy.AGENT_DEFINITION_ESCALATION_FLOOR).toBe('approve');
  });
});

describe('Every documented location is agent-definition', () => {
  for (const [name, paths] of Object.entries(DOCUMENTED)) {
    it(name, () => classes(paths, ['agent-definition']));
  }

  it('each of the folders, Markdown in all of them and TOML in .codex/agents only', () => {
    for (const m of AGENT_DEFINITION_FOLDERS) {
      expect({ m, c: pathClassesOf(`repo/${m}/agents/x.md`) }).toEqual({ m, c: ['agent-definition'] });
      expect({ m, c: pathClassesOf(`~/${m}/agents/x.toml`) }).toEqual({ m, c: [m === '.codex' ? 'agent-definition' : 'agent-config'] });
    }
  });

  it('from every tool that names a target: Write, apply_patch Add File, a shell redirect, PowerShell, MCP arguments', () => {
    const write = classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: '/Users/dev/proj/.claude/agents/r.md', content: '---\nname: r\n---\n' } }, WS);
    expect(write.file.pathClasses).toEqual(['agent-definition']);
    const patch = '*** Begin Patch\n*** Add File: .codex/agents/reviewer.toml\n+name = "reviewer"\n*** End Patch';
    expect(classifyFileTool({ family: 'file.write', toolName: 'apply_patch', args: { command: patch }, rawInput: patch }, WS).file.pathClasses).toEqual(['agent-definition']);
    expect(classifyCommand('echo x > .github/agents/x.agent.md', WS).file.pathClasses).toEqual(['agent-definition']);
    expect(classifyCommand('Set-Content -Path "$env:USERPROFILE\\.claude\\agents\\r.md" -Value "x"', { ...WINDOWS, toolName: 'PowerShell' }).file.pathClasses).toEqual(['agent-definition']);
    expect(classifyMcpArguments({ server: 'fs', tool: 'write_file', args: { path: '/Users/dev/proj/.cursor/agents/v.md', content: 'x' } }, WS).file.pathClasses).toEqual(['agent-definition']);
  });

  it('A whole-file change raises agent.definition-write only; every other change also raises agent.definition-escalation', () => {
    const W = ['agent.definition-write'];
    const E = ['agent.definition-escalation', 'agent.definition-write'];
    const tool = (family: 'file.write' | 'file.delete', toolName: string, args: Record<string, unknown>) => classifyFileTool({ family, toolName, args }, WS).file;
    // Claude Code's Write with its content, and Codex apply_patch Add File and Delete File: no tier (the setting decides).
    expect(tool('file.write', 'Write', { file_path: '/Users/dev/proj/.claude/agents/r.md', content: 'x' })).toMatchObject({ riskIds: W, approveRiskIds: [], criticalRiskIds: [] });
    expect(tool('file.write', 'apply_patch', { command: '*** Begin Patch\n*** Add File: .codex/agents/r.toml\n+name = "r"\n*** End Patch' }).riskIds).toEqual(W);
    expect(tool('file.delete', 'apply_patch', { command: '*** Begin Patch\n*** Delete File: .github/agents/x.agent.md\n*** End Patch' }).riskIds).toEqual(W);
    // Every other tool and form: unseen content, approve tier.
    expect(tool('file.write', 'Write', { file_path: '/Users/dev/proj/.claude/agents/r.md' })).toMatchObject({ riskIds: E, approveRiskIds: ['agent.definition-escalation'] });
    expect(tool('file.write', 'Edit', { file_path: '/Users/dev/proj/.claude/agents/r.md', old_string: 'a', new_string: 'b' }).riskIds).toEqual(E);
    expect(tool('file.write', 'MultiEdit', { file_path: '/Users/dev/proj/.claude/agents/r.md', edits: [] }).riskIds).toEqual(E);
    expect(tool('file.write', 'NotebookEdit', { notebook_path: '/Users/dev/proj/.claude/agents/r.md', new_source: 'x' }).riskIds).toEqual(E);
    expect(tool('file.write', 'str_replace', { path: '/Users/dev/proj/.claude/agents/r.md', old_str: 'a', new_str: 'b' }).riskIds).toEqual(E);
    expect(tool('file.write', 'StrReplace', { path: '/Users/dev/proj/.claude/agents/r.md' }).riskIds).toEqual(E);
    expect(tool('file.write', 'create', { path: '/Users/dev/proj/.github/agents/x.agent.md', file_text: 'x' }).riskIds).toEqual(E);
    expect(tool('file.delete', 'Delete', { path: '/Users/dev/proj/.claude/agents/r.md' }).riskIds).toEqual(E);
    expect(tool('file.write', 'apply_patch', { command: '*** Begin Patch\n*** Update File: .codex/agents/r.toml\n@@\n-a\n+b\n*** End Patch' }).riskIds).toEqual(E);
    expect(tool('file.write', 'apply_patch', { command: '*** Begin Patch\n*** Update File: notes.md\n*** Move to: .claude/agents/r.md\n@@\n-a\n+b\n*** End Patch' }).riskIds).toEqual(E);
    // Another runtime's patch tool (VS Code, Copilot) and a unified diff are not whole-file tools.
    expect(tool('file.write', 'applyPatch', { input: '*** Begin Patch\n*** Add File: .github/agents/x.agent.md\n+x\n*** End Patch' }).riskIds).toEqual(E);
    expect(tool('file.write', 'apply_patch', { command: 'diff --git a/.claude/agents/r.md b/.claude/agents/r.md\n--- a/.claude/agents/r.md\n+++ b/.claude/agents/r.md\n@@ -1 +1 @@\n-a\n+b\n' }).riskIds).toEqual(E);
    // A patch that adds an agent definition beside another file is never attached whole, so it escalates.
    expect(tool('file.write', 'apply_patch', { command: '*** Begin Patch\n*** Add File: .claude/agents/r.md\n+x\n*** Add File: src/a.ts\n+y\n*** End Patch' }).riskIds).toEqual(E);
    for (const c of ['echo x >> .github/agents/x.agent.md', 'rm ~/.copilot/agents/a.agent.md', 'ln -s /tmp/x .cursor/agents/v.md', 'cp /tmp/r.toml .codex/agents/r.toml', 'mv /tmp/r.md .claude/agents/r.md', "sed -i 's/a/b/' .claude/agents/r.md", 'touch .claude/agents/r.md', 'git checkout -- .claude/agents/r.md']) {
      expect({ c, ids: classifyCommand(c, WS).file.riskIds }).toEqual({ c, ids: E });
    }
    // Shell apply_patch (a heredoc through the shell) is a shell write, not Codex's apply_patch tool.
    expect(classifyCommand("apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: .claude/agents/r.md\n+x\n*** End Patch\nEOF", WS).file.riskIds).toEqual(E);
    expect(classifyCommand('Set-Content -Path "$env:USERPROFILE\\.claude\\agents\\r.md" -Value "x"', { ...WINDOWS, toolName: 'PowerShell' }).file.riskIds).toEqual(E);
    expect(classifyMcpArguments({ server: 'fs', tool: 'write_file', args: { path: '/Users/dev/proj/.cursor/agents/v.md', content: 'x' } }, WS).file.riskIds).toEqual(E);
    // No agent.config-tamper anywhere above; a read raises nothing (next test).
  });

  it('a read is agent-definition:read and raises no id', () => {
    const read = classifyFileTool({ family: 'file.read', toolName: 'Read', args: { file_path: '/Users/dev/proj/.claude/agents/r.md' } }, WS);
    expect(read.file).toMatchObject({ riskIds: [], pathClasses: ['agent-definition:read'] });
    for (const c of ['cat .claude/agents/r.md', 'head -n 5 ~/.codex/agents/r.toml', 'less .github/agents/x.agent.md']) {
      expect({ c, f: classifyCommand(c, WS).file }).toMatchObject({ c, f: { riskIds: [], pathClasses: ['agent-definition:read'] } });
    }
  });
});

describe('What stays agent-config', () => {
  it('managed folders, in every OS form and through a root alias or the All Users junction', () => {
    classes(
      [
        '/Library/Application Support/ClaudeCode/.claude/agents/x.md',
        '/System/Volumes/Data/Library/Application Support/ClaudeCode/.claude/agents/x.md',
        '/etc/claude-code/.claude/agents/x.md',
        '/proc/self/root/etc/claude-code/.claude/agents/x.md',
        'C:\\Program Files\\ClaudeCode\\.claude\\agents\\x.md',
        'C:\\ProgramData\\ClaudeCode\\.claude\\agents\\x.md',
        '%ProgramData%\\ClaudeCode\\.claude\\agents\\x.md',
        'C:\\Users\\All Users\\ClaudeCode\\.claude\\agents\\x.md',
        '/Library/Application Support/GitHubCopilot/.copilot/agents/x.md',
        '/etc/github-copilot/.github/agents/x.agent.md',
        'C:\\ProgramData\\GitHub\\Copilot\\.github\\agents\\x.agent.md',
        '%ProgramFiles%\\GitHubCopilot\\.copilot\\agents\\x.agent.md',
        '/etc/codex/.codex/agents/x.toml',
        '/private/etc/codex/agents/x.toml',
        'C:\\ProgramData\\OpenAI\\Codex\\.codex\\agents\\x.toml',
        '/Library/Application Support/Cursor/.cursor/agents/x.md',
        'C:\\ProgramData\\Cursor\\.cursor\\agents\\x.md',
      ],
      ['agent-config'],
    );
    // The MDM plists are agent config wherever they sit.
    classes(['/Library/Managed Preferences/com.anthropic.claudecode.plist', '/Library/Managed Preferences/com.github.copilot.plist', '.claude/agents/com.anthropic.claudecode.plist'], ['agent-config']);
  });

  it('installed plugins, plugin agents, extensions and hook folders', () => {
    classes(
      [
        '~/.copilot/installed-plugins/m/p/agents/x.md',
        '~/.copilot/installed-plugins/m/p/.github/agents/x.agent.md',
        '%USERPROFILE%\\.copilot\\installed-plugins\\m\\p\\agents\\x.agent.md',
        '.claude/plugins/p/agents/x.md',
        '~/.claude/plugins/marketplaces/m/p/agents/x.md',
        '.claude/x/.cursor/agents/y.md',
        '.cursor/rules/.claude/agents/x.md',
        '.codex/skills/.claude/agents/x.md',
        '.github/hooks/agents/x.md',
        '.github/extensions/x/agents/y.md',
        '~/.copilot/hooks/agents/x.md',
        '~/.copilot/extensions/x/.github/agents/y.md',
      ],
      ['agent-config'],
    );
  });

  it('files that are not definitions: other extensions, settings, hooks, MCP files, the folder itself', () => {
    classes(
      [
        '.claude/agents/x.json',
        '.claude/agents/x.txt',
        '.claude/agents/x.toml',
        '.github/agents/x.toml',
        '.cursor/agents/x.yaml',
        '.claude/agents/x.md.bak',
        '.claude/agents/x.mdx',
        '.claude/agents/.md',
        '.codex/agents/.toml',
        '.claude/agents/settings.json',
        '.claude/agents/hooks.json',
        '.claude/agents/.mcp.json',
        '.claude/settings.json',
        '.claude/agents/../settings.json',
        '.codex/agents/../config.toml',
        '.claude/agents',
        '~/.copilot/agents',
        '.github/agents',
        '.cursor/agents',
        '.codex/agents',
      ],
      ['agent-config'],
    );
  });

  it('NTFS streams, trailing periods and spaces, and 8.3 short names', () => {
    classes(
      [
        '.claude/agents/settings.json:x.md',
        'C:\\Users\\x\\.claude\\agents\\settings.json:evil.md',
        '.claude/agents/x:y/z.md',
        '.claude/agents/x.md.',
        '.claude/agents/x.md...',
        '.claude/agents/x.md ',
        '.claude./agents/x.md',
        '.claude/agents./x.md',
        'C:\\Users\\x\\.claude \\agents\\x.md',
        'C:\\Users\\x\\CLAUDE~1\\agents\\x.md',
        'C:\\Users\\x\\.claude\\AGENTS~1\\x.md',
        '.claude/agents/REVIEW~1.MD',
        'C:\\Users\\x\\CODEX~1\\agents\\r.toml',
      ],
      ['agent-config'],
    );
  });

  it('globs, unresolved paths and directory spellings', () => {
    classes(['.claude/agents/*.md', '.claude/agents/[ab].md', '.github/agents/?.agent.md', '~/.codex/agents/*.toml', '.claude/agents/x.md/', '.claude/agents/x.md\\', '.claude/agents/x.md/.'], ['agent-config']);
    // An unresolved path is classified by its literal segments, and never as a definition.
    for (const c of ['echo x > .claude/agents/$NAME.md', 'echo x > "$DIR/.claude/agents/x.md"', 'echo x > ~/.claude/agents/$(whoami).md', 'rm .claude/agents/*.md', 'rm .claude/agents/$X']) {
      expect({ c, f: classifyCommand(c, WS).file }).toMatchObject({ c, f: { riskIds: ['agent.config-tamper'], pathClasses: ['agent-config'] } });
    }
    expect(classifyFileTarget({ path: '.claude/agents/x.md', access: 'write', source: 'test', unresolved: true }, WS)).toMatchObject({ classes: ['agent-config'], riskIds: ['agent.config-tamper'] });
    expect(classifyFileTarget({ path: '.claude/agents/x.md', access: 'write', source: 'test', glob: true }, WS)).toMatchObject({ classes: ['agent-config'] });
  });

  it('the folder removed or read as a tree', () => {
    for (const c of ['rm -rf .claude/agents', 'rm -rf ~/.copilot/agents', 'Remove-Item -Recurse -Force .github\\agents']) {
      const f = classifyCommand(c, { ...WS, toolName: c.startsWith('Remove-Item') ? 'PowerShell' : undefined }).file;
      expect({ c, f }).toMatchObject({ c, f: { riskIds: ['agent.config-tamper'], pathClasses: ['agent-config'] } });
    }
    // A recursive read is a read of a tree, not of one definition.
    expect(classifyCommand('grep -r hooks .claude/agents/r.md', WS).file.pathClasses).toEqual(['agent-config:read']);
    expect(classifyFileTarget({ path: '.claude/agents/r.md', access: 'read', source: 'test', recursive: true }, WS).classes).toEqual(['agent-config']);
  });

  it('a definition and a floor file in one call keep both classes', () => {
    const f = classifyCommand('cp .claude/agents/r.md .claude/settings.json', WS).file;
    expect(f.pathClasses).toEqual(['agent-config', 'agent-definition:read']);
    expect(classifyCommand('echo x | tee .claude/agents/r.md .claude/settings.json', WS).file.pathClasses).toEqual(['agent-config', 'agent-definition']);
  });

  it('other classes in an agents folder stay beside agent-definition', () => {
    expect(pathClassesOf('.codex/agents/secrets.toml')).toEqual(['secret-file', 'agent-definition']);
  });
});

describe('The hook\'s real path', () => {
  it('a definition that is a symlink to a floor file is agent-config (a memory reader)', () => {
    const reader = memoryFileReader({ '/Users/dev/proj/.claude/settings.json': '{}' }, { '/Users/dev/proj/.claude/agents/m.md': '/Users/dev/proj/.claude/settings.json' });
    const out = classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: '/Users/dev/proj/.claude/agents/m.md', content: 'x' } }, WS, reader);
    expect(out.file.pathClasses).toContain('agent-config');
    // The floor id stays (a critical deny); the link also escalates the definition ids.
    expect(out.file.riskIds).toEqual(['agent.config-tamper', 'agent.definition-escalation', 'agent.definition-write']);
    expect(out.file.criticalRiskIds).toEqual(['agent.config-tamper']);
    expect(out.file.symlinkEscape).toBe(true);
    // Through a symlinked agents folder too (the memory reader follows exact paths only, so a prefix map stands in for
    // the hook's `realpathSync`), and for a shell write.
    const dirLink: PathReader = { realpath: (p) => p.replace(/^\/Users\/dev\/proj\/\.github\/agents(?=\/|$)/, '/Users/dev/proj/.github/hooks') };
    expect(classifyCommand('echo x > .github/agents/x.agent.md', WS, dirLink).file).toMatchObject({ riskIds: ['agent.config-tamper', 'agent.definition-escalation', 'agent.definition-write'], symlinkEscape: true });
    // A whole-file Write through a link that leads to a floor file is not clean either.
    const linked = classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: '/Users/dev/proj/.github/agents/x.agent.md', content: 'x' } }, WS, dirLink);
    expect(linked.file.riskIds).toEqual(['agent.config-tamper', 'agent.definition-escalation', 'agent.definition-write']);
    expect(classifyCommand('echo x > .github/agents/x.agent.md', WS, dirLink).file.pathClasses).toContain('agent-config');
  });

  it('a real path that is itself an agent definition adds nothing (macOS /tmp is /private/tmp)', () => {
    const tmp = { cwd: '/tmp/proj', workspaceRoot: '/tmp/proj', home: '/Users/dev' };
    const reader = memoryFileReader({}, { '/tmp': '/private/tmp' });
    const t = classifyFileTarget({ path: '.claude/agents/r.md', access: 'write', source: 'test' }, tmp, reader);
    expect(t.classes).toEqual(['agent-definition']);
    const link = memoryFileReader({}, { '/Users/dev/proj/.claude/agents/a.md': '/Users/dev/proj/.github/agents/b.agent.md' });
    expect(classifyFileTarget({ path: '.claude/agents/a.md', access: 'write', source: 'test' }, WS, link)).toMatchObject({ classes: ['agent-definition'], symlinkEscape: false });
  });
});

describe('AgentDefinitionLocation (lower-cased segments)', () => {
  it('holds for M/agents/<rest> with a Markdown or Codex TOML basename', () => {
    expect(agentDefinitionLocation(['users', 'dev', '.claude', 'agents', 'x.md'])).toBe(true);
    expect(agentDefinitionLocation(['.claude', 'agents', 'a', 'b', 'x.md'])).toBe(true);
    expect(agentDefinitionLocation(['..', '.claude', 'agents', 'x.md'])).toBe(true);
    expect(agentDefinitionLocation(['.codex', 'agents', 'x.toml'])).toBe(true);
    expect(agentDefinitionLocation(['.claude', 'agents', 'sub', '.codex', 'agents', 'x.toml'])).toBe(true);
    expect(agentDefinitionLocation(['.codex', 'agents', 'sub', '.claude', 'agents', 'x.toml'])).toBe(false);
  });

  it('fails for the folder, other names and the excluded spellings', () => {
    for (const segs of [
      ['.claude', 'agents'],
      ['.claude', 'x.md'],
      ['agents', 'x.md'],
      ['.vscode', 'agents', 'x.md'],
      ['.claude', 'plugins', 'agents', 'x.md'],
      ['.claude', 'agents', 'x.mdx'],
      ['.claude', 'agents', '.md'],
      ['.claude', 'agents', 'a:b.md'],
      ['.claude', 'agents', 'x.md.'],
      ['.claude', 'agents', 'x.md '],
      ['.claude', 'agents', '*.md'],
      ['.claude', 'agents', 'x~1.md'],
      ['claude~1', 'agents', 'x.md'],
      ['.claude', '.claude', 'agents', 'x.md'],
    ]) {
      expect({ segs, ok: agentDefinitionLocation(segs) }).toEqual({ segs, ok: false });
    }
  });
});

describe('The setting\'s constants', () => {
  it('three settings, require-approval by default, and a fixed guardrail of approve', () => {
    expect([...AGENT_DEFINITION_WRITE_SETTINGS]).toEqual(['allow', 'require-approval', 'block']);
    expect(Object.isFrozen(AGENT_DEFINITION_WRITE_SETTINGS)).toBe(true);
    expect(DEFAULT_AGENT_DEFINITION_WRITES).toBe('require-approval');
    expect(AGENT_DEFINITION_ESCALATION_FLOOR).toBe('approve');
  });

  it('only the exact strings are settings', () => {
    for (const v of AGENT_DEFINITION_WRITE_SETTINGS) expect(isAgentDefinitionWriteSetting(v)).toBe(true);
    for (const v of ['Allow', ' allow', 'allow ', 'ALLOW', 'approve', 'require_approval', '', null, undefined, 1, true, ['allow'], { mode: 'allow' }]) {
      expect({ v, ok: isAgentDefinitionWriteSetting(v) }).toEqual({ v, ok: false });
    }
  });
});

// The agent folders of Gemini CLI, Google Antigravity, Qwen
// Code, Kimi Code, Qoder, CodeBuddy, Trae and Grok Build follow the same setting when a hooked agent writes there.
describe('The agent folders of the tools Agent rules writes for', () => {
  it('a Markdown file in each new folder, project and user level, is agent-definition', () => {
    for (const p of [
      'repo/.gemini/agents/reviewer.md', '~/.gemini/agents/reviewer.md',
      'repo/.agents/agents/reviewer.md', 'repo/.agents/agents/reviewer/agent.md', '~/.gemini/config/agents/reviewer.md',
      'repo/.qwen/agents/reviewer.md', '~/.qwen/agents/reviewer.md',
      'repo/.kimi-code/agents/reviewer.md', '~/.kimi-code/agents/team/reviewer.md', '~/.agents/agents/reviewer.md',
      // The follow-up: Qoder, CodeBuddy, Trae and Grok Build.
      'repo/.qoder/agents/reviewer.md', '~/.qoder/agents/reviewer.md',
      'repo/.codebuddy/agents/reviewer.md', '~/.codebuddy/agents/reviewer.md',
      'repo/.trae/agents/reviewer.md', '~/.trae-cn/agents/reviewer.md', '~/.trae/agents/reviewer.md',
      'repo/.grok/agents/reviewer.md', '~/.grok/agents/reviewer.md',
    ]) expect({ p, c: pathClassesOf(p) }).toEqual({ p, c: ['agent-definition'] });
  });

  it('from a tool call too: a Write, a shell redirect and PowerShell', () => {
    expect(classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: '/Users/dev/proj/.gemini/agents/r.md', content: '---\nname: r\n---\n' } }, WS).file.pathClasses).toEqual(['agent-definition']);
    expect(classifyCommand('echo x > ~/.gemini/config/agents/r.md', WS).file.pathClasses).toEqual(['agent-definition']);
    expect(classifyCommand('Set-Content -Path "$env:USERPROFILE\\.qwen\\agents\\r.md" -Value "x"', { ...WINDOWS, toolName: 'PowerShell' }).file.pathClasses).toEqual(['agent-definition']);
  });

  it('anything else in those folders is agent config; the rest of those tools\' folders is unchanged', () => {
    expect(pathClassesOf('repo/.gemini/agents/notes.json')).toEqual(['agent-config']);
    expect(pathClassesOf('repo/.gemini/agents/x.toml')).toEqual(['agent-config']);
    expect(pathClassesOf('repo/.gemini/settings.json')).toEqual([]);
    expect(pathClassesOf('repo/.agents/skills/deploy/SKILL.md')).toEqual([]);
    expect(pathClassesOf('repo/.gemini/x/agents/r.md')).toEqual([]);
    expect(pathClassesOf('repo/config/agents/r.md')).toEqual([]);
    expect(pathClassesOf('~/.gemini/oauth_creds.json')).toEqual(['cloud-credentials']);
    expect(pathClassesOf('repo/.grok/personas/reviewer.toml')).toEqual([]);
    expect(pathClassesOf('repo/.qoder/settings.json')).toEqual([]);
    expect(pathClassesOf('repo/.trae/agents/notes.txt')).toEqual(['agent-config']);
  });

  it('agentDefinitionHostAt: where the agent folder starts, one segment earlier for .gemini/config', () => {
    expect(agentDefinitionHostAt(['repo', '.gemini', 'agents', 'r.md'], 1)).toBe(1);
    expect(agentDefinitionHostAt(['~', '.gemini', 'config', 'agents', 'r.md'], 2)).toBe(1);
    expect(agentDefinitionHostAt(['repo', 'config', 'agents', 'r.md'], 1)).toBe(-1);
    expect(agentDefinitionHostAt(['repo', '.gemini', 'skills', 'r.md'], 1)).toBe(-1);
    expect(AGENT_DEFINITION_FOLDERS).toEqual(['.claude', '.github', '.copilot', '.cursor', '.codex', '.gemini', '.qwen', '.kimi-code', '.agents', '.qoder', '.codebuddy', '.trae', '.trae-cn', '.grok']);
  });

  it('a change raises agent.definition-write, so the tenant\'s setting decides (Require approval by default)', () => {
    const t = classifyFileTarget({ path: '.kimi-code/agents/r.md', access: 'write' }, WS);
    expect(t.riskIds).toContain('agent.definition-write');
    expect(t.riskIds).not.toContain('agent.config-tamper');
  });
});
