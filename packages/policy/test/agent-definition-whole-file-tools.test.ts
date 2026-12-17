/**
 * `WHOLE_FILE_TOOLS`, the (runtime, tool) pairs whose call carries
 * an agent definition's full resulting content. Each row is pinned to its documented payload fixture in
 * `packages/connectors/test/`, and the tools whose documented fixtures carry no content (Copilot CLI's and the cloud
 * agent's `create`/`Write`, Cursor's `Write`) are not rows. The classifier marks only these rows' targets whole-file.
 */
import { describe, expect, it } from 'bun:test';
import { WHOLE_FILE_TOOLS, classifyFileTool, wholeFileToolFor } from '../src/commands';
import { PRE_TOOL_USE_BY_TOOL as CLAUDE_CODE_PRE } from '../../connectors/test/claude-code-documented-payloads';
import { CODEX_DELETE_PATCH, CODEX_PATCH, CODEX_PRE_TOOL_USE_BY_TOOL } from '../../connectors/test/codex-documented-payloads';
import { COPILOT_CLI_DOCUMENTED } from '../../connectors/test/copilot-cli-documented-payloads';
import { COPILOT_CLOUD_AGENT_DOCUMENTED } from '../../connectors/test/copilot-cloud-agent-documented-payloads';
import { PRE_TOOL_USE_BY_TOOL as CURSOR_PRE } from '../../connectors/test/cursor-documented-payloads';

const WS = { cwd: '/workspace/doc', workspaceRoot: '/workspace/doc', home: '/home/dev' };

describe('WHOLE_FILE_TOOLS', () => {
  it('has two rows: Claude Code Write and Codex apply_patch (Add File and Delete File)', () => {
    expect(WHOLE_FILE_TOOLS.map((t) => [t.runtime, t.toolName, t.kind, [...t.patchOps]])).toEqual([
      ['claude-code', 'Write', 'write', []],
      ['codex', 'apply_patch', 'apply_patch', ['add', 'delete']],
    ]);
    expect(Object.isFrozen(WHOLE_FILE_TOOLS)).toBe(true);
    for (const t of WHOLE_FILE_TOOLS) expect(t.documented).toMatch(/^packages\/connectors\/test\/[a-z-]+-documented-payloads\.ts: /);
  });

  it('the Claude Code row is the documented Write payload: file_path and content', () => {
    const row = wholeFileToolFor('claude-code', 'Write')!;
    const input = CLAUDE_CODE_PRE.Write!.tool_input as Record<string, unknown>;
    expect(CLAUDE_CODE_PRE.Write!.tool_name).toBe(row.toolName);
    expect(typeof input[row.pathField!]).toBe('string');
    expect(typeof input[row.contentField!]).toBe('string');
  });

  it('the Codex row is the documented apply_patch payload: the envelope in command, with Add File and Delete File', () => {
    const row = wholeFileToolFor('codex', 'apply_patch')!;
    expect(CODEX_PRE_TOOL_USE_BY_TOOL.apply_patch!.tool_name).toBe(row.toolName);
    expect((CODEX_PRE_TOOL_USE_BY_TOOL.apply_patch!.tool_input as Record<string, unknown>)[row.patchField!]).toBe(CODEX_PATCH);
    expect((CODEX_PRE_TOOL_USE_BY_TOOL['apply_patch:delete']!.tool_input as Record<string, unknown>)[row.patchField!]).toBe(CODEX_DELETE_PATCH);
    expect(CODEX_PATCH).toContain('*** Add File: ');
    expect(CODEX_PATCH).toContain('*** Delete File: ');
  });

  it('Copilot CLI, the cloud agent and Cursor are not rows: their documented write fixtures carry no content', () => {
    expect(COPILOT_CLI_DOCUMENTED['PreToolUse:Write']!.tool_input).toEqual({});
    expect(COPILOT_CLI_DOCUMENTED['preToolUse:create']!.toolArgs).toBe('{}');
    expect(COPILOT_CLOUD_AGENT_DOCUMENTED['PreToolUse:Write']!.tool_input).toEqual({});
    expect(COPILOT_CLOUD_AGENT_DOCUMENTED['preToolUse:create']!.toolArgs).toBe('{}');
    expect(CURSOR_PRE.Write!.tool_input).toEqual({});
    for (const [runtime, tool] of [['copilot-cli', 'Write'], ['copilot-cli', 'create'], ['copilot-cloud-agent', 'create'], ['copilot-vscode', 'Write'], ['cursor', 'Write'], ['codex', 'Write'], ['codex', 'Edit'], ['claude-code', 'Edit'], ['claude-code', 'apply_patch']] as const) {
      expect({ runtime, tool, row: wholeFileToolFor(runtime, tool) }).toEqual({ runtime, tool, row: undefined });
    }
  });

  it('the classifier marks exactly these tools whole-file (it has no runtime; the server checks it)', () => {
    const path = '/workspace/doc/.claude/agents/reviewer.md';
    const write = CLAUDE_CODE_PRE.Write!.tool_input as Record<string, unknown>;
    expect(classifyFileTool({ family: 'file.write', toolName: 'Write', args: { ...write, file_path: path } }, WS).file.riskIds).toEqual(['agent.definition-write']);
    const patch = CODEX_PATCH.replace('notes/new.md', '.codex/agents/reviewer.toml');
    // The documented patch also updates and deletes other files, so it is never attached whole: it escalates.
    expect(classifyFileTool({ family: 'file.write', toolName: 'apply_patch', args: { command: patch } }, WS).file.riskIds).toEqual(['agent.definition-escalation', 'agent.definition-write']);
    const addOnly = '*** Begin Patch\n*** Add File: .codex/agents/reviewer.toml\n+name = "reviewer"\n*** End Patch';
    expect(classifyFileTool({ family: 'file.write', toolName: 'apply_patch', args: { command: addOnly } }, WS).file.riskIds).toEqual(['agent.definition-write']);
    const deleteOnly = CODEX_DELETE_PATCH.replace('tmp/old.txt', '.github/agents/a.agent.md').replace('tmp/older.txt', '.github/agents/b.agent.md');
    expect(classifyFileTool({ family: 'file.delete', toolName: 'apply_patch', args: { command: deleteOnly } }, WS).file.riskIds).toEqual(['agent.definition-write']);
    // The Copilot and Cursor tool names, with the fields a whole-file tool would have, are still not marked when the name differs.
    expect(classifyFileTool({ family: 'file.write', toolName: 'create', args: { path, file_text: 'x' } }, WS).file.riskIds).toEqual(['agent.definition-escalation', 'agent.definition-write']);
  });
});
