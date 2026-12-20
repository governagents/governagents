/**
 * What each coding tool's hook prints for a frozen agent (`stopAgent` on a deny).
 *
 *   - Claude Code: the deny stays (it is what refuses the call) and `continue: false` with `stopReason` ends the turn;
 *   - Codex runs the tool when a PreToolUse reply carries `continue` or `stopReason`, and Copilot documents neither, so
 *     both print exactly what any deny prints;
 *   - Cursor documents `continue` on `beforeSubmitPrompt` only, where every refused prompt already says false;
 *   - a deny without `stopAgent` prints what it always printed, in every tool.
 */
import { describe, expect, it } from 'bun:test';
import { claudeCodeHooksV2, claudeCodeOutputProblems, createClaudeCodeHooksV2, createCodexHooks, createCopilotCliHooks, cursorHooksV2, CAPABILITIES, type HookAdapterV2, type HookDecisionV2 } from '../src/hooks';
import { beforeShellExecution, beforeSubmitPrompt } from './cursor-documented-payloads';

const REASON = 'kill switch (agent): this agent is frozen';
const deny = (over: Partial<HookDecisionV2> = {}): HookDecisionV2 => ({ outcome: 'deny', reason: REASON, decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, ...over });
const print = (adapter: HookAdapterV2, payload: Record<string, unknown>, d: HookDecisionV2) => {
  const event = adapter.toEvent(payload);
  if (!event) throw new Error('the adapter did not read the payload');
  return adapter.toOutput(d, event);
};
const CLAUDE = { session_id: 's1', transcript_path: '/t.jsonl', cwd: '/w', permission_mode: 'default' };
const PRE = { ...CLAUDE, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 'toolu_1', tool_input: { command: 'ls' } };
const PROMPT = { ...CLAUDE, hook_event_name: 'UserPromptSubmit', prompt: 'go on' };

describe('Claude Code', () => {
  it('a frozen agent: the deny, continue: false and the reason as stopReason', () => {
    const out = print(claudeCodeHooksV2, PRE, deny({ stopAgent: true }));
    expect(JSON.parse(out.stdout)).toEqual({ continue: false, stopReason: REASON, hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: REASON } });
    expect(out.exitCode).toBe(2);
    expect(out.stderr).toContain(REASON);
    expect(claudeCodeOutputProblems('PreToolUse', out.stdout)).toEqual([]);
  });
  it('a prompt is blocked and the turn does not start', () => {
    const out = print(claudeCodeHooksV2, PROMPT, deny({ stopAgent: true }));
    expect(JSON.parse(out.stdout)).toEqual({ continue: false, stopReason: REASON, decision: 'block', reason: REASON });
    expect(claudeCodeOutputProblems('UserPromptSubmit', out.stdout)).toEqual([]);
  });
  it('a deny without stopAgent, and an allow that carries it, never end the turn', () => {
    for (const payload of [PRE, PROMPT]) expect(print(claudeCodeHooksV2, payload, deny()).stdout).not.toContain('continue');
    expect(print(createClaudeCodeHooksV2({ capabilities: CAPABILITIES }), PRE, deny({ outcome: 'allow', stopAgent: true })).stdout).not.toContain('continue');
  });
  it('the output check refuses continue: true, and either key alone', () => {
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ continue: true, stopReason: 'x' }))).not.toEqual([]);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ continue: false }))).not.toEqual([]);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ stopReason: 'x' }))).not.toEqual([]);
  });
});

describe('the tools that cannot be told to stop', () => {
  const CASES: Array<[string, HookAdapterV2, Record<string, unknown>]> = [
    ['Codex PreToolUse', createCodexHooks(), { session_id: 'c1', transcript_path: null, cwd: '/w', model: 'm', turn_id: 't1', permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 'call_1', tool_input: { command: 'ls' } }],
    ['Codex PermissionRequest', createCodexHooks(), { session_id: 'c1', transcript_path: null, cwd: '/w', model: 'm', turn_id: 't1', permission_mode: 'default', hook_event_name: 'PermissionRequest', tool_name: 'Bash', tool_input: { command: 'ls' } }],
    ['Copilot preToolUse', createCopilotCliHooks(), { sessionId: 'p1', timestamp: 1_790_000_000_000, cwd: '/w', toolName: 'bash', toolArgs: JSON.stringify({ command: 'ls' }) }],
    ['Cursor beforeShellExecution', cursorHooksV2, beforeShellExecution],
  ];
  for (const [name, adapter, payload] of CASES) {
    it(`${name}: the reply for a frozen agent is the ordinary deny, without continue or stopReason`, () => {
      const frozen = print(adapter, payload, deny({ stopAgent: true }));
      expect(frozen).toEqual(print(adapter, payload, deny()));
      expect(frozen.stdout).not.toContain('"continue"');
      expect(frozen.stdout).not.toContain('stopReason');
      expect(`${frozen.stdout}${frozen.stderr}`).toContain(REASON);
    });
  }
  it('a Cursor prompt says continue: false for any refusal, frozen or not', () => {
    const frozen = print(cursorHooksV2, beforeSubmitPrompt, deny({ stopAgent: true }));
    expect(JSON.parse(frozen.stdout)).toMatchObject({ continue: false });
    expect(frozen).toEqual(print(cursorHooksV2, beforeSubmitPrompt, deny()));
  });
});
