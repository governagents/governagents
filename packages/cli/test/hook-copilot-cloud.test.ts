/**
 * `governagents hook copilot-cloud-agent` in process: the binary accepts the runtime the
 * repository file names, its wait under the repo file's `--timeout 600` (the shorter of the tenant wait and 590 s,
 * counted against the job's time limit), and which runtime a repository-file payload is answered as
 * (`hookRuntimeFor`). The compiled binary's spawn tests are in `hook-spawn.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { COPILOT_CLOUD_AGENT_HOOK_INSTALL } from '@governagents/connectors';
import { HOOK_ADAPTER_RUNTIMES, copilotRepoFileRuntime } from '@governagents/connectors/hooks';
import { answerDeadlineMs, HOOK_RUNTIMES, hookRuntimeFor, parseHookArgs } from '../src/hook/main';
import { waitDeadlineMs } from '../src/hook/wait';
import { composeWaitNotice } from '../src/hook/notify';
import { inputRewriteField } from '../src/hook/exec-lease';
import { copilotCloudAgentHooks } from '@governagents/connectors/hooks';

const CLOUD_PRE = { hook_event_name: 'PreToolUse', session_id: 's', timestamp: '2026-10-16T09:00:00.000Z', cwd: '/workspace', tool_name: 'Bash', tool_input: { command: 'ls' } };
const VSCODE_PRE = { timestamp: '2026-10-16T09:00:00.000Z', cwd: '/home/dev/app', session_id: 'v', hook_event_name: 'PreToolUse', tool_name: 'doc_terminal_tool', tool_input: { command: 'ls' }, tool_use_id: 'vscode_tool_1' };

describe('hook copilot-cloud-agent: the runtime and its deadline', () => {
  it('is accepted, with the repo file\'s timeout', () => {
    expect((HOOK_RUNTIMES as readonly string[]).includes('copilot-cloud-agent')).toBe(true);
    expect(parseHookArgs(['copilot-cloud-agent', '--timeout', '600'])).toEqual({ ok: true, runtime: 'copilot-cloud-agent', timeoutSeconds: 600 });
    for (const e of COPILOT_CLOUD_AGENT_HOOK_INSTALL.repo!.events) expect(e.timeoutSeconds).toBe(600);
  });

  it('waits for the shorter of the tenant wait and 600 s minus 10 s, and answers by 599 s', () => {
    expect(waitDeadlineMs(600, null)).toBe(590_000);
    expect(waitDeadlineMs(600, 3_600)).toBe(590_000);
    expect(waitDeadlineMs(600, 120)).toBe(120_000);
    expect(answerDeadlineMs(600)).toBe(599_000);
  });

  it('names the cloud agent in a wait notice, and reads the Copilot input-rewrite field (never printed while unverified)', () => {
    expect(composeWaitNotice({ runtime: 'copilot-cloud-agent', toolName: 'Bash', approvalId: 'apr-1', channels: ['slack'], votesRequired: null, waitSeconds: 590 }).message).toContain('The Copilot cloud agent is waiting');
    expect(inputRewriteField(copilotCloudAgentHooks.toEvent(CLOUD_PRE)!)).toBe('modifiedArgs');
  });
});

describe('hookRuntimeFor: one repository file, two surfaces', () => {
  it('the cloud agent\'s payloads stay copilot-cloud-agent; runtimes other than the two Copilot file runtimes are never re-routed', () => {
    expect(hookRuntimeFor('copilot-cloud-agent', CLOUD_PRE)).toBe('copilot-cloud-agent');
    // The Copilot user file (hook copilot-cli) is read by VS Code too, so a VS Code payload there is VS Code's.
    expect(hookRuntimeFor('copilot-cli', VSCODE_PRE)).toBe('copilot-vscode');
    expect(hookRuntimeFor('copilot-cli', CLOUD_PRE)).toBe('copilot-cli');
    expect(hookRuntimeFor('claude-code', VSCODE_PRE)).toBe('claude-code');
    expect(hookRuntimeFor('copilot-vscode', CLOUD_PRE)).toBe('copilot-vscode');
  });

  it('a VS Code Local harness payload goes to VS Code\'s runtime only once the binary accepts it; until then the cloud agent\'s', () => {
    const vscodeAdmitted = (HOOK_RUNTIMES as readonly string[]).includes('copilot-vscode');
    expect(hookRuntimeFor('copilot-cloud-agent', VSCODE_PRE)).toBe(vscodeAdmitted ? ('copilot-vscode' as never) : 'copilot-cloud-agent');
    // The routing rule itself, with VS Code admitted.
    expect(copilotRepoFileRuntime(VSCODE_PRE, [...HOOK_ADAPTER_RUNTIMES, 'copilot-vscode'])).toBe('copilot-vscode');
  });
});
