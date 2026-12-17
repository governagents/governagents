/**
 * `governagents hook copilot-cli` in process: the binary accepts the
 * runtime, its deadline under the installed `--timeout 600` (the wait ends by 590 s, the answer by
 * 599 s), and the Copilot pieces of the hook's own modules: the output field scrubs, the input
 * rewrite field would use, and the wait notice. The compiled binary's spawn tests are in
 * `hook-spawn.test.ts` and `hook-wire-payload.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, copilotCliHooks } from '@governagents/connectors/hooks';
import { COPILOT_CLI_HOOK_INSTALL } from '@governagents/connectors';
import { answerDeadlineMs, hookCommand, HOOK_RUNTIMES, parseHookArgs } from '../src/hook/main';
import { waitDeadlineMs } from '../src/hook/wait';
import { inputRewriteField, inputRewriteSupported, toolInputOf } from '../src/hook/exec-lease';
import { minimisePostEvent, outputFieldOf } from '../src/hook/post-output';
import { composeWaitNotice } from '../src/hook/notify';

const PASCAL_PRE = { hook_event_name: 'PreToolUse', session_id: 's', timestamp: '2026-10-16T09:00:00.000Z', cwd: '/w', tool_name: 'Bash', tool_input: { command: 'ls' } };
const CAMEL_PRE = { sessionId: 's', timestamp: 1792141200000, cwd: '/w', toolName: 'bash', toolArgs: '{"command":"ls"}' };
const PASCAL_POST = { hook_event_name: 'PostToolUse', session_id: 's', timestamp: '2026-10-16T09:00:01.000Z', cwd: '/w', tool_name: 'Bash', tool_input: { command: 'cat .env' }, tool_result: { result_type: 'success', text_result_for_llm: 'nothing here' } };
const CAMEL_POST = { sessionId: 's', timestamp: 1792141201000, cwd: '/w', toolName: 'bash', toolArgs: '{"command":"cat .env"}', toolResult: { resultType: 'success', textResultForLlm: 'nothing here' } };
const ev = (p: unknown) => copilotCliHooks.toEvent(p)!;

describe('the runtime and its deadline', () => {
  it('`hook copilot-cli --timeout 600` is accepted, and its documented command has that form', () => {
    expect((HOOK_RUNTIMES as readonly string[]).includes('copilot-cli')).toBe(true);
    expect(parseHookArgs(['copilot-cli', '--timeout', '600'])).toEqual({ ok: true, runtime: 'copilot-cli', timeoutSeconds: 600 });
    expect(hookCommand('copilot-cli', 600, '/opt/swayantra/bin/swayantra')).toBe('/usr/bin/env -i /opt/swayantra/bin/swayantra hook copilot-cli --timeout 600');
    // The installed entries pass the same timeout they set (`timeoutSec: 600`).
    for (const mode of [COPILOT_CLI_HOOK_INSTALL.user!, COPILOT_CLI_HOOK_INSTALL.managed!]) for (const e of mode.events) expect(e.timeoutSeconds).toBe(600);
  });

  it('the wait ends at the shorter of the tenant wait and 600 s minus 10 s: capped at 590 s; the answer by 599 s', () => {
    expect(waitDeadlineMs(600, null)).toBe(590_000);
    expect(waitDeadlineMs(600, 900)).toBe(590_000);
    expect(waitDeadlineMs(600, 590)).toBe(590_000);
    expect(waitDeadlineMs(600, 120)).toBe(120_000);
    expect(answerDeadlineMs(600)).toBe(599_000);
    // Copilot's own default (30 s) would leave 20 s: why the entries replace it.
    expect(waitDeadlineMs(30, null)).toBe(20_000);
  });
});

describe('the Copilot pieces of the hook\'s modules', () => {
  it('scrubs the PascalCase PostToolUse tool_result; 2b.3 the camelCase toolResult too, which stays for the allowlist to hash', () => {
    expect(outputFieldOf(PASCAL_POST, ev(PASCAL_POST))).toEqual({ key: 'tool_result', encoding: 'value' });
    expect(outputFieldOf(CAMEL_POST, ev(CAMEL_POST))).toEqual({ key: 'toolResult', encoding: 'value', keep: true });
    const camel = minimisePostEvent(CAMEL_POST, ev(CAMEL_POST), null);
    expect(camel.ok && camel.payload.toolResult).toEqual(CAMEL_POST.toolResult);
    expect(camel.ok && camel.payload.swayantra_output).toMatchObject({ v: 1 });
    const m = minimisePostEvent(PASCAL_POST, ev(PASCAL_POST), null);
    expect(m.ok).toBe(true);
    if (!m.ok) return;
    expect(m.payload).not.toHaveProperty('tool_result');
    expect(m.payload.swayantra_output).toMatchObject({ v: 1 });
  });

  it('the input rewrite field is modifiedArgs on a Copilot pre-tool shell call, and it is not recorded as working', () => {
    expect(inputRewriteField(ev(PASCAL_PRE))).toBe('modifiedArgs');
    expect(inputRewriteField(ev(CAMEL_PRE))).toBe('modifiedArgs');
    expect(inputRewriteField(ev(PASCAL_POST))).toBeNull();
    expect(inputRewriteSupported(ev(PASCAL_PRE), CAPABILITIES)).toBe(false);
    // The lease rewrite replaces the tool input as the runtime sent it: tool_input, or the camelCase toolArgs string.
    expect(toolInputOf(PASCAL_PRE)).toEqual({ command: 'ls' });
    expect(toolInputOf(CAMEL_PRE)).toEqual({ command: 'ls' });
  });

  it('the wait notice names Copilot CLI', () => {
    const n = composeWaitNotice({ runtime: 'copilot-cli', toolName: 'Bash', approvalId: 'apr-1', channels: ['slack'], votesRequired: 1, waitSeconds: 590 });
    expect(n.message.startsWith('Copilot CLI is waiting for approval of Bash')).toBe(true);
    expect(n.statusLine).toContain('590s');
  });
});
