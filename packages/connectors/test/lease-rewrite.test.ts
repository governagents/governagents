import { describe, expect, test } from 'bun:test';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { CAPABILITIES, createClaudeCodeHooksV2, createCursorHooksV2, createCodexHooks, createCopilotCliHooks, leaseNonceSeconds, rewriteLeaseCommand, stripLeaseAssignments, type HookDecisionV2 } from '../src/hooks';

const nonce = mintSwyToken('lease');
const decision: HookDecisionV2 = { outcome: 'allow', reason: 'allowed', decisionId: 'd', approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, leases: [{ nonce, source: 'git', expiresAt: new Date(Date.now() + 600_000).toISOString(), segment: 1 }] };

describe('7.2.1 lease rewrite', () => {
  test('only the credential segment receives the nonce; post hashing can recover exact original bytes', () => {
    const command = 'npm test && git push origin main';
    const rewritten = rewriteLeaseCommand(command, decision.leases!);
    expect(rewritten).toBe(`npm test && SWAYANTRA_LEASE=${nonce} git push origin main`);
    expect(stripLeaseAssignments(rewritten)).toBe(command);
    expect(stripLeaseAssignments(`echo 'SWAYANTRA_LEASE=${nonce} git push'`)).toBe(`echo 'SWAYANTRA_LEASE=${nonce} git push'`);
    expect(() => rewriteLeaseCommand(command, [{ ...decision.leases![0]!, segment: 99 }])).toThrow('ambiguous');
  });

  test('The Windows PowerShell and cmd prefixes the CLI writes are stripped exactly, with a valid nonce only', () => {
    expect(stripLeaseAssignments(`$env:SWAYANTRA_LEASE='${nonce}'; git push origin main`)).toBe('git push origin main');
    expect(stripLeaseAssignments(`set "SWAYANTRA_LEASE=${nonce}" && git push origin main`)).toBe('git push origin main');
    // Not a lease nonce, or not at the start: left as written.
    expect(stripLeaseAssignments(`$env:SWAYANTRA_LEASE='swyl_notanonce'; git push`)).toBe(`$env:SWAYANTRA_LEASE='swyl_notanonce'; git push`);
    expect(stripLeaseAssignments(`echo x; $env:SWAYANTRA_LEASE='${nonce}'; git push`)).toBe(`echo x; $env:SWAYANTRA_LEASE='${nonce}'; git push`);
  });

  for (const runtime of ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const) {
    test(`${runtime}: verified rewrite uses only the vendor schema; unverified emits none`, () => {
      const field = runtime === 'cursor' ? 'updated_input' : runtime === 'copilot-cli' ? 'modifiedArgs' : 'updatedInput';
      const record = structuredClone(CAPABILITIES);
      for (const version of Object.values(record.runtimes[runtime]!.versions)) version.inputRewrite = { shell: { [field]: { value: 'blocks', os: 'darwin', date: '2026-10-19', measuredBy: 'test' } } };
      const factory = runtime === 'claude-code' ? createClaudeCodeHooksV2 : runtime === 'cursor' ? createCursorHooksV2 : runtime === 'codex' ? createCodexHooks : createCopilotCliHooks;
      const payload = runtime === 'cursor'
        ? { hook_event_name: 'preToolUse', cursor_version: '2026.10.14-0f9edde', conversation_id: 's', generation_id: 'g', cwd: '/w', tool_name: 'Shell', tool_input: { command: 'npm test && git push origin main' } }
        : { hook_event_name: 'PreToolUse', session_id: 's', ...(runtime === 'copilot-cli' ? {} : { permission_mode: 'default' }), cwd: '/w', tool_name: 'Bash', tool_input: { command: 'npm test && git push origin main' }, timestamp: '2026-10-19T10:00:00Z' };
      const adapter = factory({ capabilities: record });
      const event = adapter.toEvent(payload)!;
      expect(event).not.toBeNull();
      const printed = JSON.parse(adapter.toOutput(decision, event).stdout);
      const input = { command: `npm test && SWAYANTRA_LEASE=${nonce} git push origin main` };
      if (runtime === 'cursor') expect(printed).toEqual({ permission: 'allow', updated_input: input });
      else if (runtime === 'copilot-cli') expect(printed).toEqual({ modifiedArgs: input });
      else expect(printed).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', ...(runtime === 'codex' ? { permissionDecision: 'allow' } : {}), updatedInput: input } });
      expect(factory({ capabilities: CAPABILITIES }).toOutput(decision, event).stdout).not.toContain(nonce);
    });
  }

  test('command milliseconds, background tenant bound, and approved undocumented-runtime fallback', () => {
    expect(leaseNonceSeconds('claude-code', { timeout: 120_000 }, {})).toBe(120);
    expect(leaseNonceSeconds('claude-code', { timeout: 120_000 }, { broker: { nonce_max_seconds: 90 } })).toBe(90);
    expect(leaseNonceSeconds('claude-code', { timeout: 120_000, run_in_background: true }, { broker: { nonce_max_seconds: 1800 } })).toBe(1800);
    for (const runtime of ['codex', 'copilot-cli', 'cursor']) {
      expect(leaseNonceSeconds(runtime, {}, {})).toBe(600);
      expect(leaseNonceSeconds(runtime, {}, { broker: { nonce_max_seconds: 1200 } })).toBe(1200);
    }
    expect(() => leaseNonceSeconds('cursor', {}, { broker: { nonce_max_seconds: 'no' } })).toThrow('nonce_max_seconds');
  });
});
