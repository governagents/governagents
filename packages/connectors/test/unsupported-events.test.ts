import { describe, expect, it } from 'bun:test';
import { connector } from '../src/index';

describe('unsupported runtime events (C4)', () => {
  for (const runtime of ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent']) {
    it(`${runtime} refuses an unrecognized event rather than silently ignoring a tool operation`, () => {
      const adapter = connector(runtime)!.hooksV2!;
      const payload = {
        hook_event_name: runtime === 'cursor' ? 'futureToolExecution' : 'FutureToolExecution',
        session_id: 'session-c4', conversation_id: 'session-c4', cwd: '/work',
        tool_name: 'Bash', tool_input: { command: 'git status' }, tool_use_id: 'call-c4',
        ...(runtime === 'cursor' ? { cursor_version: '3.24.0' } : {}),
        ...(runtime.startsWith('copilot-') ? { timestamp: '2026-10-29T00:00:00.000Z' } : {}),
      };
      expect(adapter.toEvent(payload)).toBeNull();
      expect(adapter.refusal('unsupported runtime event').exitCode).toBe(2);
    });
  }
});
