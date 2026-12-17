import { describe, expect, it } from 'bun:test';
import { parseClaudeCodeEvents } from '../src/kinds/claude-code';

describe('imported runtime call identity (C4)', () => {
  it('keeps distinct identical calls at one timestamp distinct, while exact re-imports stay stable', () => {
    const record = {
      hook_event_name: 'PostToolUse', session_id: 'session-one', user: 'dev',
      tool_name: 'Bash', tool_input: { command: 'git status' }, timestamp: '2026-10-29T00:00:00.000Z',
    };
    const records = [{ ...record, tool_use_id: 'call-one' }, { ...record, tool_use_id: 'call-two' }];
    const actions = parseClaudeCodeEvents(records);
    expect(actions).toHaveLength(2);
    expect(actions[0]!.importRef).not.toBe(actions[1]!.importRef);
    expect(parseClaudeCodeEvents(records).map((action) => action.importRef)).toEqual(actions.map((action) => action.importRef));
    expect(actions.map((action) => action.correlationRef)).toEqual(['call-one', 'call-two']);
    expect(parseClaudeCodeEvents([{ ...records[0], session_id: 'session-two' }])[0]!.importRef).not.toBe(actions[0]!.importRef);
  });
});
