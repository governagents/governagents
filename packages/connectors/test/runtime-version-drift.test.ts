import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, capabilitiesFor, ideCapabilitiesFor, type CapabilitiesFile } from '../src/capabilities';
import { cursorHooksV2 } from '../src/hooks/cursor';

describe('runtime update, downgrade and side-by-side evidence selection (C4)', () => {
  it('selects only the installed exact runtime version, independently for concurrent installations', () => {
    const source = Object.values(CAPABILITIES.runtimes.cursor!.versions)[0]!;
    const record: CapabilitiesFile = {
      ...CAPABILITIES,
      runtimes: {
        ...CAPABILITIES.runtimes,
        cursor: { ...CAPABILITIES.runtimes.cursor!, versions: { '3.23.0': source, '3.24.0': source } },
      },
    };
    for (const version of ['3.23.0', '3.24.0', '3.23.0', '3.25.0', '3.24.0']) {
      const result = capabilitiesFor('cursor', version, record);
      if (version === '3.25.0') expect(result).toBeUndefined();
      else expect(result?.version).toBe(version);
    }
    expect(capabilitiesFor('cursor', '3.22.0', record)).toBeUndefined();
    expect(ideCapabilitiesFor('cursor', 'unrecorded-ide-version', record)).toBeUndefined();
  });

  it('does not invent native process-incarnation metadata from an arbitrary payload field', () => {
    const payload = {
      hook_event_name: 'preToolUse', cursor_version: '3.24.0', conversation_id: 'session-c4',
      generation_id: 'generation-c4', tool_use_id: 'call-c4', cwd: '/work',
      tool_name: 'Shell', tool_input: { command: 'git status' },
    };
    const baseline = cursorHooksV2.toEvent(payload);
    expect(baseline).not.toBeNull();
    expect(cursorHooksV2.toEvent({ ...payload, process_id: 123, process_start_time: 'unverified', native_process_incarnation: 'invented' })).toEqual(baseline);
    expect(baseline).not.toHaveProperty('processId');
    expect(baseline).not.toHaveProperty('processIncarnation');
  });
});
