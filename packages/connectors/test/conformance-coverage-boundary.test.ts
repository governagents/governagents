import { describe, expect, it } from 'bun:test';
import { connector, runHookConformance } from '../src/index';
import { beforeShellExecution, subagentStart } from './cursor-documented-payloads';

describe('conformance contract versus enforcement coverage (C4)', () => {
  it('labels unsupported, unknown-tool and non-governed events separately from expressible calls', () => {
    const definition = connector('cursor');
    if (!definition) throw new Error('Cursor definition missing');
    const report = runHookConformance(definition, [
      { id: 'shell', payload: beforeShellExecution, expect: { family: 'shell', phase: 'pre' } },
      { id: 'lifecycle', payload: subagentStart, expect: { family: 'other', phase: 'other' } },
      { id: 'unsupported', payload: { ...beforeShellExecution, hook_event_name: 'futureExecution' }, expect: { family: null } },
      { id: 'unknown-tool', payload: { ...beforeShellExecution, hook_event_name: 'preToolUse', tool_name: 'UnrecordedTool', tool_input: {} }, expect: { family: 'other', phase: 'pre' } },
    ]);
    expect(report.cases.find((entry) => entry.id === 'hook.event:shell')?.coverage).toBe('governed');
    for (const id of ['lifecycle', 'unknown-tool']) {
      expect(report.cases.find((entry) => entry.id === `hook.event:${id}`)).toMatchObject({ coverage: 'uncovered', detail: expect.stringContaining('not proof of enforcement') });
    }
    expect(report.cases.find((entry) => entry.id === 'hook.event:unsupported')).toMatchObject({ coverage: 'refused', detail: expect.stringContaining('not proof of enforcement') });
  });
});
