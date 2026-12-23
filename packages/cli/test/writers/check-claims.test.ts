/** `governagents init --check-claims`: the extra hook entry for the claims check, on the three tools that have one. */
import { afterEach, describe, expect, it } from 'bun:test';
import { CLAIMS_HOOKS } from '@governagents/connectors';
import { writerFor } from '../../src/writers';
import { testMachine, versionExec, type TestMachine } from './helpers';

let m: TestMachine;
afterEach(() => m?.cleanup());
const FILES = { 'claude-code': '~/.claude/settings.json', codex: '~/.codex/hooks.json', cursor: '~/.cursor/hooks.json' } as const;
const commandsOf = (file: string, event: string): Array<Record<string, unknown>> => {
  const list = (JSON.parse(m.read(file)).hooks?.[event] ?? []) as Array<Record<string, unknown>>;
  return list.flatMap((e) => (Array.isArray(e.hooks) ? (e.hooks as Array<Record<string, unknown>>) : [e]));
};

describe('--check-claims', () => {
  for (const runtime of ['claude-code', 'codex', 'cursor'] as const) {
    const file = FILES[runtime];
    const { event } = CLAIMS_HOOKS[runtime]!;
    it(`${runtime}: adds one entry on ${event}, keeps it on a later init, takes it out when asked and on removal`, async () => {
      m = testMachine();
      const env = (over: Record<string, unknown> = {}) => m.env('user', { exec: versionExec('2.1.300'), ...over });
      const on = writerFor(runtime, env({ checkClaims: true }));
      await on.apply(await on.plan());
      const [entry, ...more] = commandsOf(file, event);
      expect(more).toEqual([]);
      expect(entry!.command).toBe(`/usr/bin/env -i ${m.binary} claims ${runtime}`);
      expect(entry).not.toHaveProperty('onFailure');
      expect(entry).not.toHaveProperty('failClosed');
      expect(m.run(String(entry!.command)).stdout.split('\n').slice(0, 2)).toEqual(['claims', runtime]);
      expect((await on.verify()).checks.find((c) => c.id === 'claims')?.ok).toBe(true);
      const later = writerFor(runtime, env());
      expect((await later.plan()).changed).toBe(false);
      const off = writerFor(runtime, env({ checkClaims: false }));
      await off.apply(await off.plan());
      expect(commandsOf(file, event)).toEqual([]);
      expect((await off.verify()).checks.find((c) => c.id === 'claims')).toBeUndefined();
      await on.apply(await on.plan());
      await later.remove();
      let left = '';
      try { left = m.read(file); } catch { /* the file was ours alone */ }
      expect(left).not.toContain(' claims ');
    });
  }

  it('is not added by an ordinary init, and leaves a person\'s own Stop hook alone', async () => {
    m = testMachine();
    const plain = writerFor('claude-code', m.env('user'));
    await plain.apply(await plain.plan());
    expect(m.read(FILES['claude-code'])).not.toContain(' claims ');
    const doc = JSON.parse(m.read(FILES['claude-code']));
    doc.hooks.Stop = [{ hooks: [{ type: 'command', command: 'say done' }] }];
    m.write(FILES['claude-code'], JSON.stringify(doc));
    const on = writerFor('claude-code', m.env('user', { checkClaims: true }));
    await on.apply(await on.plan());
    expect(commandsOf(FILES['claude-code'], 'Stop').map((e) => e.command)).toEqual(['say done', `/usr/bin/env -i ${m.binary} claims claude-code`]);
    const off = writerFor('claude-code', m.env('user', { checkClaims: false }));
    await off.apply(await off.plan());
    expect(commandsOf(FILES['claude-code'], 'Stop').map((e) => e.command)).toEqual(['say done']);
  });

  it('a repository and Copilot get nothing', async () => {
    m = testMachine();
    const repo = writerFor('claude-code', m.env('repo', { checkClaims: true }));
    await repo.apply(await repo.plan());
    expect(m.read('.claude/settings.json')).not.toContain(' claims ');
    const copilot = writerFor('copilot-cli', m.env('user', { checkClaims: true }));
    expect(JSON.stringify((await copilot.plan()).files.map((f) => f.after))).not.toContain(' claims ');
  });
});
