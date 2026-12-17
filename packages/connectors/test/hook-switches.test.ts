/**
 * `hookSwitches` in `capabilities.json`, where a runtime reads the key that switches
 * its hooks off (Copilot CLI's `disableAllHooks`, from GitHub's documentation). `governagents doctor`'s
 * `copilot-repo-disable-all-hooks` reads it (packages/cli/test/doctor-copilot.test.ts checks the
 * paths against the path tables); this file checks the record and its validation.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, hookSwitchesFor, validateCapabilities, type CapabilitiesFile } from '../src/capabilities';

const clone = (): CapabilitiesFile => structuredClone(CAPABILITIES);
const errorsWith = (mutate: (h: Record<string, unknown>) => void): string[] => {
  const rec = clone();
  const h = rec.runtimes['copilot-cli']!.hookSwitches as unknown as Record<string, unknown>;
  mutate(h);
  const v = validateCapabilities(rec);
  return v.ok ? [] : v.errors;
};

describe('the committed record', () => {
  it('records Copilot CLI\'s documented switch files, ranked user < repository < local, with the .claude files unranked', () => {
    const h = hookSwitchesFor('copilot-cli')!;
    expect(h.key).toBe('disableAllHooks');
    expect(h.files.map((f) => [f.id, f.path, f.precedence])).toEqual([
      ['copilot-cli.settings.user', '~/.copilot/settings.json', 0],
      ['copilot-cli.settings.project', '.github/copilot/settings.json', 1],
      ['copilot-cli.settings.local', '.github/copilot/settings.local.json', 2],
      ['claude-code.settings.project', '.claude/settings.json', null],
      ['claude-code.settings.local', '.claude/settings.local.json', null],
    ]);
    for (const f of h.files) expect(f.source).toMatch(/^https:\/\/docs\.github\.com\/.+\(read \d{4}-\d{2}-\d{2}\)/);
    expect(h.hookFiles).toMatchObject({ dir: '.github/hooks', pattern: '*.json' });
    expect(h.immune).toMatchObject({ installMode: 'managed' });
    expect(h.immune!.source).toContain('cannot be disabled by disableAllHooks');
  });

  it('no other runtime records switches yet, and an unrecorded runtime returns undefined', () => {
    for (const r of ['claude-code', 'cursor', 'codex', 'copilot-vscode', 'copilot-cloud-agent'] as const) expect(hookSwitchesFor(r)).toBeUndefined();
    expect(hookSwitchesFor('copilot-cli', { format: 1, description: '', runtimes: {} })).toBeUndefined();
  });
});

describe('validation', () => {
  it('the committed record is valid', () => {
    expect(validateCapabilities(CAPABILITIES).ok).toBe(true);
  });

  it('rejects a malformed entry, field by field', () => {
    expect(errorsWith((h) => { h.key = 'disable all'; })).toEqual(['runtimes.copilot-cli.hookSwitches.key must name the settings key']);
    expect(errorsWith((h) => { h.files = []; })).toEqual(['runtimes.copilot-cli.hookSwitches.files must list the settings files']);
    expect(errorsWith((h) => { (h.files as unknown[])[0] = 'x'; })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0] must be an object']);
    const file = (patch: Record<string, unknown>) => errorsWith((h) => { Object.assign((h.files as Record<string, unknown>[])[0]!, patch); });
    expect(file({ id: 'Settings' })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0].id must be a path-table id (<runtime>.<file>.<scope>)']);
    expect(file({ scope: 'managed' })[0]).toBe('runtimes.copilot-cli.hookSwitches.files[0].scope must be user or project');
    expect(file({ path: '/etc/x.json' })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0].path must be ~/-relative (user) or project-relative (project)']);
    expect(file({ path: '~/../x.json' })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0].path must be ~/-relative (user) or project-relative (project)']);
    expect(file({ precedence: 1.5 })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0].precedence must be a whole number, or null when the vendor does not rank the file']);
    expect(file({ precedence: 1 })).toEqual(['runtimes.copilot-cli.hookSwitches.files[1].precedence 1 is given twice']);
    expect(file({ source: ' ' })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0].source must say where it is documented and when it was read']);
    expect(file({ note: 3 })).toEqual(['runtimes.copilot-cli.hookSwitches.files[0].note must be a string']);
  });

  it('rejects malformed hook files, immune mode and notes', () => {
    expect(errorsWith((h) => { h.hookFiles = 'x'; })).toEqual(['runtimes.copilot-cli.hookSwitches.hookFiles must be an object']);
    expect(errorsWith((h) => { (h.hookFiles as Record<string, unknown>).dir = '/abs'; })).toEqual(['runtimes.copilot-cli.hookSwitches.hookFiles.dir must be project-relative']);
    expect(errorsWith((h) => { (h.hookFiles as Record<string, unknown>).pattern = '**'; })).toEqual(['runtimes.copilot-cli.hookSwitches.hookFiles.pattern must be *.<extension>']);
    expect(errorsWith((h) => { delete (h.hookFiles as Record<string, unknown>).source; })).toEqual(['runtimes.copilot-cli.hookSwitches.hookFiles.source must say where it is documented and when it was read']);
    expect(errorsWith((h) => { h.immune = 1; })).toEqual(['runtimes.copilot-cli.hookSwitches.immune must be an object']);
    expect(errorsWith((h) => { (h.immune as Record<string, unknown>).installMode = 'root'; })[0]).toContain('runtimes.copilot-cli.hookSwitches.immune.installMode must be one of');
    expect(errorsWith((h) => { h.notes = [1]; })).toEqual(['runtimes.copilot-cli.hookSwitches.notes must be a list of strings']);
    expect(errorsWith((h) => { delete h.hookFiles; delete h.immune; delete h.notes; })).toEqual([]);
  });

  it('rejects a hookSwitches that is not an object', () => {
    const rec = clone();
    (rec.runtimes['copilot-cli'] as unknown as Record<string, unknown>).hookSwitches = [];
    const v = validateCapabilities(rec);
    expect(v.ok ? [] : v.errors).toEqual(['runtimes.copilot-cli.hookSwitches must be an object']);
  });
});
