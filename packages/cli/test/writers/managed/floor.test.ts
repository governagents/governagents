/**
 * The native rules a managed install writes for the critical tier: Claude Code's managed
 * `permissions.deny` with `allowManagedPermissionRulesOnly` in the drop-in, and Codex's `[rules] prefix_rules` and
 * `[permissions.filesystem] deny_read` in `requirements.toml`; an organization's own rules kept; `remove` takes out only
 * ours; `verify` reports a floor rule taken out. Copilot's opt-in floor is in `copilot.test.ts`.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { codexRequirementsFragment, compileNativeFloor, NATIVE_FLOOR_CATALOG_VERSION } from '@governagents/policy/floors';
import { parseToml } from '../../../src/writers/toml-edit';
import { CODEX_BLOCK_BEGIN, CODEX_BLOCK_END, managedWriterFor } from '../../../src/writers/managed/index';
import type { ExecFn } from '../../../src/writers/types';
import { managedMachine, type ManagedMachine } from './helpers';

const DROPIN = '/etc/claude-code/managed-settings.d/50-governagents.json';
const REQS = '/etc/codex/requirements.toml';
const CLAUDE_RULES = compileNativeFloor('claude-code').rules.map((r) => r.rule);
const CODEX = codexRequirementsFragment(compileNativeFloor('codex'));

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

const index = (runtime: string) => JSON.parse(m.read(`/etc/governagents/backups/${runtime}/index.json`)) as { entries: Record<string, { owned: Record<string, any> }> };

describe('Claude Code: the managed permissions.deny floor', () => {
  it('writes the critical-tier rules and allowManagedPermissionRulesOnly in the drop-in, records them as ours, and verify checks them', async () => {
    const w = managedWriterFor('claude-code', m.env());
    const plan = await w.plan();
    expect(plan.files[0]!.roles).toContain('floor');
    expect(plan.files[0]!.denyRules.added).toEqual(CLAUDE_RULES);
    expect(plan.floor).toEqual({ file: DROPIN, catalogVersion: NATIVE_FLOOR_CATALOG_VERSION, rules: CLAUDE_RULES.length, written: true, optIn: null });
    await w.apply(plan);
    const doc = JSON.parse(m.read(DROPIN));
    expect(doc.permissions.deny).toEqual(CLAUDE_RULES);
    expect(doc.allowManagedPermissionRulesOnly).toBe(true);
    const owned = index('claude-code').entries[DROPIN]!.owned;
    expect(owned.denyRules).toEqual(CLAUDE_RULES);
    expect(owned.floorVersion).toBe(NATIVE_FLOOR_CATALOG_VERSION);
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'floor')).toMatchObject({ ok: true });
    expect(v.checks.find((c) => c.id === 'setting:allowManagedPermissionRulesOnly')).toMatchObject({ ok: true });
    expect((await w.plan()).changed).toBe(false);
  });

  it('keeps a deny rule someone added to the drop-in, reports a floor rule taken out, and remove takes out only ours', async () => {
    m.write(DROPIN, JSON.stringify({ permissions: { deny: ['Bash(terraform destroy *)'] } }, null, 2) + '\n');
    const w = managedWriterFor('claude-code', m.env());
    await w.apply(await w.plan());
    const doc = JSON.parse(m.read(DROPIN));
    expect(doc.permissions.deny).toEqual(['Bash(terraform destroy *)', ...CLAUDE_RULES]);
    // A rule of ours taken out by hand: verify says so; a re-run puts it back.
    doc.permissions.deny = doc.permissions.deny.filter((r: string) => r !== CLAUDE_RULES[0]);
    m.write(DROPIN, JSON.stringify(doc, null, 2) + '\n');
    const v = await w.verify();
    expect(v.ok).toBe(false);
    expect(v.checks.find((c) => c.id === 'floor')!.detail).toContain(`lacks 1 of the ${CLAUDE_RULES.length} critical-tier rules`);
    await w.apply(await w.plan());
    expect(JSON.parse(m.read(DROPIN)).permissions.deny).toContain(CLAUDE_RULES[0]);
    const r = await w.remove();
    expect(r.edited.length + r.restored.length).toBe(1);
    expect(JSON.parse(m.read(DROPIN))).toEqual({ permissions: { deny: ['Bash(terraform destroy *)'] } });
  });

  it('the settings an MDM profile needs (the admin step) carry the floor too', async () => {
    m.write('/Library/Managed Preferences/com.anthropic.claudecode.plist', '<plist/>');
    const exec: ExecFn = (file) => (file === '/usr/bin/plutil' ? { status: 0, stdout: JSON.stringify({ model: 'opus' }), stderr: '' } : { status: 127, stdout: '', stderr: '' });
    const w = managedWriterFor('claude-code', m.env({ os: 'darwin', exec }));
    const plan = await w.plan();
    expect(plan.coverage.state).toBe('admin-step');
    if (plan.coverage.state !== 'admin-step') return;
    expect((plan.coverage.settings as { permissions: { deny: string[] } }).permissions.deny).toEqual(CLAUDE_RULES);
    expect(plan.coverage.settings!.allowManagedPermissionRulesOnly).toBe(true);
  });
});

describe('Codex: prefix_rules and deny_read in requirements.toml', () => {
  it('a new file: the rules as [[rules.prefix_rules]] tables inside the block, deny_read as a key; verify; remove deletes it', async () => {
    const w = managedWriterFor('codex', m.env());
    const plan = await w.plan();
    expect(plan.floor).toMatchObject({ file: REQS, written: true, catalogVersion: NATIVE_FLOOR_CATALOG_VERSION });
    await w.apply(plan);
    const text = m.read(REQS);
    const begin = text.indexOf(CODEX_BLOCK_BEGIN);
    const end = text.indexOf(CODEX_BLOCK_END);
    expect(text.indexOf('[[rules.prefix_rules]]')).toBeGreaterThan(begin);
    expect(text.lastIndexOf('[[rules.prefix_rules]]')).toBeLessThan(end);
    const doc = parseToml(text) as Record<string, any>;
    expect(doc.rules.prefix_rules).toEqual(CODEX.rules.prefix_rules);
    expect(doc.permissions.filesystem.deny_read).toEqual(['~/.swayantra/keys/**', '~/.governagents/keys/**']);
    for (const r of doc.rules.prefix_rules) expect(r.decision).toBe('forbidden');
    const owned = index('codex').entries[REQS]!.owned;
    expect(owned.floorVersion).toBe(NATIVE_FLOOR_CATALOG_VERSION);
    expect(owned.denyRules).toEqual(compileNativeFloor('codex').rules.map((r) => r.rule));
    expect((await w.verify()).checks.find((c) => c.id === 'floor')).toMatchObject({ ok: true });
    expect((await w.plan()).changed).toBe(false);
    expect((await w.remove()).deleted).toEqual([REQS]);
  });

  it('an organization\'s own [[rules.prefix_rules]] and deny_read stay; ours are added; remove puts its deny_read line back', async () => {
    const org = [
      'allow_managed_hooks_only = true',
      '',
      '[[rules.prefix_rules]]',
      'pattern = [{ token = "terraform" }, { token = "destroy" }]',
      'decision = "prompt"',
      'justification = "Ask first."',
      '',
      '[permissions.filesystem]',
      'deny_read = ["/**/*.env"]',
      '',
    ].join('\n');
    m.write(REQS, org);
    const w = managedWriterFor('codex', m.env());
    const plan = await w.plan();
    expect(plan.notes.some((n) => n.includes('already has a deny_read list'))).toBe(true);
    await w.apply(plan);
    const doc = parseToml(m.read(REQS)) as Record<string, any>;
    expect(doc.rules.prefix_rules[0]).toEqual({ pattern: [{ token: 'terraform' }, { token: 'destroy' }], decision: 'prompt', justification: 'Ask first.' });
    expect(doc.rules.prefix_rules.slice(1)).toEqual(CODEX.rules.prefix_rules);
    expect(doc.permissions.filesystem.deny_read).toEqual(['/**/*.env', '~/.swayantra/keys/**', '~/.governagents/keys/**']);
    expect((await w.plan()).changed).toBe(false);
    await w.remove();
    expect(m.read(REQS)).toBe(org);
  });

  it('refuses an inline prefix_rules list it cannot add to line by line, writing nothing', async () => {
    const org = '[rules]\nprefix_rules = [{ pattern = [{ token = "rm" }], decision = "prompt" }]\n';
    m.write(REQS, org);
    const w = managedWriterFor('codex', m.env());
    await expect(w.plan()).rejects.toThrow('rules.prefix_rules is an inline list');
    expect(m.read(REQS)).toBe(org);
  });

  it('codexDenyRead: false keeps the prefix rules and writes no deny_read', async () => {
    const w = managedWriterFor('codex', m.env({ options: { codexDenyRead: false } }));
    await w.apply(await w.plan());
    const doc = parseToml(m.read(REQS)) as Record<string, any>;
    expect(doc.rules.prefix_rules).toEqual(CODEX.rules.prefix_rules);
    expect(doc.permissions).toBeUndefined();
    expect((await w.verify()).checks.find((c) => c.id === 'floor')).toMatchObject({ ok: true });
  });

  it('verify reports a prefix rule taken out of the file', async () => {
    const w = managedWriterFor('codex', m.env());
    await w.apply(await w.plan());
    const text = m.read(REQS);
    const at = text.indexOf('[[rules.prefix_rules]]');
    const next = text.indexOf('[[rules.prefix_rules]]', at + 1);
    m.write(REQS, text.slice(0, at) + text.slice(next));
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'floor')).toMatchObject({ ok: false });
  });
});
