/**
 * The managed Claude Code writer: the drop-in's contents (every entry `onFailure: "block"`,
 * PreToolUse 600 s, `allowManagedHooksOnly`, `disableBypassPermissionsMode`), owners and modes, idempotency, and the
 * managed-source matrix: what the writer does when the files, an MDM profile, server-managed settings, a policyHelper
 * or a managed `disableAllHooks` decide what Claude Code applies.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync } from 'node:fs';
import { MANAGED_BINARY, connector } from '@governagents/connectors';
import { compileNativeFloor } from '@governagents/policy/floors';
import { managedWriterFor } from '../../../src/writers/managed/index';
import type { ExecFn } from '../../../src/writers/types';
import { managedMachine, type ManagedMachine } from './helpers';

const DROPIN = '/etc/claude-code/managed-settings.d/50-governagents.json';
const MANAGED_JSON = '/etc/claude-code/managed-settings.json';
const cmd = (t: number) => `/usr/bin/env -i ${MANAGED_BINARY} hook claude-code --timeout ${t}`;

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

async function install(over: Parameters<ManagedMachine['env']>[0] = {}) {
  const w = managedWriterFor('claude-code', m.env(over));
  const plan = await w.plan();
  const applied = await w.apply(plan);
  return { w, plan, applied, verify: await w.verify() };
}

describe('the managed Claude Code drop-in', () => {
  it('writes the hooks with onFailure "block", PreToolUse 600 s, allowManagedHooksOnly and disableBypassPermissionsMode', async () => {
    const { plan, applied, verify } = await install();
    expect(applied.written).toEqual([DROPIN]);
    const doc = JSON.parse(m.read(DROPIN));
    expect(doc.allowManagedHooksOnly).toBe(true);
    // The native floor (critical tier) with allowManagedPermissionRulesOnly beside the bypass switch.
    expect(doc.permissions).toEqual({ disableBypassPermissionsMode: 'disable', deny: compileNativeFloor('claude-code').rules.map((r) => r.rule) });
    expect(doc.allowManagedPermissionRulesOnly).toBe(true);
    expect(Object.keys(doc.hooks)).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
    for (const [event, groups] of Object.entries(doc.hooks as Record<string, Array<{ matcher?: string; hooks: Array<Record<string, unknown>> }>>)) {
      expect(groups).toHaveLength(1);
      for (const h of groups[0]!.hooks) expect({ event, onFailure: h.onFailure, type: h.type }).toEqual({ event, onFailure: 'block', type: 'command' });
    }
    expect(doc.hooks.PreToolUse[0]).toEqual({ matcher: '', hooks: [{ type: 'command', command: cmd(600), timeout: 600, onFailure: 'block' }] });
    expect(doc.hooks.UserPromptSubmit[0].hooks[0]).toMatchObject({ command: cmd(30), timeout: 30 });
    // Root-owned in the test's eyes, 0644; the directory it created is 0755.
    expect(m.mode(DROPIN)).toBe(0o644);
    expect(m.mode('/etc/claude-code/managed-settings.d')).toBe(0o755);
    expect(plan.coverage.state).toBe('covered');
    expect(verify.ok).toBe(true);
    expect(verify.checks.find((c) => c.id === 'applied:dev')).toMatchObject({ ok: true });
    // No managed MCP location is recorded for Claude Code: the bridge is a user-level step.
    expect(plan.notes.some((n) => n.includes('the governagents mcp bridge is a user-level step for Claude Code'))).toBe(true);
  });

  it('every managed hook entry in the data sets onFailure "block"', () => {
    const spec = connector('claude-code')!.hookInstall!.managed!;
    expect(spec.events.length).toBeGreaterThan(0);
    for (const e of spec.events) expect(e.fields?.onFailure).toBe('block');
    expect(spec.events.find((e) => e.event === 'PreToolUse')!.timeoutSeconds).toBe(600);
  });

  it('a second run changes nothing; the macOS path is the drop-in beside /Library/Application Support/ClaudeCode/managed-settings.json', async () => {
    await install();
    const again = await managedWriterFor('claude-code', m.env()).plan();
    expect(again.changed).toBe(false);
    const mac = await managedWriterFor('claude-code', m.env({ os: 'darwin' })).plan();
    expect(mac.files[0]!.path).toBe('/Library/Application Support/ClaudeCode/managed-settings.d/50-governagents.json');
  });

  it('keeps other keys someone added to the drop-in, and remove takes out only ours', async () => {
    m.write(DROPIN, JSON.stringify({ env: { DISABLE_TELEMETRY: '1' } }, null, 2) + '\n');
    const { w } = await install();
    expect(JSON.parse(m.read(DROPIN)).env).toEqual({ DISABLE_TELEMETRY: '1' });
    const r = await w.remove();
    expect(r.restored).toEqual([DROPIN]);
    expect(JSON.parse(m.read(DROPIN))).toEqual({ env: { DISABLE_TELEMETRY: '1' } });
  });

  it('remove deletes a drop-in it created and that was not edited', async () => {
    const { w } = await install();
    expect((await w.remove()).deleted).toEqual([DROPIN]);
    expect(m.exists(DROPIN)).toBe(false);
  });

  it('refuses to write into a directory a user could write, and writes nothing', async () => {
    m.write('/etc/claude-code/managed-settings.d/.keep', '');
    chmodSync(m.sys('/etc/claude-code/managed-settings.d'), 0o775);
    const w = managedWriterFor('claude-code', m.env());
    await expect(w.apply(await w.plan())).rejects.toThrow('writable by the group');
    expect(m.exists(DROPIN)).toBe(false);
  });
});

describe('the managed-source matrix (managedSourcesBehavior)', () => {
  it('managed-settings.json with policy keys: the drop-in is part of the same source, so it applies', async () => {
    m.write(MANAGED_JSON, JSON.stringify({ permissions: { deny: ['Read(./.env)'] } }));
    const { plan, verify } = await install();
    expect(plan.coverage.state).toBe('covered');
    expect(verify.ok).toBe(true);
  });

  it('an MDM profile with policy keys and no "merge": admin step, the keys to add printed, the drop-in still written', async () => {
    m.write('/Library/Managed Preferences/com.anthropic.claudecode.plist', '<plist/>');
    const plutil: ExecFn = (file) => (file === '/usr/bin/plutil' ? { status: 0, stdout: JSON.stringify({ model: 'opus' }), stderr: '' } : { status: 127, stdout: '', stderr: '' });
    const { plan, verify } = await install({ os: 'darwin', exec: plutil });
    expect(plan.coverage).toMatchObject({ state: 'admin-step', reason: 'mdm-profile' });
    if (plan.coverage.state !== 'admin-step') throw new Error('unreachable');
    expect(plan.coverage.steps[0]).toContain('com.anthropic.claudecode');
    expect(plan.coverage.steps.join('\n')).toContain('"managedSourcesBehavior": "merge"');
    expect((plan.coverage.settings as { allowManagedHooksOnly?: boolean }).allowManagedHooksOnly).toBe(true);
    expect(m.exists('/Library/Application Support/ClaudeCode/managed-settings.d/50-governagents.json')).toBe(true);
    // The drop-in is not what Claude Code applies.
    expect(verify.checks.find((c) => c.id === 'applied:dev')).toMatchObject({ ok: false });
  });

  it('an MDM profile that sets "merge": the drop-in applies', async () => {
    m.write('/Library/Managed Preferences/com.anthropic.claudecode.plist', '<plist/>');
    const plutil: ExecFn = () => ({ status: 0, stdout: JSON.stringify({ managedSourcesBehavior: 'merge', model: 'opus' }), stderr: '' });
    const { plan, verify } = await install({ os: 'darwin', exec: plutil });
    expect(plan.coverage.state).toBe('covered');
    expect(verify.checks.find((c) => c.id === 'applied:dev')).toMatchObject({ ok: true });
  });

  it('server-managed settings (a cache in an account, or --claude-server-managed): the exact settings for the admin console and the approval dialog', async () => {
    m.write('/home/dev/.claude/remote-settings.json', '{}');
    const { plan } = await install();
    expect(plan.coverage).toMatchObject({ state: 'admin-step', reason: 'server-managed' });
    if (plan.coverage.state !== 'admin-step') throw new Error('unreachable');
    expect(plan.coverage.steps[0]).toContain('claude.ai admin console');
    expect(plan.coverage.steps[0]).toContain(cmd(600));
    expect(plan.coverage.steps.join('\n')).toContain('a user who rejects it exits Claude Code');
    expect(m.exists(DROPIN)).toBe(true);
    m.cleanup();
    m = managedMachine();
    const declared = await install({ options: { claudeServerManaged: true } });
    expect(declared.plan.coverage).toMatchObject({ state: 'admin-step', reason: 'server-managed' });
  });

  it('a policyHelper in the selected source, or a managed disableAllHooks: admin step', async () => {
    m.write(MANAGED_JSON, JSON.stringify({ policyHelper: { command: '/usr/local/bin/helper' }, model: 'opus' }));
    expect((await install()).plan.coverage).toMatchObject({ state: 'admin-step', reason: 'policy-helper' });
    m.write(MANAGED_JSON, JSON.stringify({ disableAllHooks: true }));
    expect((await install()).plan.coverage).toMatchObject({ state: 'admin-step', reason: 'managed-disable-all-hooks' });
  });

  it('a later drop-in that turns allowManagedHooksOnly off is reported by verify', async () => {
    m.write('/etc/claude-code/managed-settings.d/90-team.json', JSON.stringify({ allowManagedHooksOnly: false }));
    const { verify } = await install();
    expect(verify.checks.find((c) => c.id === 'allow-managed-hooks-only:dev')).toMatchObject({ ok: false });
  });
});
