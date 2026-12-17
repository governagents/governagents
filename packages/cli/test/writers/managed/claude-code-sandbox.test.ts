/**
 * Claude Code's optional managed sandbox in the managed drop-in: written only with `--sandbox`
 * (`options.claudeSandbox`), with failIfUnavailable and a network allowlist of only the egress host; kept by a later run
 * that names neither flag; taken out by `--no-sandbox` and by `remove`, restoring what was there; `verify` fails when
 * what Claude Code applies widens it (another admin source's allowedDomains or WebFetch(domain:...) rule, a later drop-in
 * turning it off, a managed proxy port); the notes state the cost, the gaps and an unconfirmed tier; and no shell-prefix
 * wrapper is written in any case, because the spike has not passed.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { CLAUDE_CODE_SANDBOX_COST, CLAUDE_CODE_SANDBOX_GAPS, SHELL_PREFIX_SPIKE, claudeCodeManagedSandbox, shellPrefixWrapperShips } from '@governagents/connectors';
import { managedWriterFor, type ManagedWriterEnv } from '../../../src/writers/managed/index';
import { managedMachine, type ManagedMachine } from './helpers';

const DROPIN = '/etc/claude-code/managed-settings.d/50-governagents.json';
const MANAGED_JSON = '/etc/claude-code/managed-settings.json';
const ENTRY = 'acme.egress.example.invalid:443';
const ON = { claudeSandbox: { state: 'on' as const, allowedDomain: ENTRY, egressOrigin: 'https://acme.egress.example.invalid' } };
const OFF = { claudeSandbox: { state: 'off' as const } };

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

async function install(options: ManagedWriterEnv['options'] = {}, over: Parameters<ManagedMachine['env']>[0] = {}) {
  const w = managedWriterFor('claude-code', m.env({ ...over, options }));
  const plan = await w.plan();
  const applied = await w.apply(plan);
  return { w, plan, applied, verify: await w.verify() };
}

const dropin = () => JSON.parse(m.read(DROPIN)) as Record<string, any>;
const failing = (v: { checks: Array<{ id: string; ok: boolean; detail: string }> }) => v.checks.filter((c) => !c.ok);

describe('the managed sandbox is written only with --sandbox', () => {
  it('without the flag the drop-in has no sandbox block and no shell prefix, and the notes say the sandbox is off', async () => {
    const { plan, verify } = await install();
    expect(dropin().sandbox).toBeUndefined();
    expect(dropin().env).toBeUndefined();
    expect(plan.notes.some((n) => n.startsWith('managed sandbox: off'))).toBe(true);
    expect(verify.checks.some((c) => c.id.startsWith('sandbox:'))).toBe(false);
    expect(verify.ok).toBe(true);
  });

  it('with the flag it writes failIfUnavailable, no unsandboxed retry, the managed-only allowlist of the one egress host, and the closed Booleans', async () => {
    const { plan, verify } = await install(ON);
    const doc = dropin();
    expect(doc.sandbox).toEqual(claudeCodeManagedSandbox(ENTRY));
    expect(doc.sandbox).toMatchObject({ enabled: true, failIfUnavailable: true, allowUnsandboxedCommands: false, network: { allowManagedDomainsOnly: true, allowedDomains: [ENTRY], allowAllUnixSockets: false, allowLocalBinding: false } });
    // The hooks and the other managed keys are as without the flag; the wrapper is not written.
    expect(doc.allowManagedHooksOnly).toBe(true);
    expect(doc.hooks.PreToolUse[0].hooks[0].onFailure).toBe('block');
    expect(doc.env).toBeUndefined();
    expect(JSON.stringify(doc)).not.toContain('CLAUDE_CODE_SHELL_PREFIX');
    expect(verify.ok).toBe(true);
    expect(verify.checks.filter((c) => c.id.startsWith('sandbox:')).every((c) => c.ok)).toBe(true);
    expect(verify.checks.find((c) => c.id === 'sandbox:allowlist:dev')?.detail).toContain(`reach only ${ENTRY}`);
    // The summary: the mode, its cost, an unconfirmed tier, what it leaves out, and no claim for Codex or Copilot.
    expect(plan.notes.some((n) => n.startsWith('managed sandbox: on.') && n.includes(ENTRY))).toBe(true);
    expect(plan.notes).toContain(CLAUDE_CODE_SANDBOX_COST);
    for (const g of CLAUDE_CODE_SANDBOX_GAPS) expect(plan.notes).toContain(g);
    const tier = plan.notes.filter((n) => n.includes('T1'));
    expect(tier.length).toBeGreaterThan(0);
    for (const n of tier) expect(n).toContain('expected, unconfirmed');
    expect(plan.notes).toContain('No equivalent of the managed sandbox is claimed for ChatGPT (Codex) or Copilot.');
  });

  it('a later run without the flag keeps it; --no-sandbox takes it out and leaves the hooks', async () => {
    await install(ON);
    const kept = await install();
    expect(kept.applied.written).toEqual([]);
    expect(dropin().sandbox).toEqual(claudeCodeManagedSandbox(ENTRY));
    expect(kept.plan.notes.some((n) => n.startsWith('managed sandbox: on (kept from an earlier run)'))).toBe(true);
    expect(kept.verify.checks.some((c) => c.id.startsWith('sandbox:'))).toBe(true);
    const off = await install(OFF);
    expect(off.applied.written).toEqual([DROPIN]);
    expect(dropin().sandbox).toBeUndefined();
    expect(dropin().hooks.PreToolUse).toBeDefined();
    expect(off.plan.notes.some((n) => n.startsWith('managed sandbox: taken out'))).toBe(true);
    expect(off.verify.checks.some((c) => c.id.startsWith('sandbox:'))).toBe(false);
    // Off again: nothing of ours is left to take out.
    const again = await install(OFF);
    expect(again.applied.written).toEqual([]);
    expect(again.plan.notes.some((n) => n.startsWith('managed sandbox: off'))).toBe(true);
  });

  it('a new egress host replaces the entry, and removing it restores a sandbox block someone had put in the drop-in', async () => {
    m.write(DROPIN, `${JSON.stringify({ sandbox: { enabled: false } }, null, 2)}\n`);
    await install(ON);
    const other = { claudeSandbox: { state: 'on' as const, allowedDomain: 'acme.egress.example.invalid:8443', egressOrigin: 'https://acme.egress.example.invalid:8443' } };
    await install(other);
    expect(dropin().sandbox.network.allowedDomains).toEqual(['acme.egress.example.invalid:8443']);
    await install(OFF);
    expect(dropin().sandbox).toEqual({ enabled: false });
  });

  it('remove takes the sandbox block out with the hooks', async () => {
    const { w } = await install(ON);
    const r = await w.remove();
    expect(r.deleted).toEqual([DROPIN]);
    expect(m.exists(DROPIN)).toBe(false);
    m.write(DROPIN, `${JSON.stringify({ env: { DISABLE_TELEMETRY: '1' } }, null, 2)}\n`);
    const second = await install(ON);
    expect((await second.w.remove()).restored).toEqual([DROPIN]);
    expect(dropin()).toEqual({ env: { DISABLE_TELEMETRY: '1' } });
  });
});

describe('verify reads what Claude Code applies', () => {
  it('fails when another admin source widens the allowlist: allowedDomains in managed-settings.json, or a managed WebFetch(domain:...) allow rule', async () => {
    m.write(MANAGED_JSON, `${JSON.stringify({ sandbox: { network: { allowedDomains: ['github.com'] } }, permissions: { allow: ['WebFetch(domain:*.npmjs.org)'] } }, null, 2)}\n`);
    const { verify } = await install(ON);
    const c = verify.checks.find((x) => x.id === 'sandbox:allowlist:dev')!;
    expect(c.ok).toBe(false);
    expect(c.detail).toContain('github.com');
    expect(c.detail).toContain('*.npmjs.org');
    expect(verify.ok).toBe(false);
  });

  it('fails when a later drop-in turns the sandbox off or lets the retry back in, and when a managed proxy port takes the filtering away', async () => {
    m.write('/etc/claude-code/managed-settings.d/60-team.json', `${JSON.stringify({ sandbox: { enabled: false, allowUnsandboxedCommands: true, network: { httpProxyPort: 8080 } } }, null, 2)}\n`);
    const { verify } = await install(ON);
    const ids = failing(verify).map((c) => c.id);
    expect(ids).toContain('sandbox:sandbox.enabled:dev');
    expect(ids).toContain('sandbox:sandbox.allowUnsandboxedCommands:dev');
    expect(ids).toContain('sandbox:proxy-ports:dev');
    expect(verify.checks.find((c) => c.id === 'sandbox:sandbox.enabled:dev')!.detail).toContain('60-team.json');
  });

  it('an earlier managed-settings.json value the drop-in overrides is not a failure (the later file wins)', async () => {
    m.write(MANAGED_JSON, `${JSON.stringify({ sandbox: { enabled: false } }, null, 2)}\n`);
    const { verify } = await install(ON);
    expect(verify.checks.find((c) => c.id === 'sandbox:sandbox.enabled:dev')).toMatchObject({ ok: true });
  });

  it('names the managed excludedCommands and Unix sockets an admin added, which run outside the sandbox', async () => {
    m.write(MANAGED_JSON, `${JSON.stringify({ sandbox: { excludedCommands: ['docker *'], network: { allowUnixSockets: ['/var/run/docker.sock'] } } }, null, 2)}\n`);
    const { plan } = await install(ON);
    expect(plan.notes.some((n) => n.includes('exclude docker *'))).toBe(true);
    expect(plan.notes.some((n) => n.includes('/var/run/docker.sock'))).toBe(true);
  });
});

describe('the sandbox on Linux and under server-managed settings', () => {
  it('says Claude Code will refuse to start where bubblewrap or socat is missing, and nothing once both are there', async () => {
    const without = await install(ON);
    expect(without.plan.notes.some((n) => n.includes('lacks bwrap and socat') && n.includes('refuse to start'))).toBe(true);
    m.write('/usr/bin/bwrap', '#!/bin/sh\n', 0o755);
    m.write('/usr/bin/socat', '#!/bin/sh\n', 0o755);
    const withDeps = await install(ON);
    expect(withDeps.plan.notes.some((n) => n.includes('lacks'))).toBe(false);
    const mac = await managedWriterFor('claude-code', m.env({ os: 'darwin', options: ON })).plan();
    expect(mac.notes.some((n) => n.includes('lacks'))).toBe(false);
  });

  it('where server-managed settings rank first, the settings the admin pastes carry the sandbox block too', async () => {
    const { plan } = await install({ ...ON, claudeServerManaged: true });
    expect(plan.coverage.state).toBe('admin-step');
    if (plan.coverage.state !== 'admin-step') throw new Error('unreachable');
    expect((plan.coverage.settings as Record<string, unknown>).sandbox).toEqual(claudeCodeManagedSandbox(ENTRY));
  });
});

describe('the command-path wrapper spike', () => {
  it('has not passed, so the wrapper does not ship and no option writes CLAUDE_CODE_SHELL_PREFIX', async () => {
    expect(SHELL_PREFIX_SPIKE.conditions).toEqual({ userCannotOverride: 'not-run', missingWrapperBlocks: 'not-run' });
    expect(shellPrefixWrapperShips()).toBe(false);
    expect(shellPrefixWrapperShips({ conditions: { userCannotOverride: 'pass', missingWrapperBlocks: 'fail' } })).toBe(false);
    expect(shellPrefixWrapperShips({ conditions: { userCannotOverride: 'pass', missingWrapperBlocks: 'pass' } })).toBe(true);
    for (const options of [{}, ON, OFF]) {
      await install(options);
      expect(m.read(DROPIN)).not.toContain('CLAUDE_CODE_SHELL_PREFIX');
    }
  });
});
