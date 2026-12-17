/**
 * The managed Codex writer: `requirements.toml` with `allow_managed_hooks_only = true`,
 * `[features] hooks = true`, `managed_dir` and the hook tables in the documented `[[hooks.<Event>]]` /
 * `[[hooks.<Event>.hooks]]` shape; an organization's own requirements kept line for line; remove.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { MANAGED_BINARY } from '@governagents/connectors';
import { parseToml } from '../../../src/writers/toml-edit';
import { CODEX_BLOCK_BEGIN, CODEX_BLOCK_END, managedWriterFor, stripCodexBlock } from '../../../src/writers/managed/index';
import { managedMachine, type ManagedMachine } from './helpers';

const FILE = '/etc/codex/requirements.toml';
const command = `/usr/bin/env -i ${MANAGED_BINARY} hook codex --timeout 600`;
const group = { matcher: '', hooks: [{ type: 'command', command, timeout: 600 }] };

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

describe('the managed Codex requirements.toml', () => {
  it('a new file: the settings, managed_dir and the three events, between the markers', async () => {
    const w = managedWriterFor('codex', m.env());
    const plan = await w.plan();
    await w.apply(plan);
    const text = m.read(FILE);
    expect(text).toContain(CODEX_BLOCK_BEGIN);
    expect(text).toContain(CODEX_BLOCK_END);
    const doc = parseToml(text) as Record<string, any>;
    expect(doc.allow_managed_hooks_only).toBe(true);
    expect(doc.features).toEqual({ hooks: true });
    expect(doc.hooks.managed_dir).toBe('/usr/local/lib/governagents');
    for (const e of ['PreToolUse', 'PermissionRequest', 'PostToolUse']) expect(doc.hooks[e]).toEqual([group]);
    expect(m.mode(FILE)).toBe(0o644);
    expect(plan.coverage.state).toBe('covered');
    expect((await w.verify()).ok).toBe(true);
    expect((await w.plan()).changed).toBe(false);
    // Removed: the file did not exist, so it goes.
    expect((await w.remove()).deleted).toEqual([FILE]);
  });

  it('an organization\'s file: its own keys and hooks stay, features.hooks = false is replaced (and put back by remove), its managed_dir is kept', async () => {
    const theirs = [
      '# Acme requirements',
      'allowed_sandbox_modes = ["read-only"]',
      '',
      '[features]',
      'hooks = false',
      '',
      '[hooks]',
      'managed_dir = "/opt/acme/hooks"',
      '',
      '[[hooks.PreToolUse]]',
      'matcher = "^Bash$"',
      '',
      '[[hooks.PreToolUse.hooks]]',
      'type = "command"',
      'command = "/opt/acme/hooks/audit.sh"',
      '',
    ].join('\n');
    m.write(FILE, theirs);
    const w = managedWriterFor('codex', m.env());
    const plan = await w.plan();
    expect(plan.notes.some((n) => n.includes('features.hooks = false'))).toBe(true);
    expect(plan.notes.some((n) => n.includes('managed_dir = "/opt/acme/hooks"'))).toBe(true);
    await w.apply(plan);
    const doc = parseToml(m.read(FILE)) as Record<string, any>;
    expect(doc.allowed_sandbox_modes).toEqual(['read-only']);
    expect(doc.features.hooks).toBe(true);
    expect(doc.hooks.managed_dir).toBe('/opt/acme/hooks');
    expect(doc.hooks.PreToolUse).toEqual([{ matcher: '^Bash$', hooks: [{ type: 'command', command: '/opt/acme/hooks/audit.sh' }] }, group]);
    expect(m.read(FILE).startsWith('# Acme requirements\nallowed_sandbox_modes = ["read-only"]\n')).toBe(true);
    // Unedited since: restored byte for byte.
    expect((await w.remove()).restored).toEqual([FILE]);
    expect(m.read(FILE)).toBe(theirs);
    // Edited since apply: only our lines go, and features.hooks goes back to false.
    await w.apply(await w.plan());
    m.write(FILE, `${m.read(FILE).replace('# Acme requirements', '# Acme requirements (v2)')}`);
    const r = await w.remove();
    expect(r.edited).toEqual([FILE]);
    const after = parseToml(m.read(FILE)) as Record<string, any>;
    expect(after.features.hooks).toBe(false);
    expect(after.hooks.PreToolUse).toHaveLength(1);
    expect(m.read(FILE)).not.toContain('swayantra');
  });

  it('verify reports a setting switched back off', async () => {
    const w = managedWriterFor('codex', m.env());
    await w.apply(await w.plan());
    m.write(FILE, m.read(FILE).replace('allow_managed_hooks_only = true', 'allow_managed_hooks_only = false'));
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'setting:allow_managed_hooks_only')).toMatchObject({ ok: false, fault: 'disabled' });
  });

  it('refuses a file it cannot edit line by line (hooks as an inline array), writing nothing', async () => {
    const theirs = 'hooks = { PreToolUse = [] }\n';
    m.write(FILE, theirs);
    await expect(managedWriterFor('codex', m.env()).plan()).rejects.toThrow('nothing was written');
    expect(m.read(FILE)).toBe(theirs);
  });
});

describe('the block markers (Stage B part 4 of the rename)', () => {
  it('are written under the new name; a block under the earlier name (swayantra) is still ours and is taken out', () => {
    expect(CODEX_BLOCK_BEGIN).toStartWith('# governagents:managed-hooks begin');
    expect(CODEX_BLOCK_END).toBe('# governagents:managed-hooks end');
    const org = 'allow_managed_hooks_only = true\n';
    const old = `${org}\n# swayantra:managed-hooks begin (swayantra install --managed writes this block; edit outside it)\n[[hooks.PreToolUse]]\nmatcher = ""\n# swayantra:managed-hooks end\n`;
    expect(stripCodexBlock(old, FILE)).toEqual({ text: org, found: true });
    const now = `${org}\n${CODEX_BLOCK_BEGIN}\n[[hooks.PreToolUse]]\nmatcher = ""\n${CODEX_BLOCK_END}\n`;
    expect(stripCodexBlock(now, FILE)).toEqual({ text: org, found: true });
    // A begin under one name never closes on the other name's end.
    expect(() => stripCodexBlock(`${org}# swayantra:managed-hooks begin\n${CODEX_BLOCK_END}\n`, FILE)).toThrow('# swayantra:managed-hooks end');
    expect(stripCodexBlock(org, FILE)).toEqual({ text: org, found: false });
  });
});
