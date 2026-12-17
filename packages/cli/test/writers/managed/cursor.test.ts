/**
 * The managed Cursor writer: the enterprise hooks file with `failClosed: true` on every
 * pre-execution event, the organization's own enterprise hooks kept, idempotency and remove.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { CURSOR_FAIL_CLOSED_EVENTS, MANAGED_BINARY, cursorHookTimeoutSeconds } from '@governagents/connectors';
import { managedWriterFor } from '../../../src/writers/managed/index';
import { managedMachine, type ManagedMachine } from './helpers';

const FILE = '/etc/cursor/hooks.json';
let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

describe('the managed Cursor hooks file', () => {
  it('version 1, failClosed on the six pre-execution events, sessionStart, the managed binary', async () => {
    const w = managedWriterFor('cursor', m.env());
    const plan = await w.plan();
    await w.apply(plan);
    const doc = JSON.parse(m.read(FILE));
    const t = cursorHookTimeoutSeconds();
    expect(doc.version).toBe(1);
    for (const e of CURSOR_FAIL_CLOSED_EVENTS) expect(doc.hooks[e]).toEqual([{ command: `/usr/bin/env -i ${MANAGED_BINARY} hook cursor --timeout ${t}`, timeout: t, failClosed: true }]);
    expect(doc.hooks.sessionStart).toEqual([{ command: `/usr/bin/env -i ${MANAGED_BINARY} hook cursor --timeout ${t}`, timeout: t }]);
    expect(m.mode(FILE)).toBe(0o644);
    expect((await w.verify()).ok).toBe(true);
    expect((await w.plan()).changed).toBe(false);
    expect(plan.notes.some((n) => n.includes('user-level step for Grok Build (Cursor)'))).toBe(true);
    expect((await managedWriterFor('cursor', m.env({ os: 'darwin' })).plan()).files[0]!.path).toBe('/Library/Application Support/Cursor/hooks.json');
  });

  it('keeps the organization\'s own enterprise hooks; remove takes out only ours, and restores an unedited file byte for byte', async () => {
    const theirs = `${JSON.stringify({ version: 1, hooks: { beforeShellExecution: [{ command: '/opt/acme/audit.sh', timeout: 5 }] } }, null, 2)}\n`;
    m.write(FILE, theirs);
    const w = managedWriterFor('cursor', m.env());
    await w.apply(await w.plan());
    const doc = JSON.parse(m.read(FILE));
    expect(doc.hooks.beforeShellExecution[0]).toEqual({ command: '/opt/acme/audit.sh', timeout: 5 });
    expect(doc.hooks.beforeShellExecution).toHaveLength(2);
    expect((await w.remove()).restored).toEqual([FILE]);
    expect(m.read(FILE)).toBe(theirs);
    // Edited after apply: only our entries go.
    await w.apply(await w.plan());
    const edited = JSON.parse(m.read(FILE));
    edited.hooks.stop = [{ command: '/opt/acme/stop.sh' }];
    m.write(FILE, JSON.stringify(edited, null, 2));
    const r = await w.remove();
    expect(r.edited).toEqual([FILE]);
    expect(JSON.parse(m.read(FILE)).hooks).toEqual({ beforeShellExecution: [{ command: '/opt/acme/audit.sh', timeout: 5 }], stop: [{ command: '/opt/acme/stop.sh' }] });
  });

  it('a symbolic link in place of the file is refused', async () => {
    const { symlinkSync } = await import('node:fs');
    m.write('/opt/other.json', '{}');
    m.write('/etc/cursor/.keep', '');
    symlinkSync(m.sys('/opt/other.json'), m.sys(FILE));
    await expect(managedWriterFor('cursor', m.env()).plan()).rejects.toThrow('symbolic link');
  });
});
