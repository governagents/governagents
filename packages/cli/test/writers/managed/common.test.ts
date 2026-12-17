/**
 * The managed writers' shared rules: the injectable root, the ownership chain, and the
 * `governagents mcp` bridge entry with its tool-timeout key where the connector data names a managed MCP location
 * (none does today, so a fixture spec stands in for one).
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync } from 'node:fs';
import { MANAGED_BINARY, connector, type McpBridgeInstallSpec } from '@governagents/connectors';
import { PLATFORM_TABLES } from '../../../src/platform/index';
import { createManagedJsonWriter, directoryChain, rootOwnedChain, sysPath } from '../../../src/writers/managed/index';
import { managedMachine, type ManagedMachine } from './helpers';

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

describe('the managed writers\' root and ownership rules', () => {
  it('every machine-wide path is read and written under the root; the paths written into files are the real ones', () => {
    expect(sysPath({ root: '' }, '/etc/x')).toBe('/etc/x');
    expect(sysPath({ root: m.root }, '/etc/x')).toBe(`${m.root}/etc/x`);
  });

  it('a directory above a managed file that the group or others can write is a problem; a missing one is not', () => {
    const env = m.env();
    expect(directoryChain(env, '/etc/cursor/hooks.json')).toEqual([]);
    m.write('/etc/cursor/hooks.json', '{}');
    chmodSync(m.sys('/etc/cursor'), 0o777);
    expect(directoryChain(env, '/etc/cursor/hooks.json')[0]).toMatchObject({ path: '/etc/cursor', problem: 'mode 0777, writable by the group and others' });
    chmodSync(m.sys('/etc/cursor'), 0o755);
    chmodSync(m.sys('/etc/cursor/hooks.json'), 0o646);
    expect(rootOwnedChain(env, '/etc/cursor/hooks.json').problems[0]).toMatchObject({ problem: 'mode 0646, writable by others' });
  });
});

describe('the bridge entry, where a managed MCP location exists', () => {
  it('is written with the managed binary and the tool-timeout key, and verified', async () => {
    const user = connector('claude-code')!.mcpBridgeInstall!.user!;
    const mcp: McpBridgeInstallSpec = { managed: { ...user, file: { id: 'claude-code.mcp.managed-fixture', scope: 'system', path: '/etc/claude-code/managed-mcp-fixture.json', format: 'json' }, backup: 'copy' } };
    const platform = { ...PLATFORM_TABLES.linux, configFiles: { ...PLATFORM_TABLES.linux.configFiles, 'claude-code.mcp.managed-fixture': { scope: 'system' as const, path: '/etc/claude-code/managed-mcp-fixture.json', source: 'test fixture' } } };
    const w = createManagedJsonWriter({ runtime: 'claude-code', label: 'Claude Code', install: connector('claude-code')!.hookInstall, mcpBridge: mcp }, m.env({ platform }));
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual(['/etc/claude-code/managed-settings.d/50-governagents.json', '/etc/claude-code/managed-mcp-fixture.json']);
    await w.apply(plan);
    const doc = JSON.parse(m.read('/etc/claude-code/managed-mcp-fixture.json'));
    expect(doc.mcpServers.governagents).toEqual({ type: 'stdio', command: '/usr/bin/env', args: ['-i', MANAGED_BINARY, 'mcp', '--runtime', 'claude-code', '--tool-timeout', String(user.toolTimeoutSeconds)], timeout: user.toolTimeoutSeconds * 1000 });
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'mcp')).toMatchObject({ ok: true });
    expect(plan.notes.some((n) => n.includes('user-level step'))).toBe(false);
    expect((await w.remove()).deleted.sort()).toEqual(['/etc/claude-code/managed-mcp-fixture.json', '/etc/claude-code/managed-settings.d/50-governagents.json']);
  });
});
