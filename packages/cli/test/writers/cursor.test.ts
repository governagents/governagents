/**
 * The Cursor writer.
 *
 *   - `~/.cursor/hooks.json` with `version: 1` and all six events,
 *     each `failClosed: true` with an explicit timeout that `--timeout`
 *     repeats, plus `sessionStart` (the heartbeat); the user's hooks kept.
 *   - The Cursor CLI floor in `~/.cursor/cli-config.json`: exactly
 *     `compileNativeFloor('cursor-cli', { homeDir })`, a new file created with
 *     the CLI's required keys, an existing one keeping the user's settings.
 *   - Byte-for-byte remove of both files; a file that did not exist is deleted.
 *   - Repo mode: `.cursor/hooks.json` and `.cursor/cli.json`, no home path.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CURSOR_FAIL_CLOSED_EVENTS, cursorHookTimeoutSeconds } from '@governagents/connectors';
import { compileNativeFloor } from '@governagents/policy/floors';
import { writerFor } from '../../src/writers/index';
import { WriterError, testMachine, versionExec, type TestMachine } from './helpers';

let m: TestMachine;
afterEach(() => m?.cleanup());

const HOOKS = '~/.cursor/hooks.json';
const CLI = '~/.cursor/cli-config.json';
const USERS_HOOKS = '{\n  "version": 1,\n  "hooks": {\n    "beforeShellExecution": [{ "command": "./audit.sh", "matcher": "curl|wget" }],\n    "stop": [{ "command": "./notify.sh" }]\n  }\n}\n';
const USERS_CLI = '{\n  "version": 1,\n  "editor": { "vimMode": true },\n  "model": "auto",\n  "permissions": { "allow": ["Shell(ls)"], "deny": ["Shell(curl)"] }\n}\n';
const N = cursorHookTimeoutSeconds();

const errCode = async (p: Promise<unknown>) => { try { await p; return 'no error'; } catch (e) { return e instanceof WriterError ? e.code : `other: ${(e as Error).message}`; } };

describe('Cursor, user install', () => {
  it('version 1, the six events fail-closed with an explicit timeout, sessionStart, and the user\'s hooks kept', async () => {
    m = testMachine();
    m.write(HOOKS, USERS_HOOKS);
    const w = writerFor('cursor', m.env('user'));
    const plan = await w.plan();
    // And the governagents mcp bridge entry in ~/.cursor/mcp.json
    expect(plan.files.map((f) => [f.id, f.roles])).toEqual([['cursor.hooks.user', ['hooks']], ['cursor-cli.config.user', ['floor']], ['cursor.mcp.user', ['mcp']]]);
    await w.apply(plan);
    const doc = JSON.parse(m.read(HOOKS));
    expect(doc.version).toBe(1);
    expect(doc.hooks.stop).toEqual([{ command: './notify.sh' }]);
    expect(doc.hooks.beforeShellExecution[0]).toEqual({ command: './audit.sh', matcher: 'curl|wget' });
    for (const event of CURSOR_FAIL_CLOSED_EVENTS) {
      const ours = (doc.hooks[event] as Array<Record<string, unknown>>).filter((e) => String(e.command).includes(' hook cursor '));
      expect({ event, ours }).toEqual({ event, ours: [{ command: `/usr/bin/env -i ${m.binary} hook cursor --timeout ${N}`, timeout: N, failClosed: true }] });
    }
    expect(doc.hooks.sessionStart).toEqual([{ command: `/usr/bin/env -i ${m.binary} hook cursor --timeout ${N}`, timeout: N }]);
    expect(Object.keys(doc.hooks).sort()).toEqual([...CURSOR_FAIL_CLOSED_EVENTS, 'sessionStart', 'stop'].sort());
    // the commands start under sh -c with an empty environment, as Cursor's shell string would
    expect(m.run(doc.hooks.preToolUse[0].command).stdout).toBe(`hook\ncursor\n--timeout\n${N}\nBUN_OPTIONS=unset\n`);
  });

  it('the Cursor CLI floor: exactly the rules with this machine\'s home, a new file with the required keys', async () => {
    m = testMachine();
    const w = writerFor('cursor', m.env('user'));
    const plan = await w.plan();
    const floor = compileNativeFloor('cursor-cli', { homeDir: m.home });
    expect(plan.floor).toMatchObject({ compiler: 'cursor-cli', rules: floor.rules.length, skipped: [] });
    await w.apply(plan);
    const cli = JSON.parse(m.read(CLI));
    expect(cli).toEqual({ version: 1, editor: { vimMode: false }, permissions: { allow: [], deny: floor.rules.map((r) => r.rule) } });
    expect(cli.permissions.deny.some((r: string) => r.includes(m.home))).toBe(true);
    expect((await w.verify()).ok).toBe(true);
  });

  it('an existing CLI config keeps the user\'s keys and rules; remove restores both files byte for byte', async () => {
    m = testMachine();
    m.write(HOOKS, USERS_HOOKS);
    m.write(CLI, USERS_CLI);
    const w = writerFor('cursor', m.env('user'));
    await w.apply(await w.plan());
    const cli = JSON.parse(m.read(CLI));
    expect(cli.model).toBe('auto');
    expect(cli.editor).toEqual({ vimMode: true });
    expect(cli.permissions.allow).toEqual(['Shell(ls)']);
    expect(cli.permissions.deny[0]).toBe('Shell(curl)');
    expect((await w.plan()).changed).toBe(false);
    const r = await w.remove();
    expect(r.restored.sort()).toEqual([path.join(m.home, '.cursor/cli-config.json'), path.join(m.home, '.cursor/hooks.json')].sort());
    expect(m.read(HOOKS)).toBe(USERS_HOOKS);
    expect(m.read(CLI)).toBe(USERS_CLI);
  });

  it('files that did not exist are deleted on remove; after the CLI rewrote its config only our rules go', async () => {
    m = testMachine();
    const w = writerFor('cursor', m.env('user'));
    await w.apply(await w.plan());
    expect(await w.remove()).toMatchObject({ deleted: [path.join(m.home, '.cursor/hooks.json'), path.join(m.home, '.cursor/cli-config.json'), path.join(m.home, '.cursor/mcp.json')] });
    expect(existsSync(path.join(m.home, '.cursor/hooks.json'))).toBe(false);
    expect(existsSync(path.join(m.home, '.cursor/cli-config.json'))).toBe(false);

    await w.apply(await w.plan());
    // the CLI "performs self-repair for missing fields" and may rewrite its file
    const cli = JSON.parse(m.read(CLI));
    cli.hasChangedDefaultModel = true;
    m.write(CLI, JSON.stringify(cli));
    expect((await w.remove()).edited).toEqual([path.join(m.home, '.cursor/cli-config.json')]);
    expect(JSON.parse(m.read(CLI))).toEqual({ version: 1, editor: { vimMode: false }, permissions: { allow: [], deny: [] }, hasChangedDefaultModel: true });
  });

  it('a hooks file of another version is refused; the XDG and CURSOR_CONFIG_DIR locations are followed', async () => {
    m = testMachine();
    m.write(HOOKS, '{ "version": 2, "hooks": {} }');
    expect(await errCode(writerFor('cursor', m.env('user')).plan())).toBe('unsupported');
    m.write(HOOKS, USERS_HOOKS);
    const xdg = path.join(m.root, 'xdg');
    await writerFor('cursor', m.env('user', { vars: { XDG_CONFIG_HOME: xdg } })).apply(await writerFor('cursor', m.env('user', { vars: { XDG_CONFIG_HOME: xdg } })).plan());
    expect(existsSync(path.join(xdg, 'cursor/cli-config.json'))).toBe(true);
    const dir = path.join(m.root, 'cursor-cfg');
    const w = writerFor('cursor', m.env('user', { os: 'darwin', vars: { CURSOR_CONFIG_DIR: dir, XDG_CONFIG_HOME: xdg } }));
    await w.apply(await w.plan());
    expect(existsSync(path.join(dir, 'cli-config.json'))).toBe(true);
  });

  it('detect: the CLI\'s version from cursor-agent --version, the macOS app bundle, or ~/.cursor', async () => {
    m = testMachine();
    const bin = path.join(m.root, 'bin');
    mkdirSync(bin);
    writeFileSync(path.join(bin, 'cursor-agent'), '#!/bin/sh\n', { mode: 0o755 });
    const d = await writerFor('cursor', m.env('user', { vars: { PATH: bin }, exec: versionExec('2026.10.14-0f9edde') })).detect();
    expect(d).toMatchObject({ installed: true, version: '2026.10.14-0f9edde', failClosedSupported: true, warnings: [], binaries: [{ name: 'cursor-agent', version: '2026.10.14-0f9edde' }] });
    expect((await writerFor('cursor', m.env('user')).detect()).installed).toBe(false);
    mkdirSync(path.join(m.home, 'Applications', 'Cursor.app'), { recursive: true });
    expect(await writerFor('cursor', m.env('user', { os: 'darwin' })).detect()).toMatchObject({ installed: true, apps: [path.join(m.home, 'Applications', 'Cursor.app')] });
  });
});

describe('Cursor, repo install', () => {
  it('.cursor/hooks.json with the per-machine form and .cursor/cli.json without home rules', async () => {
    m = testMachine();
    const w = writerFor('cursor', m.env('repo'));
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual([path.join(m.project, '.cursor/hooks.json'), path.join(m.project, '.cursor/cli.json'), path.join(m.project, '.cursor/mcp.json')]);
    expect(plan.floor!.skipped.length).toBeGreaterThan(0);
    expect(plan.notes.join('\n')).toContain('not written to a committed project file');
    await w.apply(plan);
    const hooks = m.read('.cursor/hooks.json');
    const cli = m.read('.cursor/cli.json');
    for (const text of [hooks, cli, m.read('.cursor/mcp.json')]) { expect(text).not.toContain(m.home); expect(text).not.toContain(m.root); }
    const doc = JSON.parse(hooks);
    expect(doc.hooks.beforeShellExecution).toEqual([{ command: `/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook cursor --timeout ${N}`, timeout: N, failClosed: true }]);
    expect(JSON.parse(cli)).toEqual({ permissions: { deny: compileNativeFloor('cursor-cli').rules.map((r) => r.rule) } });
    expect(existsSync(path.join(m.home, '.cursor'))).toBe(false);
    expect((await w.remove()).deleted.length).toBe(3);
  });
});

// The `governagents mcp` bridge entry (`mcpBridgeInstall`) in ~/.cursor/mcp.json and .cursor/mcp.json.
describe('Cursor, the governagents mcp bridge entry', () => {
  const MCP = '~/.cursor/mcp.json';
  const USERS_MCP = '{\n  "mcpServers": {\n    "linear": { "command": "npx", "args": ["-y", "linear-mcp"], "env": { "LINEAR_API_KEY": "lin_fake_for_tests" } }\n  }\n}\n';

  it('adds the entry with --tool-timeout and no timeout key (Cursor documents none), keeps the user\'s servers, and removes it byte for byte', async () => {
    m = testMachine();
    m.write(MCP, USERS_MCP);
    const w = writerFor('cursor', m.env('user'));
    const plan = await w.plan();
    expect(plan.notes.join('\n')).toContain('--tool-timeout only: the runtime documents no timeout key');
    await w.apply(plan);
    const doc = JSON.parse(m.read(MCP));
    expect(doc.mcpServers.linear).toEqual(JSON.parse(USERS_MCP).mcpServers.linear);
    expect(doc.mcpServers.governagents).toEqual({ type: 'stdio', command: '/usr/bin/env', args: ['-i', m.binary, 'mcp', '--runtime', 'cursor', '--tool-timeout', '30'] });
    expect((await w.plan()).changed).toBe(false);
    expect((await w.verify()).checks.find((c) => c.id === 'mcp')!.ok).toBe(true);
    const r = await w.remove();
    expect(r.restored).toContain(path.join(m.home, '.cursor/mcp.json'));
    expect(m.read(MCP)).toBe(USERS_MCP);
  });

  it('repo mode: .cursor/mcp.json names ${userHome}/.governagents/bin/governagents', async () => {
    m = testMachine();
    const w = writerFor('cursor', m.env('repo'));
    await w.apply(await w.plan());
    expect(JSON.parse(m.read('.cursor/mcp.json'))).toEqual({ mcpServers: { governagents: { type: 'stdio', command: '/usr/bin/env', args: ['-i', '${userHome}/.governagents/bin/governagents', 'mcp', '--runtime', 'cursor', '--tool-timeout', '30'] } } });
    expect(await w.remove()).toMatchObject({ deleted: expect.arrayContaining([path.join(m.project, '.cursor/mcp.json')]) });
  });
});
