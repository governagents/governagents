/**
 * The Copilot CLI writer, the same properties as the writers:
 *
 *   - `~/.copilot/hooks/governagents.json` (Govern Agents' own file) gets exactly
 *     `copilotCli.hookInstall.user`'s entries: `version: 1`, PreToolUse and PostToolUse, `bash`
 *     `/usr/bin/env -i <abs> hook copilot-cli --timeout 600` and `timeoutSec: 600`; no
 *     UserPromptSubmit or SessionStart, which `capabilities.json` does not record for Copilot CLI;
 *   - `~/.copilot/mcp-config.json` gets the bridge entry from `mcpBridgeInstall` (`type: "local"`,
 *     `tools: ["*"]`, `timeout` in milliseconds) beside the user's own servers;
 *   - lock, backup, atomic write, idempotency; `remove` restores byte for byte or deletes, and
 *     otherwise takes out only our entry; `COPILOT_HOME` moves both files.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, connector, renderHookCommand, renderMcpBridgeEntry } from '@governagents/connectors';
import { WRITER_LABELS, writerFor } from '../../src/writers/index';
import { BackupStore, WriterError, testMachine, versionExec, withFileLock, type TestMachine } from './helpers';

let m: TestMachine;
afterEach(() => m?.cleanup());

const HOOKS = '~/.copilot/hooks/governagents.json';
const MCP_FILE = '~/.copilot/mcp-config.json';
const SPEC = connector('copilot-cli')!.hookInstall!.user!;
const MCP = connector('copilot-cli')!.mcpBridgeInstall!.user!;
const USERS_MCP = `{
    "mcpServers": {
        "github": { "type": "http", "url": "https://api.githubcopilot.com/mcp/", "tools": ["*"] }
    }
}
`;

const errCode = async (p: Promise<unknown>) => { try { await p; return 'no error'; } catch (e) { return e instanceof WriterError ? e.code : `other: ${(e as Error).message}`; } };
const abs = (rel: string) => path.join(m.home, rel.replace(/^~\//, ''));

describe('Copilot CLI, user install', () => {
  it('writes the hookInstall entries into its own file and the bridge entry beside the user\'s servers', async () => {
    m = testMachine();
    m.write(MCP_FILE, USERS_MCP);
    const w = writerFor('copilot-cli', m.env('user'));
    const plan = await w.plan();
    expect(plan.files.map((f) => [f.id, f.roles])).toEqual([['copilot-cli.hooks.user', ['hooks']], ['copilot-cli.mcp.user', ['mcp']]]);
    expect(plan.floor).toBeNull();
    expect(plan.userSteps).toBeUndefined();
    await w.apply(plan);
    const command = `/usr/bin/env -i ${m.binary} hook copilot-cli --timeout 600`;
    expect(JSON.parse(m.read(HOOKS))).toEqual({
      version: 1,
      hooks: Object.fromEntries(SPEC.events.map((e) => [e.event, [{ type: 'command', bash: renderHookCommand(SPEC.command, e.timeoutSeconds, m.binary), timeoutSec: e.timeoutSeconds }]])),
    });
    expect(Object.keys(JSON.parse(m.read(HOOKS)).hooks)).toEqual(['PreToolUse', 'PostToolUse']);
    expect(JSON.parse(m.read(HOOKS)).hooks.PreToolUse).toEqual([{ type: 'command', bash: command, timeoutSec: 600 }]);
    // UserPromptSubmit and SessionStart only once the capabilities record has Copilot CLI payloads for them
    const recorded = Object.values(CAPABILITIES.runtimes['copilot-cli']!.versions).flatMap((v) => Object.keys(v.payloads ?? {}));
    for (const event of ['UserPromptSubmit', 'SessionStart', 'userPromptSubmitted', 'sessionStart']) if (!recorded.includes(event)) expect(SPEC.events.map((e) => e.event)).not.toContain(event);

    const servers = JSON.parse(m.read(MCP_FILE)).mcpServers;
    expect(servers.github).toEqual({ type: 'http', url: 'https://api.githubcopilot.com/mcp/', tools: ['*'] });
    expect(servers.governagents).toEqual(renderMcpBridgeEntry(MCP, m.binary).entry);
    expect(servers.governagents).toEqual({ type: 'local', command: '/usr/bin/env', args: ['-i', m.binary, 'mcp', '--runtime', 'copilot-cli', '--tool-timeout', '600'], tools: ['*'], timeout: 600_000 });
    // the file keeps its four-space indentation
    expect(m.read(MCP_FILE)).toContain('\n    "mcpServers"');
  });

  it('is idempotent, and remove restores the MCP file byte for byte and deletes the hook file', async () => {
    m = testMachine();
    m.write(MCP_FILE, USERS_MCP);
    const w = writerFor('copilot-cli', m.env('user'));
    await w.apply(await w.plan());
    const again = await w.plan();
    expect(again.changed).toBe(false);
    expect(await w.apply(again)).toMatchObject({ written: [], backups: [] });
    expect(await w.remove()).toMatchObject({ restored: [abs(MCP_FILE)], deleted: [abs(HOOKS)], edited: [], skipped: [] });
    expect(m.read(MCP_FILE)).toBe(USERS_MCP);
    expect(existsSync(abs(HOOKS))).toBe(false);
    expect(new BackupStore(path.join(m.home, '.governagents/backups/copilot-cli')).load().entries).toEqual({});
  });

  it('remove after edits takes out only ours; another hook file in ~/.copilot/hooks is never touched', async () => {
    m = testMachine();
    m.write(MCP_FILE, USERS_MCP);
    m.write('~/.copilot/hooks/lint.json', '{"version":1,"hooks":{"preToolUse":[{"type":"command","bash":"./lint.sh"}]}}\n');
    const w = writerFor('copilot-cli', m.env('user'));
    await w.apply(await w.plan());
    const servers = JSON.parse(m.read(MCP_FILE));
    servers.mcpServers.local = { type: 'local', command: 'node', args: ['x.js'], tools: ['*'] };
    m.write(MCP_FILE, JSON.stringify(servers, null, 2));
    const hooks = JSON.parse(m.read(HOOKS));
    hooks.hooks.PostToolUse.push({ type: 'command', bash: './after.sh' });
    m.write(HOOKS, JSON.stringify(hooks));
    expect(await w.remove()).toMatchObject({ edited: [abs(HOOKS), abs(MCP_FILE)], restored: [], deleted: [] });
    expect(JSON.parse(m.read(HOOKS))).toEqual({ version: 1, hooks: { PostToolUse: [{ type: 'command', bash: './after.sh' }] } });
    expect(Object.keys(JSON.parse(m.read(MCP_FILE)).mcpServers)).toEqual(['github', 'local']);
    expect(m.read('~/.copilot/hooks/lint.json')).toBe('{"version":1,"hooks":{"preToolUse":[{"type":"command","bash":"./lint.sh"}]}}\n');
  });

  it('replaces a hand-written entry of ours, and then never restores it', async () => {
    m = testMachine();
    const handWritten = `${m.binary} hook copilot-cli --timeout 30`;
    m.write(HOOKS, JSON.stringify({ version: 1, hooks: { PreToolUse: [{ type: 'command', bash: handWritten }] } }));
    const w = writerFor('copilot-cli', m.env('user'));
    const plan = await w.plan();
    expect(plan.files[0]!.replaced).toEqual([handWritten]);
    await w.apply(plan);
    expect(m.read(HOOKS)).not.toContain(handWritten);
    expect((await w.remove()).edited).toEqual([abs(HOOKS)]);
    expect(m.read(HOOKS)).not.toContain('governagents hook');
  });

  it('COPILOT_HOME moves both files', async () => {
    m = testMachine();
    const home = path.join(m.root, 'copilot-home');
    const w = writerFor('copilot-cli', m.env('user', { vars: { COPILOT_HOME: home } }));
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual([path.join(home, 'hooks/governagents.json'), path.join(home, 'mcp-config.json')]);
    await w.apply(plan);
    expect(existsSync(abs(HOOKS))).toBe(false);
  });

  it('the lock and the atomic write: a held lock refuses; a crash before the rename leaves the MCP file as it was', async () => {
    m = testMachine();
    m.write(MCP_FILE, USERS_MCP);
    let release!: () => void;
    const held = withFileLock(path.join(m.home, '.governagents/locks'), 'copilot-cli', () => new Promise<void>((r) => { release = r; }));
    await Bun.sleep(10);
    const locked = writerFor('copilot-cli', m.env('user', { lock: { waitMs: 60, pollMs: 10 } }));
    expect(await errCode(locked.apply(await locked.plan()))).toBe('locked');
    release();
    await held;
    const crash = writerFor('copilot-cli', m.env('user', { beforeRename: (file) => { if (file.endsWith('mcp-config.json')) throw new Error('power cut'); } }));
    await expect(crash.apply(await crash.plan())).rejects.toThrow('power cut');
    expect(m.read(MCP_FILE)).toBe(USERS_MCP);
  });

  it('the hook commands start the binary with an empty environment under sh -c', async () => {
    m = testMachine({ homeName: 'Jane Doe' });
    const w = writerFor('copilot-cli', m.env('user'));
    await w.apply(await w.plan());
    for (const list of Object.values(JSON.parse(m.read(HOOKS)).hooks) as Array<Array<{ bash: string }>>) {
      expect(m.run(list[0]!.bash).stdout).toBe('hook\ncopilot-cli\n--timeout\n600\nBUN_OPTIONS=unset\n');
    }
  });
});

describe('Copilot CLI, detect and verify', () => {
  it('detect reads copilot --version, COPILOT_HOME counts as installed, and no fail-closed claim', async () => {
    m = testMachine();
    const bin = path.join(m.root, 'bin');
    mkdirSync(bin);
    writeFileSync(path.join(bin, 'copilot'), '#!/bin/sh\n', { mode: 0o755 });
    const d = await writerFor('copilot-cli', m.env('user', { vars: { PATH: bin }, exec: versionExec('1.0.97') })).detect();
    expect(d).toMatchObject({ runtime: 'copilot-cli', installed: true, version: '1.0.97', failClosedSupported: null, warnings: [] });
    expect((await writerFor('copilot-cli', m.env('user')).detect()).installed).toBe(false);
    const home = path.join(m.root, 'copilot-home');
    mkdirSync(home);
    expect((await writerFor('copilot-cli', m.env('user', { vars: { COPILOT_HOME: home } })).detect()).installed).toBe(true);
    expect(WRITER_LABELS['copilot-cli']).toBe('Copilot CLI');
  });

  it('verify: present after apply; a missing binary and a dropped entry fail; no repo install', async () => {
    m = testMachine();
    const w = writerFor('copilot-cli', m.env('user'));
    await w.apply(await w.plan());
    const ok = await w.verify();
    expect(ok.checks.map((c) => [c.id, c.ok])).toEqual([['binary', true], ['hook:PreToolUse', true], ['hook:PostToolUse', true], ['mcp', true]]);
    const doc = JSON.parse(m.read(HOOKS));
    delete doc.hooks.PostToolUse;
    m.write(HOOKS, JSON.stringify(doc));
    const bad = await writerFor('copilot-cli', m.env('user', { binary: path.join(m.root, 'gone') })).verify();
    expect(bad.checks.filter((c) => !c.ok).map((c) => c.id)).toEqual(['binary', 'hook:PreToolUse', 'hook:PostToolUse', 'mcp']);
    expect(await errCode(writerFor('copilot-cli', m.env('repo')).plan())).toBe('unsupported');
  });
});
