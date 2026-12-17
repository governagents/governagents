/**
 * The `governagents mcp` bridge's install data:
 * built from `capabilities.json`'s `mcp` entry for the five bridge runtimes,
 * the entry each mode renders (`/usr/bin/env -i <binary> mcp --runtime <r>
 * --tool-timeout <s>` and the runtime's own timeout key), the ownership rule
 * (our binary followed by ` mcp `, and nothing else), and the default tool
 * timeout the bridge assumes when the installer passed none.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CAPABILITIES,
  HOOK_ENV_PREFIX,
  MCP_BRIDGE_ASSUMED_TIMEOUT_SECONDS,
  MCP_BRIDGE_DEFAULT_CAP_SECONDS,
  MCP_BRIDGE_INSTALL,
  MCP_BRIDGE_RUNTIMES,
  MCP_BRIDGE_SERVER_NAMES,
  connector,
  isMcpBridgeRuntime,
  isOwnedMcpBridgeEntry,
  mcpBridgeInstallFor,
  mcpBridgeInstallProblems,
  mcpBridgeWords,
  mcpCommandLine,
  mcpEntryWords,
  mcpToolTimeoutDefault,
  renderMcpBridgeEntry,
  type CapabilitiesFile,
  type McpBridgeInstallModeSpec,
} from '../src/index';
import * as hooks from '../src/hooks/index';

const BIN = '/opt/swayantra/bin/swayantra';
const raw = JSON.parse(readFileSync(join(import.meta.dir, '..', 'src', 'capabilities.json'), 'utf8')) as CapabilitiesFile;
const clone = (): any => JSON.parse(JSON.stringify(raw));
const mode = (r: (typeof MCP_BRIDGE_RUNTIMES)[number], m: 'user' | 'repo') => MCP_BRIDGE_INSTALL[r][m]!;

describe('MCP_BRIDGE_INSTALL', () => {
  it('covers the five bridge runtimes in the recorded modes, and every mode is sound', () => {
    expect([...MCP_BRIDGE_RUNTIMES]).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode']);
    const modes = Object.fromEntries(MCP_BRIDGE_RUNTIMES.map((r) => [r, Object.keys(MCP_BRIDGE_INSTALL[r])]));
    expect(modes).toEqual({ 'claude-code': ['user', 'repo'], cursor: ['user', 'repo'], codex: ['user'], 'copilot-cli': ['user', 'repo'], 'copilot-vscode': ['repo'] });
    for (const r of MCP_BRIDGE_RUNTIMES) expect({ r, problems: mcpBridgeInstallProblems(MCP_BRIDGE_INSTALL[r]) }).toEqual({ r, problems: [] });
    // every bridge runtime's definition carries its own data; the cloud agent has none
    for (const r of MCP_BRIDGE_RUNTIMES) expect({ r, same: connector(r)!.mcpBridgeInstall === MCP_BRIDGE_INSTALL[r] }).toEqual({ r, same: true });
    expect(connector('copilot-cloud-agent')!.mcpBridgeInstall).toBeUndefined();
    // the hook-safe entry exports the runtimes and the default, never the install data
    expect(hooks.MCP_BRIDGE_RUNTIMES).toBe(MCP_BRIDGE_RUNTIMES);
    expect((hooks as Record<string, unknown>).MCP_BRIDGE_INSTALL).toBeUndefined();
  });

  it('takes the file, the servers map and the timeout key from capabilities.json', () => {
    expect(mode('claude-code', 'user')).toMatchObject({ file: { id: 'claude-code.mcp.user', scope: 'home', path: '.claude.json', format: 'json' }, serversKey: 'mcpServers', entryType: 'stdio', toolTimeout: { key: 'timeout', unit: 'milliseconds' }, toolTimeoutSeconds: 600, backup: 'hash-only', binary: { kind: 'absolute' } });
    expect(mode('claude-code', 'repo')).toMatchObject({ file: { id: 'claude-code.mcp.project', scope: 'project', path: '.mcp.json' }, binary: { kind: 'per-machine', spelling: '${HOME}/.governagents/bin/governagents', confirmed: true } });
    expect(mode('claude-code', 'repo').backup).toBeUndefined();
    // Cursor documents no timeout key: the entry carries none and the bridge assumes 30 s
    expect(mode('cursor', 'user')).toMatchObject({ file: { id: 'cursor.mcp.user', path: '.cursor/mcp.json' }, serversKey: 'mcpServers', toolTimeout: null, toolTimeoutSeconds: MCP_BRIDGE_ASSUMED_TIMEOUT_SECONDS });
    expect(mode('cursor', 'repo').binary).toMatchObject({ kind: 'per-machine', spelling: '${userHome}/.governagents/bin/governagents', confirmed: true });
    expect(mode('codex', 'user')).toMatchObject({ file: { id: 'codex.config.user', path: '.codex/config.toml', format: 'toml' }, serversKey: 'mcp_servers', toolTimeout: { key: 'tool_timeout_sec', unit: 'seconds' }, toolTimeoutSeconds: 600 });
    expect(mode('codex', 'user').entryType).toBeUndefined();
    expect(mode('copilot-cli', 'user')).toMatchObject({ file: { path: '.copilot/mcp-config.json' }, entryType: 'local', fields: { tools: ['*'] }, toolTimeout: { key: 'timeout', unit: 'milliseconds' } });
    expect(mode('copilot-cli', 'repo')).toMatchObject({ file: { path: '.github/mcp.json' }, binary: { kind: 'per-machine', confirmed: false } });
    expect(mode('copilot-vscode', 'repo')).toMatchObject({ file: { path: '.vscode/mcp.json' }, serversKey: 'servers', toolTimeout: null, binary: { confirmed: false } });
    for (const r of MCP_BRIDGE_RUNTIMES) for (const m of Object.values(MCP_BRIDGE_INSTALL[r])) {
      expect(m!.serverNames).toEqual(MCP_BRIDGE_SERVER_NAMES);
      expect(m!.prefix).toEqual(HOOK_ENV_PREFIX);
      expect(m!.sources.every((s) => /read 2026-10-16/.test(s))).toBe(true);
    }
  });

  it('refuses a bridge runtime the record has no mcp entry for', () => {
    const r = clone();
    delete r.runtimes.cursor.mcp;
    expect(() => mcpBridgeInstallFor('cursor', r)).toThrow('no mcp entry for cursor');
    const s = clone();
    s.runtimes.codex.mcp.configFiles.user.path = '.codex/config.toml';
    expect(() => mcpBridgeInstallFor('codex', s)).toThrow('must start with ~/');
  });
});

describe('the rendered entry', () => {
  it('runs the bridge under env -i with --runtime and --tool-timeout, and sets the runtime\'s own key to the same time', () => {
    expect(renderMcpBridgeEntry(mode('claude-code', 'user'), BIN)).toEqual({
      entry: { type: 'stdio', command: '/usr/bin/env', args: ['-i', BIN, 'mcp', '--runtime', 'claude-code', '--tool-timeout', '600'], timeout: 600_000 },
      words: ['/usr/bin/env', '-i', BIN, 'mcp', '--runtime', 'claude-code', '--tool-timeout', '600'],
      commandLine: `/usr/bin/env -i ${BIN} mcp --runtime claude-code --tool-timeout 600`,
    });
    expect(renderMcpBridgeEntry(mode('cursor', 'user'), BIN).entry).toEqual({ type: 'stdio', command: '/usr/bin/env', args: ['-i', BIN, 'mcp', '--runtime', 'cursor', '--tool-timeout', '30'] });
    expect(renderMcpBridgeEntry(mode('codex', 'user'), BIN).entry).toEqual({ command: '/usr/bin/env', args: ['-i', BIN, 'mcp', '--runtime', 'codex', '--tool-timeout', '600'], tool_timeout_sec: 600 });
    expect(renderMcpBridgeEntry(mode('copilot-cli', 'user'), BIN).entry).toEqual({ type: 'local', command: '/usr/bin/env', args: ['-i', BIN, 'mcp', '--runtime', 'copilot-cli', '--tool-timeout', '600'], tools: ['*'], timeout: 600_000 });
    // repo mode: the per-machine spelling, never a path passed in
    expect(renderMcpBridgeEntry(mode('claude-code', 'repo'), BIN).entry.args).toEqual(['-i', '${HOME}/.governagents/bin/governagents', 'mcp', '--runtime', 'claude-code', '--tool-timeout', '600']);
    expect(renderMcpBridgeEntry(mode('cursor', 'repo')).commandLine).toBe("/usr/bin/env -i '${userHome}/.governagents/bin/governagents' mcp --runtime cursor --tool-timeout 30");
  });

  it('refuses a binary or a timeout it cannot write', () => {
    const m = mode('claude-code', 'user');
    expect(() => renderMcpBridgeEntry(m)).toThrow('needs the binary path');
    expect(() => renderMcpBridgeEntry(m, 'swayantra')).toThrow('absolute path');
    expect(() => renderMcpBridgeEntry(m, '/a\nb')).toThrow('control character');
    expect(() => mcpBridgeWords({ ...m, toolTimeoutSeconds: 0 }, BIN)).toThrow('from 1 to 86400');
    expect(() => mcpBridgeWords({ ...m, toolTimeoutSeconds: 1.5 }, BIN)).toThrow('whole number');
    const bad = { ...mode('cursor', 'repo'), binary: { kind: 'per-machine' as const, spelling: '$HOME/x', confirmed: false, note: '' } };
    expect(() => renderMcpBridgeEntry(bad)).toThrow('${HOME}/… or ${userHome}/…');
  });
});

describe('ownership', () => {
  const m = mode('claude-code', 'user');
  const ours = renderMcpBridgeEntry(m, BIN).entry;

  it('owns our entry, a hand-made registration of this binary and a recorded older one; nothing else', () => {
    expect(isOwnedMcpBridgeEntry(ours, m, BIN)).toBe(true);
    // a registration made by hand (`claude mcp add swayantra -- <binary> mcp --runtime claude-code`)
    expect(isOwnedMcpBridgeEntry({ command: BIN, args: ['mcp', '--runtime', 'claude-code'] }, m, BIN)).toBe(true);
    expect(isOwnedMcpBridgeEntry({ type: 'stdio', command: BIN, args: ['mcp'] }, m, BIN)).toBe(true);
    // an older binary path, known from the backup index
    const old = { command: '/usr/bin/env', args: ['-i', '/old/swayantra', 'mcp', '--runtime', 'claude-code', '--tool-timeout', '600'] };
    expect(isOwnedMcpBridgeEntry(old, m, BIN)).toBe(false);
    expect(isOwnedMcpBridgeEntry(old, m, BIN, new Set([mcpCommandLine(mcpEntryWords(old)!)]))).toBe(true);
    // not ours: another binary, the hook, an http server, the bare name, a malformed entry, a user's own server
    for (const other of [
      { command: '/usr/bin/env', args: ['-i', '/elsewhere/swayantra', 'mcp'] },
      { command: BIN, args: ['hook', 'claude-code'] },
      { command: BIN, args: ['mcpx'] },
      { type: 'http', url: 'https://app.example.com/t/acme/mcp', headers: { Authorization: 'Bearer ${TOKEN}' } },
      { command: 'swayantra', args: ['mcp'] },
      { command: BIN, args: 'mcp' },
      { command: BIN, args: ['mcp', 1] },
      { command: '' },
      'swayantra',
      null,
      [BIN, 'mcp'],
      { command: 'npx', args: ['-y', '@playwright/mcp'] },
    ]) expect({ other, owned: isOwnedMcpBridgeEntry(other, m, BIN) }).toEqual({ other, owned: false });
    // without a binary (a source run) only the recorded command lines are ours
    expect(isOwnedMcpBridgeEntry(ours, m)).toBe(false);
    // repo mode: the per-machine spelling
    const repo = mode('claude-code', 'repo');
    expect(isOwnedMcpBridgeEntry(renderMcpBridgeEntry(repo).entry, repo)).toBe(true);
    expect(isOwnedMcpBridgeEntry(ours, repo)).toBe(false);
  });

  it('mcpEntryWords reads command and args, and nothing that is not a command entry', () => {
    expect(mcpEntryWords({ command: 'x' })).toEqual(['x']);
    expect(mcpEntryWords({ command: 'x', args: ['a', 'b'] })).toEqual(['x', 'a', 'b']);
    expect(mcpEntryWords({ url: 'https://x' })).toBeNull();
  });
});

describe('mcpBridgeInstallProblems', () => {
  it('names every problem in a broken mode', () => {
    const m = mode('claude-code', 'user');
    const broken: McpBridgeInstallModeSpec = {
      ...m,
      file: { ...m.file, scope: 'project', path: '/abs.json' },
      serversKey: 'a b',
      serverNames: [],
      prefix: ['/usr/bin/env'],
      binary: { kind: 'per-machine', spelling: '/x', confirmed: false, note: '' },
      runtime: 'copilot-cloud-agent',
      toolTimeoutSeconds: 0,
      fields: { command: 'x', timeout: '1' } as never,
      sources: [],
    };
    const problems = mcpBridgeInstallProblems({ user: broken }).join('\n');
    for (const want of ['a user install writes home files, not project', 'file.path must be relative to the home root', 'serversKey is not a key', 'serverNames must be plain names', 'prefix must be /usr/bin/env -i', 'names the binary by its absolute path', 'is not ${HOME}', 'runtime is not a bridge runtime', 'toolTimeoutSeconds 0 is outside', 'fields.command would shadow', 'fields.timeout would shadow', 'sources: name the documentation']) expect(problems).toContain(want);
    expect(mcpBridgeInstallProblems({ repo: { ...mode('cursor', 'repo'), binary: { kind: 'absolute' } } }).join('\n')).toContain('names the binary in the per-machine form');
    expect(isMcpBridgeRuntime('cursor')).toBe(true);
    expect(isMcpBridgeRuntime('copilot-cloud-agent')).toBe(false);
  });
});

describe('mcpToolTimeoutDefault', () => {
  it('uses the observed default, else the documented one, else 30 s, and never more than 600 s', () => {
    expect(mcpToolTimeoutDefault('codex')).toEqual({ seconds: 60, basis: 'documented', capped: false });
    expect(mcpToolTimeoutDefault('copilot-cli')).toEqual({ seconds: 30, basis: 'documented', capped: false });
    // Claude Code documents about 28 hours: capped at the hook's approval wait
    expect(mcpToolTimeoutDefault('claude-code')).toEqual({ seconds: MCP_BRIDGE_DEFAULT_CAP_SECONDS, basis: 'documented', capped: true });
    expect(mcpToolTimeoutDefault('cursor')).toEqual({ seconds: MCP_BRIDGE_ASSUMED_TIMEOUT_SECONDS, basis: 'assumed', capped: false });
    expect(mcpToolTimeoutDefault('copilot-vscode')).toEqual({ seconds: 30, basis: 'assumed', capped: false });
    const r = clone();
    r.runtimes.cursor.mcp.toolTimeout.defaultSeconds = { value: 45.5, os: 'linux', date: '2026-11-01', measuredBy: '3.1e' };
    expect(mcpToolTimeoutDefault('cursor', r)).toEqual({ seconds: 45, basis: 'observed', capped: false });
    delete r.runtimes.cursor.mcp;
    expect(mcpToolTimeoutDefault('cursor', r)).toEqual({ seconds: 30, basis: 'assumed', capped: false });
    expect(CAPABILITIES.runtimes['claude-code']!.mcp).toBeDefined();
  });
});
