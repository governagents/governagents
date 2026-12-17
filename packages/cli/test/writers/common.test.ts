/**
 * What every writer does: the lock, the backup
 * index, the atomic write, the merge that touches only our entries, and
 * idempotency. Plus the per-OS path tables every writer reads, and the
 * command form against the hook's own `hookCommand`.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { CLAUDE_CODE_HOOK_INSTALL, CONNECTORS, CURSOR_HOOK_INSTALL, HOOK_ENV_PREFIX, ownedCommandPrefixes, renderHookCommand, type HookInstallModeSpec } from '@governagents/connectors';
import { HOOK_COMMAND_PREFIX, hookCommand } from '../../src/hook/main';
import { PLATFORM_TABLES, configFileCandidates, platformFor, resolveConfigFile, resolveInstallFile, type PathContext } from '../../src/platform/index';
import {
  BackupStore,
  WriterError,
  atomicWriteFile,
  desiredEntries,
  isOwnedHookCommandFor,
  jsonEqual,
  jsonIndent,
  mergeDenyRules,
  mergeHookEntries,
  parseVersion,
  removeDenyRules,
  removeHookEntries,
  serializeJson,
  unifiedDiff,
  withFileLock,
  type JsonObject,
} from './helpers';

const dirs: string[] = [];
const fresh = (prefix = 'sy-writers-') => { const d = realpathSync(mkdtempSync(path.join(tmpdir(), prefix))); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

const errCode = async (p: Promise<unknown> | (() => unknown)): Promise<string> => {
  try { await (typeof p === 'function' ? p() : p); } catch (e) { return e instanceof WriterError ? e.code : `other: ${(e as Error).message}`; }
  return 'no error';
};

describe('the file lock', () => {
  it('a second holder waits, then fails with locked; once released it is free again', async () => {
    const dir = fresh();
    let release!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    const first = withFileLock(dir, 'claude-code', () => held);
    await Bun.sleep(10);
    expect(existsSync(path.join(dir, 'claude-code.lock'))).toBe(true);
    expect(await errCode(withFileLock(dir, 'claude-code', () => 'second', { waitMs: 120, pollMs: 10 }))).toBe('locked');
    // another runtime's lock is independent
    expect(await withFileLock(dir, 'cursor', () => 'cursor')).toBe('cursor');
    release();
    await first;
    expect(existsSync(path.join(dir, 'claude-code.lock'))).toBe(false);
    expect(await withFileLock(dir, 'claude-code', () => 'third')).toBe('third');
  });

  it('a waiter gets the lock when the holder finishes inside its wait', async () => {
    const dir = fresh();
    const order: string[] = [];
    const a = withFileLock(dir, 'x', async () => { order.push('a-in'); await Bun.sleep(60); order.push('a-out'); });
    await Bun.sleep(5);
    const b = withFileLock(dir, 'x', () => { order.push('b'); }, { waitMs: 2_000, pollMs: 10 });
    await Promise.all([a, b]);
    expect(order).toEqual(['a-in', 'a-out', 'b']);
  });

  it('a stale lock (a crashed run) is taken over; a fresh one is not', async () => {
    const dir = fresh();
    const lock = path.join(dir, 'cursor.lock');
    writeFileSync(lock, '99999 dead 2026-01-01T00:00:00Z\n');
    const old = (Date.now() - 120_000) / 1000;
    utimesSync(lock, old, old);
    expect(await withFileLock(dir, 'cursor', () => 'took over', { staleMs: 60_000 })).toBe('took over');
    writeFileSync(lock, '99999 alive\n');
    expect(await errCode(withFileLock(dir, 'cursor', () => 'no', { staleMs: 60_000, waitMs: 50, pollMs: 10 }))).toBe('locked');
  });

  it('the lock is released when fn throws, and a lock someone else took over is left alone', async () => {
    const dir = fresh();
    await expect(withFileLock(dir, 'x', () => { throw new Error('boom'); })).rejects.toThrow('boom');
    expect(existsSync(path.join(dir, 'x.lock'))).toBe(false);
    await withFileLock(dir, 'x', () => { writeFileSync(path.join(dir, 'x.lock'), 'someone else\n'); });
    expect(readFileSync(path.join(dir, 'x.lock'), 'utf8')).toBe('someone else\n');
  });
});

describe('the atomic write', () => {
  it('a crash between the temp write and the rename leaves the original intact and no temp file', () => {
    const dir = fresh();
    const file = path.join(dir, 'settings.json');
    writeFileSync(file, '{"mine":true}\n', { mode: 0o640 });
    let tmpSeen = '';
    expect(() => atomicWriteFile(file, '{"new":1}\n', { beforeRename: (_f, tmp) => { tmpSeen = tmp; expect(readFileSync(tmp, 'utf8')).toBe('{"new":1}\n'); throw new Error('simulated crash'); } })).toThrow('simulated crash');
    expect(readFileSync(file, 'utf8')).toBe('{"mine":true}\n');
    expect(path.dirname(tmpSeen)).toBe(dir);
    expect(readdirSync(dir)).toEqual(['settings.json']);
  });

  it('keeps the original mode, creates missing directories, and writes the bytes exactly', () => {
    const dir = fresh();
    const file = path.join(dir, 'a', 'b', 'hooks.json');
    atomicWriteFile(file, 'x');
    expect(readFileSync(file, 'utf8')).toBe('x');
    expect(statSync(file).mode & 0o777).toBe(0o644);
    const kept = path.join(dir, 'kept.json');
    writeFileSync(kept, 'old', { mode: 0o600 });
    atomicWriteFile(kept, 'new');
    expect(statSync(kept).mode & 0o777).toBe(0o600);
    expect(readFileSync(kept, 'utf8')).toBe('new');
  });
});

describe('the backup index', () => {
  it('copies go to <timestamp>-<file> (a suffix on a clash), 0600 in a 0700 directory; the index round-trips', () => {
    const dir = path.join(fresh(), 'backups', 'claude-code');
    const store = new BackupStore(dir);
    expect(store.load()).toEqual({ version: 1, entries: {} });
    const at = new Date('2026-10-16T10:15:00.123Z');
    const a = store.saveCopy('/home/dev/.claude/settings.json', Buffer.from('one'), at);
    const b = store.saveCopy('/work/app/.claude/settings.json', Buffer.from('two'), at);
    expect(a).toBe('20261016T101500123Z-settings.json');
    expect(b).toBe('20261016T101500123Z-settings.json.1');
    expect(store.readCopy(a).toString()).toBe('one');
    expect(statSync(path.join(dir, a)).mode & 0o777).toBe(0o600);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    const index = { version: 1 as const, entries: { '/f': { path: '/f', runtime: 'claude-code', mode: 'user' as const, original: { sha256: 'absent', backup: null, fileMode: null, clean: true, at: at.toISOString() }, applied: { sha256: 'abc', at: at.toISOString() }, owned: { commands: ['c'], denyRules: [], floorVersion: null } } } };
    store.save(index);
    expect(store.load()).toEqual(index);
    expect(statSync(store.indexPath).mode & 0o777).toBe(0o600);
    expect(() => store.readCopy('../index.json')).toThrow('bad backup name');
  });
});

describe('the merge: only our entries', () => {
  const cc = CLAUDE_CODE_HOOK_INSTALL.user!;
  const cur = CURSOR_HOOK_INSTALL.user!;
  const BIN = '/opt/sy/bin/swayantra';
  const ownedBy = (spec: HookInstallModeSpec, known: string[] = []) => isOwnedHookCommandFor(spec, BIN, known);
  const userDoc = (): JsonObject => ({
    model: 'opus',
    env: { FOO: 'bar' },
    hooks: {
      PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: './lint.sh', timeout: 5 }] }],
      Stop: [{ hooks: [{ type: 'command', command: 'say done' }] }],
    },
    permissions: { allow: ['Bash(npm test)'], deny: ['Bash(curl *)'] },
  });

  it('adds one group per event, keeps the user\'s groups, events and keys, and a second merge changes nothing', () => {
    const desired = desiredEntries(cc, BIN);
    const once = mergeHookEntries(userDoc(), cc.shape, desired, ownedBy(cc)).doc;
    expect(once.model).toBe('opus');
    expect(once.env).toEqual({ FOO: 'bar' });
    const hooks = once.hooks as Record<string, JsonObject[]>;
    expect(hooks.Stop).toEqual([{ hooks: [{ type: 'command', command: 'say done' }] }]);
    expect(hooks.PreToolUse![0]).toEqual({ matcher: 'Bash', hooks: [{ type: 'command', command: './lint.sh', timeout: 5 }] });
    expect(hooks.PreToolUse![1]).toEqual({ matcher: '', hooks: [{ type: 'command', command: `/usr/bin/env -i ${BIN} hook claude-code --timeout 600`, timeout: 600, onFailure: 'block' }] });
    expect(hooks.UserPromptSubmit).toEqual([{ hooks: [{ type: 'command', command: `/usr/bin/env -i ${BIN} hook claude-code --timeout 30`, timeout: 30, onFailure: 'block' }] }]);
    const twice = mergeHookEntries(once, cc.shape, desired, ownedBy(cc));
    expect(jsonEqual(twice.doc, once)).toBe(true);
    expect(twice.replaced).toEqual([]);
    expect(serializeJson(twice.doc, serializeJson(once, null))).toBe(serializeJson(once, null));
  });

  it('replaces ours in place (another timeout, the hand-written form, a recorded old path), drops copies and events we no longer write', () => {
    const doc: JsonObject = {
      hooks: {
        PreToolUse: [
          { matcher: '', hooks: [{ type: 'command', command: `${BIN} hook claude-code --timeout 5` }] },
          { matcher: 'Edit', hooks: [{ type: 'command', command: './fmt.sh' }, { type: 'command', command: `/usr/bin/env -i ${BIN} hook claude-code --timeout 9` }] },
        ],
        Notification: [{ hooks: [{ type: 'command', command: '/old/cellar/swayantra hook claude-code --timeout 600' }] }],
      },
    };
    const r = mergeHookEntries(doc, cc.shape, desiredEntries(cc, BIN), ownedBy(cc, ['/old/cellar/swayantra hook claude-code --timeout 600']));
    const hooks = r.doc.hooks as Record<string, JsonObject[]>;
    expect(hooks.PreToolUse).toEqual([
      { matcher: '', hooks: [{ type: 'command', command: `/usr/bin/env -i ${BIN} hook claude-code --timeout 600`, timeout: 600, onFailure: 'block' }] },
      { matcher: 'Edit', hooks: [{ type: 'command', command: './fmt.sh' }] },
    ]);
    expect('Notification' in hooks).toBe(false);
    expect(r.replaced.sort()).toEqual([`${BIN} hook claude-code --timeout 5`, `/usr/bin/env -i ${BIN} hook claude-code --timeout 9`, '/old/cellar/swayantra hook claude-code --timeout 600'].sort());
  });

  it('never touches another binary\'s or another tool\'s entries', () => {
    const doc: JsonObject = { hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: '/usr/bin/env -i /elsewhere/swayantra hook claude-code --timeout 600' }] }] } };
    const r = removeHookEntries(doc, cc.shape, ownedBy(cc));
    expect(r.removed).toEqual([]);
    expect(r.doc).toEqual(doc);
  });

  it('flat files (Cursor): version first in a new file, one entry per event in place, removal leaves the user\'s', () => {
    const desired = desiredEntries(cur, BIN);
    const fromNothing = mergeHookEntries({}, cur.shape, desired, ownedBy(cur)).doc;
    expect(Object.keys(fromNothing)).toEqual(['version', 'hooks']);
    expect(fromNothing.version).toBe(1);
    const doc: JsonObject = { version: 1, hooks: { beforeShellExecution: [{ command: './audit.sh' }, { command: `${BIN} hook cursor --timeout 5` }] } };
    const merged = mergeHookEntries(doc, cur.shape, desired, ownedBy(cur)).doc;
    const list = (merged.hooks as Record<string, JsonObject[]>).beforeShellExecution!;
    expect(list).toEqual([{ command: './audit.sh' }, { command: `/usr/bin/env -i ${BIN} hook cursor --timeout 600`, timeout: 600, failClosed: true }]);
    const removed = removeHookEntries(merged, cur.shape, ownedBy(cur)).doc;
    expect(removed).toEqual({ version: 1, hooks: { beforeShellExecution: [{ command: './audit.sh' }] } });
    expect(() => mergeHookEntries({ version: 2, hooks: {} }, cur.shape, desired, ownedBy(cur))).toThrow('version 1 only');
    expect(() => mergeHookEntries({ version: 1, hooks: [] as unknown as JsonObject }, cur.shape, desired, ownedBy(cur))).toThrow('not an object');
    expect(() => mergeHookEntries({ version: 1, hooks: { preToolUse: {} } }, cur.shape, desired, ownedBy(cur))).toThrow('not a list');
  });

  it('deny rules: the user\'s stay theirs, ours are recorded, stale ones of ours are dropped, removal takes only ours', () => {
    const doc = userDoc();
    const first = mergeDenyRules(doc, 'permissions.deny', ['Bash(curl *)', 'Bash(rm -rf ~)', 'Read(~/.ssh/**)'], []);
    expect(denyOf(first.doc)).toEqual(['Bash(curl *)', 'Bash(rm -rf ~)', 'Read(~/.ssh/**)']);
    expect(first.owned).toEqual(['Bash(rm -rf ~)', 'Read(~/.ssh/**)']);
    expect(first.added).toEqual(first.owned);
    const second = mergeDenyRules(first.doc, 'permissions.deny', ['Bash(curl *)', 'Bash(rm -rf ~)'], first.owned);
    expect(denyOf(second.doc)).toEqual(['Bash(curl *)', 'Bash(rm -rf ~)']);
    expect(second.dropped).toEqual(['Read(~/.ssh/**)']);
    expect(second.added).toEqual([]);
    expect(removeDenyRules(second.doc, 'permissions.deny', second.owned).doc).toEqual(doc);
    const created = mergeDenyRules({}, 'permissions.deny', ['Shell(rm)'], []);
    expect(created.doc).toEqual({ permissions: { deny: ['Shell(rm)'] } });
    expect(() => mergeDenyRules({ permissions: { deny: 'x' } }, 'permissions.deny', [], [])).toThrow('list of strings');
  });
});

const denyOf = (d: JsonObject) => (d.permissions as JsonObject).deny;

describe('JSON text and diffs', () => {
  it('keeps the file\'s indentation and final newline', () => {
    expect(jsonIndent('{\n    "a": 1\n}\n')).toBe(4);
    expect(jsonIndent('{\n\t"a": 1\n}')).toBe('\t');
    expect(jsonIndent('{"a":1}')).toBe(2);
    expect(serializeJson({ a: 1 }, '{\n    "a": 0\n}')).toBe('{\n    "a": 1\n}');
    expect(serializeJson({ a: 1 }, null)).toBe('{\n  "a": 1\n}\n');
  });

  it('a unified diff of the change; none when equal', () => {
    expect(unifiedDiff('a\nb\n', 'a\nb\n', 'f')).toBe('');
    expect(unifiedDiff(null, 'x\n', 'f')).toBe('--- /dev/null\n+++ f\n@@ -0,0 +1,1 @@\n+x\n');
    const before = Array.from({ length: 20 }, (_, i) => `l${i}`).join('\n') + '\n';
    const after = before.replace('l2\n', 'L2\n').replace('l17\n', 'L17\n');
    const d = unifiedDiff(before, after, 'f');
    expect(d.split('\n').filter((l) => l.startsWith('@@'))).toEqual(['@@ -1,6 +1,6 @@', '@@ -15,6 +15,6 @@']);
    expect(d).toContain('-l2\n+L2\n');
  });

  it('reads a version out of --version output', () => {
    expect(parseVersion('2.1.299 (Claude Code)')).toBe('2.1.299');
    expect(parseVersion('2026.10.14-0f9edde')).toBe('2026.10.14-0f9edde');
    expect(parseVersion('no version')).toBe(null);
  });
});

describe('the command form is the hook\'s own', () => {
  it('renderHookCommand equals hookCommand from the hook, and the prefix is HOOK_COMMAND_PREFIX', () => {
    expect(HOOK_ENV_PREFIX.join(' ')).toBe(HOOK_COMMAND_PREFIX);
    for (const [spec, runtime] of [[CLAUDE_CODE_HOOK_INSTALL.user!, 'claude-code'], [CURSOR_HOOK_INSTALL.user!, 'cursor']] as const) {
      for (const e of spec.events) expect(renderHookCommand(spec.command, e.timeoutSeconds, '/usr/local/bin/swayantra')).toBe(hookCommand(runtime, e.timeoutSeconds, '/usr/local/bin/swayantra'));
    }
    expect(ownedCommandPrefixes(CLAUDE_CODE_HOOK_INSTALL.user!.command, '/usr/local/bin/swayantra')[0]).toBe(`${HOOK_COMMAND_PREFIX} /usr/local/bin/swayantra hook `);
  });
});

describe('the per-OS path tables', () => {
  const ctx = (env: Record<string, string> = {}, projectDir?: string): PathContext => ({ home: '/home/dev', env, ...(projectDir ? { projectDir } : {}) });

  it('every file a connector\'s hookInstall names resolves on macOS and Linux, in the same scope', () => {
    let seen = 0;
    for (const def of CONNECTORS) {
      for (const mode of Object.values(def.hookInstall ?? {})) {
        for (const f of [mode.file, ...(mode.nativeFloor ? [mode.nativeFloor.file] : []), ...mode.settings.map((s) => s.file)]) {
          for (const table of Object.values(PLATFORM_TABLES)) {
            const p = resolveInstallFile(table, f, ctx({}, '/work/app'));
            expect(path.isAbsolute(p)).toBe(true);
            if (f.scope === 'home') expect(p).toBe(path.join('/home/dev', f.path));
            if (f.scope === 'project') expect(p).toBe(path.join('/work/app', f.path));
            seen += 1;
          }
        }
      }
    }
    expect(seen).toBeGreaterThanOrEqual(16);
  });

  it('the state, install, backup and lock paths, and documented overrides', () => {
    for (const t of Object.values(PLATFORM_TABLES)) {
      expect([t.stateDir, t.userInstallPath, t.backupsDir, t.locksDir]).toEqual(['.governagents', '.governagents/bin/governagents', '.governagents/backups', '.governagents/locks']);
      expect(resolveConfigFile(t, 'claude-code.settings.user', ctx({ CLAUDE_CONFIG_DIR: '/cfg/claude' }))).toBe('/cfg/claude/settings.json');
      // a relative value would depend on the working directory: ignored
      expect(resolveConfigFile(t, 'claude-code.settings.user', ctx({ CLAUDE_CONFIG_DIR: 'rel' }))).toBe('/home/dev/.claude/settings.json');
      expect(resolveConfigFile(t, 'cursor-cli.config.user', ctx({ CURSOR_CONFIG_DIR: '/cfg/cursor', XDG_CONFIG_HOME: '/xdg' }))).toBe('/cfg/cursor/cli-config.json');
      expect(resolveConfigFile(t, 'cursor.hooks.user', ctx({ CURSOR_CONFIG_DIR: '/cfg/cursor' }))).toBe('/home/dev/.cursor/hooks.json');
      // An id no table has throws.
      expect(() => resolveConfigFile(t, 'no-such-runtime.hooks.user', ctx())).toThrow('no ');
      expect(() => resolveConfigFile(t, 'claude-code.settings.project', ctx())).toThrow('project root');
      // Codex and Copilot, with the overrides their docs name.
      expect(resolveConfigFile(t, 'codex.hooks.user', ctx({ CODEX_HOME: '/cfg/codex' }))).toBe('/home/dev/.codex/hooks.json');
      expect(resolveConfigFile(t, 'codex.config.user', ctx({ CODEX_HOME: '/cfg/codex' }))).toBe('/cfg/codex/config.toml');
      expect(resolveConfigFile(t, 'copilot-cli.hooks.user', ctx())).toBe('/home/dev/.copilot/hooks/governagents.json');
      expect(resolveConfigFile(t, 'copilot-cli.hooks.user', ctx({ COPILOT_HOME: '/cfg/copilot' }))).toBe('/cfg/copilot/hooks/governagents.json');
      expect(resolveConfigFile(t, 'copilot-cloud-agent.hooks.project', ctx({}, '/work/app'))).toBe('/work/app/.github/hooks/governagents.json');
      expect(resolveConfigFile(t, 'codex.requirements.managed', ctx())).toBe('/etc/codex/requirements.toml');
      expect(resolveConfigFile(t, 'copilot-cli.policy.managed', ctx())).toBe('/etc/github-copilot/policy.d/governagents.json');
    }
    expect(resolveConfigFile(PLATFORM_TABLES.linux, 'cursor-cli.config.user', ctx({ XDG_CONFIG_HOME: '/xdg' }))).toBe('/xdg/cursor/cli-config.json');
    expect(resolveConfigFile(PLATFORM_TABLES.darwin, 'cursor-cli.config.user', ctx({ XDG_CONFIG_HOME: '/xdg' }))).toBe('/home/dev/.cursor/cli-config.json');
    expect(configFileCandidates(PLATFORM_TABLES.linux.configFiles['cursor-cli.config.user']!, ctx({ CURSOR_CONFIG_DIR: '/c', XDG_CONFIG_HOME: '/x' }))).toEqual(['/c/cli-config.json', '/x/cursor/cli-config.json', '/home/dev/.cursor/cli-config.json']);
    expect(resolveConfigFile(PLATFORM_TABLES.darwin, 'claude-code.settings.managed', ctx())).toBe('/Library/Application Support/ClaudeCode/managed-settings.json');
    expect(resolveConfigFile(PLATFORM_TABLES.linux, 'cursor.hooks.managed', ctx())).toBe('/etc/cursor/hooks.json');
  });

  it('a scope mismatch between the table and the data is an error, not a guess; Windows has the table', () => {
    expect(() => resolveInstallFile(PLATFORM_TABLES.linux, { ...CLAUDE_CODE_HOOK_INSTALL.user!.file, scope: 'project' }, ctx({}, '/w'))).toThrow('the linux table says home');
    // The Windows table (test/writers-windows.test.ts covers it).
    expect(platformFor('win32').os).toBe('win32');
    expect(() => platformFor('beos')).toThrow('no path table');
    expect(platformFor('darwin').os).toBe('darwin');
    expect(platformFor('linux').os).toBe('linux');
  });
});

describe('the binary', () => {
  it('a source run names none, so a writer cannot write Bun\'s path into a hook', async () => {
    const { installedBinary } = await import('../../src/writers/common');
    expect(installedBinary()).toBe(null);
  });

});

// Every MCP config file the bridge's install data names has a path on both OS tables, in the same scope.
describe('the path tables and mcpBridgeInstall', () => {
  it('resolve every bridge file id on macOS and Linux, scopes agreeing', async () => {
    const { MCP_BRIDGE_INSTALL, MCP_BRIDGE_RUNTIMES } = await import('@governagents/connectors');
    const { PLATFORM_TABLES, resolveInstallFile } = await import('../../src/platform/index');
    const ctx = { home: '/home/dev', env: {}, projectDir: '/work/app' };
    for (const os of ['darwin', 'linux'] as const) for (const r of MCP_BRIDGE_RUNTIMES) for (const m of Object.values(MCP_BRIDGE_INSTALL[r])) {
      const p = resolveInstallFile(PLATFORM_TABLES[os], m!.file, ctx);
      expect(p.endsWith(m!.file.path)).toBe(true);
    }
    expect(resolveInstallFile(PLATFORM_TABLES.linux, MCP_BRIDGE_INSTALL['claude-code'].user!.file, ctx)).toBe('/home/dev/.claude.json');
    expect(resolveInstallFile(PLATFORM_TABLES.linux, MCP_BRIDGE_INSTALL['copilot-cli'].user!.file, { ...ctx, env: { COPILOT_HOME: '/opt/copilot' } })).toBe('/opt/copilot/mcp-config.json');
  });
});
