/**
 * The Codex writer, the same properties as the writers:
 *
 *   - `~/.codex/hooks.json` gets exactly `codex.hookInstall.user`'s entries (PreToolUse,
 *     PermissionRequest and PostToolUse over every tool, `--timeout 600` on the absolute binary),
 *     and keeps the user's own;
 *   - `~/.codex/config.toml` gets `[features] hooks = true` and the bridge's `[mcp_servers.governagents]`
 *     table from `mcpBridgeInstall` (`tool_timeout_sec`), edited line by line: every other line stays;
 *   - `~/.codex/rules/governagents.rules` is the 2b.3 floor, `renderCodexRulesFile(compileNativeFloor('codex'))`;
 *   - lock, backup, atomic write, idempotency; `remove` restores every file byte for byte when it is
 *     unedited, deletes what did not exist, and otherwise takes out only ours (putting back a
 *     `hooks = false` it replaced);
 *   - a config it cannot edit line by line is refused with nothing written;
 *   - the one-time `/hooks` trust step is a user step, and `verify` reads trust as `doctor` does.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, connector, renderHookCommand, renderMcpBridgeEntry } from '@governagents/connectors';
import { compileNativeFloor, renderCodexRulesFile } from '@governagents/policy/floors';
import { CODEX_TRUST_FIX } from '../../src/doctor/checks/codex-hooks-trusted';
import { CODEX_TRUST_STEP } from '../../src/writers/codex';
import { parseToml } from '../../src/writers/toml-edit';
import { WRITER_LABELS, WRITER_RUNTIMES, writerFor } from '../../src/writers/index';
import { BackupStore, WriterError, claudeEntries, sha256Of, testMachine, versionExec, withFileLock, type TestMachine } from './helpers';

let m: TestMachine;
afterEach(() => m?.cleanup());

const HOOKS = '~/.codex/hooks.json';
const CONFIG = '~/.codex/config.toml';
const RULES = '~/.codex/rules/governagents.rules';
const SPEC = connector('codex')!.hookInstall!.user!;
const MCP = connector('codex')!.mcpBridgeInstall!.user!;
const RULES_TEXT = renderCodexRulesFile(compileNativeFloor('codex'));

const USERS_HOOKS = `{
  "hooks": {
    "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "./audit.sh", "timeout": 5 }] }],
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "echo hi" }] }]
  }
}
`;
const USERS_CONFIG = `# my Codex settings
model = "gpt-5-codex"   # pinned
approval_policy = "on-request"

[features]
hooks = false # I switched them off
web_search = true

[mcp_servers.docs]
command = "npx"
args = [
  "-y",
  "docs-mcp",
]

[mcp_servers.docs.env]
TOKEN_FILE = "~/.docs-token"

[[profiles]]
name = "fast"
`;

const errCode = async (p: Promise<unknown>) => { try { await p; return 'no error'; } catch (e) { return e instanceof WriterError ? e.code : `other: ${(e as Error).message}`; } };
const abs = (rel: string) => path.join(m.home, rel.replace(/^~\//, ''));
const toml = (rel: string) => parseToml(m.read(rel));
/** The lines of `after` not in `before`, and of `before` not in `after`, in order. */
const lineDiff = (before: string, after: string) => {
  const b = before.split('\n');
  const a = after.split('\n');
  return { added: a.filter((l) => !b.includes(l)), removed: b.filter((l) => !a.includes(l)) };
};

describe('Codex, user install', () => {
  it('writes the hookInstall entries, features.hooks, the bridge table and the floor file; keeps every other line and entry', async () => {
    m = testMachine();
    m.write(HOOKS, USERS_HOOKS);
    m.write(CONFIG, USERS_CONFIG);
    const w = writerFor('codex', m.env('user'));
    const plan = await w.plan();
    expect(plan.files.map((f) => [f.id, f.roles])).toEqual([['codex.hooks.user', ['hooks']], ['codex.config.user', ['settings', 'mcp']], ['codex.rules.user', ['floor']]]);
    expect(plan.floor).toMatchObject({ compiler: 'codex', rules: compileNativeFloor('codex').rules.length, skipped: [] });
    // the trust step no installer can do, said as doctor says it
    expect(CODEX_TRUST_STEP).toBe(CODEX_TRUST_FIX);
    expect(plan.userSteps).toEqual([expect.stringContaining(CODEX_TRUST_STEP)]);
    expect(plan.notes.join('\n')).toContain('sets features.hooks = false, which keeps the hooks from running; it becomes true');
    // the user's hooks = false is not reported as an earlier Govern Agents entry
    expect(plan.notes.join('\n')).not.toContain('earlier Govern Agents');
    await w.apply(plan);

    // hooks.json: the user's entries, then exactly the data's three events
    const doc = JSON.parse(m.read(HOOKS));
    expect(doc.hooks.PreToolUse[0]).toEqual({ matcher: 'Bash', hooks: [{ type: 'command', command: './audit.sh', timeout: 5 }] });
    expect(doc.hooks.SessionStart).toEqual([{ hooks: [{ type: 'command', command: 'echo hi' }] }]);
    const ours = claudeEntries(doc).filter((e) => String(e.handler.command).includes(' hook codex '));
    expect(ours.map((e) => [e.event, e.matcher, e.handler])).toEqual(SPEC.events.map((e) => [e.event, e.matcher, { type: 'command', command: renderHookCommand(SPEC.command, e.timeoutSeconds, m.binary), timeout: e.timeoutSeconds }]));
    expect(ours.map((e) => e.handler.command)).toEqual(Array(3).fill(`/usr/bin/env -i ${m.binary} hook codex --timeout 600`));

    // config.toml: two changes, nothing else
    const after = m.read(CONFIG);
    const rendered = renderMcpBridgeEntry(MCP, m.binary);
    expect(lineDiff(USERS_CONFIG, after)).toEqual({
      added: ['hooks = true', '[mcp_servers.governagents]', 'command = "/usr/bin/env"', `args = ${JSON.stringify(rendered.entry.args).replace(/","/g, '", "')}`, 'tool_timeout_sec = 600'],
      removed: ['hooks = false # I switched them off'],
    });
    const cfg = toml(CONFIG);
    expect(cfg.features).toEqual({ hooks: true, web_search: true });
    expect((cfg.mcp_servers as Record<string, unknown>).governagents).toEqual(rendered.entry);
    expect(rendered.entry).toEqual({ command: '/usr/bin/env', args: ['-i', m.binary, 'mcp', '--runtime', 'codex', '--tool-timeout', '600'], tool_timeout_sec: 600 });
    expect((cfg.mcp_servers as Record<string, unknown>).docs).toEqual({ command: 'npx', args: ['-y', 'docs-mcp'], env: { TOKEN_FILE: '~/.docs-token' } });

    // the floor file is the 2b.3 floor, byte for byte
    expect(m.read(RULES)).toBe(RULES_TEXT);
    expect(RULES_TEXT).toContain('decision = "forbidden"');

    const index = new BackupStore(path.join(m.home, '.governagents/backups/codex')).load();
    expect(index.entries[abs(CONFIG)]!.owned).toMatchObject({ format: 'toml', mcpServers: [rendered.commandLine], settings: [{ key: 'features.hooks', value: true, line: 'hooks = true', original: 'hooks = false # I switched them off', originalValue: false, createdTable: false }] });
    expect(index.entries[abs(RULES)]!.owned).toMatchObject({ format: 'text', floorVersion: compileNativeFloor('codex').catalogVersion });
    expect(index.entries[abs(RULES)]!.owned.denyRules).toEqual(compileNativeFloor('codex').rules.map((r) => r.rule));
    expect(readFileSync(path.join(m.home, '.governagents/backups/codex', index.entries[abs(CONFIG)]!.original.backup!), 'utf8')).toBe(USERS_CONFIG);
  });

  it('is idempotent, and remove on unedited files restores them byte for byte and deletes what did not exist', async () => {
    m = testMachine();
    m.write(HOOKS, USERS_HOOKS);
    m.write(CONFIG, USERS_CONFIG);
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    const snapshot = [m.read(HOOKS), m.read(CONFIG), m.read(RULES)];
    const again = await w.plan();
    expect(again.changed).toBe(false);
    expect(again.files.every((f) => f.diff === '' && f.replaced.length === 0 && f.denyRules.added.length === 0)).toBe(true);
    expect(await w.apply(again)).toMatchObject({ written: [], backups: [] });
    expect([m.read(HOOKS), m.read(CONFIG), m.read(RULES)]).toEqual(snapshot);
    expect(await w.remove()).toMatchObject({ restored: [abs(HOOKS), abs(CONFIG)], deleted: [abs(RULES)], edited: [], skipped: [] });
    expect(m.read(HOOKS)).toBe(USERS_HOOKS);
    expect(m.read(CONFIG)).toBe(USERS_CONFIG);
    expect(existsSync(abs(RULES))).toBe(false);
  });

  it('on a machine with no Codex config it creates the three files, and remove deletes them all', async () => {
    m = testMachine();
    const w = writerFor('codex', m.env('user'));
    const plan = await w.plan();
    expect(plan.files.every((f) => f.before === null && f.diff.startsWith('--- /dev/null'))).toBe(true);
    await w.apply(plan);
    expect(m.read(CONFIG)).toBe(`[features]\nhooks = true\n\n${['[mcp_servers.governagents]', 'command = "/usr/bin/env"', `args = ["-i", "${m.binary}", "mcp", "--runtime", "codex", "--tool-timeout", "600"]`, 'tool_timeout_sec = 600'].join('\n')}\n`);
    expect(await w.remove()).toMatchObject({ deleted: [abs(HOOKS), abs(CONFIG), abs(RULES)], restored: [], edited: [] });
    for (const f of [HOOKS, CONFIG, RULES]) expect(existsSync(abs(f))).toBe(false);
  });

  it('remove after edits takes out only ours: the user\'s new lines stay, hooks = false comes back, an edited floor file goes', async () => {
    m = testMachine();
    m.write(HOOKS, USERS_HOOKS);
    m.write(CONFIG, USERS_CONFIG);
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    const doc = JSON.parse(m.read(HOOKS));
    doc.hooks.Stop = [{ hooks: [{ type: 'command', command: 'say done' }] }];
    m.write(HOOKS, JSON.stringify(doc, null, 2));
    m.write(CONFIG, `${m.read(CONFIG)}\n[tui]\nnotifications = true\n`);
    m.write(RULES, `${m.read(RULES)}\n# my note\n`);
    expect(await w.remove()).toMatchObject({ edited: [abs(HOOKS), abs(CONFIG)], deleted: [abs(RULES)], restored: [], skipped: [] });
    expect(JSON.parse(m.read(HOOKS)).hooks).toEqual({ ...JSON.parse(USERS_HOOKS).hooks, Stop: [{ hooks: [{ type: 'command', command: 'say done' }] }] });
    expect(m.read(CONFIG)).toBe(`${USERS_CONFIG}\n[tui]\nnotifications = true\n`);
    expect(m.read(CONFIG)).not.toMatch(/swayantra|governagents/);
  });

  it('a rules file that is not ours any more is left alone; a user\'s own swayantra.rules from before is restored', async () => {
    m = testMachine();
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    m.write(RULES, 'prefix_rule(pattern = ["git", "push"], decision = "prompt")\n');
    const r = await w.remove();
    expect(r.untouched).toContain(abs(RULES));
    expect(m.read(RULES)).toBe('prefix_rule(pattern = ["git", "push"], decision = "prompt")\n');

    const n = testMachine();
    try {
      n.write(RULES, 'prefix_rule(pattern = ["make"], decision = "prompt")\n');
      const w2 = writerFor('codex', n.env('user'));
      const plan = await w2.plan();
      expect(plan.files.find((f) => f.id === 'codex.rules.user')!.before).toBe('prefix_rule(pattern = ["make"], decision = "prompt")\n');
      await w2.apply(plan);
      expect(n.read(RULES)).toBe(RULES_TEXT);
      // edited since: still ours (the header), so remove puts the user's file back from the backup
      n.write(RULES, `${RULES_TEXT}# extra\n`);
      expect((await w2.remove()).restored).toContain(path.join(n.home, '.codex/rules/governagents.rules'));
      expect(n.read(RULES)).toBe('prefix_rule(pattern = ["make"], decision = "prompt")\n');
    } finally {
      n.cleanup();
    }
  });

  it('refuses a config.toml it cannot edit line by line, and one that is not TOML, writing nothing', async () => {
    m = testMachine();
    for (const text of ['features = { hooks = false }\n', '[features]\nhooks = false\n[mcp_servers]\ngovernagents = { command = "/usr/bin/env", args = ["-i", "X", "mcp"] }\n']) {
      m.write(CONFIG, text.replace('"X"', JSON.stringify(m.binary)));
      const w = writerFor('codex', m.env('user'));
      const e = await w.plan().then(() => null, (x: unknown) => x);
      expect(e).toBeInstanceOf(WriterError);
      expect((e as WriterError).code).toBe('unsupported');
      expect((e as WriterError).message).toContain('nothing was written');
      expect(existsSync(abs(HOOKS))).toBe(false);
    }
    m.write(CONFIG, 'model = "o3\n');
    expect(await errCode(writerFor('codex', m.env('user')).plan())).toBe('unparsable');
    expect(m.read(CONFIG)).toBe('model = "o3\n');
  });

  it('a dotted features.hooks key is replaced where it is; a hooks = true already there is not ours and stays on remove', async () => {
    m = testMachine();
    m.write(CONFIG, 'features.hooks = false\nmodel = "o3"\n');
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    expect(m.read(CONFIG).split('\n').slice(0, 2)).toEqual(['features.hooks = true', 'model = "o3"']);
    await w.remove();
    expect(m.read(CONFIG)).toBe('features.hooks = false\nmodel = "o3"\n');

    m.write(CONFIG, '[features]\nhooks = true\n');
    const w2 = writerFor('codex', m.env('user'));
    await w2.apply(await w2.plan());
    m.write(CONFIG, `${m.read(CONFIG)}# touched\n`);
    await w2.remove();
    // only the bridge table went: the user's own hooks = true and their comment stay
    expect(m.read(CONFIG).replace(/\n\n/g, '\n')).toBe('[features]\nhooks = true\n# touched\n');
    expect(toml(CONFIG)).toEqual({ features: { hooks: true } });
  });

  it('never touches a user\'s own [mcp_servers.governagents]: ours goes under governagents-bridge', async () => {
    m = testMachine();
    const theirs = '[mcp_servers.governagents]\ncommand = "node"\nargs = ["their-server.js"]\n';
    m.write(CONFIG, theirs);
    const w = writerFor('codex', m.env('user'));
    const plan = await w.plan();
    expect(plan.files.find((f) => f.id === 'codex.config.user')!.mcp).toEqual({ name: 'governagents-bridge', createdMap: false });
    await w.apply(plan);
    const servers = toml(CONFIG).mcp_servers as Record<string, unknown>;
    expect(servers.governagents).toEqual({ command: 'node', args: ['their-server.js'] });
    expect(servers['governagents-bridge']).toEqual(renderMcpBridgeEntry(MCP, m.binary).entry);
    m.write(CONFIG, `${m.read(CONFIG)}\n`);
    await w.remove();
    expect(toml(CONFIG)).toEqual({ mcp_servers: { governagents: { command: 'node', args: ['their-server.js'] } } });
  });

  it('a moved binary replaces the table and the hooks in place; mcpBridge false writes no table, and remove still takes ours out', async () => {
    m = testMachine();
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    const moved = path.join(m.home, '.governagents/bin/swayantra-2');
    writeFileSync(moved, '#!/bin/sh\n', { mode: 0o755 });
    const w2 = writerFor('codex', m.env('user', { binary: moved }));
    const plan = await w2.plan();
    expect(plan.files.find((f) => f.id === 'codex.config.user')!.replaced).toEqual([renderMcpBridgeEntry(MCP, m.binary).commandLine]);
    await w2.apply(plan);
    expect(m.read(CONFIG).match(/\[mcp_servers\./g)).toHaveLength(1);
    expect(m.read(CONFIG)).toContain(moved);
    expect(m.read(HOOKS)).not.toContain(`${m.binary} hook`);

    const n = testMachine();
    try {
      const off = writerFor('codex', n.env('user', { mcpBridge: false }));
      await off.apply(await off.plan());
      expect(n.read(CONFIG)).toBe('[features]\nhooks = true\n');
      const on = writerFor('codex', n.env('user'));
      await on.apply(await on.plan());
      expect(n.read(CONFIG)).toContain('[mcp_servers.governagents]');
      expect(await writerFor('codex', n.env('user', { mcpBridge: false })).remove()).toMatchObject({ deleted: expect.arrayContaining([path.join(n.home, '.codex/config.toml')]) });
    } finally {
      n.cleanup();
    }
  });

  it('CODEX_HOME moves config.toml and the rules, not hooks.json, and the plan says so', async () => {
    m = testMachine();
    const home = path.join(m.root, 'codex-home');
    const w = writerFor('codex', m.env('user', { vars: { CODEX_HOME: home } }));
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual([abs(HOOKS), path.join(home, 'config.toml'), path.join(home, 'rules/governagents.rules')]);
    expect(plan.notes.join('\n')).toContain(`CODEX_HOME is ${home}`);
    await w.apply(plan);
    expect(existsSync(path.join(home, 'config.toml'))).toBe(true);
    expect(existsSync(abs(CONFIG))).toBe(false);
    // macOS resolves the same home files
    expect((await writerFor('codex', m.env('user', { os: 'darwin' })).plan()).files.map((f) => f.path)).toEqual([abs(HOOKS), abs(CONFIG), abs(RULES)]);
  });

  it('the lock, the backup and the atomic write: a held lock refuses, a crash before the rename leaves config.toml as it was', async () => {
    m = testMachine();
    m.write(CONFIG, USERS_CONFIG);
    let release!: () => void;
    const held = withFileLock(path.join(m.home, '.governagents/locks'), 'codex', () => new Promise<void>((r) => { release = r; }));
    await Bun.sleep(10);
    const locked = writerFor('codex', m.env('user', { lock: { waitMs: 60, pollMs: 10 } }));
    expect(await errCode(locked.apply(await locked.plan()))).toBe('locked');
    release();
    await held;
    const crash = writerFor('codex', m.env('user', { beforeRename: (file) => { if (file.endsWith('config.toml')) throw new Error('power cut'); } }));
    await expect(crash.apply(await crash.plan())).rejects.toThrow('power cut');
    expect(m.read(CONFIG)).toBe(USERS_CONFIG);
    // the run stopped before config.toml: a fresh apply finishes it, and remove still restores the original
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    await w.remove();
    expect(m.read(CONFIG)).toBe(USERS_CONFIG);
    const index = new BackupStore(path.join(m.home, '.governagents/backups/codex')).load();
    expect(index.entries).toEqual({});
    expect(sha256Of(Buffer.from(m.read(CONFIG)))).toBe(sha256Of(Buffer.from(USERS_CONFIG)));
  });

  it('the hook commands start the binary with an empty environment under sh -c', async () => {
    m = testMachine({ homeName: 'Jane Doe' });
    const w = writerFor('codex', m.env('user'));
    await w.apply(await w.plan());
    for (const e of claudeEntries(JSON.parse(m.read(HOOKS)))) {
      expect(m.run(String(e.handler.command)).stdout).toBe('hook\ncodex\n--timeout\n600\nBUN_OPTIONS=unset\n');
    }
  });
});

describe('Codex, detect and verify', () => {
  it('detect reads codex --version and makes no fail-closed claim', async () => {
    m = testMachine();
    const bin = path.join(m.root, 'bin');
    mkdirSync(bin);
    writeFileSync(path.join(bin, 'codex'), '#!/bin/sh\n', { mode: 0o755 });
    const d = await writerFor('codex', m.env('user', { vars: { PATH: bin }, exec: versionExec('codex-cli 0.162.1') })).detect();
    expect(d).toMatchObject({ runtime: 'codex', installed: true, version: '0.162.1', failClosedSupported: null, warnings: [] });
    expect(Object.keys(CAPABILITIES.runtimes.codex!.versions)).toContain('0.162.1');
    expect((await writerFor('codex', m.env('user')).detect()).installed).toBe(false);
    expect(WRITER_RUNTIMES).toContain('codex');
    expect(WRITER_LABELS.codex).toBe('ChatGPT (Codex)');
  });

  it('verify: every file as written; trust not verified on the committed record; a switched-off key is a disabled hook', async () => {
    m = testMachine();
    const w = writerFor('codex', m.env('user'));
    expect((await w.verify()).checks.find((c) => c.id === 'trust')).toMatchObject({ ok: false, detail: expect.stringContaining('has no Govern Agents hook') });
    await w.apply(await w.plan());
    const v = await w.verify();
    expect(v.checks.map((c) => [c.id, c.ok])).toEqual([['binary', true], ['hook:PreToolUse', true], ['hook:PermissionRequest', true], ['hook:PostToolUse', true], ['setting:features.hooks', true], ['mcp', true], ['floor', true], ['trust', false]]);
    expect(v.ok).toBe(false);
    expect(v.checks.find((c) => c.id === 'trust')!.detail).toContain(CODEX_TRUST_STEP);
    m.write(CONFIG, m.read(CONFIG).replace('hooks = true', 'hooks = false'));
    unlinkSync(abs(RULES));
    const bad = await w.verify();
    expect(bad.checks.find((c) => c.id === 'setting:features.hooks')).toMatchObject({ ok: false, fault: 'disabled' });
    expect(bad.checks.find((c) => c.id === 'floor')).toMatchObject({ ok: false, detail: expect.stringContaining('does not exist') });
    m.write(CONFIG, '[other]\nx = 1\n');
    const unset = await w.verify();
    expect(unset.checks.find((c) => c.id === 'setting:features.hooks')).toMatchObject({ ok: false, detail: expect.stringContaining('is not set') });
    expect(unset.checks.find((c) => c.id === 'setting:features.hooks')!.fault).toBeUndefined();
    expect(unset.checks.find((c) => c.id === 'mcp')).toMatchObject({ ok: false, detail: expect.stringContaining('has no governagents mcp entry') });
  });

  it('has no repo install: the repo writer refuses as unsupported', async () => {
    m = testMachine();
    expect(await errCode(writerFor('codex', m.env('repo')).plan())).toBe('unsupported');
  });
});
