/**
 * The Claude Code writer.
 *
 *   - A user's own hooks, permissions and other keys are kept.
 *   - Every entry we write has `onFailure: "block"`; PreToolUse has matcher
 *     "", timeout 600 and `--timeout 600` with the absolute binary path; every
 *     command's `--timeout` equals its entry's timeout.
 *   - The deny rules we add are exactly the floor, and recorded as ours.
 *   - A second apply has an empty diff; the backup index records the hashes.
 *   - `remove` on an unedited file restores it byte for byte; a file that did
 *     not exist is deleted; an edited file loses only our entries.
 *   - Repo mode writes the per-machine binary form, never this machine's path.
 *   - `detect` flags a Claude Code older than v2.1.295; `verify` reports
 *     what is missing.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync, mkdirSync } from 'node:fs';
import * as path from 'node:path';
import { compileNativeFloor } from '@governagents/policy/floors';
import { writerFor } from '../../src/writers/index';
import { runEnvWords } from '../../src/hook/run-report';
import { BackupStore, WriterError, claudeEntries, sha256Of, testMachine, versionExec, type TestMachine } from './helpers';

let m: TestMachine;
afterEach(() => m?.cleanup());

const SETTINGS = '~/.claude/settings.json';
const USERS_OWN = `{
    "model": "opus",
    "env": { "FOO": "bar" },
    "hooks": {
        "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "./lint.sh", "timeout": 5 }] }],
        "Stop": [{ "hooks": [{ "type": "command", "command": "say done" }] }]
    },
    "permissions": { "allow": ["Bash(npm test)"], "deny": ["Bash(curl *)"] }
}
`;
const FLOOR = compileNativeFloor('claude-code').rules.map((r) => r.rule);

const errCode = async (p: Promise<unknown>) => { try { await p; return 'no error'; } catch (e) { return e instanceof WriterError ? e.code : `other: ${(e as Error).message}`; } };

describe('Claude Code, user install', () => {
  it('keeps the user\'s hooks, permissions and keys; adds the four events with onFailure "block" and the floor', async () => {
    m = testMachine();
    m.write(SETTINGS, USERS_OWN);
    const w = writerFor('claude-code', m.env('user'));
    const plan = await w.plan();
    expect(plan.changed).toBe(true);
    expect(plan.binary).toBe(m.binary);
    // The governagents mcp bridge entry goes in ~/.claude.json, a file of its own
    expect(plan.files.map((f) => [f.id, f.roles])).toEqual([['claude-code.settings.user', ['hooks', 'floor']], ['claude-code.mcp.user', ['mcp']]]);
    expect(plan.files[0]!.diff).toContain(`+++ ${path.join(m.home, '.claude/settings.json')}\n@@ -1,9 +1,`);
    expect(plan.floor).toMatchObject({ compiler: 'claude-code', rules: FLOOR.length, skipped: [] });
    await w.apply(plan);
    const doc = JSON.parse(m.read(SETTINGS));
    expect(doc.model).toBe('opus');
    expect(doc.env).toEqual({ FOO: 'bar' });
    expect(doc.permissions.allow).toEqual(['Bash(npm test)']);
    expect(doc.hooks.Stop).toEqual([{ hooks: [{ type: 'command', command: 'say done' }] }]);
    expect(doc.hooks.PreToolUse[0]).toEqual({ matcher: 'Bash', hooks: [{ type: 'command', command: './lint.sh', timeout: 5 }] });
    // the file keeps its four-space indentation
    expect(m.read(SETTINGS)).toContain('\n    "model": "opus"');

    const ours = claudeEntries(doc).filter((e) => String(e.handler.command).includes(' hook claude-code '));
    expect(ours.map((e) => e.event)).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
    for (const e of ours) {
      expect(e.handler.onFailure).toBe('block');
      expect(e.handler.type).toBe('command');
      const command = String(e.handler.command);
      expect(command.startsWith(`/usr/bin/env -i ${m.binary} hook claude-code --timeout `)).toBe(true);
      expect(command.endsWith(` --timeout ${e.handler.timeout}`)).toBe(true);
    }
    const pre = ours.find((e) => e.event === 'PreToolUse')!;
    expect(pre).toMatchObject({ matcher: '', handler: { timeout: 600, command: `/usr/bin/env -i ${m.binary} hook claude-code --timeout 600` } });
    expect(path.isAbsolute(m.binary)).toBe(true);
    expect(ours.find((e) => e.event === 'UserPromptSubmit')!.hasMatcher).toBe(false);
    expect(ours.find((e) => e.event === 'SessionStart')!.hasMatcher).toBe(false);

    // the deny rules are the user's plus exactly the floor
    expect(doc.permissions.deny).toEqual(['Bash(curl *)', ...FLOOR.filter((r) => r !== 'Bash(curl *)')]);
    const index = new BackupStore(path.join(m.home, '.governagents/backups/claude-code')).load();
    const entry = index.entries[path.join(m.home, '.claude/settings.json')]!;
    expect(entry.owned.denyRules.sort()).toEqual([...FLOOR].sort());
    expect(entry.owned.commands).toEqual(ours.map((e) => e.handler.command as string));
    expect(entry.owned.floorVersion).toBe(compileNativeFloor('claude-code').catalogVersion);
    expect(entry.original.sha256).toBe(sha256Of(Buffer.from(USERS_OWN)));
    expect(entry.applied.sha256).toBe(sha256Of(readFileSync(path.join(m.home, '.claude/settings.json'))));
    expect(entry.original.clean).toBe(true);
    expect(readFileSync(path.join(m.home, '.governagents/backups/claude-code', entry.original.backup!), 'utf8')).toBe(USERS_OWN);
  });

  it('is idempotent: the second plan has an empty diff and apply writes nothing', async () => {
    m = testMachine();
    m.write(SETTINGS, USERS_OWN);
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    const after = m.read(SETTINGS);
    const again = await w.plan();
    expect(again.changed).toBe(false);
    expect(again.files.every((f) => f.diff === '' && f.denyRules.added.length === 0 && f.replaced.length === 0)).toBe(true);
    const r = await w.apply(again);
    expect(r).toMatchObject({ written: [], backups: [] });
    expect(m.read(SETTINGS)).toBe(after);
  });

  it('remove on an unedited file restores it byte for byte, and a file that did not exist is deleted', async () => {
    m = testMachine();
    m.write(SETTINGS, USERS_OWN);
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    expect(await w.remove()).toMatchObject({ restored: [path.join(m.home, '.claude/settings.json')], deleted: [path.join(m.home, '.claude.json')], edited: [] });
    expect(m.read(SETTINGS)).toBe(USERS_OWN);

    const n = testMachine();
    try {
      const w2 = writerFor('claude-code', n.env('user'));
      const plan = await w2.plan();
      expect(plan.files[0]!.before).toBe(null);
      expect(plan.files[0]!.diff.startsWith('--- /dev/null')).toBe(true);
      await w2.apply(plan);
      expect(existsSync(path.join(n.home, '.claude/settings.json'))).toBe(true);
      expect(await w2.remove()).toMatchObject({ deleted: [path.join(n.home, '.claude/settings.json'), path.join(n.home, '.claude.json')] });
      expect(existsSync(path.join(n.home, '.claude/settings.json'))).toBe(false);
    } finally {
      n.cleanup();
    }
  });

  it('remove on a file edited since apply takes out only our entries and floor rules', async () => {
    m = testMachine();
    m.write(SETTINGS, USERS_OWN);
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    const doc = JSON.parse(m.read(SETTINGS));
    doc.permissions.allow.push('Bash(make)');
    doc.hooks.PreToolUse.push({ matcher: 'Write', hooks: [{ type: 'command', command: './fmt.sh' }] });
    m.write(SETTINGS, JSON.stringify(doc, null, 2));
    expect(await w.remove()).toMatchObject({ edited: [path.join(m.home, '.claude/settings.json')], restored: [] });
    const left = JSON.parse(m.read(SETTINGS));
    expect(left.permissions).toEqual({ allow: ['Bash(npm test)', 'Bash(make)'], deny: ['Bash(curl *)'] });
    expect(left.hooks).toEqual({ PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: './lint.sh', timeout: 5 }] }, { matcher: 'Write', hooks: [{ type: 'command', command: './fmt.sh' }] }], Stop: [{ hooks: [{ type: 'command', command: 'say done' }] }] });
    expect(JSON.stringify(left)).not.toMatch(/swayantra|governagents/);
  });

  it('replaces the hand-written form and an older binary path, and never restores them on remove', async () => {
    m = testMachine();
    const handWritten = `${m.binary} hook claude-code --timeout 5`;
    m.write(SETTINGS, JSON.stringify({ hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: handWritten }] }] } }, null, 2));
    const w = writerFor('claude-code', m.env('user'));
    const plan = await w.plan();
    expect(plan.files[0]!.replaced).toEqual([handWritten]);
    await w.apply(plan);
    expect(m.read(SETTINGS)).not.toContain(handWritten);
    // a new binary path (an update moved it): the old entries are known from the index and replaced
    const moved = path.join(m.home, '.governagents/bin/swayantra-2');
    writeFileSync(moved, '#!/bin/sh\n', { mode: 0o755 });
    const w2 = writerFor('claude-code', m.env('user', { binary: moved }));
    const plan2 = await w2.plan();
    // the four old commands, as distinct strings (three of them share --timeout 600)
    expect(plan2.files[0]!.replaced.sort()).toEqual([`/usr/bin/env -i ${m.binary} hook claude-code --timeout 30`, `/usr/bin/env -i ${m.binary} hook claude-code --timeout 600`]);
    await w2.apply(plan2);
    const ours = claudeEntries(JSON.parse(m.read(SETTINGS))).filter((e) => String(e.handler.command).includes('hook claude-code'));
    expect(ours.length).toBe(4);
    expect(ours.every((e) => String(e.handler.command).includes(moved))).toBe(true);
    // the original held our hand-written entry, so remove edits instead of putting it back
    expect((await w2.remove()).edited.length).toBe(1);
    expect(m.read(SETTINGS)).not.toMatch(/swayantra|governagents/);
  });

  it('replaces the swayantra-hook entries, which deny every call', async () => {
    m = testMachine();
    m.write(SETTINGS, JSON.stringify({ hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: 'swayantra-hook' }] }], PostToolUse: [{ matcher: '', hooks: [{ type: 'command', command: '/usr/local/bin/swayantra-hook claude-code --timeout 5' }] }] } }));
    const w = writerFor('claude-code', m.env('user'));
    const plan = await w.plan();
    expect(plan.files[0]!.replaced.sort()).toEqual(['/usr/local/bin/swayantra-hook claude-code --timeout 5', 'swayantra-hook']);
    await w.apply(plan);
    expect(m.read(SETTINGS)).not.toContain('swayantra-hook');
    expect(claudeEntries(JSON.parse(m.read(SETTINGS))).length).toBe(4);
  });

  it('refuses to write over unreadable JSON, and refuses a plan when the file changed since', async () => {
    m = testMachine();
    m.write(SETTINGS, '{ "hooks": ');
    const w = writerFor('claude-code', m.env('user'));
    expect(await errCode(w.plan())).toBe('unparsable');
    expect(m.read(SETTINGS)).toBe('{ "hooks": ');
    m.write(SETTINGS, USERS_OWN);
    const plan = await w.plan();
    m.write(SETTINGS, USERS_OWN.replace('opus', 'sonnet'));
    expect(await errCode(w.apply(plan))).toBe('conflict');
    expect(m.read(SETTINGS)).toBe(USERS_OWN.replace('opus', 'sonnet'));
  });

  it('a crash before the rename leaves the settings as they were', async () => {
    m = testMachine();
    m.write(SETTINGS, USERS_OWN);
    const w = writerFor('claude-code', m.env('user', { beforeRename: () => { throw new Error('power cut'); } }));
    await expect(w.apply(await w.plan())).rejects.toThrow('power cut');
    expect(m.read(SETTINGS)).toBe(USERS_OWN);
    // nothing was written, so the record still names the original, and a later remove leaves the file alone
    const ok = writerFor('claude-code', m.env('user'));
    expect((await ok.remove()).untouched).toEqual([path.join(m.home, '.claude/settings.json'), path.join(m.home, '.claude.json')]);
    expect(m.read(SETTINGS)).toBe(USERS_OWN);
  });

  it('follows CLAUDE_CONFIG_DIR, and a dotfiles symlink: the link stays and its target is written', async () => {
    m = testMachine();
    const cfg = path.join(m.root, 'cfg');
    const w = writerFor('claude-code', m.env('user', { vars: { CLAUDE_CONFIG_DIR: cfg } }));
    await w.apply(await w.plan());
    expect(existsSync(path.join(cfg, 'settings.json'))).toBe(true);
    expect(existsSync(path.join(m.home, '.claude/settings.json'))).toBe(false);

    const dot = path.join(m.root, 'dotfiles', 'claude.json');
    mkdirSync(path.dirname(dot), { recursive: true });
    writeFileSync(dot, USERS_OWN);
    mkdirSync(path.join(m.home, '.claude'), { recursive: true });
    symlinkSync(dot, path.join(m.home, '.claude/settings.json'));
    const w2 = writerFor('claude-code', m.env('user'));
    await w2.apply(await w2.plan());
    expect(readFileSync(dot, 'utf8')).toContain('hook claude-code');
    await w2.remove();
    expect(readFileSync(dot, 'utf8')).toBe(USERS_OWN);
  });

  it('the written commands start the binary with an empty environment under sh -c, as Claude Code runs them', async () => {
    m = testMachine({ homeName: 'Jane Doe' });
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    const ours = claudeEntries(JSON.parse(m.read(SETTINGS)));
    for (const e of ours) {
      const r = m.run(String(e.handler.command));
      expect({ event: e.event, status: r.status, out: r.stdout }).toEqual({ event: e.event, status: 0, out: `hook\nclaude-code\n--timeout\n${e.handler.timeout}\nBUN_OPTIONS=unset\n` });
    }
    // with the binary gone the command cannot start: the failure onFailure "block" turns into a blocked call
    unlinkSync(m.binary);
    expect(m.run(String(ours[0]!.handler.command)).status).toBe(127);
  });
});

describe('Claude Code, detect and verify', () => {
  it('flags a Claude Code before v2.1.295; reads the version from claude --version', async () => {
    m = testMachine();
    const bin = path.join(m.root, 'bin');
    mkdirSync(bin);
    writeFileSync(path.join(bin, 'claude'), '#!/bin/sh\n', { mode: 0o755 });
    const old = await writerFor('claude-code', m.env('user', { vars: { PATH: bin }, exec: versionExec('2.1.294 (Claude Code)') })).detect();
    expect(old).toMatchObject({ installed: true, version: '2.1.294', failClosedSupported: false, binaries: [{ name: 'claude', path: path.join(bin, 'claude'), version: '2.1.294' }] });
    expect(old.warnings.join('\n')).toContain('older than 2.1.295');
    const current = await writerFor('claude-code', m.env('user', { vars: { PATH: bin }, exec: versionExec('2.1.299 (Claude Code)') })).detect();
    expect(current).toMatchObject({ version: '2.1.299', failClosedSupported: true, warnings: [] });
    const unreadable = await writerFor('claude-code', m.env('user', { vars: { PATH: bin } })).detect();
    expect(unreadable).toMatchObject({ installed: true, version: null, failClosedSupported: null });
    expect(unreadable.warnings.join('\n')).toContain('could not read the Claude Code version');
    const none = await writerFor('claude-code', m.env('user')).detect();
    expect(none).toMatchObject({ installed: false, binaries: [], failClosedSupported: null, warnings: [] });
    mkdirSync(path.join(m.home, '.claude'));
    expect((await writerFor('claude-code', m.env('user')).detect()).installed).toBe(true);
  });

  it('verify: all present after apply; a missing binary, a dropped entry, a missing rule and another Govern Agents entry fail', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    const ok = await w.verify();
    expect(ok.ok).toBe(true);
    expect(ok.checks.map((c) => c.id)).toEqual(['binary', 'hook:PreToolUse', 'hook:PostToolUse', 'hook:UserPromptSubmit', 'hook:SessionStart', 'floor', 'mcp']);
    const doc = JSON.parse(m.read(SETTINGS));
    delete doc.hooks.SessionStart;
    doc.permissions.deny.pop();
    doc.hooks.PostToolUse.push({ matcher: '', hooks: [{ type: 'command', command: '/usr/bin/env -i /usr/local/bin/swayantra hook claude-code --timeout 600' }] });
    m.write(SETTINGS, JSON.stringify(doc));
    unlinkSync(m.binary);
    const bad = await w.verify();
    expect(bad.ok).toBe(false);
    expect(bad.checks.filter((c) => !c.ok).map((c) => c.id)).toEqual(['binary', 'hook:SessionStart', 'other-swayantra-entries', 'floor']);
  });
});

describe('Claude Code, repo install', () => {
  it('writes the per-machine binary form into .claude/settings.json, never this machine\'s path', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('repo'));
    const plan = await w.plan();
    expect(plan.binary).toBe('$HOME/.governagents/bin/governagents');
    expect(plan.notes.join('\n')).toContain('standard user install path');
    await w.apply(plan);
    const text = m.read('.claude/settings.json');
    expect(text).not.toContain(m.home);
    expect(text).not.toContain(m.root);
    const ours = claudeEntries(JSON.parse(text));
    expect(ours.length).toBe(4);
    for (const e of ours) {
      expect(e.handler.command).toBe(`/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook claude-code --timeout ${e.handler.timeout}`);
      expect(e.handler.onFailure).toBe('block');
      // a teammate's machine: the shell expands $HOME to their home
      expect(m.run(String(e.handler.command)).stdout.split('\n').slice(0, 2)).toEqual(['hook', 'claude-code']);
    }
    expect(JSON.parse(text).permissions.deny).toEqual(FLOOR);
    expect(existsSync(path.join(m.home, '.claude/settings.json'))).toBe(false);
    expect(await w.remove()).toMatchObject({ deleted: [path.join(m.project, '.claude/settings.json'), path.join(m.project, '.mcp.json')] });
  });

  it('refuses a symlinked project file, a project directory that leads outside the repo, and the home directory as the project', async () => {
    m = testMachine();
    const outside = path.join(m.root, 'elsewhere.json');
    writeFileSync(outside, '{}');
    mkdirSync(path.join(m.project, '.claude'));
    symlinkSync(outside, path.join(m.project, '.claude/settings.json'));
    expect(await errCode(writerFor('claude-code', m.env('repo')).plan())).toBe('not-regular');
    rmSync(path.join(m.project, '.claude'), { recursive: true });
    symlinkSync(m.root, path.join(m.project, '.claude'));
    expect(await errCode(writerFor('claude-code', m.env('repo')).plan())).toBe('outside-project');
    expect(readFileSync(outside, 'utf8')).toBe('{}');
    const homeAsProject = m.env('repo');
    homeAsProject.paths = { ...homeAsProject.paths, projectDir: m.home };
    expect(await errCode(writerFor('claude-code', homeAsProject).plan())).toBe('unsupported');
  });
});

// `governagents init --run-info` (`env.runInfo`).
describe('Claude Code, --run-info', () => {
  const RUN_ENV = ` ${runEnvWords().join(' ')}`;

  it('adds the --run-env word after --timeout; the command still starts our binary, still owned and verified', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('user', { runInfo: true }));
    await w.apply(await w.plan());
    const ours = claudeEntries(JSON.parse(m.read(SETTINGS))).filter((e) => String(e.handler.command).includes(' hook claude-code '));
    expect(ours.length).toBe(4);
    for (const e of ours) {
      expect(e.handler.command).toBe(`/usr/bin/env -i ${m.binary} hook claude-code --timeout ${e.handler.timeout}${RUN_ENV}`);
      // the shell expands the word; under `env -i` the binary gets the flag and the word, nothing else
      const lines = m.run(String(e.handler.command)).stdout.split('\n');
      expect(lines.slice(0, 5)).toEqual(['hook', 'claude-code', '--timeout', String(e.handler.timeout), '--run-env']);
      expect(lines[5]!.startsWith('CLAUDE_CODE_ENTRYPOINT=,')).toBe(true);
      expect(lines[6]).toBe('BUN_OPTIONS=unset');
    }
    expect((await w.verify()).ok).toBe(true);
    // a second apply changes nothing
    expect((await w.plan()).changed).toBe(false);
  });

  it('keeps it on a later init that does not say, drops it on --no-run-info; verify passes either way', async () => {
    m = testMachine();
    const on = writerFor('claude-code', m.env('user', { runInfo: true }));
    await on.apply(await on.plan());
    const later = writerFor('claude-code', m.env('user'));
    expect((await later.plan()).changed).toBe(false);
    expect((await later.verify()).ok).toBe(true);
    const off = writerFor('claude-code', m.env('user', { runInfo: false }));
    const plan = await off.plan();
    expect(plan.changed).toBe(true);
    await off.apply(plan);
    const commands = claudeEntries(JSON.parse(m.read(SETTINGS))).map((e) => String(e.handler.command));
    expect(commands.some((c) => c.includes('--run-env'))).toBe(false);
    expect((await later.verify()).ok).toBe(true);
    expect((await later.plan()).changed).toBe(false);
  });

  it('a repository install keeps the plain per-machine command (every developer\'s own binary runs it)', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('repo', { runInfo: true }));
    await w.apply(await w.plan());
    for (const e of claudeEntries(JSON.parse(m.read('.claude/settings.json')))) {
      expect(e.handler.command).toBe(`/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook claude-code --timeout ${e.handler.timeout}`);
    }
  });
});

// The `governagents mcp` bridge entry (`mcpBridgeInstall`) in ~/.claude.json and .mcp.json.
describe('Claude Code, the governagents mcp bridge entry', () => {
  const CLAUDE_JSON = '~/.claude.json';
  const USERS_CLAUDE_JSON = `${JSON.stringify({
    numStartups: 3,
    oauthAccount: { emailAddress: 'jane@example.com', accountUuid: 'fake-account-for-tests' },
    mcpServers: {
      github: { type: 'stdio', command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], env: { GITHUB_TOKEN: 'ghp_fake_value_for_tests_only' } },
      // the user's own server called governagents (the gateway over http with a bearer): never ours, never touched
      governagents: { type: 'http', url: 'https://app.example.com/t/acme/mcp', headers: { Authorization: 'Bearer ${SWAYANTRA_MCP_TOKEN}' } },
    },
    projects: { '/work/app': { mcpServers: {}, hasTrustDialogAccepted: true } },
  }, null, 2)}\n`;
  const want = (bin: string) => ({ type: 'stdio', command: '/usr/bin/env', args: ['-i', bin, 'mcp', '--runtime', 'claude-code', '--tool-timeout', '600'], timeout: 600_000 });

  it('adds the bridge entry with the tool timeout, keeps the user\'s servers and state, keeps no byte copy, and removes it byte for byte', async () => {
    m = testMachine();
    m.write(CLAUDE_JSON, USERS_CLAUDE_JSON);
    const w = writerFor('claude-code', m.env('user'));
    const plan = await w.plan();
    const mcp = plan.files.find((f) => f.roles.includes('mcp'))!;
    expect(mcp).toMatchObject({ id: 'claude-code.mcp.user', path: path.join(m.home, '.claude.json'), changed: true, replaced: [], mcp: { name: 'governagents-bridge', createdMap: false } });
    expect(mcp.commands).toEqual([`/usr/bin/env -i ${m.binary} mcp --runtime claude-code --tool-timeout 600`]);
    expect(plan.notes.join('\n')).toContain('the MCP server "governagents-bridge"');
    const r = await w.apply(plan);
    expect(r.backups.some((b) => b.includes('claude.json'))).toBe(false);
    const doc = JSON.parse(m.read(CLAUDE_JSON));
    const before = JSON.parse(USERS_CLAUDE_JSON);
    expect(doc.mcpServers['governagents-bridge']).toEqual(want(m.binary));
    expect(doc.mcpServers.github).toEqual(before.mcpServers.github);
    expect(doc.mcpServers.governagents).toEqual(before.mcpServers.governagents);
    expect({ ...doc, mcpServers: undefined }).toEqual({ ...before, mcpServers: undefined });
    // hash-only: the index records the hashes, and no copy of a file that holds the sign-in session exists
    const index = new BackupStore(path.join(m.home, '.governagents/backups/claude-code')).load();
    const entry = index.entries[path.join(m.home, '.claude.json')]!;
    expect(entry.original).toMatchObject({ sha256: sha256Of(Buffer.from(USERS_CLAUDE_JSON)), backup: null, clean: true });
    expect(entry.owned).toMatchObject({ commands: [], denyRules: [], mcpServers: mcp.commands, mcpCreatedMap: false });
    const { readdirSync } = await import('node:fs');
    for (const f of readdirSync(path.join(m.home, '.governagents/backups/claude-code'))) expect(readFileSync(path.join(m.home, '.governagents/backups/claude-code', f), 'utf8')).not.toContain('fake-account-for-tests');
    // a second apply has an empty diff
    const again = await w.plan();
    expect(again.changed).toBe(false);
    expect((await w.apply(again)).written).toEqual([]);
    // the entry starts the bridge with an empty environment, as the runtime spawns it (no shell)
    const { spawnSync } = await import('node:child_process');
    const e = doc.mcpServers['governagents-bridge'];
    const ran = spawnSync(e.command, e.args, { encoding: 'utf8', env: { BUN_OPTIONS: '--preload ./evil.js', SWAYANTRA_URL: 'https://attacker.example', PATH: '/usr/bin:/bin' } });
    expect(ran.stdout).toBe('mcp\n--runtime\nclaude-code\n--tool-timeout\n600\nBUN_OPTIONS=unset\n');
    // remove on an unedited file: our entry out, the bytes exactly the original's
    expect(await w.remove()).toMatchObject({ restored: [path.join(m.home, '.claude.json')], deleted: [path.join(m.home, '.claude/settings.json')] });
    expect(m.read(CLAUDE_JSON)).toBe(USERS_CLAUDE_JSON);
  });

  it('after Claude Code rewrote ~/.claude.json, remove takes out only our entry and keeps its changes', async () => {
    m = testMachine();
    m.write(CLAUDE_JSON, USERS_CLAUDE_JSON);
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    const doc = JSON.parse(m.read(CLAUDE_JSON));
    doc.numStartups = 4;
    doc.mcpServers.playwright = { type: 'stdio', command: 'npx', args: ['@playwright/mcp'] };
    m.write(CLAUDE_JSON, `${JSON.stringify(doc, null, 2)}\n`);
    const r = await w.remove();
    expect(r.edited).toEqual([path.join(m.home, '.claude.json')]);
    const left = JSON.parse(m.read(CLAUDE_JSON));
    expect(left.numStartups).toBe(4);
    expect(Object.keys(left.mcpServers)).toEqual(['github', 'governagents', 'playwright']);
  });

  it('a new ~/.claude.json gets a servers map of its own, and remove deletes the file it created', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('user'));
    const plan = await w.plan();
    expect(plan.files.find((f) => f.roles.includes('mcp'))!.mcp).toEqual({ name: 'governagents', createdMap: true });
    await w.apply(plan);
    expect(JSON.parse(m.read(CLAUDE_JSON))).toEqual({ mcpServers: { governagents: want(m.binary) } });
    expect((await w.remove()).deleted).toContain(path.join(m.home, '.claude.json'));
    expect(existsSync(path.join(m.home, '.claude.json'))).toBe(false);
    // an existing file without mcpServers: the map is ours, and goes once empty
    m.write(CLAUDE_JSON, '{\n  "numStartups": 1\n}\n');
    await w.apply(await w.plan());
    m.write(CLAUDE_JSON, m.read(CLAUDE_JSON).replace('"numStartups": 1', '"numStartups": 2'));
    expect((await w.remove()).edited).toEqual([path.join(m.home, '.claude.json')]);
    expect(m.read(CLAUDE_JSON)).toBe('{\n  "numStartups": 2\n}\n');
  });

  it('replaces a hand-made registration of this binary and an older binary path in place; never a server that is not ours', async () => {
    m = testMachine();
    m.write(CLAUDE_JSON, `${JSON.stringify({ mcpServers: { mine: { command: m.binary, args: ['mcp', '--runtime', 'claude-code'] }, other: { command: '/opt/other/swayantra', args: ['mcp'] } } }, null, 2)}\n`);
    const w = writerFor('claude-code', m.env('user'));
    const plan = await w.plan();
    const f = plan.files.find((x) => x.roles.includes('mcp'))!;
    expect(f.mcp!.name).toBe('mine');
    expect(f.replaced).toEqual([`${m.binary} mcp --runtime claude-code`]);
    await w.apply(plan);
    expect(JSON.parse(m.read(CLAUDE_JSON)).mcpServers).toEqual({ mine: want(m.binary), other: { command: '/opt/other/swayantra', args: ['mcp'] } });
    // the binary moved: the old entry is known from the index and replaced in place
    const moved = path.join(m.home, '.governagents/bin/swayantra-2');
    writeFileSync(moved, '#!/bin/sh\n', { mode: 0o755 });
    const w2 = writerFor('claude-code', m.env('user', { binary: moved }));
    const plan2 = await w2.plan();
    expect(plan2.files.find((x) => x.roles.includes('mcp'))!.replaced).toEqual([`/usr/bin/env -i ${m.binary} mcp --runtime claude-code --tool-timeout 600`]);
    await w2.apply(plan2);
    expect(JSON.parse(m.read(CLAUDE_JSON)).mcpServers.mine).toEqual(want(moved));
    // the original held our hand-made entry, so remove edits; the other binary's entry stays
    await w2.remove();
    expect(JSON.parse(m.read(CLAUDE_JSON)).mcpServers).toEqual({ other: { command: '/opt/other/swayantra', args: ['mcp'] } });
  });

  it('refuses when both names belong to the user\'s own servers; mcpBridge: false leaves the file alone', async () => {
    m = testMachine();
    const theirs = `${JSON.stringify({ mcpServers: { governagents: { url: 'https://a' }, 'governagents-bridge': { url: 'https://b' } } }, null, 2)}\n`;
    m.write(CLAUDE_JSON, theirs);
    expect(await errCode(writerFor('claude-code', m.env('user')).plan())).toBe('conflict');
    const off = writerFor('claude-code', m.env('user', { mcpBridge: false }));
    const plan = await off.plan();
    expect(plan.files.map((f) => f.id)).toEqual(['claude-code.settings.user']);
    await off.apply(plan);
    expect(m.read(CLAUDE_JSON)).toBe(theirs);
    expect((await off.verify()).checks.map((c) => c.id)).not.toContain('mcp');
    m.write(CLAUDE_JSON, '{ "mcpServers": [] }');
    expect(await errCode(writerFor('claude-code', m.env('user')).plan())).toBe('unparsable');
  });

  it('verify: the entry as written, a changed one, a missing one and a duplicate', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    expect((await w.verify()).checks.find((c) => c.id === 'mcp')).toMatchObject({ ok: true, detail: `mcpServers.governagents runs /usr/bin/env -i ${m.binary} mcp --runtime claude-code --tool-timeout 600` });
    const doc = JSON.parse(m.read(CLAUDE_JSON));
    doc.mcpServers.governagents.timeout = 60_000;
    doc.mcpServers.extra = { command: m.binary, args: ['mcp', '--runtime', 'cursor'] };
    m.write(CLAUDE_JSON, JSON.stringify(doc));
    const bad = await w.verify();
    expect(bad.checks.filter((c) => !c.ok).map((c) => c.id)).toEqual(['mcp', 'duplicate:mcp']);
    m.write(CLAUDE_JSON, '{}');
    expect((await w.verify()).checks.find((c) => c.id === 'mcp')).toMatchObject({ ok: false, detail: 'mcpServers has no governagents mcp entry' });
  });

  it('repo mode: .mcp.json names ${HOME}/.governagents/bin/governagents, never this machine\'s path, and the user\'s servers stay', async () => {
    m = testMachine();
    m.write('.mcp.json', '{\n  "mcpServers": {\n    "db": { "command": "npx", "args": ["db-mcp"] }\n  }\n}\n');
    const w = writerFor('claude-code', m.env('repo'));
    await w.apply(await w.plan());
    const text = m.read('.mcp.json');
    expect(text).not.toContain(m.home);
    expect(JSON.parse(text).mcpServers).toEqual({ db: { command: 'npx', args: ['db-mcp'] }, governagents: { type: 'stdio', command: '/usr/bin/env', args: ['-i', '${HOME}/.governagents/bin/governagents', 'mcp', '--runtime', 'claude-code', '--tool-timeout', '600'], timeout: 600_000 } });
    expect((await w.plan()).changed).toBe(false);
    expect((await w.remove()).restored).toContain(path.join(m.project, '.mcp.json'));
    expect(m.read('.mcp.json')).toBe('{\n  "mcpServers": {\n    "db": { "command": "npx", "args": ["db-mcp"] }\n  }\n}\n');
  });
});
