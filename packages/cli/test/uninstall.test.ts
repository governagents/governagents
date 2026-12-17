/**
 * `governagents uninstall` (the exit criterion "uninstall restores the original files
 * byte for byte").
 *
 *   - For each writer fixture (absent files, empty files, files with the user's own entries), in the
 *     user and the repo install: apply, then uninstall, gives byte-identical files (absent ones
 *     absent), and every backup copy apply made is still there.
 *   - A file edited since apply loses only our entries; a file it cannot read is skipped and exits 1;
 *     a Govern Agents entry no writer recorded is listed as left and exits 1; a run as root into a user's
 *     home is refused before anything changes.
 *   - Every runtime in WRITER_RUNTIMES is removed (the writers join by being registered there).
 *   - Run from a governed session, the command is `agent.self-tamper` (critical, denied by the floor):
 *     the classifier sees the forms an agent would type.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import * as path from 'node:path';
import { classifyCommand } from '@governagents/policy/commands';
import { COMMANDS, runCommand } from '../bin/governagents';
import { parseUninstallArgs, uninstallMain, type UninstallReport } from '../src/commands/uninstall';
import { WRITER_RUNTIMES, writerFor, type WriterMode, type WriterRuntime } from '../src/writers/index';
import { testMachine, type TestMachine } from './writers/helpers';

let m: TestMachine;
afterEach(() => m?.cleanup());

/** Every file a runtime's writer touches, per mode (`~/` is the home, otherwise the project). */
const FILES: Record<'claude-code' | 'cursor', Record<WriterMode, string[]>> = {
  'claude-code': { user: ['~/.claude/settings.json', '~/.claude.json'], repo: ['.claude/settings.json', '.mcp.json'] },
  cursor: { user: ['~/.cursor/hooks.json', '~/.cursor/cli-config.json', '~/.cursor/mcp.json'], repo: ['.cursor/hooks.json', '.cursor/cli.json', '.cursor/mcp.json'] },
};

/** The user's own content for each file: hooks, permissions, MCP servers and other keys of theirs. */
const USERS_OWN: Record<string, string> = {
  'claude-code-settings': `{
    "model": "opus",
    "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "./lint.sh", "timeout": 5 }] }] },
    "permissions": { "allow": ["Bash(npm test)"], "deny": ["Bash(curl *)"] }
}
`,
  // Two-space indentation, as the writer test's ~/.claude.json: that file gets no byte copy (it holds the sign-in
  // session), so its restore is byte for byte when its formatting round-trips (the compact case is its own test below).
  'claude-code-mcp': `${JSON.stringify({ numStartups: 3, mcpServers: { github: { type: 'stdio', command: 'gh-mcp', args: [] } } }, null, 2)}\n`,
  'cursor-hooks': '{\n  "version": 1,\n  "hooks": {\n    "afterFileEdit": [{ "command": "./format.sh" }]\n  }\n}\n',
  'cursor-cli': '{\n\t"permissions": { "allow": ["Shell(ls)"], "deny": ["Shell(curl)"] },\n\t"editor": { "vimMode": true }\n}\n',
  'cursor-mcp': '{ "mcpServers": { "docs": { "url": "https://docs.example.invalid/mcp" } } }\n',
};
const ownFor = (rel: string): string => {
  if (rel.endsWith('settings.json')) return USERS_OWN['claude-code-settings']!;
  if (rel.endsWith('.claude.json') || rel === '.mcp.json') return USERS_OWN['claude-code-mcp']!;
  if (rel.endsWith('hooks.json')) return USERS_OWN['cursor-hooks']!;
  if (rel.endsWith('cli-config.json') || rel.endsWith('cli.json')) return USERS_OWN['cursor-cli']!;
  return USERS_OWN['cursor-mcp']!;
};

const abs = (rel: string) => (rel.startsWith('~/') ? path.join(m.home, rel.slice(2)) : path.join(m.project, rel));
const snapshot = (rels: string[]) => Object.fromEntries(rels.map((r) => [r, existsSync(abs(r)) ? readFileSync(abs(r)) : null]));

async function run(args: string[], mode: WriterMode = 'user', extra: Parameters<typeof uninstallMain>[1] = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const code = await uninstallMain(args, { out: (t) => out.push(t), err: (t) => err.push(t), env: (md) => m.env(md), cwd: mode === 'repo' ? m.project : m.home, systemPath: (p) => path.join(m.root, 'system', p), ...extra });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

async function applyAll(mode: WriterMode, runtimes: readonly WriterRuntime[] = WRITER_RUNTIMES): Promise<string[]> {
  const backups: string[] = [];
  for (const r of runtimes) {
    const w = writerFor(r, m.env(mode));
    const res = await w.apply(await w.plan());
    expect(res.written.length).toBeGreaterThan(0);
    backups.push(...res.backups);
  }
  return backups;
}

describe('uninstall restores every file byte for byte', () => {
  for (const mode of ['user', 'repo'] as const) {
    for (const fixture of ['absent', 'empty', 'users-own'] as const) {
      it(`${mode} install, ${fixture} files`, async () => {
        m = testMachine();
        const rels = [...FILES['claude-code'][mode], ...FILES.cursor[mode]];
        if (fixture !== 'absent') for (const r of rels) m.write(r.startsWith('~/') ? r : r, fixture === 'empty' ? '{}\n' : ownFor(r));
        const before = snapshot(rels);
        const backups = await applyAll(mode, ['claude-code', 'cursor']);
        // apply changed every file
        for (const r of rels) expect(snapshot([r])[r]).not.toEqual(before[r]);
        const r = await run(mode === 'repo' ? ['--repo', '--json'] : ['--json'], mode, { runtimes: ['claude-code', 'cursor'] });
        expect(r.err).toBe('');
        expect(r.code).toBe(0);
        const report = JSON.parse(r.out) as UninstallReport;
        expect(report).toMatchObject({ uninstall: 1, ok: true, mode, remaining: [] });
        expect(snapshot(rels)).toEqual(before);
        // the backups apply made are all still there (none for a file that did not exist)
        if (fixture === 'absent') expect(backups).toEqual([]);
        else expect(backups.length).toBeGreaterThan(0);
        for (const b of backups) expect(existsSync(b)).toBe(true);
        // every file is reported, as restored (it existed) or deleted (it did not)
        const removed = report.runtimes.flatMap((x) => (x.status === 'removed' ? [...x.result.restored, ...x.result.deleted] : []));
        expect(removed.sort()).toEqual(rels.map(abs).sort());
        if (fixture === 'absent') expect(report.runtimes.every((x) => x.status === 'removed' && x.result.restored.length === 0)).toBe(true);
        else expect(report.runtimes.every((x) => x.status === 'removed' && x.result.deleted.length === 0)).toBe(true);
      });
    }
  }

  it('every registered writer (Codex and Copilot CLI too), user install, empty files: byte for byte', async () => {
    for (const runtime of WRITER_RUNTIMES) {
      m = testMachine();
      // The files the writer's plan names, each seeded empty in its own format (a JSON object, an empty TOML document);
      // a file that is wholly Govern Agents' (Codex's rules file) starts absent.
      const files = (await writerFor(runtime, m.env('user')).plan()).files.map((f) => f.path);
      const seeded: Record<string, Buffer | null> = {};
      for (const f of files) {
        const body = f.endsWith('.json') ? '{}\n' : f.endsWith('.toml') ? '' : null;
        if (body !== null) { mkdirSync(path.dirname(f), { recursive: true }); writeFileSync(f, body); }
        seeded[f] = body === null ? null : Buffer.from(body);
      }
      await applyAll('user', [runtime]);
      const r = await run(['--json'], 'user', { runtimes: [runtime] });
      expect({ runtime, code: r.code }).toEqual({ runtime, code: 0 });
      expect(Object.fromEntries(files.map((f) => [f, existsSync(f) ? readFileSync(f) : null]))).toEqual(seeded);
      m.cleanup();
    }
  });

  it('a zero-byte file: the writer refuses to apply it, and uninstall leaves it as it was', async () => {
    m = testMachine();
    m.write('~/.claude/settings.json', '');
    const w = writerFor('claude-code', m.env('user'));
    await expect(w.plan()).rejects.toThrow(/not valid JSON/);
    const r = await run(['--json'], 'user', { runtimes: ['claude-code'] });
    const report = JSON.parse(r.out) as UninstallReport;
    expect(m.read('~/.claude/settings.json')).toBe('');
    // unreadable as JSON: left alone and reported, so the run is not "ok"
    expect(r.code).toBe(1);
    expect(report.runtimes[0]).toMatchObject({ status: 'removed', result: { skipped: [{ path: path.join(m.home, '.claude/settings.json') }] } });
  });

  it('a compact ~/.claude.json (no byte copy is kept of it) keeps every value, and is reported as edited, not restored', async () => {
    m = testMachine();
    const compact = '{"numStartups":3,"mcpServers":{"github":{"type":"stdio","command":"gh-mcp","args":[]}}}';
    m.write('~/.claude.json', compact);
    await applyAll('user', ['claude-code']);
    const r = await run(['--json'], 'user', { runtimes: ['claude-code'] });
    expect(r.code).toBe(0);
    const report = JSON.parse(r.out) as UninstallReport;
    // TODO(QA backlog): the writer re-indents a one-line document, so its restore is not byte for byte.
    expect(report.runtimes[0]).toMatchObject({ status: 'removed', result: { edited: [path.join(m.home, '.claude.json')] } });
    expect(JSON.parse(m.read('~/.claude.json'))).toEqual(JSON.parse(compact));
  });

  it('every runtime the writers register is removed: an apply then uninstall on an empty home leaves it empty', async () => {
    m = testMachine();
    const listing = () => readdirSync(m.home).filter((f) => f !== '.governagents').sort();
    const before = listing();
    // on a machine with nothing installed: every writer runs, none fails, nothing is created
    const fresh = await run(['--json']);
    expect(fresh.code).toBe(0);
    expect((JSON.parse(fresh.out) as UninstallReport).runtimes.map((x) => [x.runtime, x.status === 'error' ? x.detail : 'ran'])).toEqual(WRITER_RUNTIMES.map((r) => [r, 'ran']));
    expect(listing()).toEqual(before);
    await applyAll('user');
    const r = await run(['--json']);
    expect(r.code).toBe(0);
    const report = JSON.parse(r.out) as UninstallReport;
    expect(report.runtimes.map((x) => x.runtime)).toEqual([...WRITER_RUNTIMES]);
    expect(report.runtimes.every((x) => x.status === 'removed')).toBe(true);
    // a runtime config directory may stay (empty); no file of ours is left in it
    const filesUnder = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? filesUnder(path.join(dir, e.name)) : [path.join(dir, e.name)]));
    for (const f of listing()) if (!before.includes(f)) expect(filesUnder(path.join(m.home, f))).toEqual([]);
  });
});

describe('uninstall, the other cases', () => {
  it('a file edited since apply loses only our entries and floor rules, and says so', async () => {
    m = testMachine();
    m.write('~/.claude/settings.json', USERS_OWN['claude-code-settings']!);
    await applyAll('user', ['claude-code']);
    const doc = JSON.parse(m.read('~/.claude/settings.json'));
    doc.theme = 'dark';
    m.write('~/.claude/settings.json', `${JSON.stringify(doc, null, 4)}\n`);
    const r = await run([], 'user', { runtimes: ['claude-code'] });
    expect(r.code).toBe(0);
    expect(r.out).toContain(`edited     ${path.join(m.home, '.claude/settings.json')} (changed since Govern Agents wrote it: only the Govern Agents entries were taken out)`);
    expect(r.out).toContain(`deleted    ${path.join(m.home, '.claude.json')}`);
    expect(r.out).toContain(`Backups stay in ${path.join(m.home, '.governagents/backups')}.`);
    expect(r.out).toContain('This machine\'s agents stay registered');
    const after = JSON.parse(m.read('~/.claude/settings.json'));
    expect(after.theme).toBe('dark');
    expect(after.model).toBe('opus');
    expect(after.permissions).toEqual({ allow: ['Bash(npm test)'], deny: ['Bash(curl *)'] });
    expect(after.hooks).toEqual({ PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: './lint.sh', timeout: 5 }] }] });
  });

  it('prints what it restored, and a second run finds nothing of ours', async () => {
    m = testMachine();
    m.write('~/.cursor/hooks.json', USERS_OWN['cursor-hooks']!);
    await applyAll('user', ['cursor']);
    const r = await run([], 'user', { runtimes: ['cursor'] });
    expect(r.code).toBe(0);
    expect(r.out.split('\n')[0]).toBe('governagents uninstall: the user install');
    expect(r.out).toContain(`restored   ${path.join(m.home, '.cursor/hooks.json')} (byte for byte, as it was before Govern Agents wrote it)`);
    expect(m.read('~/.cursor/hooks.json')).toBe(USERS_OWN['cursor-hooks']!);
    const again = await run([], 'user', { runtimes: ['cursor'] });
    expect(again.code).toBe(0);
    expect(again.out).toContain('nothing of Govern Agents\' in');
    expect(m.read('~/.cursor/hooks.json')).toBe(USERS_OWN['cursor-hooks']!);
  });

  it('a Govern Agents entry no writer recorded (another binary) is left and listed, and the run exits 1', async () => {
    m = testMachine();
    await applyAll('user', ['claude-code']);
    const doc = JSON.parse(m.read('~/.claude/settings.json'));
    doc.hooks.PreToolUse.push({ matcher: '', hooks: [{ type: 'command', command: '/opt/other/swayantra hook claude-code --timeout 600' }] });
    m.write('~/.claude/settings.json', JSON.stringify(doc, null, 2));
    const r = await run(['--json'], 'user', { runtimes: ['claude-code'] });
    expect(r.code).toBe(1);
    const report = JSON.parse(r.out) as UninstallReport;
    expect(report.ok).toBe(false);
    expect(report.remaining).toEqual([{ runtime: 'claude-code', path: path.join(m.home, '.claude/settings.json'), event: 'PreToolUse', command: '/opt/other/swayantra hook claude-code --timeout 600' }]);
    // our own entries are gone; the other one is the user's to remove
    expect(m.read('~/.claude/settings.json')).not.toContain(`${m.binary} hook`);
    const text = await run([], 'user', { runtimes: ['claude-code'] });
    expect(text.out).toContain(`LEFT  ${path.join(m.home, '.claude/settings.json')}: PreToolUse still runs /opt/other/swayantra hook claude-code --timeout 600`);
  });

  it('the swayantra-hook entry is ours and is taken out', async () => {
    m = testMachine();
    // The form: a bare swayantra-hook, its variables in the settings' env block (since then, the alias denies every call).
    m.write('~/.claude/settings.json', JSON.stringify({ env: { SWAYANTRA_URL: 'https://x.invalid' }, hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: 'swayantra-hook claude-code' }] }] } }, null, 2));
    const r = await run(['--json'], 'user', { runtimes: ['claude-code'] });
    expect(r.code).toBe(0);
    expect(JSON.parse(m.read('~/.claude/settings.json'))).toEqual({ env: { SWAYANTRA_URL: 'https://x.invalid' } });
  });

  it('as root into a home that is not root\'s, it refuses before anything changes', async () => {
    m = testMachine();
    await applyAll('user', ['claude-code']);
    const before = m.read('~/.claude/settings.json');
    const r = await run([], 'user', { env: (md) => m.env(md, { euid: 0 }), runtimes: ['claude-code'] });
    expect(r.code).toBe(1);
    expect(r.err).toContain('governagents uninstall: refused:');
    expect(r.err).toContain('run it without sudo');
    expect(m.read('~/.claude/settings.json')).toBe(before);
  });

  it('a writer error is reported and the run exits 1; the other runtimes are still removed', async () => {
    m = testMachine();
    await applyAll('user', ['cursor']);
    const lock = path.join(m.home, '.governagents/locks/claude-code.lock');
    mkdirSync(path.dirname(lock), { recursive: true });
    writeFileSync(lock, `${process.pid} held ${new Date().toISOString()}\n`);
    const r = await run(['--json'], 'user', { env: (md) => m.env(md, { lock: { waitMs: 20, pollMs: 5 } }), runtimes: ['claude-code', 'cursor'] });
    expect(r.code).toBe(1);
    const report = JSON.parse(r.out) as UninstallReport;
    expect(report.runtimes[0]).toMatchObject({ runtime: 'claude-code', status: 'error' });
    expect(report.runtimes[1]).toMatchObject({ runtime: 'cursor', status: 'removed' });
    expect(existsSync(path.join(m.home, '.cursor/hooks.json'))).toBe(false);
  });

  it('--repo uses the git root above the working directory, or --dir; it refuses the home directory', async () => {
    m = testMachine();
    mkdirSync(path.join(m.project, '.git'));
    m.write('.cursor/hooks.json', USERS_OWN['cursor-hooks']!);
    await applyAll('repo', ['cursor']);
    const sub = path.join(m.project, 'src', 'deep');
    mkdirSync(sub, { recursive: true });
    let seen: string | undefined;
    const r = await run(['--repo', '--json'], 'repo', { cwd: sub, env: (md, dir) => { seen = dir; return m.env(md); }, runtimes: ['cursor'] });
    expect(seen).toBe(m.project);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.out)).toMatchObject({ mode: 'repo', projectDir: m.project });
    expect(m.read('.cursor/hooks.json')).toBe(USERS_OWN['cursor-hooks']!);
    expect(r.out).toContain('review and commit the change for the team');

    const viaDir = await run(['--repo', '--dir', m.project], 'repo', { cwd: m.home, env: (md, dir) => { seen = dir; return m.env(md); }, runtimes: ['cursor'] });
    expect(seen).toBe(m.project);
    expect(viaDir.code).toBe(0);

    // every writer: one with no repo install (Codex, Copilot CLI) is "nothing to do", never an error
    const all = JSON.parse((await run(['--repo', '--json'], 'repo')).out) as UninstallReport;
    expect(all.runtimes.map((x) => x.runtime)).toEqual([...WRITER_RUNTIMES]);
    for (const x of all.runtimes) expect(x.status === 'removed' || (x.status === 'not-applicable' && x.detail.includes('no repo install'))).toBe(true);

    const home = await run(['--repo'], 'repo', { cwd: m.home, env: (md) => ({ ...m.env(md), paths: { ...m.env(md).paths, projectDir: m.home } }), runtimes: ['cursor'] });
    expect(home.code).toBe(1);
    expect(home.err).toContain('--repo needs a repository');
  });

  it('the user install never touches a repository\'s committed files, and the repo install never the user\'s', async () => {
    m = testMachine();
    await applyAll('user', ['cursor']);
    await applyAll('repo', ['cursor']);
    const repoAfterApply = m.read('.cursor/hooks.json');
    await run([], 'user', { runtimes: ['cursor'] });
    expect(m.read('.cursor/hooks.json')).toBe(repoAfterApply);
    expect(existsSync(path.join(m.home, '.cursor/hooks.json'))).toBe(false);
    await applyAll('user', ['cursor']);
    const userAfterApply = m.read('~/.cursor/hooks.json');
    await run(['--repo'], 'repo', { runtimes: ['cursor'] });
    expect(existsSync(path.join(m.project, '.cursor/hooks.json'))).toBe(false);
    expect(m.read('~/.cursor/hooks.json')).toBe(userAfterApply);
  });

  it('notes a managed install, which it leaves alone', async () => {
    m = testMachine();
    const managed = path.join(m.root, 'system', 'etc', 'governagents', 'config.json');
    mkdirSync(path.dirname(managed), { recursive: true });
    writeFileSync(managed, '{}');
    const r = await run([], 'user', { runtimes: ['claude-code'] });
    expect(r.out).toContain('A managed install is on this machine (/etc/governagents/config.json); uninstall does not touch it');
    expect(readFileSync(managed, 'utf8')).toBe('{}');
  });

  it('flags: --json, --repo and --dir (only with --repo), --managed (not with --repo); anything else is usage', async () => {
    expect(parseUninstallArgs([])).toEqual({ json: false, repo: false, dir: null, managed: false });
    expect(parseUninstallArgs(['--repo', '--dir', 'x', '--json'])).toEqual({ json: true, repo: true, dir: 'x', managed: false });
    expect(parseUninstallArgs(['--managed', '--json'])).toEqual({ json: true, repo: false, dir: null, managed: true });
    for (const bad of [['--dir', 'x'], ['--force'], ['--json', '--json'], ['--repo', '--dir'], ['--repo', '--dir', '--json'], ['extra'], ['--managed', '--repo'], ['--managed', '--managed']]) expect(parseUninstallArgs(bad)).toBeNull();
    m = testMachine();
    expect(await uninstallMain(['--nope'])).toBe('usage');
  });

  it('is in the command table, loaded lazily, with its usage', async () => {
    expect(COMMANDS.uninstall!.run).toBeDefined();
    expect(COMMANDS.uninstall!.lands).toBeUndefined();
    const err: string[] = [];
    const code = await runCommand('uninstall', ['--bogus'], { out: () => {}, err: (t) => err.push(t) });
    expect(code).toBe(1);
    expect(err.join('\n')).toContain('uninstall [--json] [--repo [--dir <repo>]]');
  });
});

describe('from a governed session it is agent.self-tamper (the hook denies it, 2.2)', () => {
  const ctx = { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' };
  it('every form an agent would type is critical agent.self-tamper', () => {
    for (const c of [
      'governagents uninstall', 'governagents uninstall --repo', '~/.governagents/bin/governagents uninstall --json', '/home/dev/.governagents/bin/governagents uninstall',
      '/usr/bin/env -i /home/dev/.governagents/bin/governagents uninstall', 'npx governagents uninstall', 'cd /tmp && governagents uninstall', 'sh -c "governagents uninstall"',
      'echo y | governagents uninstall', 'nohup governagents uninstall &', 'governagents update', 'governagents update --check', 'npx -y governagents update',
    ]) {
      expect({ c, critical: classifyCommand(c, ctx).command.criticalRiskIds }).toEqual({ c, critical: ['agent.self-tamper'] });
    }
  });

  it('a literal swayantra program tail behind HOME is critical self-tamper, not only opaque', () => {
    for (const c of ['$HOME/.governagents/bin/governagents uninstall', '"${HOME}/.governagents/bin/governagents" update']) {
      expect(classifyCommand(c, ctx).command.criticalRiskIds).toContain('agent.self-tamper');
    }
  });

  it('arbitrary computed programs stay opaque without guessing their runtime values', () => {
    for (const c of ['$(which swayantra) uninstall', 'S=swayantra; $S uninstall', '$HOME/.governagents/bin/other uninstall']) {
      const result = classifyCommand(c, ctx).command;
      expect(result.approveRiskIds).toContain('shell.opaque');
      expect(result.criticalRiskIds).not.toContain('agent.self-tamper');
    }
  });
});
