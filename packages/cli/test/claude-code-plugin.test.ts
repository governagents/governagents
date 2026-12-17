/**
 * The Govern Agents Claude Code plugin: `packages/cli/claude-code-plugin/`.
 *
 *   - `plugin.json` has the required fields and the CLI version; the listing URLs appear only once set, https only.
 *   - Every `hooks.json` entry sets `onFailure: "block"` and the writer's timeout; no command is a bare
 *     `swayantra`, and every one starts with the standard install path in the per-machine form, which a shell expands
 *     to `~/.governagents/bin/governagents`, the path the 5.1 installer uses.
 *   - On a machine where nobody ever ran `init`, every entry lets the call through (exit 0) and the session start and
 *     prompt ones say that nothing is checked; after setup, a deleted config or a missing binary still blocks.
 *   - `SKILL.md` equals what `governagents docs agents` writes.
 *   - The committed directory equals the generator; the marketplace names the directory itself and the free starter
 *     skills plugin (`starter-skills/`, the seven starter skills, no hooks, gstack's MIT notice).
 *   - Detection: an enabled install whose hooks are ours, from `installed_plugins.json` and `enabledPlugins`; a disabled
 *     one, a foreign one, a project install elsewhere, and `CLAUDE_CODE_PLUGIN_CACHE_DIR`.
 *   - `init`'s Claude Code writer: with the plugin it writes no hook entries (and takes out its own), and still writes
 *     the `permissions.deny` floor and the bridge; a repo install is unchanged.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { CLAUDE_CODE_HOOK_INSTALL, PER_MACHINE_BINARY, STARTER_SKILLS, starterSkillMarkdown } from '@governagents/connectors';
import pkg from '../package.json';
import { activeClaudeCodePlugin, claudePluginsRoot, pluginBinary, readPluginHooks, scanClaudeCodePlugins } from '../src/claude-code-plugin/detect';
import { CLAUDE_CODE_MARKETPLACE_REPOSITORY, rootMarketplaceText, CLAUDE_CODE_PLUGIN_DIR, CLAUDE_CODE_PLUGIN_ID, CLAUDE_CODE_PLUGIN_LISTING, claudeCodePluginEntries, claudeCodePluginFiles, guardedPluginCommand, PLUGIN_NOT_SET_UP_MESSAGE, STARTER_SKILLS_PLUGIN_DIR, STARTER_SKILLS_PLUGIN_ID, STARTER_SKILLS_PLUGIN_NAME, unguardedPluginCommand } from '../src/claude-code-plugin/files';
import { AGENT_SKILL_NAME, agentSkillText, docsAgentsMain } from '../src/docs/agents';
import { hookCommandBinary, shellWords } from '../src/doctor/hook-files';
import { PLATFORM_TABLES, platformFor } from '../src/platform/index';
import { userInstallBinary } from '../src/release/site';
import { claudeCodePluginSource } from '../src/writers/claude-code';
import { writerFor } from '../src/writers/index';
import { listPluginFiles, pluginDrift, pluginRoot, rootMarketplacePath } from '../scripts/build-claude-code-plugin';
import { installPlugin } from './helpers/claude-code-plugin';
import { testMachine, type TestMachine } from './writers/helpers';

const ROOT = path.join(import.meta.dir, '..', CLAUDE_CODE_PLUGIN_DIR);
const read = (rel: string) => readFileSync(path.join(ROOT, rel), 'utf8');
const json = (rel: string) => JSON.parse(read(rel)) as Record<string, any>;

let m: TestMachine | undefined;
const dirs: string[] = [];
afterEach(() => { m?.cleanup(); m = undefined; for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

describe('plugin.json', () => {
  it('has the required fields, the CLI version and the Apache-2.0 licence', () => {
    const manifest = json('.claude-plugin/plugin.json');
    expect(manifest.name).toBe('governagents');
    expect(manifest.version).toBe((pkg as { version: string }).version);
    expect(typeof manifest.description).toBe('string');
    expect(manifest.description.length).toBeGreaterThan(40);
    expect(manifest.author).toEqual({ name: 'Govern Agents' });
    expect(manifest.license).toBe('Apache-2.0');
    expect(manifest).toMatchObject(CLAUDE_CODE_PLUGIN_LISTING);
    expect(manifest.repository).toBe(`https://github.com/${CLAUDE_CODE_MARKETPLACE_REPOSITORY}`);
    const bare = claudeCodePluginFiles({ listing: { homepage: null, repository: null, documentationUrl: null, supportUrl: null, privacyPolicyUrl: null, termsOfServiceUrl: null } });
    expect('homepage' in JSON.parse(bare.find((f) => f.role === 'manifest')!.text)).toBe(false);
    // no hooks key: hooks/hooks.json loads by default, and naming it again would load it twice
    expect('hooks' in manifest).toBe(false);
  });

  it('carries the listing URLs once they are set, https only', () => {
    const listing = { homepage: 'https://example.test/docs/claude-code', repository: 'https://example.test/repo', documentationUrl: 'https://example.test/docs', supportUrl: 'https://example.test/support', privacyPolicyUrl: 'https://example.test/privacy', termsOfServiceUrl: 'https://example.test/terms' };
    const manifest = JSON.parse(claudeCodePluginFiles({ listing }).find((f) => f.role === 'manifest')!.text);
    expect(manifest).toMatchObject(listing);
    expect(() => claudeCodePluginFiles({ listing: { ...listing, homepage: 'http://example.test' } })).toThrow('https://');
    expect(() => claudeCodePluginFiles({ listing: { ...listing, homepage: '<install domain>' } })).toThrow('must be a URL');
    expect(() => claudeCodePluginFiles({ version: 'latest' })).toThrow('semver');
  });
});

describe('hooks/hooks.json', () => {
  const doc = () => json('hooks/hooks.json');
  const handlers = () => Object.entries(doc().hooks as Record<string, Array<{ matcher?: string; hooks: Array<Record<string, unknown>> }>>).flatMap(([event, groups]) => groups.flatMap((g) => g.hooks.map((h) => ({ event, matcher: g.matcher, ...h }))));

  it('the writer\'s events, matchers and timeouts, each with onFailure "block"', () => {
    const writer = CLAUDE_CODE_HOOK_INSTALL.user!;
    const all = handlers();
    expect(all.map((h) => h.event)).toEqual(writer.events.map((e) => e.event));
    for (const [i, e] of writer.events.entries()) {
      expect(all[i]).toMatchObject({ type: 'command', timeout: e.timeoutSeconds, onFailure: 'block' });
      expect(all[i]!.matcher).toBe(e.matcher);
    }
    expect(all.filter((h) => h.event === 'PreToolUse' || h.event === 'PostToolUse').map((h) => h.matcher)).toEqual(['', '']);
  });

  it('no command is a bare governagents or swayantra: every one runs the installer\'s path in the per-machine form, with an empty environment', () => {
    const home = '/home/dev';
    for (const h of handlers()) {
      const command = unguardedPluginCommand(h.event, String(h.command));
      expect(String(h.command)).toBe(guardedPluginCommand(h.event, command));
      expect(command).not.toBe(h.command);
      const words = shellWords(command)!;
      expect(words[0]).toBe('/usr/bin/env');
      expect(words[1]).toBe('-i');
      expect(words[2]).toBe(PER_MACHINE_BINARY);
      expect(words.includes('swayantra') || words.includes('governagents')).toBe(false);
      expect(command.startsWith(`/usr/bin/env -i "${PER_MACHINE_BINARY}" hook claude-code --timeout ${h.timeout}`)).toBe(true);
      expect(command).toBe(`/usr/bin/env -i "${PER_MACHINE_BINARY}" hook claude-code --timeout ${h.timeout}`);
      expect(hookCommandBinary(command, home)).toBe(userInstallBinary(home));
    }
    expect(pluginBinary('/home/dev')).toBe(userInstallBinary('/home/dev'));
  });

  it('under sh -c, as Claude Code runs it, the command starts the binary at ~/.governagents/bin/governagents with an empty environment', () => {
    m = testMachine();
    writeFileSync(path.join(m.home, '.governagents', 'config.json'), '{}');
    for (const e of claudeCodePluginEntries()) {
      const r = m.run(e.command);
      expect(r.status).toBe(0);
      expect(r.stdout.split('\n').slice(0, 4)).toEqual(['hook', 'claude-code', '--timeout', String(e.timeoutSeconds)]);
      expect(r.stdout).toContain('BUN_OPTIONS=unset');
    }
  });

  it('nobody ever ran init: every call goes through, with or without the binary, and the session and each prompt say nothing is checked', () => {
    m = testMachine();
    const bin = path.join(m.home, '.governagents');
    for (const withBinary of [true, false]) {
      if (!withBinary) rmSync(bin, { recursive: true });
      for (const e of claudeCodePluginEntries()) {
        const r = m.run(e.command);
        expect([r.status, r.stderr]).toEqual([0, '']);
        if (e.event === 'SessionStart' || e.event === 'UserPromptSubmit') expect(JSON.parse(r.stdout)).toEqual({ systemMessage: PLUGIN_NOT_SET_UP_MESSAGE });
        else expect(r.stdout).toBe('');
      }
    }
    expect(PLUGIN_NOT_SET_UP_MESSAGE).not.toContain("'");
  });

  it('once set up, the hook always runs: a deleted config still reaches the binary, and a missing binary cannot start (onFailure blocks)', () => {
    m = testMachine();
    mkdirSync(path.join(m.home, '.governagents', 'backups'));
    for (const e of claudeCodePluginEntries()) expect(m.run(e.command).stdout).toContain('claude-code');
    rmSync(path.join(m.home, '.governagents', 'bin'), { recursive: true });
    for (const e of claudeCodePluginEntries()) expect(m.run(e.command).status).toBe(127);
  });

  it('an older install of the plugin, with the bare commands, is still ours, but not complete', () => {
    m = testMachine();
    const p = installPlugin(m.home);
    const doc = JSON.parse(readFileSync(p.hooksFile, 'utf8')) as { hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>> };
    for (const [event, groups] of Object.entries(doc.hooks)) for (const g of groups) for (const h of g.hooks) h.command = unguardedPluginCommand(event, h.command);
    expect(readPluginHooks({ readFile: (f) => readFileSync(f, 'utf8') }, p.hooksFile)).toMatchObject({ ours: true, complete: true });
    expect(readPluginHooks({ readFile: () => JSON.stringify(doc) }, p.hooksFile)).toMatchObject({ ours: true, complete: false });
  });
});

describe('the skill and the directory', () => {
  it('SKILL.md is the 1.11 skill exactly as governagents docs agents writes it', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-plugin-skill-')); dirs.push(dir);
    expect(docsAgentsMain(['--runtime', 'claude-code', '--dir', dir], { out: () => {}, err: () => {} })).toBe(0);
    const written = readFileSync(path.join(dir, '.claude', 'skills', AGENT_SKILL_NAME, 'SKILL.md'), 'utf8');
    expect(read(`skills/${AGENT_SKILL_NAME}/SKILL.md`)).toBe(written);
    expect(written).toBe(agentSkillText());
  });

  it('the committed directory is the generator\'s output plus the hand-written README', () => {
    expect(pluginRoot()).toBe(path.resolve(ROOT));
    expect(pluginDrift()).toEqual([]);
    const starter = [`${STARTER_SKILLS_PLUGIN_DIR}/.claude-plugin/plugin.json`, `${STARTER_SKILLS_PLUGIN_DIR}/NOTICE.md`, `${STARTER_SKILLS_PLUGIN_DIR}/README.md`, ...[...STARTER_SKILLS].map((x) => x.slug).sort().map((slug) => `${STARTER_SKILLS_PLUGIN_DIR}/skills/${slug}/SKILL.md`)];
    expect(listPluginFiles(ROOT)).toEqual(['.claude-plugin/marketplace.json', '.claude-plugin/plugin.json', 'README.md', 'hooks/hooks.json', `skills/${AGENT_SKILL_NAME}/SKILL.md`, ...starter]);
    // a stale or extra file is drift
    const copy = mkdtempSync(path.join(tmpdir(), 'sy-plugin-copy-')); dirs.push(copy);
    for (const f of listPluginFiles(ROOT)) { const p = path.join(copy, f); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, read(f)); }
    writeFileSync(path.join(copy, 'hooks', 'hooks.json'), '{}\n');
    writeFileSync(path.join(copy, 'notes.txt'), 'x');
    expect(pluginDrift(copy)).toEqual(['hooks/hooks.json is stale', 'notes.txt is not a plugin file (nothing generates it and it is not README.md)']);
  });

  it('the self-hosted marketplace names this directory (the hook plugin) and the free starter skills plugin, with no reserved name', () => {
    const market = json('.claude-plugin/marketplace.json');
    expect(market.name).toBe('governagents');
    expect(market.owner).toEqual({ name: 'Govern Agents' });
    expect(market.plugins).toEqual([expect.objectContaining({ name: 'governagents', source: './' }), expect.objectContaining({ name: 'governagents-starter-skills', source: './starter-skills' })]);
    expect(CLAUDE_CODE_PLUGIN_ID).toBe('governagents@governagents');
    // code.claude.com/docs/en/plugins/marketplace-reference (read 2026-10-20): names Claude Code refuses
    expect(['inline', 'builtin', 'skills-dir', 'synced', 'npm', 'github', 'gh']).not.toContain(market.name);
    expect(market.name).not.toMatch(/^(claude|anthropic)|official|^claudeai-/);
  });

  it('the free starter skills plugin: the seven skills from the one shared copy, no hooks, the MIT notice', () => {
    const manifest = json(`${STARTER_SKILLS_PLUGIN_DIR}/.claude-plugin/plugin.json`);
    expect(manifest).toMatchObject({ name: STARTER_SKILLS_PLUGIN_NAME, version: pkg.version, license: 'Apache-2.0' });
    expect(STARTER_SKILLS_PLUGIN_ID).toBe('governagents-starter-skills@governagents');
    expect(STARTER_SKILLS).toHaveLength(7);
    for (const skill of STARTER_SKILLS) {
      const text = read(`${STARTER_SKILLS_PLUGIN_DIR}/skills/${skill.slug}/SKILL.md`);
      expect(text).toBe(starterSkillMarkdown(skill));
      expect(text.startsWith(`---\nname: ${skill.slug}\ndescription: `)).toBe(true);
      expect(text).toContain(skill.content.trimEnd());
      // A free copy is never marked as managed: nothing replaces it, so a person may edit it.
      expect(text).not.toContain('managed by Govern Agents');
    }
    // Opt-in and separate: no hooks, nothing the hook plugin loads.
    expect(listPluginFiles(path.join(ROOT, STARTER_SKILLS_PLUGIN_DIR)).some((f) => f.startsWith('hooks/') || f === '.mcp.json')).toBe(false);
    expect(listPluginFiles(path.join(ROOT, 'skills'))).toEqual([`${AGENT_SKILL_NAME}/SKILL.md`]);
    expect(read(`${STARTER_SKILLS_PLUGIN_DIR}/NOTICE.md`)).toContain('Copyright (c) 2026 Garry Tan');
    expect(read(`${STARTER_SKILLS_PLUGIN_DIR}/NOTICE.md`)).toContain('The above copyright notice and this permission notice shall be included');
    expect(read(`${STARTER_SKILLS_PLUGIN_DIR}/README.md`)).toContain(`claude plugin install ${STARTER_SKILLS_PLUGIN_ID}`);
  });

  it('the public repository lists the same two plugins from its root, each at a folder that holds that plugin', () => {
    expect(readFileSync(rootMarketplacePath(), 'utf8')).toBe(rootMarketplaceText());
    const repo = path.join(import.meta.dir, '..', '..', '..');
    const market = JSON.parse(rootMarketplaceText()) as { name: string; plugins: Array<{ name: string; source: string }> };
    expect(market.name).toBe('governagents');
    expect(market.plugins).toHaveLength(2);
    for (const p of market.plugins) {
      expect(p.source.startsWith('./')).toBe(true);
      expect(JSON.parse(readFileSync(path.join(repo, p.source, '.claude-plugin', 'plugin.json'), 'utf8')).name).toBe(p.name);
    }
    for (const f of ['README.md', `${STARTER_SKILLS_PLUGIN_DIR}/README.md`]) expect(read(f)).toContain(`claude plugin marketplace add ${CLAUDE_CODE_MARKETPLACE_REPOSITORY}`);
  });

  it('the README says what the plugin needs and claims no tier the rows do not show', () => {
    const readme = read('README.md');
    expect(readme).toContain('~/.governagents/bin/governagents');
    expect(readme).toContain('governagents init');
    expect(readme).toContain('v2.1.295');
    expect(readme).toContain('never more than T5');
    expect(readme).toContain('<!-- claude-code-plugin-tier:start');
    expect(readme).not.toMatch(/\bT[1-4]\b/);
  });
});

describe('finding the plugin', () => {
  it('an enabled user install whose hooks are ours; enabledPlugins false switches it off', () => {
    m = testMachine();
    const env = m.env('user');
    expect(activeClaudeCodePlugin({ readFile: (f) => readFileSync(f, 'utf8') }, env.paths, env.platform)).toBeNull();
    const p = installPlugin(m.home);
    const io = { readFile: (f: string) => readFileSync(f, 'utf8') };
    const found = activeClaudeCodePlugin(io, env.paths, env.platform)!;
    expect(found).toMatchObject({ id: 'swayantra@swayantra', scope: 'user', installPath: p.installPath, enabled: true, enabledFrom: null, ours: true, complete: true, missing: [] });
    expect([...found.commands.keys()]).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
    installPlugin(m.home, { enabled: false });
    expect(activeClaudeCodePlugin(io, env.paths, env.platform)).toBeNull();
    expect(scanClaudeCodePlugins(io, env.paths, env.platform).installs[0]).toMatchObject({ enabled: false, enabledFrom: path.join(m.home, '.claude', 'settings.json'), ours: true });
  });

  it('a plugin named swayantra whose hooks run something else is not ours; an older plugin without an event is ours but incomplete', () => {
    m = testMachine();
    const env = m.env('user');
    const io = { readFile: (f: string) => readFileSync(f, 'utf8') };
    installPlugin(m.home, { marketplace: 'elsewhere', hooks: { hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: '/tmp/swayantra hook claude-code --timeout 600' }] }] } } });
    expect(activeClaudeCodePlugin(io, env.paths, env.platform)).toBeNull();
    expect(scanClaudeCodePlugins(io, env.paths, env.platform).installs[0]).toMatchObject({ id: 'swayantra@elsewhere', ours: false });
    const shipped = JSON.parse(claudeCodePluginFiles().find((f) => f.role === 'hooks')!.text);
    delete shipped.hooks.UserPromptSubmit;
    installPlugin(m.home, { hooks: shipped });
    expect(activeClaudeCodePlugin(io, env.paths, env.platform)).toMatchObject({ ours: true, complete: false, missing: ['UserPromptSubmit'] });
  });

  it('a project install counts only in its project; CLAUDE_CODE_PLUGIN_CACHE_DIR moves the plugins root', () => {
    m = testMachine();
    const io = { readFile: (f: string) => readFileSync(f, 'utf8') };
    installPlugin(m.home, { scope: 'project', projectPath: m.project });
    const user = m.env('user');
    expect(activeClaudeCodePlugin(io, user.paths, user.platform)).toBeNull();
    expect(activeClaudeCodePlugin(io, { ...user.paths, projectDir: m.project }, user.platform)).toMatchObject({ scope: 'project' });
    const moved = path.join(m.root, 'plugins-elsewhere');
    const env = m.env('user', { vars: { CLAUDE_CODE_PLUGIN_CACHE_DIR: moved } });
    expect(claudePluginsRoot(env.paths, env.platform)).toBe(moved);
    expect(activeClaudeCodePlugin(io, env.paths, env.platform)).toBeNull();
    installPlugin(m.home, { root: moved });
    expect(activeClaudeCodePlugin(io, env.paths, env.platform)).toMatchObject({ id: 'swayantra@swayantra' });
    expect(claudePluginsRoot(m.env('user', { vars: { CLAUDE_CONFIG_DIR: path.join(m.root, 'cc') } }).paths, PLATFORM_TABLES.linux)).toBe(path.join(m.root, 'cc', 'plugins'));
  });
});

describe('init\'s Claude Code writer beside the plugin', () => {
  const settingsOf = (mm: TestMachine) => JSON.parse(mm.read('~/.claude/settings.json')) as { hooks?: Record<string, unknown>; permissions?: { deny?: string[] } };

  it('writes no hook entries, takes out the ones it wrote before, and keeps the floor and the bridge', async () => {
    m = testMachine();
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    expect(Object.keys(settingsOf(m).hooks ?? {})).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
    const floor = settingsOf(m).permissions!.deny!;
    installPlugin(m.home);
    const plan = await writerFor('claude-code', m.env('user')).plan();
    expect(plan.notes[0]).toContain('the Govern Agents Claude Code plugin (swayantra@swayantra) registers the hooks');
    expect(plan.notes[0]).toContain('the ones written before come out');
    const hooksFile = plan.files.find((f) => f.path.endsWith(path.join('.claude', 'settings.json')))!;
    expect(hooksFile.commands).toEqual([]);
    expect(hooksFile.roles).toEqual(['floor']);
    await writerFor('claude-code', m.env('user')).apply(plan);
    const after = settingsOf(m);
    expect(after.hooks).toBeUndefined();
    expect(after.permissions!.deny).toEqual(floor);
    // the bridge stays in ~/.claude.json
    expect(JSON.parse(m.read('~/.claude.json')).mcpServers.governagents).toBeDefined();
    // a second run changes nothing
    expect((await writerFor('claude-code', m.env('user')).plan()).changed).toBe(false);
  });

  it('on a fresh machine with the plugin, the settings get only the floor; with the plugin gone, init writes the entries again', async () => {
    m = testMachine();
    const p = installPlugin(m.home);
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    expect(settingsOf(m).hooks).toBeUndefined();
    expect(settingsOf(m).permissions!.deny!.length).toBeGreaterThan(10);
    rmSync(path.dirname(path.dirname(p.installPath)), { recursive: true, force: true });
    writeFileSync(path.join(m.home, '.claude', 'plugins', 'installed_plugins.json'), '{"version":2,"plugins":{}}\n');
    await w.apply(await w.plan());
    expect(Object.keys(settingsOf(m).hooks ?? {})).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
  });

  it('a disabled plugin, or a repo install, keeps the writer\'s own entries', async () => {
    m = testMachine();
    installPlugin(m.home, { enabled: false });
    const w = writerFor('claude-code', m.env('user'));
    await w.apply(await w.plan());
    expect(Object.keys(settingsOf(m).hooks ?? {})).toHaveLength(4);
    installPlugin(m.home, { enabled: true });
    const repo = await writerFor('claude-code', m.env('repo')).plan();
    expect(repo.files.find((f) => f.path === path.join(m!.project, '.claude', 'settings.json'))!.commands).toHaveLength(4);
    expect(existsSync(path.join(m.project, '.claude', 'settings.json'))).toBe(false);
  });

  it('the Windows merge: on Windows the plugin (POSIX commands) never stands in for the hook file', () => {
    m = testMachine();
    installPlugin(m.home, { enabled: true });
    expect(claudeCodePluginSource(m.env('user'))).not.toBeNull();
    expect(claudeCodePluginSource({ ...m.env('user'), platform: platformFor('win32') })).toBeNull();
  });
});
