/**
 * `governagents rules sync|status` against a fake control plane and a temporary repository and
 * home: the bundle is fetched signed, files are written where each runtime reads them, the team's own text and a skill
 * Govern Agents did not write are left alone, what the bundle drops is removed, and the device reports what it applied.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { generateAgentKeypair, HEADER_AGENT } from '@governagents/agent-identity';
import { agentRulesDigest, RULES_BLOCK_BEGIN, ruleContentHash, type AgentRulesBundleEntry } from '@governagents/connectors';
import { applyRulePlan, realRulesFs, repoSlugFromRemote, rulesMain, signersOf, type RulesDeps } from '../src/commands/rules';
import type { HookConfig } from '../src/hook/config';
import { findUnmanagedSkills, skillNameOf } from '../src/rules/found-skills';
import { syncSigner } from '../src/rules/sync';

const key = generateAgentKeypair();
let dir: string;
let repo: string;
let home: string;
let calls: Array<{ method: string; url: string; headers: Record<string, string>; body: string | null }>;
let entries: AgentRulesBundleEntry[];

const entry = (over: Partial<AgentRulesBundleEntry>): AgentRulesBundleEntry => ({
  ruleSetId: 'set-1', slug: 'payments', name: 'Payments', kind: 'instructions', scope: 'repo', runtimes: [], repoPatterns: ['acme/*'],
  versionId: 'v-1', version: 1, content: 'Ask before touching production.', contentHash: ruleContentHash('Ask before touching production.'), description: null, globs: [], alwaysApply: false, ...over,
});

const config = (): HookConfig => ({
  source: 'user', path: path.join(home, '.governagents', 'config.json'), origin: 'https://cp.example.test', tenant: 'acme', agentId: '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
  keyPath: path.join(home, '.governagents', 'key.pem'), pinnedHost: 'cp.example.test', bundlePublicKeys: [], caFile: null, osUser: 'dev', stateDir: path.join(home, '.governagents'),
} as HookConfig);

function deps(over: Partial<RulesDeps> = {}): RulesDeps & { out: string[] } {
  const out: string[] = [];
  return {
    loadConfig: () => ({ ok: true, config: config() }),
    readKey: () => ({ ok: true, pem: key.privateKeyPem }),
    fetch: async (url, init) => {
      const headers = Object.fromEntries(Object.entries((init.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
      calls.push({ method: init.method ?? 'GET', url, headers, body: (init.body as string | null) ?? null });
      const body = url.endsWith('/rules-bundle') ? { v: 1, digest: agentRulesDigest(entries), entries } : { recorded: true, current: true };
      return { status: 200, headers: new Headers(), text: async () => JSON.stringify(body) };
    },
    fs: realRulesFs,
    homeDir: home,
    cwd: repo,
    platform: 'linux',
    gitRepo: () => ({ slug: 'acme/payments', root: repo }),
    write: (l) => out.push(l),
    warn: (l) => out.push(`WARN ${l}`),
    out,
    ...over,
  } as RulesDeps & { out: string[] };
}

beforeEach(() => {
  dir = mkdtempSync(path.join(os.tmpdir(), 'sy-rules-'));
  repo = path.join(dir, 'repo');
  home = path.join(dir, 'home');
  mkdirSync(repo, { recursive: true });
  mkdirSync(path.join(home, '.governagents'), { recursive: true });
  calls = [];
  entries = [entry({}), entry({ ruleSetId: 'set-2', slug: 'deploy-safely', kind: 'skill', description: 'How we deploy', versionId: 'v-7', version: 3, content: 'Use the deploy tool.' })];
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('governagents rules sync', () => {
  it('fetches the bundle signed, writes each runtime\'s files, keeps the team\'s text and reports what it applied', async () => {
    writeFileSync(path.join(repo, 'CLAUDE.md'), '# Team notes\n\nUse pnpm.\n');
    const d = deps();
    expect(await rulesMain(['sync', '--runtime', 'claude-code,codex'], d)).toBe(0);

    const get = calls.find((c) => c.url.endsWith('/t/acme/agent/rules-bundle'))!;
    expect(get.method).toBe('GET');
    expect(get.headers[HEADER_AGENT.toLowerCase()]).toBe(config().agentId);
    const claude = readFileSync(path.join(repo, 'CLAUDE.md'), 'utf8');
    expect(claude).toContain('# Team notes');
    expect(claude).toContain(RULES_BLOCK_BEGIN);
    expect(claude).toContain('Ask before touching production.');
    expect(readFileSync(path.join(repo, 'AGENTS.md'), 'utf8')).toContain('Ask before touching production.');
    expect(readFileSync(path.join(repo, '.claude/skills/deploy-safely/SKILL.md'), 'utf8')).toContain('Use the deploy tool.');
    expect(existsSync(path.join(repo, '.agents/skills/deploy-safely/SKILL.md'))).toBe(true);
    // Not asked for: no Cursor or Copilot files.
    expect(existsSync(path.join(repo, '.cursor'))).toBe(false);

    const post = calls.find((c) => c.url.endsWith('/t/acme/agent/rules-applied'))!;
    const report = JSON.parse(post.body!) as { digest: string; status: string; scope: string; files: Array<{ path: string; state: string }> };
    expect(report).toMatchObject({ digest: agentRulesDigest(entries), status: 'applied', scope: 'repo' });
    expect(report.files.map((f) => `${f.state} ${f.path}`).sort()).toEqual([
      'created .agents/skills/deploy-safely/SKILL.md', 'created .claude/skills/deploy-safely/SKILL.md', 'created AGENTS.md', 'updated CLAUDE.md',
    ]);
  });

  it('a second sync with nothing new changes nothing; a dropped rule set is removed and the team\'s text stays', async () => {
    writeFileSync(path.join(repo, 'CLAUDE.md'), '# Team notes\n');
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], deps())).toBe(0);
    calls = [];
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], deps())).toBe(0);
    const again = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { files: Array<{ state: string }> };
    expect(again.files.every((f) => f.state === 'unchanged')).toBe(true);

    entries = [];
    calls = [];
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], deps())).toBe(0);
    expect(readFileSync(path.join(repo, 'CLAUDE.md'), 'utf8')).toBe('# Team notes\n');
    expect(existsSync(path.join(repo, '.claude/skills/deploy-safely/SKILL.md'))).toBe(false);
    const report = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { digest: string; files: Array<{ state: string; path: string }> };
    expect(report.digest).toBe(agentRulesDigest([]));
    expect(report.files.map((f) => f.state).sort()).toEqual(['removed', 'removed']);
  });

  it('never replaces a skill Govern Agents did not write (unless --force), and never writes through a symbolic link', async () => {
    mkdirSync(path.join(repo, '.claude/skills/deploy-safely'), { recursive: true });
    writeFileSync(path.join(repo, '.claude/skills/deploy-safely/SKILL.md'), 'hand-written skill');
    const elsewhere = path.join(dir, 'elsewhere');
    mkdirSync(elsewhere);
    symlinkSync(elsewhere, path.join(repo, '.agents'));
    const d = deps();
    expect(await rulesMain(['sync', '--runtime', 'claude-code,codex'], d)).toBe(0);
    expect(readFileSync(path.join(repo, '.claude/skills/deploy-safely/SKILL.md'), 'utf8')).toBe('hand-written skill');
    expect(existsSync(path.join(elsewhere, 'skills'))).toBe(false);
    const report = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { status: string; files: Array<{ state: string; reason?: string }> };
    expect(report.status).toBe('partial');
    expect(report.files.filter((f) => f.state === 'skipped').map((f) => f.reason)).toEqual(expect.arrayContaining([expect.stringContaining('did not write'), expect.stringContaining('symbolic link')]));
    calls = [];
    expect(await rulesMain(['sync', '--runtime', 'claude-code', '--force'], deps())).toBe(0);
    expect(readFileSync(path.join(repo, '.claude/skills/deploy-safely/SKILL.md'), 'utf8')).toContain('Use the deploy tool.');
  });

  it('a dry run writes and reports nothing; status says whether this machine is current', async () => {
    const d = deps();
    expect(await rulesMain(['sync', '--dry-run', '--runtime', 'claude-code'], d)).toBe(0);
    expect(existsSync(path.join(repo, 'CLAUDE.md'))).toBe(false);
    expect(calls.some((c) => c.url.endsWith('/rules-applied'))).toBe(false);
    const s1 = deps();
    await rulesMain(['status', '--runtime', 'claude-code'], s1);
    expect(s1.out.join('\n')).toContain('out of date');
    await rulesMain(['sync', '--runtime', 'claude-code'], deps());
    const s2 = deps();
    await rulesMain(['status', '--runtime', 'claude-code'], s2);
    expect(s2.out.join('\n')).toContain('current');
  });

  it('outside a repository the default scope is user; repo scope there is refused with how to fix it', async () => {
    entries = [entry({ scope: 'user', repoPatterns: [] })];
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], deps({ gitRepo: () => null }))).toBe(0);
    expect(readFileSync(path.join(home, '.claude/CLAUDE.md'), 'utf8')).toContain('Ask before touching production.');
    const d = deps({ gitRepo: () => null });
    expect(await rulesMain(['sync', '--scope', 'repo'], d)).toBe(1);
    expect(d.out.join('\n')).toContain('not inside a git repository');
  });

  it('a control-plane failure is reported per agent and exits 1 without writing', async () => {
    const d = deps({ fetch: async () => ({ status: 503, headers: new Headers(), text: async () => '' }) });
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], d)).toBe(1);
    expect(d.out.join('\n')).toContain('HTTP 503');
    expect(existsSync(path.join(repo, 'CLAUDE.md'))).toBe(false);
  });
});

describe('helpers', () => {
  it('reads owner/name from git remotes', () => {
    expect(repoSlugFromRemote('git@github.com:acme/payments.git')).toBe('acme/payments');
    expect(repoSlugFromRemote('https://github.com/acme/payments')).toBe('acme/payments');
  });

  it('one signer per enrolled agent, with the runtimes it signs for', () => {
    const cfg = { ...config(), runtimeAgents: { codex: { agentId: 'a2', keyPath: '/k2' } } } as unknown as HookConfig;
    const signers = signersOf(cfg, ['claude-code', 'codex', 'cursor']);
    expect(signers.map((s) => [s.config.agentId, s.runtimes])).toEqual([[config().agentId, ['claude-code', 'cursor']], ['a2', ['codex']]]);
  });

  it('applyRulePlan leaves an unchanged file alone', () => {
    const plan = [{ path: 'CLAUDE.md', mode: 'block' as const, content: 'R', ruleSetIds: ['s'], runtimes: ['claude-code' as const] }];
    expect(applyRulePlan(plan, [], repo, realRulesFs).files[0]!.state).toBe('created');
    expect(applyRulePlan(plan, [], repo, realRulesFs).files[0]!.state).toBe('unchanged');
  });
});

// The skill inventory. The report lists skills Govern Agents did not write (name, path,
// hash; never the text), a changed list is reported even when the bundle has not changed, and a control plane too old
// to know the field gets the report again without it.
describe('skills found that Govern Agents does not manage', () => {
  const handWritten = '---\nname: my-release-notes\ndescription: Write release notes\n---\nSteps the team wrote.\n';
  const writeSkill = (root: string, rel: string, text: string) => {
    mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    writeFileSync(path.join(root, rel), text);
  };

  it('reports them with the repository, and leaves the managed skill and the text out', async () => {
    writeSkill(repo, '.claude/skills/release-notes/SKILL.md', handWritten);
    writeSkill(repo, '.claude/skills/no-frontmatter/SKILL.md', 'Just text.');
    mkdirSync(path.join(repo, '.claude/skills/empty-folder'), { recursive: true });
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], deps())).toBe(0);
    const report = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { repo: string; foundSkills: Array<{ runtime: string; path: string; name: string; sha256: string }> };
    expect(report.repo).toBe('acme/payments');
    expect(report.foundSkills).toEqual([
      { runtime: 'claude-code', path: '.claude/skills/no-frontmatter/SKILL.md', name: 'no-frontmatter', sha256: createHash('sha256').update('Just text.').digest('hex') },
      { runtime: 'claude-code', path: '.claude/skills/release-notes/SKILL.md', name: 'my-release-notes', sha256: createHash('sha256').update(handWritten).digest('hex') },
    ]);
    // The managed skill it just wrote carries the marker and is not "found"; no skill text is sent.
    expect(JSON.stringify(report.foundSkills)).not.toContain('deploy-safely');
    expect(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!).not.toContain('Steps the team wrote');
  });

  it('a changed list is reported on the next sync even when the bundle is unchanged', async () => {
    const d = deps();
    const state = { v: 1 as const, applied: {} };
    const signer = signersOf(config(), ['claude-code'])[0]!;
    const target = { scope: 'repo' as const, root: repo, repo: 'acme/payments' };
    await syncSigner(d, signer, [target], state, { platform: 'linux', ifCurrent: true });
    calls = [];
    await syncSigner(d, signer, [target], state, { platform: 'linux', ifCurrent: true });
    // Nothing changed: the device asks "not modified?".
    expect(calls.find((c) => c.url.endsWith('/rules-bundle'))!.headers['if-none-match']).toBe(`"${agentRulesDigest(entries)}"`);
    writeSkill(repo, '.claude/skills/release-notes/SKILL.md', handWritten);
    calls = [];
    await syncSigner(d, signer, [target], state, { platform: 'linux', ifCurrent: true });
    expect(calls.find((c) => c.url.endsWith('/rules-bundle'))!.headers['if-none-match']).toBeUndefined();
    const report = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { foundSkills: Array<{ name: string }> };
    expect(report.foundSkills.map((f) => f.name)).toEqual(['my-release-notes']);
  });

  it('a control plane that refuses the new fields (HTTP 400) gets the report again without them', async () => {
    writeSkill(repo, '.claude/skills/release-notes/SKILL.md', handWritten);
    const posts: string[] = [];
    const d = deps({
      fetch: async (url, init) => {
        if (url.endsWith('/rules-bundle')) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ v: 1, digest: agentRulesDigest(entries), entries }) };
        const body = String(init.body);
        posts.push(body);
        return body.includes('foundSkills') ? { status: 400, headers: new Headers(), text: async () => '{"error":"invalid-input"}' } : { status: 200, headers: new Headers(), text: async () => '{"recorded":true}' };
      },
    });
    const state = { v: 1 as const, applied: {} as Record<string, { reported?: boolean }> };
    const signer = signersOf(config(), ['claude-code'])[0]!;
    await syncSigner(d, signer, [{ scope: 'repo', root: repo, repo: 'acme/payments' }], state as never, { platform: 'linux' });
    expect(posts.length).toBe(2);
    expect(JSON.parse(posts[1]!)).not.toHaveProperty('foundSkills');
    expect(Object.values(state.applied)[0]!.reported).toBe(true);
  });

  it('the user scope reports the home skills folder; folders a runtime was not asked for are not read', () => {
    writeSkill(home, '.claude/skills/personal/SKILL.md', '---\nname: personal\n---\nMine.\n');
    writeSkill(home, '.cursor/skills/other/SKILL.md', 'Cursor one.');
    expect(findUnmanagedSkills(realRulesFs as Required<typeof realRulesFs>, home, 'user', ['claude-code']).map((f) => f.path)).toEqual(['.claude/skills/personal/SKILL.md']);
    expect(skillNameOf('---\nname: "quoted name"\n---\nx')).toBe('quoted name');
    expect(skillNameOf('no frontmatter')).toBeNull();
  });
});

// Agent definition files for any coding tool. One definition is written into each tool's
// own folder and format; the tools no hook covers are written by one device process (the first signer), and agent files
// Govern Agents did not write are reported like skills (`kind: 'agent'`).
describe('agent definitions for any coding tool', () => {
  const reviewer = (over: Partial<AgentRulesBundleEntry> = {}) => entry({
    ruleSetId: 'set-9', slug: 'security-reviewer', name: 'Security reviewer', kind: 'agent-definition', repoPatterns: [], versionId: 'v-9', version: 2,
    content: 'Read the diff and list problems.', description: 'Reviews a change for security problems.', definition: { tools: ['read', 'search'], models: {} }, ...over,
  });
  const write = (root: string, rel: string, text: string) => {
    mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    writeFileSync(path.join(root, rel), text);
  };
  const BUILT_IN_FILES = [
    '.agents/agents/security-reviewer.md', '.claude/agents/security-reviewer.md', '.codebuddy/agents/security-reviewer.md', '.codex/agents/security-reviewer.toml',
    '.cursor/agents/security-reviewer.md', '.gemini/agents/security-reviewer.md', '.github/agents/security-reviewer.agent.md', '.kimi-code/agents/security-reviewer.md',
    '.qoder/agents/security-reviewer.md', '.qwen/agents/security-reviewer.md', '.trae/agents/security-reviewer.md',
  ];

  it('a sync for every runtime writes the definition into all eleven tools, each in its own format', async () => {
    entries = [reviewer()];
    expect(await rulesMain(['sync'], deps())).toBe(0);
    for (const f of BUILT_IN_FILES) expect(existsSync(path.join(repo, f))).toBe(true);
    expect(readFileSync(path.join(repo, '.claude/agents/security-reviewer.md'), 'utf8')).toContain('tools: Read, Grep, Glob\n');
    const toml = readFileSync(path.join(repo, '.codex/agents/security-reviewer.toml'), 'utf8');
    expect(toml).toContain('developer_instructions = ');
    expect(toml).toContain('shell_tool = false');
    const report = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { files: Array<{ path: string; state: string }> };
    expect(report.files.filter((f) => f.state === 'created').map((f) => f.path).sort()).toEqual(BUILT_IN_FILES);
  });

  it('--runtime with hook runtimes only writes those tools; naming a tool without a hook adds those tools', async () => {
    entries = [reviewer()];
    expect(await rulesMain(['sync', '--runtime', 'claude-code'], deps())).toBe(0);
    expect(existsSync(path.join(repo, '.claude/agents/security-reviewer.md'))).toBe(true);
    expect(existsSync(path.join(repo, '.gemini'))).toBe(false);
    expect(await rulesMain(['sync', '--runtime', 'claude-code,gemini-cli'], deps())).toBe(0);
    expect(existsSync(path.join(repo, '.gemini/agents/security-reviewer.md'))).toBe(true);
    expect(existsSync(path.join(repo, '.codex/agents'))).toBe(false);
  });

  it('the workspace\'s own tool from the bundle gets its file too', async () => {
    entries = [reviewer({ runtimes: ['custom-acme'] })];
    const tools = [{ id: 'custom-acme', label: 'Acme agent', format: 'markdown' as const, repoDir: '.acme/agents', userDir: null, extension: '.md' as const }];
    const d = deps({
      fetch: async (url, init) => {
        calls.push({ method: init.method ?? 'GET', url, headers: {}, body: (init.body as string | null) ?? null });
        const body = url.endsWith('/rules-bundle') ? { v: 1, digest: agentRulesDigest(entries, tools), entries, tools } : { recorded: true, current: true };
        return { status: 200, headers: new Headers(), text: async () => JSON.stringify(body) };
      },
    });
    expect(await rulesMain(['sync'], d)).toBe(0);
    expect(readFileSync(path.join(repo, '.acme/agents/security-reviewer.md'), 'utf8')).toContain('name: security-reviewer');
    expect(existsSync(path.join(repo, '.claude/agents'))).toBe(false);
  });

  it('agent files Govern Agents did not write are reported by name, path and hash; its own are not', async () => {
    entries = [reviewer()];
    const mineMd = '---\nname: helper\ndescription: Helps\n---\nDo things.\n';
    const mineToml = 'name = "old-reviewer"\ndescription = "x"\ndeveloper_instructions = "y"\n';
    write(repo, '.gemini/agents/helper.md', mineMd);
    write(repo, '.codex/agents/old.toml', mineToml);
    expect(await rulesMain(['sync'], deps())).toBe(0);
    const report = JSON.parse(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!) as { foundSkills: Array<Record<string, string>> };
    expect(report.foundSkills).toEqual([
      { runtime: 'codex', path: '.codex/agents/old.toml', name: 'old-reviewer', sha256: createHash('sha256').update(mineToml).digest('hex'), kind: 'agent' },
      { runtime: 'gemini-cli', path: '.gemini/agents/helper.md', name: 'helper', sha256: createHash('sha256').update(mineMd).digest('hex'), kind: 'agent' },
    ]);
    expect(JSON.stringify(report.foundSkills)).not.toContain('security-reviewer');
    expect(calls.find((c) => c.url.endsWith('/rules-applied'))!.body!).not.toContain('Do things');
  });

  it('a control plane from before this feature that refuses the agent entries gets the skills alone', async () => {
    entries = [reviewer()];
    write(repo, '.claude/skills/release-notes/SKILL.md', '---\nname: release-notes\n---\nSteps.\n');
    write(repo, '.gemini/agents/helper.md', '---\nname: helper\n---\nx\n');
    const posts: string[] = [];
    const d = deps({
      fetch: async (url, init) => {
        if (url.endsWith('/rules-bundle')) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ v: 1, digest: agentRulesDigest(entries), entries }) };
        const body = String(init.body);
        posts.push(body);
        return body.includes('"kind":"agent"') ? { status: 400, headers: new Headers(), text: async () => '{}' } : { status: 200, headers: new Headers(), text: async () => '{"recorded":true}' };
      },
    });
    expect(await rulesMain(['sync'], d)).toBe(0);
    expect(posts.length).toBe(2);
    expect((JSON.parse(posts[1]!) as { foundSkills: Array<{ name: string }> }).foundSkills.map((f) => f.name)).toEqual(['release-notes']);
  });

  it('signers: the first writes the tools without a hook; with none enrolled for the runtimes asked, the default agent does', () => {
    const cfg = { ...config(), runtimeAgents: { codex: { agentId: 'a2', keyPath: '/k2' } } } as unknown as HookConfig;
    expect(signersOf(cfg, ['claude-code', 'codex']).map((s) => s.extraTargets === true)).toEqual([true, false]);
    expect(signersOf(cfg, ['codex'], { extraTargets: false }).map((s) => s.extraTargets === true)).toEqual([false]);
    expect(signersOf(cfg, [], { extraTargets: true }).map((s) => [s.config.agentId, s.runtimes, s.extraTargets])).toEqual([[config().agentId, [], true]]);
  });
});
