/**
 * `governagentsd` keeps an account's managed rules current. Against a fake control plane
 * that honours `If-None-Match`: a first pass applies and reports; an unchanged bundle is one 304 and writes nothing; a
 * published change is applied to the user scope and to the repositories an earlier `governagents rules sync` wrote to,
 * and reported; the interval is configurable and can be turned off.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { agentRulesDigest, ruleContentHash, type AgentRulesBundleEntry } from '@governagents/connectors/agent-rules';
import { autoSyncTargets, DEFAULT_RULES_SYNC_SECONDS, rulesSyncIntervalMs, runRulesAutoSync, startRulesAutoSync } from '../src/daemon/rules-sync';
import { realRulesFs, type RulesDeps } from '../src/rules/sync';
import { rulesMain } from '../src/commands/rules';
import type { HookConfig } from '../src/hook/config';

const key = generateAgentKeypair();
const AGENT = '7d5c2f8e-1b3a-4c6d-9e8f-0a1b2c3d4e5f';
let dir: string;
let home: string;
let repo: string;
let entries: AgentRulesBundleEntry[];
let calls: Array<{ method: string; url: string; ifNoneMatch: string | null; body: string | null }>;

const entry = (content: string, over: Partial<AgentRulesBundleEntry> = {}): AgentRulesBundleEntry => ({
  ruleSetId: 'set-1', slug: 'team', name: 'Team', kind: 'instructions', scope: 'user', runtimes: [], repoPatterns: [],
  versionId: `v-${ruleContentHash(content).slice(0, 6)}`, version: 1, content, contentHash: ruleContentHash(content), description: null, globs: [], alwaysApply: false, ...over,
});

function deps(): RulesDeps {
  const config = { source: 'user', path: path.join(home, '.governagents/config.json'), origin: 'https://cp.example.test', tenant: 'acme', agentId: AGENT, keyPath: '/k', pinnedHost: 'cp.example.test', bundlePublicKeys: [], caFile: null, osUser: 'dev', stateDir: path.join(home, '.governagents') } as HookConfig;
  return {
    loadConfig: () => ({ ok: true, config }),
    readKey: () => ({ ok: true, pem: key.privateKeyPem }),
    fetch: async (url, init) => {
      const headers = Object.fromEntries(Object.entries((init.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
      const ifNoneMatch = headers['if-none-match'] ?? null;
      calls.push({ method: init.method ?? 'GET', url, ifNoneMatch, body: (init.body as string | null) ?? null });
      const digest = agentRulesDigest(entries);
      if (url.endsWith('/rules-bundle')) {
        if (ifNoneMatch === `"${digest}"`) return { status: 304, headers: new Headers(), text: async () => '' };
        return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ v: 1, digest, entries }) };
      }
      return { status: 200, headers: new Headers(), text: async () => '{"recorded":true,"current":true}' };
    },
    fs: realRulesFs,
    homeDir: home,
    cwd: home,
    platform: 'linux',
    gitRepo: (d) => (d === repo ? { slug: 'acme/payments', root: repo } : null),
    write: () => {},
    warn: () => {},
  };
}

beforeEach(() => {
  dir = mkdtempSync(path.join(os.tmpdir(), 'sy-daemon-rules-'));
  home = path.join(dir, 'home');
  repo = path.join(dir, 'repo');
  mkdirSync(path.join(home, '.governagents'), { recursive: true });
  mkdirSync(repo, { recursive: true });
  entries = [entry('Version one.')];
  calls = [];
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('A failed write or report is retried while the bundle is unchanged', () => {
  it('a report the control plane did not take is sent again on the next pass; then the bundle is a single 304', async () => {
    let reportStatus = 503;
    const d = deps();
    const failingReport: RulesDeps = { ...d, fetch: async (url, init) => (url.endsWith('/rules-applied') ? (calls.push({ method: 'POST', url, ifNoneMatch: null, body: String(init.body) }), { status: reportStatus, headers: new Headers(), text: async () => '' }) : d.fetch!(url, init)) };
    await runRulesAutoSync(failingReport);
    calls = [];
    reportStatus = 200;
    await runRulesAutoSync(failingReport);
    expect(calls.map((c) => [c.method, c.ifNoneMatch])).toEqual([['GET', null], ['POST', null]]);
    calls = [];
    await runRulesAutoSync(failingReport);
    expect(calls.map((c) => [c.method, c.ifNoneMatch])).toEqual([['GET', `"${agentRulesDigest(entries)}"`]]);
  });

  it('a file that could not be written is written on the next pass, not skipped by a 304', async () => {
    let fail = true;
    const d = deps();
    const flaky: RulesDeps = { ...d, fs: { ...realRulesFs, write: (file, text) => { if (fail && file.endsWith('CLAUDE.md')) throw new Error('EACCES'); realRulesFs.write(file, text); } } };
    const first = await runRulesAutoSync(flaky);
    expect(first.agents[0]!.targets[0]!.status).not.toBe('applied');
    fail = false;
    calls = [];
    const second = await runRulesAutoSync(flaky);
    expect(calls[0]!.ifNoneMatch).toBeNull();
    expect(second.agents[0]!.targets[0]!.status).toBe('applied');
    expect(readFileSync(path.join(home, '.claude/CLAUDE.md'), 'utf8')).toContain('Version one.');
  });
});

describe('governagentsd automatic rule sync', () => {
  it('applies a new bundle and reports it; an unchanged one is a single 304 and writes nothing', async () => {
    const first = await runRulesAutoSync(deps());
    expect(first.agents.map((a) => [a.current, a.targets.map((t) => `${t.target.scope}:${t.status}`)])).toEqual([[false, ['user:applied']]]);
    expect(readFileSync(path.join(home, '.claude/CLAUDE.md'), 'utf8')).toContain('Version one.');
    expect(calls.map((c) => c.method)).toEqual(['GET', 'POST']);
    expect(calls[0]!.ifNoneMatch).toBeNull();

    calls = [];
    const second = await runRulesAutoSync(deps());
    expect(second.agents[0]).toMatchObject({ current: true, targets: [] });
    expect(calls).toEqual([{ method: 'GET', url: 'https://cp.example.test/t/acme/agent/rules-bundle', ifNoneMatch: `"${agentRulesDigest(entries)}"`, body: null }]);
  });

  it('a published change reaches the user scope and the repositories an earlier rules sync wrote to, and is reported for each', async () => {
    entries = [entry('Repo rules v1.', { scope: 'repo', repoPatterns: ['acme/*'] }), entry('User rules v1.', { ruleSetId: 'set-2', slug: 'me' })];
    // The developer ran `governagents rules sync` in the repository once.
    expect(await rulesMain(['sync', '--runtime', 'claude-code', '--dir', repo], { ...deps(), cwd: repo })).toBe(0);
    await runRulesAutoSync(deps());
    expect(readFileSync(path.join(repo, 'CLAUDE.md'), 'utf8')).toContain('Repo rules v1.');
    expect(readFileSync(path.join(home, '.claude/CLAUDE.md'), 'utf8')).toContain('User rules v1.');

    entries = [entry('Repo rules v2.', { scope: 'repo', repoPatterns: ['acme/*'] }), entry('User rules v2.', { ruleSetId: 'set-2', slug: 'me' })];
    calls = [];
    const pass = await runRulesAutoSync(deps());
    expect(pass.agents[0]!.targets.map((t) => `${t.target.scope}:${t.status}`).sort()).toEqual(['repo:applied', 'user:applied']);
    expect(readFileSync(path.join(repo, 'CLAUDE.md'), 'utf8')).toContain('Repo rules v2.');
    expect(readFileSync(path.join(home, '.claude/CLAUDE.md'), 'utf8')).toContain('User rules v2.');
    const reports = calls.filter((c) => c.method === 'POST').map((c) => JSON.parse(c.body!) as { scope: string; digest: string; status: string });
    expect(reports.map((r) => r.scope).sort()).toEqual(['repo', 'user']);
    expect(reports.every((r) => r.digest === agentRulesDigest(entries) && r.status === 'applied')).toBe(true);
  });

  it('a repository that is gone or no longer a git repository is left out', () => {
    const d = deps();
    expect(autoSyncTargets(d, AGENT, [`${AGENT}|repo|${repo}`, `${AGENT}|repo|/gone`, `other|repo|${repo}`, `${AGENT}|user|${home}`]).map((t) => `${t.scope}:${t.root}`)).toEqual([`user:${home}`, `repo:${repo}`]);
  });

  it('a control-plane failure is reported per agent and never throws; not enrolled is a skip', async () => {
    const failing = { ...deps(), fetch: async () => ({ status: 503, headers: new Headers(), text: async () => '' }) };
    const pass = await runRulesAutoSync(failing);
    expect(pass.agents[0]!.error).toContain('HTTP 503');
    expect(await runRulesAutoSync({ ...deps(), loadConfig: () => ({ ok: false, reason: 'not enrolled' }) })).toEqual({ skipped: 'not enrolled', agents: [] });
  });

  it('the interval: 900 seconds by default, configurable, and off with 0 or off', () => {
    expect(rulesSyncIntervalMs({})).toBe(DEFAULT_RULES_SYNC_SECONDS * 1000);
    expect(rulesSyncIntervalMs({ SWAYANTRA_RULES_SYNC_SECONDS: '60' })).toBe(60_000);
    expect(rulesSyncIntervalMs({ SWAYANTRA_RULES_SYNC_SECONDS: 'off' })).toBeNull();
    expect(rulesSyncIntervalMs({ SWAYANTRA_RULES_SYNC_SECONDS: '0' })).toBeNull();
    const warnings: string[] = [];
    expect(rulesSyncIntervalMs({ SWAYANTRA_RULES_SYNC_SECONDS: 'soon' }, (l) => warnings.push(l))).toBe(900_000);
    expect(warnings).toHaveLength(1);
    let built = 0;
    const stop = startRulesAutoSync({ deps: () => { built++; return deps(); }, env: { SWAYANTRA_RULES_SYNC_SECONDS: 'off' } });
    stop();
    expect(built).toBe(0);
  });

  it('the loop runs a first pass after its delay and stops cleanly', async () => {
    const stop = startRulesAutoSync({ deps, env: { SWAYANTRA_RULES_SYNC_SECONDS: '3600' }, firstDelayMs: 1 });
    await new Promise((r) => setTimeout(r, 50));
    stop();
    expect(readFileSync(path.join(home, '.claude/CLAUDE.md'), 'utf8')).toContain('Version one.');
  });
});
