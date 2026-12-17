import { describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyCommand, extractCredentialIntents } from '@governagents/policy/commands';
import type { DaemonCredential } from '../src/daemon/protocol';
import type { ExecProcess } from '../src/exec/main';
import { execSourceMain, ghRepoHost, isGithubComHost } from '../src/exec/source';

/**
 * Reviewer 2's R2-04 on candidate 2 (ec5d1c1e): an inherited GH_HOST redirected `gh pr merge --repo owner/repo`, leased
 * for github.com, so gh 2.96.0 sent the token to api.<host>/graphql. These cases test the destination, not the argv:
 * where gh would send the injected token, from the environment the exec wrapper hands it, must be the lease's host
 * (github.com), or no github.com lease is opened at all (the source match needs the command's host), or the command is
 * held before it runs.
 */

/** Where gh sends its token, by gh's own precedence: a pull request URL, `--repo [HOST/]…`, `--hostname`, GH_REPO, GH_HOST, github.com. */
function ghDestination(argv: readonly string[], env: Readonly<Record<string, string>>): string {
  const args = argv.slice(1);
  const valueOf = (names: string[]): string | undefined => {
    for (let i = 0; i < args.length; i++) {
      const w = args[i]!;
      for (const n of names) {
        if (w === n) return args[i + 1];
        if (n.startsWith('--') && w.startsWith(`${n}=`)) return w.slice(n.length + 1);
        if (!n.startsWith('--') && w.startsWith(n) && w.length > n.length) return w.slice(n.length);
      }
    }
    return undefined;
  };
  const url = args.find((w) => /^https?:\/\//i.test(w));
  if (url) return new URL(url).hostname.toLowerCase();
  const repo = valueOf(['--repo', '-R']);
  const repoHost = repo ? ghRepoHost(repo) : null;
  if (repoHost) return repoHost;
  if (repo) return (env.GH_HOST ?? 'github.com').toLowerCase();
  const hostname = valueOf(['--hostname']);
  if (hostname) return hostname.toLowerCase();
  const envRepoHost = env.GH_REPO ? ghRepoHost(env.GH_REPO) : null;
  return envRepoHost ?? (env.GH_HOST ?? 'github.com').toLowerCase();
}

const quote = (w: string) => (/^[A-Za-z0-9_./:=@-]+$/.test(w) ? w : `'${w.replace(/'/g, `'\\''`)}'`);

/** The command as the hook sees it, the host its credential intent names (the lease's host), and its risk ids. */
function hookView(argv: readonly string[]) {
  const command = `governagents exec --source github-source -- ${argv.map(quote).join(' ')}`;
  const intent = extractCredentialIntents({ command }).find((i) => i.kind === 'git');
  return { leaseHost: intent && intent.kind === 'git' ? intent.host : null, riskIds: classifyCommand(command).command.riskIds };
}

const roots: string[] = [];
async function wrapperEnv(argv: string[], env: Record<string, string>) {
  const github: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'github-app', secret: 'fixture-github-secret', expiresAt: new Date(Date.now() + 900_000).toISOString(), scope: {} };
  const err: string[] = [], exits: number[] = [], executions: Array<Record<string, string>> = [];
  const proc: ExecProcess = { stderr: { write: (s) => { err.push(s); } }, exit: (n) => { exits.push(n); }, execve: (_f, _a, e) => { executions.push(e); } };
  await execSourceMain(['--source', 'github-source', '--', ...argv], proc, {
    env: { PATH: '/usr/bin:/bin', ...env }, now: () => Date.now(), fetch: async () => github, resolve: (p) => `/fixture/${p}`,
    emptyDir: () => { const d = mkdtempSync(join(tmpdir(), 'gh-dest-')); roots.push(d); return d; },
  });
  for (const d of roots.splice(0)) rmSync(d, { recursive: true, force: true });
  return { exits, err, env: executions[0] };
}

describe('exec: an injected GitHub App token goes to the lease\'s host (R2-04, destination equality)', () => {
  const cases: Array<{ name: string; argv: string[]; env: Record<string, string> }> = [
    { name: 'R2-04 exactly: GH_HOST conflicting, --repo unhosted', argv: ['gh', 'pr', 'merge', '42', '--repo', 'acme/repo', '--merge'], env: { GH_HOST: 'other.ghe.com' } },
    { name: 'GH_HOST unset', argv: ['gh', 'pr', 'merge', '42', '--repo', 'acme/repo', '--merge'], env: {} },
    { name: 'GH_HOST matching', argv: ['gh', 'pr', 'merge', '42', '--repo', 'acme/repo', '--merge'], env: { GH_HOST: 'github.com' } },
    { name: '--repo host-qualified on github.com, GH_HOST conflicting', argv: ['gh', 'pr', 'merge', '42', '--repo', 'github.com/acme/repo', '--merge'], env: { GH_HOST: 'other.ghe.com' } },
    { name: '-R attached, GH_HOST conflicting', argv: ['gh', 'pr', 'merge', '42', '-Racme/repo', '--merge'], env: { GH_HOST: 'other.ghe.com' } },
    { name: '--repo host-qualified on another host', argv: ['gh', 'pr', 'merge', '42', '--repo', 'other.ghe.com/acme/repo', '--merge'], env: {} },
    { name: 'a pull request URL on another host', argv: ['gh', 'pr', 'merge', 'https://other.ghe.com/acme/repo/pull/42', '--merge'], env: {} },
    { name: 'a pull request URL on github.com, GH_HOST conflicting', argv: ['gh', 'pr', 'merge', 'https://github.com/acme/repo/pull/42', '--merge'], env: { GH_HOST: 'other.ghe.com' } },
    { name: 'GH_REPO on another host, --repo unhosted', argv: ['gh', 'pr', 'merge', '42', '--repo', 'acme/repo', '--merge'], env: { GH_REPO: 'other.ghe.com/acme/repo' } },
    { name: 'GH_REPO on another host, no --repo', argv: ['gh', 'pr', 'merge', '42', '--merge'], env: { GH_REPO: 'other.ghe.com/acme/repo' } },
    { name: '--hostname on another host', argv: ['gh', 'api', '--hostname', 'other.ghe.com', 'graphql', '-f', 'query=query { viewer { login } }'], env: {} },
    { name: 'no repository named (gh would read the working directory)', argv: ['gh', 'pr', 'merge', '42', '--merge'], env: { GH_HOST: 'other.ghe.com' } },
  ];

  for (const c of cases) {
    it(c.name, async () => {
      const hook = hookView(c.argv);
      const run = await wrapperEnv(c.argv, c.env);
      expect(run.exits).toEqual([0]);
      // the environment the wrapper hands gh never points it away from the token's host
      expect(run.env!.GH_HOST).toBe('github.com');
      const destination = ghDestination(c.argv, run.env!);
      // A github.com GitHub App source is leased only when the command's intent names github.com (matchSources).
      const leased = hook.leaseHost === 'github.com';
      if (leased) expect({ case: c.name, destination }).toEqual({ case: c.name, destination: 'github.com' });
      else {
        // no github.com lease: the helper's fetch finds none and issuance is refused, whatever gh would do
        expect(hook.leaseHost === null || !isGithubComHost(hook.leaseHost)).toBe(true);
      }
      // a command naming another host in its flags is also held before it runs
      if (!isGithubComHost(destination) && !leased && c.argv.some((w) => /other\.ghe\.com/.test(w))) {
        expect(hook.riskIds.some((id) => id === 'shell.opaque' || id === 'git.push-default-branch')).toBe(true);
      }
      expect(run.err.join('')).not.toContain('fixture-github-secret');
    });
  }

  it('R2-04: the inherited GH_HOST is replaced, and the leased command is unchanged', async () => {
    const argv = ['gh', 'pr', 'merge', '42', '--repo', 'acme/repo', '--merge'];
    expect(hookView(argv).leaseHost).toBe('github.com');
    const run = await wrapperEnv(argv, { GH_HOST: 'other.ghe.com' });
    expect(run.env).toMatchObject({ GH_HOST: 'github.com', GH_TOKEN: 'fixture-github-secret' });
    expect(ghDestination(argv, run.env!)).toBe('github.com');
    // without the wrapper's pin, the same environment would send it to the other host (the finding)
    expect(ghDestination(argv, { GH_HOST: 'other.ghe.com' })).toBe('other.ghe.com');
  });
});
