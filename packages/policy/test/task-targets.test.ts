/**
 * And TS-2: what a call targets, for the task-scope check. Every command from the finding names its
 * real repository and branch (or is unresolved), never the working directory's alone.
 */
import { describe, expect, it } from 'bun:test';
import { branchName, githubHttpTarget, intentTaskTargets, mcpArgsTaskTargets, shellTaskTargets } from '../src';

const ecd = { 'git.pushRemote': 'origin', 'git.pushUrl': 'https://github.com/acme/web.git' };
const t = (command: string) => shellTaskTargets({ command }, ecd);

describe('shell task targets (TS-1)', () => {
  it('reads each push destination, including HEAD:main, :main (a delete) and a push to another repository by URL', () => {
    expect(t('git push')).toEqual({ targets: [{ repo: 'github.com/acme/web', branch: null, current: true }], unresolved: [] });
    expect(t('git push origin feat/login').targets).toEqual([{ repo: 'github.com/acme/web', branch: 'feat/login' }]);
    expect(t('git push origin HEAD:main').targets).toEqual([{ repo: 'github.com/acme/web', branch: 'main' }]);
    expect(t('git push origin :main').targets).toEqual([{ repo: 'github.com/acme/web', branch: 'main' }]);
    expect(t('git push origin +refs/heads/feat/x:refs/heads/main').targets).toEqual([{ repo: 'github.com/acme/web', branch: 'main' }]);
    expect(t('git push https://github.com/acme/other.git HEAD:main').targets).toEqual([{ repo: 'github.com/acme/other', branch: 'main' }]);
  });

  it('a push from another directory, to an unresolved remote, or of every branch is unresolved', () => {
    for (const c of ['git -C ../other push', 'cd ../other && git push', 'git --git-dir=../other/.git push', 'git push upstream main', 'git push --all origin', 'git push --mirror origin']) {
      const r = t(c);
      expect({ c, targets: r.targets.length, unresolved: r.unresolved.length > 0 }).toEqual({ c, targets: 0, unresolved: true });
    }
  });

  it('reads gh -R, gh api repos/… and GitHub API requests', () => {
    expect(t('gh pr merge 7 -R acme/other --admin').targets).toEqual([{ repo: 'github.com/acme/other', branch: null }]);
    expect(t('gh api -X DELETE repos/acme/other').targets).toEqual([{ repo: 'github.com/acme/other', branch: null }]);
    expect(t('curl -X PUT https://api.github.com/repos/acme/other/pulls/3/merge').targets).toEqual([{ repo: 'github.com/acme/other', branch: null }]);
    expect(t('npm test')).toEqual({ targets: [], unresolved: [] });
  });
});

describe('other surfaces (TS-2)', () => {
  it('MCP arguments, an egress request and a proxied push name their repository and branch', () => {
    expect(mcpArgsTaskTargets({ owner: 'acme', repo: 'other', pullNumber: 3 }).targets).toEqual([{ repo: 'github.com/acme/other', branch: null }]);
    expect(mcpArgsTaskTargets({ owner: 'acme', repo: 'web', branch: 'refs/heads/main' }).targets).toEqual([{ repo: 'github.com/acme/web', branch: 'main' }]);
    expect(mcpArgsTaskTargets({ path: 'README.md' }).targets).toEqual([]);
    expect(githubHttpTarget('api.github.com', '/repos/acme/other/pulls/3/merge')).toEqual({ repo: 'github.com/acme/other', branch: null });
    expect(githubHttpTarget('example.com', '/repos/acme/other')).toBeNull();
    expect(intentTaskTargets({ kind: 'git', segment: 0, host: 'github.com', owner: 'acme', repo: 'web', op: 'push' }, ['main', 'feat/x']).targets).toEqual([{ repo: 'github.com/acme/web', branch: 'main' }, { repo: 'github.com/acme/web', branch: 'feat/x' }]);
    expect(branchName('refs/tags/v1')).toBeNull();
  });
});
