/** What GitHub can be asked about an action that cannot be taken back, read from the call itself; null whenever it is not certain. */
import { describe, expect, it } from 'bun:test';
import { commandOutcomeTarget, httpOutcomeTarget, mcpOutcomeTarget, readOutcomeCheckTarget } from '../src/commands/outcome-targets';

const HERE = { 'git.pushUrl': 'git@github.com:acme/api.git' };
const pull = (number: number, repo = 'acme/api') => ({ kind: 'pull' as const, repo, number });

describe('commandOutcomeTarget', () => {
  it('reads the pull request, the release or the workflow', () => {
    const cases: Array<[string, ReturnType<typeof commandOutcomeTarget>]> = [
      ['gh pr merge 12 --squash', pull(12)],
      ['gh pr merge --squash -t "a title" 12', pull(12)],
      ['gh pr merge 12 -R other/web', pull(12, 'other/web')],
      ['gh pr merge 12 --repo=other/web', pull(12, 'other/web')],
      ['gh pr merge https://github.com/other/web/pull/7 --merge', pull(7, 'other/web')],
      ['npm test && gh pr merge 12', pull(12)],
      ['gh release create v1.2.0 --notes "x"', { kind: 'release', repo: 'acme/api', tag: 'v1.2.0' }],
      ['gh workflow run deploy.yml -f env=production', { kind: 'workflow', repo: 'acme/api', workflow: 'deploy.yml' }],
    ];
    for (const [command, target] of cases) expect({ command, target: commandOutcomeTarget({ command }, HERE) }).toEqual({ command, target });
  });

  it('has none when it is not certain', () => {
    for (const command of [
      'gh pr merge', 'gh pr merge my-branch', 'gh pr merge $PR', 'gh pr merge 12 --auto', 'gh pr merge 12 --disable-auto', 'gh pr merge 12 -R $REPO', 'gh pr merge 12 -R ghe.example.com/a/b',
      'cd ../other && gh pr merge 12', 'gh release create v1 --draft', 'gh release create', 'gh pr view 12', 'git push origin main', 'ls',
    ]) expect({ command, target: commandOutcomeTarget({ command }, HERE) }).toEqual({ command, target: null });
    expect(commandOutcomeTarget({ command: 'gh pr merge 12' })).toBeNull();
    expect(commandOutcomeTarget({ command: 'gh pr merge 12' }, { 'git.pushUrl': 'git@gitlab.com:acme/api.git' })).toBeNull();
    // A repository named in the command does not need the working directory.
    expect(commandOutcomeTarget({ command: 'cd ../other && gh pr merge 12 -R acme/api' }, HERE)).toEqual(pull(12));
  });
});

describe('mcpOutcomeTarget and httpOutcomeTarget', () => {
  it('reads GitHub tools and requests to its API', () => {
    expect(mcpOutcomeTarget('merge_pull_request', { owner: 'acme', repo: 'api', pullNumber: 12 })).toEqual(pull(12));
    expect(mcpOutcomeTarget('github.create_release', { owner: 'acme', repo: 'api', tag_name: 'v1' })).toEqual({ kind: 'release', repo: 'acme/api', tag: 'v1' });
    for (const [tool, args] of [['merge_pull_request', { owner: 'acme', repo: 'api' }], ['create_release', { owner: 'acme', repo: 'api', tag_name: 'v1', draft: true }], ['delete_repo', { owner: 'acme', repo: 'api' }], ['merge_pull_request', null], ['merge_pull_request', { owner: '..', repo: 'api', pullNumber: 1 }]] as const) expect(mcpOutcomeTarget(tool, args)).toBeNull();
    const req = (method: string, path: string, body?: string, host = 'api.github.com') => httpOutcomeTarget({ method, host, path, body });
    expect(req('PUT', '/repos/acme/api/pulls/12/merge')).toEqual(pull(12));
    expect(req('post', '/repos/acme/api/releases', '{"tag_name":"v1"}')).toEqual({ kind: 'release', repo: 'acme/api', tag: 'v1' });
    expect(req('POST', '/repos/acme/api/actions/workflows/deploy.yml/dispatches')).toEqual({ kind: 'workflow', repo: 'acme/api', workflow: 'deploy.yml' });
    for (const none of [req('GET', '/repos/acme/api/pulls/12/merge'), req('PUT', '/repos/acme/api/pulls/12/merge', undefined, 'example.com'), req('POST', '/repos/acme/api/releases', 'not json'), req('POST', '/repos/acme/api/releases', '{"tag_name":"v1","draft":true}'), req('DELETE', '/repos/acme/api')]) expect(none).toBeNull();
  });

  it('a stored target is read back strictly', () => {
    expect(readOutcomeCheckTarget({ kind: 'pull', repo: 'acme/api', number: 12, extra: 1 })).toEqual(pull(12));
    for (const bad of [null, 'x', [], {}, { kind: 'pull', repo: 'acme', number: 1 }, { kind: 'pull', repo: 'a/b/c', number: 1 }, { kind: 'pull', repo: 'a/b', number: 0 }, { kind: 'release', repo: 'a/b', tag: '../x y' }, { kind: 'workflow', repo: 'a/b', workflow: 'a/b' }]) expect(readOutcomeCheckTarget(bad)).toBeNull();
  });
});
