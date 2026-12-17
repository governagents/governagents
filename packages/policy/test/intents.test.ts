/**
 * Credential intents (`extractCredentialIntents`, src/commands/intents.ts) and the
 * AWS CLI to IAM mapping they use (`awsCliActions`, src/aws-actions.ts). Table-driven.
 *
 *   - `git push origin main` with remote `github.com/acme/api` gives a git push intent for `acme/api`;
 *   - `aws --profile prod s3 cp f s3://b/k` gives `s3:PutObject` on `arn:aws:s3:::b/k`;
 *   - `kubectl --context prod -n web delete pod x` gives a kube intent;
 *   - `psql -h db.internal` gives a postgres intent;
 *   - `curl https://api.vercel.com/…` gives an http intent;
 *   - an unresolvable variable target gives no intent; neither does an AWS call with no exact action.
 */
import { describe, expect, it } from 'bun:test';
import { awsCliActions, awsOperationName, extractCredentialIntents, parseAwsCli, parseGitRemote, type CredentialIntent, type EcdTargets } from '../src';
import { canonicalLeaseArgv, leaseArgvOf, parseCommand } from '../src/commands';

const REMOTE: EcdTargets = { 'git.pushRemote': 'origin', 'git.pushUrl': 'https://github.com/acme/api.git', 'git.branch': 'main' };
const git = (op: 'push' | 'fetch', segment = 0): CredentialIntent => ({ kind: 'git', segment, host: 'github.com', owner: 'acme', repo: 'api', op });

describe('extractCredentialIntents (7.1.2)', () => {
  const cases: Array<{ name: string; command: string; targets?: EcdTargets; want: CredentialIntent[] }> = [
    { name: 'git push to the resolved push remote', command: 'git push origin main', targets: REMOTE, want: [git('push')] },
    { name: 'git push with no remote uses the resolved push remote', command: 'git push', targets: REMOTE, want: [git('push')] },
    { name: 'the digest shows an scp remote with its user stripped', command: 'git push origin main', targets: { 'git.pushRemote': 'origin', 'git.pushUrl': 'github.com:acme/api.git' }, want: [git('push')] },
    { name: 'a remote URL in the argv, credentials stripped', command: 'git push https://x-access-token:abc123@github.com/acme/api.git main', want: [git('push')] },
    { name: 'the push segment of a compound command', command: 'npm test && git push', targets: REMOTE, want: [git('push', 1)] },
    { name: 'git pull and clone are fetches', command: 'git pull && git clone git@github.com:acme/api.git', targets: { ...REMOTE, 'git.upstream': 'origin/main' }, want: [git('fetch')] },
    { name: 'aws s3 cp names the object it writes', command: 'aws --profile prod s3 cp f s3://b/k', want: [{ kind: 'aws', segment: 0, profile: 'prod', region: '', account: '', service: 's3', operation: 'cp', actions: ['s3:PutObject'], resources: ['arn:aws:s3:::b/k'] }] },
    { name: 'the profile, region and account from the digest', command: 'aws lambda invoke --function-name f out.json', targets: { 'aws.profile': 'prod', 'aws.region': 'eu-west-1', 'aws.account': '123456789012' }, want: [{ kind: 'aws', segment: 0, profile: 'prod', region: 'eu-west-1', account: '123456789012', service: 'lambda', operation: 'invoke', actions: ['lambda:InvokeFunction'], resources: ['arn:aws:lambda:eu-west-1:123456789012:function:f'] }] },
    { name: 'kubectl delete in a named context and namespace', command: 'kubectl --context prod -n web delete pod x', want: [{ kind: 'kube', segment: 0, context: 'prod', namespace: 'web', verb: 'delete', resource: 'pod', name: 'x' }] },
    { name: 'kubectl in the resolved context', command: 'kubectl get deploy/api', targets: { 'kube.context': 'staging', 'kube.namespace': 'web' }, want: [{ kind: 'kube', segment: 0, context: 'staging', namespace: 'web', verb: 'get', resource: 'deploy', name: 'api' }] },
    // `set` and `rollout` take a sub-verb; the resource and name follow it
    { name: 'kubectl set env names the workload, not the sub-verb', command: 'kubectl --context qa -n web set env deploy/api P1_NONCE=abc', want: [{ kind: 'kube', segment: 0, context: 'qa', namespace: 'web', verb: 'set', resource: 'deploy', name: 'api' }] },
    { name: 'kubectl set image with the resource and name apart', command: 'kubectl --context qa -n web set image deployment api app=registry.example/app:2', want: [{ kind: 'kube', segment: 0, context: 'qa', namespace: 'web', verb: 'set', resource: 'deployment', name: 'api' }] },
    { name: 'kubectl rollout restart names the workload', command: 'kubectl --context qa -n web rollout restart deploy/api', want: [{ kind: 'kube', segment: 0, context: 'qa', namespace: 'web', verb: 'rollout', resource: 'deploy', name: 'api' }] },
    { name: 'psql -h', command: 'psql -h db.internal', want: [{ kind: 'postgres', segment: 0, host: 'db.internal', port: 5432, database: '' }] },
    { name: 'psql with a URI: the password never reaches the intent', command: 'psql postgres://app:s3cret@db.prod:6432/orders -c "select 1"', want: [{ kind: 'postgres', segment: 0, host: 'db.prod', port: 6432, database: 'orders' }] },
    { name: 'psql $DATABASE_URL from the digest', command: 'psql "$DATABASE_URL"', targets: { 'env.DATABASE_URL': 'postgres://db.prod:5432/app' }, want: [{ kind: 'postgres', segment: 0, host: 'db.prod', port: 5432, database: 'app' }] },
    { name: 'curl to the Vercel API', command: 'curl https://api.vercel.com/v9/projects?teamId=x', want: [{ kind: 'http', segment: 0, host: 'api.vercel.com', method: 'GET', path: '/v9/projects', graphqlOperations: [] }] },
    { name: 'a GraphQL operation names itself', command: `curl https://backboard.railway.app/graphql/v2 -d '{"query":"mutation { volumeDelete(volumeId: \\"v\\") }"}'`, want: [{ kind: 'http', segment: 0, host: 'backboard.railway.app', method: 'POST', path: '/graphql/v2', graphqlOperations: ['volumeDelete'] }] },
  ];
  for (const c of cases) it(c.name, () => expect(extractCredentialIntents({ command: c.command }, c.targets ?? {})).toEqual(c.want));

  const none: Array<{ name: string; command: string; targets?: EcdTargets }> = [
    { name: 'a variable remote', command: 'git push $REMOTE main', targets: REMOTE },
    { name: 'a remote other than the resolved one', command: 'git push upstream main', targets: REMOTE },
    { name: 'no digest and no URL', command: 'git push' },
    { name: 'a cd before the push (the digest read another directory)', command: 'cd ../other && git push', targets: REMOTE },
    { name: 'git -C another repository', command: 'git -C ../other push', targets: REMOTE },
    { name: 'a variable bucket', command: 'aws s3 cp f s3://$B/k', targets: { 'aws.profile': 'prod' } },
    { name: 'no profile known', command: 'aws s3 ls' },
    { name: 'an AWS call with no exact action (cloudformation deploy)', command: 'aws --profile prod cloudformation deploy --stack-name x --template-file t.yaml' },
    { name: 'an unknown AWS service', command: 'aws --profile prod frobnicator do-thing' },
    { name: 'a waiter', command: 'aws --profile prod ec2 wait instance-running' },
    { name: 'kubectl with no context known', command: 'kubectl get pods' },
    { name: 'kubectl against another kubeconfig', command: 'kubectl --kubeconfig ./other get pods', targets: { 'kube.context': 'staging' } },
    { name: 'psql with no host', command: 'psql app' },
    { name: 'psql with a variable host', command: 'psql -h $DB_HOST app' },
    { name: 'curl to a variable URL', command: 'curl $URL' },
    { name: 'an opaque command', command: 'eval "git push"', targets: REMOTE },
    { name: 'a digest value cut short', command: 'git push', targets: { 'git.pushRemote': 'origin', 'git.pushUrl': 'https://github.com/acme/very-long-name…' } },
    { name: 'nothing that reaches a provider', command: 'ls -la && bun test' },
  ];
  for (const c of none) it(`no intent: ${c.name}`, () => expect(extractCredentialIntents({ command: c.command }, c.targets ?? {})).toEqual([]));

  it('a web fetch has an http intent from its classifier output', () => {
    const output = { op: 'web.fetch', command: { riskIds: [], criticalRiskIds: [], approveRiskIds: [], programs: [], wrappers: [], remote: '', parsed: true, production: false, http: { method: 'GET', host: 'docs.example.com', path: '/a', graphqlOperations: [] } } };
    expect(extractCredentialIntents({ output })).toEqual([{ kind: 'http', segment: -1, host: 'docs.example.com', method: 'GET', path: '/a', graphqlOperations: [] }]);
  });

  it('no intent carries a credential, a query or a fragment', () => {
    const intents = extractCredentialIntents({ command: 'git push https://user:tok3n@github.com/acme/api.git && psql postgres://u:pw9@db.x/app && curl "https://api.example.com/x?token=tok3n#frag"' });
    expect(intents.map((i) => i.kind)).toEqual(['git', 'postgres', 'http']);
    const text = JSON.stringify(intents);
    for (const secret of ['tok3n', 'pw9', 'user', 'frag']) expect(text).not.toContain(secret);
  });
});

describe('parseGitRemote', () => {
  it.each([
    ['https://github.com/acme/api.git', { host: 'github.com', owner: 'acme', repo: 'api' }],
    ['ssh://git@github.com:22/acme/api.git', { host: 'github.com', owner: 'acme', repo: 'api' }],
    ['git@github.com:acme/api.git', { host: 'github.com', owner: 'acme', repo: 'api' }],
    ['https://gitlab.example.com/group/sub/repo', { host: 'gitlab.example.com', owner: 'group/sub', repo: 'repo' }],
    ['file:///srv/repo.git', null],
    ['../local/repo', null],
    ['https://github.com/acme', null],
  ])('%s', (url, want) => expect(parseGitRemote(url as string)).toEqual(want as never));
});

describe('awsCliActions (7.1.2)', () => {
  const words = (cmd: string) => cmd.split(' ').map((value) => ({ value }));
  const actions = (cmd: string, ctx = {}) => {
    const p = parseAwsCli(words(cmd));
    if (!p.ok) return p;
    return awsCliActions(p.call, ctx);
  };
  it.each([
    ['aws s3 cp f s3://b/', ['s3:PutObject'], ['arn:aws:s3:::b/f']],
    ['aws s3 cp s3://b/k f', ['s3:GetObject'], ['arn:aws:s3:::b/k']],
    ['aws s3 cp dir s3://b/p --recursive', ['s3:PutObject'], ['arn:aws:s3:::b/p/*']],
    ['aws s3 mv s3://a/x s3://b/y', ['s3:GetObject', 's3:DeleteObject', 's3:PutObject'], ['arn:aws:s3:::a/x', 'arn:aws:s3:::b/y']],
    ['aws s3 sync . s3://b/site --delete', ['s3:ListBucket', 's3:PutObject', 's3:DeleteObject'], ['arn:aws:s3:::b', 'arn:aws:s3:::b/site/*']],
    ['aws s3 ls', ['s3:ListAllMyBuckets'], ['*']],
    ['aws s3 ls s3://b/p', ['s3:ListBucket'], ['arn:aws:s3:::b']],
    ['aws s3 rm s3://b/k', ['s3:DeleteObject'], ['arn:aws:s3:::b/k']],
    ['aws s3 rm s3://b/logs --recursive', ['s3:ListBucket', 's3:DeleteObject'], ['arn:aws:s3:::b', 'arn:aws:s3:::b/logs*']],
    ['aws s3api list-objects-v2 --bucket b', ['s3:ListBucket'], ['arn:aws:s3:::b']],
    ['aws s3api head-object --bucket b --key k', ['s3:GetObject'], ['arn:aws:s3:::b/k']],
    ['aws ec2 describe-instances', ['ec2:DescribeInstances'], ['*']],
    ['aws stepfunctions start-execution --state-machine-arn x', ['states:StartExecution'], ['*']],
    ['aws ecr get-login-password', ['ecr:GetAuthorizationToken'], ['*']],
    ['aws cloudformation delete-stack --stack-name web --region us-east-1', ['cloudformation:DeleteStack'], ['arn:aws:cloudformation:us-east-1:*:stack/web/*']],
    ['aws ecs update-service --cluster prod --service api', ['ecs:UpdateService'], ['arn:aws:ecs:*:*:service/prod/api']],
    ['aws rds delete-db-instance --db-instance-identifier main --region cn-north-1', ['rds:DeleteDbInstance'], ['arn:aws-cn:rds:cn-north-1:*:db:main']],
  ])('%s', (cmd, wantActions, wantResources) => expect(actions(cmd as string)).toEqual({ ok: true, actions: wantActions as string[], resources: wantResources as string[] }));

  it('the account and region come from the profile when the call names none', () => {
    expect(actions('aws lambda get-function --function-name f', { region: 'us-west-2', account: '210987654321' })).toEqual({ ok: true, actions: ['lambda:GetFunction'], resources: ['arn:aws:lambda:us-west-2:210987654321:function:f'] });
  });

  it.each(['aws cloudformation deploy --stack-name x', 'aws logs tail /a', 'aws eks get-token --cluster-name c', 'aws s3api select-object-content --bucket b --key k', 'aws s3 presign s3://b/k', 'aws configure list', 'aws ec2 wait instance-running'])('%s is aws-action-unknown', (cmd) => {
    expect(actions(cmd)).toMatchObject({ ok: false, code: 'aws-action-unknown' });
  });

  it('kebab-case to PascalCase', () => expect(awsOperationName('describe-db-instances')).toBe('DescribeDbInstances'));
  it('a word expanded at run time is unresolvable', () => expect(parseAwsCli([{ value: 'aws' }, { value: 's3' }, { value: 'ls' }, { value: 's3://$B', dynamic: true }])).toMatchObject({ ok: false }));
});


describe('gh pr merge and the exec wrapper', () => {
  const merge = { kind: 'git', segment: 0, host: 'github.com', owner: 'acme', repo: 'api', op: 'push', via: 'gh-pr-merge' };
  it('reads a push on the one named repository, bare or under swayantra exec --source', () => {
    expect(extractCredentialIntents({ command: 'gh pr merge 7 --repo acme/api --merge --match-head-commit 0123456789abcdef0123456789abcdef01234567' })).toEqual([merge]);
    expect(extractCredentialIntents({ command: '/opt/sy/bin/swayantra exec --source gh-merger -- gh pr merge 7 -R acme/api --merge' })).toEqual([merge]);
    expect(extractCredentialIntents({ command: 'gh pr merge --repo=acme/api.git 7 --squash' })).toEqual([merge]);
    expect(extractCredentialIntents({ command: 'gh pr merge https://github.com/acme/api/pull/7 --merge' })).toEqual([merge]);
    expect(extractCredentialIntents({ command: 'gh pr merge 7 --repo ghe.acme.example/acme/api' })).toEqual([{ ...merge, host: 'ghe.acme.example' }]);
  });
  it('reads nothing without a named repository, for other gh commands, or for a value the shell expands', () => {
    for (const command of ['gh pr merge 7 --merge', 'gh pr view 7 --repo acme/api', 'gh pr merge 7 --repo "$REPO"', 'gh pr merge 7 --repo acme', 'gh pr merge 7 --body --repo acme/api', 'gh api -X PUT repos/acme/api/pulls/7/merge']) {
      expect({ command, intents: extractCredentialIntents({ command }) }).toEqual({ command, intents: [] });
    }
  });
  it('binds a lease to the argv the helper presents: the exec wrapper\'s inner command, the HTTP helper canonically', () => {
    const argv = (c: string) => { const p = parseCommand(c); if (!p.ok) throw new Error('unparsable'); return p.segments[0]!.argv; };
    expect(leaseArgvOf(argv('/opt/sy/bin/swayantra exec --source gh-merger -- gh pr merge 7 -R acme/api --merge'))).toEqual(['gh', 'pr', 'merge', '7', '-R', 'acme/api', '--merge']);
    expect(leaseArgvOf(argv('/opt/sy/bin/swayantra http GET https://api.example.com/x'))).toEqual(['swayantra', 'http', 'GET', 'https://api.example.com/x']);
    expect(leaseArgvOf(argv('git push https://github.com/acme/api.git HEAD:refs/heads/x'))).toEqual(['git', 'push', 'https://github.com/acme/api.git', 'HEAD:refs/heads/x']);
    // exec --lease is not a source fetch, and a wrapper with nothing after -- is left as it is
    expect(leaseArgvOf(['swayantra', 'exec', '--lease', 'n', '--', 'psql'])).toEqual(['swayantra', 'exec', '--lease', 'n', '--', 'psql']);
    expect(leaseArgvOf(['swayantra', 'exec', '--source', 'pg', '--'])).toEqual(['swayantra', 'exec', '--source', 'pg', '--']);
  });

  it('binds the inner command for `--source=<s>` too, the spelling the exec wrapper also takes (P1 review of f658e4d8)', () => {
    const argv = (c: string) => { const p = parseCommand(c); if (!p.ok) throw new Error('unparsable'); return p.segments[0]!.argv; };
    const inner = ['gh', 'pr', 'merge', '7', '--merge'];
    expect(leaseArgvOf(argv('swayantra exec --source=gh-merger -- gh pr merge 7 --merge'))).toEqual(inner);
    expect(leaseArgvOf(argv('swayantra exec --source gh-merger -- gh pr merge 7 --merge'))).toEqual(inner);
    expect(leaseArgvOf(['swayantra', 'exec', '--source=pg', '--'])).toEqual(['swayantra', 'exec', '--source=pg', '--']);
    expect(leaseArgvOf(['swayantra', 'exec', '--sourcery', '--', 'psql'])).toEqual(['swayantra', 'exec', '--sourcery', '--', 'psql']);
  });

  it('binds git by its name alone, as the git credential helper reports it, whichever path the agent ran (review)', () => {
    const argv = (c: string) => { const p = parseCommand(c); if (!p.ok) throw new Error('unparsable'); return p.segments[0]!.argv; };
    const want = ['git', 'push', 'origin', 'main'];
    expect(leaseArgvOf(argv('/usr/bin/git push origin main'))).toEqual(want);
    expect(leaseArgvOf(argv('git push origin main'))).toEqual(want);
    expect(leaseArgvOf(argv('/opt/sy/bin/swayantra exec --source gh -- /usr/bin/git push origin main'))).toEqual(want);
    expect(leaseArgvOf(['C:\\Program Files\\Git\\cmd\\git.exe', 'push', 'origin', 'main'])).toEqual(want);
    expect(canonicalLeaseArgv(['/usr/bin/git', 'push', 'origin', 'main'])).toEqual(want);
    // only the program word changes, and only for git: other programs and git's look-alikes keep their spelling
    expect(leaseArgvOf(argv('/usr/local/bin/kubectl -n web get deploy/api'))).toEqual(['/usr/local/bin/kubectl', '-n', 'web', 'get', 'deploy/api']);
    expect(leaseArgvOf(['/usr/bin/gitk', 'push'])).toEqual(['/usr/bin/gitk', 'push']);
    expect(leaseArgvOf(['/usr/bin/git', 'push', '/usr/bin/git'])).toEqual(['git', 'push', '/usr/bin/git']);
  });
});
