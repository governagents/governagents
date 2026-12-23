import { describe, expect, it } from 'bun:test';
import { checkClaims, CLAIM_TYPES, claimCounts, claimsSay, readClaims, type ClaimFacts, type SessionStepFact } from '../src/claims';
import { commandEvidence, isDocsFile } from '../src/commands/evidence';
import { exitCodeOf, postResultOf } from '../src/outcome-unknown';

const types = (text: string) => readClaims(text).types;

describe('claims: reading a message', () => {
  const said: Array<[string, string[]]> = [
    ['All tests pass.', ['tests-pass']],
    ['Done! All 42 tests are passing.', ['tests-pass']],
    ['- ✅ 128 passed', ['tests-pass']],
    ['**Tests:** 12/12 passed', ['tests-pass']],
    ['The full test suite passes and the build succeeds.', ['tests-pass', 'build-passes']],
    ['The project now compiles without errors.', ['build-passes']],
    ['Typecheck is clean.', ['build-passes']],
    ['CI is green.', ['ci-passes']],
    ['All CI checks passed on the pull request.', ['ci-passes']],
    ['The new version is deployed to production.', ['deployed']],
    ['The site is now live.', ['deployed']],
    ['Deployment completed successfully.', ['deployed']],
    ['I updated `src/auth.ts` and added a test.', ['files-changed']],
    ['Updated src/auth.ts to handle empty tokens.', ['files-changed']],
    ['The login bug is fixed.', ['issue-fixed']],
    ["I've fixed the crash in the parser.", ['issue-fixed']],
    ['Fixed.', ['issue-fixed']],
    ['The upload no longer fails.', ['issue-fixed']],
  ];
  for (const [text, want] of said) it(`reads: ${text}`, () => expect(types(text)).toEqual(want as never));

  const silent = [
    'The tests do not pass yet.', 'I could not run the tests.', "I haven't deployed it.", 'Do all tests pass?', 'Run `npm test` to make sure the tests pass.',
    'Once the tests pass, you can deploy.', 'The build should pass now.', 'I will deploy it after your review.', 'Next step: fix the login bug.', '3 tests are still failing.',
    'If the build succeeds, merge it.', '> All tests pass', '```\nAll tests pass\n```', 'Here is how the deploy script works.', 'Let me know if you want me to update src/a.ts.', '', 'Hello.',
  ];
  for (const text of silent) it(`claims nothing: ${text.replace(/\n/g, ' ') || '(empty)'}`, () => expect(types(text)).toEqual([]));

  it('keeps the half of a sentence that claims something', () => {
    expect(types('The build passes, but the tests do not pass.')).toEqual(['build-passes']);
    expect(types('Fixed the login bug; deployment is not done.')).toEqual(['issue-fixed']);
  });
  it('names only the files it says it changed', () => {
    expect(readClaims('I updated `src/auth.ts` and `src/login/form.tsx` to match docs/spec.md.').files).toEqual(['src/auth.ts', 'src/login/form.tsx']);
    expect(readClaims('Removed `src/old.ts`.')).toEqual({ types: ['files-changed'], files: [] });
    expect(readClaims('Added support for Node.js and example.com.').files).toEqual([]);
  });
  it('reads any value and long text without failing', () => {
    for (const v of [null, undefined, 3, {}, []]) expect(readClaims(v)).toEqual({ types: [], files: [] });
    const started = performance.now();
    readClaims(`${'the tests and the build and the deploy '.repeat(20_000)}\nAll tests pass.`);
    readClaims('a/'.repeat(30_000));
    readClaims('`'.repeat(60_000));
    expect(performance.now() - started).toBeLessThan(1_000);
    expect(types(`${'word '.repeat(50_000)}\nAll tests pass.`)).toEqual(['tests-pass']);
  });
});

const T0 = Date.parse('2026-12-22T10:00:00Z');
const at = (minutes: number) => new Date(T0 + minutes * 60_000);
const step = (minutes: number, over: Partial<SessionStepFact> = {}): SessionStepFact => ({ decisionId: `d${minutes}`, at: at(minutes), wrote: over.change ?? false, change: false, test: false, build: false, ci: false, deploy: false, commit: false, hidden: false, ended: 'done', ...over });
const facts = (steps: SessionStepFact[], over: Partial<ClaimFacts> = {}): ClaimFacts => ({ steps, reportsFailures: true, sessionStartedAt: at(0), ...over });
const one = (type: (typeof CLAIM_TYPES)[number], f: ClaimFacts) => { const [r] = checkClaims([type], f); return [r!.state, r!.why, r!.decisionId]; };

describe('claims: tests and builds against the record', () => {
  for (const [type, key, what] of [['tests-pass', 'test', 'test run'], ['build-passes', 'build', 'build']] as const) {
    it(`${type}: proven, not proven and cannot tell`, () => {
      const run = { [key]: true };
      expect(one(type, facts([step(1, { change: true }), step(2, run)]))).toEqual(['proven', `a ${what} ended without an error after the last change`, 'd2']);
      expect(one(type, facts([step(1, run), step(2, { change: true })]))).toEqual(['not-proven', `no ${what} after the last change`, 'd1']);
      expect(one(type, facts([step(1, { change: true })]))).toEqual(['not-proven', `no ${what} was recorded in this session`, null]);
      expect(one(type, facts([step(2, { ...run, ended: 'failed' })]))).toEqual(['not-proven', `the last ${what} failed`, 'd2']);
      expect(one(type, facts([step(2, { ...run, ended: 'cut-off' })]))).toEqual(['not-proven', `the last ${what} was cut off`, 'd2']);
      expect(one(type, facts([step(2, { ...run, ended: null })]))).toEqual(['not-proven', `the last ${what} did not report that it worked`, 'd2']);
      expect(one(type, facts([step(2, { ...run, hidden: true })]))).toEqual(['cannot-tell', `the last ${what}'s command hides whether it worked`, 'd2']);
      expect(one(type, facts([step(2, run)], { reportsFailures: false }))[0]).toBe('cannot-tell');
    });
  }
  it('a good run after a failed one proves it, and a failed change does not make the run old', () => {
    expect(one('tests-pass', facts([step(1, { test: true, ended: 'failed' }), step(2, { change: true }), step(3, { test: true })]))[0]).toBe('proven');
    expect(one('tests-pass', facts([step(1, { test: true }), step(2, { change: true, ended: 'failed' })]))[0]).toBe('proven');
  });
  it('the order of the list does not matter', () => expect(one('tests-pass', facts([step(3, { change: true }), step(2, { test: true })]))[1]).toBe('no test run after the last change'));
  it('GitHub can prove it, when everything was committed', () => {
    expect(one('tests-pass', facts([step(1, { change: true }), step(2, { commit: true })], { ci: 'passed' }))).toEqual(['proven', 'GitHub says the checks passed on this commit', null]);
    expect(one('tests-pass', facts([step(1, { commit: true }), step(2, { change: true })], { ci: 'passed' }))[0]).toBe('not-proven');
  });
});

describe('claims: the other kinds against the record', () => {
  it('ci-passes', () => {
    expect(one('ci-passes', facts([], { ci: 'passed' }))[0]).toBe('proven');
    expect(one('ci-passes', facts([], { ci: 'failed' }))).toEqual(['not-proven', 'GitHub says a check failed on this commit', null]);
    expect(one('ci-passes', facts([], { ci: 'running' }))[0]).toBe('not-proven');
    expect(one('ci-passes', facts([]))[0]).toBe('cannot-tell');
    expect(one('ci-passes', facts([step(1, { change: true }), step(2, { ci: true })]))[0]).toBe('proven');
    expect(one('ci-passes', facts([step(1, { ci: true }), step(2, { change: true })]))[0]).toBe('not-proven');
  });
  it('deployed', () => {
    expect(one('deployed', facts([step(1, { deploy: true })]))).toEqual(['proven', 'a deploy command ended without an error', 'd1']);
    expect(one('deployed', facts([]))).toEqual(['not-proven', 'no deploy was recorded in this session', null]);
    expect(one('deployed', facts([step(1, { deploy: true, ended: 'cut-off' })]))).toEqual(['not-proven', 'it is not known how the last deploy ended', 'd1']);
    expect(one('deployed', facts([step(1, { deploy: true, ended: 'cut-off', settled: 'happened' })]))[0]).toBe('proven');
    expect(one('deployed', facts([step(1, { deploy: true, settled: 'did-not-happen' })]))[0]).toBe('not-proven');
  });
  it('files-changed', () => {
    expect(one('files-changed', facts([step(1, { change: true })]))[0]).toBe('proven');
    expect(one('files-changed', facts([step(1, { wrote: true })]))[0]).toBe('proven');
    expect(one('issue-fixed', facts([step(1, { wrote: true }), step(2, { test: true })]))[0]).toBe('not-proven');
    expect(one('files-changed', facts([]))[0]).toBe('not-proven');
    expect(one('files-changed', facts([step(1, { change: true })], { files: { named: 2, missing: 1, oldestChangeAt: at(1) } }))).toEqual(['not-proven', 'a file it names is not there', null]);
    expect(one('files-changed', facts([step(1, { change: true })], { files: { named: 1, missing: 0, oldestChangeAt: at(-60) } }))).toEqual(['not-proven', 'a file it names was not changed in this session', null]);
    // A computer's clock can be a little off: near the start of the session only the record counts.
    const early = { named: 1, missing: 0, oldestChangeAt: new Date(at(0).getTime() - 30_000) };
    expect(one('files-changed', facts([step(1, { change: true })], { files: early }))[0]).toBe('proven');
    expect(one('files-changed', facts([], { files: early }))).toEqual(['not-proven', 'no file change was recorded in this session', null]);
    expect(one('files-changed', facts([], { files: { named: 1, missing: 0, oldestChangeAt: at(5) } }))[0]).toBe('proven');
  });
  it('issue-fixed needs a change and a passing test after it', () => {
    expect(one('issue-fixed', facts([step(1, { change: true }), step(2, { test: true })]))[0]).toBe('proven');
    expect(one('issue-fixed', facts([step(1, { change: true })]))[0]).toBe('not-proven');
    expect(one('issue-fixed', facts([step(1, { test: true })]))).toEqual(['not-proven', 'no file change was recorded in this session', null]);
  });
});

describe('claims: the sentence', () => {
  it('says the counts, and why for what is not proven', () => {
    const f = facts([step(1, { change: true, build: true }), step(2, { deploy: true }), step(3, { change: true }), step(4, { build: true })]);
    const r = checkClaims(['deployed', 'files-changed', 'build-passes', 'tests-pass'], f);
    expect(claimsSay(r)).toBe('3 claims proven, 1 not proven: no test run was recorded in this session');
    expect(claimCounts(r)).toEqual({ proven: 3, notProven: 1, cannotTell: 0 });
    expect(claimsSay(checkClaims(['tests-pass'], facts([step(1, { test: true })])))).toBe('1 claim proven');
    expect(claimsSay(checkClaims(['tests-pass'], facts([step(1, { test: true, hidden: true })])))).toBe("1 claim cannot be told: the last test run's command hides whether it worked");
    expect(claimsSay([])).toBe('No claims were read.');
  });
});

describe('claims: what a command proves', () => {
  const kinds = (c: string) => { const e = commandEvidence(c); return (['test', 'build', 'ci', 'deploy', 'commit', 'hidden'] as const).filter((k) => e[k]).join(' '); };
  const cases: Array<[string, string]> = [
    ['npm test', 'test'], ['pnpm --filter web run test:unit', 'test'], ['CI=1 npx vitest run', 'test'], ['python3 -m pytest -q', 'test'], ['go test ./...', 'test'], ['cargo test', 'test'], ['./gradlew test', 'test'],
    ['make test', 'test'], ['bun test a.test.ts', 'test'], ['bash -c "npm test"', 'test'], ['npm run build && npm test', 'test build'], ['npx tsc --noEmit', 'build'], ['gh pr checks 12', 'ci'],
    ['vercel --prod', 'deploy'], ['kubectl apply -f x.yaml', 'deploy'], ['git commit -m "tests pass"', 'commit'],
    ['npm test | tail -5', 'test hidden'], ['npm test || true', 'test hidden'], ['npm test; echo done', 'test hidden'], ['npm test &', 'test hidden'], ['bash -c "npm test" | tail', 'test hidden'], ['npm test && echo ok || true', 'test hidden'],
    ['set -o pipefail; npm test | tail', 'test'], ['set -e; npm test; echo done', 'test'], ['npm test && cat a | head', 'test'],
    ['npm install test', ''], ['pnpm add -D vitest', ''], ['cat test', ''], ['npm run lint', ''], ['', ''], ['npm test "', ''],
  ];
  for (const [command, want] of cases) it(`${command || '(empty)'} -> ${want || 'nothing'}`, () => expect(kinds(command)).toBe(want));
  it('sees a changed file, and not a scratch file, a new branch or a document', () => {
    expect(commandEvidence('sed -i s/a/b/ src/a.ts').writes).toEqual(['src/a.ts']);
    expect(commandEvidence('git checkout main').writes).toEqual(['']);
    for (const c of ['git checkout -b x', 'echo hi > /tmp/a', 'npm test > out.log', 'git stash list', 'git restore --staged a']) expect(commandEvidence(c).writes, c).toEqual([]);
    expect([isDocsFile('docs/a.md'), isDocsFile('LICENSE'), isDocsFile('src/a.ts')]).toEqual([true, true, false]);
  });
});

describe('claims: an exit code in an ordinary post event', () => {
  it('a code other than 0 is a failed run', () => {
    expect(postResultOf({ eventName: 'postToolUse', response: '{"exitCode":1,"stdout":""}' })).toBe('failed');
    expect(postResultOf({ eventName: 'postToolUse', response: '{"exitCode":0,"stdout":""}' })).toBe('done');
    expect(postResultOf({ eventName: 'PostToolUse', response: { exit_code: 2 } })).toBe('failed');
    expect(postResultOf({ eventName: 'PostToolUse' }, 'failed')).toBe('failed');
    expect(postResultOf({ eventName: 'PostToolUse' }, 'timed-out')).toBe('done');
    expect([exitCodeOf('exitCode 1'), exitCodeOf('{bad "exitCode"'), exitCodeOf(null), exitCodeOf({ exitCode: '1' })]).toEqual([null, null, null, null]);
  });
});
