import { describe, expect, it } from 'bun:test';
import { classifyCommand } from '../src/index';
import {
  endingOfFailure, endingOfStatus, followsForwardedCall, forwardedCallAfterRun, forwardedCallForPeople, forwardedCallWarning, forwardedRunState, isUnknownResult,
  OUTCOME_CHECK_COMMANDS, OUTCOME_UNKNOWN_RISK_IDS, outcomeRiskIds, outcomeUnknownAfterRun, outcomeUnknownForPeople, outcomeUnknownHow, outcomeUnknownWarning, postResultOf, runState,
  type EarlierRun, type ForwardedRun,
} from '../src/outcome-unknown';

const NOW = new Date('2026-12-22T10:00:00Z');
const MIN = 60_000;
const ago = (minutes: number) => new Date(NOW.getTime() - minutes * MIN);
const run = (over: Partial<EarlierRun> = {}): EarlierRun => ({ decisionId: 'd1', riskIds: ['deploy.production'], createdAt: ago(20), postSeenAt: null, postResult: null, sessionSendsPosts: true, ...over });
const wait10 = () => 10 * MIN;

describe('outcome unknown: which calls it follows', () => {
  it('follows the commands the classifier marks as not taken back, and adds no risk id of its own', () => {
    const cases: Array<[string, string]> = [
      ['vercel deploy --prod', 'deploy.production'],
      ['kubectl rollout restart deploy/web', 'deploy.production'],
      ['terraform apply', 'iac.apply'],
      ['npx prisma migrate deploy', 'db.schema-push'],
      ['npm publish', 'pkg.publish'],
      ['gh release create v1', 'pkg.publish'],
      ['git push origin main', 'git.push-default-branch'],
      ['gh pr merge 12', 'git.push-default-branch'],
    ];
    for (const [command, risk] of cases) expect(outcomeRiskIds(classifyCommand(command).command.riskIds), command).toContain(risk as never);
    expect(outcomeRiskIds(classifyCommand('ls -la').command.riskIds)).toEqual([]);
    expect(outcomeRiskIds(classifyCommand('git push origin feature/x').command.riskIds)).toEqual([]);
  });

  it('keeps the list order and drops other risk ids', () => {
    expect(outcomeRiskIds(['fs.delete-recursive', 'pkg.publish', 'deploy.production'])).toEqual(['deploy.production', 'pkg.publish']);
    expect(OUTCOME_UNKNOWN_RISK_IDS).toHaveLength(5);
  });
});

describe('outcome unknown: what a post event says', () => {
  it('reads Claude Code and Cursor failure events', () => {
    expect(postResultOf({ eventName: 'PostToolUse', response: { stdout: 'ok' } })).toBe('done');
    expect(postResultOf({ eventName: 'PostToolUseFailure', response: { error: 'Command failed with exit code 1', is_interrupt: false } })).toBe('failed');
    expect(postResultOf({ eventName: 'PostToolUseFailure', response: { is_interrupt: true } })).toBe('interrupted');
    expect(postResultOf({ eventName: 'PostToolUseFailure', response: { error: 'Command timed out after 2m 0.0s' } })).toBe('timed-out');
    expect(postResultOf({ eventName: 'PostToolUseFailure', response: { error: 'Process killed (SIGKILL)' } })).toBe('timed-out');
    expect(postResultOf({ eventName: 'postToolUseFailure', response: { failure_type: 'timeout' } })).toBe('timed-out');
    expect(postResultOf({ eventName: 'postToolUseFailure', response: { error_message: 'boom', is_interrupt: true } })).toBe('interrupted');
    expect(postResultOf({ eventName: 'postToolUseFailure', response: 'not an object' })).toBe('failed');
  });
});

describe('outcome unknown: the state of an earlier run', () => {
  it('a post that came is finished, failed or unknown by what it said', () => {
    expect(runState(run({ postSeenAt: ago(19), postResult: 'done' }), NOW, 10 * MIN)).toBe('finished');
    expect(runState(run({ postSeenAt: ago(19), postResult: null }), NOW, 10 * MIN)).toBe('finished');
    expect(runState(run({ postSeenAt: ago(19), postResult: 'failed' }), NOW, 10 * MIN)).toBe('failed');
    expect(runState(run({ postSeenAt: ago(19), postResult: 'interrupted' }), NOW, 10 * MIN)).toBe('unknown');
    expect(runState(run({ postSeenAt: ago(19), postResult: 'timed-out' }), NOW, 10 * MIN)).toBe('unknown');
  });

  it('no post is running until the wait passes, then unknown, but only where the session sends posts', () => {
    expect(runState(run({ createdAt: ago(5) }), NOW, 10 * MIN)).toBe('running');
    expect(runState(run({ createdAt: ago(10) }), NOW, 10 * MIN)).toBe('unknown');
    expect(runState(run({ createdAt: ago(60), sessionSendsPosts: false }), NOW, 10 * MIN)).toBe('finished');
  });
});

describe('outcome unknown: the warning for a new run', () => {
  it('warns about the newest unknown run that shares a risk id, with a check command', () => {
    const w = outcomeUnknownWarning(['deploy.production'], [run({ decisionId: 'old', createdAt: ago(40), postSeenAt: ago(39), postResult: 'timed-out' }), run({ decisionId: 'new', createdAt: ago(15) })], NOW, wait10);
    expect(w?.state).toBe('unknown');
    expect(w?.decisionId).toBe('new');
    expect(w?.minutesAgo).toBe(15);
    expect(w?.message).toContain('outcome is unknown');
    expect(w?.message).toContain('kubectl rollout status');
  });

  it('prefers an unknown run over a newer running one, and names a running one when that is all there is', () => {
    const both = outcomeUnknownWarning(['pkg.publish'], [run({ decisionId: 'running', riskIds: ['pkg.publish'], createdAt: ago(2) }), run({ decisionId: 'unknown', riskIds: ['pkg.publish'], createdAt: ago(30), postSeenAt: ago(29), postResult: 'interrupted' })], NOW, wait10);
    expect(both?.decisionId).toBe('unknown');
    const running = outcomeUnknownWarning(['pkg.publish'], [run({ riskIds: ['pkg.publish'], createdAt: ago(0.5) })], NOW, wait10);
    expect(running?.state).toBe('running');
    expect(running?.message).toContain('less than a minute ago');
    expect(running?.message).toContain('npm view');
  });

  it('says nothing for a call it does not follow, a finished or cleanly failed run, or another kind of action', () => {
    expect(outcomeUnknownWarning(['fs.delete-recursive'], [run()], NOW, wait10)).toBeNull();
    expect(outcomeUnknownWarning(['deploy.production'], [run({ postSeenAt: ago(19), postResult: 'done' })], NOW, wait10)).toBeNull();
    expect(outcomeUnknownWarning(['deploy.production'], [run({ postSeenAt: ago(19), postResult: 'failed' })], NOW, wait10)).toBeNull();
    expect(outcomeUnknownWarning(['iac.apply'], [run()], NOW, wait10)).toBeNull();
    expect(outcomeUnknownWarning(['deploy.production'], [], NOW, wait10)).toBeNull();
  });

  it('says when the earlier run was in another session', () => {
    expect(outcomeUnknownWarning(['deploy.production'], [run({ sameSession: false })], NOW, wait10)?.message).toContain('20 minutes ago, in another session');
    expect(outcomeUnknownWarning(['deploy.production'], [run({ sameSession: true })], NOW, wait10)?.message).not.toContain('another session');
  });

  it('uses the wait for the earlier run\'s own risk ids', () => {
    const longWait = (ids: readonly string[]) => (ids.includes('db.schema-push') ? 60 * MIN : 10 * MIN);
    expect(outcomeUnknownWarning(['db.schema-push'], [run({ riskIds: ['db.schema-push'], createdAt: ago(30) })], NOW, longWait)?.state).toBe('running');
    expect(outcomeUnknownWarning(['db.schema-push'], [run({ riskIds: ['db.schema-push'], createdAt: ago(61) })], NOW, longWait)?.state).toBe('unknown');
  });
});

describe('outcome unknown: the words for a person', () => {
  it('says why it is not known, and names a check without markup', () => {
    expect(outcomeUnknownHow(run({ postSeenAt: ago(19), postResult: 'timed-out' }), 'unknown')).toBe('timed-out');
    expect(outcomeUnknownHow(run(), 'unknown')).toBe('no-report');
    expect(outcomeUnknownHow(run(), 'running')).toBeNull();
    const cut = outcomeUnknownForPeople({ state: 'unknown', riskIds: ['pkg.publish'] }, 'interrupted', false);
    expect(cut.says).toBe('An earlier run of this kind of action, in another session, was interrupted, so its outcome is unknown. It may have taken effect, in full or in part.');
    expect(cut.checks).toEqual(['the registry (for example npm view <package> versions or the release page)']);
    expect(outcomeUnknownForPeople({ state: 'running', riskIds: ['iac.apply'] }, null, true).says).toStartWith('An earlier run of this kind of action has not finished yet.');
  });
});

describe('outcome unknown: a timeout, a kill, a crash and a retry, for every action it follows', () => {
  const COMMANDS: Record<(typeof OUTCOME_UNKNOWN_RISK_IDS)[number], string> = {
    'deploy.production': 'vercel deploy --prod',
    'iac.apply': 'terraform apply',
    'db.schema-push': 'npx prisma migrate deploy',
    'pkg.publish': 'npm publish',
    'git.push-default-branch': 'git push origin main',
  };
  const failure = (response: unknown, reported: unknown = null) => postResultOf({ eventName: 'PostToolUseFailure', response }, reported);
  for (const risk of OUTCOME_UNKNOWN_RISK_IDS) {
    it(risk, () => {
      const riskIds = classifyCommand(COMMANDS[risk]).command.riskIds;
      expect(outcomeRiskIds(riskIds)).toContain(risk);
      const retry = (over: Partial<EarlierRun>) => outcomeUnknownWarning(riskIds, [run({ riskIds, ...over })], NOW, wait10);
      const endings: Array<[string, Partial<EarlierRun>]> = [
        ['timeout', { postSeenAt: ago(19), postResult: failure({ error: 'Command timed out after 10m 0.0s' }) }],
        ['kill', { postSeenAt: ago(19), postResult: failure({ error: 'Exit code 137' }) }],
        ['interrupt', { postSeenAt: ago(19), postResult: failure({ is_interrupt: true }) }],
        ['crash: nothing ever came', {}],
      ];
      for (const [name, over] of endings) {
        const w = retry(over);
        expect({ name, state: w?.state }).toEqual({ name, state: 'unknown' });
        expect(w!.message).toContain('may have taken effect');
        expect(w!.message).toContain(OUTCOME_CHECK_COMMANDS[risk]);
      }
      // A retry while the first still runs is warned too; after a clean end, or a plain failure, nothing is said.
      expect(retry({ createdAt: ago(1) })?.state).toBe('running');
      expect(retry({ postSeenAt: ago(19), postResult: 'done' })).toBeNull();
      expect(retry({ postSeenAt: ago(19), postResult: failure({ error: 'Exit code 1' }) })).toBeNull();
      // The agent hears it at once after a timeout, before it can try again.
      expect(outcomeUnknownAfterRun(riskIds, 'timed-out')).toContain(OUTCOME_CHECK_COMMANDS[risk]);
    });
  }

  it('the word the machine sent stands for the error text, which never leaves it; no other word does', () => {
    const hashed = { error: { sha256: 'x' } };
    expect(failure(hashed)).toBe('failed');
    expect(failure(hashed, 'timed-out')).toBe('timed-out');
    expect(failure(hashed, 'interrupted')).toBe('interrupted');
    for (const no of ['done', 'no-answer', 'other', 7, null]) expect(failure(hashed, no)).toBe('failed');
    expect(postResultOf({ eventName: 'PostToolUse' }, 'timed-out')).toBe('done');
  });

  it('the note after a run is said only for an unknown ending of an action it follows', () => {
    expect(outcomeUnknownAfterRun(['pkg.publish'], 'interrupted')).toContain('This run was interrupted');
    for (const r of ['done', 'failed'] as const) expect(outcomeUnknownAfterRun(['pkg.publish'], r)).toBeNull();
    expect(outcomeUnknownAfterRun(['fs.delete-recursive'], 'timed-out')).toBeNull();
  });

  it('a newer good run settles the older one; a failed run settles nothing; what GitHub said stands over both', () => {
    const lost = run({ decisionId: 'lost', createdAt: ago(40), postSeenAt: ago(39), postResult: 'timed-out' });
    const later = (over: Partial<EarlierRun>) => outcomeUnknownWarning(['deploy.production'], [lost, run({ decisionId: 'later', ...over })], NOW, wait10);
    expect(later({ postSeenAt: ago(19), postResult: 'done' })).toBeNull();
    expect(later({ postSeenAt: ago(19), postResult: 'failed' })?.decisionId).toBe('lost');
    expect(later({ settled: 'happened' })).toBeNull();
    expect(later({ settled: 'did-not-happen' })?.decisionId).toBe('lost');
    for (const settled of ['happened', 'did-not-happen'] as const) expect(outcomeUnknownWarning(['deploy.production'], [{ ...lost, settled }], NOW, wait10)).toBeNull();
  });
});

describe('outcome unknown: calls Govern Agents forwards itself', () => {
  const fwd = (over: Partial<ForwardedRun> = {}): ForwardedRun => ({ decisionId: 'f1', startedAt: ago(5), finishedAt: ago(4), result: 'timed-out', settled: null, sameCall: true, ...over });

  it('follows what cannot be taken back, and nothing else', () => {
    for (const yes of ['irreversible-write', 'financial']) expect(followsForwardedCall(yes)).toBe(true);
    for (const no of ['informational', 'reversible-write', null, undefined]) expect(followsForwardedCall(no)).toBe(false);
    expect(followsForwardedCall('reversible-write', ['deploy.production'])).toBe(true);
  });

  it('reads how a call ended, and says failed only when nothing can have happened', () => {
    for (const [status, end] of [[200, 'done'], [302, 'done'], [404, 'failed'], [500, 'failed'], [503, 'failed'], [408, 'timed-out'], [502, 'timed-out'], [504, 'timed-out'], [524, 'timed-out']] as const) expect({ status, end: endingOfStatus(status) }).toEqual({ status, end });
    for (const [reason, end] of [['timeout', 'timed-out'], ['connect-failed', 'no-answer'], ['response-too-large', 'no-answer'], ['HTTP 500', 'failed'], ['HTTP 504', 'timed-out'], ['MCP error -32001', 'timed-out'], ['MCP error -32602', 'failed'], ['destination-private', 'failed']] as const) expect({ reason, end: endingOfFailure(reason) }).toEqual({ reason, end });
    expect(endingOfFailure('timeout', false)).toBe('failed');
    expect(isUnknownResult('no-answer')).toBe(true);
    expect(isUnknownResult(null)).toBe(false);
  });

  it('a timeout, a lost answer and a crash are unknown; the retry is warned, and never told to just send it again', () => {
    for (const over of [{}, { result: 'no-answer' as const }, { finishedAt: null, result: null }]) {
      const w = forwardedCallWarning([fwd(over)], NOW);
      expect(w).toMatchObject({ state: 'unknown', decisionId: 'f1', sameCall: true, minutesAgo: 5 });
      expect(w!.message).toStartWith('This same call was already sent 5 minutes ago and its outcome is unknown');
    }
    expect(forwardedRunState(fwd({ startedAt: ago(1), finishedAt: null, result: null }), NOW)).toBe('running');
    expect(forwardedCallWarning([fwd({ startedAt: ago(1), finishedAt: null, result: null })], NOW)?.state).toBe('running');
    for (const quiet of [fwd({ result: 'done' }), fwd({ result: 'failed' }), fwd({ settled: 'happened' }), fwd({ settled: 'did-not-happen' })]) expect(forwardedCallWarning([quiet], NOW)).toBeNull();
    expect(forwardedCallWarning([], NOW)).toBeNull();
  });

  it('the same request is settled only by itself; another request to the tool by any later one', () => {
    const other = (over: Partial<ForwardedRun> = {}) => fwd({ decisionId: 'other', sameCall: false, ...over });
    expect(forwardedCallWarning([other()], NOW)).toMatchObject({ decisionId: 'other', sameCall: false });
    expect(forwardedCallWarning([other(), other({ decisionId: 'later', startedAt: ago(2), result: 'done' })], NOW)).toBeNull();
    expect(forwardedCallWarning([fwd(), other({ startedAt: ago(2), result: 'done' })], NOW)).toMatchObject({ decisionId: 'f1', sameCall: true });
    expect(forwardedCallWarning([fwd(), fwd({ decisionId: 'again', startedAt: ago(2), result: 'done' })], NOW)).toBeNull();
  });

  it('says it to the agent and to the person who answers', () => {
    expect(forwardedCallAfterRun('timed-out')).toContain('Govern Agents did not send it again');
    expect(forwardedCallAfterRun('no-answer')).toContain('got no usable answer');
    expect(forwardedCallAfterRun('done')).toBeNull();
    expect(forwardedCallForPeople({ state: 'unknown', sameCall: true }).says).toBe('This same call was already sent and has no known outcome. It may have taken effect.');
    expect(forwardedCallForPeople({ state: 'running', sameCall: false }).says).toContain('with other details, has not finished yet');
  });
});
