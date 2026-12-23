/**
 * "Outcome unknown" for actions that cannot be taken back.
 *
 * A deploy, a migration, a publish, a push to the default branch or an infrastructure apply that times out or is
 * killed part way may have happened, or half happened. An agent that simply runs it again can deploy twice or publish
 * twice. These rules decide, from what was recorded about earlier runs, whether a new run of the same kind should come
 * with a warning and a command that checks the real state first. They only label: nothing here refuses a call.
 *
 * Pure: no database, no clock of its own.
 */

/** The risk ids whose actions cannot be taken back. Commands carry them from the classifier; no risk id is added for this. */
export const OUTCOME_UNKNOWN_RISK_IDS = ['deploy.production', 'iac.apply', 'db.schema-push', 'pkg.publish', 'git.push-default-branch'] as const;
export type OutcomeUnknownRiskId = (typeof OUTCOME_UNKNOWN_RISK_IDS)[number];

const RISK_SET: ReadonlySet<string> = new Set(OUTCOME_UNKNOWN_RISK_IDS);

/** The risk ids of a call that this check follows, in the list's order. Pure. */
export function outcomeRiskIds(riskIds: readonly string[]): OutcomeUnknownRiskId[] {
  const mine = new Set(riskIds.filter((r) => RISK_SET.has(r)));
  return OUTCOME_UNKNOWN_RISK_IDS.filter((r) => mine.has(r));
}

/** A command that shows the real state, per risk id: what a person (or the agent) runs before trying again. */
export const OUTCOME_CHECK_COMMANDS: Readonly<Record<OutcomeUnknownRiskId, string>> = Object.freeze({
  'deploy.production': 'the deploy tool\'s status command (for example `kubectl rollout status`, `vercel ls` or the CI deploy job)',
  'iac.apply': '`terraform plan` (or `pulumi preview`) to see what the last apply left',
  'db.schema-push': 'the migration table (for example `prisma migrate status`, or `SELECT * FROM schema_migrations`)',
  'pkg.publish': 'the registry (for example `npm view <package> versions` or the release page)',
  'git.push-default-branch': '`git ls-remote origin` and `gh pr view` to see whether the push or merge landed',
});

/**
 * How a run ended. `failed` is a clean failure; `interrupted`, `timed-out` and `no-answer` leave its outcome unknown.
 * `no-answer` is a call Govern Agents forwarded itself (the MCP gateway, a web request): it was sent, and no usable
 * reply came back.
 */
export const POST_RESULTS = ['done', 'failed', 'interrupted', 'timed-out', 'no-answer'] as const;
export type PostResult = (typeof POST_RESULTS)[number];

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const TIMEOUT_TEXT = /\b(timed? ?out|timeout|deadline exceeded|killed|sigkill|sigterm|terminated by signal|exit code 13[07]|exit code 143)\b/i;

/** The field a hook adds to a failure event: how the run ended, read on the machine from the error text, which itself never leaves it. */
export const WIRE_POST_RESULT_FIELD = 'swayantra_post_result';
export const isPostResult = (v: unknown): v is PostResult => typeof v === 'string' && (POST_RESULTS as readonly string[]).includes(v);
/** The endings that leave an outcome unknown. */
export const UNKNOWN_RESULTS = ['interrupted', 'timed-out', 'no-answer'] as const satisfies readonly PostResult[];
export const isUnknownResult = (r: PostResult | null): boolean => r !== null && (UNKNOWN_RESULTS as readonly string[]).includes(r);

/**
 * The exit code a tool's result carries: a number under `exitCode` or `exit_code`, in an object or in the JSON text of
 * one (Cursor's `tool_output`). Null when it carries none. Pure; never throws.
 */
export function exitCodeOf(response: unknown): number | null {
  let v = response;
  if (typeof v === 'string') {
    const text = v.trim();
    if (!text.startsWith('{') || !/"exit_?code"/i.test(text)) return null;
    try { v = JSON.parse(text); } catch { return null; }
  }
  if (!isRecord(v)) return null;
  const code = [v.exitCode, v.exit_code].find((c) => typeof c === 'number' && Number.isInteger(c));
  return typeof code === 'number' ? code : null;
}

/**
 * The result a post event reports. A failure event (`PostToolUseFailure`, Cursor's `postToolUseFailure`) is
 * `interrupted` when the runtime says so, `timed-out` when its error reads as a timeout or a kill, and `failed`
 * otherwise; any other post event is `done`, unless its result carries an exit code other than 0, which is `failed`. The hook sends a failure's error only as a hash, so it works this out
 * itself and sends the word (`reported`), which stands for a failure event when it is one of the known words. Pure;
 * never throws.
 */
export function postResultOf(event: { eventName: string; response?: unknown }, reported: unknown = null): PostResult {
  if (!/failure$/i.test(event.eventName)) return reported === 'failed' || (exitCodeOf(event.response) ?? 0) !== 0 ? 'failed' : 'done';
  if (isPostResult(reported) && reported !== 'done' && reported !== 'no-answer') return reported;
  const r = isRecord(event.response) ? event.response : {};
  if (r.is_interrupt === true || r.failure_type === 'interrupt' || r.failure_type === 'interrupted') return 'interrupted';
  if (r.failure_type === 'timeout' || r.failure_type === 'timed_out') return 'timed-out';
  const text = [r.error, r.error_message].filter((x) => typeof x === 'string').join(' ').slice(0, 4_000);
  return TIMEOUT_TEXT.test(text) ? 'timed-out' : 'failed';
}

/** One earlier allowed run of an action this check follows. */
export interface EarlierRun {
  decisionId: string;
  riskIds: readonly string[];
  createdAt: Date;
  /** When its post event arrived; null when none has. */
  postSeenAt: Date | null;
  /** What that post event said; null for a post recorded before this was kept, read as `done`. */
  postResult: PostResult | null;
  /** True when the run's session has had a post event for any call, so the runtime is known to send them. */
  sessionSendsPosts: boolean;
  /** False when the run was in another session of the same agent (a retry after a crash often is); absent is the same. */
  sameSession?: boolean;
  /** What a look at the real state said (the GitHub check); it stands over what the run reported. Absent is not checked. */
  settled?: OutcomeSettled | null;
}

/** What a check of the real state found: the action took effect, or it did not. */
export type OutcomeSettled = 'happened' | 'did-not-happen';

/** The state of an earlier run: `finished` and `failed` need no warning; `running` and `unknown` do. */
export type RunState = 'finished' | 'failed' | 'running' | 'unknown';

/**
 * An earlier run's state at `now`. A run whose post never came is `unknown` once `waitMs` has passed, but only when
 * its session is known to send post events (a runtime that never sends them would make every run unknown); until
 * then it is `running`. A run whose real state was checked is `finished` or `failed` by that. Pure.
 */
export function runState(run: EarlierRun, now: Date, waitMs: number): RunState {
  if (run.settled) return run.settled === 'happened' ? 'finished' : 'failed';
  if (run.postSeenAt) {
    const result = run.postResult ?? 'done';
    if (isUnknownResult(result)) return 'unknown';
    return result === 'failed' ? 'failed' : 'finished';
  }
  if (!run.sessionSendsPosts) return 'finished';
  return now.getTime() - run.createdAt.getTime() >= waitMs ? 'unknown' : 'running';
}

const agoWords = (minutes: number): string => (minutes === 0 ? 'less than a minute ago' : minutes === 1 ? '1 minute ago' : `${minutes} minutes ago`);

export interface OutcomeUnknownFinding {
  state: 'running' | 'unknown';
  /** The earlier decision the warning is about. */
  decisionId: string;
  riskIds: OutcomeUnknownRiskId[];
  /** Minutes since the earlier run started, whole. */
  minutesAgo: number;
  /** Plain words for the agent and the people reading the record. */
  message: string;
  /** A call Govern Agents forwards itself: false when only the tool or address is the same, not the whole request. Absent for a command. */
  sameCall?: boolean;
}

/**
 * The warning for a new run of `riskIds`, from the earlier runs of the same agent: the newest earlier run that shares
 * a risk id and is still `unknown` (preferred) or `running`. Null when there is none. A newer run that reported it
 * finished settles the older ones for the risk ids it shares, so one interrupted deploy is not warned about all day
 * after a good one; a run that failed settles nothing. `waitMsFor` gives the wait for a run, from its risk ids (the
 * setting's per-risk value, else the default). Pure.
 */
export function outcomeUnknownWarning(riskIds: readonly string[], earlier: readonly EarlierRun[], now: Date, waitMsFor: (riskIds: readonly OutcomeUnknownRiskId[]) => number): OutcomeUnknownFinding | null {
  const open = new Set(outcomeRiskIds(riskIds));
  if (!open.size) return null;
  let found: { run: EarlierRun; state: 'running' | 'unknown'; shared: OutcomeUnknownRiskId[] } | null = null;
  for (const run of [...earlier].sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())) {
    const shared = outcomeRiskIds(run.riskIds).filter((r) => open.has(r));
    if (!shared.length) continue;
    const state = runState(run, now, waitMsFor(outcomeRiskIds(run.riskIds)));
    if (state === 'finished' && (run.postSeenAt || run.settled)) for (const r of shared) open.delete(r);
    if (state === 'unknown') { found = { run, state, shared }; break; }
    if (state === 'running' && !found) found = { run, state, shared };
  }
  if (!found) return null;
  const minutesAgo = Math.max(0, Math.floor((now.getTime() - found.run.createdAt.getTime()) / 60_000));
  const when = `${agoWords(minutesAgo)}${found.run.sameSession === false ? ', in another session' : ''}`;
  const checks = found.shared.map((r) => OUTCOME_CHECK_COMMANDS[r]);
  const what = found.state === 'unknown'
    ? `An earlier run of this kind of action (started ${when}) did not report that it finished, so its outcome is unknown: it may have taken effect, in full or in part.`
    : `An earlier run of this kind of action started ${when} and has not finished yet.`;
  return {
    state: found.state,
    decisionId: found.run.decisionId,
    riskIds: found.shared,
    minutesAgo,
    message: `${what} Check the real state before running it again: ${checks.join('; ')}.`,
  };
}

/**
 * What the agent is told as soon as a run of an action that cannot be taken back reports that it was interrupted or
 * timed out, before it can try again. Null for any other ending and any other call. Pure.
 */
export function outcomeUnknownAfterRun(riskIds: readonly string[], result: PostResult): string | null {
  const mine = outcomeRiskIds(riskIds);
  if (!mine.length || (result !== 'interrupted' && result !== 'timed-out')) return null;
  return `This run ${HOW_WORDS[result]}, so its outcome is unknown: it may have taken effect, in full or in part. Check the real state before running it again: ${mine.map((r) => OUTCOME_CHECK_COMMANDS[r]).join('; ')}.`;
}

/** Why an earlier run is worth a look, for a person: what its post event said, `no-report` when none came in time, null while it may still run. */
export type OutcomeUnknownHow = 'interrupted' | 'timed-out' | 'no-answer' | 'no-report' | null;
export function outcomeUnknownHow(run: Pick<EarlierRun, 'postSeenAt' | 'postResult'>, state: 'running' | 'unknown'): OutcomeUnknownHow {
  if (state === 'running') return null;
  return run.postSeenAt && (run.postResult === 'interrupted' || run.postResult === 'timed-out' || run.postResult === 'no-answer') ? run.postResult : 'no-report';
}

const HOW_WORDS: Readonly<Record<Exclude<OutcomeUnknownHow, null>, string>> = { interrupted: 'was interrupted', 'timed-out': 'ran out of time or was stopped part way', 'no-answer': 'was sent but got no usable answer', 'no-report': 'never reported how it ended' };

/** The same finding for the person who answers an approval: what is known, and how to check, with no markup. Pure. */
export function outcomeUnknownForPeople(found: Pick<OutcomeUnknownFinding, 'state' | 'riskIds'>, how: OutcomeUnknownHow, sameSession: boolean): { says: string; checks: string[] } {
  const where = sameSession ? '' : ', in another session,';
  const says = found.state === 'running'
    ? `An earlier run of this kind of action${where} has not finished yet. A second one could do it twice.`
    : `An earlier run of this kind of action${where} ${HOW_WORDS[how ?? 'no-report']}, so its outcome is unknown. It may have taken effect, in full or in part.`;
  return { says, checks: found.riskIds.map((r) => OUTCOME_CHECK_COMMANDS[r].replaceAll('`', '')) };
}

// ---------------------------------------------------------------------------
// Calls Govern Agents forwards itself (the MCP gateway, a web request)
// ---------------------------------------------------------------------------

/** The kinds of forwarded call that cannot be taken back: a delete, a merge, a release (`irreversible-write`) and anything that moves money. */
export const OUTCOME_UNKNOWN_ACTION_CLASSES = ['irreversible-write', 'financial'] as const;

/** Whether a forwarded call is followed: by its action class, or by a risk id the check follows for commands. Pure. */
export function followsForwardedCall(actionClass: string | null | undefined, riskIds: readonly string[] = []): boolean {
  return (OUTCOME_UNKNOWN_ACTION_CLASSES as readonly string[]).includes(actionClass ?? '') || outcomeRiskIds(riskIds).length > 0;
}

/** How a forwarded request ended, from the status it was answered with. A gateway timeout says nothing about what happened behind it. Pure. */
export function endingOfStatus(status: number): PostResult {
  if (status === 408 || status === 502 || status === 504 || status === 524) return 'timed-out';
  return status >= 400 ? 'failed' : 'done';
}

/**
 * How a forwarded call ended when it failed, from the fixed reason of the failure (`UpstreamCallError.reason`,
 * `GuardedFetchReason`). `sent: false` means it is certain that nothing was sent, so nothing can have happened. A
 * destination that was refused is never sent to. Anything else that was sent and has no readable answer is
 * `no-answer`. Pure.
 */
export function endingOfFailure(reason: string, sent?: boolean): PostResult {
  if (sent === false || reason.startsWith('destination-')) return 'failed';
  if (reason === 'timeout' || reason === 'MCP error -32001') return 'timed-out';
  const status = /^HTTP (\d{3})$/.exec(reason);
  if (status) return endingOfStatus(Number(status[1]));
  return reason.startsWith('MCP error') ? 'failed' : 'no-answer';
}

/** One earlier forwarded call to the same tool or address, by the same agent or key. */
export interface ForwardedRun {
  decisionId: string;
  startedAt: Date;
  /** Null while it runs, or when the server stopped before it could say. */
  finishedAt: Date | null;
  result: PostResult | null;
  settled: OutcomeSettled | null;
  /** The whole request was the same, not only the tool or address. */
  sameCall: boolean;
}

/** A forwarded call never runs longer than this (its own time limit is a minute), so one still open after it was lost with its server. */
export const FORWARDED_RUN_MAX_MS = 2 * 60_000;

/** The state of an earlier forwarded call at `now`. Pure. */
export function forwardedRunState(run: Pick<ForwardedRun, 'startedAt' | 'finishedAt' | 'result' | 'settled'>, now: Date): RunState {
  if (run.settled) return run.settled === 'happened' ? 'finished' : 'failed';
  if (!run.finishedAt) return now.getTime() - run.startedAt.getTime() >= FORWARDED_RUN_MAX_MS ? 'unknown' : 'running';
  if (isUnknownResult(run.result)) return 'unknown';
  return run.result === 'failed' ? 'failed' : 'finished';
}

const FORWARDED_CHECK = 'look the item up first (a read or list call to the same service, or its own console)';

/**
 * The warning for a forwarded call, from the earlier ones to the same tool or address: the same request first, else
 * another request to it. The same request is settled only by a later run of that same request; another request is
 * settled by any later one that finished, so one lost call among many is not repeated all day. Null when there is
 * nothing to say. Pure.
 */
export function forwardedCallWarning(earlier: readonly ForwardedRun[], now: Date): OutcomeUnknownFinding | null {
  const runs = [...earlier].sort((a, b) => b.startedAt.getTime() - a.startedAt.getTime());
  const open = (of: readonly ForwardedRun[]): { run: ForwardedRun; state: 'running' | 'unknown' } | null => {
    let running: ForwardedRun | null = null;
    for (const run of of) {
      const state = forwardedRunState(run, now);
      if (state === 'finished') break;
      if (state === 'unknown') return { run, state };
      if (state === 'running') running ??= run;
    }
    return running ? { run: running, state: 'running' } : null;
  };
  const found = open(runs.filter((r) => r.sameCall)) ?? open(runs);
  if (!found) return null;
  const minutesAgo = Math.max(0, Math.floor((now.getTime() - found.run.startedAt.getTime()) / 60_000));
  const sameCall = found.run.sameCall;
  const which = sameCall ? 'This same call was already sent' : 'An earlier call to this tool or address, with other details, was sent';
  return {
    state: found.state,
    decisionId: found.run.decisionId,
    riskIds: [],
    minutesAgo,
    sameCall,
    message: found.state === 'unknown'
      ? `${which} ${agoWords(minutesAgo)} and its outcome is unknown: it may have taken effect. Before sending it again, ${FORWARDED_CHECK}.`
      : `${which} ${agoWords(minutesAgo)} and has not finished yet. Before sending it again, ${FORWARDED_CHECK}.`,
  };
}

/** What the agent is told in the answer to a forwarded call whose outcome is unknown. Null for any other ending. Pure. */
export function forwardedCallAfterRun(result: PostResult): string | null {
  if (!isUnknownResult(result)) return null;
  return `The call ${result === 'timed-out' ? 'ran out of time' : 'was sent but got no usable answer'}, so its outcome is unknown: it may have taken effect. Govern Agents did not send it again. Before you do, ${FORWARDED_CHECK}.`;
}

/** The same for a form or a button in a browser, whose tool said it was interrupted or ran out of time. Null for any other ending. Pure. */
export function screenAfterRun(result: PostResult): string | null {
  if (!isUnknownResult(result)) return null;
  return `This action on the page ${HOW_WORDS[result as Exclude<OutcomeUnknownHow, null>]}, so its outcome is unknown: the form may have been sent. Look at the page, or at the service's own list, before you send it again.`;
}

/** The same finding for the person who answers an approval. Pure. */
export function forwardedCallForPeople(found: Pick<OutcomeUnknownFinding, 'state' | 'sameCall'>): { says: string; checks: string[] } {
  const which = found.sameCall === false ? 'An earlier call to this tool or address, with other details,' : 'This same call was already sent and';
  return {
    says: found.state === 'running' ? `${which} has not finished yet. A second one could do it twice.` : `${which} has no known outcome. It may have taken effect.`,
    checks: ['Look the item up in the service itself before you approve a second one.'],
  };
}
