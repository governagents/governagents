/**
 * Local mode: the hook with no account and no workspace (`governagents init --local`).
 *
 * `~/.governagents/config.json` is then `{ "version": 1, "mode": "local" }`. The hook sends nothing anywhere: it
 * labels each call with the classifier, tier map and secret detectors compiled into this binary (the ones offline
 * mode uses, `./offline-classifier.ts`) and answers from the tier alone:
 *
 *   - critical risk (`rm -rf ~`, a force push to a protected branch, downloaded code piped to a shell…): denied;
 *   - a risk a workspace would ask a person about, or a secret in a shell command: the runtime's own question, where
 *     the runtime can ask from a hook (Claude Code; Cursor's shell and MCP events);
 *   - the same risk where the runtime cannot ask from a hook: the call goes on to the runtime's own permission flow
 *     with a note, or is denied when the file says `"whenItCannotAsk": "deny"`;
 *   - a command whose effect could not be read and nothing else (`LOCAL_LOG_ONLY`): logged, not asked;
 *   - anything else, and a call the classifier could not read: the runtime's own permission flow decides.
 *
 * Before a question or an allow for a command that can lose files in the project, a copy of the project is saved
 * (`./undo-copy.ts`), and the question says so.
 *
 * A failure of the check itself is noted and never stops the call. A tool's output is scrubbed of secrets where the
 * runtime supports a rewrite, as in a workspace. Each decision is one line in `~/.governagents/local/decisions.ndjson`
 * (0600): the time, runtime, tool, outcome and risk ids, never the command, the prompt, a path or any content.
 *
 * What it does not have, and says so (`LOCAL_MODE_LIMITS`): remote approvals, team policy, budgets, the signed audit
 * log, the kill switch. Like every user install it is tier T5: anything running as the user can remove it.
 *
 * Only the user's own file may choose this mode; a managed install's file never does (`./config.ts`).
 * Reachable from the hook entry: no Cedar, no proprietary package (`scripts/lint-hook-imports.mjs`).
 */
import { appendFileSync, chmodSync, mkdirSync, renameSync, statSync } from 'node:fs';
import * as path from 'node:path';
import type { HookAdapterV2, HookDecisionV2, HookEventV2, HookOutput, WireUndoCopy } from '@governagents/connectors/hooks';
import { catalogEntry } from '@governagents/policy/commands';
import { isWindowsPath } from '../platform/windows-paths';
import type { LocalModeConfig } from './config';
import type { OfflineClassification } from './offline';
import { minimisePostEvent } from './post-output';
import { undoCopySays, withUndoWords } from './undo-copy';

/** What local mode cannot do, for `init --local` and the docs. */
export const LOCAL_MODE_LIMITS = 'Local mode checks calls on this machine only. It has no remote approvals, team policies, budgets or signed audit log: connect a workspace with governagents init for those.';

export const LOCAL_SESSION_START_CONTEXT =
  'Govern Agents checks the tool calls in this session on this machine (local mode, no workspace). A destructive call is denied with the reason, and a risky one may be put to the person in front of this session. ' +
  'If a call is denied, do not look for another way to do the same thing: tell the person what you wanted to do and why, and let them decide. ' +
  'Before a command that can lose files, a copy of the project is saved on this machine: if work is lost, tell the person that governagents undo can bring it back.';

/** The log is renamed to `.1` past this size, so it never grows without end. */
export const LOCAL_LOG_MAX_BYTES = 5 * 1024 * 1024;

export type LocalOutcome = 'allowed' | 'asked' | 'denied' | 'recorded';

export interface LocalVerdict {
  action: 'allow' | 'ask' | 'deny';
  riskIds: string[];
  reason: string;
}

/**
 * Labels that do not raise a question on their own here. `shell.opaque` only says a command's effect could not be read,
 * which is true of most build and test scripts (`npm test`, `make`): a question on each would teach people to say yes
 * without reading. It is still in the log, and any named risk found beside it still asks or blocks.
 */
export const LOCAL_LOG_ONLY: ReadonlySet<string> = new Set(['shell.opaque']);

const titleOf = (id: string): string => (id === 'secrets.in-command' ? 'Secret in the command' : (catalogEntry(id)?.title ?? id).replace(/SwaYantra/g, 'Govern Agents'));
const named = (ids: readonly string[]): string => ids.map((id) => `${titleOf(id)} (${id})`).join(', ');

/**
 * Commands whose shared label ("Rewrite git history", "Discard uncommitted work") does not say what is lost, by the
 * catalog's own words for them (`packages/policy/src/commands/catalog-rules.ts`). Every other command keeps its label.
 */
const GIT_WORDS: Readonly<Record<string, string>> = {
  'git reset --hard': 'Discard all uncommitted changes to tracked files. This cannot be undone.',
  'git reflog expire': "Delete Git's record of earlier commits. Commits you removed may no longer be recoverable.",
  'git reflog delete': "Delete Git's record of earlier commits. Commits you removed may no longer be recoverable.",
  'git gc --prune=now': 'Permanently delete commits and files that no branch uses.',
  'git branch -D': 'Delete a branch, even if its commits are not merged.',
  'git tag -d': 'Delete a tag on this machine.',
};

/** The question's words. Only the words: the label, the decision and the log are the classifier's. */
function questionFor(c: OfflineClassification, ids: readonly string[]): string {
  const g = c.gitFindings;
  if (!g) return `${named(ids)}.`;
  const worded = g.found.filter((f) => ids.includes(f.riskId) && Object.hasOwn(GIT_WORDS, f.detail));
  // A label stays when it also stands for something that has no words of its own here.
  const rest = ids.filter((id) => !worded.some((f) => f.riskId === id) || g.otherRiskIds.includes(id) || g.found.some((f) => f.riskId === id && !Object.hasOwn(GIT_WORDS, f.detail)));
  const says = [...new Set(worded.map(({ detail: d }) => GIT_WORDS[d]! + (d === 'git reset --hard' && g.movesBranch ? ' It also moves the branch to another commit.' : '')))];
  return [...(rest.length > 0 ? [`${named(rest)}.`] : []), ...says].join(' ');
}

/** The verdict from the classifier's labels; null (it could not read the call) is an allow that says so. */
export function localVerdict(c: OfflineClassification | null, family: HookEventV2['family']): LocalVerdict {
  if (!c) return { action: 'allow', riskIds: [], reason: 'Govern Agents (local mode): this call could not be checked, so your agent\'s own permission settings decide' };
  if (c.criticalRiskIds.length > 0) {
    return { action: 'deny', riskIds: [...c.criticalRiskIds], reason: `Govern Agents (local mode) blocked this: ${named(c.criticalRiskIds)}. If you do want it, run it yourself in your own terminal.` };
  }
  const ask = [...new Set([...c.approveRiskIds.filter((id) => !LOCAL_LOG_ONLY.has(id)), ...(family === 'shell' && !c.scanClean ? ['secrets.in-command'] : [])])];
  if (ask.length > 0) return { action: 'ask', riskIds: ask, reason: `Govern Agents (local mode) needs your decision: ${questionFor(c, ask)}` };
  return { action: 'allow', riskIds: [...c.riskIds], reason: 'Govern Agents (local mode): no blocked risk found' };
}

/** Whether the adapter really printed a question: one that cannot ask prints its deny instead (exit 2). */
function asks(out: HookOutput): boolean {
  if (out.exitCode !== 0) return false;
  try {
    const o = JSON.parse(out.stdout) as { permission?: unknown; hookSpecificOutput?: { permissionDecision?: unknown } };
    return o.permission === 'ask' || o.hookSpecificOutput?.permissionDecision === 'ask';
  } catch {
    return false;
  }
}

export interface LocalLogLine {
  at: string;
  runtime: string;
  event: string;
  tool: string | null;
  outcome: LocalOutcome;
  riskIds: string[];
}

const pathFor = (p: string) => (isWindowsPath(p) ? path.win32 : path);
/** The account's home: the folder `~/.governagents` is in. */
export const homeOfStateDir = (stateDir: string): string => pathFor(stateDir).dirname(stateDir);
export const localLogPath = (stateDir: string): string => pathFor(stateDir).join(stateDir, 'local', 'decisions.ndjson');

/** Append one line; throws on failure (the caller notes it and carries on). */
export function appendLocalLog(stateDir: string, line: LocalLogLine): void {
  const file = localLogPath(stateDir);
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  let size = 0;
  try { size = statSync(file).size; } catch { size = 0; }
  if (size > LOCAL_LOG_MAX_BYTES) renameSync(file, `${file}.1`);
  appendFileSync(file, `${JSON.stringify(line)}\n`, { mode: 0o600 });
  if (size === 0 && process.platform !== 'win32') chmodSync(file, 0o600);
}

export interface LocalDeps {
  classify: (input: { event: HookEventV2; payload: Record<string, unknown> }) => OfflineClassification | null;
  log: (line: LocalLogLine) => void;
  now: () => number;
  /** The copy of the project saved before a command that can lose files in it; null when there is none to speak of. */
  undoCopy?: (riskIds: readonly string[]) => WireUndoCopy | null;
}

const decision = (outcome: HookDecisionV2['outcome'], reason: string, extra: Partial<HookDecisionV2> = {}): HookDecisionV2 =>
  ({ outcome, reason, decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, autoApprove: false, ...extra });

/** Answer one event in local mode. Never throws for a failed check or a failed log. */
export function decideLocal(adapter: HookAdapterV2, event: HookEventV2, payload: Record<string, unknown>, config: LocalModeConfig, deps: LocalDeps): { out: HookOutput; reason: string; notes: string[] } {
  const notes: string[] = [];
  const record = (outcome: LocalOutcome, riskIds: string[]): void => {
    try {
      deps.log({ at: new Date(deps.now()).toISOString(), runtime: event.runtime, event: event.eventName, tool: event.toolName ?? null, outcome, riskIds });
    } catch {
      notes.push('Govern Agents (local mode): this decision could not be written to the local log');
    }
  };
  if (event.phase === 'session-start') {
    return { out: adapter.toOutput(decision('allow', 'Govern Agents: session start', { additionalContext: LOCAL_SESSION_START_CONTEXT }), event), reason: 'session start', notes };
  }
  if (event.phase !== 'pre') {
    let updatedOutput: unknown;
    if (event.phase === 'post') {
      try {
        const m = minimisePostEvent(payload, event, null);
        if (m.ok) updatedOutput = m.updatedOutput;
        else notes.push(`Govern Agents (local mode): the output was not checked for secrets (${m.reason})`);
      } catch {
        notes.push('Govern Agents (local mode): the output was not checked for secrets');
      }
      record('recorded', []);
    }
    const reason = 'Govern Agents (local mode): recorded';
    return { out: adapter.toOutput(decision('allow', reason, updatedOutput !== undefined ? { updatedOutput } : {}), event), reason, notes };
  }
  let labels: OfflineClassification | null;
  try { labels = deps.classify({ event, payload }); } catch { labels = null; }
  const v = localVerdict(labels, event.family);
  if (!labels) notes.push(v.reason);
  if (v.action === 'deny') {
    record('denied', v.riskIds);
    return { out: adapter.refusal(v.reason, event), reason: v.reason, notes };
  }
  let undo: WireUndoCopy | null = null;
  const willAsk = v.action === 'ask' && asks(adapter.toOutput(decision('ask', v.reason), event));
  // Not before a call this answers with a deny: nothing runs then.
  if (labels && (v.action !== 'ask' || willAsk || config.whenItCannotAsk !== 'deny')) {
    try { undo = deps.undoCopy?.(labels.riskIds) ?? null; } catch { undo = null; }
  }
  if (undo && !willAsk) notes.push(`Govern Agents (local mode): ${undoCopySays(undo)}`);
  if (v.action === 'ask') {
    if (willAsk) {
      const reason = withUndoWords(v.reason, undo);
      record('asked', v.riskIds);
      return { out: adapter.toOutput(decision('ask', reason), event), reason, notes };
    }
    if (config.whenItCannotAsk === 'deny') {
      record('denied', v.riskIds);
      return { out: adapter.refusal(v.reason, event), reason: v.reason, notes };
    }
    notes.push(`${v.reason} This coding agent cannot ask from a hook, so its own permission settings decide.`);
  }
  record('allowed', v.riskIds);
  return { out: adapter.toOutput(decision('allow', v.reason), event), reason: v.reason, notes };
}
