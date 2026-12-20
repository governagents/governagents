/**
 * The copy of the project the hook saves before a risky command, so `governagents undo` can bring the files back.
 *
 * Which commands: a shell command the local classifier gives a risk that can lose files in the project
 * (`UNDO_RISK_IDS`: a recursive delete, a move over many files, discarded or rewritten git work), in the command itself
 * or in a script it runs. `rm -rf dist` and a plain `git commit` carry none, so most commands cost nothing here.
 *
 * It never decides anything. A copy that cannot be made is said (to the person who is asked, in the approval, on
 * stderr) and the call goes on as it would have. It takes at most the setting's seconds and half of the time the hook
 * has left to answer.
 *
 * What leaves the machine is the report below: how many files and bytes, the copy's id, the names of the folders the
 * settings leave out, or why there is no copy. Never a path, a file or the command.
 *
 * Part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import { isPairedPermissionRequest, WIRE_UNDO_FIELD, type HookEventV2, type WireUndoCopy } from '@governagents/connectors/hooks';
import { resolveUndoSettings, type UndoSettingsPatch } from '../undo/settings';
import { saveCopy, type SaveResult } from '../undo/store';
import { findWorkspaceRoot, nodeLocalFs } from './local-context';

/** Risks that can lose files in the project folder. */
export const UNDO_RISK_IDS: ReadonlySet<string> = new Set(['fs.delete-recursive', 'fs.wildcard-move', 'git.discard', 'git.history-rewrite']);

export interface UndoCopyInput {
  event: HookEventV2;
  /** Every risk id the local classifier gave the call. */
  riskIds: readonly string[];
  stateDir: string;
  workspace?: UndoSettingsPatch | null;
  /** How long the hook can spend on it. */
  budgetMs: number;
}

/** Whether this call is one a copy is saved for. */
export const wantsUndoCopy = (event: Pick<HookEventV2, 'phase' | 'family'>, riskIds: readonly string[]): boolean => event.phase === 'pre' && event.family === 'shell' && riskIds.some((id) => UNDO_RISK_IDS.has(id));

const report = (r: SaveResult): WireUndoCopy => (r.ok
  ? { v: 1, state: 'saved', id: r.copy.id, files: r.copy.files, bytes: r.copy.bytes, ...(r.copy.leftOut.length ? { leftOut: r.copy.leftOut.slice(0, 20) } : {}), ...(r.copy.unread ? { unread: r.copy.unread } : {}), ...(r.copy.gitOutside ? { gitOutside: true } : {}) }
  : { v: 1, state: 'failed', code: r.code, reason: r.reason.slice(0, 200) });

/** Save the copy and say how it went; null when this call needs none or copies are switched off. Never throws. */
export function undoCopyFor(input: UndoCopyInput): WireUndoCopy | null {
  try {
    // A permission request paired with its tool call asks about a call whose copy was just made.
    if (isPairedPermissionRequest(input.event) || !wantsUndoCopy(input.event, input.riskIds)) return null;
    const settings = resolveUndoSettings(input.stateDir, input.workspace);
    if (!settings.enabled) return null;
    const root = findWorkspaceRoot(nodeLocalFs(), input.event.cwd)?.root;
    if (!root) return { v: 1, state: 'failed', code: 'no-project', reason: 'the project folder is not known' };
    return report(saveCopy({ stateDir: input.stateDir, root, why: input.riskIds.filter((id) => UNDO_RISK_IDS.has(id)), settings, budgetMs: input.budgetMs }));
  } catch {
    return { v: 1, state: 'failed', code: 'failed', reason: 'the copy could not be made' };
  }
}

/** The report in words, for the person in front of the session. */
export function undoCopySays(r: WireUndoCopy): string {
  if (r.state === 'failed') return `No copy of this project could be saved first (${r.reason}), so governagents undo cannot bring back what this loses.`;
  if (r.gitOutside) return 'A copy of this project\'s files was saved first, without its git history: governagents undo brings the files back.';
  return 'A copy of this project was saved first: governagents undo brings it back.';
}

/** A question with the copy added: words that say the loss is final are dropped when there is a copy. */
export function withUndoWords(question: string, r: WireUndoCopy | null): string {
  if (!r) return question;
  const text = r.state === 'saved' ? question.replace(/ This cannot be undone\./g, '') : question;
  return `${text} ${undoCopySays(r)}`;
}

/** The fields to send with the report added, or as they are without one. */
export const withUndoReport = (context: Record<string, unknown>, r: WireUndoCopy | null): Record<string, unknown> => (r ? { ...context, [WIRE_UNDO_FIELD]: r } : context);
