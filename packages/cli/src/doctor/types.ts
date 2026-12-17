/**
 * `governagents doctor`'s check interface.
 *
 * One module per check under `./checks/`, registered in `DOCTOR_CHECKS` (`./checks/index.ts`), so a
 * later step adds a check without touching the others: the login checks (`hooks-live`,
 * `agents-per-runtime`, `region`), the `codex-hooks-trusted`, the `copilot-repo-disable-all-hooks` and `copilot-policy-d-owner`, the `vscode-harness`, the daemon check, and the and the Windows checks.
 *
 * A check reads the machine through the `DoctorContext` (`./context.ts`) and returns findings, each
 * `ok`, `warn` or `fail` with a fix hint. A check that does not apply here (a runtime that is not
 * installed) returns no finding. `fail` is something that breaks the guarantee the install makes
 * (every call blocked, or a hook that does not run); `warn` is something to look at that does not.
 * `governagents doctor` exits 1 when any finding is `fail`.
 */
import type { DoctorContext } from './context';

export const DOCTOR_STATUSES = ['ok', 'warn', 'fail'] as const;
export type DoctorStatus = (typeof DOCTOR_STATUSES)[number];

/** What a check says about one thing it looked at. */
export interface DoctorFinding {
  status: DoctorStatus;
  /** One sentence: what was found. */
  message: string;
  /** How to fix it (`warn` and `fail`). */
  fix?: string;
  /** The runtime it is about, when it is about one. */
  runtime?: string;
  /** The file it is about, when it is about one. */
  path?: string;
}

/** A finding as `doctor` reports it: with the id of the check that made it. */
export interface DoctorResult extends DoctorFinding {
  check: string;
}

/**
 * What a check may send: `none` (local files only), `anonymous` (only requests that carry no
 * credential, today `GET {apiBase}/readyz`), or `login` (it needs the CLI login). Every check is `none` or `anonymous`; `test/doctor.test.ts` asserts both this and what they send.
 */
export type DoctorNetwork = 'none' | 'anonymous' | 'login';

export interface DoctorCheck {
  /** Stable, kebab-case: the `check` field of every result, and the heading in `docs/dev/doctor.md`. */
  readonly id: string;
  /** One line: what it checks. */
  readonly title: string;
  readonly network: DoctorNetwork;
  /** The step that added it. */
  readonly step: string;
  run(ctx: DoctorContext): Promise<readonly DoctorFinding[]>;
}
