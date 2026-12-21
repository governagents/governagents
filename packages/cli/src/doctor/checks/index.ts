/**
 * `governagents doctor`'s check list, in the order doctor runs and prints
 * them. One module per check; a later step adds its module here and touches no other check:
 *
 *   - -  (landed): `vscode-harness` (network `login`: its tier needs the heartbeat from `GET /cli/me`);
 *     The daemon check;
 *   - `docs/dev/doctor.md` describes each check; `test/doctor.test.ts` checks that every id is unique,
 * kebab-case and documented there.
 */
import type { DoctorCheck } from '../types';
import { agentsPerRuntime } from './agents-per-runtime';
import { autoUpdate } from './auto-update';
import { binary } from './binary';
import { brokerSideDoors } from './broker-side-doors';
import { clockSkew } from './clock-skew';
import { codexHooksTrusted } from './codex-hooks-trusted';
import { copilotPolicyDOwner } from './copilot-policy-d-owner';
import { copilotRepoDisableAllHooks } from './copilot-repo-disable-all-hooks';
import { copilotRepoHookFile } from './copilot-repo-hook-file';
import { doubleRegistration } from './double-registration';
import { daemon } from './daemon';
import { gitCredentialHelpers } from './git-credential-helpers';
import { hookConfig } from './hook-config';
import { hooksLive } from './hooks-live';
import { hooksPresent } from './hooks-present';
import { keyPermissions } from './key-permissions';
import { projectHooksDisabled } from './project-hooks-disabled';
import { reachability } from './reachability';
import { region } from './region';
import { runtimeVersions } from './runtime-versions';
import { sandbox } from './sandbox';
import { vscodeHarness } from './vscode-harness';
import { windowsManaged } from './windows-managed';

export const DOCTOR_CHECKS: readonly DoctorCheck[] = Object.freeze([
  hookConfig,
  binary,
  keyPermissions,
  daemon,
  // What the daemon's automatic update last found (never a fail).
  autoUpdate,
  gitCredentialHelpers,
  brokerSideDoors,
  hooksPresent,
  // Present, and trusted: Codex skips a user hook until its one-time /hooks trust step.
  codexHooksTrusted,
  doubleRegistration,
  projectHooksDisabled,
  // Whether each tool runs its commands in its own sandbox; a warning only when it is on and cannot start.
  sandbox,
  // Copilot CLI's ways around a user install, and its policy.d install.
  copilotRepoDisableAllHooks,
  copilotPolicyDOwner,
  // The cloud agent's repository file, which Copilot CLI runs too.
  copilotRepoHookFile,
  runtimeVersions,
  reachability,
  clockSkew,
  // The checks that need the CLI login (GET /cli/me); without one each says "sign in to check".
  hooksLive,
  agentsPerRuntime,
  region,
  // VS Code's routes, the escape hatch, and the tier only with a VS Code heartbeat and a measured row (login).
  vscodeHarness,
  // The Windows managed install (Windows only; nothing on a user install).
  windowsManaged,
]);
