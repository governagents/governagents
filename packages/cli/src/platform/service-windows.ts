/**
 * `governagentsd` as a per-user Windows service ("The per-user service").
 * The managed installer calls `registerDaemonService` and `uninstall --managed` calls `unregisterDaemonService`;
 * this builds and tests them, and registers nothing on a user install.
 *
 *   - **The template** is the service `governagentsd`, display name "Govern Agents credential daemon", created with
 *     `CreateServiceW`: type `SERVICE_USER_OWN_PROCESS` (0x50: `SERVICE_WIN32_OWN_PROCESS` 0x10 with the per-user bit
 *     64 the per-user services page names; `winnt.h`), `SERVICE_AUTO_START`, `SERVICE_ERROR_NORMAL`, and the quoted
 *     image path `"<ProgramFiles>\GovernAgents\governagents.exe" daemon --service` (CreateServiceW: a path with a space must
 *     be quoted). Windows creates an instance, `governagentsd_<LUID>`, for each user at sign-in, runs it as that user,
 *     and stops and deletes it at sign-out.
 *   - **Restart.** `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)` restarts an instance after a failure, and
 *     `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG` with `fFailureActionsOnNonCrashFailures` on counts a stop with a non-zero
 *     exit code as a failure too, which is how an instance comes back from the new image after an update
 *     (`../daemon/windows-daemon.ts`).
 *   - **Refusals.** Not elevated (`TokenElevation`); an image that is not `governagents.exe` directly in
 *     `<ProgramFiles>\GovernAgents\`; that folder or the image failing the `isAdminOnly`. A template pointing at a
 *     user-writable folder would start one user's binary as every other user who signs in.
 *   - **Unregister** stops the per-user instances and the template, then deletes the template.
 *
 * Pure: the service control manager is injected (`ScmApi`); `../daemon/windows-ffi.ts` implements it with
 * `advapi32` through `bun:ffi`. Open source (`packages/cli`).
 */
import * as nodePath from 'node:path';
import type { TrustCheck } from './host';
import { sameWindowsPath } from './windows-paths';

const W = nodePath.win32;

export const DAEMON_SERVICE_NAME = 'governagentsd';
export const DAEMON_SERVICE_DISPLAY = 'Govern Agents credential daemon';
/** `SERVICE_WIN32_OWN_PROCESS | SERVICE_USER_SERVICE`. */
export const SERVICE_USER_OWN_PROCESS = 0x50;
/** The per-user bit (64) the per-user services page tests for. */
export const SERVICE_USER_SERVICE = 0x40;
export const SERVICE_AUTO_START = 0x2;
export const SERVICE_ERROR_NORMAL = 0x1;
/** `SC_ACTION_TYPE`. */
export const SC_ACTION_RESTART = 1;
/** The failure actions: restart after 5 s, 10 s, then a minute; the failure count resets after a day. */
export const DAEMON_FAILURE_ACTIONS = Object.freeze({ resetPeriodSeconds: 86_400, actions: Object.freeze([{ type: SC_ACTION_RESTART, delayMs: 5_000 }, { type: SC_ACTION_RESTART, delayMs: 10_000 }, { type: SC_ACTION_RESTART, delayMs: 60_000 }]) });
/** Win32 errors the registration reads. */
export const SCM_ERROR = Object.freeze({ ACCESS_DENIED: 5, SERVICE_DOES_NOT_EXIST: 1060, SERVICE_NOT_ACTIVE: 1062, SERVICE_EXISTS: 1073, SERVICE_MARKED_FOR_DELETE: 1072 });

export interface ServiceConfig {
  type: number;
  start: number;
  errorControl: number;
  binaryPath: string;
  display: string;
}

export interface FailureActions { resetPeriodSeconds: number; actions: ReadonlyArray<{ type: number; delayMs: number }> }

/** The service control manager, for an elevated caller (the installer) and for `doctor`'s reads. */
export interface ScmApi {
  /** `GetTokenInformation(TokenElevation)` of this process. */
  isElevated(): boolean;
  /** `CreateServiceW`; throws a `{ code }` error (`ERROR_SERVICE_EXISTS` when it is there). */
  create(name: string, config: ServiceConfig): void;
  /** `ChangeServiceConfigW` on an existing service. */
  change(name: string, config: ServiceConfig): void;
  /** `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)`. */
  setFailureActions(name: string, actions: FailureActions): void;
  /** `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)`. */
  setFailureActionsOnNonCrash(name: string, on: boolean): void;
  /** `QueryServiceConfigW`; null when there is no such service. */
  config(name: string): ServiceConfig | null;
  /** `QueryServiceConfig2W` for both failure settings; null when there is no such service. */
  failure(name: string): { actions: FailureActions; onNonCrash: boolean } | null;
  /** `EnumServicesStatusExW`: the services whose name starts with `prefix`, with their state. */
  list(prefix: string): Array<{ name: string; running: boolean }>;
  /** `ControlService(SERVICE_CONTROL_STOP)`; a service that is not running is not an error. */
  stop(name: string): void;
  /** `DeleteService`. */
  remove(name: string): void;
}

/** The template's command line: the quoted image and `daemon --service`. Throws on an image a quote cannot carry. */
export function daemonServiceCommandLine(image: string): string {
  if (!W.isAbsolute(image) || /["\0\r\n]/.test(image)) throw new Error(`${image} cannot be the service image (it must be an absolute path without quotes)`);
  return `"${image}" daemon --service`;
}

/** The template's configuration for an image. */
export function daemonServiceConfig(image: string): ServiceConfig {
  return { type: SERVICE_USER_OWN_PROCESS, start: SERVICE_AUTO_START, errorControl: SERVICE_ERROR_NORMAL, binaryPath: daemonServiceCommandLine(image), display: DAEMON_SERVICE_DISPLAY };
}

export interface RegisterDeps {
  scm: ScmApi;
  /** `FOLDERID_ProgramFiles`. */
  programFiles: string;
  /** The `isAdminOnly` for a file and its folder. */
  isAdminOnly(path: string): TrustCheck;
}

export type RegisterResult = { ok: true; created: boolean; commandLine: string } | { ok: false; reason: string };

const codeOf = (e: unknown): number | null => (e && typeof e === 'object' && 'code' in e && typeof (e as { code: unknown }).code === 'number' ? (e as { code: number }).code : null);

/** Why `image` may not be the template's image, or null. */
export function daemonServiceImageProblem(image: string, deps: Pick<RegisterDeps, 'programFiles' | 'isAdminOnly'>): string | null {
  const folder = W.join(deps.programFiles, 'GovernAgents');
  if (!W.isAbsolute(image) || !sameWindowsPath(W.dirname(image), folder) || W.basename(image).toLowerCase() !== 'governagents.exe') {
    return `the service image must be ${W.join(folder, 'governagents.exe')}, not ${image}: a template pointing at a folder a user can write would start one user's binary as every user who signs in`;
  }
  const trust = deps.isAdminOnly(image);
  if (!trust.ok) return `${folder} is not administrator-only, so the service is not registered (${trust.reason})`;
  return null;
}

/** Register (or bring up to date) the `governagentsd` per-user service template for `image`. */
export function registerDaemonService(image: string, deps: RegisterDeps): RegisterResult {
  let elevated: boolean;
  try { elevated = deps.scm.isElevated(); } catch { elevated = false; }
  if (!elevated) return { ok: false, reason: 'registering the governagentsd service needs an elevated process (the managed installer runs elevated)' };
  const problem = daemonServiceImageProblem(image, deps);
  if (problem) return { ok: false, reason: problem };
  const config = daemonServiceConfig(image);
  let created = true;
  try {
    try { deps.scm.create(DAEMON_SERVICE_NAME, config); } catch (e) {
      if (codeOf(e) !== SCM_ERROR.SERVICE_EXISTS) throw e;
      created = false;
      deps.scm.change(DAEMON_SERVICE_NAME, config);
    }
    deps.scm.setFailureActions(DAEMON_SERVICE_NAME, DAEMON_FAILURE_ACTIONS);
    deps.scm.setFailureActionsOnNonCrash(DAEMON_SERVICE_NAME, true);
  } catch (e) {
    return { ok: false, reason: `the service control manager refused the governagentsd template (Win32 error ${codeOf(e) ?? 'unknown'})` };
  }
  return { ok: true, created, commandLine: config.binaryPath };
}

export type UnregisterResult = { ok: true; stopped: string[]; deleted: boolean } | { ok: false; reason: string };

/** Stop the per-user instances and the template, then delete the template. Nothing registered is not an error. */
export function unregisterDaemonService(deps: Pick<RegisterDeps, 'scm'>): UnregisterResult {
  let elevated: boolean;
  try { elevated = deps.scm.isElevated(); } catch { elevated = false; }
  if (!elevated) return { ok: false, reason: 'removing the governagentsd service needs an elevated process' };
  const stopped: string[] = [];
  try {
    for (const s of deps.scm.list(`${DAEMON_SERVICE_NAME}_`)) {
      if (!/^governagentsd_[0-9a-f]{1,16}$/i.test(s.name)) continue;
      if (s.running) { deps.scm.stop(s.name); stopped.push(s.name); }
    }
    if (deps.scm.config(DAEMON_SERVICE_NAME) === null) return { ok: true, stopped, deleted: false };
    deps.scm.stop(DAEMON_SERVICE_NAME);
    deps.scm.remove(DAEMON_SERVICE_NAME);
  } catch (e) {
    if (codeOf(e) === SCM_ERROR.SERVICE_DOES_NOT_EXIST) return { ok: true, stopped, deleted: false };
    return { ok: false, reason: `the service control manager refused to remove governagentsd (Win32 error ${codeOf(e) ?? 'unknown'})` };
  }
  return { ok: true, stopped, deleted: true };
}

/** What `doctor` reports about the template: registered as this writes it (type, start, quoted machine-wide image), or why not. */
export function daemonTemplateProblem(config: ServiceConfig | null, programFiles: string): string | null {
  if (config === null) return 'the governagentsd service template is not registered';
  const image = W.join(programFiles, 'GovernAgents', 'governagents.exe');
  if ((config.type & SERVICE_USER_SERVICE) === 0) return `the governagentsd template is not a per-user service (type 0x${config.type.toString(16)})`;
  if (config.start !== SERVICE_AUTO_START) return 'the governagentsd template is not started automatically';
  const m = /^"([^"]+)" daemon --service$/.exec(config.binaryPath);
  if (!m || !sameWindowsPath(m[1]!, image)) return `the governagentsd template's image path is not the quoted ${image} daemon --service (${config.binaryPath.slice(0, 200)})`;
  return null;
}
