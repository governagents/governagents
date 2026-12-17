/**
 * `governagentsd` on Windows ("The service entry point" and "After an update"):
 * 7.2.2's daemon logic and protocol, unchanged (`./service.ts`: only lease-bound fetches, a credential cached for the
 * lease's life and checked with the server before each hit), served over the pipe (`./windows-pipe.ts`).
 *
 *   - **After an update**. Whenever the daemon holds no open lease and
 *     serves no request, it checks whether its own image was renamed aside: its path now names another file (the file
 *     identity it started with differs), no file, or a `.old-*` name. If so it exits with `DAEMON_RENAMED_EXIT`. As a
 *     service it reports stopped with that non-zero exit code, so the template's failure actions restart the instance
 *     from the new image; on a user install the next helper call starts the new binary on demand. Until it exits, the
 *     old daemon keeps running from its `.old-*` image, which the pipe client's image check accepts. This adds no
 *     operation to 7.2.2's protocol.
 *   - **The service entry point** (`governagents daemon --service`, `runDaemonService`): connects to the service control
 *     manager (`StartServiceCtrlDispatcherW`), reports `SERVICE_START_PENDING` then `SERVICE_RUNNING` (accepting stop
 *     and shutdown), and on a stop request reports `SERVICE_STOP_PENDING`, stops the daemon and reports
 *     `SERVICE_STOPPED`. A daemon that exits on its own (renamed aside) reports `SERVICE_STOPPED` with
 *     `ERROR_SERVICE_SPECIFIC_ERROR` and its code, which the failure actions count as a failure
 *     (`fFailureActionsOnNonCrashFailures`, `../platform/service-windows.ts`). Windows calls the service main and the
 *     control handler on threads of its own.
 *
 * Pure: the pipe, the dispatcher and the file identity are injected. Open source (`packages/cli`).
 */
import * as nodePath from 'node:path';
import type { FileIdentity } from '../platform/host';
import type { DaemonService } from './service';
import { DAEMON_OLD_IMAGE_RE, daemonPipeName, daemonPipeSddl, startWindowsPipeServer, type PipeServerApi, type WindowsPipeServer } from './windows-pipe';

const W = nodePath.win32;

/** The exit code of a daemon whose image was renamed aside (non-zero, so the service's failure actions restart it). */
export const DAEMON_RENAMED_EXIT = 3;
/** How often an idle daemon checks its image. */
export const IMAGE_CHECK_MS = 5_000;

/** Whether the daemon's image was renamed aside since it started (see the file comment). */
export function imageRenamedAside(image: string, started: FileIdentity | null, fileIdentity: (path: string) => FileIdentity | null): boolean {
  if (DAEMON_OLD_IMAGE_RE.test(W.basename(image))) return true;
  if (started === null) return false;
  const now = fileIdentity(image);
  return now === null || now.dev !== started.dev || now.ino !== started.ino;
}

export interface WindowsDaemonDeps {
  sid: string;
  version: string;
  pipe: PipeServerApi;
  service: DaemonService;
  /** This process's image (`process.execPath`). */
  image: string;
  fileIdentity(path: string): FileIdentity | null;
  /** Hygiene: whether a client process runs as this account (its token's SID). */
  peerIsAccount?(pid: number): boolean;
  onError(code: string): void;
  intervalMs?: number;
  imageCheckMs?: number;
  now?: () => number;
  /** The pipe's name; `daemonPipeName(sid)` unless a test on a real Windows host names one of its own. */
  pipeName?: string;
}

export interface RunningWindowsDaemon {
  stop(): void;
  /** The exit code: 0 after `stop`, `DAEMON_RENAMED_EXIT` after an update. */
  exited: Promise<number>;
  /** One image check (the timer runs it; tests too). True when the daemon exited because of it. */
  checkImage(): boolean;
  server: WindowsPipeServer;
}

/** Start the daemon's pipe and the image check. Throws `pipe-name-taken` (with its reason) when the pipe exists. */
export function startWindowsDaemon(deps: WindowsDaemonDeps): RunningWindowsDaemon {
  const started = deps.fileIdentity(deps.image);
  const server = startWindowsPipeServer({
    name: deps.pipeName ?? daemonPipeName(deps.sid),
    sddl: daemonPipeSddl(deps.sid),
    version: deps.version,
    api: deps.pipe,
    handle: (request, pid) => deps.service.handle(request, pid),
    onError: deps.onError,
    ...(deps.peerIsAccount ? { allowPeer: deps.peerIsAccount } : {}),
    ...(deps.intervalMs !== undefined ? { intervalMs: deps.intervalMs } : {}),
    ...(deps.now ? { now: deps.now } : {}),
  });
  let done = false;
  let resolveExit!: (code: number) => void;
  const exited = new Promise<number>((r) => { resolveExit = r; });
  const sweep = setInterval(() => deps.service.cache.sweep(), 1000);
  let watch: ReturnType<typeof setInterval> | null = null;
  const finish = (code: number) => {
    if (done) return;
    done = true;
    clearInterval(sweep);
    if (watch) clearInterval(watch);
    deps.service.cache.clear();
    server.stop();
    resolveExit(code);
  };
  const checkImage = (): boolean => {
    if (done) return false;
    if (!deps.service.idle() || server.clients() > 0) return false;
    if (!imageRenamedAside(deps.image, started, deps.fileIdentity)) return false;
    deps.onError('image-renamed-aside');
    finish(DAEMON_RENAMED_EXIT);
    return true;
  };
  const every = deps.imageCheckMs ?? IMAGE_CHECK_MS;
  if (every > 0) watch = setInterval(checkImage, every);
  return { stop: () => finish(0), exited, checkImage, server };
}

// ---------------------------------------------------------------------------
// The service entry point
// ---------------------------------------------------------------------------

/** `SERVICE_STATUS.dwCurrentState`. */
export const SERVICE_STATE = Object.freeze({ STOPPED: 1, START_PENDING: 2, STOP_PENDING: 3, RUNNING: 4 });
/** `HandlerEx` control codes. */
export const SERVICE_CONTROL = Object.freeze({ STOP: 1, INTERROGATE: 4, SHUTDOWN: 5 });
/** `SERVICE_STATUS.dwControlsAccepted`. */
export const SERVICE_ACCEPT = Object.freeze({ STOP: 1, SHUTDOWN: 4 });
export const ERROR_SERVICE_SPECIFIC_ERROR = 1066;
export const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063;

export interface ServiceStatus {
  state: number;
  controlsAccepted: number;
  win32ExitCode: number;
  serviceExitCode: number;
  checkPoint: number;
  waitHint: number;
}

/** The service control manager's side of a service process. */
export interface ServiceDispatcher {
  /**
   * `StartServiceCtrlDispatcherW` with one entry (the name is ignored for an own-process service), on a thread of its
   * own: `onStart` when Windows calls the service main, `onControl` for each control. `{ ok: false }` when this
   * process was not started by the service control manager (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`).
   */
  connect(name: string, handlers: { onStart(): void; onControl(code: number): void }): { ok: true } | { ok: false; code: number };
  /** `SetServiceStatus` (the handle `RegisterServiceCtrlHandlerExW` returned). */
  setStatus(status: ServiceStatus): void;
}

const status = (state: number, o: Partial<ServiceStatus> = {}): ServiceStatus => ({ state, controlsAccepted: 0, win32ExitCode: 0, serviceExitCode: 0, checkPoint: 0, waitHint: 0, ...o });

/**
 * `governagents daemon --service`: run `start()`'s daemon under the service control manager. Resolves with the process
 * exit code (0 after a stop request, the daemon's own code otherwise).
 */
export async function runDaemonService(d: ServiceDispatcher, start: () => Promise<{ stop(): void; exited: Promise<number> }>, opts: { name?: string; err?: (line: string) => void; startTimeoutMs?: number } = {}): Promise<number> {
  const err = opts.err ?? (() => {});
  let daemon: { stop(): void; exited: Promise<number> } | null = null;
  let current = status(SERVICE_STATE.START_PENDING, { checkPoint: 1, waitHint: 10_000 });
  let stopping = false;
  const report = (s: ServiceStatus) => { current = s; try { d.setStatus(s); } catch { err('governagentsd: SetServiceStatus failed'); } };
  let resolveStart!: () => void;
  const startCalled = new Promise<void>((r) => { resolveStart = r; });
  const stopRequested = () => {
    if (stopping) return;
    stopping = true;
    report(status(SERVICE_STATE.STOP_PENDING, { checkPoint: 1, waitHint: 5_000 }));
    daemon?.stop();
  };
  const connected = d.connect(opts.name ?? 'governagentsd', {
    onStart: () => resolveStart(),
    onControl: (code) => {
      if (code === SERVICE_CONTROL.STOP || code === SERVICE_CONTROL.SHUTDOWN) stopRequested();
      else if (code === SERVICE_CONTROL.INTERROGATE) report(current);
    },
  });
  if (!connected.ok) {
    err(connected.code === ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
      ? 'governagentsd: --service runs only when the service control manager starts it (the governagentsd per-user service); use governagents daemon for an on-demand daemon'
      : `governagentsd: could not connect to the service control manager (Win32 error ${connected.code})`);
    return 1;
  }
  const timeout = opts.startTimeoutMs ?? 30_000;
  const began = await Promise.race([startCalled.then(() => true), new Promise<boolean>((r) => setTimeout(() => r(false), timeout))]);
  if (!began) { err('governagentsd: the service control manager never started the service main'); return 1; }
  report(current);
  try { daemon = await start(); } catch (e) {
    err(`governagentsd: could not start: ${e instanceof Error ? e.message : 'unknown error'}`);
    report(status(SERVICE_STATE.STOPPED, { win32ExitCode: ERROR_SERVICE_SPECIFIC_ERROR, serviceExitCode: 1 }));
    return 1;
  }
  if (stopping) daemon.stop();
  else report(status(SERVICE_STATE.RUNNING, { controlsAccepted: SERVICE_ACCEPT.STOP | SERVICE_ACCEPT.SHUTDOWN }));
  const code = await daemon.exited;
  report(code === 0 ? status(SERVICE_STATE.STOPPED) : status(SERVICE_STATE.STOPPED, { win32ExitCode: ERROR_SERVICE_SPECIFIC_ERROR, serviceExitCode: code }));
  return code;
}
