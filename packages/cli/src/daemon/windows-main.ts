/**
 * `governagents daemon [--check | --service]` on Windows. `governagents daemon` is the on-demand daemon
 * a user install's pipe client starts (`./windows-client.ts`); `governagents daemon --service` is the per-user service's
 * entry point, which the `governagentsd` template on a managed install runs (`../platform/service-windows.ts`);
 * `--check` asks the running daemon for its version. `--system` (7.5.1's separate daemon user) is macOS and Linux only and refuses before this file is loaded.
 *
 * The daemon refuses to start unless it runs as a user (never SYSTEM, LocalService or NetworkService) and from the
 * install mode's image (`<LOCALAPPDATA>\Programs\SwaYantra\swayantra.exe`, or `<ProgramFiles>\GovernAgents\governagents.exe`
 * on a managed install, or a `.old-*` file `update` renamed aside beside it): the pipe client refuses any other server,
 * so a daemon started from elsewhere would serve nobody.
 *
 * Pure: the runtime is injected; `realWindowsDaemonRuntime` (`./windows-calls.ts`, loaded on a Windows host only)
 * builds it over the platform layer and `./windows-ffi.ts`.
 */
import * as nodePath from 'node:path';
import { sameWindowsPath } from '../platform/windows-paths';
import { runDaemonService, type RunningWindowsDaemon, type ServiceDispatcher } from './windows-daemon';
import { DAEMON_OLD_IMAGE_RE } from './windows-pipe';

const W = nodePath.win32;
/** SYSTEM, LocalService and NetworkService: a per-user daemon never runs as one of them. */
const SERVICE_ACCOUNT_SID = /^S-1-5-(?:18|19|20)$/i;

export interface WindowsDaemonRuntime {
  sid: string;
  managed: boolean;
  /** The install mode's daemon image. */
  image: string;
  /** This process's image (`process.execPath`). */
  execPath: string;
  version: string;
  /** The running daemon's version (`windowsDaemonRequest` with no request, never starting one). */
  check(): Promise<{ version: string }>;
  start(): RunningWindowsDaemon;
  dispatcher(): ServiceDispatcher;
  err(line: string): void;
  /** Calls `stop` on Ctrl+C, Ctrl+Break or a termination request. */
  onSignal(stop: () => void): void;
}

/** Why this process may not be the daemon, or null. */
export function windowsDaemonStartProblem(rt: Pick<WindowsDaemonRuntime, 'sid' | 'image' | 'execPath'>): string | null {
  if (SERVICE_ACCOUNT_SID.test(rt.sid)) return `governagentsd runs as a user, not as ${rt.sid}: the per-user service starts one instance for each user who signs in`;
  const same = sameWindowsPath(rt.execPath, rt.image);
  const aside = sameWindowsPath(W.dirname(rt.execPath), W.dirname(rt.image)) && DAEMON_OLD_IMAGE_RE.test(W.basename(rt.execPath));
  if (!same && !aside) return `governagentsd runs from ${rt.image}, not ${rt.execPath}: the pipe client accepts only that image (install with the installer, then run governagents init)`;
  return null;
}

export async function windowsDaemonMain(args: { check: boolean; service: boolean }, rt: WindowsDaemonRuntime): Promise<number> {
  if (args.check) {
    try {
      const reply = await rt.check();
      if (reply.version !== rt.version) throw new Error('daemon version mismatch');
      return 0;
    } catch (e) { rt.err(`governagentsd: not ready: ${e instanceof Error ? e.message : 'unknown error'}`); return 1; }
  }
  const problem = windowsDaemonStartProblem(rt);
  if (problem) { rt.err(`governagentsd: ${problem}`); return 1; }
  if (args.service) {
    if (!rt.managed) { rt.err('governagentsd: --service is the per-user service of a managed install; a user install starts governagents daemon on demand'); return 1; }
    return runDaemonService(rt.dispatcher(), async () => rt.start(), { err: rt.err });
  }
  let daemon: RunningWindowsDaemon;
  try { daemon = rt.start(); } catch (e) {
    rt.err(`governagentsd: could not start: ${e instanceof Error ? e.message : 'unknown error'}`);
    return 1;
  }
  rt.onSignal(() => daemon.stop());
  return daemon.exited;
}
