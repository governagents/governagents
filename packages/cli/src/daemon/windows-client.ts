/**
 * How a helper, the hook and `doctor` reach `governagentsd` on Windows ("The pipe
 * client" and "When the pipe is missing"). Every 7.3 helper and the hook's `record-session` and `scan` call the daemon
 * through `windowsDaemonRequest`, so the Windows transport lives in one place:
 *
 *   - **The install mode** decides where the daemon's image must be and who starts it. A managed install is one with
 *     the trusted machine config (`<ProgramData>\GovernAgents\config.json` passing `isAdminOnly`): the image is
 *     `<ProgramFiles>\GovernAgents\governagents.exe` and Windows runs the daemon as a per-user service. Any other install is a user install: the image is
 *     `<LOCALAPPDATA>\Programs\SwaYantra\swayantra.exe` and the daemon is started on demand.
 *   - **When the pipe is missing** on a managed install, the client asks the service control manager to start this
 *     user's instance (`governagentsd_<LUID>`, the per-user services page) and never starts a daemon itself. No template:
 *     refused, naming `governagents doctor`. A template but no instance for this session (an install made while the user
 *     was signed in; Windows creates instances at sign-in): refused with "sign out and in once to start governagentsd".
 *     A start that is refused or fails: refused, naming `governagents doctor`.
 *   - On a user install, a helper starts `<LOCALAPPDATA>\Programs\SwaYantra\swayantra.exe daemon` detached and waits
 *     for its pipe. The hook (`start: 'detached'`) starts it the same way and does not wait: the record that hook call
 *     would have made is lost. No `HKCU\…\Run` entry is written, ever.
 *   - The daemon is started by its absolute path in the install folder, with an environment of `SystemRoot` and `windir`
 *     only (from `FOLDERID_System`), so nothing the agent set (`BUN_BE_BUN`, `BUN_OPTIONS`, a proxy) reaches it.
 *
 * Pure: everything that touches the OS is in `WindowsDaemonHost`, which `./windows-ffi.ts` builds on a Windows host
 * and the tests fake. Part of the hook's graph: Node built-ins and pure modules only.
 */
import { existsSync } from 'node:fs';
import * as nodePath from 'node:path';
import { sameWindowsPath } from '../platform/windows-paths';
import { LEGACY_WINDOWS_EXE_NAME, WINDOWS_EXE_NAME } from '../platform/state-dir';
import { DaemonError, type DaemonReply, type DaemonRequest } from './protocol';
import { PIPE_MISSING, windowsPipeExchange, type PipeClientApi, type PipeServerIdentity } from './windows-pipe';

const W = nodePath.win32;

/** The service template's name (`../platform/service-windows.ts`); Windows names each user's instance `governagentsd_<LUID>`. */
export const DAEMON_SERVICE = 'governagentsd';
/** A per-user instance of the template. */
export const DAEMON_INSTANCE_RE = /^governagentsd_[0-9a-f]{1,16}$/i;
/** What a helper is told when the template exists but this session has no instance (Windows creates one at sign-in). */
export const SIGN_OUT_AND_IN = 'sign out and in once to start governagentsd';

/**
 * The user install's binary: `<LOCALAPPDATA>\Programs\GovernAgents\governagents.exe`, or the install from before the
 * rename (`Programs\SwaYantra\swayantra.exe`) while it exists (a test keeps it equal to `windowsInstallPaths`).
 */
export const userInstallImage = (localAppData: string, exists: (p: string) => boolean = existsSync): string => {
  // `WINDOWS_USER_INSTALL` and `LEGACY_WINDOWS_USER_INSTALL` in `../platform/windows-table.ts` (not imported: the hook reaches this file).
  const legacy = W.join(localAppData, 'Programs', 'SwaYantra', LEGACY_WINDOWS_EXE_NAME);
  try { if (exists(legacy)) return legacy; } catch { /* the new path */ }
  return W.join(localAppData, 'Programs', 'GovernAgents', WINDOWS_EXE_NAME);
};
/** The managed install's binary: `<ProgramFiles>\GovernAgents\governagents.exe`. */
export const managedInstallImage = (programFiles: string): string => W.join(programFiles, 'GovernAgents', 'governagents.exe');

/** The service control manager as a helper sees it (a standard user's rights). */
export interface ScmClientApi {
  /** Whether the template `governagentsd` is registered. */
  templateExists(): boolean;
  /** The per-user instances of the template, with the account each runs as (`QUERY_SERVICE_CONFIG.lpServiceStartName`) and its state. */
  instances(): Array<{ name: string; startName: string | null; running: boolean }>;
  /** `StartServiceW`; throws a `{ code }` error when refused. */
  start(name: string): void;
}

export interface WindowsDaemonHost {
  /** The account's SID (the pipe name). */
  sid: string;
  /** The account names a per-user instance may report (`DOMAIN\name`, `.\name`, the bare name and the SID). */
  accountNames: readonly string[];
  /** Whether this is a managed install (the trusted machine config is present). */
  managed: boolean;
  /** The daemon's image for this install mode. */
  image: string;
  pipe: PipeClientApi;
  ids: PipeServerIdentity;
  scm: ScmClientApi;
  /** Whether a regular file exists at a path. */
  isFile(path: string): boolean;
  /** Starts `image daemon`, detached, with `env`, in the image's folder. */
  spawnDetached(image: string, args: readonly string[], env: Record<string, string>): void;
  /** `FOLDERID_System`, for the daemon's environment. */
  systemDir: string | null;
  sleep(ms: number): Promise<void>;
  now(): number;
  /** The pipe's name; `daemonPipeName(sid)` unless a test on a real Windows host names one of its own. */
  pipeName?: string;
  /**
   * Whether this process may start the daemon now: false when another process started it in the last few seconds (so
   * parallel hook calls do not each start one; the extra ones would exit at once on the first-instance flag). Absent:
   * always.
   */
  mayStart?(): boolean;
}

/** How long one start of the daemon holds off the next (the user install's on-demand start). */
export const DAEMON_START_HOLD_MS = 3_000;

/** `mayStart` over a timestamp file: true (and the time written) when the last start is older than `holdMs`. */
export function startThrottle(read: () => string | null, write: (text: string) => boolean, now: () => number, holdMs = DAEMON_START_HOLD_MS): () => boolean {
  return () => {
    const at = Number(read() ?? '');
    const t = now();
    if (Number.isFinite(at) && at <= t && t - at < holdMs) return false;
    return write(String(t));
  };
}

/** How a missing pipe is handled: `wait` (a helper: start the daemon, then wait for it), `detached` (the hook: start it, do not wait), `never`. */
export type WindowsDaemonStart = 'wait' | 'detached' | 'never';

/** The daemon's environment: `SystemRoot` and `windir` from the System folder, nothing from this process. */
export function daemonSpawnEnv(systemDir: string | null): Record<string, string> {
  if (!systemDir) return {};
  const root = W.dirname(systemDir);
  return { SystemRoot: root, windir: root };
}

/** This account's per-user instance of the template, or null. More than one is refused. */
export function userInstance(instances: ReturnType<ScmClientApi['instances']>, accountNames: readonly string[]): { name: string; running: boolean } | null {
  const want = new Set(accountNames.map((n) => n.toLowerCase()));
  const mine = instances.filter((i) => DAEMON_INSTANCE_RE.test(i.name) && i.startName !== null && want.has(i.startName.toLowerCase()));
  if (mine.length > 1) throw new DaemonError('daemon-instance-ambiguous', 'more than one governagentsd instance runs as this account; run governagents doctor');
  return mine[0] ?? null;
}

const codeOf = (e: unknown): string => (e && typeof e === 'object' && 'code' in e ? String((e as { code: unknown }).code) : 'unknown');

/**
 * One request to this account's daemon on Windows, starting it as the install mode allows when its pipe is missing.
 * Throws a `DaemonError` with the reason a helper prints.
 */
export async function windowsDaemonRequest(host: WindowsDaemonHost, request: DaemonRequest | undefined, opts: { timeoutMs: number; start: WindowsDaemonStart }): Promise<DaemonReply | { version: string }> {
  const client = { api: host.pipe, ids: host.ids, sid: host.sid, installDirs: [W.dirname(host.image)], now: host.now, ...(host.pipeName ? { pipeName: host.pipeName } : {}) };
  const until = host.now() + opts.timeoutMs;
  try {
    return await windowsPipeExchange(client, request, opts.timeoutMs);
  } catch (e) {
    if (!(e instanceof DaemonError) || e.code !== PIPE_MISSING) throw e;
  }
  let startedUserDaemon = false;
  const startUserDaemon = (): boolean => {
    let allowed = true;
    try { allowed = host.mayStart ? host.mayStart() : true; } catch { allowed = true; }
    if (!allowed) return false;
    try { host.spawnDetached(host.image, ['daemon'], daemonSpawnEnv(host.systemDir)); } catch {
      throw new DaemonError('daemon-start-failed', `governagentsd could not be started from ${host.image}; run governagents doctor`);
    }
    startedUserDaemon = true;
    return true;
  };
  if (opts.start === 'never') throw new DaemonError('daemon-unavailable', 'governagentsd is not running; run governagents doctor');
  if (host.managed) {
    // A managed install: the service control manager runs the daemon; this process never starts one.
    if (opts.start === 'detached') throw new DaemonError('daemon-unavailable', 'governagentsd is not running (managed install: the hook never starts it); run governagents doctor');
    let instance: { name: string; running: boolean } | null;
    try {
      if (!host.scm.templateExists()) throw new DaemonError('daemon-not-registered', 'the governagentsd service is not registered on this managed install, so no credential is fetched; run governagents doctor and ask your device management admin');
      instance = userInstance(host.scm.instances(), host.accountNames);
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError('daemon-unavailable', `the service control manager could not be asked about governagentsd (${codeOf(e)}); run governagents doctor`);
    }
    if (!instance) throw new DaemonError('daemon-no-instance', `${SIGN_OUT_AND_IN}: this sign-in has no governagentsd instance yet (the managed install ran while you were signed in), so no credential is fetched`);
    if (!instance.running) {
      try { host.scm.start(instance.name); } catch (e) {
        throw new DaemonError('daemon-start-refused', `the service control manager did not start ${instance.name} (${codeOf(e)}); run governagents doctor`);
      }
    }
  } else {
    if (!host.isFile(host.image)) throw new DaemonError('daemon-not-installed', `governagents is not installed at ${host.image}, so governagentsd cannot be started; run the installer, then governagents init`);
    // Another process started it a moment ago: wait for that one's pipe instead of starting a second.
    const mayStart = startUserDaemon();
    if (opts.start === 'detached') throw new DaemonError('daemon-starting', `governagentsd was not running and ${mayStart ? 'has been' : 'is being'} started; this call's session record is lost (a Windows user install starts the daemon on demand)`);
  }
  // Wait for the pipe, then the exchange.
  for (;;) {
    const left = until - host.now();
    if (left <= 0) throw new DaemonError('daemon-timeout', 'governagentsd did not start in time; run governagents doctor');
    try {
      return await windowsPipeExchange(client, request, left);
    } catch (e) {
      if (!(e instanceof DaemonError) || e.code !== PIPE_MISSING) throw e;
    }
    // An earlier starter may have exited during an update. Once its cross-process
    // throttle expires, recover instead of waiting forever for a pipe no one will create.
    if (!host.managed && !startedUserDaemon) startUserDaemon();
    await host.sleep(Math.min(50, Math.max(1, left)));
  }
}

/** The account names a per-user instance may run as, for `userInstance`. */
export function accountNamesOf(o: { sid: string; name: string; domain?: string | null }): string[] {
  const out = [o.sid, o.name, `.\\${o.name}`];
  if (o.domain) out.push(`${o.domain}\\${o.name}`);
  return out;
}

/** Whether `image` is the install mode's daemon image (`sameWindowsPath`). */
export const isInstallImage = (image: string, host: Pick<WindowsDaemonHost, 'image'>): boolean => sameWindowsPath(image, host.image);

// ---------------------------------------------------------------------------
// The calls the hook and the helpers make
// ---------------------------------------------------------------------------

/**
 * The hook's `record-session` on Windows: the runtime is this process's nearest ancestor that is not a shell, recorded
 * within the hook's one-second budget. With the pipe missing on a user install the daemon is started detached and the
 * record is lost (the call throws, and the hook says so on stderr); on a managed install the hook never starts it.
 */
export async function windowsRecordSession(host: WindowsDaemonHost, runtimePid: number | null, sessionId: string, runtime: string): Promise<void> {
  if (!runtimePid) throw new DaemonError('runtime-unknown', 'could not resolve the runtime process');
  const reply = await windowsDaemonRequest(host, { op: 'record-session', runtimePid, sessionId, runtime }, { timeoutMs: 1000, start: host.managed ? 'never' : 'detached' });
  if (!('ok' in reply) || !reply.ok) throw new DaemonError('record-refused', 'daemon refused session registration');
}

/** The hook's local leak scan on Windows (7.2.3): no daemon running means no credential is cached, so nothing leaked. */
export async function windowsScanOutput(host: WindowsDaemonHost, output: string): Promise<string[]> {
  let reply: DaemonReply | { version: string };
  try { reply = await windowsDaemonRequest(host, { op: 'scan', output }, { timeoutMs: 1000, start: 'never' }); }
  catch (e) { if (e instanceof DaemonError && e.code === 'daemon-unavailable') return []; throw e; }
  if (!('ok' in reply) || !reply.ok || !Array.isArray(reply.leakedLeaseIds) || reply.leakedLeaseIds.length > 1024
    || !reply.leakedLeaseIds.every((id) => typeof id === 'string' && /^[a-f0-9-]{36}$/i.test(id))) throw new DaemonError('scan-refused', 'daemon refused local output scan');
  return reply.leakedLeaseIds;
}

/** A helper's lease-bound fetch on Windows (7.3): the daemon started on demand on a user install, through the service on a managed one. */
export async function windowsHelperRequest(host: WindowsDaemonHost, request: DaemonRequest, timeoutMs = 45_000): Promise<DaemonReply | { version: string }> {
  return windowsDaemonRequest(host, request, { timeoutMs, start: 'wait' });
}
