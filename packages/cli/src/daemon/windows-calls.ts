/**
 * The Windows daemon calls on this machine: the platform layer and `./windows-ffi.ts` wired into
 * the pure modules (`./windows-client.ts`, `./windows-process.ts`, `./windows-daemon.ts`, `./windows-main.ts`,
 * `./windows-doctor.ts`). Loaded by dynamic import only on a Windows host (the hook's `record-session` and `scan`,
 * the helpers, `governagents daemon`, `doctor`), so nothing on macOS or Linux evaluates `bun:ffi` here, and the coverage
 * measured there is not diluted. Live: the Windows CI job runs it.
 */
import { loadHookConfigWindows } from '../hook/config';
import { loadHostPlatform } from '../platform/host';
import type { WindowsPlatform } from '../platform/windows';
import { SessionRegistry } from './ancestry';
import { daemonApi, daemonNumberer } from './control-plane';
import type { DaemonReply, DaemonRequest } from './protocol';
import { DaemonService } from './service';
import { windowsDaemonRequest, windowsHelperRequest, windowsRecordSession, windowsScanOutput, type WindowsDaemonHost } from './windows-client';
import { startWindowsDaemon, type RunningWindowsDaemon } from './windows-daemon';
import { windowsDaemonReport, type WindowsDaemonReport } from './windows-doctor';
import * as ffi from './windows-ffi';
import type { WindowsDaemonRuntime } from './windows-main';
import { windowsParentCommandArgv, windowsParentGitArgv, windowsProcessTable, windowsRuntimeAncestor } from './windows-process';

let platform: Promise<WindowsPlatform> | null = null;

/** The Windows platform, or an error naming why it did not load. */
export function windowsPlatformOrThrow(): Promise<WindowsPlatform> {
  platform ??= loadHostPlatform('win32').then((h) => {
    if (!h.ok) throw new Error(h.reason.replace(/^(?:governagents|swayantra) hook: /, ''));
    if (!h.platform || h.platform.os !== 'win32') throw new Error('the Windows platform layer did not load');
    return h.platform as WindowsPlatform;
  });
  return platform;
}

const hostOf = (win: WindowsPlatform): WindowsDaemonHost => ffi.windowsDaemonHost(win);
const tableOf = (host: WindowsDaemonHost) => windowsProcessTable(ffi.loadWindowsProcessApi(host.systemDir));

/** The hook's `record-session` (`../hook/main.ts`). */
export async function hookRecordSession(win: WindowsPlatform, sessionId: string, runtime: string): Promise<void> {
  const host = hostOf(win);
  await windowsRecordSession(host, windowsRuntimeAncestor(tableOf(host), process.pid), sessionId, runtime);
}

/** The hook's local leak scan (`../hook/main.ts`). */
export async function hookScanOutput(win: WindowsPlatform, output: string): Promise<string[]> {
  return windowsScanOutput(hostOf(win), output);
}

/** A helper's request (`./client.ts`, `helperDaemonRequest`). */
export async function helperRequest(request: DaemonRequest): Promise<DaemonReply | { version: string }> {
  return windowsHelperRequest(hostOf(await windowsPlatformOrThrow()), request);
}

/** The git credential helper's parent `git` command (`../helpers/process-argv.ts`). */
export async function parentGitArgv(): Promise<string[]> {
  const host = hostOf(await windowsPlatformOrThrow());
  return windowsParentGitArgv({ table: tableOf(host), api: ffi.loadWindowsProcessApi(host.systemDir), selfPid: process.pid });
}

/** The AWS, kubectl and Docker helpers' parent command (`../helpers/process-argv.ts`). */
export async function parentCommandArgv(command: 'aws' | 'kubectl' | 'docker'): Promise<string[]> {
  const host = hostOf(await windowsPlatformOrThrow());
  return windowsParentCommandArgv({ table: tableOf(host), api: ffi.loadWindowsProcessApi(host.systemDir), selfPid: process.pid }, command);
}

/**
 * Start the rule sync beside a running daemon and stop it with the daemon. Loaded with `import()`: this module is on
 * the hook's import graph, which must not reach the connectors' main entry (`scripts/lint-hook-imports.mjs`).
 */
function withRulesSync(daemon: RunningWindowsDaemon, overrides: () => { loadConfig: () => ReturnType<typeof loadHookConfigWindows>; platform: 'win32' }): RunningWindowsDaemon {
  let stopRules = () => {};
  let stopped = false;
  void Promise.all([import('./rules-sync'), import('../rules/sync')])
    .then(([{ startRulesAutoSync }, { defaultRulesDeps }]) => {
      if (!stopped) stopRules = startRulesAutoSync({ deps: () => ({ ...defaultRulesDeps(), ...overrides() }), log: (line) => process.stderr.write(`governagentsd: ${line}\n`) });
    })
    .catch((e: unknown) => process.stderr.write(`governagentsd: rules sync did not start: ${e instanceof Error ? e.message : 'unknown error'}\n`));
  return { ...daemon, stop: () => { stopped = true; stopRules(); daemon.stop(); } };
}

/** The account's hook configuration loader on Windows (the daemon's automatic update). */
export async function windowsConfigLoader(): Promise<() => ReturnType<typeof loadHookConfigWindows>> {
  const win = await windowsPlatformOrThrow();
  return () => loadHookConfigWindows(win);
}

/** This Windows machine's runtime: the platform, the FFI pipe, process table and dispatcher, the account's config. */
export async function realWindowsDaemonRuntime(version: string): Promise<WindowsDaemonRuntime> {
  const win = await windowsPlatformOrThrow();
  const daemonHost = ffi.windowsDaemonHost(win);
  const ids = ffi.loadProcessIdentity();
  const table = windowsProcessTable(ffi.loadWindowsProcessApi(daemonHost.systemDir));
  return {
    sid: daemonHost.sid,
    managed: daemonHost.managed,
    image: daemonHost.image,
    execPath: process.execPath,
    version,
    check: async () => {
      const r = await windowsDaemonRequest(daemonHost, undefined, { timeoutMs: 1000, start: 'never' });
      if (!('version' in r) || typeof r.version !== 'string' || 'ok' in r) throw new Error('missing daemon version');
      return { version: r.version };
    },
    // The per-user daemon keeps the account's managed rules current, as on macOS and Linux.
    start: () => withRulesSync(startWindowsDaemon({
      sid: daemonHost.sid,
      version,
      pipe: ffi.loadPipeServerApi(),
      // Lease requests numbered in the account's state directory, through the private files.
      service: new DaemonService(daemonApi({ loadConfig: () => loadHookConfigWindows(win), number: daemonNumberer({ files: (dir) => win.privateFiles(dir) }) }), version, new SessionRegistry(table)),
      image: process.execPath,
      fileIdentity: (p) => win.fileIdentity(p),
      // Same-account processes only: hygiene, not isolation (the agent runs as the same user).
      peerIsAccount: (pid) => (ids.userSid(pid) ?? '').toUpperCase() === daemonHost.sid.toUpperCase(),
      onError: (code) => process.stderr.write(`governagentsd: ${code}\n`),
    }), () => ({ loadConfig: () => loadHookConfigWindows(win), platform: 'win32' as const })),
    dispatcher: () => ffi.loadServiceDispatcher(),
    err: (line) => process.stderr.write(`${line}\n`),
    onSignal: (stop) => { for (const sig of ['SIGINT', 'SIGBREAK', 'SIGTERM'] as const) process.once(sig, stop); },
  };
}

/** `doctor`'s read of the Windows daemon (`../windows-host.ts`). */
export async function doctorWindowsDaemon(win: WindowsPlatform): Promise<WindowsDaemonReport> {
  const host = ffi.windowsDaemonHost(win);
  let programFiles: string | null = null;
  try { programFiles = win.programFilesDir(); } catch { programFiles = null; }
  return windowsDaemonReport(host, { templateConfig: () => ffi.loadScmApi().config('governagentsd'), programFiles });
}
