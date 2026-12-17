/**
 * What `governagents doctor` reports about `governagentsd` on Windows ("`doctor` and
 * `uninstall`"): whether the pipe exists, which account owns its server and which image it runs from; on a managed
 * install also whether the `governagentsd` template is registered with the quoted machine-wide image and whether this
 * user's instance runs; on a user install that the daemon is started on demand. The pipe ACL and the owner and image
 * checks keep other OS accounts out; they are no control against the agent, which runs as the same user.
 *
 * Pure: the host is `./windows-client.ts`'s, the template's configuration an injected read. Open source.
 */
import * as nodePath from 'node:path';
import type { ServiceConfig } from '../platform/service-windows';
import { daemonTemplateProblem } from '../platform/service-windows';
import { DaemonError } from './protocol';
import { DAEMON_SERVICE, SIGN_OUT_AND_IN, userInstance, type WindowsDaemonHost } from './windows-client';
import { daemonPipeName, pipeServerProblem, windowsPipeExchange } from './windows-pipe';

export interface WindowsDaemonReport {
  managed: boolean;
  pipe: string;
  image: string;
  /** The pipe's server; null when there is no pipe. */
  server: { pid: number; problem: string | null; version: string | null; image: string | null } | null;
  /** Managed installs: why the template is not as registers it (null when it is). */
  template?: string | null;
  /** Managed installs: this user's instance, null when this session has none, `ambiguous` with more than one. */
  instance?: { name: string; running: boolean } | null | 'ambiguous';
}

/** Read the report. Never throws: what cannot be read is a problem in the report. */
export async function windowsDaemonReport(host: WindowsDaemonHost, opts: { templateConfig(): ServiceConfig | null; programFiles: string | null }): Promise<WindowsDaemonReport> {
  const pipe = daemonPipeName(host.sid);
  const report: WindowsDaemonReport = { managed: host.managed, pipe, image: host.image, server: null };
  if (host.managed) {
    try { report.template = opts.programFiles ? daemonTemplateProblem(opts.templateConfig(), opts.programFiles) : 'the Program Files folder is not known'; }
    catch { report.template = 'the service control manager could not be read'; }
    try { report.instance = userInstance(host.scm.instances(), host.accountNames); }
    catch (e) { report.instance = e instanceof DaemonError && e.code === 'daemon-instance-ambiguous' ? 'ambiguous' : null; }
  }
  let end;
  try { end = host.pipe.open(pipe, 1000); } catch { end = null; }
  if (!end) return report;
  let pid = 0;
  try { pid = end.serverPid(); } catch { pid = 0; }
  try { end.close(); } catch { /* gone */ }
  let image: string | null = null;
  try { image = host.ids.imagePath(pid); } catch { image = null; }
  const problem = pipeServerProblem(pid, host.ids, { sid: host.sid, installDirs: [nodePath.win32.dirname(host.image)] });
  let version: string | null = null;
  if (!problem) {
    try {
      const r = await windowsPipeExchange({ api: host.pipe, ids: host.ids, sid: host.sid, installDirs: [nodePath.win32.dirname(host.image)], now: host.now }, undefined, 1000);
      version = 'version' in r && typeof r.version === 'string' && !('ok' in r) ? r.version : null;
    } catch { version = null; }
  }
  report.server = { pid, problem, version, image };
  return report;
}

export interface WindowsDaemonFinding { status: 'ok' | 'warn' | 'fail'; message: string; fix?: string; path?: string }

const SAME_USER = 'the pipe ACL and its owner and image checks keep other OS accounts out; they are no control against the agent, which runs as this account';

/** The findings for a report, against this binary's version. */
export function windowsDaemonFindings(r: WindowsDaemonReport, version: string): WindowsDaemonFinding[] {
  const admin = 'ask your device management admin to run the managed installer again';
  if (r.managed) {
    if (r.template) return [{ status: 'fail', path: DAEMON_SERVICE, message: `${r.template}, so credential helpers fetch nothing on this managed install`, fix: admin }];
    if (r.server?.problem) return [{ status: 'fail', path: r.pipe, message: `${r.server.problem}: helpers refuse it`, fix: 'find the process that holds the pipe name (another account squatting it), end it, then sign out and in' }];
    if (r.instance === 'ambiguous') return [{ status: 'fail', path: DAEMON_SERVICE, message: 'more than one governagentsd instance runs as this account', fix: admin }];
    if (!r.instance) return [{ status: 'warn', path: DAEMON_SERVICE, message: `the governagentsd template is registered with the quoted machine-wide image, but this sign-in has no instance: ${SIGN_OUT_AND_IN}`, fix: SIGN_OUT_AND_IN }];
    if (!r.server) return [{ status: 'warn', path: r.instance.name, message: `${r.instance.name} is ${r.instance.running ? 'starting (its pipe is not there yet)' : 'not running'}; the next credential helper asks the service control manager to start it`, fix: 'if a helper is refused, run governagents doctor again; sign out and in once if the instance does not start' }];
    if (r.server.version !== version) return [{ status: 'warn', path: r.pipe, message: `${r.instance.name} runs governagentsd ${r.server.version ?? 'unknown'} from ${r.server.image ?? 'an unknown image'}, not this binary's ${version}: after an update it exits once it holds no lease, and the service restarts it from the new image` }];
    return [{ status: 'ok', path: r.pipe, message: `governagentsd ${version} runs as a per-user Windows service (${r.instance.name}) as this account, from ${r.server.image}; ${SAME_USER}` }];
  }
  if (!r.server) return [{ status: 'ok', path: r.pipe, message: `governagentsd is not running: started on demand (user install) by the first credential helper call, from ${r.image}; nothing runs it at sign-in (no Run entry)` }];
  if (r.server.problem) return [{ status: 'fail', path: r.pipe, message: `${r.server.problem}: helpers refuse it`, fix: 'find the process that holds the pipe name (another account squatting it) and end it; the next helper call starts governagentsd' }];
  if (r.server.version !== version) return [{ status: 'warn', path: r.pipe, message: `governagentsd ${r.server.version ?? 'unknown'} runs from ${r.server.image ?? 'an unknown image'}, not this binary's ${version}: after an update the old daemon exits once it holds no lease, and the next helper call starts the new binary` }];
  return [{ status: 'ok', path: r.pipe, message: `governagentsd ${version} is running from ${r.server.image}, its server this account (started on demand, user install); ${SAME_USER}` }];
}
