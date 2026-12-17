import { daemonExchange } from '../../daemon/client';
import { localModeOf } from '../local-mode';
import { daemonSocketPath } from '../../daemon/paths';
import { daemonAccountFor, loadDaemonConfig, MANAGED_DAEMON_CONFIG_PATH, DAEMON_SYSTEM_SOCKET_MODE } from '../../daemon/system-config';
import type { DoctorContext } from '../context';
import { windowsDaemonFindings } from '../../daemon/windows-doctor';
import type { DoctorCheck, DoctorFinding } from '../types';

/** A probe of the socket at `path`: its version, mode and owner. */
async function probe(ctx: DoctorContext, path: string): Promise<{ version: string; mode: number; uid: number }> {
  if (ctx.daemonProbe) return ctx.daemonProbe();
  const stat = ctx.fs.lstat(path);
  if (stat.isSymlink || (stat.mode & 0o170000) !== 0o140000) throw new Error('not a socket');
  const reply = await daemonExchange(path, undefined, 1000);
  if (!('version' in reply)) throw new Error('missing daemon version');
  return { version: reply.version, mode: stat.mode, uid: stat.uid };
}

export const daemon: DoctorCheck = {
  id: 'daemon',
  title: 'the lease daemon is running with a private socket and this binary version',
  network: 'none',
  step: '7.2.2',
  async run(ctx) {
    // On Windows, the pipe, its server's owner and image; a managed install's template and this user's instance.
    if (ctx.platform?.os === 'win32') {
      if (!ctx.windowsDaemon) return [{ status: 'warn', message: 'the Windows lease daemon could not be inspected here (the Windows daemon layer did not load)', fix: 'run governagents doctor on the Windows machine itself' }];
      try { return windowsDaemonFindings(await ctx.windowsDaemon(), ctx.build.version); }
      catch (e) { return [{ status: 'warn', message: `the Windows lease daemon could not be inspected (${e instanceof Error ? e.message.slice(0, 200) : 'error'})`, fix: 'run governagents doctor again' }]; }
    }
    // A managed install with --daemon-user runs one daemon for the machine as that separate user.
    const managed = ctx.daemonConfig ? ctx.daemonConfig() : loadDaemonConfig({ path: ctx.systemPath(MANAGED_DAEMON_CONFIG_PATH), ownerUid: 0 }, ctx.fs);
    if (managed !== null) return systemDaemon(ctx, managed);
    const path = daemonSocketPath(ctx.paths.home);
    try {
      const p = await probe(ctx, path);
      if ((p.mode & 0o777) !== 0o600 || p.uid !== ctx.uid) {
        return [{ status: 'fail', path, message: 'daemon socket mode or owner is unsafe', fix: 'run governagents init to reinstall the daemon' }];
      }
      if (p.version !== ctx.build.version) return [{ status: 'fail', path, message: 'daemon version does not match this binary', fix: 'the user daemon restarts on the new binary by itself once it is idle (it looks every minute); to do it now, restart the user daemon' }];
      return [{ status: 'ok', path, message: `governagentsd ${p.version} is running; socket mode 0600 (same-uid hygiene only)` }];
    } catch {
      if (localModeOf(ctx)) return []; // local mode installs no lease daemon
      return [{ status: 'warn', path, message: 'lease daemon is not reachable; credential helpers cannot fetch', fix: 'run governagents init to install/start the user daemon; check launchd or systemd user logs' }];
    }
  },
};

/** The managed daemon (7.5.1): the file is trusted, this account is served, the socket is the daemon user's at 0660, the version matches. */
async function systemDaemon(ctx: DoctorContext, managed: NonNullable<ReturnType<NonNullable<DoctorContext['daemonConfig']>>>): Promise<DoctorFinding[]> {
  const fix = 'ask your device management admin to run governagents install --managed --daemon-user again';
  if (!managed.ok) return [{ status: 'fail', path: MANAGED_DAEMON_CONFIG_PATH, message: `the managed lease daemon's file cannot be used, so credential helpers fetch nothing: ${managed.reason}`, fix }];
  const c = managed.config;
  const path = c.socket;
  const who = `the separate daemon user ${c.user} (macOS and Linux only)`;
  if (ctx.uid === null || !daemonAccountFor(c, ctx.uid)) return [{ status: 'warn', path, message: `the managed lease daemon runs as ${who} and does not serve this account, so its credential helpers fetch nothing`, fix }];
  try {
    const p = await probe(ctx, path);
    if ((p.mode & 0o777) !== DAEMON_SYSTEM_SOCKET_MODE || p.uid !== c.uid) return [{ status: 'fail', path, message: `the managed daemon's socket must be ${c.user}'s, mode 0660 in group ${c.group}`, fix }];
    if (p.version !== ctx.build.version) return [{ status: 'fail', path, message: 'daemon version does not match this binary', fix: 'the managed daemon restarts on the updated managed binary by itself once it is idle (it looks every minute); to do it now: launchctl kickstart -k system/dev.governagents.governagentsd, or systemctl restart governagentsd' }];
    return [{ status: 'ok', path, message: `governagentsd ${p.version} runs as ${who}; socket mode 0660 in group ${c.group}. Only its daemon keys fetch leases; helpers still hand a returned credential to this account` }];
  } catch {
    return [{ status: 'warn', path, message: `the managed lease daemon (${who}) is not reachable, or this account cannot open its socket (it must be in group ${c.group}); credential helpers cannot fetch`, fix: `${fix}; check the launchd or systemd system logs, and that this account is in group ${c.group}` }];
  }
}
