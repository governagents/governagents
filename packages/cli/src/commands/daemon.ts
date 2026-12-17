import { lstatSync, unlinkSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname } from 'node:path';
import { currentAccount, type ConfigResult } from '../hook/config';
import { buildInfo } from '../version';
import { daemonApi, daemonNumberer, systemDaemonApi } from '../daemon/control-plane';
import { daemonExchange } from '../daemon/client';
import { DaemonService } from '../daemon/service';
import { daemonSocketPath } from '../daemon/paths';
import { daemonAccountFor, loadDaemonConfig, type ManagedDaemonConfig } from '../daemon/system-config';
import { stateFile } from '../platform/state-dir';

/**
 * `governagents daemon [--check]` is the user daemon (7.2.2): one per account, its socket under `~/.governagents/run`.
 * The user daemon also keeps the account's managed rules and skills current (`../daemon/rules-sync.ts`).
 * `governagents daemon --system [--check]` is the managed install's daemon, run by launchd or systemd
 * as the separate daemon user `governagents install --managed --daemon-user` named: it reads `/etc/governagents/daemon.json`,
 * refuses unless it runs as that file's user, listens on the file's socket (group-limited) and serves the accounts the
 * file lists, each with its own agents' daemon keys. macOS and Linux only.
 * `governagents daemon` is the on-demand daemon on the account's named pipe, `--service` the
 * per-user service's entry point on a managed install, `--check` as here (`../daemon/windows-main.ts`); `--system`
 * refuses there.
 * The user daemon (and the
 * Windows on-demand daemon of a user install) keeps the command-line tool current as the workspace chose (`auto` by
 * default, `notify`, `off`). Both POSIX daemons restart on their binary once it is replaced and they are idle; on
 * Windows the daemon already exits when its image is renamed aside by an update.
 */
export async function daemonMain(args: string[]): Promise<number | 'usage'> {
  const system = args.includes('--system');
  const service = args.includes('--service');
  const rest = args.filter((a) => a !== '--system' && a !== '--service');
  if (rest.length && !(rest.length === 1 && rest[0] === '--check')) return 'usage';
  if (args.filter((a) => a === '--system').length > 1 || args.filter((a) => a === '--service').length > 1 || (system && service) || (service && rest.length)) return 'usage';
  if (process.platform === 'win32') {
    // The per-user daemon on a named pipe (`../daemon/windows-main.ts`). A separate daemon user (7.5.1) is
    // macOS and Linux only.
    if (system) { process.stderr.write('governagentsd: a separate daemon user (--system) is macOS and Linux only; on Windows governagentsd runs per user (track-w-windows.md)\n'); return 1; }
    const [{ windowsDaemonMain }, { realWindowsDaemonRuntime, windowsConfigLoader }] = await Promise.all([import('../daemon/windows-main'), import('../daemon/windows-calls')]);
    try {
      const rt = await realWindowsDaemonRuntime(buildInfo().version);
      // A user install's on-demand daemon updates the tool; a managed install's deployment updates it.
      if (!rt.managed && !service && rest[0] !== '--check') {
        const start = rt.start;
        const loadConfig = await windowsConfigLoader();
        rt.start = () => {
          const running = start();
          const stopUpdates = startUpdates(loadConfig);
          void running.exited.then(stopUpdates, stopUpdates);
          return { ...running, stop: () => { stopUpdates(); running.stop(); } };
        };
      }
      return await windowsDaemonMain({ check: rest[0] === '--check', service }, rt);
    }
    catch (e) { process.stderr.write(`governagentsd: could not start: ${e instanceof Error ? e.message : 'unknown error'}\n`); return 1; }
  }
  if (service) { process.stderr.write('governagentsd: --service is the Windows per-user service; macOS and Linux run the daemon under launchd or systemd\n'); return 1; }
  const account = currentAccount();
  if (!account.ok) { process.stderr.write(account.reason + '\n'); return 1; }
  let socket = daemonSocketPath(account.account.home);
  let managed: ManagedDaemonConfig | null = null;
  if (system) {
    const loaded = loadDaemonConfig();
    if (!loaded) { process.stderr.write('governagentsd: --system needs /etc/governagents/daemon.json (governagents install --managed --daemon-user writes it)\n'); return 1; }
    if (!loaded.ok) { process.stderr.write(loaded.reason + '\n'); return 1; }
    if (loaded.config.uid !== account.account.uid) { process.stderr.write(`governagentsd: --system runs as the daemon user ${loaded.config.user} (uid ${loaded.config.uid}), not as ${account.account.name}\n`); return 1; }
    managed = loaded.config;
    socket = managed.socket;
  }
  if (rest[0] === '--check') {
    try {
      const reply = await daemonExchange(socket, undefined, 1000);
      if (!('version' in reply) || reply.version !== buildInfo().version) throw new Error('daemon version mismatch');
      return 0;
    } catch (e) { process.stderr.write(`governagentsd: not ready: ${e instanceof Error ? e.message : 'unknown error'}\n`); return 1; }
  }
  try {
    let existing;
    try { existing = lstatSync(socket); } catch (e) {
      if (!(e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT')) throw e;
    }
    if (existing) {
      if (!existing.isSocket() || existing.uid !== account.account.uid) throw new Error('unsafe existing socket');
      try { await daemonExchange(socket, undefined, 1000); process.stderr.write('governagentsd: already running\n'); return 1; }
      catch (e) {
        // A failed handshake alone does not prove the owner is dead. Only ECONNREFUSED permits removal.
        const { createConnection } = await import('node:net');
        const refused = await new Promise<boolean>((resolve) => {
          const peer = createConnection(socket);
          peer.setTimeout(1000);
          peer.on('connect', () => { peer.destroy(); resolve(false); });
          peer.on('timeout', () => { peer.destroy(); resolve(false); });
          peer.on('error', (error: NodeJS.ErrnoException) => { peer.destroy(); resolve(error.code === 'ECONNREFUSED'); });
        });
        if (!refused || lstatSync(socket).ino !== existing.ino) throw e;
        unlinkSync(socket);
      }
    }
    // The daemon numbers its lease requests; the separate daemon user keeps the files in its run directory.
    const number = managed ? daemonNumberer({ dir: dirname(managed.socket), uid: account.account.uid }) : daemonNumberer({ uid: account.account.uid });
    const service = new DaemonService(managed ? systemDaemonApi({ daemon: managed, number }) : daemonApi({ number }), buildInfo().version);
    const { startDaemonServer } = await import('../daemon/server');
    const server = managed
      ? startDaemonServer({ socket, uid: account.account.uid, group: managed.gid, version: buildInfo().version,
        // 7.5.1: a managed account only, never the daemon user itself; each served as its own uid.
        allowPeer: (uid) => daemonAccountFor(managed!, uid) !== null,
        handle: (request, pid, uid) => service.handle(request, pid, uid),
        onError: (code) => process.stderr.write(`governagentsd: ${code}\n`),
      })
      : startDaemonServer({ socket, uid: account.account.uid, version: buildInfo().version,
        handle: (request, pid) => service.handle(request, pid),
        onError: (code) => process.stderr.write(`governagentsd: ${code}\n`),
      });
    const sweep = setInterval(() => service.cache.sweep(), 1000);
    // The user daemon keeps this account's managed rules current (`../daemon/rules-sync.ts`).
    // The separate daemon user (--system) cannot write into the developers' homes, so it does not.
    const stopRules = managed ? () => {} : await import('../daemon/rules-sync').then(async ({ startRulesAutoSync }) => {
      const { defaultRulesDeps } = await import('../rules/sync');
      return startRulesAutoSync({ deps: defaultRulesDeps, log: (line) => process.stderr.write(`governagentsd: ${line}\n`) });
    });
    // The user daemon keeps the tool current; the managed binary is device management's.
    const stopUpdates = managed ? () => {} : startUpdates((await import('../rules/sync')).defaultRulesDeps().loadConfig);
    let watch: { stop(): void } = { stop: () => {} };
    const shutdown = (code: number) => { clearInterval(sweep); stopRules(); stopUpdates(); watch.stop(); service.cache.clear(); server.stop(); process.exit(code); };
    // Both daemons restart on their binary once it is replaced (an update, or device management) and idle.
    watch = await import('../daemon/auto-update').then(({ startRestartWhenReplaced }) => startRestartWhenReplaced({
      execPath: process.execPath,
      idle: () => service.idle() && server.clients() === 0,
      exit: shutdown,
      log: (line) => process.stderr.write(`governagentsd: ${line}\n`),
    }));
    const stop = () => shutdown(0);
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    return await new Promise<number>(() => {});
  } catch (e) {
    process.stderr.write(`governagentsd: could not start: ${e instanceof Error ? e.message : 'unknown error'}\n`);
    return 1;
  }
}

/**
 * Start the daemon's automatic update (`../daemon/auto-update.ts`) for this account. Never
 * throws: a start that fails is logged and the daemon runs on.
 */
function startUpdates(loadConfig: () => ConfigResult): () => void {
  const log = (line: string) => process.stderr.write(`governagentsd: ${line}\n`);
  let stop = () => {};
  let stopped = false;
  void import('../daemon/auto-update')
    .then(({ realAutoUpdateDeps, startAutoUpdate, AUTO_UPDATE_STATE_FILE }) => {
      if (stopped) return;
      stop = startAutoUpdate(realAutoUpdateDeps({ stateFile: stateFile(homedir(), AUTO_UPDATE_STATE_FILE), loadConfig, log }));
    })
    .catch((e: unknown) => log(`automatic updates did not start: ${e instanceof Error ? e.message : 'unknown error'}`));
  return () => { stopped = true; stop(); };
}
