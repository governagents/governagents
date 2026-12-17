/**
 * A `governagentsd` for the Windows job (`../daemon-windows-ffi.test.ts`): the real daemon over the
 * real pipe (`startWindowsDaemon` with `bun:ffi`) and the real Windows process table, with a stub control plane
 * (every fetch issues a credential, every status read says issued; each fetch is printed as `fetch <n>`). Run as
 * `<folder>\swayantra.exe <this file> --pipe <name> [--image-check-ms <n>] [--mode daemon|service-entry]`, where
 * `swayantra.exe` is a copy of Bun, so the pipe client's image check sees `swayantra.exe` in that folder.
 *
 *   - `daemon` (default): prints `ready`, serves until stopped or until its image is renamed aside (exit 3).
 *   - `service-entry`: the service entry point (`runDaemonService` over the real dispatcher) around a daemon that
 *     only waits for the stop request: what the temporary own-process service of the Windows job runs.
 *
 * Windows only. Not a test file (no `.test.ts`), so `bun test` never runs it.
 */
import { SessionRegistry } from '../../src/daemon/ancestry';
import type { DaemonApi } from '../../src/daemon/control-plane';
import { DaemonService } from '../../src/daemon/service';
import { runDaemonService, startWindowsDaemon } from '../../src/daemon/windows-daemon';
import { loadPipeServerApi, loadServiceDispatcher, loadWindowsProcessApi } from '../../src/daemon/windows-ffi';
import { windowsProcessTable } from '../../src/daemon/windows-process';
import { loadHostPlatform } from '../../src/platform/host';
import type { WindowsPlatform } from '../../src/platform/windows';

const arg = (name: string): string | undefined => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };

async function main(): Promise<number> {
  const mode = arg('--mode') ?? 'daemon';
  if (mode === 'service-entry') {
    let stop!: (code: number) => void;
    const exited = new Promise<number>((r) => { stop = r; });
    return runDaemonService(loadServiceDispatcher(), async () => ({ stop: () => stop(0), exited }), { err: (l) => process.stderr.write(`${l}\n`) });
  }
  const host = await loadHostPlatform('win32');
  if (!host.ok || !host.platform) { process.stderr.write('no platform\n'); return 1; }
  const win = host.platform as WindowsPlatform;
  let fetches = 0;
  const api: DaemonApi = {
    async request(_runtime, method) {
      if (method === 'GET') return { status: 'issued', killSwitch: false, agentStatus: 'active', sessionOpen: false };
      fetches += 1;
      process.stdout.write(`fetch ${fetches}\n`);
      const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
      return { kind: 'issued', leaseId: '00000000-0000-4000-8000-0000000000b1', provider: 'aws-sts', secret: JSON.stringify({ accessKeyId: 'ASIASTUB', secretAccessKey: 'stub-secret', sessionToken: 'stub-session' }), expiresAt, leaseExpiresAt: expiresAt, scope: {} };
    },
  };
  let systemDir: string | null = null;
  try { systemDir = win.systemDir(); } catch { systemDir = null; }
  const service = new DaemonService(api, 'stub', new SessionRegistry(windowsProcessTable(loadWindowsProcessApi(systemDir))));
  let d;
  try {
    d = startWindowsDaemon({ sid: win.userSid(), version: 'stub', pipe: loadPipeServerApi(), service, image: process.execPath, fileIdentity: (p) => win.fileIdentity(p), onError: (c) => process.stderr.write(`governagentsd: ${c}\n`), imageCheckMs: Number(arg('--image-check-ms') ?? 5_000), ...(arg('--pipe') ? { pipeName: arg('--pipe')! } : {}) });
  } catch (e) { process.stderr.write(`governagentsd: could not start: ${e instanceof Error ? e.message : 'error'}\n`); return 1; }
  process.stdout.write('ready\n');
  for (const sig of ['SIGINT', 'SIGBREAK', 'SIGTERM'] as const) process.once(sig, () => d.stop());
  return d.exited;
}

main().then((code) => process.exit(code), (e: unknown) => { process.stderr.write(`${e instanceof Error ? e.stack : String(e)}\n`); process.exit(1); });
