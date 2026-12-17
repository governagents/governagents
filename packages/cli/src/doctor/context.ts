/**
 * What `governagents doctor`'s checks read: this machine's home and
 * environment, the per-OS path table (`../platform/`), the config writers (`../writers/`, whose
 * `verify` and `detect` the checks reuse), the hook's own config loader (`../hook/config.ts`, so
 * doctor reads the file exactly as the hook does), the build and the release keys, and one
 * unauthenticated `GET {apiBase}/readyz`.
 *
 * Everything is injectable (`DoctorOptions`), so `test/doctor.test.ts` runs every check against a
 * temporary home with a fake clock, a fake HTTP client and fake runtime `--version` answers. A
 * machine-wide path (`/etc/governagents/config.json`, Claude Code's managed settings, the `policy.d`) is read through `systemPath`, which a test points under a temporary root; `fs.lstat`
 * and `fs.stat` are injectable too, so a check of root ownership runs without root.
 *
 * The only request without a credential is `readyz()`, memoised, so the reachability and clock-skew
 * checks share one round trip. This adds `cliMe()`, `GET /cli/me` with this machine's CLI login
 * (`./login.ts`), memoised, which the `login` checks read, and answers `lastHookEvent` (the heartbeat fallback for `codex-hooks-trusted`) from it.
 *
 * With the Windows path table, the context joins paths with `path.win32` (`ctx.path`), reads
 * the hook's configuration as the Windows hook reads it (`loadHookConfigWindows`: the machine config under
 * `FOLDERID_ProgramData` only when the `isAdminOnly` holds, else the user config), keeps the machine config's
 * trust answer for `hook-config`, gives the checks the loaded Windows platform (`ctx.windows`: the DACL rules
 * `key-permissions` uses), and builds the writers on `windowsWriterFs`. Without the platform layer, every check that
 * needs it says so (`fail`), never `ok`.
 *
 * Open source (`packages/cli`): local files and that one request; no tenant or database code.
 */
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import * as path from 'node:path';
import { rootCertificates } from 'node:tls';
import { CAPABILITIES, connector, type CapabilitiesFile, type HookInstallMode, type HookInstallModeSpec } from '@governagents/connectors';
import { currentAccount, factsOf, loadHookConfig, loadHookConfigWindows, MANAGED_CONFIG_PATH, userConfigFile, type ConfigResult, type FileFacts, type OsAccount } from '../hook/config';
import type { DaemonConfigResult } from '../daemon/system-config';
import type { WindowsDaemonReport } from '../daemon/windows-doctor';
import type { RegistryApi } from '../platform/registry-windows';
import type { WindowsManagedDoctorHost } from './windows-managed';
import { hookFetch, type HookFetch } from '../hook/http-client';
import { describeTransportError } from '../hook/transport';
import { fileRefreshLock } from '../api/client';
import { existingCredentialStores, FileCredentialStore } from '../credentials/store';
import { hookEventFromProbe, probeCliMe, type CliMeProbe } from './login';
import type { TrustCheck } from '../platform/host';
import { platformFor, stateDir, tablePathApi, type PathContext, type PlatformTable } from '../platform/index';
import type { WindowsPlatform } from '../platform/windows';
import type { FileHash } from '../release/self-hash';
import { RELEASE_MANIFEST_KEYS } from '../release/keys';
import type { ReleaseKeys } from '../release/manifest';
import { buildInfo, type BuildInfo } from '../version';
import { defaultExec, hookSpecForOs } from '../writers/common';
import { WINDOWS_WRITER_RUNTIMES } from '../platform/windows-table';
import { WRITER_RUNTIMES, writerFor, type Detection, type ExecFn, type RuntimeWriter, type WriterFs, type WriterMode, type WriterRuntime } from '../writers/index';

/** The file-system calls the checks make; each throws as `node:fs` does (`ENOENT` for a missing path). */
export interface DoctorFs {
  /** The path itself (a symbolic link is reported as one). */
  lstat(p: string): FileFacts;
  /** What the path resolves to. */
  stat(p: string): FileFacts;
  readFile(p: string): string;
  readdir(p: string): string[];
  realpath(p: string): string;
  /** When the path's contents last changed (ms since the epoch); optional, so a stand-in without it says "unknown". */
  mtimeMs?(p: string): number;
  /** The sha256 and size of a file (default `hashFile`, which reads it from disk); a stand-in over a fake file system gives its own. */
  hashFile?(p: string): Promise<FileHash>;
}

export const realDoctorFs: DoctorFs = {
  lstat: (p) => factsOf(lstatSync(p)),
  stat: (p) => factsOf(statSync(p)),
  readFile: (p) => readFileSync(p, 'utf8'),
  readdir: (p) => readdirSync(p),
  realpath: (p) => realpathSync(p),
  mtimeMs: (p) => statSync(p).mtimeMs,
};

/**
 * When a runtime's hook on this machine last reached the control plane, an event
 * recorded on that runtime's agent (`last_heartbeat_at` or `last_seen_at`): `seen` with the time,
 * `never` (the agent has no event yet), or `unavailable` with why (no CLI login, no agent for this
 * machine and runtime, the request failed). It comes from the `GET /cli/me` through the login
 * path (`./login.ts`, `hookEventFromProbe`); `unavailable` is never read as `ok`.
 */
export type HookEventEvidence = { state: 'seen'; at: string } | { state: 'never' } | { state: 'unavailable'; reason: string };

/** What `lastHookEvent` answers when no login path is wired (a stand-in a test may pass). */
export const HOOK_EVENT_NOT_WIRED: HookEventEvidence = Object.freeze({ state: 'unavailable', reason: 'reading the hook heartbeat needs the CLI login (governagents init), which this build of doctor does not use yet' });

/** The control plane doctor talks to, and where its address came from. */
export interface ControlPlaneTarget {
  /** An origin: `https://app.example.com`. */
  origin: string;
  source: 'flag' | 'managed-config' | 'user-config';
  /** The config file's CONNECT proxy, the one the hook uses (never the environment's). */
  proxy: string | null;
  /** The config file's private CA, the one the hook trusts besides the built-in roots. */
  caFile: string | null;
}

/** One `GET {origin}/readyz`: the answer (any status) with its `Date` header and timing, or why there was none. */
export type ReadyzProbe =
  | { ok: true; target: ControlPlaneTarget; status: number; date: string | null; sentAt: number; receivedAt: number }
  | { ok: false; target: ControlPlaneTarget; error: string };

/** The hook's configuration as the hook would load it (managed file first), and the two places it looks. */
export interface HookConfigState {
  result: ConfigResult;
  managedPath: string;
  userPath: string;
  /** The OS account the hook would run as (from the account database, as the hook reads it). */
  account: OsAccount;
  
  machineTrust?: TrustCheck;
}

export interface DoctorContext {
  daemonProbe?: () => Promise<{ version: string; mode: number; uid: number }>;
  /** The managed daemon file (`/etc/governagents/daemon.json`) as the helpers read it; tests pass their own. */
  daemonConfig?: () => DaemonConfigResult | null;
  /** The Windows daemon's report (`../daemon/windows-doctor.ts`); the Windows host builds it, tests pass one. */
  windowsDaemon?: () => Promise<WindowsDaemonReport>;
  /**
   * The Windows registry (`../platform/registry-windows.ts`): Claude Code's policy value, VS Code's policies.
   * The Windows host loads it; tests pass a fake. Absent: doctor says it cannot read the registry.
   */
  registry?: RegistryApi;
  /** What the Windows managed checks read (`./checks/windows-managed.ts`); the Windows host builds it, tests pass one. */
  windowsManaged?: () => Promise<WindowsManagedDoctorHost>;
  /** Home, environment, and the repository doctor looks at (`projectDir`; absent outside one, or in the home directory). */
  readonly paths: PathContext;
  readonly platform: PlatformTable;
  /** The path rules of this platform's files (`path.win32` for the Windows table). */
  readonly path: typeof path.posix;
  /** The loaded Windows platform layer (the DACL rules, the account, the known folders); null elsewhere, or when it did not load. */
  readonly windows: WindowsPlatform | null;
  /** The runtimes whose writers run on this OS (Windows: all four, `WINDOWS_WRITER_RUNTIMES`). */
  readonly writerRuntimes: readonly WriterRuntime[];
  /** This process's uid: the owner the key files must have; null where the OS has none. */
  readonly uid: number | null;
  now(): number;
  readonly build: BuildInfo;
  /** `process.execPath`: the binary doctor runs as (Bun itself from source). */
  readonly execPath: string;
  readonly releaseKeys: ReleaseKeys;
  readonly fs: DoctorFs;
  /** Where to read a machine-wide absolute path: the path itself, or the same path under a test root. */
  systemPath(p: string): string;
  /** A runtime's `hookInstall` data for a mode (`@governagents/connectors`). */
  hookInstall(runtime: string, mode: HookInstallMode): HookInstallModeSpec | undefined;
  /** A config writer for this machine (its `verify` and `detect` are what the checks reuse). */
  writer(runtime: WriterRuntime, mode: WriterMode): RuntimeWriter;
  /** `detect()` of a runtime's user writer, memoised (it runs the runtime's `--version`). */
  detect(runtime: WriterRuntime): Promise<Detection>;
  /** The hook's configuration, memoised. */
  hookConfig(): HookConfigState;
  /** `--url`, else the configured origin; null when there is neither. */
  controlPlane(): ControlPlaneTarget | null;
  /** `GET {origin}/readyz`, with no credential, memoised; null when there is no control plane to ask. */
  readyz(): Promise<ReadyzProbe | null>;
  /** Runs a program without a shell (a runtime's `--version`), as the writers' `detect` does. */
  readonly exec: ExecFn;
  /** The capabilities record (`@governagents/connectors` `CAPABILITIES`; tests pass their own). */
  readonly capabilities: CapabilitiesFile;
  /** When this machine's hook of a runtime last reached the control plane (`HookEventEvidence`), memoised; a check with network `login` reads it. */
  lastHookEvent(runtime: string): Promise<HookEventEvidence>;
  /** `GET /cli/me` with this machine's CLI login (`./login.ts`), memoised; only checks with network `login` call it. */
  cliMe(): Promise<CliMeProbe>;
}

export interface DoctorOptions {
  daemonProbe?: DoctorContext['daemonProbe'];
  daemonConfig?: DoctorContext['daemonConfig'];
  windowsDaemon?: DoctorContext['windowsDaemon'];
  registry?: DoctorContext['registry'];
  windowsManaged?: DoctorContext['windowsManaged'];
  home?: string;
  env?: Readonly<Record<string, string | undefined>>;
  /** The repository to check (`--dir`); default: the git root above `cwd`, else `cwd`. Null: none. */
  projectDir?: string | null;
  cwd?: string;
  platform?: PlatformTable;
  uid?: number | null;
  /** The OS account the hook runs as; default: the account database's entry for this uid (`currentAccount`). */
  account?: OsAccount;
  now?: () => number;
  build?: BuildInfo;
  execPath?: string;
  releaseKeys?: ReleaseKeys;
  fs?: DoctorFs;
  /** Tests: machine-wide paths are read under this directory. */
  systemRoot?: string;
  /** The uid the managed config must be owned by (root, 0; tests pass their own). */
  managedOwnerUid?: number;
  exec?: ExecFn;
  fetch?: HookFetch;
  /** `--url`: the control plane to probe instead of the configured one. */
  url?: string;
  /** How long `GET /readyz` may take. */
  timeoutMs?: number;
  /** The hook-event evidence (`HookEventEvidence`); default: from `cliMe()`. */
  lastHookEvent?: (runtime: string) => Promise<HookEventEvidence>;
  /**
   * `GET /cli/me` with the CLI login. Default: the login in this account's keychain or
   * credentials file; with `home` given (a test, or another home), only that home's credentials file.
   */
  cliMe?: () => Promise<CliMeProbe>;
  /** The fetch the default `cliMe` uses (tests). */
  cliFetch?: typeof fetch;
  /** The capabilities record to read (default the committed one). */
  capabilities?: CapabilitiesFile;
  /** The loaded Windows platform layer (`loadHostPlatform`); tests pass one over a fake `Win32`. */
  windows?: WindowsPlatform | null;
  /** The writers' file-system calls (Windows: `windowsWriterFs`). */
  writerFs?: WriterFs;
  /** The known folders of a Windows account (`windowsPathContext`). */
  knownFolders?: PathContext['knownFolders'];
}

export const READYZ_TIMEOUT_MS = 5_000;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/** An origin `--url` accepts: https, or plain http on a loopback host (a local control plane); null otherwise. */
export function parseUrlFlag(value: string): string | null {
  let u: URL;
  try { u = new URL(value); } catch { return null; }
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null;
  if (u.protocol === 'https:' || (u.protocol === 'http:' && LOOPBACK.has(u.hostname))) return u.origin;
  return null;
}

/** The nearest directory at or above `start` that holds `.git` (a directory, or a worktree's file); null when there is none. */
export function gitRoot(start: string, fs: DoctorFs = realDoctorFs, P: typeof path.posix = path): string | null {
  let dir = P.resolve(start);
  for (;;) {
    try { fs.lstat(P.join(dir, '.git')); return dir; } catch { /* keep walking */ }
    const up = P.dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
}

function fallbackAccount(uid: number | null, home: string): OsAccount {
  let name = '';
  try { name = userInfo().username; } catch { name = ''; }
  return { name, uid: uid ?? -1, home };
}

export function createDoctorContext(opts: DoctorOptions = {}): DoctorContext {
  const fs = opts.fs ?? realDoctorFs;
  const platform = opts.platform ?? platformFor();
  const P = tablePathApi(platform);
  const windows = platform.os === 'win32' ? opts.windows ?? null : null;
  // A Windows home is the account's profile (FOLDERID_Profile), never USERPROFILE.
  const home = opts.home ?? (windows ? windows.homeDir() : homedir());
  const env = opts.env ?? process.env;
  const uid = opts.uid !== undefined ? opts.uid : typeof process.getuid === 'function' ? process.getuid() : null;
  const sameDir = (a: string, b: string) => (platform.os === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
  let projectDir: string | undefined;
  if (opts.projectDir !== null) {
    const p = opts.projectDir ?? (() => { const cwd = opts.cwd ?? process.cwd(); return gitRoot(cwd, fs, P) ?? cwd; })();
    const real = (x: string) => { try { return fs.realpath(x); } catch { return P.resolve(x); } };
    // In the home directory the project files are the user's own settings: there is no repository to check.
    if (P.isAbsolute(p) && !sameDir(real(p), real(home))) projectDir = p;
  }
  // The state folder and the user install are picked by what exists (`../platform/state-dir.ts`), through doctor's reads.
  const exists = (p: string): boolean => { try { fs.stat(p); return true; } catch { return false; } };
  const paths: PathContext = { home, env, ...(projectDir ? { projectDir } : {}), ...(opts.knownFolders ? { knownFolders: opts.knownFolders } : {}), ...(opts.fs ? { exists } : {}) };
  const exec = opts.exec ?? defaultExec;
  const now = opts.now ?? (() => Date.now());
  const systemPath = (p: string) => (opts.systemRoot ? path.join(opts.systemRoot, p) : p);
  const windowsLayerMissing = 'the Windows platform layer is not loaded, so doctor cannot read the hook configuration as the Windows hook does';
  const writers = new Map<string, RuntimeWriter>();
  const detections = new Map<string, Promise<Detection>>();
  let configState: HookConfigState | null = null;
  let probe: Promise<ReadyzProbe | null> | null = null;
  const hookEvents = new Map<string, Promise<HookEventEvidence>>();
  let meProbe: Promise<CliMeProbe> | null = null;

  const writer = (runtime: WriterRuntime, mode: WriterMode): RuntimeWriter => {
    const key = `${runtime}:${mode}`;
    let w = writers.get(key);
    if (!w) {
      w = writerFor(runtime, { mode, paths, platform, exec, binary: null, ...(opts.writerFs ? { fs: opts.writerFs } : {}), ...(platform.os === 'win32' ? { mcpBridge: false } : {}) });
      writers.set(key, w);
    }
    return w;
  };

  const hookConfig = (): HookConfigState => {
    if (configState) return configState;
    if (platform.os === 'win32') {
      // As the Windows hook loads it (the `loadHookConfigWindows`), through doctor's own reads.
      let account: OsAccount = opts.account ?? { name: '', uid: -1, home };
      if (!windows) {
        configState = { result: { ok: false, reason: `governagents hook: ${windowsLayerMissing}` }, managedPath: 'C:\\ProgramData\\GovernAgents\\config.json', userPath: userConfigFile(home), account };
        return configState;
      }
      const a = windows.currentAccount();
      if (a.ok) account = opts.account ?? a.account;
      let managedPath = 'C:\\ProgramData\\GovernAgents\\config.json';
      try { managedPath = windows.machineConfigPath(); } catch { /* the hook says so in its reason */ }
      const userPath = userConfigFile(account.home);
      const result = loadHookConfigWindows(windows, { overrides: null, readFile: (f) => fs.readFile(f) });
      configState = { result, managedPath, userPath, account, machineTrust: windows.isAdminOnly(managedPath) };
      return configState;
    }
    let account = opts.account;
    if (!account) {
      const a = currentAccount();
      account = a.ok ? a.account : fallbackAccount(uid, home);
    }
    const managedPath = systemPath(MANAGED_CONFIG_PATH);
    const userPath = userConfigFile(account.home);
    const result = loadHookConfig(account, { managedPath, userPath, managedOwnerUid: opts.managedOwnerUid ?? 0 }, fs);
    configState = { result, managedPath, userPath, account };
    return configState;
  };

  const controlPlane = (): ControlPlaneTarget | null => {
    if (opts.url !== undefined) {
      const origin = parseUrlFlag(opts.url);
      return origin ? { origin, source: 'flag', proxy: null, caFile: null } : null;
    }
    const c = hookConfig().result;
    if (!c.ok) return null;
    return { origin: c.config.origin, source: c.config.source === 'managed' ? 'managed-config' : 'user-config', proxy: c.config.proxy ?? null, caFile: c.config.caFile };
  };

  const readyz = (): Promise<ReadyzProbe | null> => {
    if (probe) return probe;
    probe = (async () => {
      const target = controlPlane();
      if (!target) return null;
      const https = target.origin.startsWith('https:');
      let extraCa: string[] = [];
      if (https && target.caFile) {
        try { extraCa = fs.readFile(target.caFile).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? []; } catch { return { ok: false as const, target, error: `cannot read the CA file ${target.caFile}` }; }
      }
      const doFetch = opts.fetch ?? hookFetch(target.proxy, { maxBodyBytes: 64 * 1024 });
      const sentAt = now();
      try {
        const res = await doFetch(`${target.origin}/readyz`, {
          method: 'GET',
          // No credential: readiness is public. Nothing here identifies the user or the agent.
          headers: { accept: 'application/json', 'user-agent': 'swayantra-doctor/1' },
          body: null,
          redirect: 'manual',
          signal: AbortSignal.timeout(opts.timeoutMs ?? READYZ_TIMEOUT_MS),
          ...(https ? { tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...extraCa] } } : {}),
        });
        await res.text().catch(() => '');
        return { ok: true as const, target, status: res.status, date: res.headers.get('date'), sentAt, receivedAt: now() };
      } catch (err) {
        return { ok: false as const, target, error: describeTransportError(err) };
      }
    })();
    return probe;
  };

  const cliMe = (): Promise<CliMeProbe> => {
    if (meProbe) return meProbe;
    const read = opts.cliMe ?? (() => {
      const c = hookConfig().result;
      const state = stateDir(platform, paths);
      const files = windows ? windows.privateFiles(state) : undefined;
      // The keychain is this OS account's: only a context for this account's own home reads it.
      const stores = opts.home === undefined
        ? () => existingCredentialStores({ home, ...(files ? { files } : {}) })
        : async () => { const file = new FileCredentialStore(state, files); return existsSync(file.file) ? [file] : []; };
      return probeCliMe({ stores, pinnedHost: c.ok ? c.config.pinnedHost : null, ...(opts.cliFetch ? { fetchImpl: opts.cliFetch } : {}), lock: fileRefreshLock(P.join(state, 'refresh.lock')) });
    });
    meProbe = read().catch((err: unknown): CliMeProbe => ({ state: 'error', reason: err instanceof Error ? err.message : String(err) }));
    return meProbe;
  };
  // The evidence, from GET /cli/me: this machine's agent of the runtime (`last_heartbeat_at` or `last_seen_at`).
  const readHookEvent = opts.lastHookEvent ?? (async (runtime: string): Promise<HookEventEvidence> => hookEventFromProbe(await cliMe(), hookConfig().result, runtime));

  return {
    daemonProbe: opts.daemonProbe,
    daemonConfig: opts.daemonConfig,
    ...(opts.windowsDaemon ? { windowsDaemon: opts.windowsDaemon } : {}),
    ...(opts.registry ? { registry: opts.registry } : {}),
    ...(opts.windowsManaged ? { windowsManaged: opts.windowsManaged } : {}),
    paths,
    platform,
    path: P,
    windows,
    writerRuntimes: platform.os === 'win32' ? WINDOWS_WRITER_RUNTIMES : WRITER_RUNTIMES,
    uid,
    now,
    build: opts.build ?? buildInfo(),
    execPath: opts.execPath ?? process.execPath,
    releaseKeys: opts.releaseKeys ?? RELEASE_MANIFEST_KEYS,
    fs,
    systemPath,
    // As this OS's writers spell the entries (on Windows, Copilot's `powershell` key in place of `bash`).
    hookInstall: (runtime, mode) => hookSpecForOs(connector(runtime)?.hookInstall?.[mode], platform.os),
    writer,
    detect: (runtime) => {
      let d = detections.get(runtime);
      if (!d) { d = writer(runtime, 'user').detect(); detections.set(runtime, d); }
      return d;
    },
    hookConfig,
    controlPlane,
    readyz,
    exec,
    capabilities: opts.capabilities ?? CAPABILITIES,
    lastHookEvent: (runtime) => {
      let e = hookEvents.get(runtime);
      if (!e) {
        e = readHookEvent(runtime).catch((err: unknown): HookEventEvidence => ({ state: 'unavailable', reason: err instanceof Error ? err.message : String(err) }));
        hookEvents.set(runtime, e);
      }
      return e;
    },
    cliMe,
  };
}
