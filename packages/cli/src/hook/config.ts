/**
 * Where `governagents hook` gets its configuration ("Configuration cannot be redirected by the agent or a repo").
 *
 *   - `/etc/governagents/config.json`, the managed install's file, wins when it
 *     exists. It must be a regular file (not a symlink) owned by root and not
 *     writable by group or others, in a directory with the same rules, or the
 *     hook denies. A managed file that exists but is broken is a deny, never a
 *     fall back to the user's file.
 *   - Otherwise `~/.swayantra/config.json`, the user install's file, where
 *     `~` is the home directory of the OS account the hook runs as, read from
 *     the account database (`/usr/bin/id -P` on macOS, `/etc/passwd` and then
 *     `getent` on Linux), never from `$HOME`: a cloned repository's
 *     `.claude/settings.json` can set an `env` block, and Bun's own
 *     `os.userInfo()` reads `HOME` and `USER`. The file must be owned by that
 *     account and not writable by group or others.
 *   - No file: the hook denies with `NOT_CONFIGURED_REASON`.
 *
 * The hook reads no environment variable at all: every `SWAYANTRA_*` one the `swayantra-hook` read (`SWAYANTRA_URL`, `SWAYANTRA_TENANT`,
 * `SWAYANTRA_AGENT_ID`, `SWAYANTRA_AGENT_KEY_FILE`, `SWAYANTRA_TOKEN`,
 * `SWAYANTRA_RUNTIME`, `SWAYANTRA_HOOK_FAIL`, `SWAYANTRA_HOOK_TIMEOUT_MS`)
 * changes nothing, and `SWAYANTRA_HOOK_FAIL=open` is gone.
 *
 * The file (version 1):
 *
 *   {
 *     "version": 1,
 *     "url": "https://app.example.com",       // an https origin (plain http on a loopback host only in a test build)
 *     "tenant": "acme",
 *     "agentId": "<agent id>",               // user install only
 *     "keyPath": "~/.swayantra/agent.pem",    // user install only: the agent's PKCS#8 Ed25519 key; absolute, or ~/ of the account
 *     "keyId": "<key id>",                   // optional: the key's id, sent as the unsigned x-swayantra-key-id hint
 *     "pinnedHost": "app.example.com",       // fixed at init; the url's host must equal it
 *     "bundlePublicKeys": ["<kid>:<key>"],    // the offline bundle's signing keys: the kid and the base64url raw Ed25519 key
 *     "caFile": "/etc/ssl/private-ca.pem",    // optional: a private CA for a dedicated or air-gapped control plane
 *     "proxy": "http://proxy.corp:3128",     // optional: an HTTP CONNECT proxy; the only proxy the hook uses (never HTTPS_PROXY)
 *     "offline": { "mode": "fail-closed", "stale": "deny-all" },  // optional: offline rules that hold whatever the bundle file says
 *     "runtimeAgents": {                       // optional: another agent for one runtime
 *       "copilot-vscode": { "agentId": "<agent id>", "keyPath": "~/.swayantra/agents/copilot-vscode.pem" }
 *     }
 *   }
 *
 * `runtimeAgents`: the agent a call
 * of that runtime is signed as, instead of `agentId`. The Copilot user file and `policy.d` call
 * `hook copilot-cli` for Copilot CLI and VS Code alike; a VS Code payload is sent to `/hooks/copilot-vscode`
 * (`hookRuntimeFor` in `./main.ts`) and signed with the `copilot-vscode` agent here when the file names one,
 * otherwise with the `copilot-cli` agent, and only without either with the file's own agent (`configForRuntime`). The keys are runtime words `governagents hook`
 * accepts; the managed file names them inside each OS account's entry. A runtime agent keeps its own
 * offline bundle, local profile and offline log beside the default agent's (`runtimeAgent`).
 *
 * `proxy` is the one way to send the hook through a proxy: the transport
 * ignores `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`, which a
 * cloned repository's settings `env` block can set (`./transport.ts`). It is
 * an `http://host:port` origin with no credentials (the file is readable by
 * every account on a managed machine). `offline` can only add restrictions:
 * `mode: 'fail-closed'` denies every offline call and `stale: 'deny-all'`
 * denies every offline call without a valid bundle, whatever the bundle file
 * (which the agent's account can replace or delete) says; in the managed file
 * it is the tenant's choice the agent cannot remove (`./offline.ts`).
 *
 * The managed file replaces `agentId` and `keyPath` with
 * `"agents": { "<os user>": { "agentId": …, "keyPath": … } }`; the hook takes
 * the entry for the OS account it runs as (from the account database, never
 * the environment) and denies when there is none.
 *
 * `pinnedHost` is the url's host as `URL.host` reports it: the hostname, plus
 * `:port` when the port is not the scheme's default. A url whose host is not
 * the pinned host is refused, so a config that names another server must
 * also re-pin it. The account lookup and the file checks sit behind small functions
 * (`currentAccount`, `managedFileProblem`, `userFileProblem`); this moved the POSIX ones to `../platform/posix.ts` (re-exported here).
 *
 * Windows (`loadHookConfigWindows`): the account comes from the
 * process token and the `FOLDERID_Profile` known folder, the machine file is
 * `<ProgramData>\GovernAgents\config.json` (the known folder), trusted only when
 * the `isAdminOnly` holds for it and its folder, and an untrusted one is
 * ignored (a note on stderr) rather than a deny; the user
 * file is `<profile>\.swayantra\config.json`, and the managed `agents` map is
 * keyed by the account's SID.
 *
 * Tests. A test build of the binary may be compiled with
 * `--define __SWAYANTRA_HOOK_TEST__='"{…}"'` (`scripts/build-bin.ts`
 * `buildTarget(…, { testOverrides })` or `--test-overrides-home`), which
 * moves the two files and the managed file's required owner into a temporary
 * directory, turns desktop notifications off and accepts a plain-http
 * loopback url (the stub control planes of the tests and the benchmark). It
 * is fixed at build time; release builds never set it, and nothing at run
 * time can. A release build refuses plain http everywhere.
 */
import { lstatSync, readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import type { AccountResult, OsAccount, Platform } from '../platform/host';
import { factsOf, managedFileProblem, POSIX_MACHINE_CONFIG_PATH, posixAccount, realAccountDeps, userFileProblem, type AccountDeps, type FileFacts } from '../platform/posix';
import { stateFile } from '../platform/state-dir';
import { isWindowsPath } from '../platform/windows-paths';
import { isDenyRuntime } from './deny';

export const MANAGED_CONFIG_PATH = POSIX_MACHINE_CONFIG_PATH;
/**
 * The user install's file, under the account's home directory: `config.json` in the state folder, `~/.governagents`
 * (`<profile>\.governagents` on Windows), or an existing `~/.swayantra` from before the rename (`../platform/state-dir.ts`).
 */
export const userConfigFile = (home: string): string => stateFile(home, 'config.json');
export const CONFIG_VERSION = 1;
/** A config file larger than this is refused unread. */
export const MAX_CONFIG_BYTES = 64 * 1024;
/** The tenant slug rule the server applies (`packages/tenant/src/middleware.ts`). */
const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
/** An agent id as the signature header carries it. */
const AGENT_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
/** A key id (`agent_keys.id`): a uuid. */
const KEY_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

export const NOT_CONFIGURED_REASON = 'governagents hook: not configured';
/** What everything that needs a workspace says on a machine in local mode (`governagents init --local`); the hook itself answers locally. */
export const LOCAL_MODE_REASON = 'governagents: this machine is in local mode, with no workspace, and this needs one: run governagents init to connect it';

/** Local mode (`./local-mode.ts`): the user's own file says `"mode": "local"` and names no workspace. */
export interface LocalModeConfig {
  path: string;
  /** The directory the file is in (`~/.governagents`), where the local log goes. */
  stateDir: string;
  /** What to do with a call that needs a person when the runtime cannot ask from a hook. Default: its own permission flow decides. */
  whenItCannotAsk: 'allow' | 'deny';
}

/** One runtime's own agent (`runtimeAgents` in the file). */
export interface RuntimeAgentEntry {
  agentId: string;
  /** The agent's private key file, absolute. */
  keyPath: string;
}

export interface HookConfig {
  /** Which file it came from. */
  source: 'managed' | 'user';
  path: string;
  /** The control plane's origin, e.g. `https://app.example.com`. */
  origin: string;
  tenant: string;
  agentId: string;
  /** The agent's private key file, absolute. */
  keyPath: string;
  /**
   * Review fix: the key's id (`agent_keys.id`, a uuid), when the file names it
   * (`governagents oidc-exchange` writes it). The transport sends it as the unsigned `x-swayantra-key-id`
   * hint, so the server verifies this key first; absent for none, and a runtime agent never inherits it.
   */
  keyId?: string;
  /** The host the url must have (lower case). */
  pinnedHost: string;
  /** The offline bundle's signing keys. */
  bundlePublicKeys: string[];
  /** A private CA bundle the transport trusts besides the built-in roots; null for none. */
  caFile: string | null;
  /** The HTTP CONNECT proxy origin from the file (`proxy`); absent or null for none. The environment never sets one. */
  proxy?: string | null;
  /** The file's `offline` restrictions; absent for none. They can only make offline mode stricter. */
  offline?: OfflineFloor;
  /** The OS account the hook runs as. */
  osUser: string;
  /** Other agents, by the runtime whose calls they sign (`configForRuntime`); absent for none. */
  runtimeAgents?: Readonly<Record<string, RuntimeAgentEntry>>;
  /** Set by `configForRuntime` when this config signs as `runtimeAgents[runtimeAgent]`; its state files are its own. */
  runtimeAgent?: string;
  /**
   * The account's own state directory, `~/.swayantra` (the user config's
   * directory, also under a managed install), where the offline bundle is
   * kept. Set by `loadHookConfig`; absent in a config built
   * elsewhere, which then keeps no bundle.
   */
  stateDir?: string;
}

/** `notes`: lines for stderr on an answer that exits 0, such as an untrusted Windows machine config that was ignored. */
export type ConfigResult = { ok: true; config: HookConfig; notes?: string[] } | { ok: false; reason: string; /** Set in local mode: no workspace, and the hook decides on this machine. */ local?: LocalModeConfig };

/** Offline rules a configuration file imposes on top of the bundle: only ever stricter. */
export interface OfflineFloor {
  mode?: 'bounded' | 'fail-closed';
  stale?: 'reads' | 'deny-all';
}

// ---------------------------------------------------------------------------
// Platform seams (track this moved the POSIX rules to ../platform/posix.ts; they are re-exported here)
// ---------------------------------------------------------------------------

export type { AccountResult, OsAccount } from '../platform/host';
export { factsOf, managedFileProblem, parseAccountLine, userFileProblem, type AccountDeps, type FileFacts } from '../platform/posix';

/**
 * The OS account the hook runs as. macOS and Linux: its uid from the kernel, its name and home from the account
 * database (`posixAccount`), never `$HOME`, `$USER` or `$LOGNAME`. Windows: the loaded Windows platform's,
 * from the process token and the `FOLDERID_Profile` known folder, never `USERPROFILE`.
 */
export function currentAccount(deps: AccountDeps = realAccountDeps()): AccountResult {
  if (deps.platform === 'win32') return deps.windows ? deps.windows.currentAccount() : { ok: false, reason: 'governagents hook: cannot tell which OS account it runs as on win32: the Windows platform layer is not loaded' };
  return posixAccount(deps);
}

// ---------------------------------------------------------------------------
// Test builds
// ---------------------------------------------------------------------------

/** Fixed with `bun build --define` for a test build only (`scripts/build-bin.ts --test-overrides`); undefined in every release build. */
declare const __SWAYANTRA_HOOK_TEST__: string | undefined;

export interface HookTestOverrides {
  managedConfigPath?: string;
  userConfigPath?: string;
  /** The uid the managed file and directory must be owned by (root, 0, outside a test build). */
  managedOwnerUid?: number;
  /** False turns the desktop notification off (tests). */
  desktopNotifications?: boolean;
  /**
   * Windows: the program the toast starts in place of `<System>\WindowsPowerShell\v1.0\powershell.exe`,
   * with the same arguments (the Windows job's deadline test: a fake that sleeps). Only a test build has it.
   */
  toastPowerShellPath?: string;
  /** True adds the local scan's timings to stderr on an answer that exits 0 (`scripts/bench-local-scan.ts`). */
  scanTimings?: boolean;
  /** True reads every output-rewrite field of the capabilities record as observed (the spawn tests; `withObservedOutputRewrites` in `./main.ts`). */
  outputRewriteObserved?: boolean;
  /** True reads every input-rewrite field of the capabilities record as observed (the compiled-binary test; `withObservedInputRewrites` in `./main.ts`). */
  inputRewriteObserved?: boolean;
}

/** The test build's overrides, or null in a release build. */
export function buildTestOverrides(): HookTestOverrides | null {
  if (typeof __SWAYANTRA_HOOK_TEST__ !== 'string') return null;
  try {
    const parsed = JSON.parse(__SWAYANTRA_HOOK_TEST__) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as HookTestOverrides) : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

export interface ConfigLocations {
  managedPath: string;
  userPath: string;
  managedOwnerUid: number;
}

/** The two files for this account (the test build's when it has them). */
export function configLocations(account: OsAccount, overrides: HookTestOverrides | null = buildTestOverrides()): ConfigLocations {
  return {
    managedPath: overrides?.managedConfigPath ?? MANAGED_CONFIG_PATH,
    userPath: overrides?.userConfigPath ?? userConfigFile(account.home),
    managedOwnerUid: typeof overrides?.managedOwnerUid === 'number' ? overrides.managedOwnerUid : 0,
  };
}

/** What `loadHookConfig` needs from the file system; tests pass fakes. */
export interface ConfigFs {
  lstat(file: string): FileFacts;
  stat(file: string): FileFacts;
  readFile(file: string): string;
}

export const realConfigFs: ConfigFs = {
  lstat: (f) => factsOf(lstatSync(f)),
  stat: (f) => factsOf(statSync(f)),
  readFile: (f) => readFileSync(f, 'utf8'),
};

const errCode = (err: unknown): string => (err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : '');

/** Load the configuration: the managed file when it exists, else the user's. Total: never throws. */
export function loadHookConfig(account: OsAccount, locations: ConfigLocations = configLocations(account), fs: ConfigFs = realConfigFs): ConfigResult {
  try {
    let managed: FileFacts | null = null;
    try {
      managed = fs.lstat(locations.managedPath);
    } catch (err) {
      if (errCode(err) !== 'ENOENT' && errCode(err) !== 'ENOTDIR') return { ok: false, reason: `governagents hook: cannot read ${locations.managedPath} (${errCode(err) || 'error'})` };
    }
    if (managed) {
      let dir: FileFacts;
      try { dir = fs.stat(path.dirname(locations.managedPath)); } catch { return { ok: false, reason: `governagents hook: cannot read the directory of ${locations.managedPath}` }; }
      const problem = managedFileProblem(managed, dir, locations.managedOwnerUid, locations.managedPath);
      if (problem) return { ok: false, reason: problem };
      return withStateDir(readAndParse(fs, locations.managedPath, managed, { source: 'managed', account }), locations);
    }
    let user: FileFacts;
    try {
      user = fs.stat(locations.userPath);
    } catch (err) {
      if (errCode(err) === 'ENOENT' || errCode(err) === 'ENOTDIR') return { ok: false, reason: NOT_CONFIGURED_REASON };
      return { ok: false, reason: `governagents hook: cannot read ${locations.userPath} (${errCode(err) || 'error'})` };
    }
    const problem = userFileProblem(user, account.uid, locations.userPath);
    if (problem) return { ok: false, reason: problem };
    return withStateDir(readAndParse(fs, locations.userPath, user, { source: 'user', account }), locations);
  } catch {
    return { ok: false, reason: 'governagents hook: could not read its configuration' };
  }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/** What the Windows loader needs from the platform (`../platform/windows.ts`); tests pass the platform over a fake `Win32`. */
export type WindowsConfigPlatform = Pick<Platform, 'currentAccount' | 'machineConfigPath' | 'isAdminOnly' | 'isPrivateToCurrentUser'>;

/**
 * Load the configuration on Windows ("Machine config"). Total.
 *
 *   - `<ProgramData>\GovernAgents\config.json` (the `FOLDERID_ProgramData` known folder, never `%ProgramData%`) wins
 *     when it exists and `isAdminOnly` holds for it and its folder. A broken file that passed is a deny, as on POSIX.
 *   - An untrusted machine config is ignored, the hook says so on stderr, and the user config is read instead. This
 *     differs from POSIX, where an untrusted `/etc/governagents/config.json` is a deny: any user can create folders under
 *     `ProgramData`, so a deny would let one local user switch off another user's hook. On a managed install there is
 *     no user config (the `init` writes none), so the effect there is still a deny.
 *   - `<profile>\.swayantra\config.json` (the `FOLDERID_Profile` known folder, never `USERPROFILE`) must be the
 *     account's own, not a link, and writable by no other principal (`isPrivateToCurrentUser`).
 *   - The managed `agents` map is keyed by the account's SID (`parseHookConfig`).
 */
export function loadHookConfigWindows(platform: WindowsConfigPlatform, opts: { overrides?: HookTestOverrides | null; readFile?: (file: string) => string } = {}): ConfigResult {
  try {
    const accountResult = platform.currentAccount();
    if (!accountResult.ok) return accountResult;
    const account = accountResult.account;
    const overrides = opts.overrides === undefined ? buildTestOverrides() : opts.overrides;
    const read = opts.readFile ?? ((f: string) => readFileSync(f, 'utf8'));
    let managedPath: string;
    try { managedPath = overrides?.managedConfigPath ?? platform.machineConfigPath(); } catch (err) { return { ok: false, reason: `governagents hook: cannot find the ProgramData folder (${err instanceof Error ? err.message : 'error'})` }; }
    const userPath = overrides?.userConfigPath ?? userConfigFile(account.home);
    const stateDir = path.win32.dirname(userPath);
    const notes: string[] = [];
    const readParse = (file: string, source: 'managed' | 'user'): ConfigResult => {
      let text: string;
      try { text = read(file); } catch (err) { return { ok: false, reason: `governagents hook: cannot read ${file} (${errCode(err) || 'error'})` }; }
      if (Buffer.byteLength(text, 'utf8') > MAX_CONFIG_BYTES) return { ok: false, reason: `governagents hook: ${file} is larger than ${MAX_CONFIG_BYTES} bytes` };
      const r = parseHookConfig(text.replace(/^\uFEFF/, ''), { source, account, path: file });
      return r.ok ? { ok: true, config: { ...r.config, stateDir }, ...(notes.length ? { notes } : {}) } : r;
    };
    const machine = platform.isAdminOnly(managedPath);
    if (machine.ok) return readParse(managedPath, 'managed');
    let ignored: string | null = null;
    if (!machine.missing) {
      ignored = machine.reason;
      notes.push(`governagents hook: ignored the machine configuration ${managedPath} (${machine.reason}); only an administrator-only file in a protected folder is trusted, so the user configuration is used`);
    }
    const user = platform.isPrivateToCurrentUser(userPath);
    if (!user.ok) {
      if (user.missing) return { ok: false, reason: ignored ? `${NOT_CONFIGURED_REASON} (the machine configuration ${managedPath} was ignored: ${ignored})` : NOT_CONFIGURED_REASON };
      return { ok: false, reason: `governagents hook: ${user.reason}; only the account the hook runs as may change ${userPath} (governagents doctor shows how)` };
    }
    return readParse(userPath, 'user');
  } catch {
    return { ok: false, reason: 'governagents hook: could not read its configuration' };
  }
}

/** The loaded config with the account's state directory. */
function withStateDir(result: ConfigResult, locations: ConfigLocations): ConfigResult {
  return result.ok ? { ok: true, config: { ...result.config, stateDir: path.dirname(locations.userPath) } } : result;
}

function readAndParse(fs: ConfigFs, file: string, facts: FileFacts, ctx: { source: 'managed' | 'user'; account: OsAccount }): ConfigResult {
  if (facts.size > MAX_CONFIG_BYTES) return { ok: false, reason: `governagents hook: ${file} is larger than ${MAX_CONFIG_BYTES} bytes` };
  let text: string;
  try { text = fs.readFile(file); } catch (err) { return { ok: false, reason: `governagents hook: cannot read ${file} (${errCode(err) || 'error'})` }; }
  return parseHookConfig(text, { ...ctx, path: file });
}

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/**
 * `~/x` against the account's home (never `$HOME`); null unless the result is absolute. A Windows home uses
 * Windows path rules and also takes `~\x`; a POSIX home never looks like one, so POSIX is unchanged.
 */
function accountPath(value: unknown, home: string): string | null {
  if (typeof value !== 'string' || value === '' || value.includes('\0')) return null;
  const p = isWindowsPath(home) ? path.win32 : path;
  const tilde = value.startsWith('~/') || (p === path.win32 && value.startsWith('~\\'));
  const expanded = value === '~' ? home : tilde ? p.join(home, value.slice(2)) : value;
  if (p === path.win32 && !isWindowsPath(expanded)) return null;
  return p.isAbsolute(expanded) ? p.normalize(expanded) : null;
}

/** The `offline` field: an object with an optional `mode` and `stale`, or null when it is not one. */
function parseOfflineFloor(v: unknown): OfflineFloor | null {
  if (!isObject(v)) return null;
  const out: OfflineFloor = {};
  for (const k of Object.keys(v)) if (k !== 'mode' && k !== 'stale') return null;
  if (v.mode !== undefined) { if (v.mode !== 'bounded' && v.mode !== 'fail-closed') return null; out.mode = v.mode; }
  if (v.stale !== undefined) { if (v.stale !== 'reads' && v.stale !== 'deny-all') return null; out.stale = v.stale; }
  return out;
}

/** The `proxy` field as an origin (`http://host:port`), or null when it is not one. */
function parseProxy(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  let u: URL;
  try { u = new URL(v); } catch { return null; }
  if (u.protocol !== 'http:' || !u.hostname || u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null;
  return u.origin;
}

/**
 * Parse and validate one file's text. Total: never throws. `allowHttp`
 * (a test build only, by default) accepts a plain-http loopback url.
 */
export function parseHookConfig(text: string, ctx: { source: 'managed' | 'user'; account: OsAccount; path: string; allowHttp?: boolean }): ConfigResult {
  const bad = (what: string): ConfigResult => ({ ok: false, reason: `governagents hook: ${ctx.path}: ${what}` });
  const allowHttp = ctx.allowHttp ?? buildTestOverrides() !== null;
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return bad('not valid JSON'); }
  if (!isObject(raw)) return bad('must be a JSON object');
  if (raw.version !== CONFIG_VERSION) return bad(`version must be ${CONFIG_VERSION}`);
  if (raw.mode === 'local') {
    // Only the account's own file: a managed install always names its workspace, so this cannot switch one off.
    if (ctx.source !== 'user') return bad('a managed configuration cannot use local mode');
    const dir = (isWindowsPath(ctx.path) ? path.win32 : path).dirname(ctx.path);
    return { ok: false, reason: LOCAL_MODE_REASON, local: { path: ctx.path, stateDir: dir, whenItCannotAsk: raw.whenItCannotAsk === 'deny' ? 'deny' : 'allow' } };
  }
  if (typeof raw.url !== 'string') return bad('url is required');
  let url: URL;
  try { url = new URL(raw.url); } catch { return bad('url is not a URL'); }
  const loopback = LOOPBACK_HOSTS.has(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback && allowHttp)) return bad('url must be https (plain http only on a loopback host in a test build)');
  if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) return bad('url must be an origin only: no path, query, fragment or credentials');
  if (typeof raw.pinnedHost !== 'string' || raw.pinnedHost.trim() === '') return bad('pinnedHost is required');
  const pinnedHost = raw.pinnedHost.trim().toLowerCase();
  if (url.host.toLowerCase() !== pinnedHost) return { ok: false, reason: `governagents hook: the configured url's host ${url.host} is not the pinned host ${pinnedHost}; the hook talks only to the host pinned at init` };
  if (typeof raw.tenant !== 'string' || !SLUG_RE.test(raw.tenant)) return bad('tenant must be the tenant slug');
  let entry: Record<string, unknown> = raw;
  if (ctx.source === 'managed') {
    if (!isObject(raw.agents)) return bad('a managed configuration lists its agents by OS account in "agents"');
    // On Windows the map is keyed by the account's SID, from the process token (never sent, never in a reason).
    const accountKey = ctx.account.sid ?? ctx.account.name;
    const mine = Object.prototype.hasOwnProperty.call(raw.agents, accountKey) ? raw.agents[accountKey] : undefined;
    if (!isObject(mine)) return { ok: false, reason: `governagents hook: ${ctx.path} has no agent for the OS account ${ctx.account.name}` };
    entry = mine;
  }
  if (typeof entry.agentId !== 'string' || !AGENT_ID_RE.test(entry.agentId)) return bad('agentId is required');
  const keyPath = accountPath(entry.keyPath, ctx.account.home);
  if (!keyPath) return bad('keyPath must be an absolute path (or ~/ of the account)');
  let keyId: string | null = null;
  if (entry.keyId !== undefined && entry.keyId !== null) {
    if (typeof entry.keyId !== 'string' || !KEY_ID_RE.test(entry.keyId)) return bad('keyId must be the key\'s id (a uuid)');
    keyId = entry.keyId.toLowerCase();
  }
  let bundlePublicKeys: string[] = [];
  if (raw.bundlePublicKeys !== undefined) {
    if (!Array.isArray(raw.bundlePublicKeys) || !raw.bundlePublicKeys.every((k) => typeof k === 'string' && k !== '')) return bad('bundlePublicKeys must be a list of keys');
    bundlePublicKeys = raw.bundlePublicKeys as string[];
  }
  let caFile: string | null = null;
  if (raw.caFile !== undefined && raw.caFile !== null) {
    caFile = accountPath(raw.caFile, ctx.account.home);
    if (!caFile) return bad('caFile must be an absolute path');
  }
  let proxy: string | null = null;
  if (raw.proxy !== undefined && raw.proxy !== null) {
    proxy = parseProxy(raw.proxy);
    if (!proxy) return bad('proxy must be an http://host:port origin, without credentials');
    if (url.protocol !== 'https:') return bad('a proxy carries only an https url');
  }
  const config: HookConfig = { source: ctx.source, path: ctx.path, origin: url.origin, tenant: raw.tenant, agentId: entry.agentId, keyPath, pinnedHost, bundlePublicKeys, caFile, osUser: ctx.account.name, proxy };
  if (keyId) config.keyId = keyId;
  if (entry.runtimeAgents !== undefined) {
    const agents = parseRuntimeAgents(entry.runtimeAgents, ctx.account.home);
    if (typeof agents === 'string') return bad(agents);
    config.runtimeAgents = agents;
  }
  if (raw.offline !== undefined && raw.offline !== null) {
    const floor = parseOfflineFloor(raw.offline);
    if (!floor) return bad('offline must be { "mode"?: "bounded" | "fail-closed", "stale"?: "reads" | "deny-all" }');
    config.offline = floor;
  }
  return { ok: true, config };
}

/** The runtime words `runtimeAgents` may name: the runtimes `governagents hook` answers for. */
const RUNTIME_WORD = /^[a-z][a-z0-9-]{0,63}$/;
/** At most this many runtime agents in one file. */
export const MAX_RUNTIME_AGENTS = 16;

/** The `runtimeAgents` field, or the reason it is refused. Each runtime must be one `governagents hook` accepts. */
function parseRuntimeAgents(v: unknown, home: string): Record<string, RuntimeAgentEntry> | string {
  const what = 'runtimeAgents must be { "<runtime>": { "agentId": …, "keyPath": … } } for runtimes governagents hook accepts';
  if (!isObject(v)) return what;
  const entries = Object.entries(v);
  if (entries.length > MAX_RUNTIME_AGENTS) return `runtimeAgents names more than ${MAX_RUNTIME_AGENTS} runtimes`;
  const out: Record<string, RuntimeAgentEntry> = {};
  for (const [runtime, e] of entries) {
    if (!RUNTIME_WORD.test(runtime) || !isDenyRuntime(runtime)) return `${what}: ${JSON.stringify(runtime.slice(0, 64))} is not one`;
    if (!isObject(e) || typeof e.agentId !== 'string' || !AGENT_ID_RE.test(e.agentId)) return `runtimeAgents.${runtime}.agentId is required`;
    const keyPath = accountPath(e.keyPath, home);
    if (!keyPath) return `runtimeAgents.${runtime}.keyPath must be an absolute path (or ~/ of the account)`;
    out[runtime] = { agentId: e.agentId, keyPath };
  }
  return out;
}

/**
 * The runtime whose agent signs a runtime's calls when the file names no agent for that runtime: VS Code agent mode signs
 * as Copilot CLI's agent ("with the `copilot-vscode` agent key when the config has one, otherwise with
 * the `copilot-cli` key"), so the `governagents mcp --runtime copilot-vscode` bridge falls back the same way.
 */
export const RUNTIME_AGENT_FALLBACK: Readonly<Record<string, string>> = Object.freeze({ 'copilot-vscode': 'copilot-cli' });

/**
 * The configuration a call of `runtime` is sent with. It is signed as the first agent the file names
 * (`runtimeAgents`) for: the runtime itself; the runtime the hook was invoked as (`invoked`: `hook copilot-cli` from the
 * Copilot user file or `policy.d`, `hook copilot-cloud-agent` from the repository file), when a payload of another runtime
 * came through it; then `RUNTIME_AGENT_FALLBACK`'s runtime. `runtimeAgent` names that entry, so its offline bundle, local
 * profile and offline log are its own. With none of them, the file's agent, unchanged.
 *
 * So a VS Code call from the Copilot user file uses the `copilot-vscode` agent when there is one, else the `copilot-cli`
 * agent, and only then the file's own (under 5.3's one agent per runtime the file's own agent may be
 * another runtime's, Claude Code's for example, and a kill switch, budget or rate limit on the Copilot CLI agent must
 * reach the VS Code calls its file carries).
 */
export function configForRuntime(config: HookConfig, runtime: string, invoked?: string): HookConfig {
  const agents = config.runtimeAgents;
  const named = (r: string | undefined): r is string => r !== undefined && agents !== undefined && Object.prototype.hasOwnProperty.call(agents, r);
  const fallback = Object.prototype.hasOwnProperty.call(RUNTIME_AGENT_FALLBACK, runtime) ? RUNTIME_AGENT_FALLBACK[runtime] : undefined;
  const signer = [runtime, invoked, fallback].find(named);
  if (!signer) return config;
  const own = agents![signer]!;
  // The file's keyId names the file's own key, never the runtime agent's.
  const { keyId: _fileKeyId, ...rest } = config;
  return { ...rest, agentId: own.agentId, keyPath: own.keyPath, runtimeAgent: signer };
}

/** Largest key file the hook reads. */
export const MAX_KEY_BYTES = 16 * 1024;

export type KeyResult = { ok: true; pem: string } | { ok: false; reason: string };

/** Read the agent's private key file. Total: a missing, unreadable or oversized file is a reason, never a throw. */
export function readAgentKey(keyPath: string, read: (file: string) => string = (f) => readFileSync(f, 'utf8'), size: (file: string) => number = (f) => statSync(f).size): KeyResult {
  try {
    if (size(keyPath) > MAX_KEY_BYTES) return { ok: false, reason: `governagents hook: the agent key ${keyPath} is larger than ${MAX_KEY_BYTES} bytes` };
    const pem = read(keyPath);
    if (!pem.includes('PRIVATE KEY')) return { ok: false, reason: `governagents hook: the agent key ${keyPath} is not a PEM private key` };
    return { ok: true, pem };
  } catch (err) {
    const code = errCode(err);
    return { ok: false, reason: code === 'ENOENT' ? `governagents hook: the agent key ${keyPath} is missing` : `governagents hook: cannot read the agent key ${keyPath} (${code || 'error'})` };
  }
}
