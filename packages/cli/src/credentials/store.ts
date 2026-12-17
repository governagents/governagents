/**
 * Where the CLI keeps its login (the `swyc_` access and
 * refresh tokens are "kept in the OS keychain").
 *
 * One login per OS user: the access token, the refresh token, when the access token expires, the
 * workspace, the approving account and `apiBase`, stored as one JSON item.
 *
 *   - **macOS**: a generic-password item in the login keychain, added with
 *     `/usr/bin/security add-generic-password -T <absolute path of this binary>`, so the item's
 *     access list trusts only the signed binary: the binary reads it silently (`macos-native.ts`),
 *     and any other program that reads the item directly (`/usr/bin/security` included) gets a
 *     system prompt. That is not isolation from the same user: the trusted program is a compiled
 *     Bun binary, and the Bun runtime reads `BUN_BE_BUN` and `BUN_OPTIONS` before this code runs,
 *     so any process of the same user, a governed coding agent included, can start
 *     `BUN_BE_BUN=1 swayantra -e '…'` or `BUN_OPTIONS=--preload x.js swayantra …` and have its own
 *     code read the item, inside the trusted binary, with no prompt (Bun has no build option to
 *     ignore them; `packages/cli/README.md`). Hence `isolation: 'code-signature-bypassable'`. The
 *     classifier calls those invocations `agent.self-tamper` (`selfTamperRule`). The command, with
 *     the secret as `-X <hex>`, goes on `security -i`'s stdin; nothing secret is ever in an argv
 *     another process can read with `ps`.
 *   - **Linux**: the freedesktop Secret Service through `secret-tool` (libsecret): `store` reads the
 *     secret from stdin, `lookup` prints it. It gives no isolation from other processes of the same
 *     user, and the docs say so.
 *   - **Windows**: Credential Manager (`packages/cli/src/platform/credman-windows.ts`): a
 *     generic credential through `CredWriteW`, `CredReadW` and `CredDeleteW`, its target name carrying
 *     the API base and the user, loaded by dynamic import on `win32` only. No isolation from the same
 *     user either. The file fallback there (`--allow-file-credentials`) is written with the private
 *     DACL (the current user and SYSTEM) when the caller passes the platform's `PrivateFiles`; without
 *     them it is refused.
 *   - **No keychain** (a headless Linux box, no D-Bus session): the default is to refuse, with a
 *     message naming Secret Service and how to install it. Only an explicit
 *     `--allow-file-credentials` writes `~/.swayantra/credentials.json` at mode 0600 in a 0700
 *     directory, and `doctor` warns that same-user processes can read it
 *     (`FILE_CREDENTIALS_WARNING`). Whether a file fallback is acceptable at all is an open maintainer
 *     question.
 *
 * The helper programs are looked up in fixed system directories, never through `$PATH`, so a
 * directory a repository or an agent prepends to `PATH` cannot put a fake `security` or
 * `secret-tool` in front of the real one and read the tokens off its stdin. Tests pass their own
 * directory (`searchPath`).
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import { spawn } from 'node:child_process';
import { chmodSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { DeviceTokens } from '../login/device';
import type { PrivateFiles } from '../platform/host';
import type { CredManApi } from '../platform/credman-windows';
import { resolveStateDir } from '../platform/state-dir';
import { loadMacKeychainNative, type MacKeychainNative } from './macos-native';

/** The keychain service name (macOS) and the Secret Service `service` attribute. */
export const CREDENTIAL_SERVICE = 'dev.swayantra.cli';
/** The account (macOS) and the Secret Service `account` attribute: one login per OS user. */
export const CREDENTIAL_ACCOUNT = 'default';
export const CREDENTIAL_LABEL = 'Govern Agents CLI login';
/** `~/.governagents/credentials.json` (or an existing `~/.swayantra`'s), only with `--allow-file-credentials`. */
export const CREDENTIALS_FILE = 'credentials.json';

export const FILE_CREDENTIALS_WARNING =
  'The Govern Agents CLI login is kept in ~/.governagents/credentials.json (mode 0600) because no OS keychain was available. Any process running as your user can read it. Install a Secret Service keyring (secret-tool) and run `governagents init` again to move it into the keychain.';

/** The login as the CLI keeps it. Tokens only ever go to `apiBase`. */
export interface StoredCliLogin {
  version: 1;
  accessToken: string;
  refreshToken: string;
  /** ISO 8601: when the access token expires. */
  accessExpiresAt: string;
  tenant: { slug: string; name: string | null };
  /** The account that approved the device login and owns it. */
  user: { email: string } | null;
  /** The origin the tenant's CLI talks to (its region, when pinned). */
  apiBase: string;
  /** ISO 8601: when this was written. */
  savedAt: string;
}


export function loginFromDeviceTokens(tokens: DeviceTokens, now: number = Date.now()): StoredCliLogin {
  return {
    version: 1,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    accessExpiresAt: new Date(now + tokens.expiresIn * 1000).toISOString(),
    tenant: { slug: tokens.tenant.slug, name: tokens.tenant.name },
    user: tokens.user,
    apiBase: tokens.apiBase,
    savedAt: new Date(now).toISOString(),
  };
}

/**
 * The login as ASCII-only JSON (every non-ASCII character as a `\uXXXX` escape), so the
 * `security` tool prints it back as text, never as hex, whatever the workspace name or email.
 */
export function asciiJson(login: StoredCliLogin): string {
  return JSON.stringify(login).replace(/[\u007f-\uffff]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/** Parse what a backend returned; null for anything that is not a v1 login. */
export function parseStoredLogin(text: string): StoredCliLogin | null {
  let v: unknown;
  try {
    v = JSON.parse(text.trim());
  } catch {
    return null;
  }
  const o = v as Partial<StoredCliLogin> | null;
  if (!o || typeof o !== 'object' || o.version !== 1) return null;
  if (typeof o.accessToken !== 'string' || typeof o.refreshToken !== 'string' || typeof o.accessExpiresAt !== 'string' || typeof o.apiBase !== 'string') return null;
  if (!o.tenant || typeof o.tenant.slug !== 'string') return null;
  return {
    version: 1,
    accessToken: o.accessToken,
    refreshToken: o.refreshToken,
    accessExpiresAt: o.accessExpiresAt,
    tenant: { slug: o.tenant.slug, name: typeof o.tenant.name === 'string' ? o.tenant.name : null },
    user: o.user && typeof o.user.email === 'string' ? { email: o.user.email } : null,
    apiBase: o.apiBase,
    savedAt: typeof o.savedAt === 'string' ? o.savedAt : new Date(0).toISOString(),
  };
}

export type CredentialBackend = 'macos-keychain' | 'secret-service' | 'windows-credential-manager' | 'file';

export interface CredentialStore {
  readonly backend: CredentialBackend;
  /**
   * `code-signature-bypassable` (macOS): only the signed binary reads the item without a system
   * prompt, so other programs cannot read it directly; but any process of the same user can make
   * that binary run its code (`BUN_BE_BUN`, `BUN_OPTIONS`) and read it silently. Report it as no
   * isolation from the same user.
   * `none`: any process running as the same user can read it (Secret Service, Credential
   * Manager, the file).
   */
  readonly isolation: 'code-signature-bypassable' | 'none';
  read(): Promise<StoredCliLogin | null>;
  /** Replaces the stored login. */
  write(login: StoredCliLogin): Promise<void>;
  /** True when a login was there. */
  delete(): Promise<boolean>;
}

export class CredentialStoreError extends Error {
  constructor(message: string, readonly backend: CredentialBackend) {
    super(message);
  }
}

/** Runs a helper program: arguments in argv, anything secret only on `input` (stdin). */
export interface CommandRunner {
  run(command: string, args: string[], opts?: { input?: string; env?: NodeJS.ProcessEnv }): Promise<{ code: number; stdout: string; stderr: string }>;
}

export const spawnRunner: CommandRunner = {
  run(command, args, opts = {}) {
    return new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'], env: opts.env ?? process.env });
      child.stdout.on('data', (d: Buffer) => { stdout += d.toString('utf8'); });
      child.stderr.on('data', (d: Buffer) => { stderr += d.toString('utf8'); });
      child.on('error', (err) => resolve({ code: 127, stdout, stderr: `${stderr}${err.message}` }));
      child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
      child.stdin.on('error', () => {});
      child.stdin.end(opts.input ?? '');
    });
  },
};

/** The first `name` in `dirs` that is a regular file, or null. `$PATH` is never read. */
export function findKeychainProgram(name: string, dirs: readonly string[]): string | null {
  for (const dir of dirs) {
    const p = path.join(dir, name);
    try {
      if (statSync(p).isFile()) return p;
    } catch {
      // not here
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------

/** A `security -i` argument: bare when safe, else double-quoted (the interactive parser understands quotes). */
function securityArg(value: string): string {
  if (/["\\\n\r\0]/.test(value)) throw new Error(`cannot pass ${JSON.stringify(value)} to security -i`);
  return /^[A-Za-z0-9_./@:+-]+$/.test(value) ? value : `"${value}"`;
}

class MacKeychainStore implements CredentialStore {
  readonly backend = 'macos-keychain' as const;
  readonly isolation = 'code-signature-bypassable' as const;
  constructor(private readonly security: string, private readonly trustedApp: string, private readonly runner: CommandRunner, private readonly native: MacKeychainNative | null) {}

  async read(): Promise<StoredCliLogin | null> {
    if (this.native) {
      const r = this.native.find(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT);
      if (r.status === 'not-found') return null;
      if (r.status === 'error') throw new CredentialStoreError(`the keychain refused to read the Govern Agents login (OSStatus ${r.code})`, this.backend);
      return parseStoredLogin(Buffer.from(r.data).toString('utf8'));
    }
    // Without the framework call the `security` tool reads it, and macOS prompts (the item trusts only the binary).
    const r = await this.runner.run(this.security, ['find-generic-password', '-a', CREDENTIAL_ACCOUNT, '-s', CREDENTIAL_SERVICE, '-w']);
    if (r.code !== 0) {
      if (/could not be found|-25300/.test(r.stderr)) return null;
      throw new CredentialStoreError(`security find-generic-password failed: ${r.stderr.trim() || `exit ${r.code}`}`, this.backend);
    }
    return parseStoredLogin(r.stdout);
  }

  async write(login: StoredCliLogin): Promise<void> {
    // Replace, not update: an update through `security` would itself need the item's trust.
    await this.delete();
    const hex = Buffer.from(asciiJson(login), 'utf8').toString('hex');
    const command = [
      'add-generic-password',
      '-a', CREDENTIAL_ACCOUNT,
      '-s', CREDENTIAL_SERVICE,
      '-l', securityArg(CREDENTIAL_LABEL),
      '-T', securityArg(this.trustedApp),
      '-X', hex,
    ].join(' ');
    const r = await this.runner.run(this.security, ['-i'], { input: `${command}\n` });
    if (r.code !== 0) throw new CredentialStoreError(`security add-generic-password failed: ${r.stderr.trim() || `exit ${r.code}`}`, this.backend);
  }

  async delete(): Promise<boolean> {
    if (this.native) {
      const r = this.native.delete(CREDENTIAL_SERVICE, CREDENTIAL_ACCOUNT);
      if (r.status === 'error') throw new CredentialStoreError(`the keychain refused to delete the Govern Agents login (OSStatus ${r.code})`, this.backend);
      return r.status === 'deleted';
    }
    const r = await this.runner.run(this.security, ['delete-generic-password', '-a', CREDENTIAL_ACCOUNT, '-s', CREDENTIAL_SERVICE]);
    if (r.code === 0) return true;
    if (/could not be found|-25300/.test(r.stderr)) return false;
    throw new CredentialStoreError(`security delete-generic-password failed: ${r.stderr.trim() || `exit ${r.code}`}`, this.backend);
  }
}

// ---------------------------------------------------------------------------
// Linux: Secret Service
// ---------------------------------------------------------------------------

const ATTRIBUTES = ['service', CREDENTIAL_SERVICE, 'account', CREDENTIAL_ACCOUNT];

class SecretServiceStore implements CredentialStore {
  readonly backend = 'secret-service' as const;
  readonly isolation = 'none' as const;
  constructor(private readonly secretTool: string, private readonly runner: CommandRunner, private readonly env: NodeJS.ProcessEnv) {}

  async read(): Promise<StoredCliLogin | null> {
    const r = await this.runner.run(this.secretTool, ['lookup', ...ATTRIBUTES], { env: this.env });
    if (r.code !== 0 || !r.stdout.trim()) {
      if (!r.stderr.trim()) return null; // lookup exits 1, silently, when nothing matches
      throw new CredentialStoreError(`secret-tool lookup failed: ${r.stderr.trim()}`, this.backend);
    }
    return parseStoredLogin(r.stdout);
  }

  async write(login: StoredCliLogin): Promise<void> {
    const r = await this.runner.run(this.secretTool, ['store', `--label=${CREDENTIAL_LABEL}`, ...ATTRIBUTES], { input: JSON.stringify(login), env: this.env });
    if (r.code !== 0) throw new CredentialStoreError(`secret-tool store failed: ${r.stderr.trim() || `exit ${r.code}`}`, this.backend);
  }

  async delete(): Promise<boolean> {
    const existed = (await this.read().catch(() => null)) !== null;
    const r = await this.runner.run(this.secretTool, ['clear', ...ATTRIBUTES], { env: this.env });
    if (r.code !== 0 && r.stderr.trim()) throw new CredentialStoreError(`secret-tool clear failed: ${r.stderr.trim()}`, this.backend);
    return existed;
  }
}

// ---------------------------------------------------------------------------
// The file, only with --allow-file-credentials
// ---------------------------------------------------------------------------

export class FileCredentialStore implements CredentialStore {
  readonly backend = 'file' as const;
  readonly isolation = 'none' as const;
  readonly file: string;
  /** On Windows, the private-file primitives (the protected user-and-SYSTEM DACL) instead of mode 0600. */
  constructor(readonly dir: string, private readonly files?: PrivateFiles) {
    this.file = (files?.path ?? path).join(dir, CREDENTIALS_FILE);
  }

  async read(): Promise<StoredCliLogin | null> {
    if (this.files) {
      const c = this.files.checkFile(this.file, { secret: true });
      if (!c.ok) { if (c.missing) return null; throw new CredentialStoreError(c.reason, this.backend); }
      const text = this.files.readText(this.file, { secret: true, maxBytes: 64 * 1024 });
      return text === null ? null : parseStoredLogin(text);
    }
    let st;
    try {
      st = lstatSync(this.file);
    } catch {
      return null;
    }
    if (!st.isFile()) throw new CredentialStoreError(`${this.file} is not a regular file`, this.backend);
    if ((st.mode & 0o077) !== 0) throw new CredentialStoreError(`${this.file} is readable by other accounts (mode ${(st.mode & 0o777).toString(8)}); delete it and run \`governagents init\` again`, this.backend);
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) throw new CredentialStoreError(`${this.file} is not owned by you`, this.backend);
    return parseStoredLogin(readFileSync(this.file, 'utf8'));
  }

  async write(login: StoredCliLogin): Promise<void> {
    if (this.files) {
      const problem = this.files.ensureDir(this.dir);
      if (problem) throw new CredentialStoreError(problem, this.backend);
      if (!this.files.atomicReplace(this.file, JSON.stringify(login))) throw new CredentialStoreError(`${this.file} could not be written`, this.backend);
      return;
    }
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    chmodSync(this.dir, 0o700);
    const tmp = path.join(this.dir, `.${CREDENTIALS_FILE}.${process.pid}.${Date.now().toString(36)}.tmp`);
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      writeSync(fd, JSON.stringify(login));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.file);
  }

  async delete(): Promise<boolean> {
    if (!existsSync(this.file)) return false;
    unlinkSync(this.file);
    return true;
  }
}

/** The Windows stores' file name in the profile, as the message names it. */
const WINDOWS_CREDENTIALS_PATH = '%USERPROFILE%\\.governagents\\credentials.json';

// ---------------------------------------------------------------------------
// Choosing a backend
// ---------------------------------------------------------------------------

export const MACOS_PROGRAM_DIRS: readonly string[] = ['/usr/bin'];
export const LINUX_PROGRAM_DIRS: readonly string[] = ['/usr/bin', '/usr/local/bin', '/bin'];

export const NO_KEYCHAIN_MESSAGE_LINUX =
  'No OS keychain is available, so the Govern Agents login cannot be stored safely. Install the Secret Service client and a keyring: `sudo apt install libsecret-tools gnome-keyring` (Debian, Ubuntu) or `sudo dnf install libsecret gnome-keyring` (Fedora), and run inside a session with a D-Bus session bus (DBUS_SESSION_BUS_ADDRESS). Or pass --allow-file-credentials to keep it in ~/.governagents/credentials.json (mode 0600; any process running as your user can read it).';
export const NO_KEYCHAIN_MESSAGE_MACOS = 'The macOS keychain tool /usr/bin/security was not found. Pass --allow-file-credentials to keep the login in ~/.governagents/credentials.json (mode 0600; any process running as your user can read it).';
export const NO_KEYCHAIN_MESSAGE_WINDOWS = `Windows Credential Manager could not be reached (advapi32's credential functions did not load), so the Govern Agents login cannot be stored safely. Pass --allow-file-credentials to keep it in ${WINDOWS_CREDENTIALS_PATH} (private to your account; any process running as your user can read it).`;

export interface OpenCredentialStoreOptions {
  platform?: NodeJS.Platform;
  /** `--allow-file-credentials`: fall back to the 0600 file when no keychain is available. */
  allowFileCredentials?: boolean;
  /** The home directory; default `os.homedir()`. */
  home?: string;
  /** macOS: the program the item trusts; default the real path of this binary. */
  execPath?: string;
  /** Where to look for `security` or `secret-tool`; default the system directories (never `$PATH`). */
  searchPath?: readonly string[];
  runner?: CommandRunner;
  /** Linux: the environment `secret-tool` runs with (it needs the D-Bus session address). */
  env?: NodeJS.ProcessEnv;
  /** macOS: the Security framework calls; default loaded through `bun:ffi`. `null` uses the `security` tool for reads too. */
  macNative?: MacKeychainNative | null;
  /** Linux: the D-Bus session check; default `DBUS_SESSION_BUS_ADDRESS`, or the `/run/user/<uid>/bus` socket. */
  hasSessionBus?: () => boolean;
  /** `null`: none (the file fallback, or a refusal). */
  credMan?: CredManApi | null;
  
  files?: PrivateFiles;
}

export type OpenCredentialStoreResult =
  | { ok: true; store: CredentialStore; warning: string | null }
  | { ok: false; error: 'no-keychain'; message: string };

function defaultSessionBus(env: NodeJS.ProcessEnv): boolean {
  if ((env.DBUS_SESSION_BUS_ADDRESS ?? '').trim()) return true;
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  return uid !== null && existsSync(`/run/user/${uid}/bus`);
}

/** The state folder: `~/.governagents`, or an existing `~/.swayantra` (under `<profile>` for a Windows home; `../platform/state-dir.ts`). */
export function userStateDir(home: string = os.homedir()): string {
  return resolveStateDir(home);
}

/**
 * The store for this machine: the OS keychain when there is one; else, only with
 * `allowFileCredentials`, the 0600 file (with `FILE_CREDENTIALS_WARNING`); else a refusal whose
 * message says what to install. A refusal writes nothing.
 */
export async function openCredentialStore(opts: OpenCredentialStoreOptions = {}): Promise<OpenCredentialStoreResult> {
  const platform = opts.platform ?? process.platform;
  const runner = opts.runner ?? spawnRunner;
  const env = opts.env ?? process.env;
  const fileFallback = (message: string): OpenCredentialStoreResult =>
    opts.allowFileCredentials ? { ok: true, store: new FileCredentialStore(userStateDir(opts.home)), warning: FILE_CREDENTIALS_WARNING } : { ok: false, error: 'no-keychain', message };

  if (platform === 'darwin') {
    const security = findKeychainProgram('security', opts.searchPath ?? MACOS_PROGRAM_DIRS);
    if (!security) return fileFallback(NO_KEYCHAIN_MESSAGE_MACOS);
    const execPath = opts.execPath ?? realpathSync(process.execPath);
    if (!path.isAbsolute(execPath)) throw new Error(`the trusted program must be an absolute path, got ${execPath}`);
    const native = opts.macNative !== undefined ? opts.macNative : await loadMacKeychainNative(platform);
    return { ok: true, store: new MacKeychainStore(security, execPath, runner, native), warning: null };
  }
  if (platform === 'linux') {
    const secretTool = findKeychainProgram('secret-tool', opts.searchPath ?? LINUX_PROGRAM_DIRS);
    const bus = (opts.hasSessionBus ?? (() => defaultSessionBus(env)))();
    if (!secretTool || !bus) return fileFallback(NO_KEYCHAIN_MESSAGE_LINUX);
    return { ok: true, store: new SecretServiceStore(secretTool, runner, env), warning: null };
  }
  if (platform === 'win32') {
    // Credential Manager, loaded by dynamic import on Windows only.
    const credman = await import('../platform/credman-windows');
    const api = opts.credMan !== undefined ? opts.credMan : await credman.loadCredManApi(platform);
    if (api) return { ok: true, store: new credman.WindowsCredentialManagerStore(api), warning: null };
    if (!opts.allowFileCredentials) return { ok: false, error: 'no-keychain', message: NO_KEYCHAIN_MESSAGE_WINDOWS };
    // The 0600 rule on Windows is the DACL; without the platform's primitives the file cannot be made private.
    if (!opts.files) return { ok: false, error: 'no-keychain', message: `${NO_KEYCHAIN_MESSAGE_WINDOWS} (the file fallback needs the Windows platform layer, which did not load)` };
    return { ok: true, store: new FileCredentialStore(userStateDir(opts.home), opts.files), warning: FILE_CREDENTIALS_WARNING };
  }
  return fileFallback(NO_KEYCHAIN_MESSAGE_LINUX);
}

/**
 * Every place a login may be on this machine: the keychain (when there is one) and the file
 * (when it exists). `logout` clears them all, so a login written with `--allow-file-credentials`
 * before a keychain was installed is not left behind.
 */
export async function existingCredentialStores(opts: OpenCredentialStoreOptions = {}): Promise<CredentialStore[]> {
  const stores: CredentialStore[] = [];
  const keychain = await openCredentialStore({ ...opts, allowFileCredentials: false });
  if (keychain.ok) stores.push(keychain.store);
  const windows = (opts.platform ?? process.platform) === 'win32';
  const file = windows && opts.files ? new FileCredentialStore(userStateDir(opts.home), opts.files) : new FileCredentialStore(userStateDir(opts.home));
  if (existsSync(file.file)) stores.push(file);
  return stores;
}
