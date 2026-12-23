/**
 * The writer interface. One writer per runtime and install mode:
 *
 *   detect()      is the runtime installed, which version, what to warn about;
 *   plan(ctx)     what `apply` would change, as a diff; reads, never writes;
 *   apply(plan)   writes exactly that plan, under the lock, with a backup,
 *                 atomically; refuses if a file changed since the plan;
 *   remove()      takes out only our entries; a file unedited since `apply`
 *                 is restored byte for byte (or deleted when it did not exist);
 *   verify()      whether the entries and the floor are present as written and
 *                 the binary they name exists.
 *
 * The set is open: Codex and Copilot CLI (`./codex.ts`, `./copilot.ts`), the managed writers (5.7.2), the
 * VS Code plugin and the git credential helper and daemon
 * units implement the same interface, and `uninstall` runs `remove()`
 * on each.
 */
import type { HookInstallMode } from '@governagents/connectors';
import type { NativeFloorSkip } from '@governagents/policy/floors';
import type { PathContext, PlatformTable } from '../platform/index';
import type { ReleaseKeys } from '../release/manifest';
import type { BackupIndexEntry, NpmBinaryInstall } from './common';
import type { WriterFs } from './fs';

/** The runtimes the writers cover: the Claude Code and Cursor, and the Codex and Copilot CLI. */
export const WRITER_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const;
export type WriterRuntime = (typeof WRITER_RUNTIMES)[number];

/** Each writer runtime's name in messages (`doctor`, `init`, `uninstall`). */
export const WRITER_LABELS: Readonly<Record<WriterRuntime, string>> = Object.freeze({ 'claude-code': 'Claude Code', cursor: 'Grok Build (Cursor)', codex: 'ChatGPT (Codex)', 'copilot-cli': 'Copilot CLI' });

/** The modes these writers handle: the user's own settings, or a project's committed files (`--repo`). Managed is 5.7.2's. */
export type WriterMode = Extract<HookInstallMode, 'user' | 'repo'>;

/**
 * Copies the windows-x64 binary of an npm package to the Windows user install (`<LOCALAPPDATA>\Programs\
 * SwaYantra\swayantra.exe`) once it matches the signed manifest the npm wrapper carries, renaming a running copy
 * aside (`../release/npm-install-windows.ts`). Throws a `WriterError` on any refusal.
 */
export type WindowsNpmBinaryInstaller = (inst: NpmBinaryInstall, ctx: { home: string; keys: ReleaseKeys; ensureDir: (dir: string) => void; runtime?: string }) => { copied: boolean; version: string };

/** Runs a program with arguments (no shell) and returns what it printed. Injected so tests never start a real runtime. */
export type ExecFn = (file: string, args: readonly string[], opts: { timeoutMs: number; env: Readonly<Record<string, string | undefined>> }) => { status: number | null; stdout: string; stderr: string };

export interface WriterEnv {
  mode: WriterMode;
  /** Home, environment and (repo mode) the project root. */
  paths: PathContext;
  platform: PlatformTable;
  /**
   * The file-system calls (`./fs.ts`). Default: the POSIX code (`posixWriterFs`); on Windows
   * `windowsWriterFs`, over the `withFileLock` and `atomicReplace` (`windowsWriterEnv` in `./index.ts`).
   */
  fs?: WriterFs;
  /**
   * The absolute binary the commands name, taken as given. Default: `realpath(process.execPath)` of a compiled build,
   * made stable (a Homebrew keg is named by its `opt` link; an npm package's binary is copied to the user install
   * path, `stableHookBinary`); a source run must pass one.
   */
  binary?: string | null;
  /**
   * Add the `--run-env` word to this machine's
   * hook commands (POSIX user installs only), so the hook sees the runtime's and CI's own run signals. `false` writes
   * the plain command; absent keeps what the hook file already has.
   */
  runInfo?: boolean;
  /**
   * `governagents init --check-claims`: also run `governagents claims` when the agent has finished a message (POSIX user
   * installs of Claude Code, ChatGPT (Codex) and Grok Build (Cursor)). `false` takes it out; absent keeps what is there.
   */
  checkClaims?: boolean;
  /** Test seam: the running binary's realpath, as `realpath(process.execPath)` of a compiled build would give it. */
  execPath?: string;
  /** The release keys an npm package's manifest is checked with before its binary is copied (default: the compiled-in keys). */
  releaseKeys?: ReleaseKeys;
  /**
   * The
   * Windows host wires it (the `bun:ffi` layer); absent, a binary that runs from an npm package is refused, never
   * named by an entry and never copied with the POSIX code.
   */
  windowsNpmInstall?: WindowsNpmBinaryInstaller;
  /** Test seam: the effective uid; 0 refuses every write into a home that is not root's. Default: `process.geteuid()`. */
  euid?: number | null;
  now?: () => Date;
  exec?: ExecFn;
  /** Lock timing (tests shorten it). */
  lock?: { staleMs?: number; waitMs?: number; pollMs?: number };
  /** Test seam: called between the temp file's fsync and its rename. */
  beforeRename?: (file: string, tmp: string) => void;
  /**
   * Also write the `governagents mcp` bridge entry and the runtime's MCP tool timeout
   * (`mcpBridgeInstall`); default true. `remove` takes an entry of ours out whatever this says.
   */
  mcpBridge?: boolean;
}

export interface DetectedBinary {
  name: string;
  path: string;
  /** The first line `--version` printed, or null when it printed nothing or failed. */
  raw: string | null;
  version: string | null;
}

export interface Detection<R extends string = WriterRuntime> {
  runtime: R;
  installed: boolean;
  binaries: DetectedBinary[];
  apps: string[];
  configDirs: Array<{ path: string; exists: boolean }>;
  /** The runtime's version, from its own binary; null when unknown. */
  version: string | null;
  /**
   * Whether this version honours the fail-closed key the entries carry
   * (Claude Code `onFailure` needs v2.1.295+; Cursor documents `failClosed`
   * with no version); null when the version could not be read. Not a
   * measurement: what a failure does on the real runtime is the 0.8 matrix's.
   */
  failClosedSupported: boolean | null;
  warnings: string[];
}

export interface PlanContext {
  /** Overrides the binary the commands name (absolute). */
  binary?: string;
}

export interface PlannedFile {
  /** The `HookInstallFile.id`. */
  id: string;
  path: string;
  /**
   * What this file carries: the hook entries, the native floor, or both (Claude Code); the bridge's MCP server entry;
   * settings keys the hooks need (Codex's `config.toml` carries `features.hooks` and the bridge's table).
   */
  roles: Array<'hooks' | 'floor' | 'mcp' | 'settings'>;
  /** The text now, or null when the file does not exist. */
  before: string | null;
  /** The text after apply. */
  after: string;
  changed: boolean;
  /** A unified diff of before → after; empty when unchanged. */
  diff: string;
  /** The hook commands this file will hold for us (an MCP file: the bridge entry's command line). */
  commands: string[];
  /** Commands of ours that apply replaces (an older binary path, another timeout, the hand-written form). */
  replaced: string[];
  /** The floor rules we will own in it, the ones apply adds, and the ones it drops (a floor rule we wrote that the floor no longer has). */
  denyRules: { owned: string[]; added: string[]; dropped: string[] };
  /** An MCP file: the entry's name, and whether apply creates the servers map (so remove takes the map out too). */
  mcp?: { name: string; createdMap: boolean };
  /**
   * A file the writer's extras handle (Codex's TOML `config.toml` and its rules file, `./extra-files.ts`): whether
   * the file already holds something of ours (then its original is never restored byte for byte), and what apply records
   * owning in the backup index.
   */
  extra?: { holdsOurs: boolean; owned: BackupIndexEntry['owned'] };
}

export interface WriterPlan<R extends string = WriterRuntime> {
  runtime: R;
  mode: WriterMode;
  /** The binary the commands name, as written (an absolute path, or the per-machine form). */
  binary: string;
  files: PlannedFile[];
  floor: { compiler: string; catalogVersion: string; rules: number; skipped: NativeFloorSkip[] } | null;
  changed: boolean;
  /** What the user should know about this install (shown with the diff). */
  notes: string[];
  /** The running binary is in an npm package; apply copies it here (the path `binary` names) first. */
  binaryInstall?: { from: string; to: string; target: string; nodeModules: string };
  /** What the user must still do by hand once apply has run, which no installer can do (Codex's one-time `/hooks` trust step). */
  userSteps?: string[];
}

export interface ApplyResult<R extends string = WriterRuntime> {
  runtime: R;
  mode: WriterMode;
  written: string[];
  unchanged: string[];
  /** Backup copies made (paths). */
  backups: string[];
}

export interface RemoveResult<R extends string = WriterRuntime> {
  runtime: R;
  mode: WriterMode;
  /** Restored byte for byte from the backup. */
  restored: string[];
  /** Deleted, because they did not exist before apply and were not edited since. */
  deleted: string[];
  /** Edited since apply (or never applied by this machine): only our entries were taken out. */
  edited: string[];
  /** Nothing of ours in them. */
  untouched: string[];
  /** Left alone, with why (unreadable JSON). */
  skipped: Array<{ path: string; reason: string }>;
}

export interface VerifyCheck {
  id: string;
  ok: boolean;
  detail: string;
  path?: string;
  /** A failed check that switches the hooks off (a settings key the hooks need, holding another value): `doctor` fails it as a disabled hook. */
  fault?: 'disabled';
}

export interface VerifyResult<R extends string = WriterRuntime> {
  runtime: R;
  mode: WriterMode;
  ok: boolean;
  checks: VerifyCheck[];
}

export interface RuntimeWriter<R extends string = WriterRuntime> {
  readonly runtime: R;
  readonly mode: WriterMode;
  detect(): Promise<Detection<R>>;
  plan(ctx?: PlanContext): Promise<WriterPlan<R>>;
  apply(plan: WriterPlan<R>): Promise<ApplyResult<R>>;
  remove(): Promise<RemoveResult<R>>;
  verify(ctx?: PlanContext): Promise<VerifyResult<R>>;
}
