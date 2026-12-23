/**
 * `governagents init`.
 * `install.sh` runs it after installing the verified binary; loaded with `import()` from the
 * dispatcher's command table.
 *
 * The nine steps, in this order. Nothing on the runtimes' side is written before step 7, and every
 * stop before it says "nothing was written":
 *
 *   1. The tokens go to the OS keychain; with no keychain
 *      init stops before the login unless `--allow-file-credentials` is given. A login this machine
 *      held before is revoked once the new one is stored (one login per machine).
 *   2. The workspace was picked (or created) on the `/device` page by whoever approved the code,
 *      so init reads `GET /cli/me` and prints "Signed in as <email> in <workspace>", and asks to
 *      continue. Protection is bound server-side at creation (4.5); init binds nothing, except that a
 *      self-test answered `no-policy` (a workspace with no bindings, from before 4.5) offers
 *      `POST /cli/packs/bind` (additive only; the server refuses when any binding exists).
 *   3. `POST /cli/self-test` for Claude Code's shell, and after detection for each other
 *      detected runtime's: init goes on only on `denied`. Any other answer (`allowed`, with or without
 *      `wouldDeny`, or `gated`) stops it, with why. A workspace on the observe-only trial (5.8) still
 *      denies `rm -rf ~` (2.13 locks the floor at enforce); `observeTrial: true` only changes the
 *      summary.
 *   4. `detect()` on every writer.
 *   5. `POST /cli/agents` per detected runtime, with the key generated on this machine.
 *   6. No second factor (`GET /cli/me`): the browser opens on `/t/{slug}/admin/security` to enroll one
 *      (1.6) and init waits until it is enrolled, or the user presses Enter to skip; then self-approval
 *      stays unavailable and the summary says so.
 *   7. Each writer's plan (its diff), applied once confirmed (`--non-interactive`: printed as JSON and
 *      applied). Before the runtimes' files, `~/.swayantra/config.json` in the 1.4 format: the pinned
 *      host, `apiBase`, one agent per runtime (`runtimeAgents`), the own agent's `keyId`, and the
 *      offline bundle's signing key from `GET /t/{slug}/agent/bundle` (`../init/config-file.ts`). Then
 *      the 1.11 skill file is offered, and decoy credentials: only when the signed
 *      `GET /t/{slug}/agent/local-profile` answers `decoysOffered: true` (every current server does; an older server may answer
 *      false or 404), on a terminal, after a question (`--non-interactive` plants none).
 *      The CLI token is refreshed first, so a login minted before 2.12 gains `cli.decoys.register`;
 *      `../decoys.ts` plants them and computes their fingerprints with the profile's key, and
 *      `POST /decoys` registers fingerprints and labels only. A refused registration takes the planted
 *      decoys out again. On a re-run, decoys already planted are registered again only under a new
 *      fingerprint key id (a rotated key).
 *   8. Each configured runtime with a session-start hook is asked to start a new session, and init
 *      polls `GET /cli/me` for a `last_heartbeat_at` later than the config write, for a bounded time
 *      (`--wait <s>`; 300 s on a terminal, 0 with `--non-interactive`; Enter skips). A runtime not
 *      seen is "not yet seen", and `doctor`'s `hooks-live` reports it.
 *   9. The summary (`../init/summary.ts`): per runtime what was written, the T5 sentence, the ways
 *      around it on each detected runtime, the Claude Code fail-open warning before v2.1.295, the
 *      console link and the managed install for stronger guarantees.
 *
 * Other forms:
 *   - `--repo [--dir <repo>]`: step 7 writes the repository's files (the repo mode: the project's
 *     `.claude/settings.json` and `.cursor/hooks.json`) in place of the user's runtime settings; the
 *     other steps are the same. A runtime with no repository install is reported and left alone.
 *     After them, in a GitHub repository, the Copilot cloud pull request (`../writers/copilot-cloud.ts`): the hook file, setup steps and CODEOWNERS lines on a new
 *     branch, its diff shown and confirmed on a terminal, pushed and opened with `gh` when it is signed
 *     in (otherwise the branch stays local and the commands are printed), then the steps no file can
 *     do. `--code-owner <owner,…>` names who must review a change to those files (default: the
 *     signed-in `gh` account). A repository that is not on GitHub, or a machine with no verified
 *     release manifest, is skipped with why; a pull request that could not be made is a failure.
 *   - On a managed machine (`/etc/governagents/config.json` exists): the managed installer
 *     (5.7.2) already registered this OS account's agents through a fleet token and wrote the root-owned
 *     config, so init registers nothing and writes no user config. It does the device login against the
 *     managed file's control plane, checks the workspace is the file's, then binds the signed-in user as
 *     the owner of this account's fleet agents: `POST /cli/machines/{id}/claim`, signed with this account's
 *     fleet agent key (`signFleetClaim`; the key file 5.7.2 writes readable by the account). Then the factor
 *     step and the heartbeat check as on a user install, and the summary (`../init/managed.ts`). `--repo`
 *     and `--token` write nothing on a managed machine.
 *   - `--rotate-key`: a fresh device login, then the rotation of every agent the hook config names
 *     (the old key kept until the user confirms), and the config's `keyId` updated.
 *   - `--token <swye_…|syet_…> --tenant <slug> --runtime <runtime> --url <origin>`: the CI path. It
 *     enrolls a key made here against a console-created agent through `POST /t/{slug}/mcp/enroll`,
 *     with no device login and no CLI token, and writes that runtime's config. With no CLI login there
 *     is no self-test, factor step or heartbeat poll; the summary says so.
 *
 * There is no observe-only flag: choosing the observe-only trial is a console action that needs a
 * second factor (5.8), never a CLI flag, so `--observe` is an unknown word like any other.
 *
 * Run from a governed coding agent's session, `governagents init` is denied by the hook; this command adds no exception for itself.
 *
 * The same nine steps in the same order, on the platform layer (`../windows-host.ts`): the
 * account and its profile from the process token, the CLI login in Windows Credential Manager, the agent key and the
 * hook configuration written with the protected user-and-SYSTEM DACL, and the user hooks of all four runtimes pointing
 * at the real path of `swayantra.exe`. The summary says the user install
 * is T5 on Windows too, lists the Windows ways around it, and points to the Windows managed install. init never
 * asks for elevation. A trusted machine config (an administrator-only `<ProgramData>\GovernAgents\config.json`) is a
 * managed machine: init binds the owner there as 5.7.1 does (the managed file is read as the Windows hook
 * reads it, by the account's SID, and the claim is signed with that account's managed key); an untrusted one is ignored,
 * as the hook ignores it. No decoy is planted on Windows yet
 * (`TODO(2.12 Windows)`).
 *
 *   - `--local`: no account and no workspace (`localInit`, `../hook/local-mode.ts`). Steps 1 to 3, 5, 6 and 8 do not run;
 *     it detects, shows the plan and writes the hook entries and `{ "version": 1, "mode": "local" }`. A machine already
 *     connected to a workspace is left as it is. A later plain `governagents init` connects the machine.
 *
 * Exit 0 when every runtime it configured was written (a skipped factor or a runtime "not yet seen"
 * is a warning in the summary, not a failure), 1 when it stopped or a write failed, `'usage'` for
 * words it does not know. Open source (`packages/cli`): HTTP only, no tenant or database code.
 */
import { existsSync, readFileSync, renameSync, statSync, unlinkSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { HEADER_KEY_ID, isAcceptedEnrollmentToken, parseOfflineBundleKey, signedHeaders, signFleetClaim } from '@governagents/agent-identity';
import { connector } from '@governagents/connectors';
import { discardPendingAgentKey, generatePendingAgentKey, installAgentKey, loadAgentKey, type WindowsKeyFiles } from '../agent/keys';
import { registerAgent, rotateAgentKey } from '../agent/register';
import { CliApiClient, CliApiError, CliLoginRequiredError, fileRefreshLock, type RefreshLock } from '../api/client';
import { readCliMe, type CliMe } from '../api/cli-me';
import { privateFilesCliLimitsFs, realCliLimitsFs, saveCliLimits } from '../cli-limits';
import { migrateStateDir, type StateMigrationOutcome } from '../platform/state-dir';
import { loginFromDeviceTokens, openCredentialStore, userStateDir, type CredentialStore, type OpenCredentialStoreResult, type StoredCliLogin } from '../credentials/store';
import { writeAgentSkills, type AgentRuntime, type SkillWriteResult, type WriteAgentSkillsOptions } from '../docs/agents';
import { gitRoot } from '../doctor/context';
import { currentAccount, loadHookConfig, loadHookConfigWindows, MANAGED_CONFIG_PATH, readAgentKey, type ConfigResult, type KeyResult, type OsAccount } from '../hook/config';
import type { HookFetch } from '../hook/http-client';
import { LOCAL_MODE_LIMITS, localLogPath } from '../hook/local-mode';
import { managedSummaryLines, managedTierSummary, readManagedMachineConfig, readManagedMachineConfigWindows, type ManagedAgentSummary, type ManagedClaimSummary, type ManagedConfigResult } from '../init/managed';
import { windowsManagedPath } from '../platform/windows-managed-table';
import { configuredAgents, pinnedHostOf, readUserConfigFile, renderLocalConfig, renderUserConfig, tildePath, userConfigPath, withOwnKeyId, writeUserConfigFile } from '../init/config-file';
import { openInBrowser, terminalPrompt, type InitPrompt } from '../init/prompt';
import { summaryLines, type InitSummary, type RuntimeSummary } from '../init/summary';
import { activationHandoffUrl } from '../init/activation';
import { defaultClientInfo, deviceBaseUrl, deviceLogin, type DeviceClientInfo, type DeviceLoginOptions, type DeviceLoginResult } from '../login/device';
import { buildInfo } from '../version';
import { decoysNeedRegistration, markDecoysRegistered, plantDecoys, readDecoyManifest, removeDecoys, type DecoyPaths } from '../decoys';
import { decodeFingerprintKey, parseLocalProfile } from '../hook/local-profile';
import { backupsDir as platformBackupsDir, locksDir as platformLocksDir, stateDir as platformStateDir } from '../platform/index';
import { detectScanRuntime } from '../scan/runtimes';
import { installedBinary, isWriterRuntime, machineWriterEnv, WRITER_LABELS, WRITER_RUNTIMES, WriterError, writerFor, type Detection, type RuntimeWriter, type WriterEnv, type WriterMode, type WriterPlan, type WriterRuntime } from '../writers/index';
import { copilotCloudNote, copilotCloudWriter, machineCopilotCloudDeps, type CopilotCloudResult, type CopilotCloudWriter } from '../writers/copilot-cloud';
import { daemonWriter } from '../writers/daemon';
import { installGitCredentialConfig, planGitCredentialConfig } from '../writers/git-credential';
import { unifiedDiff } from '../writers/common';
import { daemonExchange } from '../daemon/client';
import { daemonSocketPath } from '../daemon/paths';
import { daemonApi } from '../daemon/control-plane';
import { syncNativeCredentialConfigs } from '../writers/native-credentials';
import type { PrivateFiles } from '../platform/host';
import type { WindowsPlatform } from '../platform/windows';
import { WINDOWS_WRITER_RUNTIMES } from '../platform/windows-table';
import { windowsHostWriterEnv } from '../windows-host';
import type { WindowsReadIo } from '../writers/fs';
import type { ExecFn, WindowsNpmBinaryInstaller } from '../writers/types';
import type { CredManApi } from '../platform/credman-windows';

export const INIT_USAGE: readonly string[] = [
  'init [--url <origin>] [--non-interactive] [--allow-file-credentials] [--run-info] [--check-claims] [--repo [--dir <repo>] [--code-owner <owner,…>]] [--wait <s>]',
  '                                                  sign in (device login), check the workspace denies rm -rf ~, register this machine\'s agents and write their hooks',
  'init --local [--non-interactive]                  try it with no account: hooks that check calls on this machine only (no workspace, nothing is sent)',
  'init --rotate-key [--url <origin>]                give this machine\'s agents new keys (a fresh device login first; the old keys work until you confirm)',
  'init --token <enrollment token> --tenant <slug> --runtime <runtime> --url <origin> [--run-info] [--check-claims]',
  '                                                  CI: enroll a key for a console-created agent and write that runtime\'s hooks (no device login)',
];

/** How long the factor step waits for an enrollment on a terminal. */
export const FACTOR_WAIT_MS = 10 * 60_000;
/** The heartbeat wait on a terminal when `--wait` is not given. */
export const DEFAULT_HEARTBEAT_WAIT_S = 300;
export const MAX_HEARTBEAT_WAIT_S = 1800;

export interface InitFlags {
  url: string | null;
  nonInteractive: boolean;
  allowFileCredentials: boolean;
  repo: boolean;
  dir: string | null;
  rotateKey: boolean;
  /** Local mode: no account and no workspace (`../hook/local-mode.ts`). Absent: false. */
  local?: boolean;
  token: string | null;
  tenant: string | null;
  runtime: WriterRuntime | null;
  /** Seconds to wait for the heartbeat (step 8); null: the default for the mode. */
  wait: number | null;
  
  codeOwners?: string[] | null;
  /**
   * `--run-info` adds the `--run-env` word to this machine's hook commands, so
   * runs are labelled from the runtime's and CI's own signals (`RUN_ENV_PASS`); `--no-run-info` takes it out again.
   * Null: keep what the hook files already have. Off by default.
   */
  runInfo?: boolean | null;
  /** `--check-claims` also runs `governagents claims` when an agent has finished a message; `--no-check-claims` takes it out. Null: keep what the hook files have. */
  checkClaims?: boolean | null;
}

/** The flags, or null for words `init` does not know (an observe-only or trial flag among them: there is none). */
export function parseInitArgs(args: readonly string[]): InitFlags | null {
  const f: InitFlags = { url: null, nonInteractive: false, allowFileCredentials: false, repo: false, dir: null, rotateKey: false, token: null, tenant: null, runtime: null, wait: null, codeOwners: null };
  const seen = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (seen.has(a)) return null;
    seen.add(a);
    const value = (): string | null => {
      const v = args[i + 1];
      if (v === undefined || v.startsWith('--')) return null;
      i++;
      return v;
    };
    switch (a) {
      case '--non-interactive': f.nonInteractive = true; break;
      case '--allow-file-credentials': f.allowFileCredentials = true; break;
      case '--run-info': if (f.runInfo === false) return null; f.runInfo = true; break;
      case '--no-run-info': if (f.runInfo === true) return null; f.runInfo = false; break;
      case '--check-claims': if (f.checkClaims === false) return null; f.checkClaims = true; break;
      case '--no-check-claims': if (f.checkClaims === true) return null; f.checkClaims = false; break;
      case '--repo': f.repo = true; break;
      case '--rotate-key': f.rotateKey = true; break;
      case '--local': f.local = true; break;
      case '--url': if ((f.url = value()) === null) return null; break;
      case '--dir': if ((f.dir = value()) === null) return null; break;
      case '--token': if ((f.token = value()) === null) return null; break;
      case '--tenant': if ((f.tenant = value()) === null) return null; break;
      case '--runtime': {
        const v = value();
        if (!isWriterRuntime(v)) return null;
        f.runtime = v;
        break;
      }
      case '--wait': {
        const v = value();
        if (v === null || !/^\d{1,4}$/.test(v) || Number(v) > MAX_HEARTBEAT_WAIT_S) return null;
        f.wait = Number(v);
        break;
      }
      case '--code-owner': {
        const owners = (value() ?? '').split(',').map((o) => o.trim()).filter(Boolean);
        if (owners.length === 0) return null;
        f.codeOwners = owners;
        break;
      }
      default:
        return null;
    }
  }
  // Local mode signs in to nothing and waits for nothing, so none of the workspace words go with it.
  if (f.local && args.some((a) => a !== '--local' && a !== '--non-interactive')) return null;
  if (f.dir !== null && !f.repo) return null;
  if (f.codeOwners && !f.repo) return null;
  if (f.token !== null) {
    if (f.tenant === null || f.runtime === null || f.repo || f.rotateKey) return null;
  } else if (f.tenant !== null || f.runtime !== null) return null;
  if (f.rotateKey && f.repo) return null;
  return f;
}

export interface InitDeps {
  /** stdout: the device code, the plans, the summary; with `--non-interactive`, one JSON object per line. */
  out: (line: string) => void;
  /** stderr: progress and questions. */
  err: (line: string) => void;
  prompt: InitPrompt;
  openUrl: (url: string) => boolean;
  openStore: (opts: { allowFileCredentials: boolean }) => Promise<OpenCredentialStoreResult>;
  deviceLogin: (opts: DeviceLoginOptions) => Promise<DeviceLoginResult>;
  fetch: typeof fetch;
  brokerFetch?: HookFetch;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** The home the hook reads `~/.swayantra` from (the account database's, as the hook reads it). */
  home: string;
  /** The OS account the hook runs as; null when it cannot be told. */
  account: () => OsAccount | null;
  uid: number | undefined;
  cwd: string;
  writerEnv: (mode: WriterMode, projectDir?: string) => WriterEnv;
  writer: (runtime: WriterRuntime, env: WriterEnv) => RuntimeWriter;
  installDaemon: (env: WriterEnv, binary: string) => Promise<void>;
  /** The runtimes to detect (default `WRITER_RUNTIMES`). */
  runtimes: readonly WriterRuntime[];
  device: DeviceClientInfo;
  lock: RefreshLock;
  /** Whether `/etc/governagents/config.json` (a managed install) exists. */
  managedConfigExists: () => boolean;
  /** The managed file for this account, with the hook's checks (`../init/managed.ts`). */
  readManagedConfig: (account: OsAccount) => ManagedConfigResult;
  writeSkills: (opts: WriteAgentSkillsOptions) => SkillWriteResult[];
  /** Between two `GET /cli/me` polls (steps 6 and 8). */
  pollMs: number;
  /** The Copilot cloud pull request writer `--repo` runs after the project writers. */
  copilotCloud: CopilotCloudWriter;
  /** On Windows, the file primitives for the keys and the hook configuration (`windowsInitDeps`). */
  windows?: WindowsInitFiles;
  /**
   * The state folder's move from `~/.swayantra` to `~/.governagents` (`migrateStateDir`, `../platform/state-dir.ts`),
   * run once at the start; its warnings are printed and never stop init. Test seam.
   */
  migrateState: (home: string) => StateMigrationOutcome;
}

/** What init writes with on Windows. */
export interface WindowsInitFiles {
  /** The agent keys and the machine id (`../agent/keys.ts`): the protected user-and-SYSTEM DACL. */
  keyFiles: WindowsKeyFiles;
  /** `<profile>\.swayantra\config.json`. */
  configFiles: PrivateFiles;
  /** `<ProgramData>\GovernAgents\config.json` (`FOLDERID_ProgramData`), for messages. */
  managedConfigPath: string;
  readFile(file: string): string;
  /** The hook configuration as the Windows hook reads it (`loadHookConfigWindows`), for the broker's client-config read. */
  loadConfig?: () => ConfigResult;
  /** An agent key, read with this machine's file reads (the broker's signed client-config read). */
  readKey?: (keyPath: string) => KeyResult;
  /**
   * Whether Codex has a machine-wide location on Windows (`capabilities.json`
   * `windowsManaged`). Without one, the managed install writes nothing for Codex, and init writes the Codex user
   * hooks for this account on a managed machine.
   */
  codexMachineWide?: () => boolean;
}

/** What a Windows user install's summary says about the lease daemon. */
export const WINDOWS_DAEMON_NOTE = 'governagentsd (the credential lease daemon) starts on demand on a Windows user install: the first credential helper call starts it, and nothing runs it at sign-in (no Run entry). A hook call that finds it not running starts it and loses the session record of that call, so until a later hook call in the session records it, a helper there with no lease nonce is refused. A managed install runs it as a per-user Windows service.';

/** A stop before the end: which step, why, and whether the runtimes' files are untouched. */
class InitStop extends Error {
  constructor(readonly step: string, message: string, readonly wroteNothing: boolean) {
    super(message);
  }
}

interface Run {
  d: InitDeps;
  f: InitFlags;
  interactive: boolean;
  /** `--non-interactive`: one JSON object per line on stdout. */
  emit(event: Record<string, unknown>): void;
  /** On a terminal: a line of the run on stdout. */
  say(line: string): void;
  /** On a terminal: progress on stderr. */
  info(line: string): void;
}

const host = (origin: string) => new URL(origin).host.toLowerCase();
const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

/** A refusal's `detail`, `title` or `error`, for the user. */
function problemText(err: unknown): string {
  if (err instanceof CliApiError && err.body && typeof err.body === 'object') {
    const b = err.body as Record<string, unknown>;
    const text = [b.detail, b.title, b.error].find((v): v is string => typeof v === 'string' && v.length > 0);
    if (text) return `${text} (HTTP ${err.status})`;
  }
  return err instanceof Error ? err.message : String(err);
}

function apiClient(run: Run, store: CredentialStore, apiBase: string): CliApiClient {
  return new CliApiClient({ store, pinnedHost: host(apiBase), fetchImpl: run.d.fetch, now: run.d.now, lock: run.d.lock });
}

/** Poll `check` every `pollMs` until it is true, Enter is pressed (on a terminal), or `maxMs` passes. */
async function pollUntil(run: Run, check: () => Promise<boolean>, maxMs: number): Promise<'done' | 'skipped' | 'timeout'> {
  const { d } = run;
  const start = d.now();
  const ac = new AbortController();
  let skipped = false;
  const enter = run.interactive ? d.prompt.enter(ac.signal).then((r) => { if (r !== 'aborted') skipped = true; }) : null;
  try {
    for (;;) {
      let done = false;
      try {
        done = await check();
      } catch (e) {
        if (e instanceof CliLoginRequiredError) throw e;
        done = false; // a failed poll is not an answer; try again
      }
      if (done) return 'done';
      if (skipped) return 'skipped';
      if (d.now() - start >= maxMs) return 'timeout';
      await Promise.race([d.sleep(d.pollMs), enter ?? new Promise<void>(() => {})]);
      if (skipped) return 'skipped';
    }
  } finally {
    ac.abort();
  }
}

// ---------------------------------------------------------------------------
// Steps 1 and 2: the login and the workspace
// ---------------------------------------------------------------------------

async function openStore(run: Run, notes: string[]): Promise<CredentialStore> {
  const r = await run.d.openStore({ allowFileCredentials: run.f.allowFileCredentials });
  if (!r.ok) throw new InitStop('login', r.message, true);
  if (r.warning) { notes.push(r.warning); run.info(r.warning); }
  return r.store;
}

/** A login held in memory only: for revoking the login this machine held before. */
function memoryStore(login: StoredCliLogin): CredentialStore {
  let held: StoredCliLogin | null = login;
  return { backend: 'file', isolation: 'none', read: async () => held, write: async (l) => { held = l; }, delete: async () => { const had = held !== null; held = null; return had; } };
}

async function signIn(run: Run, store: CredentialStore, baseUrl: string, previous: StoredCliLogin | null, notes: string[]): Promise<StoredCliLogin> {
  const { d } = run;
  if (!deviceBaseUrl(baseUrl)) throw new InitStop('login', `refusing ${baseUrl}: the Govern Agents address must be https (plain http only to localhost)`, true);
  const r = await d.deviceLogin({ baseUrl, interactive: run.interactive, client: d.device, fetchImpl: d.fetch, sleep: d.sleep, now: d.now, write: d.out, status: d.err });
  if (!r.ok) throw new InitStop('login', `the device login did not complete: ${r.message}`, true);
  const login = loginFromDeviceTokens(r.tokens, d.now());
  try {
    await store.write(login);
  } catch (e) {
    throw new InitStop('login', `the login could not be stored in ${store.backend}: ${(e as Error).message}`, true);
  }
  if (previous && previous.refreshToken !== login.refreshToken && deviceBaseUrl(previous.apiBase)) {
    try {
      await new CliApiClient({ store: memoryStore(previous), pinnedHost: host(previous.apiBase), fetchImpl: d.fetch, now: d.now }).revokeSession();
    } catch (e) {
      const note = `The CLI login this machine held before could not be revoked (${(e as Error).message}); revoke it in the console: Settings, Security, under Command line sign ins.`;
      notes.push(note);
      run.info(note);
    }
  }
  return login;
}

async function confirmWorkspace(run: Run, client: CliApiClient, store: CredentialStore, me: CliMe): Promise<void> {
  const workspace = me.tenant.name ? `${me.tenant.name} (${me.tenant.slug})` : me.tenant.slug;
  if (!run.interactive) {
    run.emit({ event: 'workspace', user: { email: me.user.email }, tenant: me.tenant, apiBase: me.apiBase, mfaEnrolled: me.mfaEnrolled });
    return;
  }
  run.say(`Signed in as ${me.user.email} in ${workspace}.`);
  if (await run.d.prompt.confirm('Set up this machine in this workspace?', true)) return;
  await client.revokeSession().catch(() => ({ revoked: false }));
  await store.delete().catch(() => false);
  throw new InitStop('workspace', 'Signed out again; nothing was written. Run governagents init and approve the code in the workspace you want (whoever approves it picks the workspace and the account).', true);
}

async function checkRepin(run: Run, existing: Record<string, unknown> | null, apiBase: string): Promise<void> {
  const old = pinnedHostOf(existing);
  const now = host(apiBase);
  if (!old || old === now) return;
  const why = `This machine's hook is pinned to ${old}, and this login is for ${now}.`;
  if (!run.interactive) throw new InitStop('workspace', `${why} Run governagents init on a terminal to move it, or governagents uninstall first; nothing was written.`, true);
  if (!(await run.d.prompt.confirm(`${why} Pin it to ${now} instead?`, false))) throw new InitStop('workspace', `${why} Left as it is; nothing was written.`, true);
}

// ---------------------------------------------------------------------------
// Step 3: the self-test
// ---------------------------------------------------------------------------

interface SelfTestAnswer {
  runtime: WriterRuntime;
  outcome: string;
  mode: string | null;
  wouldDeny: boolean | null;
  reason: string | null;
  policies: string[];
  decisionId: string | null;
  observeTrial: boolean;
}

async function selfTest(run: Run, client: CliApiClient, runtime: WriterRuntime): Promise<SelfTestAnswer> {
  let body: Record<string, unknown>;
  try {
    body = await client.request('POST', '/cli/self-test', { runtime });
  } catch (e) {
    if (e instanceof CliLoginRequiredError) throw e;
    throw new InitStop('self-test', `the self-test could not run: ${problemText(e)}; nothing was written`, true);
  }
  const str = (v: unknown) => (typeof v === 'string' ? v : null);
  const answer: SelfTestAnswer = {
    runtime,
    outcome: str(body.outcome) ?? 'unknown',
    mode: str(body.mode),
    wouldDeny: typeof body.wouldDeny === 'boolean' ? body.wouldDeny : null,
    reason: str(body.reason),
    policies: Array.isArray(body.policies) ? body.policies.filter((p): p is string => typeof p === 'string') : [],
    decisionId: str(body.decisionId),
    // 5.8 adds observeTrial to the answer; until then it is absent, which is false.
    observeTrial: body.observeTrial === true,
  };
  if (run.interactive) run.info(`Self-test (${WRITER_LABELS[runtime]}): rm -rf ~ was ${answer.outcome}${answer.reason ? ` (${answer.reason})` : ''}.`);
  else run.emit({ event: 'self-test', ...answer, passed: answer.outcome === 'denied' });
  return answer;
}

/** Only `denied` passes; anything else stops init before it writes anything, saying why. */
function requireDenied(t: SelfTestAnswer): void {
  if (t.outcome === 'denied') return;
  const label = WRITER_LABELS[t.runtime];
  const why = t.outcome === 'allowed' && t.wouldDeny
    ? `allowed: the policy that would deny it is in ${t.mode ?? 'a non-enforcing'} mode, so it only records`
    : t.outcome === 'gated' ? 'gated for an approval, not denied'
    : t.outcome;
  const policies = t.policies.length ? `; policies: ${t.policies.join(', ')}` : '';
  throw new InitStop('self-test', `The self-test was not denied: \`rm -rf ~\` as a ${label} shell call was ${why}${t.reason ? ` (reason ${t.reason})` : ''}${policies}. Nothing was written: init sets up a machine only in a workspace that denies it. Ask a workspace admin to check the bindings (console: Rules, Rules), then run governagents init again.`, true);
}

async function offerPacks(run: Run, client: CliApiClient, notes: string[]): Promise<boolean> {
  const bind = run.interactive ? await run.d.prompt.confirm('This workspace has no policy bindings, so every coding-agent call would be denied (no-policy). Bind the default coding-agent packs now (additive; nothing else changes)?', true) : true;
  if (!bind) return false;
  try {
    const r = await client.request<{ bound?: boolean; packs?: unknown[] }>('POST', '/cli/packs/bind', {});
    if (run.interactive) run.info(r.bound ? 'Bound the default coding-agent packs.' : 'The packs were already bound.');
    else run.emit({ event: 'packs-bound', bound: r.bound === true, packs: r.packs ?? [] });
    return true;
  } catch (e) {
    if (e instanceof CliLoginRequiredError) throw e;
    const note = `The packs were not bound: ${problemText(e)}.`;
    notes.push(note);
    run.info(note);
    return false;
  }
}

// ---------------------------------------------------------------------------
// Step 7 helpers: the offline bundle's signing key
// ---------------------------------------------------------------------------

/**
 * The offline bundle's signing key, from `GET /t/{slug}/agent/bundle` signed as `agent`, over
 * TLS from the pinned host. Null when the server signs no bundle (503) or the request failed: the hook
 * then keeps no bundle, and offline calls are denied.
 */
async function bundleSigningKey(run: Run, apiBase: string, slug: string, agent: { agentId: string; keyId: string | null }, notes: string[]): Promise<string[] | null> {
  const key = loadAgentKey(userStateDir(run.d.home), agent.agentId, { uid: run.d.uid, ...keyOpts(run) });
  if (!key.ok) return null;
  const apiPath = `/t/${encodeURIComponent(slug)}/agent/bundle`;
  try {
    const res = await run.d.fetch(`${new URL(apiBase).origin}${apiPath}`, {
      method: 'GET',
      headers: { accept: 'application/json', ...signedHeaders({ agentId: agent.agentId, method: 'GET', path: apiPath, body: null, privateKeyPem: key.privateKeyPem }), ...(agent.keyId ? { [HEADER_KEY_ID]: agent.keyId } : {}) },
      signal: AbortSignal.timeout(15_000),
    });
    const body = (await res.json().catch(() => null)) as { signingKey?: { entry?: unknown }; error?: unknown } | null;
    if (res.status === 503) {
      notes.push('This control plane signs no offline bundle, so the hook keeps none: with the control plane unreachable, every call is denied.');
      return null;
    }
    const entry = body?.signingKey?.entry;
    if (res.ok && typeof entry === 'string' && parseOfflineBundleKey(entry)) return [entry];
    notes.push(`The offline bundle's signing key could not be read (HTTP ${res.status}); offline mode has no bundle until governagents init runs again.`);
    return null;
  } catch (e) {
    notes.push(`The offline bundle's signing key could not be read (${(e as Error).message}); offline mode has no bundle until governagents init runs again.`);
    return null;
  }
}

/** Whether the runtime's hook entries in a mode include a session-start event (the heartbeat). */
function hasSessionStart(runtime: WriterRuntime, mode: WriterMode): boolean {
  const spec = connector(runtime)?.hookInstall?.[mode];
  return Boolean(spec?.events.some((e) => e.event.toLowerCase() === 'sessionstart'));
}

const SKILL_RUNTIME: Readonly<Record<WriterRuntime, AgentRuntime>> = Object.freeze({ 'claude-code': 'claude-code', cursor: 'cursor', codex: 'codex', 'copilot-cli': 'copilot' });

// ---------------------------------------------------------------------------
// Shared: plans, the config file, apply
// ---------------------------------------------------------------------------

interface Registered {
  runtime: WriterRuntime;
  agentId: string;
  slug: string | null;
  keyId: string | null;
  keyPath: string;
}

interface Planned {
  runtime: WriterRuntime;
  writer: RuntimeWriter;
  plan: WriterPlan;
}

function emptySummary(runtime: WriterRuntime, det: Detection | undefined, status: RuntimeSummary['status'], detail?: string): RuntimeSummary {
  return { runtime, detected: det?.installed ?? false, version: det?.version ?? null, failClosedSupported: det?.failClosedSupported ?? null, status, written: [], unchanged: [], userSteps: [], heartbeat: null, ...(detail ? { detail } : {}) };
}

async function planAll(run: Run, env: WriterEnv, registered: readonly Registered[], summaries: Map<WriterRuntime, RuntimeSummary>): Promise<Planned[]> {
  const out: Planned[] = [];
  for (const r of registered) {
    const s = summaries.get(r.runtime)!;
    try {
      const writer = run.d.writer(r.runtime, env);
      out.push({ runtime: r.runtime, writer, plan: await writer.plan() });
    } catch (e) {
      if (e instanceof WriterError && e.code === 'unsupported') {
        s.status = 'skipped';
        s.detail = env.mode === 'repo' ? `no repository install for ${WRITER_LABELS[r.runtime]} (its user install, if any, is unchanged)` : e.message;
      } else {
        s.status = 'failed';
        s.detail = e instanceof Error ? e.message : String(e);
      }
    }
  }
  return out;
}

async function showPlans(run: Run, planned: readonly Planned[], configFile: string, apiBase: string, slug: string): Promise<void> {
  const first = planned[0];
  // The broker's helpers (7.2.x, 7.3.x). On Windows too, through the Windows writer layer; the helpers reach
  // `governagentsd` over its pipe, started on demand there.
  if (first?.plan.mode === 'user') {
    const p = planGitCredentialConfig(run.d.writerEnv('user'), first.plan.binary);
    const diff = unifiedDiff(p.file, p.before ?? '', p.after);
    if (run.interactive) run.say(diff || `${p.file}: GitHub helper already configured`);
    else run.emit({ event: 'plan', file: p.file, diff, what: 'GitHub helper reset, lease helper and useHttpPath' });
  }
  if (!run.interactive) {
    for (const p of planned) {
      run.emit({ event: 'plan', runtime: p.runtime, mode: p.plan.mode, binary: p.plan.binary, changed: p.plan.changed, files: p.plan.files.map((x) => ({ path: x.path, changed: x.changed, diff: x.diff })), notes: p.plan.notes, userSteps: p.plan.userSteps ?? [] });
    }
    run.emit({ event: 'plan', file: configFile, what: 'the hook configuration', url: apiBase, tenant: slug });
    return;
  }
  for (const p of planned) {
    run.say(`${WRITER_LABELS[p.runtime]} (${p.plan.mode === 'repo' ? 'repository files' : 'your settings'}), hooks run ${p.plan.binary}:`);
    for (const x of p.plan.files) run.say(x.changed ? x.diff.trimEnd() : `  ${x.path}: already as it should be`);
    for (const n of p.plan.notes) run.say(`  note: ${n}`);
  }
  run.say(`And ${configFile}: the hook's configuration (${apiBase}, workspace ${slug}, one agent per runtime).`);
  if (!(await run.d.prompt.confirm('Write these changes?', true))) throw new InitStop('write', 'Nothing was written. This machine\'s agents stay registered; run governagents init again to write the configs.', true);
}

async function applyAll(run: Run, planned: readonly Planned[], summaries: Map<WriterRuntime, RuntimeSummary>): Promise<void> {
  if (planned[0]?.plan.mode === 'user') {
    try { await installGitCredentialConfig(run.d.writerEnv('user'), planned[0].plan.binary); }
    catch (e) { throw new InitStop('write', `GitHub helper was not installed: ${e instanceof Error ? e.message : 'unknown error'}`, false); }
  }
  for (const p of planned) {
    const s = summaries.get(p.runtime)!;
    try {
      const r = await p.writer.apply(p.plan);
      s.status = 'configured';
      s.written = r.written;
      s.unchanged = r.unchanged;
      // Codex's trust step is a printed user step, not a failed install.
      s.userSteps = p.plan.userSteps ?? [];
      if (!run.interactive) run.emit({ event: 'apply', runtime: p.runtime, written: r.written, unchanged: r.unchanged, backups: r.backups });
    } catch (e) {
      s.status = 'failed';
      s.detail = `not written: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  const first = planned[0];
  // 7.3.2's native provider configuration. On Windows too, with the account's configuration read as the
  // Windows hook reads it (`loadHookConfigWindows`); its side-door restrictions are not written there (see the writer).
  if (first?.plan.mode === 'user') {
    const account = run.d.account();
    if (!account) throw new InitStop('write', 'cannot read the OS account for native provider configuration', false);
    const windowsConfig = run.d.windows?.loadConfig;
    try {
      await syncNativeCredentialConfigs(run.d.writerEnv('user'), first.plan.binary, planned.map((p) => p.runtime),
        daemonApi({ loadConfig: windowsConfig ?? (() => loadHookConfig(account)), fetch: run.d.brokerFetch, ...(run.d.windows?.readKey ? { readKey: run.d.windows.readKey } : {}) }));
    } catch (e) { throw new InitStop('write', `hooks were written, but native provider configuration failed: ${e instanceof Error ? e.message : 'unknown error'}`, false); }
  }
}

/** The key-file options of this run (the Windows primitives on Windows). */
const keyOpts = (run: Run): { windows?: WindowsKeyFiles } => (run.d.windows ? { windows: run.d.windows.keyFiles } : {});
/** The hook configuration as this OS's hook reads it. */
const readConfig = (run: Run, file: string) => readUserConfigFile(file, run.d.windows ? (f) => run.d.windows!.readFile(f) : undefined);

function writeConfig(run: Run, file: string, doc: Record<string, unknown>, account: OsAccount): void {
  try {
    writeUserConfigFile(file, doc, account, run.d.windows?.configFiles);
  } catch (e) {
    throw new InitStop('write', `${file} was not written: ${(e as Error).message}. The runtimes' files were not touched.`, true);
  }
  if (!run.interactive) run.emit({ event: 'config', path: file, written: true });
}

function finish(run: Run, summary: InitSummary): number {
  const lines = summaryLines(summary);
  if (run.interactive) {
    run.say('');
    for (const l of lines) run.say(l);
  } else {
    run.emit({ event: 'summary', ok: summary.ok, summary, text: lines });
  }
  return summary.ok ? 0 : 1;
}

function resolveProjectDir(run: Run): string {
  const { d, f } = run;
  const dir = f.dir !== null ? path.resolve(d.cwd, f.dir) : gitRoot(d.cwd) ?? path.resolve(d.cwd);
  if (!existsSync(dir)) throw new InitStop('preflight', `${dir} does not exist`, true);
  if (path.resolve(dir) === path.resolve(d.home)) throw new InitStop('preflight', '--repo needs a repository: run it inside one, or pass --dir <repo> (the home directory holds the user install; run governagents init without --repo for that)', true);
  return dir;
}

function preflight(run: Run, env: WriterEnv): OsAccount {
  const { d } = run;
  if (d.managedConfigExists()) {
    // Plain `governagents init` binds the owner on a managed machine (managedInit); --repo and --token write nothing here.
    throw new InitStop('preflight', `This machine has a managed install (${d.windows?.managedConfigPath ?? MANAGED_CONFIG_PATH}), configured by your device management; the hook reads it, not a user or repository install, so init writes nothing here. Run governagents init with no flags to bind yourself as the owner of your account's managed agents.`, true);
  }
  if (!env.binary && !installedBinary()) throw new InitStop('preflight', 'run init from the installed governagents binary (~/.governagents/bin/governagents, Homebrew or npx governagents init): a run from source cannot name the binary the hooks start', true);
  const account = d.account();
  if (!account) throw new InitStop('preflight', 'cannot tell which OS account the hook runs as on this machine', true);
  return account;
}

// ---------------------------------------------------------------------------
// The full run
// ---------------------------------------------------------------------------

/** Step 6: a second factor, for self-approval (1.6). On a terminal, the browser opens on the enrollment page and init waits. */
async function factorStep(run: Run, client: CliApiClient, apiBase: string, slug: string): Promise<{ factor: 'enrolled' | 'enrolled-now' | 'skipped'; factorUrl: string }> {
  const factorUrl = `${new URL(apiBase).origin}/t/${slug}/admin/security`;
  let factor: 'enrolled' | 'enrolled-now' | 'skipped' = (await readCliMe(client)).mfaEnrolled ? 'enrolled' : 'skipped';
  if (factor === 'skipped') {
    if (run.interactive) {
      run.say(`Approving your own agents' requests needs a second factor. Enroll one at ${factorUrl}`);
      if (run.d.openUrl(factorUrl)) run.info('(opened in your browser)');
      run.info('Waiting for the factor; press Enter to skip.');
      const r = await pollUntil(run, async () => (await readCliMe(client)).mfaEnrolled, FACTOR_WAIT_MS);
      factor = r === 'done' ? 'enrolled-now' : 'skipped';
    } else {
      run.emit({ event: 'factor', enrolled: false, skipped: true, url: factorUrl });
    }
  }
  return { factor, factorUrl };
}

async function fullInit(run: Run): Promise<number> {
  const { d, f } = run;
  // A managed machine binds its owner instead (its agents and config come from the managed installer).
  // On Windows the same, on an administrator-only `<ProgramData>\GovernAgents\config.json` (the rule).
  if (!f.repo && d.managedConfigExists()) return managedInit(run);
  const mode: WriterMode = f.repo ? 'repo' : 'user';
  const projectDir = mode === 'repo' ? resolveProjectDir(run) : undefined;
  const env = d.writerEnv(mode, projectDir);
  const account = preflight(run, env);
  const notes: string[] = [];
  const configFile = userConfigPath(d.home);
  const existingFile = readConfig(run, configFile);
  const existing = existingFile.state === 'ok' ? existingFile.doc : null;
  if (existingFile.state === 'error') notes.push(`${existingFile.reason}; init replaced it.`);

  // 1. Device login.
  const store = await openStore(run, notes);
  const previous = await store.read().catch(() => null);
  const baseUrl = f.url ?? (typeof existing?.url === 'string' ? existing.url : null) ?? previous?.apiBase ?? null;
  if (!baseUrl) throw new InitStop('login', 'which Govern Agents control plane? Pass --url https://<your Govern Agents address> (the address of its console); nothing was written', true);
  const login = await signIn(run, store, baseUrl, previous, notes);
  const client = apiClient(run, store, login.apiBase);

  // 2. The workspace (picked or created on the /device page).
  const me = await readCliMe(client);
  // Keep the CLI helpers' body and reply sizes (`governagents http`, `llm`, `rules sync` and `copy` read the
  // file). On Windows through the protected files init writes its configuration with. Never throws; a failed write
  // leaves the helpers on today's values.
  saveCliLimits(userStateDir(d.home), me.cliLimits, d.windows ? privateFilesCliLimitsFs(d.windows.configFiles) : realCliLimitsFs);
  await confirmWorkspace(run, client, store, me);
  await checkRepin(run, existing, login.apiBase);
  const slug = me.tenant.slug;
  const consoleUrl = `${new URL(login.apiBase).origin}/t/${slug}/admin`;
  const sameWorkspace = pinnedHostOf(existing) === host(login.apiBase) && existing?.tenant === slug;

  // 3. The self-test, before anything is detected, registered or written.
  let st = await selfTest(run, client, 'claude-code');
  if (st.outcome === 'denied' && st.reason === 'no-policy' && (await offerPacks(run, client, notes))) st = await selfTest(run, client, 'claude-code');
  requireDenied(st);
  let observeTrial = st.observeTrial;

  // 4. Detect.
  const detectEnv = d.writerEnv('user');
  const detections = new Map<WriterRuntime, Detection>();
  for (const runtime of d.runtimes) {
    try {
      detections.set(runtime, await d.writer(runtime, detectEnv).detect());
    } catch (e) {
      if (!(e instanceof WriterError && e.code === 'unsupported')) throw e;
    }
  }
  const detected = d.runtimes.filter((r) => detections.get(r)?.installed);
  if (!run.interactive) run.emit({ event: 'detect', runtimes: d.runtimes.map((r) => { const x = detections.get(r); return { runtime: r, installed: x?.installed ?? false, version: x?.version ?? null, failClosedSupported: x?.failClosedSupported ?? null, warnings: x?.warnings ?? [] }; }) });
  else run.info(detected.length ? `Found ${detected.map((r) => `${WRITER_LABELS[r]}${detections.get(r)!.version ? ` ${detections.get(r)!.version}` : ''}`).join(', ')}.` : 'Found no coding agent Govern Agents governs.');
  if (detected.length === 0) throw new InitStop('detect', `no coding agent Govern Agents governs was found on this machine (${d.runtimes.map((r) => WRITER_LABELS[r]).join(', ')}). Install one, then run governagents init again; nothing was written`, true);
  // The self-test for each other detected runtime's shell, still before anything is registered.
  for (const runtime of detected) {
    if (runtime === 'claude-code') continue;
    const t = await selfTest(run, client, runtime);
    requireDenied(t);
    observeTrial ||= t.observeTrial;
  }

  const summaries = new Map<WriterRuntime, RuntimeSummary>(d.runtimes.map((r) => [r, emptySummary(r, detections.get(r), detections.get(r)?.installed ? 'skipped' : 'not-detected')]));

  // 5. Register one agent per detected runtime, keys made here.
  const stateDir = userStateDir(d.home);
  const known = sameWorkspace ? configuredAgents(existing).runtimes : {};
  const registered: Registered[] = [];
  for (const runtime of detected) {
    const s = summaries.get(runtime)!;
    try {
      const r = await registerAgent({ client, stateDir, uid: d.uid, ...keyOpts(run), device: { hostname: d.device.hostname, os: d.device.os, arch: d.device.arch } }, runtime, { knownAgentId: known[runtime]?.agentId ?? null });
      if (r.status === 'rotation-required') {
        s.detail = `this machine's ${WRITER_LABELS[runtime]} agent already holds another key (the key file here is missing or different); run governagents init --rotate-key`;
        continue;
      }
      registered.push({ runtime, agentId: r.agentId, slug: r.slug, keyId: r.keyId, keyPath: r.keyPath });
      s.agent = { id: r.agentId, slug: r.slug };
      if (!run.interactive) run.emit({ event: 'register', runtime, agentId: r.agentId, slug: r.slug, created: r.created, seat: r.seat });
      else run.info(`${WRITER_LABELS[runtime]}: agent ${r.slug} ${r.created ? 'registered' : 'already registered'}.`);
    } catch (e) {
      if (e instanceof CliLoginRequiredError) throw e;
      s.detail = `not registered: ${problemText(e)}`;
    }
  }
  if (registered.length === 0) {
    throw new InitStop('register', `no agent could be registered (${detected.map((r) => `${WRITER_LABELS[r]}: ${summaries.get(r)!.detail ?? 'refused'}`).join('; ')}); nothing was written`, true);
  }

  // 6. A second factor, for self-approval (1.6).
  const { factor, factorUrl } = await factorStep(run, client, login.apiBase, slug);

  // 7. Write: show each plan, then the config file, then the runtimes' files.
  const planned = await planAll(run, env, registered, summaries);
  if (planned.length === 0) throw new InitStop('write', `nothing to write (${registered.map((r) => `${WRITER_LABELS[r.runtime]}: ${summaries.get(r.runtime)!.detail}`).join('; ')}); the runtimes' files were not touched`, true);
  await showPlans(run, planned, configFile, login.apiBase, slug);
  const toWrite = registered.filter((r) => planned.some((p) => p.runtime === r.runtime));
  // Sign the bundle request as a runtime whose liveness is its heartbeat, so it does not look like that runtime's first hook call.
  const signer = toWrite.find((r) => hasSessionStart(r.runtime, mode)) ?? toWrite[0]!;
  const bundleKeys = await bundleSigningKey(run, login.apiBase, slug, signer, notes);
  const doc = renderUserConfig({ url: login.apiBase, tenant: slug, agents: toWrite.map((r, i) => ({ runtime: r.runtime, agent: { agentId: r.agentId, keyPath: tildePath(r.keyPath, d.home), ...(i === 0 && r.keyId ? { keyId: r.keyId } : {}) } })), bundlePublicKeys: bundleKeys }, existing);
  writeConfig(run, configFile, doc, account);
  await applyAll(run, planned, summaries);
  // On a Windows user install `governagentsd` is started on demand by the first helper call (no sign-in start,
  // no Run entry), so init installs nothing for it there. macOS and Linux install the user unit.
  if (mode === 'user' && !d.windows) {
    try { await d.installDaemon(env, planned[0]!.plan.binary); }
    catch (e) { throw new InitStop('daemon', `runtime hooks were written, but the daemon could not start: ${e instanceof Error ? e.message : 'unknown error'}`, false); }
  }
  if (mode === 'user' && d.windows) notes.push(WINDOWS_DAEMON_NOTE);
  await offerSkill(run, mode, projectDir, planned.map((p) => p.runtime), notes);
  // The decoy offer, after the skill file (user installs only: the decoys go in this account's home).
  // No decoy on Windows yet (TODO(2.12 Windows): `../decoys.ts` writes with the POSIX primitives).
  if (mode === 'user' && !d.windows) await offerDecoys(run, client, login.apiBase, slug, signer, notes);
  let cloudOk = true;
  if (mode === 'repo') {
    notes.push('The repository files changed in your working tree: review and commit them for the team. Each teammate runs governagents init to sign in and register their own agents.');
    // The Copilot cloud pull request, after the project writers.
    cloudOk = await copilotCloudPullRequest(run, projectDir!, slug, login.apiBase, notes);
  }
  if (new URL(login.apiBase).protocol === 'http:') notes.push(`${login.apiBase} is plain http: a release build of the hook refuses it (https only), so every call is denied. Use the https address.`);

  // 8. Is the hook live? The SessionStart heartbeat, after the config write.
  await waitForHeartbeats(run, client, mode, planned.map((p) => p.runtime), registered, summaries);

  // 9. The summary.
  const runtimes = d.runtimes.map((r) => summaries.get(r)!);
  const activationInstalls = doc.activationInstalls as Record<string, string>;
  for (const agent of toWrite) {
    const url = activationHandoffUrl(login.apiBase, slug, agent.runtime, agent.agentId, activationInstalls[agent.runtime]!);
    notes.push(`Finish the five-step activation for ${WRITER_LABELS[agent.runtime]}: ${url}. Select the real runtime session in the browser; installation and heartbeats alone do not verify enforcement.`);
    if (!run.interactive) run.emit({ event: 'activation-handoff', runtime: agent.runtime, agentId: agent.agentId,
      installId: activationInstalls[agent.runtime], url, verified: false });
  }
  return finish(run, {
    ok: runtimes.every((r) => r.status !== 'failed') && cloudOk,
    ...(d.windows ? { os: 'win32' as const } : {}),
    mode,
    tenant: me.tenant,
    user: { email: me.user.email },
    consoleUrl,
    configPath: configFile,
    observeTrial,
    factor,
    factorUrl,
    selfTest: { outcome: st.outcome, reason: st.reason },
    runtimes,
    notes,
  });
}

// ---------------------------------------------------------------------------
// Step 7, --repo: the Copilot cloud pull request
// ---------------------------------------------------------------------------

/**
 * After the project writers: the Copilot cloud pull request (`../writers/copilot-cloud.ts`). Its diff
 * is shown and confirmed on a terminal (`--non-interactive`: printed as JSON and made), then the
 * guidance (`copilotRepoGuidance`) is printed whether or not gh opened the pull request. False when it
 * failed; a skip (not GitHub, no verified release, no code owner, declined) is a note, not a failure.
 */
async function copilotCloudPullRequest(run: Run, projectDir: string, slug: string, apiBase: string, notes: string[]): Promise<boolean> {
  // The project files are already written: an unexpected error here is this step's failure, not a crash of init.
  const guard = <T>(fn: () => T): T | CopilotCloudResult => { try { return fn(); } catch (e) { return { state: 'failed', step: 'unexpected', detail: e instanceof Error ? e.message : String(e) }; } };
  const w: CopilotCloudWriter = { plan: (i) => guard(() => run.d.copilotCloud.plan(i)) as ReturnType<CopilotCloudWriter['plan']>, apply: (p) => guard(() => run.d.copilotCloud.apply(p)) };
  const planned = w.plan({ projectDir, tenantSlug: slug, apiBase, owners: run.f.codeOwners ?? null });
  let result: CopilotCloudResult;
  let repo: string | null = null;
  if ('state' in planned) {
    result = planned;
  } else {
    repo = `${planned.repo.host}/${planned.repo.owner}/${planned.repo.name}`;
    if (!run.interactive) {
      run.emit({ event: 'plan', what: 'copilot-cloud', repo, base: planned.defaultBranch, branch: planned.branch, changed: planned.changed, gh: planned.gh, owners: planned.owners, files: planned.files.map((x) => ({ path: x.path, changed: x.changed, diff: x.diff })), notes: planned.notes });
      result = w.apply(planned);
    } else if (!planned.changed) {
      result = w.apply(planned);
    } else {
      run.say(`The Copilot cloud pull request (${repo}, into ${planned.defaultBranch} from ${planned.branch}; code owners ${planned.owners.join(' ')}):`);
      for (const x of planned.files) run.say(x.changed ? x.diff.trimEnd() : `  ${x.path}: already as it should be`);
      for (const n of planned.notes) run.say(`  note: ${n}`);
      const q = planned.gh === 'signed-in' ? `Push ${planned.branch} to ${planned.repo.remote} and open this pull request?` : `Make the branch ${planned.branch} here? gh is not signed in, so it is not pushed; the commands are printed.`;
      result = (await run.d.prompt.confirm(q, true)) ? w.apply(planned) : { state: 'skipped', reason: 'declined', detail: 'declined' };
    }
  }
  notes.push(copilotCloudNote(result, repo));
  const made = result.state === 'opened' || result.state === 'existing' || result.state === 'branch' || result.state === 'unchanged';
  const guidance = made && !('state' in planned) ? planned.guidance : null;
  if (!run.interactive) {
    run.emit({ event: 'copilot-cloud', repo, ...result, ...(guidance ? { guidance } : {}), ...(result.state === 'branch' && !('state' in planned) ? { ruleset: planned.ruleset } : {}) });
  } else if (guidance) {
    if (result.state === 'opened' || result.state === 'existing') run.say(`Copilot cloud pull request: ${result.url}`);
    if (result.state === 'branch' && !('state' in planned)) {
      run.say(`The branch ${result.branch} is made here, not pushed (${result.why}). To open the pull request: ${result.commands.join(' && ')} (its description is the commit message), or push and open ${result.compareUrl}`);
      run.say('The ruleset to apply (also in the commit message):');
      for (const l of planned.ruleset.trimEnd().split('\n')) run.say(l);
    }
    run.say('');
    for (const l of guidance.split('\n')) run.say(l);
  }
  return result.state !== 'failed';
}

async function offerSkill(run: Run, mode: WriterMode, projectDir: string | undefined, runtimes: readonly WriterRuntime[], notes: string[]): Promise<void> {
  const scope = mode === 'repo' ? 'project' : 'user';
  const how = `governagents docs agents --scope ${scope}`;
  if (!run.interactive) { notes.push(`The skill file that tells coding agents what a deny and a pending approval mean was not installed (--non-interactive): run \`${how}\` to add it.`); return; }
  if (!(await run.d.prompt.confirm('Install the skill file that tells your coding agents what a Govern Agents deny and a pending approval mean?', true))) { notes.push(`The skill file was not installed: run \`${how}\` to add it.`); return; }
  const results = run.d.writeSkills({ scope, runtimes: [...new Set(runtimes.map((r) => SKILL_RUNTIME[r]))], ...(scope === 'project' ? { projectDir } : { homeDir: run.d.home }) });
  for (const r of results) if (r.state === 'skipped') notes.push(`The skill file ${r.file} was not written: ${r.reason}.`);
  const written = results.filter((r) => r.state !== 'skipped').map((r) => r.file);
  if (written.length) notes.push(`The skill file is in ${written.join(', ')}.`);
}

// ---------------------------------------------------------------------------
// Step 7: the decoy offer
// ---------------------------------------------------------------------------

/** `~/.swayantra`, its backups and locks, as the writers name them (uninstall removes the decoys from the same places). */
function decoyPathsFor(run: Run): DecoyPaths {
  const env = run.d.writerEnv('user');
  return { home: env.paths.home, stateDir: platformStateDir(env.platform, env.paths), backupsDir: platformBackupsDir(env.platform, env.paths), locksDir: platformLocksDir(env.platform, env.paths) };
}

/**
 * The tenant's local profile, signed as `agent`, with `decoysOffered`; null when it cannot be read (the
 * server is older, has no fingerprint key, or the request failed), and then no decoy is offered. An older server may
 * also answer `decoysOffered: false`.
 */
async function localProfileFor(run: Run, apiBase: string, slug: string, agent: { agentId: string; keyId: string | null }): Promise<{ kid: string; key: Uint8Array; decoysOffered: boolean } | null> {
  const key = loadAgentKey(userStateDir(run.d.home), agent.agentId, { uid: run.d.uid, ...keyOpts(run) });
  if (!key.ok) return null;
  const apiPath = `/t/${encodeURIComponent(slug)}/agent/local-profile`;
  try {
    const res = await run.d.fetch(`${new URL(apiBase).origin}${apiPath}`, {
      method: 'GET',
      headers: { accept: 'application/json', ...signedHeaders({ agentId: agent.agentId, method: 'GET', path: apiPath, body: null, privateKeyPem: key.privateKeyPem }), ...(agent.keyId ? { [HEADER_KEY_ID]: agent.keyId } : {}) },
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) return null;
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    const parsed = parseLocalProfile(body, { tenant: slug, agentId: agent.agentId });
    if (!parsed.ok) return null;
    const bytes = decodeFingerprintKey(parsed.profile.fingerprintKey.key);
    if (!bytes) return null;
    return { kid: parsed.profile.fingerprintKey.kid, key: bytes, decoysOffered: body?.decoysOffered === true };
  } catch {
    return null;
  }
}

async function offerDecoys(run: Run, client: CliApiClient, apiBase: string, slug: string, signer: Registered, notes: string[]): Promise<void> {
  const profile = await localProfileFor(run, apiBase, slug, signer);
  if (!profile?.decoysOffered) return;
  const paths = decoyPathsFor(run);
  let manifest;
  try { manifest = readDecoyManifest(paths); } catch (e) { notes.push(`Decoy credentials: ${(e as Error).message}; none were planted.`); return; }
  const planted = Boolean(manifest && manifest.decoys.length > 0);
  if (planted && !decoysNeedRegistration(paths, profile.kid)) return; // planted and registered under this key already
  if (!planted) {
    if (!run.interactive) { notes.push('Decoy credentials were not planted (--non-interactive): run governagents init on a terminal to plant them.'); return; }
    const yes = await run.d.prompt.confirm('Plant decoy credentials? Govern Agents adds an AWS profile to ~/.aws/credentials and two entries to ~/.env that look real and work nowhere; a coding agent that uses one is denied and you are told. Only their fingerprints leave this machine; governagents uninstall removes them.', true);
    if (!yes) { notes.push('Decoy credentials were not planted: run governagents init again to plant them.'); return; }
  }
  // A login minted before 2.12 gains cli.decoys.register on its next refresh.
  try {
    await client.refresh(await client.login());
  } catch (e) {
    if (e instanceof CliLoginRequiredError) throw e;
    notes.push(`Decoy credentials were not ${planted ? 'registered again' : 'planted'}: the CLI login could not be refreshed (${problemText(e)}).`);
    return;
  }
  let result;
  try {
    result = await plantDecoys({ paths, tenant: slug, fingerprintKey: { kid: profile.kid, key: profile.key } });
  } catch (e) {
    notes.push(`Decoy credentials were not planted: ${(e as Error).message}.`);
    return;
  }
  for (const s of result.skipped) notes.push(`No decoy was planted in ${s.file}: ${s.reason}.`);
  if (result.registrations.length === 0) {
    notes.push('Decoy credentials: no planted value could be read back, so nothing was registered.');
    return;
  }
  try {
    await client.request('POST', '/decoys', { agentId: signer.agentId, decoys: result.registrations });
  } catch (e) {
    if (e instanceof CliLoginRequiredError) throw e;
    // A decoy the server does not know is no tripwire: take back what this run planted.
    if (result.planted) await removeDecoys(paths).catch(() => undefined);
    notes.push(`Decoy credentials were not ${result.planted ? 'planted' : 'registered again'}: the registration was refused (${problemText(e)})${result.planted ? '; the planted files were restored' : ''}.`);
    return;
  }
  markDecoysRegistered(paths, profile.kid, result.registrations.length);
  const where = [...new Set(readDecoyManifest(paths)?.decoys.map((d) => d.locationLabel) ?? [])].join(', ');
  if (!run.interactive) run.emit({ event: 'decoys', planted: result.planted, registered: result.registrations.length, kid: profile.kid, locations: where });
  notes.push(result.planted
    ? `Planted decoy credentials (${where}). A coding agent that uses one is denied, and the workspace admins are told. They are detected only when they pass through Govern Agents; governagents uninstall removes them.`
    : `Registered this machine's decoy credentials again under the workspace's new fingerprint key (${profile.kid}).`);
}

async function waitForHeartbeats(run: Run, client: CliApiClient, mode: WriterMode, configured: readonly WriterRuntime[], registered: readonly Registered[], summaries: Map<WriterRuntime, RuntimeSummary>): Promise<void> {
  const { f } = run;
  const agentOf = new Map(registered.map((r) => [r.runtime, r.agentId]));
  const live: WriterRuntime[] = [];
  for (const runtime of configured) {
    const s = summaries.get(runtime)!;
    if (s.status !== 'configured') continue;
    if (hasSessionStart(runtime, mode)) live.push(runtime);
    else s.heartbeat = { state: 'no-session-hook' };
  }
  if (live.length === 0) return;
  // The baseline: each agent's last heartbeat as the server has it right after the write. A later one is a session that started since.
  const baseline = new Map<string, string | null>();
  try {
    for (const a of (await readCliMe(client)).agents) baseline.set(a.id, a.lastHeartbeatAt);
  } catch (e) {
    if (e instanceof CliLoginRequiredError) throw e;
  }
  const seen = new Map<WriterRuntime, string>();
  const check = async (): Promise<boolean> => {
    const me = await readCliMe(client);
    for (const runtime of live) {
      const agent = me.agents.find((a) => a.id === agentOf.get(runtime));
      const at = agent?.lastHeartbeatAt ?? null;
      const before = baseline.get(agentOf.get(runtime)!) ?? null;
      if (at && (before === null || Date.parse(at) > Date.parse(before))) seen.set(runtime, at);
    }
    return live.every((r) => seen.has(r));
  };
  const waitS = f.wait ?? (run.interactive ? DEFAULT_HEARTBEAT_WAIT_S : 0);
  if (waitS > 0) {
    if (run.interactive) {
      run.say(`Now open a new session of ${live.map((r) => WRITER_LABELS[r]).join(' and ')}, so its hook reports in.`);
      run.info(`Waiting up to ${Math.ceil(waitS / 60)} minute${waitS > 60 ? 's' : ''} for the SessionStart heartbeat; press Enter to skip.`);
    }
    await pollUntil(run, check, waitS * 1000);
  }
  for (const runtime of live) {
    const at = seen.get(runtime);
    summaries.get(runtime)!.heartbeat = at ? { state: 'seen', at } : { state: 'not-yet-seen' };
    if (!run.interactive) run.emit({ event: 'heartbeat', runtime, state: at ? 'seen' : 'not-yet-seen', ...(at ? { at } : {}) });
  }
}

// ---------------------------------------------------------------------------
// A managed machine: bind the owner
// ---------------------------------------------------------------------------

/** Whether a runtime's managed hooks (else its user hooks) include a session-start event (the heartbeat). */
function managedHasSessionStart(runtime: string): boolean {
  const install = connector(runtime as WriterRuntime)?.hookInstall;
  const spec = install?.managed ?? install?.user;
  return Boolean(spec?.events.some((e) => e.event.toLowerCase() === 'sessionstart'));
}

interface ClaimAnswer {
  machine?: { id?: unknown; hostname?: unknown };
  machineUser?: unknown;
  agents?: Array<{ id?: unknown; slug?: unknown; runtime?: unknown }>;
  bound?: unknown;
}

/**
 * On a managed machine: the device login, the workspace check, the signed claim, then the factor step
 * and the heartbeat check as on a user install. Registers no agent and writes no file (the managed
 * installer, 5.7.2, did both; the config is root-owned). Every stop says nothing was written.
 */
async function managedInit(run: Run): Promise<number> {
  const { d, f } = run;
  const account = d.account();
  if (!account) throw new InitStop('preflight', 'cannot tell which OS account the hook runs as on this machine', true);
  // On Windows, `<ProgramData>\GovernAgents\config.json`, read as the Windows hook reads it.
  const managedPath = d.windows?.managedConfigPath ?? MANAGED_CONFIG_PATH;
  const managed = d.readManagedConfig(account);
  if (!managed.ok) throw new InitStop('preflight', `This machine has a managed install (${managedPath}), but it cannot be used for your account: ${managed.reason}. ${d.windows ? 'If your account signed in after the install, the sign-in task enrolls it at your next sign-in; otherwise ask' : 'Ask'} your device management admin to run the managed installer again; nothing was written.`, true);
  const m = managed.config;
  if (f.url !== null && deviceBaseUrl(f.url) && host(f.url) !== m.pinnedHost) throw new InitStop('preflight', `--url names ${host(f.url)}, but this machine's managed install is pinned to ${m.pinnedHost}; nothing was written`, true);
  const key = d.windows?.readKey ? d.windows.readKey(m.keyPath) : readAgentKey(m.keyPath);
  if (!key.ok) throw new InitStop('preflight', `cannot read your account's managed agent key: ${key.reason.replace(/^(?:governagents|swayantra) hook: /, '')}. Ask your device management admin to run the managed installer again; nothing was written.`, true);
  const notes: string[] = [];
  if (run.interactive) run.info(`This machine has a managed install (${managedPath}). Sign in to become the owner of your account's agents on it.`);

  // 1. Device login, against the managed file's control plane.
  const store = await openStore(run, notes);
  const previous = await store.read().catch(() => null);
  const login = await signIn(run, store, m.origin, previous, notes);
  const client = apiClient(run, store, login.apiBase);
  if (host(login.apiBase) !== m.pinnedHost) throw new InitStop('workspace', `this login is for ${host(login.apiBase)}, but this machine's managed install is pinned to ${m.pinnedHost}; nothing was bound`, true);

  // 2. The workspace must be the managed file's.
  const me = await readCliMe(client);
  if (me.tenant.slug !== m.tenant) throw new InitStop('workspace', `this login is for the workspace ${me.tenant.slug}, but this machine's managed install belongs to ${m.tenant}. Run governagents init again and approve the code in ${m.tenant}; nothing was bound.`, true);
  // The helpers' sizes, as in a full init (never throws).
  saveCliLimits(userStateDir(d.home), me.cliLimits, d.windows ? privateFilesCliLimitsFs(d.windows.configFiles) : realCliLimitsFs);
  await confirmWorkspace(run, client, store, me);
  const slug = me.tenant.slug;

  // 3. The claim, signed with this account's fleet agent key.
  const claim = signFleetClaim({ tenantSlug: slug, machineId: m.machineId, userId: me.user.id, agentId: m.agentId, privateKeyPem: key.pem, nowMs: d.now() });
  let answer: ClaimAnswer;
  try {
    answer = await client.request<ClaimAnswer>('POST', `/cli/machines/${encodeURIComponent(m.machineId)}/claim`, claim);
  } catch (e) {
    if (e instanceof CliLoginRequiredError) throw e;
    throw new InitStop('claim', `the managed agents could not be bound to you: ${problemText(e)}; nothing was written`, true);
  }
  const str = (v: unknown) => (typeof v === 'string' && v.length > 0 ? v : null);
  const claimed = (Array.isArray(answer.agents) ? answer.agents : []).flatMap((a) => (str(a.id) && str(a.slug) && str(a.runtime) ? [{ id: a.id as string, slug: a.slug as string, runtime: a.runtime as string }] : []));
  const bound = Array.isArray(answer.bound) ? answer.bound.length : 0;
  const machineUser = str(answer.machineUser) ?? account.name;
  const machine = { id: m.machineId, hostname: str(answer.machine?.hostname) };
  for (const agent of claimed) {
    const url = activationHandoffUrl(login.apiBase, slug, agent.runtime, agent.id, m.machineId);
    notes.push(`Finish the five-step activation for ${agent.runtime}: ${url}. The managed machine identifier is correlation only, not native enforcement proof.`);
    if (!run.interactive) run.emit({ event: 'activation-handoff', runtime: agent.runtime, agentId: agent.id, installId: m.machineId, url, verified: false });
  }
  if (run.interactive) run.info(bound > 0 ? `You now own ${claimed.length} managed agent${claimed.length === 1 ? '' : 's'} of ${machineUser} on this machine.` : `The managed agents of ${machineUser} on this machine were already yours.`);
  else run.emit({ event: 'claim', machineId: m.machineId, machineUser, bound, agents: claimed });

  // 4. A second factor, for self-approval (1.6).
  const { factor, factorUrl } = await factorStep(run, client, login.apiBase, slug);

  // 5. Is the hook live? A SessionStart heartbeat later than the claim, per agent whose runtime has one.
  const agentsOut: ManagedAgentSummary[] = claimed.map((a) => ({ ...a, heartbeat: managedHasSessionStart(a.runtime) ? { state: 'not-yet-seen' } : { state: 'no-session-hook' } }));
  const live = agentsOut.filter((a) => a.heartbeat.state === 'not-yet-seen');
  if (live.length > 0) {
    const baseline = new Map<string, string | null>();
    try {
      for (const a of (await readCliMe(client)).agents) baseline.set(a.id, a.lastHeartbeatAt);
    } catch (e) {
      if (e instanceof CliLoginRequiredError) throw e;
    }
    const seen = new Map<string, string>();
    const check = async (): Promise<boolean> => {
      const now = await readCliMe(client);
      for (const a of live) {
        const at = now.agents.find((x) => x.id === a.id)?.lastHeartbeatAt ?? null;
        const before = baseline.get(a.id) ?? null;
        if (at && (before === null || Date.parse(at) > Date.parse(before))) seen.set(a.id, at);
      }
      return live.every((a) => seen.has(a.id));
    };
    const waitS = f.wait ?? (run.interactive ? DEFAULT_HEARTBEAT_WAIT_S : 0);
    if (waitS > 0) {
      if (run.interactive) {
        run.say(`Now open a new session of ${[...new Set(live.map((a) => a.runtime))].join(' and ')}, so its hook reports in.`);
        run.info(`Waiting up to ${Math.ceil(waitS / 60)} minute${waitS > 60 ? 's' : ''} for the SessionStart heartbeat; press Enter to skip.`);
      }
      await pollUntil(run, check, waitS * 1000);
    }
    for (const a of live) {
      const at = seen.get(a.id);
      a.heartbeat = at ? { state: 'seen', at } : { state: 'not-yet-seen' };
      if (!run.interactive) run.emit({ event: 'heartbeat', agentId: a.id, runtime: a.runtime, state: at ? 'seen' : 'not-yet-seen', ...(at ? { at } : {}) });
    }
  }

  // 5b. Codex on a Windows machine with no machine-wide Codex location is a user install (T5):
  // init writes the Codex user hooks, features.hooks = true and the rules file into this account's profile (the
  // elevated installer never writes into a profile), and says how to trust them (/hooks).
  const codexUserInstall = Boolean(d.windows?.codexMachineWide && !d.windows.codexMachineWide());
  let codexUserHooks = false;
  if (codexUserInstall && claimed.some((a) => a.runtime === 'codex')) {
    try {
      const w = d.writer('codex', d.writerEnv('user'));
      const plan = await w.plan();
      await w.apply(plan);
      codexUserHooks = true;
      notes.push(`${WRITER_LABELS.codex}: user install (T5); hooks are written by governagents init: no machine-wide location for it is recorded on Windows, so this account's hooks for it are in your profile (${plan.files.map((x) => x.path).join(', ')}), which you can change`);
      for (const s of plan.userSteps ?? []) notes.push(`${WRITER_LABELS.codex}: ${s}`);
    } catch (e) {
      notes.push(`${WRITER_LABELS.codex}: its user hooks could not be written (${problemText(e)}), so it is not governed on this machine; run governagents init again`);
    }
  }

  // 6. The summary, with the tier each of this account's runtimes reached: versions read as you, which the
  // root installer does not read; Copilot CLI's native floor only where the Copilot managed-settings file holds it.
  const detectEnv = d.writerEnv('user');
  const tiers = await managedTierSummary(
    claimed.map((a) => a.runtime),
    // VS Code is found through the runtime table (it has no user writer).
    async (rt) => (isWriterRuntime(rt) ? d.writer(rt, detectEnv).detect() : rt === 'copilot-vscode' ? detectScanRuntime('copilot-vscode', { paths: detectEnv.paths, platform: detectEnv.platform, ...(detectEnv.exec ? { exec: detectEnv.exec } : {}) }) : null),
    process.platform,
    (p) => { try { return readFileSync(p, 'utf8'); } catch { return null; } },
    { codexUserInstall },
  );
  const summary: ManagedClaimSummary = {
    ok: true,
    mode: 'managed',
    tenant: me.tenant,
    user: { email: me.user.email },
    machine,
    machineUser,
    agents: agentsOut,
    bound,
    factor,
    factorUrl,
    consoleUrl: `${new URL(login.apiBase).origin}/t/${slug}/admin`,
    configPath: m.path,
    notes,
    tiers,
    ...(codexUserHooks ? { codexUserHooks } : {}),
  };
  const lines = managedSummaryLines(summary);
  if (run.interactive) {
    run.say('');
    for (const l of lines) run.say(l);
  } else {
    run.emit({ event: 'summary', ok: true, summary, text: lines });
  }
  return 0;
}

// ---------------------------------------------------------------------------
// --rotate-key
// ---------------------------------------------------------------------------

async function rotateInit(run: Run): Promise<number> {
  const { d, f } = run;
  const account = d.account();
  if (!account) throw new InitStop('preflight', 'cannot tell which OS account the hook runs as on this machine', true);
  const notes: string[] = [];
  const configFile = userConfigPath(d.home);
  const file = readConfig(run, configFile);
  if (file.state !== 'ok') throw new InitStop('rotate', `nothing to rotate: ${file.state === 'absent' ? `${configFile} does not exist` : file.reason}. Run governagents init first`, true);
  const doc = file.doc;
  const { own, runtimes } = configuredAgents(doc);
  const ids = [...new Set([own?.agentId, ...Object.values(runtimes).map((a) => a.agentId)].filter((x): x is string => typeof x === 'string'))];
  if (ids.length === 0 || typeof doc.tenant !== 'string') throw new InitStop('rotate', `nothing to rotate: ${configFile} names no agent. Run governagents init first`, true);
  const store = await openStore(run, notes);
  const previous = await store.read().catch(() => null);
  const baseUrl = f.url ?? (typeof doc.url === 'string' ? doc.url : null);
  if (!baseUrl) throw new InitStop('rotate', `${configFile} has no url; pass --url`, true);
  // A rotation needs a device login approved in the last 10 minutes: always a new one.
  const login = await signIn(run, store, baseUrl, previous, notes);
  const client = apiClient(run, store, login.apiBase);
  const me = await readCliMe(client);
  if (me.tenant.slug !== doc.tenant || host(login.apiBase) !== pinnedHostOf(doc)) {
    throw new InitStop('rotate', `this login is for ${me.tenant.slug} at ${host(login.apiBase)}, but this machine's agents are in ${String(doc.tenant)} at ${pinnedHostOf(doc) ?? 'an unpinned host'}; no key was rotated`, true);
  }
  const stateDir = userStateDir(d.home);
  let next = doc;
  let failed = false;
  for (const agentId of ids) {
    try {
      const r = await rotateAgentKey({
        client,
        stateDir,
        uid: d.uid,
        ...keyOpts(run),
        confirm: async ({ fingerprint }) => (run.interactive ? d.prompt.confirm(`Agent ${agentId}: the new key ${fingerprint} is in place, and the old one still works. Revoke the old key now?`, true) : true),
      }, agentId);
      if (r.status === 'confirmed') {
        next = withOwnKeyId(next, agentId, r.keyId);
        notes.push(`Agent ${agentId}: new key ${r.fingerprint}; the old key is revoked and the owner is emailed.`);
      } else if (r.status === 'declined') {
        notes.push(`Agent ${agentId}: kept the old key (the new one is registered but unused until a later rotation is confirmed).`);
      } else {
        failed = true;
        notes.push(`Agent ${agentId}: the server asked for a fresh device login; run governagents init --rotate-key again.`);
      }
      if (!run.interactive) run.emit({ event: 'rotate', agentId, status: r.status });
    } catch (e) {
      if (e instanceof CliLoginRequiredError) throw e;
      failed = true;
      notes.push(`Agent ${agentId}: not rotated: ${problemText(e)}.`);
    }
  }
  if (next !== doc) writeConfig(run, configFile, next, account);
  return finish(run, { ok: !failed, mode: 'rotate-key', tenant: me.tenant, user: { email: me.user.email }, consoleUrl: `${new URL(login.apiBase).origin}/t/${me.tenant.slug}/admin`, configPath: configFile, observeTrial: false, factor: me.mfaEnrolled ? 'enrolled' : 'skipped', factorUrl: `${new URL(login.apiBase).origin}/t/${me.tenant.slug}/admin/security`, selfTest: null, runtimes: [], notes });
}

// ---------------------------------------------------------------------------
// --token (CI)
// ---------------------------------------------------------------------------

async function tokenInit(run: Run): Promise<number> {
  const { d, f } = run;
  const runtime = f.runtime!;
  const env = d.writerEnv('user');
  const account = preflight(run, env);
  const notes: string[] = [];
  if (!isAcceptedEnrollmentToken(f.token!)) throw new InitStop('enroll', 'the --token value is not an enrollment token from the console (swye_… or syet_…); nothing was written', true);
  if (!SLUG_RE.test(f.tenant!)) throw new InitStop('enroll', `${JSON.stringify(f.tenant)} is not a workspace slug; nothing was written`, true);
  const configFile = userConfigPath(d.home);
  const existingFile = readConfig(run, configFile);
  const existing = existingFile.state === 'ok' ? existingFile.doc : null;
  const origin = deviceBaseUrl(f.url ?? (typeof existing?.url === 'string' ? existing.url : ''));
  if (!origin) throw new InitStop('enroll', 'pass --url https://<your Govern Agents address> (https; plain http only to localhost); nothing was written', true);
  await checkRepin(run, existing, origin);
  const slug = f.tenant!;
  const stateDir = userStateDir(d.home);
  const pending = generatePendingAgentKey(stateDir, { uid: d.uid, ...keyOpts(run) });
  if (!pending.ok) throw new InitStop('enroll', `cannot create the agent key: ${pending.reason}`, true);
  type EnrollAnswer = { agentId?: unknown; agentSlug?: unknown; keyId?: unknown; fingerprint?: unknown; error?: unknown; reason?: unknown };
  let answer = null as EnrollAnswer | null;
  let status = 0;
  try {
    const res = await d.fetch(`${origin}/t/${encodeURIComponent(slug)}/mcp/enroll`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ token: f.token, publicKey: pending.key.publicKey }), signal: AbortSignal.timeout(30_000) });
    status = res.status;
    answer = (await res.json().catch(() => null)) as EnrollAnswer | null;
  } catch (e) {
    discardPendingAgentKey(pending.key, keyOpts(run));
    throw new InitStop('enroll', `could not reach ${origin}: ${(e as Error).message}; nothing was written`, true);
  }
  if (status !== 201 || !answer || typeof answer.agentId !== 'string') {
    discardPendingAgentKey(pending.key, keyOpts(run));
    const why = typeof answer?.reason === 'string' ? answer.reason : typeof answer?.error === 'string' ? answer.error : 'refused';
    throw new InitStop('enroll', `the control plane refused the enrollment token (HTTP ${status}: ${why}); nothing was written. Make a new token for the agent in the console (Agents, Agents).`, true);
  }
  const installed = installAgentKey(pending.key, answer.agentId, { uid: d.uid, ...keyOpts(run) });
  if (!installed.ok) {
    discardPendingAgentKey(pending.key, keyOpts(run));
    throw new InitStop('enroll', `the key was enrolled but could not be saved: ${installed.reason}`, true);
  }
  const reg: Registered = { runtime, agentId: answer.agentId, slug: typeof answer.agentSlug === 'string' ? answer.agentSlug : null, keyId: typeof answer.keyId === 'string' ? answer.keyId : null, keyPath: installed.keyPath };
  if (!run.interactive) run.emit({ event: 'enroll', runtime, agentId: reg.agentId, slug: reg.slug, keyId: reg.keyId });
  const det = await d.writer(runtime, env).detect().catch(() => undefined);
  const summaries = new Map<WriterRuntime, RuntimeSummary>([[runtime, { ...emptySummary(runtime, det, 'skipped'), agent: { id: reg.agentId, slug: reg.slug } }]]);
  const planned = await planAll(run, env, [reg], summaries);
  if (planned.length === 0) throw new InitStop('write', `nothing to write: ${summaries.get(runtime)!.detail}`, true);
  await showPlans(run, planned, configFile, origin, slug);
  const bundleKeys = await bundleSigningKey(run, origin, slug, reg, notes);
  const config = renderUserConfig({ url: origin, tenant: slug, agents: [{ runtime, agent: { agentId: reg.agentId, keyPath: tildePath(reg.keyPath, d.home), ...(reg.keyId ? { keyId: reg.keyId } : {}) } }], bundlePublicKeys: bundleKeys }, existing);
  writeConfig(run, configFile, config, account);
  await applyAll(run, planned, summaries);
  notes.push('A --token install has no CLI login, so init ran no self-test, factor step or heartbeat check: the console (Agents, Agents) shows when this agent\'s hook first reports in, and governagents init with a device login runs the self-test.');
  const installId = (config.activationInstalls as Record<string, string>)[runtime]!;
  const activationUrl = activationHandoffUrl(origin, slug, runtime, reg.agentId, installId);
  notes.push(`The agent's owner can finish the five-step activation in the browser: ${activationUrl}. This enrollment token does not authorize onboarding mutations.`);
  if (!run.interactive) run.emit({ event: 'activation-handoff', runtime, agentId: reg.agentId, installId, url: activationUrl, verified: false });
  const s = summaries.get(runtime)!;
  return finish(run, { ok: s.status !== 'failed', mode: 'token', tenant: { slug, name: null }, user: null, consoleUrl: `${origin}/t/${slug}/admin`, configPath: configFile, observeTrial: false, factor: 'not-applicable', factorUrl: null, selfTest: null, runtimes: [{ ...s, detected: s.detected || s.status === 'configured' }], notes });
}

// ---------------------------------------------------------------------------
// Local mode: no account, no workspace
// ---------------------------------------------------------------------------

/**
 * `init --local`: detect, show the plan, write the local config and the runtimes' hook entries, print what it does and
 * does not do. No login, no key, no daemon, no credential helper and no network call. A machine already connected to a
 * workspace is left as it is: switching it would take it out of that workspace's policies without saying so there.
 */
async function localInit(run: Run): Promise<number> {
  const { d } = run;
  const env = d.writerEnv('user');
  const account = preflight(run, env);
  const configFile = userConfigPath(d.home);
  const file = readConfig(run, configFile);
  if (file.state === 'error') throw new InitStop('preflight', `${file.reason}; fix or remove it, then run governagents init --local again. Nothing was written`, true);
  const existing = file.state === 'ok' ? file.doc : null;
  if (existing && existing.mode !== 'local') {
    throw new InitStop('preflight', `this machine is already connected to a workspace (${configFile}), and its policies stay in force. To try local mode instead, run governagents uninstall, move that file away, then run governagents init --local. Nothing was written`, true);
  }

  const summaries = new Map<WriterRuntime, RuntimeSummary>();
  for (const runtime of d.runtimes) {
    try {
      const det = await d.writer(runtime, env).detect();
      summaries.set(runtime, emptySummary(runtime, det, det.installed ? 'skipped' : 'not-detected'));
    } catch (e) {
      if (!(e instanceof WriterError && e.code === 'unsupported')) throw e;
    }
  }
  const detected = [...summaries.values()].filter((s) => s.detected).map((s) => s.runtime);
  if (!run.interactive) run.emit({ event: 'detect', runtimes: [...summaries.values()].map((s) => ({ runtime: s.runtime, installed: s.detected, version: s.version })) });
  if (detected.length === 0) throw new InitStop('detect', `no coding agent Govern Agents governs was found on this machine (${d.runtimes.map((r) => WRITER_LABELS[r]).join(', ')}). Install one, then run governagents init --local again; nothing was written`, true);
  run.info(`Found ${detected.map((r) => WRITER_LABELS[r]).join(', ')}.`);

  const planned = await planAll(run, env, detected.map((runtime) => ({ runtime, agentId: '', slug: null, keyId: null, keyPath: '' })), summaries);
  if (planned.length === 0) throw new InitStop('write', `nothing to write (${detected.map((r) => `${WRITER_LABELS[r]}: ${summaries.get(r)!.detail}`).join('; ')}); the runtimes' files were not touched`, true);
  for (const p of planned) {
    if (!run.interactive) { run.emit({ event: 'plan', runtime: p.runtime, mode: 'local', binary: p.plan.binary, changed: p.plan.changed, files: p.plan.files.map((x) => ({ path: x.path, changed: x.changed, diff: x.diff })), notes: p.plan.notes, userSteps: p.plan.userSteps ?? [] }); continue; }
    run.say(`${WRITER_LABELS[p.runtime]} (your settings), hooks run ${p.plan.binary}:`);
    for (const x of p.plan.files) run.say(x.changed ? x.diff.trimEnd() : `  ${x.path}: already as it should be`);
    for (const n of p.plan.notes) run.say(`  note: ${n}`);
  }
  run.say(`And ${configFile}: local mode, with no workspace.`);
  if (run.interactive && !(await d.prompt.confirm('Write these changes?', true))) throw new InitStop('write', 'Nothing was written.', true);

  writeConfig(run, configFile, renderLocalConfig(existing), account);
  for (const p of planned) {
    const s = summaries.get(p.runtime)!;
    try {
      const r = await p.writer.apply(p.plan);
      s.status = 'configured';
      s.written = r.written;
      s.unchanged = r.unchanged;
      s.userSteps = p.plan.userSteps ?? [];
      if (!run.interactive) run.emit({ event: 'apply', runtime: p.runtime, written: r.written, unchanged: r.unchanged, backups: r.backups });
    } catch (e) {
      s.status = 'failed';
      s.detail = `not written: ${e instanceof Error ? e.message : String(e)}`;
    }
  }

  const all = [...summaries.values()];
  const ok = all.every((s) => s.status !== 'failed');
  const lines = [
    ok ? 'Local mode is on. No account was made and nothing is sent anywhere.' : 'Local mode is on for some coding agents only; see below.',
    ...all.filter((s) => s.status !== 'not-detected').flatMap((s) => [
      `  ${WRITER_LABELS[s.runtime]}: ${s.status === 'configured' ? 'checked' : s.detail ?? s.status}`,
      ...s.userSteps.map((u) => `    to do: ${u}`),
    ]),
    'Destructive calls are blocked. Risky ones are put to you where the coding agent can ask from a hook; elsewhere its own permission settings decide.',
    `Decisions are written to ${localLogPath(userStateDir(d.home))}, with no commands, prompts or file contents.`,
    'It is a guard against mistakes, not a wall: a program running as you can remove it.',
    LOCAL_MODE_LIMITS,
    'Start a new session in your coding agent to use it. To take it out again: governagents uninstall.',
  ];
  if (run.interactive) { run.say(''); for (const l of lines) run.say(l); } else run.emit({ event: 'summary', ok, mode: 'local', runtimes: all, text: lines });
  return ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

function accountHome(): { account: OsAccount | null; home: string } {
  const a = currentAccount();
  return a.ok ? { account: a.account, home: a.account.home } : { account: null, home: os.homedir() };
}

/** The real machine's dependencies, with `over` on top (tests pass a home, a fake fetch, a scripted prompt…). */
export function initDeps(over: Partial<InitDeps> = {}): InitDeps {
  const real = over.home === undefined || over.account === undefined ? accountHome() : null;
  const home = over.home ?? real!.home;
  return {
    out: (l) => process.stdout.write(`${l}\n`),
    err: (l) => process.stderr.write(`${l}\n`),
    prompt: over.prompt ?? terminalPrompt(),
    openUrl: (u) => openInBrowser(u),
    openStore: (o) => openCredentialStore({ allowFileCredentials: o.allowFileCredentials, home }),
    deviceLogin: (o) => deviceLogin(o),
    fetch: ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init)) as typeof fetch,
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    now: () => Date.now(),
    home,
    account: () => real?.account ?? null,
    uid: typeof process.getuid === 'function' ? process.getuid() : undefined,
    cwd: process.cwd(),
    writerEnv: (mode, projectDir) => machineWriterEnv(mode, projectDir),
    writer: (runtime, env) => writerFor(runtime, env),
    installDaemon: async (env, binary) => {
      // A Windows user install starts the daemon on demand; nothing is installed for it (fullInit skips this there).
      if (process.platform === 'win32') return;
      const writer = daemonWriter(env);
      await writer.apply(await writer.plan({ binary }));
      const socket = daemonSocketPath(env.paths.home);
      let last: unknown;
      for (let i = 0; i < 20; i++) {
        try {
          const reply = await daemonExchange(socket, undefined, 500);
          if (!('version' in reply) || reply.version !== buildInfo().version) throw new Error('daemon version does not match the installed binary');
          return;
        } catch (e) { last = e; await Bun.sleep(100); }
      }
      throw new Error(`daemon was installed but did not become ready: ${last instanceof Error ? last.message : 'unknown error'}`);
    },
    runtimes: WRITER_RUNTIMES,
    device: { ...defaultClientInfo(), clientVersion: buildInfo().version },
    lock: fileRefreshLock(path.join(userStateDir(home), 'refresh.lock')),
    managedConfigExists: () => existsSync(MANAGED_CONFIG_PATH),
    readManagedConfig: (account) => readManagedMachineConfig(account),
    writeSkills: (o) => writeAgentSkills(o),
    copilotCloud: copilotCloudWriter(() => machineCopilotCloudDeps(home)),
    pollMs: 3_000,
    migrateState: (h) => migrateStateDir(h),
    ...over,
  };
}

/** Move the state folder over (rename and link) before init reads or writes in it; every failure is a warning on stderr. */
function migrateStateFolder(d: InitDeps): void {
  // Root running init for another account's home leaves it alone (init refuses that later, writing nothing).
  if (d.uid === 0) { try { if (statSync(d.home).uid !== 0) return; } catch { return; } }
  let outcome: StateMigrationOutcome;
  try { outcome = d.migrateState(d.home); } catch (e) {
    d.err(`governagents init: warning: the state folder was not checked for a move (${e instanceof Error ? e.message : String(e)}); init carries on`);
    return;
  }
  if (outcome.kind === 'migrated') d.err(`governagents init: moved ${outcome.from} to ${outcome.to}; ${outcome.from} is left as a link to it, so paths written earlier still work`);
  for (const w of outcome.warnings) d.err(`governagents init: warning: ${w}`);
}

/**
 * This machine's dependencies on Windows, from the platform layer: the profile and the account from the
 * process token, the Windows writers of all four runtimes, the
 * CLI login in Credential Manager, the keys and the hook configuration written with the private DACL, and the
 * managed check as the hook makes it (an administrator-only machine config is trusted; any other is ignored).
 */
export interface WindowsInitOptions {
  readFile?: (file: string) => string;
  rename?: (from: string, to: string) => void;
  unlink?: (file: string) => void;
  env?: Readonly<Record<string, string | undefined>>;
  /** The writers' reads and `--version` runs (tests: over a fake Windows machine). */
  io?: WindowsReadIo;
  exec?: ExecFn;
  /** The Credential Manager calls (default: through `bun:ffi`). */
  credMan?: CredManApi | null;
  /** Copies an npm package's swayantra.exe to the user install (`npx governagents init`); absent, that is refused. */
  npmInstall?: WindowsNpmBinaryInstaller;
}

export function windowsInitDeps(win: WindowsPlatform, o: WindowsInitOptions = {}): Partial<InitDeps> {
  const home = win.homeDir();
  const stateDir = userStateDir(home);
  const files = win.privateFiles(stateDir);
  let managedConfigPath = 'C:\\ProgramData\\GovernAgents\\config.json';
  try { managedConfigPath = win.machineConfigPath(); } catch { /* the managed check below then says false */ }
  return {
    home,
    account: () => { const a = win.currentAccount(); return a.ok ? a.account : null; },
    uid: undefined,
    writerEnv: (mode, projectDir) => windowsHostWriterEnv(win, mode, projectDir, { ...(o.env ? { env: o.env } : {}), ...(o.io ? { io: o.io } : {}), ...(o.exec ? { exec: o.exec } : {}), ...(o.npmInstall ? { npmInstall: o.npmInstall } : {}) }),
    runtimes: WINDOWS_WRITER_RUNTIMES,
    openStore: (x) => openCredentialStore({ platform: 'win32', allowFileCredentials: x.allowFileCredentials, home, files, ...(o.credMan !== undefined ? { credMan: o.credMan } : {}) }),
    managedConfigExists: () => { try { return win.isAdminOnly(managedConfigPath).ok; } catch { return false; } },
    // The owner claim reads the managed file as the Windows hook does (by this account's SID).
    readManagedConfig: () => readManagedMachineConfigWindows(() => loadHookConfigWindows(win, o.readFile ? { readFile: o.readFile } : {}), managedConfigPath, o.readFile ?? ((x) => readFileSync(x, 'utf8'))),
    lock: fileRefreshLock(path.win32.join(stateDir, 'refresh.lock')),
    copilotCloud: copilotCloudWriter(() => machineCopilotCloudDeps(home)),
    windows: {
      keyFiles: { files, rename: o.rename ?? ((a, b) => renameSync(a, b)), unlink: o.unlink ?? ((x) => unlinkSync(x)) },
      configFiles: files,
      managedConfigPath,
      readFile: o.readFile ?? ((x) => readFileSync(x, 'utf8')),
      loadConfig: () => loadHookConfigWindows(win, o.readFile ? { readFile: o.readFile } : {}),
      // Codex's Windows machine-wide location, from the known folders and capabilities.json.
      codexMachineWide: () => { try { return windowsManagedPath('codex.requirements.managed', { programFiles: win.programFilesDir(), programData: win.programDataDir() }) !== null; } catch { return true; } },
      ...(o.readFile ? { readKey: (keyPath: string) => { const read = o.readFile!; return readAgentKey(keyPath, read, (f) => Buffer.byteLength(read(f))); } } : {}),
    },
  };
}

export async function initMain(args: readonly string[], over: Partial<InitDeps> = {}): Promise<number | 'usage'> {
  const f = parseInitArgs(args);
  if (!f) return 'usage';
  // This machine on Windows: the platform layer first (tests pass their own deps).
  if (process.platform === 'win32' && over.home === undefined && over.windows === undefined) {
    const { loadWindowsPlatform } = await import('../windows-host');
    const win = await loadWindowsPlatform();
    if (!win.ok) { process.stderr.write(`governagents init: stopped (preflight): ${win.reason.replace(/^(?:governagents|swayantra)[^:]*: /, '')}; nothing was written\n`); return 1; }
    // `npx governagents init` copies the npm package's exe to the user install through the file calls.
    const { windowsHostNpmInstaller } = await import('../release/update-windows-host');
    over = { ...windowsInitDeps(win.platform, { npmInstall: windowsHostNpmInstaller() }), ...over };
  }
  let d = initDeps(over);
  migrateStateFolder(d);
  // `--run-info` / `--no-run-info` reach every writer this run builds.
  if (typeof f.runInfo === 'boolean') {
    const runInfo = f.runInfo;
    const base = d.writerEnv;
    d = { ...d, writerEnv: (mode, projectDir) => ({ ...base(mode, projectDir), runInfo }) };
    if (runInfo && (f.repo || process.platform === 'win32')) d.err(`governagents init: note: --run-info changes only this machine's own hook commands on macOS and Linux; ${f.repo ? 'a repository\'s committed hooks keep the plain command, because every developer\'s own binary runs them' : 'on Windows the hook already sees these variables'}`);
  }
  if (typeof f.checkClaims === 'boolean') {
    const checkClaims = f.checkClaims;
    const base = d.writerEnv;
    d = { ...d, writerEnv: (mode, projectDir) => ({ ...base(mode, projectDir), checkClaims }) };
    if (checkClaims) d.err(f.repo || process.platform === 'win32'
      ? `governagents init: note: --check-claims works in this machine's own hook files on macOS and Linux only, so nothing was added for it ${f.repo ? 'to the repository' : 'on Windows'}`
      : 'governagents init: note: --check-claims covers Claude Code, ChatGPT (Codex) and Grok Build (Cursor); Copilot does not show a hook its last message. It sends nothing until the workspace turns the check on (Settings, Security). ChatGPT (Codex) asks you to trust the new hook in /hooks');
  }
  const run: Run = {
    d,
    f,
    interactive: !f.nonInteractive,
    emit: (event) => { if (f.nonInteractive) d.out(JSON.stringify(event)); },
    say: (line) => { if (!f.nonInteractive) d.out(line); },
    info: (line) => { if (!f.nonInteractive) d.err(line); },
  };
  try {
    if (f.token !== null) return await tokenInit(run);
    if (f.rotateKey) return await rotateInit(run);
    if (f.local) return await localInit(run);
    return await fullInit(run);
  } catch (e) {
    if (e instanceof InitStop || e instanceof CliLoginRequiredError || e instanceof CliApiError) {
      const step = e instanceof InitStop ? e.step : e instanceof CliLoginRequiredError ? 'login' : 'api';
      const wroteNothing = e instanceof InitStop ? e.wroteNothing : true;
      if (f.nonInteractive) d.out(JSON.stringify({ event: 'stopped', step, message: e.message, wroteNothing }));
      else d.err(`governagents init: stopped (${step}): ${e.message}`);
      return 1;
    }
    throw e;
  } finally {
    d.prompt.close();
  }
}
