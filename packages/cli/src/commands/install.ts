/**
 * `governagents install --managed --fleet-token <swyf_…> --url <origin> --tenant <slug> [--user <name>…]`. Run by MDM, as root, on macOS and Linux. Loaded with `import()` from the dispatcher.
 *
 * `--sandbox --egress-host <host>` adds Claude Code's managed sandbox to its drop-in (failIfUnavailable, network
 * only to the tenant's egress host; `../writers/managed/claude-sandbox.ts`), `--no-sandbox` takes it out, and neither
 * keeps what an earlier run wrote. There is no `--exec-wrapper`: the `CLAUDE_CODE_SHELL_PREFIX` spike has not passed
 * (`SHELL_PREFIX_SPIKE` in `@governagents/connectors`), so the wrapper does not ship.
 *
 * In order, holding `/etc/governagents/locks/install.lock`:
 *
 *   1. **Refuses** unless root. 2. **The binary** goes to `/usr/local/lib/governagents/governagents` (`MANAGED_BINARY`), owned by root, 0755, copied
 *      from the running release binary and checked by hash. Every directory above it must be owned by root and not
 *      writable by group or others (an Intel Mac's Homebrew can own `/usr/local/lib`): otherwise nothing is installed,
 *      because a user who can replace the binary decides every call.
 *   3. **The fleet token** is kept at `/etc/governagents/fleet-token` (root, 0600) and the machine id at
 *      `/etc/governagents/machine-id` (root, 0600; only its sha256 is sent).
 *   4. **Enrollment** (`../managed/enroll.ts`): one `POST /fleet/enroll` per OS account (one token use each, 5.7.1),
 *      with one key per runtime generated here; the keys land at `/etc/governagents/keys/<uid>/<runtime>.pem`, owned by
 *      the account, 0400, in a root-owned directory. An account already enrolled with every runtime is not sent again.
 *      The agents have no owner until each developer runs `governagents init` (the claim, 5.7.1).
 *   5. **The hook configuration** `/etc/governagents/config.json` (root, 0644) in 1.4's managed format, with
 *      `machineId` at the top level and one entry per account (`../managed/config.ts`).
 *   6. **The runtimes' managed files** (`../writers/managed/`): Claude Code's `managed-settings.d/50-governagents.json`,
 *      Cursor's enterprise `hooks.json`, Codex's `requirements.toml` and Copilot CLI's `policy.d/governagents.json`, each
 *      planned, applied and verified. They are written only when the configuration names at least one agent: managed
 *      hooks with no configuration deny every call on the machine.
 *   7. **Agent rules**: each enrolled account's user-scope rules and skills, written by running
 *      `rules sync --scope user` as that account (`../managed/rules.ts`); `--no-rules` skips it. A failure is a note.
 *
 * Exit codes: 0 done; 1 something failed (the summary says what; nothing is half-written in a file);
 * `EXIT_CLAUDE_SERVER_MANAGED` (3) everything else done, but Claude Code is not covered by the drop-in until the admin
 * adds the printed settings (server-managed settings, an MDM profile without "merge", a policyHelper or a managed
 * disableAllHooks; `../writers/managed/claude-code.ts`), so an MDM run can report "installed, Claude Code needs the
 * admin step" apart from a failure.
 *
 * The summary names the tier each runtime written reached (`../managed/tier-summary.ts`: the 0.8 matrix's row,
 * only where it `matches` and was observed on this OS; "expected, unconfirmed" otherwise), and the managed files carry
 * the native rules for the critical tier (`../writers/managed/floor.ts`, `codex.ts`). `--print-mdm [<id>]` prints the
 * generated MDM payloads (`../managed/mdm.ts`) and writes nothing.
 *
 * 7.5.1 (enterprise part): `--daemon-user <name> [--daemon-group <name>]` runs the lease daemon once for the
 * machine as that separate, existing OS account (`../managed/daemon-user.ts`): each account's enrollment call also
 * carries a daemon key per runtime (`daemonPublicKey`, `agent_keys.purpose = 'daemon'`), which lands at
 * `/etc/governagents/daemon-keys/<uid>/<runtime>.pem` owned by the daemon user at 0600 (the hook keys stay the
 * developer's, 0400); then `/etc/governagents/daemon.json`, the run directory and the launchd or systemd unit
 * (`governagents daemon --system` as that user, the socket 0660 in the group), and the service is started. A repeat run
 * keeps the daemon file's user and group. macOS and Linux only: on Windows the option refuses.
 *
 * When the runtime table finds VS Code (`../managed/vscode.ts`), `copilot-vscode` joins the
 * runtimes each account enrolls, and after enrolling the installer lays the Govern Agents VS Code plugin down as a
 * `file:///` marketplace (`../writers/managed/vscode.ts`) and lists the device policies that force-enable it for the
 * workspace's VS Code coverage options (the enroll answer's `vscode` block, delivers them). A plan that
 * refuses VS Code (402 naming `copilot-vscode`, or the agents limit with VS Code added) skips VS Code for that account
 * and says so: the account's other runtimes are enrolled in a second call (one more token use) or, already enrolled,
 * kept. Not found, VS Code is neither enrolled nor written, and the summary says so.
 *
 * The enroll answer's `vscode.copilotCoverage` (kept with the other coverage
 * options for a repeat run that sends nothing) is read on every run, VS Code or not, because the Copilot managed-settings
 * file it gates also carries Copilot CLI's native floor. Only with it on does the Copilot writer write that file
 * (`../writers/managed/copilot.ts`: the floor keys, any Agent Host routing key the record gives, and `allowedMcpServers`
 * only with `controlledMcp`), and the Copilot CLI lines of the summary print the opt-in's effects every run that writes
 * or keeps it. Unknown (no answer and nothing kept) is off, and the summary says so.
 *
 * Run elevated by an Intune Win32 app or a Group Policy computer startup
 * script (`Install-GovernAgents.ps1`), it puts the signed binary in `<ProgramFiles>\GovernAgents\`, the machine config, the
 * keys and the fleet token under `<ProgramData>\GovernAgents\` with DACLs a standard user cannot change, enrolls one agent
 * per account with a user profile, registers `governagentsd` as a per-user service and the sign-in task that enrolls later
 * accounts (`--enroll-new`). `--fleet-token-file <path>` reads the token from a file (the payloads never put it on a
 * command line; it works on macOS and Linux too). `--print-mdm --os windows --out <dir> [--binary <exe>]` writes the
 * Windows deployment folder (`../managed/mdm.ts`). The options that are not on Windows refuse there: `--daemon-user`, `--sandbox` and `--exec-wrapper`, `--user` (every profile).
 *
 * Open source (`packages/cli`): HTTP only, no tenant or database code.
 */
import { createHash } from 'node:crypto';
import { hostname as osHostname } from 'node:os';
import { closeSync, fstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync, mkdirSync, writeFileSync, existsSync } from 'node:fs';
import * as path from 'node:path';
import { isSwyToken } from '@governagents/agent-identity/token-family';
import { MANAGED_BINARY, egressAllowedDomain } from '@governagents/connectors';
import { realDoctorFs, type DoctorFs } from '../doctor/context';
import { MANAGED_CONFIG_PATH } from '../hook/config';
import { deviceBaseUrl } from '../login/device';
import { readGitEmail, readOwnedFile, realAccountSystem, resolveAccounts, type AccountSystem, type ManagedAccount, type ReadOwnedFile } from '../managed/accounts';
import { managedRulesLines, realRunAs, writeManagedUserRules, type ManagedRulesAccountSummary, type RunAs } from '../managed/rules';
import { existingAccountAgents, managedConfigText, renderManagedConfig, sameWorkspace, type ManagedAccountAgents, type ManagedRuntimeAgent } from '../managed/config';
import { bundleSigningKey, discardPendingKey, ensureManagedMachineId, existingPublicKey, fleetEnroll, generatePendingKey, installPendingKey, readStoredFleetToken, storeFleetToken, type PendingManagedKey, type TransportOptions } from '../managed/enroll';
// The separate daemon user.
import { installDaemonUser, readExistingDaemonConfig, resolveDaemonUser, type DaemonAccountKeys, type DaemonUser, type DaemonUserSummary } from '../managed/daemon-user';
import { MANAGED_DAEMON_CONFIG_PATH, MANAGED_DAEMON_KEY_MODE, MANAGED_DAEMON_KEYS_DIR, type DaemonKeyEntry, type ManagedDaemonConfig } from '../daemon/system-config';
import { detectManagedVscode, parseVscodeBlock, readVscodeCoverageState, storeVscodeCoverageState } from '../managed/vscode';
import { platformFor, type PlatformTable } from '../platform/index';
import { buildInfo } from '../version';
import { atomicWriteFile, defaultExec, installedBinary, WriterError } from '../writers/common';
import { directoryChain, ensureDirectories, isManagedRuntime, MANAGED_LABELS, MANAGED_RUNTIMES, managedWriterFor, readSystemFile, sysPath, withManagedLock, writeSystemFile, type ManagedCoverage, type ManagedInstallOptions, type ManagedRuntime, type ManagedWriterEnv, type VscodeCoverageOptions, type VscodePresence } from '../writers/managed/index';
import type { ExecFn, VerifyCheck } from '../writers/types';
// The tier summary and the MDM payloads.
import { isMdmOs, isMdmPayloadId, runPrintMdm, type MdmOs, type MdmPayloadId, type PrintMdmWindowsDeps } from '../managed/mdm';
// The Windows managed install.
import type { WindowsManagedHost } from '../managed/windows-install';
import { WINDOWS_PUBLISHER_SUBJECT } from '../release/windows-publisher';
import { tierSummary, tierSummaryLines, type TierSummary } from '../managed/tier-summary';

/** Installed, but Claude Code needs the admin step the summary prints (server-managed settings, an MDM profile, …). */
export const EXIT_CLAUDE_SERVER_MANAGED = 3;
/** The mode of the managed binary: root-owned, runnable by every account. */
export const MANAGED_BINARY_MODE = 0o755;

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

export interface InstallFlags {
  managed: boolean;
  fleetToken: string | null;
  url: string | null;
  tenant: string | null;
  users: string[];
  runtimes: ManagedRuntime[] | null;
  json: boolean;
  claudeServerManaged: boolean;
  gitEmail: boolean;
  proxy: string | null;
  caFile: string | null;
  offlineMode: 'bounded' | 'fail-closed' | null;
  offlineStale: 'reads' | 'deny-all' | null;
  /** Claude Code's managed sandbox (`--sandbox` with `--egress-host`), or `--no-sandbox` to take it out. */
  sandbox: boolean;
  noSandbox: boolean;
  egressHost: string | null;
  /** `--print-mdm [<id>]` prints the generated MDM payloads (all, or one) and writes nothing. */
  printMdm: boolean;
  mdmPayload: MdmPayloadId | null;
  /** 7.5.1: run the lease daemon as this separate OS user, its socket limited to `daemonGroup` (else its primary group). */
  daemonUser: string | null;
  daemonGroup: string | null;
  /** The fleet token from a file (never on a command line); with `--print-mdm --out`, copied into the package. */
  fleetTokenFile: string | null;
  /** The Windows sign-in task's run: enroll the accounts that have no agent yet. */
  enrollNew: boolean;
  /** With `--print-mdm`: one OS's payloads, the Windows package folder, and the Windows binary it pins. */
  os: MdmOs | null;
  out: string | null;
  binary: string | null;
  /** `--no-rules` skips writing each account's user-scope agent rules. */
  noRules: boolean;
}

/** The flags, or null for words this command does not know. */
export function parseInstallArgs(args: readonly string[]): InstallFlags | null {
  const f: InstallFlags = { managed: false, fleetToken: null, url: null, tenant: null, users: [], runtimes: null, json: false, claudeServerManaged: false, gitEmail: true, proxy: null, caFile: null, offlineMode: null, offlineStale: null, sandbox: false, noSandbox: false, egressHost: null, printMdm: false, mdmPayload: null, daemonUser: null, daemonGroup: null, fleetTokenFile: null, enrollNew: false, os: null, out: null, binary: null, noRules: false };
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const value = (): string | null => { const v = args[i + 1]; if (v === undefined || v.startsWith('--')) return null; i++; return v; };
    switch (a) {
      case '--managed': f.managed = true; break;
      case '--json': f.json = true; break;
      case '--claude-server-managed': f.claudeServerManaged = true; break;
      case '--no-git-email': f.gitEmail = false; break;
      case '--fleet-token': { const v = value(); if (!v) return null; f.fleetToken = v; break; }
      case '--url': { const v = value(); if (!v) return null; f.url = v; break; }
      case '--tenant': { const v = value(); if (!v) return null; f.tenant = v; break; }
      case '--proxy': { const v = value(); if (!v) return null; f.proxy = v; break; }
      case '--ca-file': { const v = value(); if (!v) return null; f.caFile = v; break; }
      case '--user': { const v = value(); if (!v) return null; f.users.push(...v.split(',').map((x) => x.trim()).filter(Boolean)); break; }
      case '--runtime': {
        const v = value();
        if (!v) return null;
        const list = v.split(',').map((x) => x.trim()).filter(Boolean);
        if (!list.length || !list.every(isManagedRuntime)) return null;
        f.runtimes = [...new Set([...(f.runtimes ?? []), ...list])] as ManagedRuntime[];
        break;
      }
      case '--offline-mode': { const v = value(); if (v !== 'bounded' && v !== 'fail-closed') return null; f.offlineMode = v; break; }
      case '--offline-stale': { const v = value(); if (v !== 'reads' && v !== 'deny-all') return null; f.offlineStale = v; break; }
      // There is no `--exec-wrapper`: the CLAUDE_CODE_SHELL_PREFIX spike has not passed (`SHELL_PREFIX_SPIKE`).
      case '--sandbox': f.sandbox = true; break;
      case '--no-sandbox': f.noSandbox = true; break;
      case '--egress-host': { const v = value(); if (!v) return null; f.egressHost = v; break; }
      // An id after it prints that payload's content alone.
      case '--print-mdm': { f.printMdm = true; const v = value(); if (v !== null) { if (!isMdmPayloadId(v)) return null; f.mdmPayload = v; } break; }
      // 7.5.1: the separate daemon user (macOS and Linux).
      case '--daemon-user': { const v = value(); if (!v) return null; f.daemonUser = v; break; }
      case '--daemon-group': { const v = value(); if (!v) return null; f.daemonGroup = v; break; }
      
      case '--fleet-token-file': { const v = value(); if (!v) return null; f.fleetTokenFile = v; break; }
      case '--enroll-new': f.enrollNew = true; break;
      case '--os': { const v = value(); if (!isMdmOs(v)) return null; f.os = v; break; }
      case '--out': { const v = value(); if (!v) return null; f.out = v; break; }
      case '--binary': { const v = value(); if (!v) return null; f.binary = v; break; }
      case '--no-rules': f.noRules = true; break;
      default: return null;
    }
  }
  return f;
}

/**
 * The sandbox option the writers get, or why the flags cannot be used together: `--sandbox` needs `--egress-host`
 * (the tenant's egress host, never guessed), names Claude Code among the runtimes, and is not `--no-sandbox` too.
 */
export function sandboxOption(f: Pick<InstallFlags, 'sandbox' | 'noSandbox' | 'egressHost' | 'runtimes'>): { ok: true; option: ManagedInstallOptions['claudeSandbox'] } | { ok: false; reason: string } {
  if (f.sandbox && f.noSandbox) return { ok: false, reason: '--sandbox and --no-sandbox contradict each other' };
  if (f.egressHost && !f.sandbox) return { ok: false, reason: '--egress-host goes with --sandbox (the one host Claude Code\'s sandbox lets network reach)' };
  if ((f.sandbox || f.noSandbox) && f.runtimes && !f.runtimes.includes('claude-code')) return { ok: false, reason: `${f.sandbox ? '--sandbox' : '--no-sandbox'} is Claude Code's managed sandbox, and --runtime does not name claude-code (no equivalent is claimed for ChatGPT (Codex) or Copilot)` };
  if (f.noSandbox) return { ok: true, option: { state: 'off' } };
  if (!f.sandbox) return { ok: true, option: undefined };
  if (!f.egressHost) return { ok: false, reason: '--sandbox needs --egress-host <your tenant egress host> (<workspace>.<egress domain>, or a dedicated deployment\'s host): the only host sandboxed commands may reach' };
  const d = egressAllowedDomain(f.egressHost);
  if (!d.ok) return { ok: false, reason: `--egress-host: ${d.reason}` };
  return { ok: true, option: { state: 'on', allowedDomain: d.entry, egressOrigin: d.origin } };
}

/** The note for an egress host that is the workspace's own API host, or not the tenant's: the shared host lets another tenant's key out. */
export function sharedEgressHostNote(option: ManagedInstallOptions['claudeSandbox'], apiUrls: ReadonlyArray<string | null>, tenant: string): string | null {
  if (!option || option.state !== 'on') return null;
  const egress = new URL(option.egressOrigin).hostname.toLowerCase();
  const shared = apiUrls.some((u) => { try { return u !== null && new URL(u).hostname.toLowerCase() === egress; } catch { return false; } });
  if (!shared && egress.split('.')[0] === tenant) return null;
  return shared
    ? `The sandbox's egress host ${egress} is the workspace's API host. On a shared multi-tenant host every tenant's routes answer, so a sandboxed command holding another tenant's agent key can still send data out through that tenant's egress: network is not a T1 boundary there. Use your tenant egress host (${tenant}.<egress domain>, SWAYANTRA_EGRESS_HOST_SUFFIX) or a dedicated deployment's host.`
    : `The sandbox's egress host ${egress} does not start with the workspace slug (${tenant}): network is T1 only on your tenant egress host (${tenant}.<egress domain>) or a dedicated deployment's host, never a shared multi-tenant host.`;
}

export interface InstallDeps {
  out: (line: string) => void;
  err: (line: string) => void;
  /** `''` on a real machine; tests run every machine-wide path under a temporary directory. */
  root: string;
  euid: number | null;
  platform: string;
  table: () => PlatformTable;
  fs: DoctorFs;
  exec: ExecFn;
  fetch: typeof fetch;
  /** The running release binary (`realpath(process.execPath)` of a compiled build); null in a source run. */
  sourceBinary: string | null;
  accounts: AccountSystem;
  /** Reads a file an account owns (its git config), never through a symbolic link. */
  readOwned: ReadOwnedFile;
  chown?: (p: string, uid: number, gid: number) => void;
  hostname: string;
  arch: string;
  now: () => Date;
  /** VS Code on this machine (the runtime table, read under `root`). */
  detectVscode: (env: ManagedWriterEnv, accounts: readonly ManagedAccount[]) => VscodePresence;
  /** This build's version, which the VS Code plugin's `plugin.json` carries. */
  buildVersion: () => string;
  /** Reads `--fleet-token-file` and `--ca-file` on Windows (at most `max` bytes, a regular file). */
  readFile: (file: string, max: number) => string;
  /** The Windows machine (`../managed/windows-managed-ffi.ts` on a Windows host; tests pass a fake). */
  windowsHost?: () => Promise<WindowsManagedHost>;
  /** What `--print-mdm --os windows` pins and writes with. */
  windowsPrint: PrintMdmWindowsDeps;
  /** Runs the installed binary as an account (the per-user agent rules step). */
  runAs: RunAs;
}

/** At most `max` bytes of a regular file (the token, CA and binary files), checked on the open descriptor. */
export function readBoundedBytes(file: string, max: number): Uint8Array {
  const fd = openSync(file, 'r');
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`${file} is not a regular file`);
    if (st.size > max) throw new Error(`${file} is larger than ${max} bytes`);
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) { const n = readSync(fd, buf, off, st.size - off, off); if (n <= 0) break; off += n; }
    return new Uint8Array(buf.subarray(0, off));
  } finally {
    closeSync(fd);
  }
}

/** The same, as text. */
export const readBoundedFile = (file: string, max: number): string => Buffer.from(readBoundedBytes(file, max)).toString('utf8');

/** The package build's file access (the admin's own folder, so plain `node:fs`). */
export function realWindowsPrintDeps(): PrintMdmWindowsDeps {
  const compiled = buildInfo().compiled;
  return {
    publisher: WINDOWS_PUBLISHER_SUBJECT,
    version: buildInfo().version,
    selfBinary: process.platform === 'win32' && compiled ? installedBinary() : null,
    readFile: readBoundedBytes,
    emptyOrMissing: (dir) => !existsSync(dir) || readdirSync(dir).length === 0,
    writePackage: (dir, files) => {
      mkdirSync(dir, { recursive: true });
      // POSIX modes do not restrict Windows reads. Secure the parent before any token bytes
      // are written, so new files inherit the user-and-SYSTEM DACL from their creation.
      const win = process.platform === 'win32' ? (require('../platform/windows') as typeof import('../platform/windows')).windowsPlatform({ win32: (require('../platform/win32-ffi') as typeof import('../platform/win32-ffi')).loadWin32() }) : null;
      win?.restrictToCurrentUser(dir);
      for (const f of files) {
        const file = path.join(dir, f.name);
        writeFileSync(file, f.bytes, { mode: f.secret ? 0o600 : 0o644, flag: 'wx' });
        if (f.secret) win?.restrictToCurrentUser(file);
      }
    },
  };
}

export function installDeps(over: Partial<InstallDeps> = {}): InstallDeps {
  return {
    out: (l) => process.stdout.write(`${l}\n`),
    err: (l) => process.stderr.write(`${l}\n`),
    root: '',
    euid: typeof process.geteuid === 'function' ? process.geteuid() : null,
    platform: process.platform,
    table: () => platformFor(),
    fs: realDoctorFs,
    exec: defaultExec,
    fetch: ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init)) as typeof fetch,
    sourceBinary: installedBinary(),
    accounts: realAccountSystem(),
    readOwned: readOwnedFile,
    hostname: osHostname(),
    arch: process.arch,
    now: () => new Date(),
    detectVscode: (env, accounts) => detectManagedVscode(env, accounts, { pathVar: process.env.PATH ?? null }),
    buildVersion: () => buildInfo().version,
    readFile: readBoundedFile,
    windowsPrint: realWindowsPrintDeps(),
    runAs: realRunAs,
    ...over,
  };
}

/* ---------------------------------------------------------------- summary */

export interface AccountSummary {
  osUser: string;
  status: 'enrolled' | 'already-enrolled' | 'failed';
  agents: Array<{ runtime: string; agentId: string; slug: string | null; created: boolean }>;
  detail?: string;
  upgradeUrl?: string;
}

export interface RuntimeInstallSummary {
  runtime: ManagedRuntime;
  label: string;
  status: 'written' | 'unchanged' | 'admin-step' | 'failed' | 'skipped';
  files: string[];
  coverage: ManagedCoverage | null;
  /** Checks `verify` failed after the write. */
  problems: string[];
  notes: string[];
  detail?: string;
}

export interface InstallSummary {
  install: 1;
  ok: boolean;
  exitCode: number;
  tenant: string;
  url: string | null;
  machineId: string | null;
  binary: { path: string; status: 'installed' | 'unchanged' | 'failed'; detail?: string };
  config: { path: string; status: 'written' | 'unchanged' | 'failed' | 'not-written'; detail?: string };
  accounts: AccountSummary[];
  runtimes: RuntimeInstallSummary[];
  notes: string[];
  /** VS Code, when the run asked for it (present only then). */
  vscode?: VscodeInstallSummary;
  /** The tier each runtime written reached, as the guarantee matrix measured it ("expected, unconfirmed" otherwise). */
  tiers?: TierSummary;
  /** The workspace's Copilot coverage opt-in as this run used it (`known: false`: no answer and nothing kept, so off). */
  copilotCoverage?: { on: boolean; known: boolean; receivedAt: string | null };
  /** 7.5.1: the separate daemon user, when this run set it up (present only then). */
  daemon?: DaemonUserSummary;
  /** Each account's user-scope agent rules (absent with `--no-rules` or when nothing was enrolled). */
  rules?: ManagedRulesAccountSummary[];
}

/** What the installer found of VS Code, the coverage options it used, and the accounts the plan refused it for. */
export interface VscodeInstallSummary {
  found: boolean;
  version: string | null;
  detail: string;
  notes: string[];
  coverage: VscodeCoverageOptions | null;
  refused: Array<{ osUser: string; detail: string; upgradeUrl?: string }>;
}

/** Every summary ends with what the developer does next and what the install does not promise. */
export const INSTALL_CLOSING_NOTES: readonly string[] = Object.freeze([
  'Each developer runs `governagents init` as their own account to become the owner of their agents on this machine; until then the agents cannot raise approvals, and their gated calls are denied.',
  'A developer with local admin rights can remove a managed install: withhold admin rights from the accounts it covers.',
  'Every account on this machine is covered by the managed hooks; an account with no entry in /etc/governagents/config.json has every governed call denied.',
]);

/**
 * The tier summary for the runtimes this run wrote (`../managed/tier-summary.ts`). The installer reads no runtime
 * version (it never runs a program an account could replace), a Claude Code that needs the admin step is not covered, and
 * Copilot CLI's native floor is there only with the Copilot coverage opt-in. VS Code gets a line per route this run
 * set up (the plugin, and the Agent Host with the Copilot coverage opt-in), with the version the detection read where
 * that was safe, and only when VS Code was found.
 */
export function installTiers(s: Pick<InstallSummary, 'runtimes'>, platform: string, options: ManagedInstallOptions | undefined): TierSummary {
  const done = s.runtimes.filter((r) => (r.status === 'written' || r.status === 'unchanged' || r.status === 'admin-step') && (r.runtime !== 'copilot-vscode' || options?.vscode?.presence.installed === true));
  return tierSummary({
    platform,
    runtimes: done.map((r) => (r.runtime === 'copilot-vscode'
      ? { runtime: r.runtime, version: options?.vscode?.presence.version ?? null, vscodeRoutes: options?.copilotCoverage === true ? ['plugin', 'agent-host'] as const : ['plugin'] as const }
      : { runtime: r.runtime, version: null, covered: r.status !== 'admin-step', ...(r.runtime === 'copilot-cli' ? { floorWritten: options?.copilotCoverage === true } : {}) })),
  });
}

function summaryLines(s: InstallSummary): string[] {
  const lines: string[] = [];
  lines.push(s.ok ? `Govern Agents managed install for ${s.tenant}${s.url ? ` at ${new URL(s.url).host}` : ''}${s.exitCode === EXIT_CLAUDE_SERVER_MANAGED ? ' (Claude Code needs an admin step, below)' : ''}:` : `Govern Agents managed install for ${s.tenant} did not finish:`);
  lines.push(`- binary ${s.binary.path}: ${s.binary.status}${s.binary.detail ? ` (${s.binary.detail})` : ''}`);
  lines.push(`- configuration ${s.config.path}: ${s.config.status}${s.machineId ? `, machine ${s.machineId}` : ''}${s.config.detail ? ` (${s.config.detail})` : ''}`);
  for (const a of s.accounts) {
    lines.push(`- account ${a.osUser}: ${a.status === 'failed' ? `failed: ${a.detail}` : `${a.status} (${a.agents.map((x) => `${x.runtime} ${x.slug ?? x.agentId}`).join(', ')})`}${a.upgradeUrl ? ` (${a.upgradeUrl})` : ''}`);
  }
  if (s.vscode) {
    lines.push(`- VS Code on this machine: ${s.vscode.detail}`);
    for (const n of s.vscode.notes) lines.push(`    note: ${n}`);
    for (const x of s.vscode.refused) lines.push(`    skipped for ${x.osUser}: ${x.detail}${x.upgradeUrl ? ` (${x.upgradeUrl})` : ''}`);
  }
  // 7.5.1: the separate daemon user.
  if (s.daemon) {
    const dm = s.daemon;
    lines.push(`- lease daemon as ${dm.user} (uid ${dm.uid}), socket ${dm.socket} in group ${dm.group}: ${dm.status}${dm.detail ? ` (${dm.detail})` : ''}`);
    for (const k of dm.keys) lines.push(`    daemon key ${k.osUser} ${k.runtime}: ${k.status} ${k.keyPath}`);
    for (const p of dm.problems) lines.push(`    problem: ${p}`);
    for (const n of dm.notes) lines.push(`    note: ${n}`);
  }
  for (const r of s.runtimes) {
    lines.push(`- ${r.label}: ${r.status}${r.files.length ? ` ${r.files.join(', ')}` : ''}${r.detail ? `: ${r.detail}` : ''}`);
    if (r.coverage?.state === 'admin-step') {
      lines.push(`    NOT COVERED by the drop-in: ${r.coverage.detail}`);
      for (const step of r.coverage.steps) for (const [i, l] of step.split('\n').entries()) lines.push(`    ${i === 0 ? '* ' : '  '}${l}`);
    }
    for (const p of r.problems) lines.push(`    problem: ${p}`);
    for (const n of r.notes) lines.push(`    note: ${n}`);
  }
  if (s.rules) lines.push(...managedRulesLines(s.rules));
  // The tier each runtime reached, as the guarantee matrix measured it (the closing notes carry the admin caveat).
  if (s.tiers?.lines.length) lines.push(...tierSummaryLines(s.tiers, { caveat: false }));
  for (const n of s.notes) lines.push(n);
  return lines;
}

/* -------------------------------------------------------------------- run */

const problemText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The release binary in place: copied when its hash differs, root-owned 0755. */
function installBinary(env: ManagedWriterEnv, source: string | null): InstallSummary['binary'] {
  const target = env.binary;
  const unsafe = directoryChain(env, target);
  if (unsafe.length) return { path: target, status: 'failed', detail: `${unsafe[0]!.path} is ${unsafe[0]!.problem}, so a user could replace the binary every managed hook runs; nothing was installed (${unsafe[0]!.fix})` };
  const sha = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');
  let have: string | null = null;
  try { have = sha(sysPath(env, target)); } catch { have = null; }
  if (!source) {
    if (have) return { path: target, status: 'unchanged', detail: 'run from source: the installed binary was kept' };
    return { path: target, status: 'failed', detail: 'run this from the released governagents binary (a source run has no binary to install)' };
  }
  let real: string;
  try { real = realpathSync(source); } catch (e) { return { path: target, status: 'failed', detail: `cannot read ${source}: ${problemText(e)}` }; }
  if (real === sysPath(env, target)) return { path: target, status: 'unchanged' };
  const want = sha(real);
  if (have === want) return { path: target, status: 'unchanged' };
  ensureDirectories(env, target);
  atomicWriteFile(sysPath(env, target), readFileSync(real), { mode: MANAGED_BINARY_MODE });
  if (sha(sysPath(env, target)) !== want) return { path: target, status: 'failed', detail: `the copy at ${target} does not hash to ${real}` };
  return { path: target, status: 'installed' };
}

/** Reads `--ca-file` once (a PEM bundle), for the installer's own requests and the hook's `caFile`. */
function readCa(file: string | null): { ca: string[]; error: string | null } {
  if (!file) return { ca: [], error: null };
  if (!path.isAbsolute(file)) return { ca: [], error: '--ca-file must be an absolute path' };
  try {
    const certs = readFileSync(file, 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
    return certs.length ? { ca: certs, error: null } : { ca: [], error: `${file} holds no PEM certificate` };
  } catch (e) {
    return { ca: [], error: `cannot read ${file}: ${problemText(e)}` };
  }
}

export async function installMain(args: readonly string[], over: Partial<InstallDeps> = {}): Promise<number | 'usage'> {
  const d = installDeps(over);
  const fail = (msg: string) => { d.err(`governagents install: ${msg}`); return 1; };
  // Not a flag anywhere (the spike has not passed); on Windows it is not offered at all.
  if (d.platform === 'win32' && args.includes('--managed') && args.includes('--exec-wrapper') && !args.includes('--print-mdm')) return fail('--sandbox and --exec-wrapper are not offered on Windows: Claude Code\'s managed sandbox and the command-path wrapper are macOS and Linux only');
  const f = parseInstallArgs(args);
  if (!f) return 'usage';
  if (!f.managed) return fail('only the managed install is a command: pass --managed (a developer installs with the install line, then governagents init)');
  // The MDM payloads are printed, not installed: no root, no token, nothing written or sent. The VS Code
  // ones are per workspace (--tenant, else the one the installer kept VS Code coverage options for). --os, and the
  // Windows deployment folder (--out), pinned to the signed Windows binary.
  if (f.printMdm) return runPrintMdm({ root: d.root, tenant: f.tenant, id: f.mdmPayload, json: f.json, out: d.out, err: d.err, os: f.os, url: f.url, binary: f.binary, outDir: f.out, fleetTokenFile: f.fleetTokenFile, windows: d.windowsPrint });
  if (f.os || f.out || f.binary) return fail('--os, --out and --binary go with --print-mdm (they build the MDM payloads and the Windows deployment folder)');
  // The Windows managed install; the options that are not on Windows refuse there with the reason.
  if (d.platform === 'win32') {
    if (f.daemonUser || f.daemonGroup) return fail('--daemon-user is not supported on Windows: a separate daemon user is macOS and Linux only; on Windows governagentsd runs as each user, on a named pipe only that user can open');
    if (f.sandbox || f.noSandbox || f.egressHost) return fail('--sandbox and --exec-wrapper are not offered on Windows: Claude Code\'s managed sandbox and the command-path wrapper are macOS and Linux only');
    if (f.users.length) return fail('--user is not used on Windows: every account with a user profile is enrolled (local, Active Directory and Entra ID users), and accounts that sign in later by the sign-in task ()');
    return windowsInstall(d, f);
  }
  if (f.enrollNew) return fail('--enroll-new is the Windows sign-in task\'s run; on macOS and Linux your MDM runs the installer again with --user');
  if (d.euid !== 0) return fail('--managed must run as root (your MDM runs it so, or sudo): it writes machine-wide files a developer cannot change');
  let table: PlatformTable;
  try { table = d.table(); } catch (e) { return fail(problemText(e)); }
  const origin = f.url ? deviceBaseUrl(f.url) : null;
  if (!origin) return fail('pass --url https://<your Govern Agents address> (https; plain http only to localhost)');
  if (!f.tenant || !SLUG_RE.test(f.tenant)) return fail('pass --tenant <workspace slug>');
  if (f.proxy && !/^http:\/\/[^/@\s]+:\d+\/?$/.test(f.proxy)) return fail('--proxy must be an http://host:port origin, without credentials');
  const ca = readCa(f.caFile);
  if (ca.error) return fail(ca.error);
  const t: TransportOptions = { ca: ca.ca, proxy: f.proxy };
  const sandbox = sandboxOption(f);
  if (!sandbox.ok) return fail(sandbox.reason);
  const env: ManagedWriterEnv = { root: d.root, platform: table, binary: MANAGED_BINARY, fs: d.fs, exec: d.exec, accounts: [], options: { claudeServerManaged: f.claudeServerManaged, ...(sandbox.option ? { claudeSandbox: sandbox.option } : {}) }, now: d.now };
  let fileToken: string | null = null;
  if (f.fleetTokenFile) {
    try { fileToken = d.readFile(f.fleetTokenFile, 4096).trim() || null; } catch (e) { return fail(`cannot read the fleet token file ${f.fleetTokenFile} (${problemText(e).replace(/swyf_[A-Za-z0-9_-]+/g, 'swyf_…')})`); }
    if (!fileToken) return fail(`${f.fleetTokenFile} is empty`);
  }
  const token = fileToken ?? f.fleetToken ?? readStoredFleetToken(env);
  if (!token) return fail('pass --fleet-token-file <path> or --fleet-token <swyf_…> (an admin makes one in the console: Agents, Machines)');
  if (!isSwyToken(token, 'fleet')) return fail('the fleet token is not a Govern Agents fleet token (swyf_…); nothing was written');
  const resolved = resolveAccounts(f.users, d.accounts);
  if (!resolved.ok) return fail(resolved.reason);
  const accounts = resolved.accounts;
  env.accounts = accounts.map((a) => ({ name: a.name, home: a.home }));
  // 7.5.1: the separate daemon user, named now or kept from the daemon file for the same workspace; refused before anything is written.
  if (f.daemonGroup && !f.daemonUser) return fail('--daemon-group goes with --daemon-user (the group the lease daemon\'s socket is limited to)');
  const daemonPlan = planDaemonUser(d, f, env, accounts, origin);
  if (!daemonPlan.ok) return fail(daemonPlan.reason);
  // VS Code joins only when the runtime table finds it on this machine.
  const requested = f.runtimes ?? [...MANAGED_RUNTIMES];
  const vscode = requested.includes('copilot-vscode') ? d.detectVscode(env, accounts) : null;
  const runtimes = vscode && !vscode.installed ? requested.filter((r) => r !== 'copilot-vscode') : requested;
  if (vscode) env.options = { ...env.options, vscode: { presence: vscode, pluginVersion: d.buildVersion(), coverage: null } };
  if (runtimes.length === 0) return fail('--runtime names only copilot-vscode, and VS Code is not installed on this machine (the runtime table found no code launcher, app or VS Code settings directory); nothing was written');

  let summary: InstallSummary;
  try {
    summary = await withManagedLock(env, 'install', () => run(d, f, env, { origin, tenant: f.tenant!, token, accounts, runtimes, transport: t, vscode, daemon: daemonPlan.daemon, existingDaemon: daemonPlan.existing }));
  } catch (e) {
    return fail(problemText(e));
  }
  // An egress host that is the shared API host, or not the tenant's, is not a T1 boundary; the summary says so.
  const shared = sharedEgressHostNote(sandbox.option, [origin, summary.url], f.tenant);
  if (shared) summary.notes.unshift(shared);
  if (f.json) d.out(JSON.stringify(summary));
  else for (const l of summaryLines(summary)) d.out(l);
  return summary.exitCode;
}

/** `install --managed [--enroll-new]` on Windows, through the Windows machine (`../managed/windows-install.ts`). */
async function windowsInstall(d: InstallDeps, f: InstallFlags): Promise<number> {
  const fail = (msg: string) => { d.err(`governagents install: ${msg}`); return 1; };
  let host: WindowsManagedHost;
  try {
    host = d.windowsHost ? await d.windowsHost() : await (await import('../managed/windows-managed-ffi')).windowsManagedHost();
  } catch (e) {
    return fail(`the Windows platform layer did not load (${problemText(e).replace(/^(?:governagents|swayantra)[^:]*: /, '')}); nothing was written`);
  }
  const { runWindowsManagedInstall, windowsSummaryLines } = await import('../managed/windows-install');
  const r = await runWindowsManagedInstall(host, { fetch: d.fetch, sourceBinary: d.sourceBinary, hostname: d.hostname, arch: d.arch, now: d.now, readFile: d.readFile, buildVersion: d.buildVersion() }, {
    url: f.url, tenant: f.tenant, fleetToken: f.fleetToken, fleetTokenFile: f.fleetTokenFile, runtimes: f.runtimes, gitEmail: f.gitEmail,
    proxy: f.proxy, caFile: f.caFile, offlineMode: f.offlineMode, offlineStale: f.offlineStale, enrollNew: f.enrollNew,
  });
  if ('refused' in r) return fail(r.refused);
  if (f.json) d.out(JSON.stringify(r));
  else for (const l of windowsSummaryLines(r)) d.out(l);
  return r.exitCode;
}

interface RunInput {
  origin: string;
  tenant: string;
  token: string;
  accounts: ManagedAccount[];
  runtimes: ManagedRuntime[];
  transport: TransportOptions;
  /** VS Code as detected, when the run asked for it. */
  vscode: VscodePresence | null;
  /** 7.5.1: the separate daemon user (null: none), and the daemon file of the same workspace an earlier run wrote. */
  daemon: DaemonUser | null;
  existingDaemon: ManagedDaemonConfig | null;
}

/**
 * 7.5.1: the daemon user this run sets up: `--daemon-user`, else the one the daemon file names for the same workspace (a
 * repeat MDM run without the flag keeps it, as it keeps the fleet token). It must not be an account the managed hooks
 * cover, in this run or kept in the managed config. Nothing is written here.
 */
function planDaemonUser(d: InstallDeps, f: InstallFlags, env: ManagedWriterEnv, accounts: readonly ManagedAccount[], origin: string): { ok: true; daemon: DaemonUser | null; existing: ManagedDaemonConfig | null } | { ok: false; reason: string } {
  let config: Record<string, unknown> | null = null;
  try { const c = readSystemFile(env, MANAGED_CONFIG_PATH); config = c.text === null ? null : (JSON.parse(c.text) as Record<string, unknown>); } catch { config = null; }
  const same = sameWorkspace(config, f.tenant!, origin);
  const daemonFile = readExistingDaemonConfig(env);
  const existing = same && daemonFile && daemonFile.tenant === f.tenant ? daemonFile : null;
  const want = f.daemonUser ? { user: f.daemonUser, group: f.daemonGroup } : existing ? { user: existing.user, group: existing.group } : null;
  if (!want) return { ok: true, daemon: null, existing };
  if (d.platform !== 'darwin' && d.platform !== 'linux') return { ok: false, reason: `--daemon-user is macOS and Linux only (${d.platform})` };
  const kept = same && config && typeof config.agents === 'object' && config.agents !== null ? Object.keys(config.agents) : [];
  const keptUids = existing ? Object.values(existing.accounts).map((a) => a.uid) : [];
  const r = resolveDaemonUser(want, d.accounts, { names: [...accounts.map((a) => a.name), ...kept], uids: [...accounts.map((a) => a.uid), ...keptUids] });
  if (!r.ok) return { ok: false, reason: `${r.reason}${f.daemonUser ? '' : ` (the daemon user kept from ${MANAGED_DAEMON_CONFIG_PATH})`}; nothing was written` };
  return { ok: true, daemon: r.value, existing };
}

async function run(d: InstallDeps, f: InstallFlags, env: ManagedWriterEnv, x: RunInput): Promise<InstallSummary> {
  const summary: InstallSummary = { install: 1, ok: false, exitCode: 1, tenant: x.tenant, url: null, machineId: null, binary: { path: env.binary, status: 'failed' }, config: { path: MANAGED_CONFIG_PATH, status: 'not-written' }, accounts: [], runtimes: [], notes: [] };
  // What was found of VS Code; the enroll answer's VS Code coverage options, the last one that had them.
  if (x.vscode) summary.vscode = { found: x.vscode.installed, version: x.vscode.version, detail: x.vscode.installed ? `found (${x.vscode.found.join(', ')}), version ${x.vscode.version ?? 'unknown'}` : 'not installed (the runtime table found no code launcher, app or VS Code settings directory): no VS Code agent is enrolled and no plugin is written', notes: [...x.vscode.notes], coverage: null, refused: [] };
  let vscodeAnswer: unknown;
  const finish = (): InstallSummary => {
    const failed = summary.binary.status === 'failed' || summary.config.status === 'failed' || summary.config.status === 'not-written' || summary.accounts.some((a) => a.status === 'failed') || summary.runtimes.some((r) => r.status === 'failed') || summary.daemon?.status === 'failed';
    summary.ok = !failed;
    summary.exitCode = failed ? 1 : summary.runtimes.some((r) => r.status === 'admin-step') ? EXIT_CLAUDE_SERVER_MANAGED : 0;
    summary.tiers = installTiers(summary, d.platform, env.options);
    summary.notes.push(...INSTALL_CLOSING_NOTES);
    return summary;
  };

  // 2. The binary.
  try { summary.binary = installBinary(env, d.sourceBinary); } catch (e) { summary.binary = { path: env.binary, status: 'failed', detail: problemText(e) }; }
  if (summary.binary.status === 'failed') return finish();

  // 3. The fleet token and the machine id, root-only.
  storeFleetToken(env, x.token);
  const machine = ensureManagedMachineId(env);

  // 4. Enrollment, one call per account.
  const host = new URL(x.origin).host;
  let existing: Record<string, unknown> | null = null;
  try { const c = readSystemFile(env, MANAGED_CONFIG_PATH); existing = c.text === null ? null : (JSON.parse(c.text) as Record<string, unknown>); } catch { existing = null; }
  const same = sameWorkspace(existing, x.tenant, x.origin);
  if (existing && !same) summary.notes.push(`${MANAGED_CONFIG_PATH} was for another workspace or host (${String(existing.tenant)} at ${String(existing.pinnedHost)}); it is replaced, and its accounts' agents are not kept.`);
  let machineId: string | null = same && typeof existing?.machineId === 'string' ? existing.machineId : null;
  let apiBase: string | null = same && typeof existing?.url === 'string' ? deviceBaseUrl(existing.url) : null;
  const entries: ManagedAccountAgents[] = [];
  let firstSigner: { agentId: string; keyId: string | null; keyPath: string } | null = null;
  // An account keeps the agents of runtimes this run does not name (`--runtime`), in the order they were enrolled.
  const merged = (had: Record<string, ManagedRuntimeAgent>, now: ReadonlyArray<{ runtime: string; agent: ManagedRuntimeAgent }>) => {
    const out = new Map<string, ManagedRuntimeAgent>(Object.entries(had));
    for (const r of now) out.set(r.runtime, r.agent);
    return [...out.entries()].map(([runtime, agent]) => ({ runtime, agent }));
  };
  // 7.5.1: each account's daemon keys, as this run leaves them (kept ones for the same agents, then this run's).
  const daemonAccounts: DaemonAccountKeys[] = [];
  const keptDaemonKeys = (osUser: string, agents: Record<string, ManagedRuntimeAgent>): Record<string, DaemonKeyEntry> => {
    const out: Record<string, DaemonKeyEntry> = {};
    if (!x.daemon || !same || !x.existingDaemon) return out;
    for (const [runtime, k] of Object.entries(x.existingDaemon.accounts[osUser]?.keys ?? {})) if (agents[runtime]?.agentId.toLowerCase() === k.agentId && existingPublicKey(env, k.keyPath)) out[runtime] = k;
    return out;
  };
  type DaemonKeyPlan = { publicKey: string; existing: DaemonKeyEntry | null; pending: PendingManagedKey | null };
  type KeyPlan = { runtime: string; publicKey: string; existing: ManagedRuntimeAgent | null; pending: PendingManagedKey | null; daemon: DaemonKeyPlan | null };
  const discardAll = (keys: readonly KeyPlan[]) => { for (const k of keys) { if (k.pending) discardPendingKey(env, k.pending); if (k.daemon?.pending) discardPendingKey(env, k.daemon.pending); } };
  for (const account of x.accounts) {
    const had = same ? existingAccountAgents(existing, account.name) : {};
    const hadDaemon = keptDaemonKeys(account.name, had);
    // 7.5.1: the daemon user's key for the agent a runtime has (kept when it is for that agent), else a new one.
    const daemonKeyFor = (runtime: string, agent: ManagedRuntimeAgent | null): DaemonKeyPlan | null => {
      if (!x.daemon) return null;
      const prev = agent ? hadDaemon[runtime] : undefined;
      if (prev) return { publicKey: existingPublicKey(env, prev.keyPath)!, existing: prev, pending: null };
      const k = generatePendingKey(env, account.uid, runtime, MANAGED_DAEMON_KEYS_DIR);
      return { publicKey: k.publicKey, existing: null, pending: k };
    };
    const keys: KeyPlan[] = [];
    try {
      for (const runtime of x.runtimes) {
        const prev = had[runtime];
        const pub = prev ? existingPublicKey(env, prev.keyPath) : null;
        // Each plan is pushed before its daemon key is made, so a failure part-way still discards every pending key.
        const plan: KeyPlan = prev && pub ? { runtime, publicKey: pub, existing: prev, pending: null, daemon: null } : (() => { const k = generatePendingKey(env, account.uid, runtime); return { runtime, publicKey: k.publicKey, existing: null, pending: k, daemon: null }; })();
        keys.push(plan);
        plan.daemon = daemonKeyFor(runtime, plan.existing);
      }
    } catch (e) {
      discardAll(keys);
      summary.accounts.push({ osUser: account.name, status: 'failed', agents: [], detail: `the keys could not be written: ${problemText(e)}` });
      continue;
    }
    if (machineId && keys.every((k) => k.existing && (!k.daemon || k.daemon.existing))) {
      // Already enrolled with every runtime (and, with a daemon user, every daemon key): nothing is sent, so no token use is spent.
      const runtimes = keys.map((k) => ({ runtime: k.runtime, agent: k.existing! }));
      entries.push({ osUser: account.name, runtimes: merged(had, runtimes) });
      if (x.daemon) daemonAccounts.push({ osUser: account.name, uid: account.uid, keys: hadDaemon, added: [] });
      firstSigner ??= { agentId: runtimes[0]!.agent.agentId, keyId: runtimes[0]!.agent.keyId ?? null, keyPath: runtimes[0]!.agent.keyPath };
      summary.accounts.push({ osUser: account.name, status: 'already-enrolled', agents: runtimes.map((r) => ({ runtime: r.runtime, agentId: r.agent.agentId, slug: null, created: false })) });
      continue;
    }
    // The account's other enrolled runtimes go in the same call with their own keys (the server changes nothing for
    // them), so their agents and the new ones share one seat: one person is one seat.
    try {
      for (const [runtime, prev] of Object.entries(had)) {
        if (keys.some((k) => k.runtime === runtime)) continue;
        const pub = existingPublicKey(env, prev.keyPath);
        if (!pub) continue;
        const plan: KeyPlan = { runtime, publicKey: pub, existing: prev, pending: null, daemon: null };
        keys.push(plan);
        plan.daemon = daemonKeyFor(runtime, prev);
      }
    } catch (e) {
      discardAll(keys);
      summary.accounts.push({ osUser: account.name, status: 'failed', agents: [], detail: `the keys could not be written: ${problemText(e)}` });
      continue;
    }
    const gitEmail = f.gitEmail ? readGitEmail(account, d.readOwned) : null;
    const enroll = () => fleetEnroll(d.fetch, { origin: x.origin, tenant: x.tenant, token: x.token, machine: { machineKeyHash: machine.machineKeyHash, hostname: d.hostname || null, os: d.platform, arch: d.arch }, osUser: account.name, gitEmail, runtimes: keys.map((k) => ({ runtime: k.runtime, publicKey: k.publicKey, ...(k.daemon ? { daemonPublicKey: k.daemon.publicKey } : {}) })) }, x.transport);
    let r = await enroll();
    // A plan without VS Code (Copilot) answers 402 naming copilot-vscode, or VS Code's agent passes the agents
    // limit: VS Code is skipped for this account, and said so; its other runtimes are enrolled without it (one more token use).
    const vscodeAt = keys.findIndex((k) => k.runtime === 'copilot-vscode' && k.pending);
    if (!r.ok && r.status === 402 && vscodeAt >= 0 && (r.runtime === 'copilot-vscode' || r.limit === 'agents')) {
      discardAll([keys[vscodeAt]!]);
      keys.splice(vscodeAt, 1);
      summary.vscode?.refused.push({ osUser: account.name, detail: `the plan refused VS Code (${r.reason}): ${r.detail} No VS Code agent was enrolled for this account; a later run tries again, using one fleet token use each time until the plan allows it (pass --runtime without copilot-vscode to stop)`, ...(r.upgradeUrl ? { upgradeUrl: r.upgradeUrl } : {}) });
      if (keys.length > 0 && machineId && keys.every((k) => k.existing && (!k.daemon || k.daemon.existing))) {
        // Every other runtime is enrolled already: nothing more is sent.
        const runtimes = keys.map((k) => ({ runtime: k.runtime, agent: k.existing! }));
        entries.push({ osUser: account.name, runtimes: merged(had, runtimes) });
        if (x.daemon) daemonAccounts.push({ osUser: account.name, uid: account.uid, keys: hadDaemon, added: [] });
        firstSigner ??= { agentId: runtimes[0]!.agent.agentId, keyId: runtimes[0]!.agent.keyId ?? null, keyPath: runtimes[0]!.agent.keyPath };
        summary.accounts.push({ osUser: account.name, status: 'already-enrolled', agents: runtimes.map((y) => ({ runtime: y.runtime, agentId: y.agent.agentId, slug: null, created: false })) });
        continue;
      }
      if (keys.length > 0) r = await enroll();
    }
    if (!r.ok) {
      discardAll(keys);
      const why = r.status === 402 ? `the plan refused it (${r.reason}): ${r.detail}` : r.reason === 'key-rotation-required' ? `${r.detail} An agent of this account already has another key (its key file is gone): retire it in the console (Agents, Agents), then run the installer again.` : `${r.detail} (${r.reason})`;
      summary.accounts.push({ osUser: account.name, status: 'failed', agents: [], detail: why, ...(r.upgradeUrl ? { upgradeUrl: r.upgradeUrl } : {}) });
      if (same && Object.keys(had).length) {
        entries.push({ osUser: account.name, runtimes: Object.entries(had).map(([runtime, agent]) => ({ runtime, agent })) });
        if (x.daemon) daemonAccounts.push({ osUser: account.name, uid: account.uid, keys: hadDaemon, added: [] });
      }
      continue;
    }
    if (machineId && machineId !== r.machineId) summary.notes.push(`The control plane answered machine ${r.machineId}, where ${MANAGED_CONFIG_PATH} named ${machineId}; the new id is written.`);
    machineId = r.machineId;
    if (r.vscode !== undefined) vscodeAnswer = r.vscode;
    if (r.apiBase) apiBase = deviceBaseUrl(r.apiBase) ?? apiBase;
    const runtimes: Array<{ runtime: string; agent: ManagedRuntimeAgent }> = [];
    const daemonKeys: Record<string, DaemonKeyEntry> = { ...hadDaemon };
    const added: string[] = [];
    try {
      for (const k of keys) {
        const a = r.agents.find((y) => y.runtime === k.runtime)!;
        if (k.pending) installPendingKey(env, k.pending, account, d.chown);
        // 7.5.1: the daemon user's key is its own, 0600; the hook key above stays the account's, 0400.
        if (k.daemon?.pending && x.daemon) { installPendingKey(env, k.daemon.pending, { uid: x.daemon.account.uid, gid: x.daemon.account.gid }, d.chown, MANAGED_DAEMON_KEY_MODE); added.push(k.runtime); }
        if (k.daemon) daemonKeys[k.runtime] = { agentId: a.id.toLowerCase(), keyPath: k.daemon.pending ? k.daemon.pending.final : k.daemon.existing!.keyPath, ...(a.daemonKeyId ? { keyId: a.daemonKeyId } : k.daemon.existing?.keyId ? { keyId: k.daemon.existing.keyId } : {}) };
        runtimes.push({ runtime: k.runtime, agent: { agentId: a.id, keyPath: k.pending ? k.pending.final : k.existing!.keyPath, ...(a.keyId ? { keyId: a.keyId } : {}) } });
      }
    } catch (e) {
      discardAll(keys);
      summary.accounts.push({ osUser: account.name, status: 'failed', agents: [], detail: `enrolled, but the keys could not be put in place: ${problemText(e)}; run the installer again` });
      continue;
    }
    entries.push({ osUser: account.name, runtimes: merged(had, runtimes) });
    if (x.daemon) daemonAccounts.push({ osUser: account.name, uid: account.uid, keys: daemonKeys, added });
    firstSigner ??= { agentId: runtimes[0]!.agent.agentId, keyId: runtimes[0]!.agent.keyId ?? null, keyPath: runtimes[0]!.agent.keyPath };
    summary.accounts.push({ osUser: account.name, status: 'enrolled', agents: r.agents.map((a) => ({ runtime: a.runtime, agentId: a.id, slug: a.slug, created: a.created })) });
  }
  // Accounts this run did not name keep their entries (the same workspace).
  if (same && existing && typeof existing.agents === 'object' && existing.agents !== null) {
    for (const name of Object.keys(existing.agents)) {
      if (entries.some((e) => e.osUser === name) || x.accounts.some((a) => a.name === name)) continue;
      const had = existingAccountAgents(existing, name);
      if (Object.keys(had).length) {
        entries.push({ osUser: name, runtimes: Object.entries(had).map(([runtime, agent]) => ({ runtime, agent })) });
        // 7.5.1: its daemon keys stay too (the daemon file knows its uid).
        const uid = x.existingDaemon?.accounts[name]?.uid;
        if (x.daemon && uid !== undefined) daemonAccounts.push({ osUser: name, uid, keys: keptDaemonKeys(name, had), added: [] });
      }
    }
  }
  summary.machineId = machineId;
  const url = apiBase ?? x.origin;
  summary.url = url;
  if (!machineId || entries.length === 0) {
    summary.config = { path: MANAGED_CONFIG_PATH, status: 'not-written', detail: 'no account is enrolled, so no configuration and no managed hook was written (managed hooks with no configuration deny every call on the machine)' };
    return finish();
  }
  if (new URL(url).host.toLowerCase() !== host.toLowerCase()) summary.notes.push(`The workspace's API address is ${url} (its region), so the hook is pinned to ${new URL(url).host}.`);

  // 5. The hook configuration.
  let bundleKeys: string[] = same && Array.isArray(existing?.bundlePublicKeys) ? (existing!.bundlePublicKeys as unknown[]).filter((k): k is string => typeof k === 'string' && k !== '') : [];
  if (firstSigner) {
    let pem: string | null = null;
    try { pem = readFileSync(sysPath(env, firstSigner.keyPath), 'utf8'); } catch { pem = null; }
    if (pem) {
      const b = await bundleSigningKey(d.fetch, new URL(url).origin, x.tenant, { agentId: firstSigner.agentId, keyId: firstSigner.keyId, privateKeyPem: pem }, x.transport);
      if (b.keys) bundleKeys = b.keys;
      if (b.note) summary.notes.push(b.note);
    }
  }
  const keep = (k: 'caFile' | 'proxy') => (same && typeof existing?.[k] === 'string' ? (existing[k] as string) : null);
  const keptOffline = same && existing && typeof existing.offline === 'object' && existing.offline !== null ? (existing.offline as { mode?: string; stale?: string }) : null;
  const doc = renderManagedConfig({
    url,
    tenant: x.tenant,
    machineId,
    bundlePublicKeys: bundleKeys,
    accounts: entries,
    caFile: f.caFile ?? keep('caFile'),
    proxy: f.proxy ? new URL(f.proxy).origin : keep('proxy'),
    enrollOrigin: x.origin,
    offline: f.offlineMode || f.offlineStale ? { ...(keptOffline ?? {}), ...(f.offlineMode ? { mode: f.offlineMode } : {}), ...(f.offlineStale ? { stale: f.offlineStale } : {}) } : keptOffline,
  });
  try {
    const text = managedConfigText(doc, x.accounts.map((a) => ({ name: a.name, uid: a.uid, home: a.home })));
    const cur = readSystemFile(env, MANAGED_CONFIG_PATH);
    if (cur.text === text) summary.config = { path: MANAGED_CONFIG_PATH, status: 'unchanged' };
    else { writeSystemFile(env, MANAGED_CONFIG_PATH, text); summary.config = { path: MANAGED_CONFIG_PATH, status: 'written' }; }
  } catch (e) {
    summary.config = { path: MANAGED_CONFIG_PATH, status: 'failed', detail: problemText(e) };
    return finish();
  }

  // 5b. 7.5.1: the separate daemon user (its keys are in place; the daemon file, the run directory, the unit, the service).
  if (x.daemon) {
    summary.daemon = installDaemonUser(env, { os: d.platform === 'darwin' ? 'darwin' : 'linux', daemon: x.daemon, tenant: x.tenant, pinnedHost: new URL(url).host, binary: env.binary, accounts: daemonAccounts, covered: x.accounts, sys: d.accounts, ...(d.chown ? { chown: d.chown } : {}) });
  }

  // The VS Code coverage options the plugin's policies follow: this run's answer, else the last run's that had them.
  // Read on every run, VS Code or not, because copilotCoverage gates Copilot CLI's floor file too.
  {
    const ws = { tenant: x.tenant, pinnedHost: new URL(url).host.toLowerCase() };
    const now = parseVscodeBlock(vscodeAnswer, d.now().toISOString());
    if (now) { try { storeVscodeCoverageState(env, ws, now); } catch (e) { summary.notes.push(`The VS Code coverage options could not be kept for the next run: ${problemText(e)}`); } }
    const coverage = now ?? readVscodeCoverageState(env, ws);
    if (env.options?.vscode) {
      env.options.vscode = { ...env.options.vscode, coverage };
      if (summary.vscode) summary.vscode.coverage = coverage;
    }
    // The Copilot managed-settings file is written only for a workspace that opted in; unknown is off.
    env.options = { ...env.options, copilotCoverage: coverage?.copilotCoverage === true, copilotMcp: { controlledMcp: coverage?.controlledMcp === true, mcpUrl: coverage?.mcpUrl ?? null } };
    summary.copilotCoverage = { on: coverage?.copilotCoverage === true, known: coverage !== null, receivedAt: coverage?.receivedAt ?? null };
    if (!coverage && x.runtimes.includes('copilot-cli')) summary.notes.push('The workspace\'s Copilot coverage option is not known on this run (no enrollment answer carried it, and no earlier run kept it): it is treated as off, so no Copilot managed-settings file is written, and a floor an earlier run wrote there is taken out. It arrives on the next run that enrolls an account.');
  }

  // 6. The runtimes' managed files.
  const withAgent = new Set(entries.flatMap((e) => e.runtimes.map((r) => r.runtime)));
  for (const runtime of x.runtimes) {
    const label = MANAGED_LABELS[runtime];
    const rs: RuntimeInstallSummary = { runtime, label, status: 'failed', files: [], coverage: null, problems: [], notes: [] };
    summary.runtimes.push(rs);
    if (!withAgent.has(runtime)) { rs.status = 'skipped'; rs.detail = `no account has a ${label} agent, so its managed hooks were not written (they would deny every call)`; continue; }
    const missing = entries.filter((e) => !e.runtimes.some((r) => r.runtime === runtime)).map((e) => e.osUser);
    if (missing.length) rs.notes.push(`${missing.join(', ')} ha${missing.length === 1 ? 's' : 've'} no ${label} agent: their ${label} calls are signed as ${runtime === 'copilot-vscode' ? 'their Copilot CLI agent, else ' : ''}their own first agent until the installer enrolls one`);
    try {
      const w = managedWriterFor(runtime, env);
      const plan = await w.plan();
      const applied = await w.apply(plan);
      const v = await w.verify();
      rs.files = plan.files.map((x) => x.path);
      rs.coverage = v.coverage;
      rs.notes.push(...plan.notes);
      const failing = v.checks.filter((c: VerifyCheck) => !c.ok);
      // Where Claude Code needs the admin step, the drop-in is not applied yet: that is the step, not a failure.
      const real = v.coverage.state === 'admin-step' ? failing.filter((c) => !c.id.startsWith('applied')) : failing;
      rs.problems = failing.map((c) => c.detail);
      rs.status = real.length ? 'failed' : v.coverage.state === 'admin-step' ? 'admin-step' : applied.written.length ? 'written' : 'unchanged';
      if (rs.status === 'failed') rs.detail = 'written, but verify found problems (below)';
    } catch (e) {
      rs.status = 'failed';
      rs.detail = e instanceof WriterError ? e.message : problemText(e);
    }
  }

  // 7. Each enrolled account's user-scope agent rules, written as that account (`../managed/rules.ts`).
  // A failure is a note; it never fails the install.
  if (!f.noRules) {
    const enrolled = new Set(entries.map((e) => e.osUser));
    const accounts = x.accounts.filter((a) => enrolled.has(a.name));
    if (accounts.length) {
      summary.rules = writeManagedUserRules({ runAs: d.runAs, binary: sysPath(env, env.binary), accounts });
      if (summary.rules.some((r) => r.status === 'failed' || r.status === 'partial')) summary.notes.push('Some accounts did not get all their agent rules (above); their own governagentsd, governagents rules sync or the next managed run retries. The install itself is complete.');
    }
  }
  return finish();
}
