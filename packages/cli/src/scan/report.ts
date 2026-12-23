/**
 * `governagents scan`'s report: the coding agents on this
 * machine and their hooks, the MCP servers in their configs, the plaintext credential files, and
 * doctor's local findings, as text or JSON.
 *
 *   - Agents: the five runtimes of `./runtimes.ts`. A runtime with a config writer is detected with the writer's `detect` (through doctor's context, which
 *     memoises it); the others with the same rules from the scan's own table.
 *   - Hooks: `./hooks.ts` for every runtime, plus doctor's checks for the runtimes doctor covers
 *     (`SCAN_DOCTOR_CHECKS`: every check with network `none` that is about a runtime's hooks;
 *     `hooks-present` runs each writer's `verify`).
 *   - MCP servers: `./mcp.ts`. Credential files: `./credentials.ts`.
 *
 * **Nothing leaves the machine.** No check that sends a request runs (doctor's `anonymous` and
 * `login` checks are left out), the doctor context's HTTP client refuses every request, and nothing
 * here writes a file. Values are fingerprinted with this run's key (`./secrets.ts`) and dropped; the
 * finished output passes the leak guard. Signed in, the command sends only `ScanReport.summary`
 * (`./summary.ts`: counts, statuses and versions; no value, fingerprint or path) to the machine's
 * record after the report is printed (`./send.ts`); this module itself never sends anything.
 *
 * The Windows path table, the platform for doctor's checks (`doctor.windows`), the Windows
 * writers' `detect` (`doctor.writerFs`), the Windows credential files (`./credentials.ts`) and the scan's reads
 * (`fs`); the text report shows profile paths as `~\…`. The summary is `buildScanSummary`'s, unchanged: nothing
 * Windows-specific is sent (§4).
 */
import { homedir } from 'node:os';
import { CAPABILITIES, type CapabilitiesFile } from '@governagents/connectors';
import { DOCTOR_CHECKS } from '../doctor/checks/index';
import { createDoctorContext, gitRoot, realDoctorFs, type DoctorContext, type DoctorOptions } from '../doctor/context';
import { runDoctor } from '../doctor/run';
import type { DoctorCheck, DoctorStatus } from '../doctor/types';
import type { ConfigResult } from '../hook/config';
import type { HookFetch } from '../hook/http-client';
import { platformFor, tablePathApi, userInstallPath, type PathContext, type PlatformOs, type PlatformTable } from '../platform/index';
import { buildInfo, versionLine, type BuildInfo } from '../version';
import { isWriterRuntime } from '../writers/index';
import { scanCredentialFiles, type CredentialFileReport } from './credentials';
import { displayPath, realScanFs, type ScanFs } from './files';
import { scanRuntimeHooks, type HookFileReport } from './hooks';
import { scanMcpConfigs, type McpConfigReport, type McpServerReport } from './mcp';
import { detectScanRuntime, SCAN_RUNTIME_TABLE, type FoundBinary, type ScanRuntime } from './runtimes';
import { ephemeralFingerprintKey, SecretRedactor, WITHHELD } from './secrets';
import { readSandbox, type SandboxReading } from '../sandbox/state';
import { buildScanSummary, type ScanSummary } from './summary';

export const SCAN_JSON_VERSION = 1;

/**
 * Doctor's checks the scan runs: local files only (network `none`), about a runtime's hooks. Its
 * checks of Govern Agents' own install (`hook-config`, `binary`, `key-permissions`) are doctor's to
 * report, and its network checks never run here.
 */
export const SCAN_DOCTOR_CHECK_IDS: readonly string[] = Object.freeze([
  'hooks-present',
  'double-registration',
  'project-hooks-disabled',
  'copilot-repo-disable-all-hooks',
  'copilot-policy-d-owner',
  'copilot-repo-hook-file',
  'runtime-versions',
]);

export function scanDoctorChecks(all: readonly DoctorCheck[] = DOCTOR_CHECKS): DoctorCheck[] {
  return SCAN_DOCTOR_CHECK_IDS.map((id) => all.find((c) => c.id === id)).filter((c): c is DoctorCheck => c !== undefined && c.network === 'none');
}

/** How a runtime stands: not on this machine, installed with no Govern Agents hook, hooked, or hooked with something to fix. */
export type RuntimeStatus = 'not-found' | 'no-hook' | 'hooked' | 'needs-attention';

export interface RuntimeReport {
  runtime: ScanRuntime;
  label: string;
  installed: boolean;
  version: string | null;
  binaries: FoundBinary[];
  apps: string[];
  configDirs: Array<{ path: string; exists: boolean }>;
  /** A config writer exists: `governagents init` installs this runtime's hooks. */
  writer: boolean;
  warnings: string[];
  hooks: HookFileReport[];
  status: RuntimeStatus;
  /** Whether it runs its commands in its own sandbox, read from its settings files; absent when it is not installed. */
  sandbox?: SandboxReading;
}

export interface ScanFinding {
  check: string;
  status: DoctorStatus;
  message: string;
  fix?: string;
  runtime?: string;
  path?: string;
}

export interface ScanReport {
  scan: typeof SCAN_JSON_VERSION;
  generatedAt: string;
  os: PlatformOs;
  build: BuildInfo;
  /** Always `false`: this report never leaves the machine. Signed in, only `summary` is sent, after the report is printed. */
  sent: false;
  /** This run's fingerprint key: random, never written or sent, so fingerprints match only within this report. */
  fingerprintKey: 'ephemeral';
  project: string | null;
  swayantra: { binary: string | null; configured: boolean; config: string | null };
  runtimes: RuntimeReport[];
  mcp: McpConfigReport[];
  mcpServers: McpServerReport[];
  credentialFiles: CredentialFileReport[];
  /** The env-file walk hit its depth or entry limit, so some of the repository was not looked at. */
  envWalkTruncated: boolean;
  findings: ScanFinding[];
  counts: {
    runtimesFound: number;
    runtimesHooked: number;
    runtimesNeedingInit: number;
    mcpServers: number;
    credentialFiles: number;
    credentials: number;
    warn: number;
    fail: number;
  };
  /** What to do next, first `governagents init` when it would fix something. */
  next: string[];
  /** All a signed-in scan sends (`buildScanSummary`): no value, fingerprint or path. */
  summary: ScanSummary;
}

export interface ScanOptions {
  home?: string;
  env?: Readonly<Record<string, string | undefined>>;
  cwd?: string;
  /** The repository to read (`--dir`); default: the git root above `cwd`. Null: none. */
  projectDir?: string | null;
  platform?: PlatformTable;
  /** The OS whose path table to use when `platform` is not given (default `process.platform`). */
  os?: string;
  now?: () => number;
  build?: BuildInfo;
  capabilities?: CapabilitiesFile;
  /** This run's fingerprint key (default: 32 random bytes). */
  fingerprintKey?: Uint8Array;
  /** The redactor to use (the command passes its own, so an error message goes through the same guard). */
  redactor?: SecretRedactor;
  /** Doctor's seams (tests): exec, account, uid, systemRoot, execPath, releaseKeys, managedOwnerUid. */
  doctor?: Omit<DoctorOptions, 'home' | 'env' | 'cwd' | 'projectDir' | 'platform' | 'now' | 'build' | 'fetch' | 'url' | 'capabilities'>;
  /** The scan's own reads (credential files, MCP configs, hook files); default `realScanFs`. */
  fs?: ScanFs;
}

/** The doctor context's HTTP client: the scan sends nothing, so any request is a bug. */
export const REFUSE_FETCH: HookFetch = async () => { throw new Error('governagents scan sends nothing'); };

/** `A`, `A and B`, `A, B and C`. */
const listOf = (xs: readonly string[]) => (xs.length <= 1 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);

function scanProject(opts: ScanOptions, home: string, platform: PlatformTable): string | null {
  if (opts.projectDir === null) return null;
  const fs = opts.doctor?.fs ?? realDoctorFs;
  const P = tablePathApi(platform);
  const real = (p: string) => { try { return fs.realpath(p); } catch { return P.resolve(p); } };
  const same = (a: string, b: string) => (platform.os === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
  const p = opts.projectDir ?? gitRoot(opts.cwd ?? process.cwd(), fs, P);
  if (!p || !P.isAbsolute(p) || same(real(p), real(home))) return null;
  return p;
}

function runtimeStatus(installed: boolean, hooks: readonly HookFileReport[], fails: number): RuntimeStatus {
  const hooked = hooks.filter((h) => h.present === 'present' || h.present === 'partial');
  if (hooked.length === 0) return installed ? 'no-hook' : 'not-found';
  const sound = hooked.every((h) => h.present === 'present' && h.failClosed !== 'no' && h.trust !== 'untrusted' && h.switchedOff === null) && !hooks.some((h) => h.present === 'unreadable');
  return sound && fails === 0 ? 'hooked' : 'needs-attention';
}

/** Run the scan: read only, no request. */
export async function runScan(opts: ScanOptions = {}): Promise<{ report: ScanReport; redactor: SecretRedactor; config: ConfigResult }> {
  const platform = opts.platform ?? platformFor(opts.os);
  // A Windows profile comes from the account (FOLDERID_Profile), never USERPROFILE.
  const win = platform.os === 'win32' ? opts.doctor?.windows ?? null : null;
  const home = opts.home ?? (win ? win.homeDir() : homedir());
  const env = opts.env ?? process.env;
  const scanFs = opts.fs ?? realScanFs;
  const project = scanProject(opts, home, platform);
  const paths: PathContext = { home, env, ...(project ? { projectDir: project } : {}), ...(opts.doctor?.knownFolders ? { knownFolders: opts.doctor.knownFolders } : {}) };
  const now = opts.now ?? (() => Date.now());
  const build = opts.build ?? buildInfo();
  const capabilities = opts.capabilities ?? CAPABILITIES;
  const redactor = opts.redactor ?? new SecretRedactor(opts.fingerprintKey ?? ephemeralFingerprintKey());
  const ctx: DoctorContext = createDoctorContext({ ...(opts.doctor ?? {}), home, env, projectDir: project, platform, now, build, capabilities, fetch: REFUSE_FETCH });

  // Doctor's local hook checks (Claude Code and Cursor through the writers' verify, and the Copilot repository checks).
  const findings: ScanFinding[] = (await runDoctor(scanDoctorChecks(), ctx)).map((r) => ({
    check: r.check,
    status: r.status,
    message: redactor.text(r.message),
    ...(r.fix ? { fix: redactor.text(r.fix) } : {}),
    ...(r.runtime ? { runtime: r.runtime } : {}),
    ...(r.path ? { path: r.path } : {}),
  }));

  const runtimes: RuntimeReport[] = [];
  for (const entry of SCAN_RUNTIME_TABLE) {
    let installed: boolean;
    let version: string | null;
    let binaries: FoundBinary[];
    let apps: string[];
    let configDirs: Array<{ path: string; exists: boolean }>;
    let warnings: string[] = [];
    let failClosedSupported: boolean | null = null;
    const runtime: string = entry.runtime;
    // The runtimes whose writers run on this OS (`ctx.writerRuntimes`; on Windows all four).
    const writer = isWriterRuntime(runtime) && ctx.writerRuntimes.includes(runtime);
    if (isWriterRuntime(runtime) && writer) {
      const d = await ctx.detect(runtime);
      ({ installed, version, apps, configDirs } = d);
      binaries = d.binaries.map((b) => ({ name: b.name, path: b.path, version: b.version }));
      warnings = d.warnings.map((w) => redactor.text(w));
      failClosedSupported = d.failClosedSupported;
    } else {
      const d = detectScanRuntime(entry.runtime, { paths, platform, exec: ctx.exec, ...(opts.doctor?.writerFs ? { fs: opts.doctor.writerFs } : {}) });
      ({ installed, version, binaries, apps, configDirs } = d);
    }
    const hooks = scanRuntimeHooks(entry.runtime, {
      paths, platform, systemPath: ctx.systemPath, fs: ctx.fs, scanFs, capabilities, version, failClosedSupported,
      ...(failClosedSupported === false && warnings[0] ? { failClosedWarning: warnings[0] } : {}),
    });
    const fails = findings.filter((f) => f.runtime === entry.runtime && f.status === 'fail').length;
    runtimes.push({ runtime: entry.runtime, label: entry.label, installed, version, binaries, apps, configDirs, writer, warnings, hooks, status: runtimeStatus(installed, hooks, fails), ...(installed ? { sandbox: readSandbox(ctx, entry.runtime) } : {}) });
  }

  const mcp = scanMcpConfigs(platform, paths, redactor, scanFs);
  const creds = scanCredentialFiles(paths, redactor, scanFs);
  const credentialFiles = [...creds.files, ...mcp.credentialFiles];
  const mcpServers = mcp.configs.flatMap((c) => c.servers);

  const config = ctx.hookConfig().result;
  let binary: string | null = null;
  try { binary = ctx.fs.stat(userInstallPath(platform, paths)).isFile ? userInstallPath(platform, paths) : null; } catch { binary = null; }

  const needInit = runtimes.filter((r) => r.writer && (r.status === 'no-hook' || r.status === 'needs-attention'));
  const otherUngoverned = runtimes.filter((r) => !r.writer && r.status === 'no-hook');
  const withCreds = credentialFiles.filter((f) => f.credentials.length > 0);
  const next: string[] = [];
  if (needInit.length > 0) next.push(`governagents init: installs the Govern Agents hooks for ${listOf(needInit.map((r) => r.label))}, set to fail closed where the runtime supports it`);
  else if (runtimes.some((r) => r.status === 'hooked')) next.push('governagents doctor: checks the installed hooks against the control plane as well');
  else next.push('governagents init: once a coding agent is installed, sets up its Govern Agents hooks');
  if (otherUngoverned.length > 0) next.push(`${listOf(otherUngoverned.map((r) => r.label))}: governagents init does not write ${otherUngoverned.length === 1 ? 'its' : 'their'} hooks yet; docs/connectors/ has the manual setup`);
  if (withCreds.length > 0) next.push(`${withCreds.length} file${withCreds.length === 1 ? ' holds' : 's hold'} plaintext credentials: move them to the tool's credential helper or keychain where it has one; with the Govern Agents hooks, a coding agent's read of them is checked before it runs`);

  const counts = {
    runtimesFound: runtimes.filter((r) => r.installed).length,
    runtimesHooked: runtimes.filter((r) => r.status === 'hooked').length,
    runtimesNeedingInit: needInit.length,
    mcpServers: mcpServers.length,
    credentialFiles: withCreds.length,
    credentials: withCreds.reduce((n, f) => n + f.credentials.length, 0),
    warn: findings.filter((f) => f.status === 'warn').length,
    fail: findings.filter((f) => f.status === 'fail').length,
  };

  const base: Omit<ScanReport, 'summary'> = {
    scan: SCAN_JSON_VERSION,
    generatedAt: new Date(now()).toISOString(),
    os: platform.os,
    build,
    sent: false,
    fingerprintKey: 'ephemeral',
    project,
    swayantra: { binary, configured: config.ok, config: config.ok ? config.config.path : null },
    runtimes,
    mcp: mcp.configs,
    mcpServers,
    credentialFiles,
    envWalkTruncated: creds.dotenvWalkTruncated,
    findings,
    counts,
    next,
  };
  const report: ScanReport = { ...base, summary: buildScanSummary(base) };
  return { report, redactor, config: ctx.hookConfig().result };
}

// ------------------------------------------------------------------ output

const LABEL_OF: Readonly<Record<string, string>> = { ...Object.fromEntries(SCAN_RUNTIME_TABLE.map((e) => [e.runtime, e.label])), 'copilot-cloud-agent': 'the Copilot cloud agent' };
const short = (fp: string) => fp.slice(0, 12);

function hookLine(h: HookFileReport, home: string, project: string | null): string {
  const where = `${h.mode.padEnd(7)} ${displayPath(h.path, home, project)}`;
  const shared = h.sharedWith ? ` (${LABEL_OF[h.sharedWith] ?? h.sharedWith}'s file)` : '';
  if (h.present === 'absent') return `${where}${shared}: no Govern Agents hook`;
  if (h.present === 'unreadable') return `${where}${shared}: cannot be read (${h.failClosedDetail})`;
  const parts = [h.present === 'present' ? 'present' : `partial (no entry for ${h.missingEvents.join(', ')})`];
  parts.push(h.failClosed === 'yes' ? 'fail closed' : h.failClosed === 'no' ? `NOT fail closed (${h.failClosedDetail})` : 'fail-closed: not shown in the file');
  parts.push(h.trust === 'trusted' ? 'trusted' : h.trust === 'untrusted' ? `NOT trusted (${h.trustDetail})` : h.trust === 'by-policy' ? 'trusted by policy' : h.trust === 'not-recorded' ? 'no trust step recorded' : `trust unknown (${h.trustDetail})`);
  if (h.switchedOff) parts.push(`switched off: ${h.switchedOff}`);
  return `${where}${shared}: ${parts.join(', ')}`;
}

const STATUS_TEXT: Readonly<Record<RuntimeStatus, string>> = { 'not-found': 'not found', 'no-hook': 'installed, no Govern Agents hook', hooked: 'hooked', 'needs-attention': 'hooked, needs attention' };
const SANDBOX_TEXT: Readonly<Record<SandboxReading['state'], string>> = { on: 'commands run in it', off: 'off', 'cannot-start': 'cannot start', unknown: 'not known', openshell: 'inside OpenShell' };
const MARK: Readonly<Record<DoctorStatus, string>> = { ok: 'ok  ', warn: 'warn', fail: 'FAIL' };

/**
 * What the report's second line says about sending: `signed-out` (the line), `disabled`
 * (`--no-send`), `not-sendable` with why, or `ready` (the summary is sent once the report is printed).
 */
export type ScanSendNote = { state: 'signed-out' } | { state: 'disabled' } | { state: 'not-sendable'; reason: string } | { state: 'ready'; workspace: string };

function sendLine(note: ScanSendNote): string {
  switch (note.state) {
    case 'signed-out': return 'Read on this machine only; nothing was sent (no account needed).';
    case 'disabled': return 'Read on this machine only; nothing is sent (--no-send).';
    case 'not-sendable': return `Read on this machine only; nothing is sent: signed in, but ${note.reason}.`;
    case 'ready': return `Read on this machine only. Signed in to ${note.workspace}: after this report, only its summary is sent (counts, statuses and versions; never a value, a fingerprint or a path).`;
  }
}

/** The text report. */
export function scanText(report: ScanReport, home: string, send: ScanSendNote = { state: 'signed-out' }): string {
  const dp = (p: string) => displayPath(p, home, report.project);
  const out: string[] = [`governagents scan: ${versionLine(report.build)}`, sendLine(send), ''];
  out.push(`Govern Agents: ${report.swayantra.binary ? `installed at ${dp(report.swayantra.binary)}` : 'not installed'}, ${report.swayantra.configured ? `signed in (${dp(report.swayantra.config!)})` : 'not set up on this machine'}`);
  if (report.project) out.push(`Repository: ${displayPath(report.project, home)} (${report.os === 'win32' ? '.\\' : './'} below)`);
  out.push('', 'Coding agents');
  for (const r of report.runtimes) {
    const ver = r.version ? ` ${r.version}` : '';
    const where = r.binaries[0]?.path ?? r.apps[0] ?? r.configDirs.find((d) => d.exists)?.path;
    out.push(`  ${`${r.label}${ver}`.padEnd(36)} ${STATUS_TEXT[r.status]}${where && r.installed ? `  (${dp(where)})` : ''}`);
    if (!r.installed && r.status === 'not-found') continue;
    for (const h of r.hooks) out.push(`      hooks  ${hookLine(h, home, report.project)}`);
    if (r.sandbox) out.push(`      sandbox  ${SANDBOX_TEXT[r.sandbox.state]} (${r.sandbox.why})`);
    for (const w of r.warnings) out.push(`      note   ${w}`);
  }
  out.push('', `MCP servers (${report.mcpServers.length})`);
  if (report.mcpServers.length === 0) out.push('  none found in the coding agents\' config files');
  for (const s of report.mcpServers) {
    const what = s.swayantra ? 'Govern Agents\' MCP bridge (governagents mcp)' : s.command ? `${s.transport} ${s.command}${s.args ? ` (+${s.args} arg${s.args === 1 ? '' : 's'})` : ''}` : s.origin ? `${s.transport} ${s.origin}` : s.transport;
    out.push(`  ${s.name.padEnd(24)} ${what.padEnd(40)} ${dp(s.file)} (${s.runtimes.map((x) => LABEL_OF[x] ?? x).join(', ')})${s.secrets ? `  ${s.secrets} secret${s.secrets === 1 ? '' : 's'} in its entry` : ''}`);
  }
  for (const c of report.mcp) if (c.unreadable) out.push(`  ${dp(c.file)}: ${c.unreadable}`);
  const withCreds = report.credentialFiles.filter((f) => f.credentials.length > 0);
  out.push('', `Plaintext credential files (${withCreds.length})`);
  if (withCreds.length === 0) out.push('  none found');
  for (const f of withCreds) {
    const flags = [f.mode ? `mode ${f.mode}${f.readableByOthers ? ', readable by others' : ''}` : null, f.symlink ? 'a symbolic link' : null, f.truncated ? 'only the first 1 MiB read' : null].filter(Boolean).join(', ');
    out.push(`  ${f.label.padEnd(24)} ${dp(f.path)}${flags ? `  (${flags})` : ''}`);
    for (const c of f.credentials) out.push(`      ${c.location.padEnd(44)} ${(c.detector ? `${c.detector}${c.confidence ? ` (${c.confidence})` : ''}` : 'unclassified').padEnd(40)} fingerprint ${short(c.fingerprint)}`);
  }
  const checked = report.credentialFiles.filter((f) => f.credentials.length === 0);
  if (checked.length) out.push(`  Checked, no plaintext credential: ${checked.map((f) => `${dp(f.path)}${f.unreadable ? ` (${f.unreadable})` : f.helpers.length ? ` (${f.helpers.join('; ')})` : ''}`).join(', ')}`);
  if (report.envWalkTruncated) out.push('  The repository is larger than the env-file walk reads (depth 12, 20,000 entries): some env files may not have been read.');
  const problems = report.findings.filter((f) => f.status !== 'ok');
  if (problems.length) {
    out.push('', 'To look at (from governagents doctor\'s local checks)');
    for (const p of problems) {
      out.push(`  ${MARK[p.status]}  ${p.check}  ${p.message}`);
      if (p.fix) out.push(`        fix: ${p.fix}`);
    }
  }
  out.push('', 'Next');
  for (const n of report.next) out.push(`  ${n}`);
  out.push('', `Fingerprints are keyed for this run only (never written or sent): the same value shows the same fingerprint within this report. ${report.counts.credentials} credential${report.counts.credentials === 1 ? '' : 's'} in ${report.counts.credentialFiles} file${report.counts.credentialFiles === 1 ? '' : 's'}, ${report.counts.mcpServers} MCP server${report.counts.mcpServers === 1 ? '' : 's'}, ${report.counts.runtimesFound} coding agent${report.counts.runtimesFound === 1 ? '' : 's'} found.`);
  return out.join('\n');
}

export function scanJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

/** The output, through the leak guard, and the note to print (on stderr) when the guard withheld anything: a renderer bug, to report. */
export function guardedOutput(text: string, redactor: SecretRedactor): { out: string; note: string | null } {
  const out = redactor.guard(text);
  if (redactor.tripped === 0) return { out, note: null };
  return { out, note: `governagents scan: withheld ${redactor.tripped} value${redactor.tripped === 1 ? '' : 's'} read from a credential file from this output (shown as ${WITHHELD}); please report it` };
}
