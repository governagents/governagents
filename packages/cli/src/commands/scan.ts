/**
 * `governagents scan [--json] [--dir <repo>] [--no-send] [--report-keys [--max-files <n>] [--max-file-bytes <n>]]`. Loaded with `import()` from the dispatcher's command table.
 *
 * It lists the coding agents on this machine (Claude Code, Cursor, Codex, Copilot CLI, VS Code), the
 * MCP servers in their configs, whether the Govern Agents hooks are present, trusted and set to fail
 * closed, and the plaintext credential files by type and path, then offers `governagents init` to fix
 * what it found. It needs no account: everything is read from local files (`src/scan/`;
 * `docs/dev/scan.md` says what it reads). A credential value is read only to fingerprint it, with a
 * key made for this run, and is never printed, sent or written.
 *
 * Without a CLI login it makes no network call. Signed in, after the report is printed it sends
 * only the summary (`src/scan/summary.ts`: counts, statuses and versions; no value, fingerprint or
 * path) to this machine's record, which the console shows under Machines (`src/scan/send.ts`).
 *
 *   --json          print the report as JSON (`ScanReport`, `src/scan/report.ts`, with `summary`) instead of text
 *   --dir <repo>    the repository whose project files and env files to read (default: the git root
 *                   above the working directory; none outside a repository)
 *   --no-send       send nothing, even when signed in
 *   --report-keys   opt in: also send this laptop's and this repository's long-lived keys as
 *                   fingerprints under the workspace key, never values (`src/scan/standing-keys.ts`), for the
 *                   standing-key inventory
 *   --max-files <n>        with --report-keys: read at most this many files of the repository (default: the workspace's
 *                          plan value from the cached profile, else 50,000); past it the report is incomplete
 *   --max-file-bytes <n>   with --report-keys: skip files larger than this many bytes (default: the plan value, else
 *                          1 MiB); a skipped file makes the report incomplete. Neither stops the scan (capacity limits,
 *                          Plan values that warn, never refuse)
 *
 * Exit 0 with the report (what it found is not an error, and neither is a summary that could not be
 * sent: stderr says why), `'usage'` for words it does not know, 1 on an OS the scan has no path table
 * for.
 *
 * On Windows the scan runs on the Windows path table and the platform layer (`../windows-host.ts`),
 * reads the Windows credential files, and shows profile paths as `~\…`; it needs no account there either, and the
 * summary a signed-in scan sends is the same `buildScanSummary` output (nothing Windows-specific).
 */
import { existsSync } from 'node:fs';
import * as path from 'node:path';
import { fileRefreshLock, type RefreshLock } from '../api/client';
import { existingCredentialStores, FileCredentialStore, userStateDir, type CredentialStore } from '../credentials/store';
import { guardedOutput, runScan, scanJson, scanText, type ScanOptions, type ScanSendNote } from '../scan/report';
import { ephemeralFingerprintKey, SecretRedactor } from '../scan/secrets';
import { resolveScanTarget, sendScanSummary, type ScanTarget } from '../scan/send';
import { cachedTenantKey, credentialFileFindings, projectScopeKey, repoWalkLimitNote, repoWalkLimits, sendKeyReports, walkRepository } from '../scan/standing-keys';

export interface ScanSendDeps {
  /** Where a CLI login may be (default: the keychain and the credentials file for this account's own home; only the home's credentials file for another home, a test's). */
  stores?: () => Promise<CredentialStore[]>;
  fetchImpl?: typeof fetch;
  lock?: RefreshLock;
}

export interface ScanDeps {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The scan's seams (tests); `--dir` overrides `projectDir`. */
  options?: ScanOptions;
  /** The signed-in send's seams. */
  send?: ScanSendDeps;
}

export interface ScanFlags {
  json: boolean;
  dir: string | null;
  noSend: boolean;
  reportKeys: boolean;
  /** `--max-files` / `--max-file-bytes` (with --report-keys): this run's repository walk limits; null: not given. */
  maxFiles: number | null;
  maxFileBytes: number | null;
}

/** A positive whole number as a flag's value, or null. */
const positiveCount = (v: string | undefined): number | null => (v !== undefined && /^[1-9][0-9]{0,15}$/.test(v) && Number.isSafeInteger(Number(v)) ? Number(v) : null);

/** The flags, or null for words it does not know. */
export function parseScanArgs(args: readonly string[]): ScanFlags | null {
  let json = false;
  let dir: string | null = null;
  let noSend = false;
  let reportKeys = false;
  let maxFiles: number | null = null;
  let maxFileBytes: number | null = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--json' && !json) { json = true; continue; }
    if (a === '--no-send' && !noSend) { noSend = true; continue; }
    // Opt in to the standing-key report (fingerprints under the tenant key; ../scan/standing-keys.ts).
    if (a === '--report-keys' && !reportKeys) { reportKeys = true; continue; }
    if (a === '--dir' && dir === null && args[i + 1] && !args[i + 1]!.startsWith('--')) { dir = args[++i]!; continue; }
    // Capacity limits: this run's repository walk limits, over the workspace's plan values.
    if (a === '--max-files' && maxFiles === null && positiveCount(args[i + 1]) !== null) { maxFiles = positiveCount(args[++i])!; continue; }
    if (a === '--max-file-bytes' && maxFileBytes === null && positiveCount(args[i + 1]) !== null) { maxFileBytes = positiveCount(args[++i])!; continue; }
    return null;
  }
  return { json, dir, noSend, reportKeys, maxFiles, maxFileBytes };
}

/** The stores to look in: the keychain belongs to the OS account, so only a scan of this account's own home reads it (doctor's rule). */
function defaultStores(home: string | undefined): () => Promise<CredentialStore[]> {
  if (home === undefined) return () => existingCredentialStores({});
  return async () => {
    const file = new FileCredentialStore(userStateDir(home));
    return existsSync(file.file) ? [file] : [];
  };
}

function noteOf(target: ScanTarget): ScanSendNote {
  switch (target.state) {
    case 'signed-out': return { state: 'signed-out' };
    case 'disabled': return { state: 'disabled' };
    case 'not-sendable': return { state: 'not-sendable', reason: target.reason };
    case 'ready': return { state: 'ready', workspace: target.workspace };
  }
}

export async function scanMain(args: readonly string[], deps: Partial<ScanDeps> = {}): Promise<number | 'usage'> {
  const out = deps.out ?? ((t: string) => process.stdout.write(`${t}\n`));
  const err = deps.err ?? ((t: string) => process.stderr.write(`${t}\n`));
  const flags = parseScanArgs(args);
  if (!flags) return 'usage';
  const redactor = deps.options?.redactor ?? new SecretRedactor(deps.options?.fingerprintKey ?? ephemeralFingerprintKey());
  const options: ScanOptions = { ...(deps.options ?? {}), redactor };
  let windowsHome: string | null = null;
  // This machine on Windows (tests pass their own options, with a platform over a fake Win32).
  if (process.platform === 'win32' && !deps.options?.platform) {
    const { loadWindowsPlatform, windowsDoctorOptions } = await import('../windows-host');
    const win = await loadWindowsPlatform();
    if (!win.ok) { err(redactor.guard(`governagents scan: ${redactor.text(win.reason.replace(/^(?:governagents|swayantra)[^:]*: /, ''))}`)); return 1; }
    const { platform, ...doctor } = windowsDoctorOptions(win.platform);
    options.platform = platform;
    options.doctor = { ...doctor, ...(options.doctor ?? {}) };
    windowsHome = win.platform.homeDir();
  }
  if (flags.dir !== null) options.projectDir = path.resolve(options.cwd ?? process.cwd(), flags.dir);
  let result: Awaited<ReturnType<typeof runScan>>;
  try {
    result = await runScan(options);
  } catch (e) {
    // The expected throw is an OS with no path table (platformFor); any other message still goes through the redactor and the guard.
    err(redactor.guard(`governagents scan: ${redactor.text((e instanceof Error ? e.message : String(e)).replace(/^(?:governagents|swayantra): /, ''))}`));
    return 1;
  }
  const { report, config } = result;
  const home = options.home ?? windowsHome ?? (options.doctor?.windows ? options.doctor.windows.homeDir() : (await import('node:os')).homedir());
  // Local only: whether a login and a machine record exist. No login, no request.
  const target: ScanTarget = flags.noSend ? { state: 'disabled' } : await resolveScanTarget({ stores: deps.send?.stores ?? defaultStores(options.home), config });
  const { out: text, note } = guardedOutput(flags.json ? scanJson(report) : scanText(report, home, noteOf(target)), redactor);
  out(text);
  if (note) err(note);
  if (flags.reportKeys && target.state !== 'ready') err(redactor.guard(`governagents scan: --report-keys sent nothing: ${target.state === 'disabled' ? '--no-send is set' : target.state === 'signed-out' ? 'this machine has no CLI login (governagents init signs in)' : redactor.text(target.reason)}.`));
  if (target.state !== 'ready') return 0;
  const lock = deps.send?.lock ?? fileRefreshLock(path.join(target.config.stateDir ?? userStateDir(home), 'refresh.lock'));
  const sent = await sendScanSummary(target, report.summary, { lock, ...(deps.send?.fetchImpl ? { fetchImpl: deps.send.fetchImpl } : {}) });
  // The status line: on stdout after the text report, on stderr with --json (stdout stays one JSON document).
  const say = flags.json ? err : out;
  if (sent.state === 'sent') say(redactor.guard(`Summary sent to ${sent.workspace} for this machine${sent.hostname ? ` (${redactor.text(sent.hostname)})` : ''}: the console shows it under Agents, Machines. Nothing else left the machine.`));
  else err(redactor.guard(`governagents scan: the summary was not sent to ${sent.workspace}: ${redactor.text(sent.reason)}`));
  if (flags.reportKeys) await reportStandingKeys({ target, options, home, lock, say, err, redactor, fetchImpl: deps.send?.fetchImpl, maxFiles: flags.maxFiles, maxFileBytes: flags.maxFileBytes });
  return 0;
}

/**
 * The opt-in standing-key report. A second scan under the tenant's fingerprint key (the
 * printed report keeps its per-run key), then the laptop's and the repository's findings, fingerprints only.
 */
async function reportStandingKeys(input: { target: Extract<ScanTarget, { state: 'ready' }>; options: ScanOptions; home: string; lock: RefreshLock; say: (t: string) => void; err: (t: string) => void; redactor: SecretRedactor; fetchImpl?: typeof fetch; maxFiles?: number | null; maxFileBytes?: number | null }): Promise<void> {
  const { target, options, home, redactor } = input;
  const tenantKey = cachedTenantKey(target, target.config.stateDir ?? userStateDir(home));
  if (!tenantKey) {
    input.err(redactor.guard(`governagents scan: --report-keys sent nothing: this machine has no cached workspace profile yet (the hook fetches it the first time an agent runs a command), so there is no workspace key to fingerprint with.`));
    return;
  }
  const keyed = new SecretRedactor(tenantKey.key);
  let rescan: Awaited<ReturnType<typeof runScan>>;
  try {
    rescan = await runScan({ ...options, fingerprintKey: tenantKey.key, redactor: keyed });
  } catch (e) {
    input.err(redactor.guard(`governagents scan: --report-keys could not scan again: ${redactor.text(e instanceof Error ? e.message : String(e))}`));
    return;
  }
  const project = rescan.report.project;
  const files = credentialFileFindings(rescan.report.credentialFiles, home, project, tenantKey.kid);
  // A flag, then the workspace's plan value from the cached profile, then the built-in default (no network call).
  const limits = repoWalkLimits({ ...(input.maxFiles ? { maxFiles: input.maxFiles } : {}), ...(input.maxFileBytes ? { maxFileBytes: input.maxFileBytes } : {}) }, tenantKey.scanLimits);
  const walk = project ? walkRepository(project, keyed, tenantKey.kid, { limits }) : null;
  // The repository's report is its committed content only; the project's own files (dotenv and the like) are this
  // laptop's copy and go under the laptop.
  const repo = walk?.ref && walk.commit ? { ref: walk.ref, complete: !walk.truncated, commit: walk.commit, defaultBranch: walk.defaultBranch, findings: walk.findings } : null;
  const projectReport = project ? { key: projectScopeKey(project, walk?.ref ?? null), complete: files.projectComplete, findings: files.project } : null;
  const results = await sendKeyReports(target, { machine: { complete: files.machineComplete, findings: files.machine }, project: projectReport, repo }, { lock: input.lock, ...(input.fetchImpl ? { fetchImpl: input.fetchImpl } : {}) });
  if (project && !walk?.ref) input.err(redactor.guard('governagents scan: --report-keys: this repository has no origin remote, so its committed keys were not reported.'));
  else if (project && !walk?.commit) input.err(redactor.guard('governagents scan: --report-keys: this repository has no commit yet, so its committed keys were not reported.'));
  const limitNote = walk?.ref && walk.commit ? repoWalkLimitNote(walk, limits) : null;
  if (limitNote) input.err(redactor.guard(`governagents scan: --report-keys: ${limitNote}`));
  for (const r of results) {
    const what = r.scope === 'machine' ? 'this laptop' : r.scope === 'project' ? 'this project\'s files on this laptop' : `the repository ${repo?.ref ?? ''}`;
    if (r.state === 'sent') input.say(redactor.guard(`Standing keys: ${r.findings ?? 0} finding${r.findings === 1 ? '' : 's'} from ${what} sent to ${target.workspace} (${r.newKeys ?? 0} new). Only fingerprints left the machine.${r.partial ? ` ${redactor.text(r.partial)}` : ''}`));
    else input.err(redactor.guard(`governagents scan: standing keys from ${what} were ${r.state === 'refused' ? 'refused' : 'not sent'}: ${redactor.text(r.reason ?? '')}`));
    // A server warning the line above did not already say (a report over the workspace's plan value, kept cut).
    for (const w of r.state === 'sent' ? (r.warnings ?? []).filter((x) => x !== r.partial) : []) input.err(redactor.guard(`governagents scan: ${redactor.text(w)}`));
  }
}
