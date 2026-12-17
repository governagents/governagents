/**
 * `governagents scan --report-keys` (standing-key cleanup). Opt-in: nothing here
 * runs without the flag, and nothing is sent without a CLI login.
 *
 * Two reports, each to `POST /cli/standing-keys/reports` through the CLI-token client (the login's pinned host only):
 *
 *   - **This laptop** (`scope: machine`): the credential files the scan already reads (AWS, npm, PyPI, netrc, git
 *     credentials, Docker, kubeconfig, the GitHub CLI) are origin `machine`; MCP configs and dotenv files in the
 *     home directory are origin `config`. The tenant may refuse laptop reports (its setting); then nothing is stored.
 *   - **This repository** (`scope: repo`, `host/owner/name` from the `origin` remote): every git-tracked text file is
 *     read with the hook's local detector catalog, the same secret scanning the hook runs; keys in config files
 *     (`.env`, `*.tfvars`, YAML, TOML, …) are origin `config`, the rest `repo`. The report is complete only when no
 *     file was skipped for size or count, and only a complete report lets the server mark keys gone.
 *
 * Every value is fingerprinted with the **tenant's** key (the local profile the hook caches,
 * `~/.swayantra/keys/local-profile.json`) so the same key found again, or on another laptop, is the same inventory
 * row; then dropped. A finding is the fingerprint, the key id, the detector, the origin, a location label (a path and
 * line, or a credential file and entry) and, for a credential file, its type: never a value. Without a cached
 * profile there is no tenant key, and nothing is sent (the run says how to get one).
 *
 * Open source (`packages/cli`): HTTP only, no tenant or database code.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { maskLabelSecrets } from '@governagents/policy/classify';
import { isConfigPath, repoRefFromRemote } from '@governagents/policy/standing-keys';
import { CliApiClient, CliApiError, CliLoginRequiredError, type RefreshLock } from '../api/client';
import { readCliMe } from '../api/cli-me';
import { decodeFingerprintKey, fileLocalProfileStore, runtimeLocalProfileFileName } from '../hook/local-profile';
import type { CredentialFileReport } from './credentials';
import type { SecretRedactor } from './secrets';
import { UNCLASSIFIED_DETECTOR } from './secrets';
import { configAgentIds, type ScanTarget } from './send';

export type KeyOrigin = 'repo' | 'machine' | 'config';

export interface KeyFinding {
  fingerprint: string;
  kid: string;
  detector: string;
  confidence: 'high' | 'medium' | 'low' | null;
  origin: KeyOrigin;
  location: string;
  fileType?: string;
  host?: string;
}

/**
 * Files and bytes the repository walk reads before it calls the report incomplete (it never stops the scan): the
 * built-in defaults. The workspace's plan values (`standingKeyScanMaxFiles`, `standingKeyScanMaxFileBytes`) arrive in the cached local profile (`standingKeyScan`),
 * and `--max-files` / `--max-file-bytes` override both for one run (`repoWalkLimits`). null is no limit.
 */
export const REPO_WALK_MAX_FILES = 50_000;
export const REPO_WALK_MAX_BYTES = 1024 * 1024;

export interface RepoWalkLimits {
  /** Files read at most; null: every file. */
  maxFiles: number | null;
  /** The largest file read, in bytes; null: any size. */
  maxFileBytes: number | null;
  /** Where each came from, for the run's message. */
  sources: { maxFiles: 'flag' | 'workspace' | 'built-in'; maxFileBytes: 'flag' | 'workspace' | 'built-in' };
}

/** The walk's limits: a flag first, then the workspace's plan value from the profile, then the built-in default. Pure. */
export function repoWalkLimits(flags: { maxFiles?: number | null; maxFileBytes?: number | null }, workspace: { maxFiles?: number | null; maxFileBytes?: number | null } | null | undefined): RepoWalkLimits {
  const pick = (flag: number | null | undefined, plan: number | null | undefined, builtIn: number) =>
    flag !== undefined ? { value: flag, source: 'flag' as const } : plan !== undefined ? { value: plan, source: 'workspace' as const } : { value: builtIn, source: 'built-in' as const };
  const files = pick(flags.maxFiles, workspace?.maxFiles, REPO_WALK_MAX_FILES);
  const bytes = pick(flags.maxFileBytes, workspace?.maxFileBytes, REPO_WALK_MAX_BYTES);
  return { maxFiles: files.value, maxFileBytes: bytes.value, sources: { maxFiles: files.source, maxFileBytes: bytes.source } };
}

export interface TenantKey {
  kid: string;
  key: Uint8Array;
  /** The workspace's repository key scan values from the same cached profile (capacity limits), when it carries them. */
  scanLimits?: { maxFiles?: number | null; maxFileBytes?: number | null };
}

/** The tenant's fingerprint key from the hook's cached local profile, for one of this config's agents; null when none is cached. */
export function cachedTenantKey(target: Extract<ScanTarget, { state: 'ready' }>, stateDir: string): TenantKey | null {
  // `governagents init` names one agent per runtime, and the hook keeps that agent's profile in a file of its own.
  const { tenant, runtimeAgents = {} } = target.config;
  const places = [
    ...configAgentIds(target.config).map((agentId) => ({ agentId, fileName: undefined as string | undefined })),
    ...Object.entries(runtimeAgents).map(([runtime, agent]) => ({ agentId: agent.agentId, fileName: runtimeLocalProfileFileName(runtime) as string | undefined })),
  ];
  for (const { agentId, fileName } of places) {
    const cached = fileLocalProfileStore(stateDir, { fileName }).read({ tenant, agentId });
    const key = cached ? decodeFingerprintKey(cached.profile.fingerprintKey.key) : null;
    if (cached && key) return { kid: cached.profile.fingerprintKey.kid, key, ...(cached.profile.standingKeyScan ? { scanLimits: cached.profile.standingKeyScan } : {}) };
  }
  return null;
}

const HOST_RE = /\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b/i;
const MACHINE_TYPES = new Set(['aws', 'npm', 'pypi', 'netrc', 'git-credentials', 'docker', 'kube', 'gh']);

/** A home path as `~/…`, a project path relative to the repository. */
function shownPath(file: CredentialFileReport, home: string, project: string | null): string {
  if (file.scope === 'project' && project) return path.relative(project, file.path) || path.basename(file.path);
  const rel = path.relative(home, file.path);
  return rel && !rel.startsWith('..') ? `~/${rel.split(path.sep).join('/')}` : file.path;
}

/**
 * The credential files' entries as findings: home files for the laptop report, and the project's files (dotenv and the
 * like, often untracked) for this laptop's copy of the project. Project files are never part of the repository's
 * report: they are what is on this laptop, so another laptop's or CI's report must not mark them
 * gone, and theirs must not mark another laptop's gone. `machineComplete` and `projectComplete` are false when a file
 * of that kind was unreadable or cut at its size limit.
 */
export function credentialFileFindings(files: readonly CredentialFileReport[], home: string, project: string | null, kid: string): { machine: KeyFinding[]; project: KeyFinding[]; machineComplete: boolean; projectComplete: boolean } {
  const machine: KeyFinding[] = [];
  const projectFindings: KeyFinding[] = [];
  for (const file of files) {
    for (const entry of file.credentials) {
      const host = file.type === 'netrc' || file.type === 'git-credentials' ? HOST_RE.exec(entry.location)?.[1]?.toLowerCase() : undefined;
      const finding: KeyFinding = {
        fingerprint: entry.fingerprint,
        kid,
        detector: entry.detector ?? UNCLASSIFIED_DETECTOR,
        confidence: entry.confidence,
        origin: file.scope === 'project' ? 'config' : MACHINE_TYPES.has(file.type) ? 'machine' : 'config',
        // The entry's label is already masked (`safeLabel`); the path gets the same strict pass (QA DH-A9b).
        location: maskLabelSecrets(`${shownPath(file, home, project)} ${entry.location}`).slice(0, 300),
        fileType: file.type,
        ...(host ? { host } : {}),
      };
      (file.scope === 'project' ? projectFindings : machine).push(finding);
    }
  }
  const complete = (scope: CredentialFileReport['scope']) => files.filter((f) => f.scope === scope).every((f) => !f.truncated && !f.unreadable);
  return { machine, project: projectFindings, machineComplete: complete('home'), projectComplete: complete('project') };
}

/**
 * Which copy of the project a laptop's project-file report covers: the repository (`host/owner/name`) when it has an
 * origin remote, else `local-<16 hex>` from the project's absolute path (the path itself never leaves the machine).
 */
export function projectScopeKey(projectRoot: string, repoRef: string | null): string {
  return repoRef ?? `local-${createHash('sha256').update(path.resolve(projectRoot)).digest('hex').slice(0, 16)}`;
}

export interface RepoWalk {
  /** `host/owner/name`, or null when the repository has no usable `origin` remote. */
  ref: string | null;
  findings: KeyFinding[];
  files: number;
  /** A file was skipped for size or the walk stopped at the file limit: the report is not complete. */
  truncated: boolean;
  /** Why it is incomplete because of a limit: files past the file limit, and files skipped for size (0 when none). */
  overLimit: { files: number; maxFiles: number | null; largeFiles: number; maxFileBytes: number | null };
  /** The commit whose content was read (HEAD), or null when the repository has no commit: then nothing was read. */
  commit: string | null;
  /** HEAD is the default branch's tip as last fetched (`refs/remotes/origin/HEAD`): only such a report marks keys gone. */
  defaultBranch: boolean;
}

export interface RepoWalkDeps {
  git?: (args: string[], cwd: string) => { ok: boolean; stdout: string };
  readFile?: (file: string) => Buffer | null;
  size?: (file: string) => number | null;
  /** The walk's limits (`repoWalkLimits`); absent: the built-in defaults. */
  limits?: Pick<RepoWalkLimits, 'maxFiles' | 'maxFileBytes'>;
}

const realGit = (args: string[], cwd: string) => {
  const r = spawnSync('git', ['-c', 'core.fsmonitor=false', ...args], { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  return { ok: r.status === 0, stdout: r.stdout ?? '' };
};

const SHA_RE = /^[0-9a-f]{40}$/;

/**
 * Every text file committed at HEAD under `root`, read with the hook's detector catalog through `redactor` (the tenant
 * key). The content read is the commit's, not the working tree's: a file changed, staged or
 * deleted locally is read from HEAD (`git cat-file blob HEAD:<path>`), so a key deleted locally but still committed
 * is still reported, and an uncommitted file is never part of the repository's report.
 */
export function walkRepository(root: string, redactor: SecretRedactor, kid: string, deps: RepoWalkDeps = {}): RepoWalk {
  const git = deps.git ?? realGit;
  const readFile = deps.readFile ?? ((f: string) => { try { return readFileSync(f); } catch { return null; } });
  const size = deps.size ?? ((f: string) => { try { return statSync(f).size; } catch { return null; } });
  const maxFiles = deps.limits ? deps.limits.maxFiles : REPO_WALK_MAX_FILES;
  const maxBytes = deps.limits ? deps.limits.maxFileBytes : REPO_WALK_MAX_BYTES;
  const tooLarge = (n: number) => maxBytes !== null && n > maxBytes;
  const remote = git(['remote', 'get-url', 'origin'], root);
  const ref = remote.ok ? repoRefFromRemote(remote.stdout.trim()) : null;
  const head = git(['rev-parse', '--verify', '-q', 'HEAD^{commit}'], root);
  const commit = head.ok && SHA_RE.test(head.stdout.trim()) ? head.stdout.trim() : null;
  if (!commit) return { ref, findings: [], files: 0, truncated: true, commit: null, defaultBranch: false, overLimit: { files: 0, maxFiles, largeFiles: 0, maxFileBytes: maxBytes } };
  const originHead = git(['rev-parse', '--verify', '-q', 'refs/remotes/origin/HEAD^{commit}'], root);
  const defaultBranch = originHead.ok && originHead.stdout.trim() === commit;
  // `<mode> <type> <object>\t<path>`: regular files only (a committed symbolic link would be read through to wherever
  // it points on this laptop, and a submodule is another repository).
  const listed = git(['ls-tree', '-r', '-z', commit], root);
  const files = listed.ok
    ? listed.stdout.split('\0').filter(Boolean).flatMap((entry) => {
      const tab = entry.indexOf('\t');
      const [mode, type] = entry.slice(0, Math.max(0, tab)).split(' ');
      return tab > 0 && type === 'blob' && (mode === '100644' || mode === '100755') ? [entry.slice(tab + 1)] : [];
    })
    : [];
  // Files whose working-tree or index content differs from HEAD (or that are gone locally): read from the commit.
  const changedOut = git(['diff', '--name-only', '-z', '--no-renames', commit], root);
  const changed = new Set(changedOut.ok ? changedOut.stdout.split('\0').filter(Boolean) : files);
  const overFiles = maxFiles !== null && files.length > maxFiles ? files.length - maxFiles : 0;
  let truncated = !listed.ok || overFiles > 0;
  let largeFiles = 0;
  const findings: KeyFinding[] = [];
  let read = 0;
  for (const rel of maxFiles === null ? files : files.slice(0, maxFiles)) {
    let buf: Buffer | null;
    if (changed.has(rel)) {
      const blob = git(['cat-file', 'blob', `${commit}:${rel}`], root);
      if (!blob.ok) { truncated = true; continue; }
      buf = Buffer.from(blob.stdout, 'utf8');
      if (tooLarge(buf.length)) { truncated = true; largeFiles++; continue; }
    } else {
      const abs = path.join(root, rel);
      const bytes = size(abs);
      if (bytes === null) { truncated = true; continue; }
      if (tooLarge(bytes)) { truncated = true; largeFiles++; continue; }
      buf = readFile(abs);
    }
    if (!buf || buf.subarray(0, 8192).includes(0)) continue;
    read++;
    const text = buf.toString('utf8');
    const origin: KeyOrigin = isConfigPath(rel) ? 'config' : 'repo';
    for (const d of redactor.detect(text)) {
      let line = 1;
      for (let i = text.indexOf('\n'); i !== -1 && i < d.start; i = text.indexOf('\n', i + 1)) line++;
      findings.push({ fingerprint: d.fingerprint, kid, detector: d.detector, confidence: d.confidence, origin, location: maskLabelSecrets(`${rel.split(path.sep).join('/')}:${line}`).slice(0, 300) });
    }
  }
  return { ref, findings, files: read, truncated, commit, defaultBranch, overLimit: { files: overFiles, maxFiles, largeFiles, maxFileBytes: maxBytes } };
}

/** The run's line for a walk a limit made incomplete, or null. Names the limits and how to raise them. Pure. */
export function repoWalkLimitNote(walk: Pick<RepoWalk, 'overLimit'>, limits: Pick<RepoWalkLimits, 'sources'>): string | null {
  const parts: string[] = [];
  const from = (s: RepoWalkLimits['sources']['maxFiles']) => (s === 'flag' ? 'this run\'s flag' : s === 'workspace' ? 'your workspace\'s plan' : 'the built-in default');
  if (walk.overLimit.files > 0) parts.push(`${walk.overLimit.files} file${walk.overLimit.files === 1 ? ' was' : 's were'} past the limit of ${walk.overLimit.maxFiles} files (${from(limits.sources.maxFiles)}; --max-files raises it)`);
  if (walk.overLimit.largeFiles > 0) parts.push(`${walk.overLimit.largeFiles} file${walk.overLimit.largeFiles === 1 ? ' was' : 's were'} larger than ${walk.overLimit.maxFileBytes} bytes (${from(limits.sources.maxFileBytes)}; --max-file-bytes raises it)`);
  return parts.length ? `the repository report is incomplete, so it marks no key gone: ${parts.join('; ')}.` : null;
}

export interface KeyReportResult {
  scope: 'machine' | 'project' | 'repo';
  state: 'sent' | 'refused' | 'not-sent';
  newKeys?: number;
  findings?: number;
  reason?: string;
  /** The server recorded what was found but did not mark anything gone, and why. */
  partial?: string;
  /** The server's warnings, e.g. the report listed more findings than the workspace's plan value and was kept cut. */
  warnings?: string[];
}

export interface RepoKeyReport {
  ref: string;
  complete: boolean;
  /** The commit whose content was read. */
  commit: string;
  defaultBranch: boolean;
  findings: KeyFinding[];
}

/**
 * Send the laptop, the laptop's project files and the repository reports (each only when it has a scope). Never
 * throws.
 */
export async function sendKeyReports(
  target: Extract<ScanTarget, { state: 'ready' }>,
  reports: { machine: { complete: boolean; findings: KeyFinding[] } | null; project?: { key: string; complete: boolean; findings: KeyFinding[] } | null; repo: RepoKeyReport | null },
  opts: { fetchImpl?: typeof fetch; lock?: RefreshLock } = {},
): Promise<KeyReportResult[]> {
  const client = new CliApiClient({ store: target.store, pinnedHost: target.config.pinnedHost, ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}), ...(opts.lock ? { lock: opts.lock } : {}) });
  const out: KeyReportResult[] = [];
  const post = async (scope: KeyReportResult['scope'], body: Record<string, unknown>): Promise<void> => {
    try {
      const answer = await client.request<{ accepted?: boolean; reason?: string; completeIgnored?: string | null; warnings?: unknown; report?: { newKeys?: number; findings?: number } }>('POST', '/cli/standing-keys/reports', body);
      const warnings = Array.isArray(answer.warnings) ? answer.warnings.filter((w): w is string => typeof w === 'string').slice(0, 5) : [];
      if (answer.accepted === false) out.push({ scope, state: 'refused', reason: typeof answer.reason === 'string' ? answer.reason : 'not accepted' });
      else out.push({ scope, state: 'sent', newKeys: Number(answer.report?.newKeys ?? 0), findings: Number(answer.report?.findings ?? 0), ...(typeof answer.completeIgnored === 'string' ? { partial: answer.completeIgnored } : {}), ...(warnings.length ? { warnings } : {}) });
    } catch (e) {
      const reason = e instanceof CliLoginRequiredError || e instanceof CliApiError ? e.message : `the request failed (${e instanceof Error ? e.message : String(e)})`;
      out.push({ scope, state: 'not-sent', reason });
    }
  };
  const laptopReports = [
    ...(reports.machine ? [{ scope: 'machine' as const, report: reports.machine, project: undefined }] : []),
    ...(reports.project ? [{ scope: 'project' as const, report: reports.project, project: reports.project.key }] : []),
  ];
  if (laptopReports.length) {
    let machineId: string | null = null;
    let why: string | null = null;
    try {
      const me = await readCliMe(client);
      const agent = configAgentIds(target.config).map((id) => me.agents.find((a) => a.id === id && a.machine !== null)).find((a) => a !== undefined);
      machineId = agent?.machine?.id ?? null;
      if (!machineId) why = 'none of this machine\'s agents has a machine record (governagents init registers them)';
    } catch (e) {
      why = e instanceof Error ? e.message : String(e);
    }
    for (const { scope, report, project } of laptopReports) {
      if (!machineId) { out.push({ scope, state: 'not-sent', reason: why ?? 'no machine record' }); continue; }
      // Every finding is sent (capacity limits, 22 November 2026): past the workspace's plan value the server keeps the
      // first ones, marks the report incomplete and says so; it never refuses the count.
      await post(scope, { scope: { kind: 'machine', machineId, ...(project ? { project } : {}) }, complete: report.complete, findings: report.findings });
    }
  }
  if (reports.repo) {
    await post('repo', { scope: { kind: 'repo', ref: reports.repo.ref, commit: reports.repo.commit, defaultBranch: reports.repo.defaultBranch }, complete: reports.repo.complete, findings: reports.repo.findings });
  }
  return out;
}
