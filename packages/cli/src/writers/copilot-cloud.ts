/**
 * The Copilot cloud pull request of `governagents init --repo` ("`--repo` … opens the Copilot cloud pull request").
 *
 * In a GitHub repository it puts the files of the template functions
 * (`../templates/copilot-cloud-agent.ts`) on a new branch and opens a pull request into the default
 * branch, then prints the steps no file can do (`copilotRepoGuidance`):
 *
 *   .github/hooks/governagents.json              `copilotCloudHooksJson()`: the repo mode's data, with its
 *                                             fixed binary path (the managed install's root-owned
 *                                             path) and 600 s
 *   .github/workflows/copilot-setup-steps.yml `copilotSetupStepsYaml({ tenantSlug, host, version,
 *                                             manifestUrl, binarySha256 })`: the release this machine
 *                                             verified (`~/.swayantra/release/manifest.json`)
 *   CODEOWNERS                                `copilotCodeownersLines()`, in the repository's existing
 *                                             file (GitHub's search order: `.github/`, the root,
 *                                             `docs/`) or `.github/CODEOWNERS`; a block written
 *                                             before is replaced, everything else is kept
 *
 * The pull request's description carries `copilotRulesetJson()` to apply and the guidance.
 *
 * How the branch is made. Nothing in the working tree, the index or `HEAD` is touched (the project writers have just written the working tree, for the user to commit): the default branch is
 * fetched from the GitHub remote, the files are hashed into the object store, and a temporary index
 * (`GIT_INDEX_FILE` in a private temporary directory) builds the tree, which `git commit-tree` commits
 * on the fetched commit. The branch is `governagents/copilot-cloud-agent-<first 8 of the tree>`, so the
 * same files make the same branch: a re-run finds it (and its open pull request) instead of opening
 * another, and never force-pushes. Files already as they should be on the default branch: nothing is
 * made.
 *
 * With `gh` signed in to the repository's host (`gh auth status --hostname`), the branch is pushed
 * (`git push`, no force) and `gh pr create` opens the pull request; an open one for the same branch is
 * reported instead. Otherwise the branch stays local and the push and pull-request commands are
 * printed, with the compare page; the commit message carries the description, so `gh pr create
 * --fill` and the compare page start from it. The code owners come from `--code-owner`, or are the
 * signed-in `gh` account; with neither, nothing is made (a CODEOWNERS line without an owner protects
 * nothing).
 *
 * git and gh run without a shell, with this process's environment minus the variables that would
 * point git at another repository or index, `GIT_TERMINAL_PROMPT=0` and `GH_PROMPT_DISABLED=1` (a
 * credential prompt fails instead of hanging), and a deadline each.
 *
 * Not GitHub (github.com or a `<name>.ghe.com` host), no verified release manifest on this machine
 * (a Homebrew install or a run from source has none; today every manifest is refused until the
 * maintainer makes the release key), or a plain-http control plane: skipped, with why. Open
 * source (`packages/cli`): git, gh and local files; no tenant or database code.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { RELEASE_MANIFEST_KEYS } from '../release/keys';
import { checkFreshness, verifyManifest, type ReleaseKeys } from '../release/manifest';
import { installedManifestFiles, sitePaths, siteUrl } from '../release/site';
import { siteOf } from '../release/update';
import {
  COPILOT_CLOUD_BINARY_FILES,
  COPILOT_CLOUD_TARGET,
  COPILOT_HOOKS_FILE,
  COPILOT_SETUP_STEPS_FILE,
  CopilotTemplateError,
  DEFAULT_CODEOWNERS_PATH,
  copilotCloudHooksJson,
  copilotCodeownersLines,
  copilotRepoGuidance,
  copilotRulesetJson,
  copilotSetupStepsYaml,
} from '../templates/copilot-cloud-agent';
import { findExecutable, unifiedDiff } from './common';

/** Where GitHub looks for CODEOWNERS, in its order ("it will search for them in that order and use the first one it finds"). */
export const CODEOWNERS_LOCATIONS = ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'] as const;
export const COPILOT_CLOUD_BRANCH_PREFIX = 'governagents/copilot-cloud-agent-';
export const COPILOT_CLOUD_PR_TITLE = 'Govern the Copilot cloud agent with Govern Agents';
/** The first line `copilotSetupStepsYaml` writes: a setup-steps file that starts with it is ours (under either name: `swayantra` before the rename). */
const SETUP_STEPS_HEADERS = ['# Written by governagents init --repo', '# Written by swayantra init --repo'];
/** The variables that would point git at another repository, work tree or index. */
const GIT_ENV_STRIPPED = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_NAMESPACE', 'GIT_PREFIX'];
const TOOL_DIRS = ['/usr/bin', '/usr/local/bin', '/opt/homebrew/bin'];
const NETWORK_MS = 120_000;
const LOCAL_MS = 30_000;
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const BRANCH_RE = /^(?!-)(?!.*\.\.)(?!.*\/\/)[A-Za-z0-9._/-]{1,200}(?<![./])$/;
const GH_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

/** Runs a program without a shell: `cwd`, the environment, optional stdin, a deadline. */
export type CloudExec = (file: string, args: readonly string[], opts: { cwd: string; env: Readonly<Record<string, string | undefined>>; input?: string; timeoutMs: number }) => { status: number | null; stdout: string; stderr: string };

export const defaultCloudExec: CloudExec = (file, args, opts) => {
  const r = spawnSync(file, [...args], { cwd: opts.cwd, env: opts.env as NodeJS.ProcessEnv, encoding: 'utf8', timeout: opts.timeoutMs, input: opts.input, stdio: [opts.input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024 });
  return { status: r.status, stdout: r.stdout ?? '', stderr: (r.stderr ?? '') || (r.error?.message ?? '') };
};

export interface CopilotCloudDeps {
  exec: CloudExec;
  /** The environment git and gh run with (`cloudEnv(process.env)` by default). */
  env: Readonly<Record<string, string | undefined>>;
  /** The git and gh executables; null when not found. */
  git: string | null;
  gh: string | null;
  /** The home whose `~/.swayantra/release/` holds the verified manifest. */
  home: string;
  /** The release keys compiled into this build (`RELEASE_MANIFEST_KEYS`); tests pass their own. */
  releaseKeys: ReleaseKeys;
  now: () => number;
  /** A fresh private directory for the temporary index; removed after use. */
  tmpDir: () => string;
}

/** This process's environment for git and gh: no variable that redirects git, and no prompt that could hang. */
export function cloudEnv(base: Readonly<Record<string, string | undefined>>): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(base)) if (!GIT_ENV_STRIPPED.includes(k)) env[k] = v;
  env.GIT_TERMINAL_PROMPT = '0';
  env.GH_PROMPT_DISABLED = '1';
  env.GH_NO_UPDATE_NOTIFIER = '1';
  return env;
}

/** This machine's git and gh, its environment and the compiled-in release keys. */
export function machineCopilotCloudDeps(home: string, over: Partial<CopilotCloudDeps> = {}): CopilotCloudDeps {
  const env = over.env ?? cloudEnv(process.env);
  return {
    exec: defaultCloudExec,
    env,
    git: findExecutable('git', env.PATH, TOOL_DIRS),
    gh: findExecutable('gh', env.PATH, TOOL_DIRS),
    home,
    releaseKeys: RELEASE_MANIFEST_KEYS,
    now: () => Date.now(),
    tmpDir: () => mkdtempSync(path.join(os.tmpdir(), 'swayantra-pr-')),
    ...over,
  };
}

export interface CopilotCloudInput {
  /** The repository (any directory in it); the files go at the top of its work tree. */
  projectDir: string;
  tenantSlug: string;
  /** The control plane's https origin (the CLI login's `apiBase`). */
  apiBase: string;
  /** `--code-owner`; null: the signed-in gh account. */
  owners: readonly string[] | null;
}

export interface CloudRepo {
  /** `github.com` or `<name>.ghe.com`. */
  host: string;
  owner: string;
  name: string;
  /** The git remote it was found under, and that remote's configured URL. */
  remote: string;
  url: string;
}

export interface CloudFile {
  path: string;
  before: string | null;
  after: string;
  changed: boolean;
  diff: string;
}

export interface CopilotCloudPlan {
  root: string;
  repo: CloudRepo;
  defaultBranch: string;
  /** The default branch's commit the branch is made on, and its tree. */
  base: string;
  baseTree: string;
  /** The tree with the files; equal to `baseTree` when nothing changes. */
  tree: string;
  branch: string;
  files: CloudFile[];
  changed: boolean;
  /** gh: installed and signed in to the repository's host, installed and not signed in, or not installed. */
  gh: 'signed-in' | 'signed-out' | 'absent';
  owners: string[];
  ownersFrom: 'flag' | 'gh';
  release: { version: string; sha256: string; manifestUrl: string };
  title: string;
  body: string;
  ruleset: string;
  guidance: string;
  notes: string[];
}

export type CopilotCloudSkipReason = 'not-https' | 'no-git' | 'not-a-repository' | 'not-github' | 'no-release' | 'no-owners' | 'declined';
export interface CopilotCloudSkip { state: 'skipped'; reason: CopilotCloudSkipReason; detail: string }
export interface CopilotCloudFailure { state: 'failed'; step: string; detail: string; commands?: string[] }

export type CopilotCloudResult =
  /** The pull request was opened. */
  | { state: 'opened'; branch: string; base: string; url: string; files: string[] }
  /** An open pull request from the same branch already exists. */
  | { state: 'existing'; branch: string; base: string; url: string; files: string[] }
  /** The branch was made here; the push and the pull request are the printed commands. */
  | { state: 'branch'; branch: string; base: string; files: string[]; commands: string[]; compareUrl: string; why: string }
  /** The default branch already has the files. */
  | { state: 'unchanged'; base: string }
  | CopilotCloudSkip
  | CopilotCloudFailure;

export interface CopilotCloudWriter {
  plan(input: CopilotCloudInput): CopilotCloudPlan | CopilotCloudSkip | CopilotCloudFailure;
  apply(plan: CopilotCloudPlan): CopilotCloudResult;
}

const skip = (reason: CopilotCloudSkipReason, detail: string): CopilotCloudSkip => ({ state: 'skipped', reason, detail });
const fail = (step: string, detail: string, commands?: string[]): CopilotCloudFailure => ({ state: 'failed', step, detail, ...(commands ? { commands } : {}) });
const firstLine = (r: { stderr: string; stdout: string }) => (r.stderr.trim() || r.stdout.trim()).split('\n')[0] ?? '';

/** A GitHub repository from a remote URL (https, scp-like ssh or `ssh://`), or null. */
export function parseGitHubRemote(url: string): Omit<CloudRepo, 'remote' | 'url'> | null {
  const m = /^(?:https:\/\/(?:[^@/]+@)?([^/:]+)\/|ssh:\/\/(?:[^@/]+@)?([^/:]+)(?::\d+)?\/|(?:[^@/]+@)?([^/:]+):(?!\/))([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?$/.exec(url.trim());
  if (!m) return null;
  const host = (m[1] ?? m[2] ?? m[3] ?? '').toLowerCase();
  if (host !== 'github.com' && !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com$/.test(host)) return null;
  const name = m[5]!;
  if (name === '.' || name === '..') return null;
  return { host, owner: m[4]!, name };
}

/** The verified release this machine installed: the version, its linux-x64 sha256 and its manifest URL on the install site. */
export type CloudRelease = { ok: true; version: string; sha256: string; manifestUrl: string; binaryFile: string; expired: string | null } | { ok: false; detail: string };

export function savedCloudRelease(home: string, keys: ReleaseKeys, now: number): CloudRelease {
  const files = installedManifestFiles(home);
  let text: string;
  let sig: string;
  try { text = readFileSync(files.manifest, 'utf8'); sig = readFileSync(files.signature, 'utf8'); } catch {
    return { ok: false, detail: `no verified release manifest at ${files.manifest} (the install line and the npm package save it; a Homebrew install or a run from source has none), so the setup steps cannot pin a release` };
  }
  const v = verifyManifest(text, sig, keys);
  if (!v.ok) return { ok: false, detail: `the saved release manifest ${files.manifest} is refused (${v.reason}: ${v.detail}), so the setup steps cannot pin a release` };
  const site = siteOf(v.manifest, COPILOT_CLOUD_TARGET);
  if (!site.ok) return { ok: false, detail: `${site.detail}; the setup steps need the ${COPILOT_CLOUD_TARGET} binary of the release` };
  const fresh = checkFreshness(v.manifest, now);
  // The binary's file name as the manifest names it (`swayantra-linux-x64` in a release from before the rename).
  const named = path.posix.basename(site.artifact.url.split(/[?#]/)[0]!);
  const binaryFile = COPILOT_CLOUD_BINARY_FILES.includes(named) ? named : COPILOT_CLOUD_BINARY_FILES[0]!;
  return { ok: true, version: v.manifest.version, sha256: site.artifact.sha256, manifestUrl: siteUrl(site.base, sitePaths.manifest(v.manifest.version)), binaryFile, expired: fresh.ok ? null : fresh.detail };
}

/** CODEOWNERS with our block: a block written before (the marker line and the lines of our paths right after it) is taken out, and ours goes at the end, where it wins. */
export function mergeCodeowners(existing: string | null, lines: readonly string[]): string {
  if (existing === null || existing.trim() === '') return `${lines.join('\n')}\n`;
  const eol = existing.includes('\r\n') ? '\r\n' : '\n';
  const src = existing.split(/\r?\n/);
  if (src.at(-1) === '') src.pop();
  const marker = lines[0]!;
  const ours = new Set(lines.slice(1).map((l) => l.split(' ')[0]!));
  const kept: string[] = [];
  for (let i = 0; i < src.length; i++) {
    if (src[i]!.trim() === marker) {
      while (i + 1 < src.length && ours.has(src[i + 1]!.trim().split(/\s+/)[0]!)) i++;
      continue;
    }
    kept.push(src[i]!);
  }
  while (kept.length > 0 && kept.at(-1)!.trim() === '') kept.pop();
  return `${[...kept, ...(kept.length > 0 ? [''] : []), ...lines].join(eol)}${eol}`;
}

function prBody(p: { repo: CloudRepo; release: CopilotCloudPlan['release']; tenantSlug: string; host: string; codeowners: string; owners: string[]; ruleset: string; guidance: string; notes: string[] }): string {
  return [
    'This pull request puts the GitHub Copilot cloud agent behind Govern Agents. `governagents init --repo` opened it, from the template functions in `packages/cli/src/templates/copilot-cloud-agent.ts`.',
    '',
    '**What it adds**',
    '',
    `- \`${COPILOT_HOOKS_FILE}\`: PreToolUse and PostToolUse hooks that run \`governagents hook copilot-cloud-agent\` on every tool call, at the managed install's root-owned path.`,
    `- \`${COPILOT_SETUP_STEPS_FILE}\`: the job Copilot runs before it starts work. It installs governagents ${p.release.version} (linux-x64 sha256 \`${p.release.sha256}\`), checks it against the release's signed manifest, and exchanges the job's GitHub Actions OIDC token for a short-lived agent key in the Govern Agents workspace \`${p.tenantSlug}\` at https://${p.host}.`,
    `- \`${p.codeowners}\`: lines that make a change to these files need a review from ${p.owners.join(', ')}.`,
    ...p.notes.map((n) => `- ${n}`),
    '',
    `**Copilot CLI and VS Code read \`${COPILOT_HOOKS_FILE}\` too.** On a laptop without the managed install (\`/usr/local/lib/governagents/governagents\`), Copilot CLI denies every tool call in this repository ("hook errored"), and VS Code's Local harness treats the missing command as non-blocking. With the managed install and a Copilot CLI install of Govern Agents, each Copilot CLI call is decided twice. \`governagents doctor\` reports both (https://governagents.io/docs/coding-agents/copilot-cloud-agent).`,
    '',
    `**The ruleset to apply** (Settings > Rules > Rulesets, or \`gh api --method POST repos/${p.repo.owner}/${p.repo.name}/rulesets --input ruleset.json\` with this JSON in ruleset.json):`,
    '',
    '```json',
    p.ruleset.trimEnd(),
    '```',
    '',
    '**What no file can do**',
    '',
    p.guidance,
    '',
  ].join('\n');
}

/** The writer, on these dependencies (or a function that makes them, called once on first use). */
export function copilotCloudWriter(depsOrMake: CopilotCloudDeps | (() => CopilotCloudDeps)): CopilotCloudWriter {
  let made: CopilotCloudDeps | null = typeof depsOrMake === 'function' ? null : depsOrMake;
  const deps = (): CopilotCloudDeps => (made ??= (depsOrMake as () => CopilotCloudDeps)());

  const run = (file: string, args: readonly string[], cwd: string, opts: { input?: string; timeoutMs?: number; env?: Record<string, string> } = {}) => {
    const d = deps();
    return d.exec(file, args, { cwd, env: opts.env ? { ...d.env, ...opts.env } : d.env, timeoutMs: opts.timeoutMs ?? LOCAL_MS, ...(opts.input !== undefined ? { input: opts.input } : {}) });
  };

  function plan(input: CopilotCloudInput): CopilotCloudPlan | CopilotCloudSkip | CopilotCloudFailure {
    const d = deps();
    let api: URL;
    try { api = new URL(input.apiBase); } catch { return skip('not-https', `${input.apiBase} is not a URL`); }
    if (api.protocol !== 'https:') return skip('not-https', `the control plane ${api.origin} is not https, and the setup steps reach it over https only`);
    const host = api.host.toLowerCase();
    if (!d.git) return skip('no-git', 'git was not found on PATH');
    const git = d.git;
    let root = path.resolve(input.projectDir);
    const g = (args: readonly string[], opts: { input?: string; timeoutMs?: number; env?: Record<string, string> } = {}) => run(git, args, root, opts);
    const top = g(['rev-parse', '--show-toplevel']);
    if (top.status !== 0 || !top.stdout.trim()) return skip('not-a-repository', `${root} is not in a git repository`);
    root = top.stdout.trim();

    // The GitHub remote: origin first, then the first other remote on GitHub. The configured URL, not `get-url`'s rewritten one.
    const remotes = g(['remote']).stdout.split('\n').map((r) => r.trim()).filter(Boolean);
    let repo: CloudRepo | null = null;
    for (const remote of [...remotes.filter((r) => r === 'origin'), ...remotes.filter((r) => r !== 'origin')]) {
      const url = g(['config', '--get', `remote.${remote}.url`]).stdout.trim();
      const parsed = url ? parseGitHubRemote(url) : null;
      if (parsed) { repo = { ...parsed, remote, url }; break; }
    }
    if (!repo) return skip('not-github', `no remote of ${root} is a GitHub repository (github.com or <name>.ghe.com)${remotes.length ? `: ${remotes.join(', ')}` : ''}`);

    const release = savedCloudRelease(d.home, d.releaseKeys, d.now());
    if (!release.ok) return skip('no-release', release.detail);

    // gh, and the code owners.
    let gh: CopilotCloudPlan['gh'] = 'absent';
    if (d.gh) gh = run(d.gh, ['auth', 'status', '--hostname', repo.host], root, { timeoutMs: NETWORK_MS }).status === 0 ? 'signed-in' : 'signed-out';
    let owners = (input.owners ?? []).map((o) => o.trim()).filter(Boolean);
    let ownersFrom: CopilotCloudPlan['ownersFrom'] = 'flag';
    if (owners.length === 0) {
      const login = gh === 'signed-in' ? run(d.gh!, ['api', '--hostname', repo.host, 'user', '--jq', '.login'], root, { timeoutMs: NETWORK_MS }) : null;
      const name = login?.status === 0 ? login.stdout.trim() : '';
      if (!GH_LOGIN_RE.test(name)) return skip('no-owners', 'name who must review a change to the Copilot hooks and setup steps: governagents init --repo --code-owner @org/team (or sign gh in, and the signed-in account is used); a CODEOWNERS line without an owner protects nothing');
      owners = [`@${name}`];
      ownersFrom = 'gh';
    }

    // The default branch, fetched.
    let defaultBranch: string | null = null;
    const sym = g(['ls-remote', '--symref', repo.remote, 'HEAD'], { timeoutMs: NETWORK_MS });
    const symRef = /^ref: refs\/heads\/(\S+)\tHEAD$/m.exec(sym.stdout);
    if (sym.status === 0 && symRef) defaultBranch = symRef[1]!;
    const notes: string[] = [];
    if (!defaultBranch) {
      const local = g(['symbolic-ref', '--quiet', `refs/remotes/${repo.remote}/HEAD`]).stdout.trim();
      if (local.startsWith(`refs/remotes/${repo.remote}/`)) defaultBranch = local.slice(`refs/remotes/${repo.remote}/`.length);
    }
    if (!defaultBranch || !BRANCH_RE.test(defaultBranch)) return fail('default-branch', `cannot tell the default branch of ${repo.remote} (${firstLine(sym) || 'no HEAD'})`);
    let base = '';
    const fetched = g(['fetch', '--quiet', '--no-tags', '--no-recurse-submodules', repo.remote, `refs/heads/${defaultBranch}`], { timeoutMs: NETWORK_MS });
    if (fetched.status === 0) base = g(['rev-parse', '--verify', '--quiet', 'FETCH_HEAD^{commit}']).stdout.trim();
    if (!SHA_RE.test(base)) {
      base = g(['rev-parse', '--verify', '--quiet', `refs/remotes/${repo.remote}/${defaultBranch}^{commit}`]).stdout.trim();
      if (!SHA_RE.test(base)) return fail('fetch', `cannot fetch ${defaultBranch} from ${repo.remote}: ${firstLine(fetched)}`);
      notes.push(`${repo.remote} could not be reached, so the branch starts from the last fetched ${repo.remote}/${defaultBranch}.`);
    }
    const baseTree = g(['rev-parse', `${base}^{tree}`]).stdout.trim();

    // What the default branch has today.
    const entries = new Map<string, { mode: string; type: string; sha: string }>();
    const listed = g(['ls-tree', '-z', base, '--', COPILOT_HOOKS_FILE, COPILOT_SETUP_STEPS_FILE, ...CODEOWNERS_LOCATIONS]);
    if (listed.status !== 0) return fail('read', `cannot read ${defaultBranch}: ${firstLine(listed)}`);
    for (const rec of listed.stdout.split('\0').filter(Boolean)) {
      const m = /^(\d{6}) (\w+) ([0-9a-f]+)\t(.+)$/.exec(rec);
      if (m) entries.set(m[4]!, { mode: m[1]!, type: m[2]!, sha: m[3]! });
    }
    const read = (p: string): { text: string | null; mode: string } | CopilotCloudFailure => {
      const e = entries.get(p);
      if (!e) return { text: null, mode: '100644' };
      if (e.type !== 'blob' || (e.mode !== '100644' && e.mode !== '100755')) return fail('read', `${p} on ${defaultBranch} is not a regular file (mode ${e.mode}); leave it as a file, then run governagents init --repo again`);
      const r = g(['cat-file', 'blob', e.sha]);
      return r.status === 0 ? { text: r.stdout, mode: e.mode } : fail('read', `cannot read ${p}: ${firstLine(r)}`);
    };

    // The files.
    const codeownersPath = CODEOWNERS_LOCATIONS.find((p) => entries.has(p)) ?? DEFAULT_CODEOWNERS_PATH;
    let hooks: string;
    let setup: string;
    let lines: string[];
    let ruleset: string;
    let guidance: string;
    try {
      hooks = copilotCloudHooksJson();
      setup = copilotSetupStepsYaml({ tenantSlug: input.tenantSlug, host, version: release.version, manifestUrl: release.manifestUrl, binarySha256: release.sha256, binaryFile: release.binaryFile });
      lines = copilotCodeownersLines({ owners, codeownersPath });
      ruleset = copilotRulesetJson();
      guidance = copilotRepoGuidance({ host, tenantSlug: input.tenantSlug, consoleOrigin: api.origin });
    } catch (e) {
      if (e instanceof CopilotTemplateError) return fail('template', e.message);
      throw e;
    }
    const wanted: Array<{ path: string; text: (before: string | null) => string }> = [
      { path: COPILOT_HOOKS_FILE, text: () => hooks },
      { path: COPILOT_SETUP_STEPS_FILE, text: () => setup },
      { path: codeownersPath, text: (before) => mergeCodeowners(before, lines) },
    ];
    const files: CloudFile[] = [];
    const modes = new Map<string, string>();
    for (const w of wanted) {
      const cur = read(w.path);
      if ('state' in cur) return cur;
      const after = w.text(cur.text);
      const changed = cur.text !== after;
      modes.set(w.path, cur.mode);
      files.push({ path: w.path, before: cur.text, after, changed, diff: changed ? unifiedDiff(cur.text, after, w.path) : '' });
    }
    const replaces: string[] = [];
    const setupBefore = files[1]!.before;
    if (setupBefore !== null && files[1]!.changed && !SETUP_STEPS_HEADERS.some((h) => setupBefore.startsWith(h))) {
      replaces.push(`This replaces the repository's own ${COPILOT_SETUP_STEPS_FILE}: move its steps into the new copilot-setup-steps job before merging (Copilot runs only that one job).`);
    }
    notes.push(...replaces);
    if (release.expired) notes.push(`The pinned release's saved manifest has expired (${release.expired}); the setup steps check the install site's copy, which must be re-signed, or run governagents update and governagents init --repo again.`);
    const changed = files.some((f) => f.changed);

    // The tree, from a temporary index: the working tree, the index and HEAD are not touched.
    let tree = baseTree;
    if (changed) {
      const dir = d.tmpDir();
      try {
        const env = { GIT_INDEX_FILE: path.join(dir, 'index') };
        const rt = g(['read-tree', base], { env });
        if (rt.status !== 0) return fail('tree', `git read-tree: ${firstLine(rt)}`);
        for (const f of files) {
          if (!f.changed) continue;
          const blob = g(['hash-object', '-w', '--stdin'], { input: f.after });
          const sha = blob.stdout.trim();
          if (blob.status !== 0 || !SHA_RE.test(sha)) return fail('tree', `git hash-object (${f.path}): ${firstLine(blob)}`);
          const ui = g(['update-index', '--add', '--cacheinfo', `${modes.get(f.path)},${sha},${f.path}`], { env });
          if (ui.status !== 0) return fail('tree', `git update-index (${f.path}): ${firstLine(ui)}`);
        }
        const wt = g(['write-tree'], { env });
        tree = wt.stdout.trim();
        if (wt.status !== 0 || !SHA_RE.test(tree)) return fail('tree', `git write-tree: ${firstLine(wt)}`);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
    const branch = `${COPILOT_CLOUD_BRANCH_PREFIX}${tree.slice(0, 8)}`;
    const body = prBody({ repo, release, tenantSlug: input.tenantSlug, host, codeowners: codeownersPath, owners, ruleset, guidance, notes: replaces });
    return { root, repo, defaultBranch, base, baseTree, tree, branch, files, changed, gh, owners, ownersFrom, release: { version: release.version, sha256: release.sha256, manifestUrl: release.manifestUrl }, title: COPILOT_CLOUD_PR_TITLE, body, ruleset, guidance, notes };
  }

  function apply(p: CopilotCloudPlan): CopilotCloudResult {
    if (!p.changed) return { state: 'unchanged', base: p.defaultBranch };
    const d = deps();
    const git = d.git!;
    const g = (args: readonly string[], opts: { input?: string; timeoutMs?: number } = {}) => run(git, args, p.root, opts);
    const repoRef = `${p.repo.host}/${p.repo.owner}/${p.repo.name}`;
    const files = p.files.filter((f) => f.changed).map((f) => f.path);
    const commands = [`git push ${p.repo.remote} ${p.branch}`, `gh pr create --repo ${repoRef} --base ${p.defaultBranch} --head ${p.branch} --fill`];
    const compareUrl = `https://${p.repo.host}/${p.repo.owner}/${p.repo.name}/compare/${p.defaultBranch}...${p.branch}?expand=1`;

    // The local branch: made once, found again on a re-run (its name is its tree).
    const ref = `refs/heads/${p.branch}`;
    const have = g(['rev-parse', '--verify', '--quiet', `${ref}^{tree}`]).stdout.trim();
    if (have && have !== p.tree) return fail('branch', `a branch ${p.branch} already exists with other files; delete it (git branch -D ${p.branch}) and run governagents init --repo again`);
    if (!have) {
      const c = g(['commit-tree', p.tree, '-p', p.base, '-F', '-'], { input: `${p.title}\n\n${p.body}` });
      const commit = c.stdout.trim();
      if (c.status !== 0 || !SHA_RE.test(commit)) return fail('commit', `git commit-tree: ${firstLine(c)} (git needs your name and email: git config user.name and user.email)`);
      const u = g(['update-ref', ref, commit, '']);
      if (u.status !== 0) return fail('branch', `git update-ref ${ref}: ${firstLine(u)}`);
    }
    if (p.gh !== 'signed-in') {
      const why = p.gh === 'absent' ? 'gh is not installed' : `gh is not signed in to ${p.repo.host} (gh auth login --hostname ${p.repo.host})`;
      return { state: 'branch', branch: p.branch, base: p.defaultBranch, files, commands, compareUrl, why };
    }

    // Push (never forced), then the pull request, unless one is open for this branch.
    const remoteHas = g(['ls-remote', '--heads', p.repo.remote, ref], { timeoutMs: NETWORK_MS });
    if (remoteHas.status !== 0) return fail('push', `cannot reach ${p.repo.remote}: ${firstLine(remoteHas)}`, commands);
    if (!remoteHas.stdout.trim()) {
      const push = g(['push', '--quiet', p.repo.remote, `${ref}:${ref}`], { timeoutMs: NETWORK_MS });
      if (push.status !== 0) return fail('push', `git push ${p.repo.remote} ${p.branch}: ${firstLine(push)}`, commands);
    }
    const gh = d.gh!;
    const list = run(gh, ['pr', 'list', '--repo', repoRef, '--head', p.branch, '--state', 'open', '--json', 'url', '--limit', '1'], p.root, { timeoutMs: NETWORK_MS });
    if (list.status === 0) {
      try {
        const open = JSON.parse(list.stdout) as Array<{ url?: unknown }>;
        const url = Array.isArray(open) ? open.find((x) => typeof x?.url === 'string')?.url : undefined;
        if (typeof url === 'string') return { state: 'existing', branch: p.branch, base: p.defaultBranch, url, files };
      } catch { /* no list: create */ }
    }
    const created = run(gh, ['pr', 'create', '--repo', repoRef, '--base', p.defaultBranch, '--head', p.branch, '--title', p.title, '--body-file', '-'], p.root, { input: p.body, timeoutMs: NETWORK_MS });
    const url = created.stdout.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('https://')).at(-1);
    if (created.status !== 0 || !url) return fail('pull-request', `gh pr create: ${firstLine(created)}`, [commands[1]!]);
    return { state: 'opened', branch: p.branch, base: p.defaultBranch, url, files };
  }

  return { plan, apply };
}

/** One line for init's summary. */
export function copilotCloudNote(r: CopilotCloudResult, repo: string | null): string {
  const where = repo ? ` (${repo})` : '';
  switch (r.state) {
    case 'opened': return `Opened the Copilot cloud pull request${where}: ${r.url}. Merge it, then do the steps printed with it.`;
    case 'existing': return `The Copilot cloud pull request${where} is already open: ${r.url}.`;
    case 'branch': return `The Copilot cloud pull request${where} is on the local branch ${r.branch}, not pushed (${r.why}): ${r.commands.join(', then ')}; or push it and open ${r.compareUrl}.`;
    case 'unchanged': return `The Copilot cloud agent files are already on ${r.base}${where}; no pull request was needed.`;
    case 'skipped': return r.reason === 'declined' ? 'The Copilot cloud pull request was not opened (declined): run governagents init --repo again to open it.' : `The Copilot cloud pull request was not opened: ${r.detail}.`;
    case 'failed': return `The Copilot cloud pull request was not opened (${r.step}): ${r.detail}${r.commands?.length ? `; to finish by hand: ${r.commands.join(', then ')}` : ''}.`;
  }
}
