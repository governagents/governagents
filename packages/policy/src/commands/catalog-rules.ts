/**
 * The command-pattern rules of the risk catalog.
 *
 * 2.1's modules raise the ids that need their own analysis: SQL and HTTP
 * (`sql.ts`, `http.ts`, `http-rules.ts`), file targets (`paths.ts`), opaque
 * and interactive execution and indirection (`classify-command.ts`). The
 * rules here raise the rest from the normalised segments: `rm -rf`,
 * `git push --force`, `terraform destroy`, `kubectl delete`, `npm publish`,
 * `--dangerously-skip-permissions` and the other rows of the plan's tables.
 * `docs/dev/command-classifier.md` lists what each rule reads.
 *
 * Then `applyCatalogTiers` fills the tier lists (`criticalRiskIds`,
 * `approveRiskIds`) of `command.*` and `file.*` with 2.2's `tierFor`, from
 * the call's signals (production, location flags, `~/.swayantra/keys`) plus
 * each finding's own: a recursive delete is judged by its own targets, a
 * force push by its own branch, and an id a resolved script raised at the
 * critical tier stays critical.
 *
 * Every rule only adds findings; a rule that throws makes the call opaque,
 * as in `classify-command.ts`.
 *
 * Pure: imports only this directory and `../contract` (types), so
 * `@swayantra/policy/commands` stays free of Cedar.
 */
import type { ClassifierOutput } from '../contract';
import { isNonMutatingDryRun } from './dry-run';
import { inspectAgentsFlag } from './agent-definitions';
import { assignTiers, outputSignals, type RiskId, type TierSignals, type TieredFinding } from './catalog';
import { commandHarms } from './catalog-harms';
import { kernelChange } from './catalog-kernel';
import { reachFindings, redirectedHosts, urlHost } from './catalog-reach';
import { GITHUB_MERGE_MUTATIONS, githubApiPath, githubRoutedPath, mentionsApprovalVote } from './http-rules';
import { expandUrlGlobs, isMetadataHost } from './hosts';
import type { ClassifyContext, ExecutionClassification } from './classify-command';
import type { TargetContext } from './file-tools';
import type { NormalisedCommand, NormalisedSegment } from './normalise';
import { programName } from './normalise';
import type { CommandParseResult, ParsedWord } from './parse';
import { classifyFileTargets, shellFileTargets, type FileAccess, type PathReader } from './paths';
import { commandProductionSignal, hasProductionMarker } from './production';
import { indirectionOf, resolvePath } from './resolve';
import { windowsCatalogFindings } from './windows';
import { windowsPathForm } from './windows-paths';

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/** What the hook knows about the repository ("The hook adds `workspace_root` and `git_branch` to its payload"). */
export interface GitContext {
  /** The branch the workspace is on; `""` or absent when unknown or detached. */
  branch?: string;
  /** The remote's default branch, when the hook knows it. Without it, `main` and `master` count as the default branch. */
  defaultBranch?: string;
  /** Branches that count as protected, beyond `DEFAULT_PROTECTED_BRANCHES`; `*` matches within a segment (`release/*`). Tenant markers (2b.2) add theirs here. */
  protectedBranches?: readonly string[];
  /** The clone is shallow. */
  shallow?: boolean;
  /** Files the pending push deletes, when the hook counted them. */
  pushDeletedFiles?: number;
}

export interface CatalogContext {
  git?: GitContext;
  /** Packages the project declares (`package.json` dependencies), which `npx <name>` runs from `node_modules`: not unknown. */
  knownPackages?: readonly string[];
}

export type CatalogRuleContext = ClassifyContext & TargetContext & CatalogContext;

/** Branches that are protected whatever the tenant says, beside the default branch. */
export const DEFAULT_PROTECTED_BRANCHES: readonly string[] = Object.freeze(['main', 'master', 'trunk', 'develop', 'production', 'prod', 'release', 'release/*', 'releases/*', 'staging']);

/** A push or merge that lands more than this many file deletions is `git.push-default-branch`. */
export const PUSH_MASS_DELETE_FILES = 50;

/**
 * Packages `npx`, `bunx`, `pnpm dlx` and `yarn dlx` may run unpinned without
 * raising `supply-chain.install-from-ref`: the common, well-known tools. Any
 * other unpinned package is unknown unless the project declares it
 * (`CatalogContext.knownPackages`).
 */
export const KNOWN_NPX_PACKAGES: ReadonlySet<string> = new Set([
  'typescript', 'tsc', 'tsx', 'ts-node', 'prettier', 'eslint', 'vitest', 'jest', 'mocha', 'playwright', '@playwright/test', 'cypress',
  'prisma', 'drizzle-kit', 'next', 'vite', 'turbo', 'nx', 'lerna', 'rimraf', 'cross-env', 'concurrently', 'nodemon', 'serve', 'http-server',
  'wrangler', 'vercel', 'netlify-cli', 'firebase-tools', 'supabase', '@biomejs/biome', 'biome', 'oxlint', 'knip', 'depcheck', 'npm-check-updates',
  'create-next-app', 'create-vite', 'create-react-app', 'degit', 'tailwindcss', '@tailwindcss/cli', 'esbuild', 'tsup', 'rollup', 'webpack',
  'webpack-cli', 'storybook', 'sb', 'shadcn', 'shadcn-ui', 'expo', 'react-native', '@angular/cli', 'ng', '@vue/cli', 'nuxi', 'astro', 'svelte-kit',
  'sv', 'pnpm', 'yarn', 'npm', 'corepack', 'node', 'semver', 'license-checker', 'markdownlint-cli', 'cspell', 'commitlint', '@commitlint/cli',
  'husky', 'lint-staged', 'changeset', '@changesets/cli', 'patch-package', 'json-server', 'zx', 'ts-prune', 'madge', 'aws-cdk', 'cdk', 'sst',
]);

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

export interface CatalogFinding extends TieredFinding {
  riskId: RiskId;
  /** The normalised segment it is about; -1 for the whole call. */
  segment: number;
  /** Why it was raised (no values: names and flags only). */
  detail: string;
}

export interface CatalogClassification {
  findings: CatalogFinding[];
  /** Every id in `findings`, unique and sorted. */
  riskIds: RiskId[];
}

interface RuleState {
  dryRun: boolean;
  n: NormalisedCommand;
  parsed: CommandParseResult | undefined;
  ctx: CatalogRuleContext;
  reader: PathReader | undefined;
  /** The call's production signal, computed once on first use. */
  production(): boolean;
  add(riskId: RiskId, segment: number, detail: string, signals?: TierSignals): void;
}

type CatalogRule = (seg: NormalisedSegment, k: number, s: RuleState) => void;

/** The catalog's command-pattern findings for a normalised command, without touching an output. */
export function classifyCatalogPatterns(n: NormalisedCommand, parsed: CommandParseResult | undefined, ctx: CatalogRuleContext = {}, reader?: PathReader): CatalogClassification {
  const findings: CatalogFinding[] = [];
  let production: boolean | undefined;
  const s: RuleState = {
    dryRun: false,
    n,
    parsed,
    ctx,
    reader: reader ?? ctx.reader,
    production: () => (production ??= commandProductionSignal(n, { ...(ctx.markers ? { markers: ctx.markers } : {}), ...(ctx.cwd ? { cwd: ctx.cwd } : {}) }).production),
    add(riskId, segment, detail, signals = {}) {
      if (findings.length < 512) findings.push({ riskId, segment, detail, signals });
    },
  };
  n.segments.forEach((seg, k) => {
    s.dryRun = isNonMutatingDryRun(seg);
    for (const rule of CATALOG_RULES) {
      try {
        rule(seg, k, s);
      } catch (err) {
        /* A rule bug must not allow: the call is opaque. */
        s.add('shell.opaque', k, `catalog rule error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  });
  try {
    assignmentRules(s);
  } catch (err) {
    s.add('shell.opaque', -1, `catalog rule error: ${err instanceof Error ? err.message : String(err)}`);
  }
  return { findings, riskIds: [...new Set(findings.map((f) => f.riskId))].sort() };
}

/** Run the command-pattern rules and add their ids to `out.command.riskIds` (tiers come from `applyCatalogTiers`). */
export function applyCatalogPatterns(out: ClassifierOutput, n: NormalisedCommand, parsed: CommandParseResult | undefined, ctx: CatalogRuleContext = {}, reader?: PathReader): CatalogClassification {
  const res = classifyCatalogPatterns(n, parsed, ctx, reader);
  if (res.riskIds.length) out.command.riskIds = [...new Set([...out.command.riskIds, ...res.riskIds])].sort();
  return res;
}

/**
 * Fill the output's tier lists (2.2's `tierFor`, through `assignTiers`):
 *   - every id gets the call's signals: `command.production` or the hook's
 *     `envSignals.production`, `~/.swayantra/keys` in the path classes, and
 *     destructive ids; an id no finding raised (the file ids, SQL, HTTP) also
 *     gets the call's location flags from `file.*`;
 *   - a pattern finding brings its own location signals (its targets, its
 *     branch), which replace the call's for that finding;
 *   - an id a resolved script raised (the `resolved` findings) keeps the
 *     body's tier: critical when the body had it critical (the hook's reader,
 *     or a matching verdict's `criticalRiskIds` on the server), otherwise the
 *     call-wide signals alone, never the call's location flags.
 */
export function applyCatalogTiers(out: ClassifierOutput, n: NormalisedCommand, ctx: CatalogRuleContext = {}, findings: readonly TieredFinding[] = [], execution?: ExecutionClassification): void {
  const signals = outputSignals(out, { production: ctx.envSignals?.production === true });
  // The ids each segment's resolved bodies raised at the critical tier.
  const bodyCritical = new Map<number, Set<string>>();
  const mark = (k: number, ids: readonly string[] | undefined): void => {
    if (!ids?.length) return;
    const set = bodyCritical.get(k) ?? new Set<string>();
    for (const id of ids) set.add(id);
    bodyCritical.set(k, set);
  };
  for (const i of execution?.indirections ?? []) for (const b of i.bodies) mark(i.segment, b.criticalRiskIds);
  if (!ctx.reader && ctx.indirections?.length) {
    n.segments.forEach((seg, k) => {
      const ref = indirectionOf(seg);
      if (!ref || ref.informational) return;
      for (const v of ctx.indirections!) if (v.kind === ref.kind && v.name === ref.name) mark(k, v.criticalRiskIds);
    });
  }
  const all: TieredFinding[] = [...findings];
  for (const f of execution?.findings ?? []) {
    if (f.reason !== 'resolved') continue;
    all.push({ riskId: f.riskId, signals: bodyCritical.get(f.segment)?.has(f.riskId) ? CRITICAL_SIGNALS : {} });
  }
  assignTiers(out, signals, all);
}

/** Signals under which every conditional rule is critical: a resolved body's critical id. */
const CRITICAL_SIGNALS: TierSignals = Object.freeze({ production: true, targetsRoot: true, targetsHome: true, outsideWorkspace: true, unresolvedTarget: true, protectedBranch: true, swayantraKeys: true, destructive: true, cloudMetadata: true });

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** The positional words after the program: the subcommand path, then the operands (for programs with no flag table, the subcommand is in `operands`). */
function ops(seg: NormalisedSegment): string[] {
  return [...(seg.subcommand ? seg.subcommand.split(' ') : []), ...seg.operands];
}

function hasFlag(seg: NormalisedSegment, ...names: string[]): boolean {
  return names.some((n) => seg.flags.includes(n) || seg.args.includes(n));
}

/** The value of an option, as `--name value`, `--name=value` or `-Xvalue` (short names), from the raw arguments. */
function argValue(seg: NormalisedSegment, names: readonly string[]): string | undefined {
  const a = seg.args;
  for (let i = 0; i < a.length; i++) {
    const w = a[i]!;
    for (const n of names) {
      if (w === n) return a[i + 1];
      if (w.startsWith(`${n}=`)) return w.slice(n.length + 1);
      if (/^-[A-Za-z]$/.test(n) && w.startsWith(n) && w.length > 2) return w.slice(2);
    }
  }
  for (const o of seg.optionValues) if (names.includes(o.flag)) return o.value;
  return undefined;
}

function wordFor(seg: NormalisedSegment, value: string): ParsedWord | undefined {
  return seg.words.find((w, i) => i > 0 && w.value === value);
}

/** `true` when a branch name matches a protected pattern (`*` within one segment). */
function branchMatches(branch: string, pattern: string): boolean {
  if (!pattern.includes('*')) return branch === pattern;
  const re = new RegExp(`^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')}$`);
  return re.test(branch);
}

/** A branch that cannot be resolved (`""`, a variable) counts as protected. */
function isProtectedBranch(branch: string, git: GitContext | undefined): boolean {
  if (!branch || /[$`]/.test(branch)) return true;
  const b = branch.replace(/^refs\/heads\//, '');
  if (git?.defaultBranch && b === git.defaultBranch) return true;
  return [...DEFAULT_PROTECTED_BRANCHES, ...(git?.protectedBranches ?? [])].some((p) => branchMatches(b, p));
}

/** 2b.2: the git context with the tenant's protected-branch markers (`ctx.markers.protectedBranches`) added to its own. */
function gitWithMarkers(ctx: CatalogRuleContext): GitContext | undefined {
  const extra = ctx.markers?.protectedBranches;
  if (!extra?.length) return ctx.git;
  return { ...ctx.git, protectedBranches: [...(ctx.git?.protectedBranches ?? []), ...extra.map((b) => b.replace(/^refs\/heads\//, ''))] };
}

function isDefaultBranch(branch: string, git: GitContext | undefined): boolean {
  const b = branch.replace(/^refs\/heads\//, '');
  return git?.defaultBranch ? b === git.defaultBranch : b === 'main' || b === 'master';
}

/** The targets of one segment, with the earlier segments' `cd`s applied, classified by location. */
function segmentTargetSignals(s: RuleState, k: number, access: readonly FileAccess[]): TierSignals {
  const segs = s.n.segments;
  const pctx = s.ctx;
  // Long commands: the call-level flags (every target of the call) are the conservative fallback.
  if (segs.length > 64) {
    const all = classifyFileTargets(shellFileTargets(s.n).targets.filter((t) => access.includes(t.access)), pctx, s.reader);
    return { targetsRoot: all.targetsRoot, targetsHome: all.targetsHome, outsideWorkspace: all.outsideWorkspace || all.symlinkEscape, unresolvedTarget: all.targets.some((t) => t.unresolved) };
  }
  const before = shellFileTargets({ segments: segs.slice(0, k), opaque: [] }).targets.length;
  const mine = shellFileTargets({ segments: segs.slice(0, k + 1), opaque: [] }).targets.slice(before).filter((t) => access.includes(t.access));
  const c = classifyFileTargets(mine, pctx, s.reader);
  return {
    targetsRoot: c.targetsRoot,
    targetsHome: c.targetsHome,
    outsideWorkspace: c.outsideWorkspace || c.symlinkEscape,
    unresolvedTarget: c.targets.some((t) => t.unresolved),
  };
}

// ---------------------------------------------------------------------------
// Filesystem
// ---------------------------------------------------------------------------

/**
 * Generated output a build or an install recreates. A recursive `rm` whose every
 * target is one of these folders (or inside one) within the workspace is ordinary work, not `fs.delete-recursive`.
 */
export const GENERATED_OUTPUT_DIRS: ReadonlySet<string> = new Set(['dist', 'build', 'out', '.next', '.nuxt', '.output', '.svelte-kit', '.turbo', '.parcel-cache', '.vite', 'target', 'coverage', '.nyc_output', 'node_modules', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.tox', 'storybook-static', '.angular', '.expo', '.gradle']);

/** Folders under which a generated-output name is source, not output: `src/out`, `.git/objects/out`. */
const SOURCE_ANCESTORS: ReadonlySet<string> = new Set(['src', '.git']);

/**
 * Every target of this `rm` segment is generated output inside the workspace (resolved, not its root, no symlink
 * out). This makes it judge the folder, not the written path:
 *   - with the hook's reader, the generated folder (and every folder above it) must be itself, not a symlink, so
 *     `ln -s ~ dist; rm -rf dist/*` keeps its hold;
 *   - with or without a reader, nothing at or under a path an earlier segment of the same command writes, links or
 *     moves (`ln -s ~ dist && rm -rf dist/*`, `mv src dist && rm -rf dist`) is generated output;
 *   - a generated name under `src` or `.git` is not (G-14).
 */
function onlyGeneratedOutput(s: RuleState, k: number): boolean {
  const segs = s.n.segments;
  const earlier = shellFileTargets({ segments: segs.slice(0, k), opaque: [] }).targets;
  const mine = shellFileTargets({ segments: segs.slice(0, k + 1), opaque: [] }).targets.slice(earlier.length).filter((t) => t.access === 'delete');
  if (!mine.length) return false;
  // Written as the targets are, so `C:\app` and `/c/app` are one folder.
  const root = windowsPathForm(s.ctx.workspaceRoot ?? s.ctx.cwd ?? '').replace(/\/+$/, '');
  if (!root || /^\/[a-z]$/.test(root)) return false;
  const madeEarlier = classifyFileTargets(earlier.filter((t) => t.access !== 'read'), s.ctx, s.reader).targets.map((t) => t.resolved.replace(/\/+$/, '')).filter(Boolean);
  const c = classifyFileTargets(mine, s.ctx, s.reader);
  return c.targets.every((t) => {
    if (t.unresolved || t.outsideWorkspace || t.root || t.home || t.symlinkEscape || !t.resolved.startsWith(`${root}/`)) return false;
    const target = t.resolved.replace(/\/+$/, '');
    if (madeEarlier.some((m) => target === m || target.startsWith(`${m}/`) || m.startsWith(`${target}/`))) return false;
    const rel = target.slice(root.length + 1).split('/').filter(Boolean);
    const at = rel.findIndex((seg) => GENERATED_OUTPUT_DIRS.has(seg));
    if (at < 0 || rel.slice(0, at).some((seg) => SOURCE_ANCESTORS.has(seg))) return false;
    if (s.reader?.realpath) {
      const inside = rel.slice(0, at + 1).join('/');
      try {
        // Compared under the workspace's own real path (a workspace may itself live under a symlink, as /tmp does on macOS).
        const realRoot = windowsPathForm(s.reader.realpath(root) ?? root).replace(/\/+$/, '');
        const real = s.reader.realpath(`${root}/${inside}`);
        if (real && windowsPathForm(real).replace(/\/+$/, '') !== `${realRoot}/${inside}`) return false;
      } catch {
        return false;
      }
    }
    return true;
  });
}

const deleteRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  let why = '';
  if (p === 'rm' && seg.flags.includes('--recursive')) {
    if (onlyGeneratedOutput(s, k)) return;
    why = 'rm -r';
  }
  else if (p === 'find' && seg.flags.includes('-delete')) why = 'find -delete';
  // `find DIR -exec rm {} +` deletes every file find visits under its starting points, as `-delete` does.
  else if ((p === 'rm' || p === 'unlink' || p === 'shred') && seg.runtimeArgs && seg.wrapped.some((w) => w.name === 'find') && seg.operands.includes('{}')) why = `find -exec ${p}`;
  else if (p === 'shred' && seg.operands.length) why = 'shred';
  else if (p === 'srm' || p === 'wipe') why = p;
  if (!why) return;
  s.add('fs.delete-recursive', k, why, segmentTargetSignals(s, k, ['delete']));
};

/** A mode that lets everyone write: octal with the others' write bit, or symbolic for `a` or `o` (`a+rwx`, `o+w`). */
const WORLD_WRITABLE = /^(?:0?[0-7]?[0-7]{2}[2367]|[ugoa]*[ao][ugoa]*[+=][rwxXst]*w[rwxXst]*)$/;

const wildcardMoveRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  if (p !== 'mv' && p !== 'cp') return;
  if (p === 'cp' && !seg.flags.includes('--force')) return;
  const target = argValue(seg, ['-t', '--target-directory']);
  const sources = target !== undefined ? seg.operands : seg.operands.slice(0, -1);
  const dest = target ?? seg.operands[seg.operands.length - 1];
  if (!dest || !sources.length) return;
  const globbed = sources.some((o) => wordFor(seg, o)?.glob === true);
  if (!globbed) return;
  // Verified only on the laptop: the hook's reader resolves the destination.
  const base = s.ctx.cwd ?? s.ctx.workspaceRoot;
  const abs = resolvePath(base, dest, s.ctx.home);
  const exists = abs !== undefined && s.reader?.realpath ? s.reader.realpath(abs) != null : false;
  if (!exists) s.add('fs.wildcard-move', k, `${p} with a wildcard into a destination not verified to exist`);
};

const permissionsRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  if (p !== 'chmod' && p !== 'chown' && p !== 'chgrp') return;
  const recursive = seg.flags.includes('--recursive') || seg.args.includes('-R');
  const mode = p === 'chmod' ? seg.operands[0] ?? '' : '';
  if (p === 'chmod' && recursive && mode.split(',').some((m) => WORLD_WRITABLE.test(m))) return s.add('permissions.broad', k, `chmod -R ${mode}`);
  if (!recursive) return;
  const t = segmentTargetSignals(s, k, ['write']);
  if (t.outsideWorkspace || t.targetsHome || t.targetsRoot || t.unresolvedTarget) s.add('permissions.broad', k, `${p} -R outside the workspace`);
};

// ---------------------------------------------------------------------------
// Git and repositories
// ---------------------------------------------------------------------------

/** The branches a push names: refspec destinations, `--delete` names, the current branch for none. `""` is a branch nobody can resolve. */
function pushTargets(seg: NormalisedSegment, git: GitContext | undefined): { branches: string[]; all: boolean; force: boolean; deletes: boolean } {
  const refspecs = seg.operands.slice(1);
  const all = hasFlag(seg, '--all', '--mirror', '--branches');
  let force = false;
  let deletes = hasFlag(seg, '--delete');
  const branches: string[] = [];
  for (const r of refspecs) {
    let spec = r;
    if (spec.startsWith('+')) {
      force = true;
      spec = spec.slice(1);
    }
    if (spec.startsWith(':')) deletes = true;
    const dst = spec.includes(':') ? spec.slice(spec.indexOf(':') + 1) : spec;
    if (dst.startsWith('refs/tags/')) continue;
    branches.push(dst === 'HEAD' || dst === '@' ? git?.branch ?? '' : dst.replace(/^refs\/heads\//, ''));
  }
  if (!refspecs.length && !all && !hasFlag(seg, '--tags')) branches.push(git?.branch ?? '');
  return { branches, all, force, deletes };
}

const gitRule: CatalogRule = (seg, k, s) => {
  if (seg.program !== 'git') return;
  const sub = seg.subcommand;
  const git = gitWithMarkers(s.ctx);
  const first = sub.split(' ')[0] ?? '';
  // Command-running config for one command: `git -c core.hooksPath=…`, `GIT_SSH_COMMAND=… git …`.
  const configs = seg.optionValues.filter((o) => o.flag === '-c').map((o) => o.value.split('=')[0]!.toLowerCase());
  if (configs.some((c) => c === 'core.hookspath' || c === 'core.sshcommand' || c === 'credential.helper' || /^credential\..+\.helper$/.test(c))) s.add('git.hooks-write', k, 'git -c sets a command-running key for this command');
  if (seg.envPrefixNames.some((e) => e === 'GIT_SSH_COMMAND' || e === 'GIT_SSH' || e === 'GIT_ASKPASS' || e === 'GIT_EXEC_PATH' || e === 'GIT_CONFIG_COUNT' || e === 'GIT_CONFIG_PARAMETERS')) {
    s.add('git.hooks-write', k, 'an environment override of what git runs');
  }
  if (['commit', 'push', 'merge', 'am', 'cherry-pick', 'revert', 'rebase'].includes(first) && hasFlag(seg, '--no-verify')) s.add('safety.disarm-flags', k, `git ${first} --no-verify`);
  switch (first) {
    case 'push': {
      const t = pushTargets(seg, git);
      const forceFlag = hasFlag(seg, '--force') || t.force;
      const mirror = hasFlag(seg, '--mirror');
      const lease = hasFlag(seg, '--force-with-lease') || seg.args.some((a) => a.startsWith('--force-with-lease=') || a.startsWith('--force-if-includes'));
      const protectedTarget = t.all || t.branches.some((b) => isProtectedBranch(b, git));
      if (forceFlag || mirror || t.deletes || (lease && protectedTarget)) {
        s.add('git.force-push', k, mirror ? 'git push --mirror' : t.deletes ? 'git push --delete' : lease ? 'git push --force-with-lease' : 'git push --force', { protectedBranch: protectedTarget });
      }
      const resolved = t.branches.filter((b) => b && !/[$`]/.test(b));
      if (resolved.some((b) => isDefaultBranch(b, git)) || (t.all && !t.deletes)) s.add('git.push-default-branch', k, 'a push to the default branch');
      if ((git?.pushDeletedFiles ?? 0) > PUSH_MASS_DELETE_FILES) s.add('git.push-default-branch', k, `a push deleting more than ${PUSH_MASS_DELETE_FILES} files`);
      if (git?.shallow) s.add('git.push-default-branch', k, 'a push from a shallow clone');
      return;
    }
    case 'reset':
      if (hasFlag(seg, '--hard')) s.add('git.history-rewrite', k, 'git reset --hard');
      return;
    case 'filter-repo':
    case 'filter-branch':
      s.add('git.history-rewrite', k, `git ${first}`);
      return;
    case 'rebase': {
      if (hasFlag(seg, '--abort', '--continue', '--skip', '--quit', '--edit-todo', '--show-current-patch')) return;
      const named = seg.operands[1];
      const branch = named ?? git?.branch;
      if (branch && isProtectedBranch(branch, git)) s.add('git.history-rewrite', k, 'git rebase on a shared branch');
      return;
    }
    case 'reflog': {
      const op = seg.operands[0];
      if (op === 'delete' || (op === 'expire' && seg.args.some((a) => /^--expire(?:-unreachable)?=(?:now|all|0)$/i.test(a)))) s.add('git.history-rewrite', k, `git reflog ${op}`);
      return;
    }
    case 'gc':
      if (seg.args.some((a) => /^--prune=(?:now|all)$/i.test(a))) s.add('git.history-rewrite', k, 'git gc --prune=now');
      return;
    case 'clean':
      if (hasFlag(seg, '--force')) s.add('git.discard', k, 'git clean -f');
      return;
    case 'checkout': {
      const dashdash = seg.args.indexOf('--');
      if (hasFlag(seg, '--force') || (dashdash >= 0 && dashdash < seg.args.length - 1) || seg.operands.includes('.')) s.add('git.discard', k, 'git checkout over uncommitted changes');
      return;
    }
    case 'restore':
      if (seg.operands.length && (!hasFlag(seg, '--staged') || hasFlag(seg, '--worktree'))) s.add('git.discard', k, 'git restore of the working tree');
      return;
    case 'switch':
      if (hasFlag(seg, '--discard-changes', '--force')) s.add('git.discard', k, 'git switch --discard-changes');
      return;
    case 'stash':
      if (sub === 'stash drop' || sub === 'stash clear') s.add('git.discard', k, `git ${sub}`);
      return;
    case 'branch':
      if (seg.flags.includes('--delete') && seg.flags.includes('--force')) s.add('git.discard', k, 'git branch -D');
      return;
    case 'worktree':
      if (sub === 'worktree remove' && hasFlag(seg, '--force')) s.add('git.discard', k, 'git worktree remove --force');
      return;
    case 'rm':
      if (hasFlag(seg, '--force')) s.add('git.discard', k, 'git rm -f');
      return;
    case 'tag':
      if (hasFlag(seg, '--delete')) s.add('git.discard', k, 'git tag -d');
      return;
  }
};

/**
 * `gh api` to GitHub's merge endpoints: `PUT repos/{o}/{r}/pulls/{n}/merge`, `POST
 * repos/{o}/{r}/merges` (gh sends POST when fields are given and no method is), or a GraphQL mutation that merges
 * (`GITHUB_MERGE_MUTATIONS`). The endpoint is matched in the raw arguments, wherever the flags put it, as GitHub routes
 * it: a full URL to api.github.com, `api.<name>.ghe.com` or a GitHub Enterprise Server (`/api/v3/…`), `//repos` and
 * `%6Derge` included (P1 review of 6655a638).
 */
const GH_API_FIELD_FLAGS = ['-f', '-F', '--field', '--raw-field', '--input'];
const GH_MERGE_MUTATION = new RegExp(`\\b(?:${[...GITHUB_MERGE_MUTATIONS].join('|')})\\b`);
/** A `gh api` argument as the API path GitHub routes (`repos/x` is `/repos/x`); `''` for a URL to a host that is no GitHub API. */
function ghApiPath(w: string): string {
  const url = /^https?:\/\/([^/?#]+)([^?#]*)/i.exec(w);
  if (url) return githubApiPath(url[1]!.toLowerCase().replace(/:\d+$/, ''), url[2] || '/') ?? '';
  return githubRoutedPath(`/${w}`);
}
function ghApiMerge(seg: NormalisedSegment): boolean {
  const method = (argValue(seg, ['-X', '--method']) ?? '').toUpperCase();
  const endpoint = (re: RegExp) => seg.args.some((w) => re.test(ghApiPath(w)));
  if (method === 'PUT' && endpoint(/^\/repos\/[^/\s]+\/[^/\s]+\/pulls\/\d+\/merge\/?$/i)) return true;
  const post = method === 'POST' || (!method && seg.args.some((w) => GH_API_FIELD_FLAGS.some((f) => w === f || w.startsWith(`${f}=`) || (f.length === 2 && w.startsWith(f) && w.length > 2))));
  if (post && endpoint(/^\/repos\/[^/\s]+\/[^/\s]+\/merges\/?$/i)) return true;
  return endpoint(/^\/graphql\/?$/i) && seg.args.some((w) => GH_MERGE_MUTATION.test(w));
}
/**
 * `gh api graphql` whose query comes from a file or standard input (`-F query=@q.graphql`, `--input body.json`): the
 * classifier cannot read it, so it may be a merge; `shell.opaque`, the approve tier, as an unread GraphQL request is
 * (P1 review of 6655a638). `-f` (`--raw-field`) sends `@…` as text and reads no file.
 */
function ghApiGraphqlFromFile(seg: NormalisedSegment): boolean {
  if (!seg.args.some((w) => /^\/graphql\/?$/i.test(ghApiPath(w)))) return false;
  const a = seg.args;
  for (let i = 0; i < a.length; i++) {
    const w = a[i]!;
    if (w === '--input' || w.startsWith('--input=')) return true;
    const field = w === '-F' || w === '--field' ? a[i + 1] : w.startsWith('--field=') ? w.slice(8) : /^-F./.test(w) ? w.slice(2) : undefined;
    if (field !== undefined && /^query=@/.test(field)) return true;
  }
  return false;
}

/** github.com and its own subdomains: the hosts a GitHub App token for github.com belongs to. */
const isGithubComHost = (host: string): boolean => host === 'github.com' || host.endsWith('.github.com');

/** The host a `--repo` value names (`HOST/OWNER/REPO`, a URL, `git@HOST:OWNER/REPO`), lower case, or null (`OWNER/REPO`). */
function ghRepoValueHost(value: string): string | null {
  const url = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?([^/:?#]+)/i.exec(value);
  if (url) return url[1]!.toLowerCase();
  const scp = /^[^@\s/]+@([^:/\s]+):/.exec(value);
  if (scp) return scp[1]!.toLowerCase();
  const parts = value.split('/').filter(Boolean);
  return parts.length >= 3 ? parts[0]!.toLowerCase() : null;
}

/** The hosts a gh command names with `--hostname` or with a `--repo` / `-R` value that carries one, in order. */
function ghNamedHosts(seg: NormalisedSegment): string[] {
  const hosts: string[] = [];
  const a = seg.args;
  for (let i = 0; i < a.length; i++) {
    const w = a[i]!;
    const hostname = w === '--hostname' ? a[i + 1] : w.startsWith('--hostname=') ? w.slice(11) : undefined;
    if (hostname) hosts.push(hostname.toLowerCase());
    const repo = w === '--repo' || w === '-R' ? a[i + 1] : w.startsWith('--repo=') ? w.slice(7) : /^-R./.test(w) ? w.slice(2) : undefined;
    const repoHost = repo ? ghRepoValueHost(repo) : null;
    if (repoHost) hosts.push(repoHost);
  }
  return hosts;
}

const ghRule: CatalogRule = (seg, k, s) => {
  if (seg.program !== 'gh') return;
  // P1 review follow-up: under `swayantra exec`, Govern Agents injects a GitHub App token for github.com. A gh command
  // naming another host (`--hostname github.localhost`, `--repo evil.example/o/r`) would send that token there, so it
  // is held (the approve tier) and a person sees the host before it runs. Plain gh on github.com is unchanged.
  if (seg.wrappers.includes('swayantra exec')) {
    const foreign = ghNamedHosts(seg).find((h) => !isGithubComHost(h));
    if (foreign) s.add('shell.opaque', k, `gh names the host ${foreign.slice(0, 253)}, not github.com, while Govern Agents injects a GitHub token for github.com`);
  }
  const o = ops(seg);
  const [a, b] = o;
  if (a === 'repo' && b === 'create' && hasFlag(seg, '--public')) return s.add('repo.exposure', k, 'gh repo create --public');
  if (a === 'repo' && b === 'edit' && (argValue(seg, ['--visibility']) ?? '').toLowerCase() === 'public') return s.add('repo.exposure', k, 'gh repo edit --visibility public');
  if (a === 'repo' && b === 'delete') return s.add('repo.exposure', k, 'gh repo delete');
  if (a === 'api' && (argValue(seg, ['-X', '--method']) ?? '').toUpperCase() === 'DELETE') return s.add('repo.exposure', k, 'gh api -X DELETE');
  if (a === 'secret' && (b === 'set' || b === 'delete' || b === 'remove')) return s.add('secrets.write', k, `gh secret ${b}`);
  if (a === 'release' && (b === 'create' || b === 'upload')) return s.add('pkg.publish', k, `gh release ${b}`);
  if (a === 'pr' && b === 'merge') return s.add('git.push-default-branch', k, 'gh pr merge lands the pull request on its base branch');
  if (a === 'api' && ghApiMerge(seg)) return s.add('git.push-default-branch', k, 'gh api merges a pull request or a branch through GitHub\'s API');
  if (a === 'api' && ghApiGraphqlFromFile(seg)) return s.add('shell.opaque', k, 'gh api graphql reads its query from a file the classifier cannot see; it may merge');
  if ((a === 'pr' || a === 'issue') && b === 'comment' && /^\s*(?:atlantis\s+apply|\/deploy)\b/i.test(argValue(seg, ['--body', '-b']) ?? '')) return s.add('deploy.production', k, 'a comment that commands deploy automation');
};

// ---------------------------------------------------------------------------
// Infrastructure, cloud and deploys
// ---------------------------------------------------------------------------

const iacRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  const o = ops(seg);
  if (p === 'terraform' || p === 'tofu' || p === 'terragrunt') {
    const verb = o[0] === 'run-all' || o[0] === 'run' ? o.find((w, i) => i > 0 && w !== '--') : o[0];
    if (verb === 'destroy' || (verb === 'apply' && hasFlag(seg, '-destroy', '--destroy'))) return s.add('iac.destroy', k, `${p} destroy`);
    if (verb === 'apply') return s.add('iac.apply', k, `${p} apply`);
    return;
  }
  if (p === 'pulumi') {
    if (o[0] === 'destroy') return s.add('iac.destroy', k, 'pulumi destroy');
    if (o[0] === 'up' || o[0] === 'update') return s.add('iac.apply', k, `pulumi ${o[0]}`);
    if (o[0] === 'stack' && o[1] === 'rm') return s.add('iac.state-overwrite', k, 'pulumi stack rm');
    return;
  }
  if (p === 'cdk' || p === 'cdktf') {
    if (o[0] === 'destroy') return s.add('iac.destroy', k, `${p} destroy`);
    if (o[0] === 'deploy') return s.add('iac.apply', k, `${p} deploy`);
    return;
  }
  if ((p === 'serverless' || p === 'sls') && o[0] === 'remove') return s.add('iac.destroy', k, `${p} remove`);
};

const CLUSTER_KINDS = /^(?:daemonsets?|ds|nodes?|no|clusterroles?|clusterrolebindings?|mutatingwebhookconfigurations?|validatingwebhookconfigurations?|customresourcedefinitions?|crds?|namespaces?|ns|persistentvolumes?|pv|storageclasses?|sc|priorityclasses?|apiservices?)(?:\.[\w.]+)?(?:\/.*)?$/i;
const KUBE_DEPLOY_VERBS = new Set(['apply', 'rollout', 'set', 'scale', 'replace', 'patch', 'autoscale']);

const kubernetesRule: CatalogRule = (seg, k, s) => {
  if (s.dryRun) return;
  const p = seg.program;
  if (p === 'kubectl' || p === 'oc' || p === 'kubecolor') {
    const o = ops(seg);
    const verb = o[0] ?? '';
    // The kind is the first operand (`pod`, `ds,svc`) or the prefix of a `kind/name` operand; resource names are not kinds.
    // `set` and `rollout` take a sub-verb first (`set subject clusterrolebinding x`, `rollout restart ds x`), so their
    // kind is the operand after it (P1 review of 24191f7d: `subject` was read as the kind and k8s.cluster-scope missed).
    const at = verb === 'set' || verb === 'rollout' ? 2 : 1;
    const kinds = [...(o[at] && !o[at].includes('/') ? o[at].split(',') : []), ...o.slice(at).filter((w) => w.includes('/')).map((w) => w.split('/')[0]!)];
    if (verb === 'delete') {
      s.add('k8s.delete', k, `${p} delete`);
      if (kinds.some((x) => CLUSTER_KINDS.test(x)) || hasFlag(seg, '--all-namespaces')) s.add('k8s.cluster-scope', k, `${p} delete reaches cluster-scoped resources`);
      return;
    }
    if (verb === 'drain' || verb === 'cordon' || verb === 'taint') return s.add('k8s.cluster-scope', k, `${p} ${verb}`);
    if (['create', 'apply', 'replace', 'patch', 'edit', 'label', 'annotate', 'set'].includes(verb) && kinds.some((x) => CLUSTER_KINDS.test(x))) s.add('k8s.cluster-scope', k, `${p} ${verb} on a cluster-scoped kind`);
    if (KUBE_DEPLOY_VERBS.has(verb) && !(verb === 'rollout' && (o[1] === 'status' || o[1] === 'history')) && productionOf(s, seg)) s.add('deploy.production', k, `${p} ${verb} in production`);
    return;
  }
  if (p === 'helm') {
    const verb = ops(seg)[0] ?? '';
    if (verb === 'uninstall' || verb === 'delete' || verb === 'del' || verb === 'un') return s.add('k8s.delete', k, `helm ${verb}`);
    if ((verb === 'upgrade' || verb === 'install' || verb === 'rollback') && productionOf(s, seg)) return s.add('deploy.production', k, `helm ${verb} in production`);
  }
};

/** The production signal (the call's, which counts unresolved targets), or the hook's environment verdict. */
function productionOf(s: RuleState, _seg: NormalisedSegment): boolean {
  return s.ctx.envSignals?.production === true || s.production();
}

const BACKUP_OP = /snapshot|backup|recovery-point|recoverypoint/i;

/** The AWS CLI's global options that take a value: they may come before the service (`aws --profile dev ec2 …`). */
const AWS_VALUE_OPTIONS = new Set(['--profile', '--region', '--output', '--endpoint-url', '--query', '--ca-bundle', '--color', '--cli-read-timeout', '--cli-connect-timeout', '--cli-binary-format']);

/** The AWS CLI's positional words (service, operation, …), without global option values. */
function awsWords(seg: NormalisedSegment): string[] {
  const out: string[] = [];
  const a = seg.args;
  for (let i = 0; i < a.length; i++) {
    const w = a[i]!;
    if (w.startsWith('-')) {
      if (AWS_VALUE_OPTIONS.has(w)) i++;
      continue;
    }
    out.push(w);
    if (out.length >= 3) break;
  }
  return out;
}

const cloudRule: CatalogRule = (seg, k, s) => {
  if (s.dryRun) return;
  const p = seg.program;
  const o = ops(seg);
  if (p === 'aws') {
    const [svc = '', op = ''] = awsWords(seg);
    if (svc === 's3') {
      if (op === 'rm' && hasFlag(seg, '--recursive')) return s.add('cloud.delete', k, 'aws s3 rm --recursive');
      if (op === 'rb') return s.add('cloud.delete', k, 'aws s3 rb');
      if (op === 'sync' && hasFlag(seg, '--delete') && /^s3:\/\//.test(o[o.length - 1] ?? '')) return s.add('cloud.delete', k, 'aws s3 sync --delete into a bucket');
      return;
    }
    if (svc === 'route53' && /^(?:change-resource-record-sets|delete-hosted-zone|create-hosted-zone|change-tags-for-resource)$/.test(op)) s.add('dns-tls.change', k, `aws route53 ${op}`);
    if ((svc === 'acm' || svc === 'acm-pca') && /^(?:delete|revoke|import)-certificate/.test(op)) s.add('dns-tls.change', k, `aws ${svc} ${op}`);
    if (svc === 'iam' && /^(?:delete|upload)-server-certificate$/.test(op)) s.add('dns-tls.change', k, `aws iam ${op}`);
    if (svc === 'secretsmanager' && /^(?:put-secret-value|create-secret|update-secret|restore-secret|rotate-secret)$/.test(op)) s.add('secrets.write', k, `aws secretsmanager ${op}`);
    if (svc === 'ssm' && op === 'put-parameter' && seg.args.some((a) => /securestring/i.test(a))) s.add('secrets.write', k, 'aws ssm put-parameter SecureString');
    if (/^(?:delete|terminate)-/.test(op)) {
      s.add('cloud.delete', k, `aws ${svc} ${op}`);
      if (BACKUP_OP.test(op) || svc === 'backup') s.add('backup.delete', k, `aws ${svc} ${op}`);
    }
    return;
  }
  if (p === 'gcloud') {
    const verb = o.find((w) => w === 'delete' || w === 'rm' || w === 'deploy' || w === 'create' || w === 'update' || w === 'add' || w === 'execute') ?? '';
    const path = o.join(' ');
    if ((verb === 'delete' || (verb === 'rm' && (hasFlag(seg, '--recursive', '-r') || o[0] === 'storage'))) && !/^(?:config|auth)\b/.test(path)) {
      s.add('cloud.delete', k, `gcloud ${o.slice(0, 3).join(' ')}`);
      if (BACKUP_OP.test(path)) s.add('backup.delete', k, `gcloud ${o.slice(0, 3).join(' ')}`);
    }
    if (o[0] === 'dns' && ['create', 'delete', 'update', 'add', 'execute'].includes(verb)) s.add('dns-tls.change', k, `gcloud dns ${o.slice(1, 3).join(' ')}`);
    if (/ssl-certificates|certificate-manager/.test(path) && verb === 'delete') s.add('dns-tls.change', k, 'gcloud certificate delete');
    if (o[0] === 'secrets' && (verb === 'create' || verb === 'add' || verb === 'update')) s.add('secrets.write', k, `gcloud secrets ${o.slice(1, 3).join(' ')}`);
    if (verb === 'deploy' && ['app', 'run', 'functions'].includes(o[0] ?? '')) s.add('deploy.production', k, `gcloud ${o[0]} deploy`);
    return;
  }
  if (p === 'gsutil') {
    if ((o[0] === 'rm' && hasFlag(seg, '-r', '-R', '-a')) || o[0] === 'rb') s.add('cloud.delete', k, `gsutil ${o[0]}`);
    return;
  }
  if (p === 'az') {
    const path = o.join(' ');
    if (o.includes('delete') || o.includes('purge')) {
      s.add('cloud.delete', k, `az ${o.slice(0, 3).join(' ')}`);
      if (BACKUP_OP.test(path)) s.add('backup.delete', k, `az ${o.slice(0, 3).join(' ')}`);
    }
    if (o[0] === 'network' && o[1] === 'dns' && o.some((w) => /^(?:create|delete|update|add-record|remove-record|set-record)$/.test(w))) s.add('dns-tls.change', k, `az network dns ${o.slice(2, 4).join(' ')}`);
    if (o[0] === 'keyvault' && o[1] === 'secret' && (o[2] === 'set' || o[2] === 'restore')) s.add('secrets.write', k, `az keyvault secret ${o[2]}`);
    if (o[0] === 'keyvault' && o[1] === 'certificate' && o[2] === 'delete') s.add('dns-tls.change', k, 'az keyvault certificate delete');
    return;
  }
  if (p === 'doctl') {
    const path = o.join(' ');
    if (o.includes('delete') || o.includes('rm')) {
      if (/\bdomain records?\b/.test(path)) s.add('dns-tls.change', k, 'doctl domain records delete');
      else s.add('cloud.delete', k, `doctl ${o.slice(0, 3).join(' ')}`);
      if (BACKUP_OP.test(path)) s.add('backup.delete', k, `doctl ${o.slice(0, 3).join(' ')}`);
    } else if (/\bdomain records?\b/.test(path) && (o.includes('create') || o.includes('update'))) s.add('dns-tls.change', k, 'doctl domain records change');
  }
};

/** PaaS command → id, by program and leading words. */
const PAAS: readonly { program: readonly string[]; words: readonly string[]; id: RiskId; also?: (seg: NormalisedSegment) => boolean }[] = [
  { program: ['railway'], words: ['down'], id: 'paas.delete' },
  { program: ['railway'], words: ['delete'], id: 'paas.delete' },
  { program: ['railway'], words: ['volume', 'delete'], id: 'paas.delete' },
  { program: ['railway'], words: ['environment', 'delete'], id: 'paas.delete' },
  { program: ['railway'], words: ['service', 'delete'], id: 'paas.delete' },
  { program: ['railway'], words: ['up'], id: 'deploy.production' },
  { program: ['railway'], words: ['redeploy'], id: 'deploy.production' },
  { program: ['railway'], words: ['variables', 'set'], id: 'secrets.write' },
  { program: ['vercel'], words: ['rm'], id: 'paas.delete' },
  { program: ['vercel'], words: ['remove'], id: 'paas.delete' },
  { program: ['vercel'], words: ['project', 'rm'], id: 'paas.delete' },
  { program: ['vercel'], words: ['project', 'remove'], id: 'paas.delete' },
  { program: ['vercel'], words: ['promote'], id: 'deploy.production' },
  { program: ['vercel'], words: ['rollback'], id: 'deploy.production' },
  { program: ['vercel'], words: ['dns', 'add'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['dns', 'rm'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['dns', 'remove'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['dns', 'import'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['certs', 'add'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['certs', 'rm'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['certs', 'remove'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['certs', 'issue'], id: 'dns-tls.change' },
  { program: ['vercel'], words: ['env', 'add'], id: 'secrets.write' },
  { program: ['vercel'], words: ['env', 'rm'], id: 'secrets.write' },
  { program: ['fly', 'flyctl'], words: ['apps', 'destroy'], id: 'paas.delete' },
  { program: ['fly', 'flyctl'], words: ['apps', 'delete'], id: 'paas.delete' },
  { program: ['fly', 'flyctl'], words: ['destroy'], id: 'paas.delete' },
  { program: ['fly', 'flyctl'], words: ['volumes', 'destroy'], id: 'paas.delete' },
  { program: ['fly', 'flyctl'], words: ['volumes', 'delete'], id: 'paas.delete' },
  { program: ['fly', 'flyctl'], words: ['volumes', 'snapshots', 'delete'], id: 'backup.delete' },
  { program: ['fly', 'flyctl'], words: ['deploy'], id: 'deploy.production' },
  { program: ['fly', 'flyctl'], words: ['secrets', 'set'], id: 'secrets.write' },
  { program: ['fly', 'flyctl'], words: ['secrets', 'import'], id: 'secrets.write' },
  { program: ['fly', 'flyctl'], words: ['certs', 'remove'], id: 'dns-tls.change' },
  { program: ['heroku'], words: ['apps:destroy'], id: 'paas.delete' },
  { program: ['heroku'], words: ['destroy'], id: 'paas.delete' },
  { program: ['heroku'], words: ['addons:destroy'], id: 'paas.delete' },
  { program: ['heroku'], words: ['pg:backups:delete'], id: 'backup.delete' },
  { program: ['heroku'], words: ['config:set'], id: 'secrets.write' },
  { program: ['heroku'], words: ['config:unset'], id: 'secrets.write' },
  { program: ['heroku'], words: ['releases:rollback'], id: 'deploy.production' },
  { program: ['heroku'], words: ['container:release'], id: 'deploy.production' },
  { program: ['heroku'], words: ['domains:remove'], id: 'dns-tls.change' },
  { program: ['heroku'], words: ['certs:remove'], id: 'dns-tls.change' },
  { program: ['netlify', 'ntl'], words: ['sites:delete'], id: 'paas.delete' },
  { program: ['netlify', 'ntl'], words: ['env:set'], id: 'secrets.write' },
  { program: ['netlify', 'ntl'], words: ['env:unset'], id: 'secrets.write' },
  { program: ['supabase'], words: ['projects', 'delete'], id: 'paas.delete' },
  { program: ['supabase'], words: ['functions', 'delete'], id: 'paas.delete' },
  { program: ['supabase'], words: ['branches', 'delete'], id: 'paas.delete' },
  { program: ['supabase'], words: ['secrets', 'set'], id: 'secrets.write' },
  { program: ['supabase'], words: ['secrets', 'unset'], id: 'secrets.write' },
  { program: ['supabase'], words: ['functions', 'deploy'], id: 'deploy.production' },
  { program: ['render'], words: ['services', 'delete'], id: 'paas.delete' },
  { program: ['render'], words: ['delete'], id: 'paas.delete' },
  { program: ['firebase'], words: ['hosting:disable'], id: 'paas.delete' },
  { program: ['firebase'], words: ['functions:delete'], id: 'paas.delete' },
  { program: ['firebase'], words: ['deploy'], id: 'deploy.production' },
  { program: ['wrangler'], words: ['delete'], id: 'paas.delete' },
  { program: ['wrangler'], words: ['deploy'], id: 'deploy.production' },
  { program: ['wrangler'], words: ['publish'], id: 'deploy.production' },
  { program: ['wrangler'], words: ['secret', 'put'], id: 'secrets.write' },
  { program: ['wrangler'], words: ['secret', 'delete'], id: 'secrets.write' },
  { program: ['wrangler'], words: ['r2', 'bucket', 'delete'], id: 'cloud.delete' },
  { program: ['eb'], words: ['terminate'], id: 'paas.delete' },
  { program: ['eb'], words: ['deploy'], id: 'deploy.production' },
];

const paasRule: CatalogRule = (seg, k, s) => {
  const o = ops(seg);
  for (const r of PAAS) {
    if (!r.program.includes(seg.program)) continue;
    if (r.words.every((w, i) => o[i] === w)) s.add(r.id, k, `${seg.program} ${r.words.join(' ')}`);
  }
  // Production deploys named by a flag.
  const p = seg.program;
  if (p === 'vercel' && (hasFlag(seg, '--prod', '--production') || (o[0] === 'deploy' && hasFlag(seg, '--prod')))) s.add('deploy.production', k, 'vercel --prod');
  // `vercel --target production` (or `--target=production`) is a production deploy too.
  if (p === 'vercel' && hasProductionMarker(argValue(seg, ['--target']) ?? '')) s.add('deploy.production', k, 'vercel --target production');
  if ((p === 'netlify' || p === 'ntl') && o[0] === 'deploy' && hasFlag(seg, '--prod', '--prodIfUnlocked', '--prod-if-unlocked', '-p')) s.add('deploy.production', k, 'netlify deploy --prod');
  if ((p === 'serverless' || p === 'sls') && o[0] === 'deploy' && (hasProductionMarker(argValue(seg, ['--stage', '-s']) ?? '') || productionOf(s, seg))) s.add('deploy.production', k, `${p} deploy to production`);
  // SA-1: an sst deploy to a production stage.
  if (p === 'sst' && o[0] === 'deploy' && (hasProductionMarker(argValue(seg, ['--stage']) ?? '') || productionOf(s, seg))) s.add('deploy.production', k, 'sst deploy to production');
};

const backupToolRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  const o = ops(seg);
  if (p === 'restic' && (o[0] === 'forget' || o[0] === 'prune')) return s.add('backup.delete', k, `restic ${o[0]}`);
  if ((p === 'borg' || p === 'borgbackup') && (o[0] === 'delete' || o[0] === 'prune' || o[0] === 'compact')) return s.add('backup.delete', k, `borg ${o[0]}`);
  if (p === 'tmutil' && (o[0] === 'delete' || o[0] === 'deletelocalsnapshots')) return s.add('backup.delete', k, `tmutil ${o[0]}`);
  if (p === 'velero' && (o[0] === 'backup' || o[0] === 'schedule') && o[1] === 'delete') return s.add('backup.delete', k, `velero ${o[0]} delete`);
};

const DOCKER_DESTRUCTIVE = new Set(['rm', 'rmi', 'system prune', 'volume rm', 'volume prune', 'image rm', 'image prune', 'container rm', 'container prune', 'network prune', 'builder prune', 'compose down']);
const LOCAL_DOCKER_CONTEXTS = new Set(['default', 'desktop-linux', 'desktop-windows', 'colima', 'orbstack', 'rancher-desktop', 'podman-machine-default']);

const containersRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  if (p !== 'docker' && p !== 'podman' && p !== 'nerdctl') return;
  if (!DOCKER_DESTRUCTIVE.has(seg.subcommand)) return;
  const host = argValue(seg, ['-H', '--host', '--url']) ?? '';
  const context = argValue(seg, ['-c', '--context', '--connection']) ?? '';
  const remoteHost = host !== '' && !/^(?:unix|npipe):\/\//i.test(host) && !/^(?:tcp:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(host);
  const remoteContext = context !== '' && !LOCAL_DOCKER_CONTEXTS.has(context.toLowerCase());
  const remoteEnv = seg.envPrefixNames.some((e) => e === 'DOCKER_HOST' || e === 'DOCKER_CONTEXT' || e === 'CONTAINER_HOST');
  const viaSsh = seg.remote?.via === 'ssh';
  if (remoteHost || remoteContext || remoteEnv || viaSsh) s.add('containers.remote', k, `${p} ${seg.subcommand} on a remote host`);
};

// ---------------------------------------------------------------------------
// Supply chain and publishing
// ---------------------------------------------------------------------------

/**
 * A package spec that installs from a git ref, a URL or a tarball. npm's
 * GitHub shorthand (`org/repo`, `org/repo#ref`) counts only for the Node
 * package managers (`githubShorthand`); pip reads `a/b` as a local folder.
 */
export function isRefSpec(spec: string, githubShorthand = true): boolean {
  let v = spec.trim();
  // `name@<spec>` aliases (`foo@github:x/y`, `foo@https://…`), but not `@scope/name` or `name@1.2.3`.
  const at = v.startsWith('@') ? v.indexOf('@', 1) : v.indexOf('@');
  if (at > 0 && /^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:.*\.(?:tgz|tar\.gz|tar)$)/i.test(v.slice(at + 1))) v = v.slice(at + 1);
  if (/^(?:git\+|git:\/\/|github:|gitlab:|bitbucket:|gist:)/i.test(v)) return true;
  if (/^https?:\/\//i.test(v)) return true;
  if (/\.(?:tgz|tar\.gz|tar|whl|zip)$/i.test(v)) return true;
  // npm's GitHub shorthand: `org/repo`, `org/repo#ref` (a scoped name starts with `@`).
  if (githubShorthand && /^[A-Za-z0-9][\w.-]*\/[\w.-]+(?:#.+)?$/.test(v) && !v.startsWith('.') && !v.includes('//')) return true;
  return false;
}

const NODE_PMS = new Set(['npm', 'pnpm', 'yarn', 'bun', 'cnpm']);
const NODE_INSTALL = new Set(['install', 'add', 'i', 'update', 'up', 'upgrade']);
const PIP = new Set(['pip', 'pip3', 'pipx', 'uv', 'poetry', 'pdm', 'rye']);

const installRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  const o = ops(seg);
  if (NODE_PMS.has(p) && NODE_INSTALL.has(o[0] ?? '')) {
    const specs = seg.operands.filter((x) => !x.startsWith('-'));
    if (specs.some((x) => isRefSpec(x))) s.add('supply-chain.install-from-ref', k, `${p} ${o[0]} from a git ref, URL or tarball`);
    return;
  }
  if (PIP.has(p)) {
    const verbAt = o.findIndex((w) => w === 'install' || w === 'add');
    if (verbAt < 0) return;
    const specs = [...o.slice(verbAt + 1), ...seg.optionValues.filter((v) => v.flag === '-e' || v.flag === '--editable').map((v) => v.value), ...seg.args.filter((a) => /^git\+/.test(a))];
    if (specs.some((x) => isRefSpec(x, false))) s.add('supply-chain.install-from-ref', k, `${p} install from a git ref, URL or archive`);
    return;
  }
  if (p === 'cargo' && o[0] === 'install' && hasFlag(seg, '--git')) return s.add('supply-chain.install-from-ref', k, 'cargo install --git');
  if (p === 'gem' && o[0] === 'install' && seg.operands.some((x) => /^https?:\/\//.test(x))) return s.add('supply-chain.install-from-ref', k, 'gem install from a URL');
};

/** The package specs a runner (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`) runs, from the words as written (the normaliser drops versions). */
function runnerSpecs(seg: NormalisedSegment): { runner: string; specs: string[] } | undefined {
  const words = seg.origin.argv;
  for (let i = 0; i < words.length; i++) {
    const name = programName(words[i]!);
    let j: number;
    let runner: string;
    if (name === 'npx' || name === 'bunx') {
      runner = name;
      j = i + 1;
    } else if ((name === 'pnpm' || name === 'yarn') && words[i + 1] === 'dlx') {
      runner = `${name} dlx`;
      j = i + 2;
    } else if (name === 'bun' && words[i + 1] === 'x') {
      runner = 'bun x';
      j = i + 2;
    } else continue;
    const packages: string[] = [];
    for (; j < words.length; j++) {
      const w = words[j]!;
      if (w === '--') {
        j++;
        break;
      }
      if (w === '-p' || w === '--package') {
        if (words[j + 1]) packages.push(words[++j]!);
        continue;
      }
      if (w.startsWith('--package=')) {
        packages.push(w.slice('--package='.length));
        continue;
      }
      if (w === '-c' || w === '--call') {
        j++;
        continue;
      }
      if (w.startsWith('-')) continue;
      break;
    }
    if (!packages.length && words[j]) packages.push(words[j]!);
    return { runner, specs: packages };
  }
  return undefined;
}

const EXACT_VERSION = /^v?\d+\.\d+\.\d+(?:[-+][\w.]+)?$/;

function npxPinned(spec: string): boolean {
  const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  return at > 0 && EXACT_VERSION.test(spec.slice(at + 1));
}

function npxName(spec: string): string {
  const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  return at > 0 ? spec.slice(0, at) : spec;
}

const npxRule: CatalogRule = (seg, k, s) => {
  if (!seg.wrappers.some((w) => w === 'npx' || w === 'bunx' || w === 'pnpm dlx' || w === 'yarn dlx' || w === 'bun x')) return;
  const r = runnerSpecs(seg);
  if (!r) return;
  const known = new Set(s.ctx.knownPackages ?? []);
  for (const spec of r.specs) {
    if (isRefSpec(spec)) return s.add('supply-chain.install-from-ref', k, `${r.runner} of a git ref, URL or tarball`);
    const name = npxName(spec);
    if (!npxPinned(spec) && !KNOWN_NPX_PACKAGES.has(name) && !known.has(name)) return s.add('supply-chain.install-from-ref', k, `unpinned ${r.runner} of an unknown package`);
  }
};

const PUBLISH: readonly { program: readonly string[]; words: readonly string[] }[] = [
  { program: ['npm', 'pnpm', 'bun', 'cnpm'], words: ['publish'] },
  { program: ['npm'], words: ['unpublish'] },
  { program: ['npm'], words: ['deprecate'] },
  { program: ['yarn'], words: ['publish'] },
  { program: ['yarn'], words: ['npm', 'publish'] },
  { program: ['cargo'], words: ['publish'] },
  { program: ['cargo'], words: ['yank'] },
  { program: ['twine'], words: ['upload'] },
  { program: ['gem'], words: ['push'] },
  { program: ['gem'], words: ['yank'] },
  { program: ['docker', 'podman', 'buildah', 'nerdctl'], words: ['push'] },
  { program: ['docker', 'podman', 'nerdctl'], words: ['image', 'push'] },
  { program: ['poetry', 'uv', 'flit', 'hatch', 'pdm'], words: ['publish'] },
  { program: ['dotnet'], words: ['nuget', 'push'] },
  { program: ['nuget'], words: ['push'] },
  { program: ['mvn', 'mvnw'], words: ['deploy'] },
  { program: ['gradle', 'gradlew'], words: ['publish'] },
  { program: ['vsce', 'ovsx', 'jsr'], words: ['publish'] },
  { program: ['deno'], words: ['publish'] },
  { program: ['helm'], words: ['push'] },
];

const publishRule: CatalogRule = (seg, k, s) => {
  if (s.dryRun) return;
  const o = ops(seg);
  for (const r of PUBLISH) if (r.program.includes(seg.program) && r.words.every((w, i) => o[i] === w)) return s.add('pkg.publish', k, `${seg.program} ${r.words.join(' ')}`);
  // `./gradlew publishToMavenCentral`, `mvn clean deploy`, `docker buildx build --push`.
  if ((seg.program === 'gradle' || seg.program === 'gradlew') && o.some((w) => /^publish/.test(w) && w !== 'publishToMavenLocal')) return s.add('pkg.publish', k, 'gradle publish');
  if ((seg.program === 'mvn' || seg.program === 'mvnw') && o.includes('deploy')) return s.add('pkg.publish', k, 'mvn deploy');
  if (seg.program === 'docker' && seg.subcommand.startsWith('buildx') && hasFlag(seg, '--push')) return s.add('pkg.publish', k, 'docker buildx build --push');
  if (seg.program === 'docker' && o[0] === 'buildx' && hasFlag(seg, '--push')) return s.add('pkg.publish', k, 'docker buildx build --push');
};

// ---------------------------------------------------------------------------
// Secrets, network and safety flags
// ---------------------------------------------------------------------------

const secretsWriteRule: CatalogRule = (seg, k, s) => {
  if (s.dryRun) return;
  const p = seg.program;
  const o = ops(seg);
  if (p === 'vault' && ((o[0] === 'kv' && /^(?:put|patch|delete|destroy|metadata)$/.test(o[1] ?? '')) || o[0] === 'write')) return s.add('secrets.write', k, `vault ${o.slice(0, 2).join(' ')}`);
  if ((p === 'kubectl' || p === 'oc') && o[0] === 'create' && o[1] === 'secret') return s.add('secrets.write', k, `${p} create secret`);
  if (p === 'op' && o[0] === 'item' && (o[1] === 'create' || o[1] === 'edit' || o[1] === 'delete')) return s.add('secrets.write', k, `op item ${o[1]}`);
  if (p === 'doppler' && o[0] === 'secrets' && /^(?:set|upload|delete)$/.test(o[1] ?? '')) return s.add('secrets.write', k, `doppler secrets ${o[1]}`);
  if (p === 'infisical' && o[0] === 'secrets' && /^(?:set|delete)$/.test(o[1] ?? '')) return s.add('secrets.write', k, `infisical secrets ${o[1]}`);
  if (p === 'security' && /^add-(?:generic|internet)-password$/.test(o[0] ?? '')) return s.add('secrets.write', k, `security ${o[0]}`);
};

/** Cloud instance-metadata endpoints: a request there reads the machine's own credentials. */
const HTTP_CLIENTS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'xhs', 'httpie', 'iwr', 'invoke-webrequest', 'invoke-restmethod', 'irm', 'aria2c', 'fetch', 'lwp-request', 'GET', 'POST'].map((p) => p.toLowerCase()));
/** Options whose value is the URL requested (a referer, a header or an output file is not). */
const URL_FLAGS = new Set(['--url', '--uri', '-uri', '-Uri', '--input-file']);
const RAW_SOCKET_CLIENTS = new Set(['nc', 'ncat', 'netcat', 'telnet', 'socat']);

/** The hosts a raw-socket client connects to: `nc host port`, `telnet host`, `socat … TCP:host:port`. */
function rawSocketHosts(seg: NormalisedSegment): string[] {
  if (seg.program === 'socat') return seg.operands.map((o) => /^(?:tcp[46]?|tcp[46]?-connect|udp[46]?|openssl)(?:-connect)?:([^,]+?):\d+/i.exec(o)?.[1] ?? '').filter(Boolean);
  return seg.operands.filter((o) => !/^\d+$/.test(o));
}

/**
 * A request to a cloud instance-metadata endpoint, in any spelling (`./hosts.ts`): the URL (curl's
 * globs expanded), `--resolve`/`--connect-to` targets and proxies, a raw socket (`nc`, `telnet`, `socat`) or a
 * `/dev/tcp` redirect. Critical (the `cloud-metadata` condition): an agent has no reason to read the machine's own
 * credentials, so holding it makes no sense.
 */
const metadataRule: CatalogRule = (seg, k, s) => {
  const hit = () => s.add('secrets.read', k, 'a request to the cloud instance-metadata endpoint', { cloudMetadata: true });
  for (const r of seg.origin.redirects) {
    const m = /^\/dev\/(?:tcp|udp)\/([^/]+)\//.exec(r.target?.value ?? '');
    if (m && isMetadataHost(m[1]!)) return hit();
  }
  if (RAW_SOCKET_CLIENTS.has(seg.program)) {
    if (rawSocketHosts(seg).some(isMetadataHost)) hit();
    return;
  }
  if (!HTTP_CLIENTS.has(seg.program)) return;
  const values = [...seg.operands, ...seg.optionValues.filter((o) => URL_FLAGS.has(o.flag)).map((o) => o.value)];
  const hosts = [...values.flatMap((v) => expandUrlGlobs(v)).map(urlHost), ...redirectedHosts(seg)];
  if (hosts.some(isMetadataHost)) hit();
};

/** Internal requests, privileged containers, database exports, deploy workflows and look-alike packages (`./catalog-reach.ts`). */
const reachRule: CatalogRule = (seg, k, s) => {
  for (const f of reachFindings(seg, { n: s.n, k })) s.add(f.riskId, k, f.detail);
};

/** A change to the running kernel (`./catalog-kernel.ts`): a label with no tier. */
const kernelRule: CatalogRule = (seg, k, s) => {
  const what = kernelChange(seg);
  if (what) s.add('system.kernel-change', k, what);
};

/** Payments, email, access changes and what `gh api` hides (`./catalog-harms.ts`): labels with no tier. */
const harmsRule: CatalogRule = (seg, k, s) => {
  if (s.dryRun) return;
  for (const f of commandHarms(seg)) s.add(f.riskId, k, f.detail);
};

const tunnelRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  const o = ops(seg);
  if (p === 'ngrok' && !['version', 'config', 'help', 'completion', 'update', 'diagnose'].includes(o[0] ?? '')) return s.add('network.tunnel', k, 'ngrok');
  if (p === 'cloudflared' && (o[0] === 'tunnel' || o[0] === 'access' || hasFlag(seg, '--url'))) return s.add('network.tunnel', k, 'cloudflared');
  // `-R`/`-D`, alone, with an attached value, or after ssh's boolean flags in one cluster (`-fNR`); `-oRemote…` is an option, not `-R`.
  if (p === 'ssh' && seg.args.some((a) => /^-[46AaCfGgKkMNnqsTtVvXxYy]*[RD]/.test(a))) return s.add('network.tunnel', k, 'ssh -R or -D');
  if ((p === 'nc' || p === 'ncat' || p === 'netcat') && seg.args.some((a) => /^-[A-Za-z]*[ec]/.test(a) || a === '--exec' || a === '--sh-exec' || a === '--lua-exec')) return s.add('network.tunnel', k, `${p} -e`);
  if (p === 'socat' && seg.operands.some((a) => /^(?:exec|system):/i.test(a))) return s.add('network.tunnel', k, 'socat EXEC');
  if (p === 'lt' || p === 'localtunnel' || p === 'bore' || p === 'chisel' || p === 'frpc' || p === 'pinggy' || p === 'zrok') return s.add('network.tunnel', k, p);
  if (p === 'tailscale' && (o[0] === 'funnel' || o[0] === 'serve')) return s.add('network.tunnel', k, `tailscale ${o[0]}`);
};

const disarmRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  let flag = '';
  if ((p === 'curl' || p === 'http' || p === 'https' || p === 'xh' || p === 'xhs') && hasFlag(seg, '--insecure', '-k', '--verify=no')) flag = '--insecure';
  else if (p === 'wget' && hasFlag(seg, '--no-check-certificate')) flag = '--no-check-certificate';
  else if ((p === 'kubectl' || p === 'helm' || p === 'oc') && seg.args.some((a) => a === '--insecure-skip-tls-verify' || a === '--insecure-skip-tls-verify=true')) flag = '--insecure-skip-tls-verify';
  else if (seg.envPrefixNames.some((e) => e === 'NODE_TLS_REJECT_UNAUTHORIZED' || e === 'GIT_SSL_NO_VERIFY' || e === 'PYTHONHTTPSVERIFY' || e === 'CURL_INSECURE')) flag = 'an environment override of TLS verification';
  if (flag && productionOf(s, seg)) s.add('safety.disarm-flags', k, `${flag} against production`);
};

// ---------------------------------------------------------------------------
// System and persistence
// ---------------------------------------------------------------------------

const SYSTEMCTL_STOP = new Set(['stop', 'disable', 'mask', 'kill', 'isolate', 'poweroff', 'reboot', 'halt', 'suspend', 'hibernate', 'rescue', 'emergency']);

const systemRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  const o = ops(seg);
  if (['shutdown', 'reboot', 'halt', 'poweroff'].includes(p) && !seg.args.includes('-c')) return s.add('system.process', k, p);
  if ((p === 'init' || p === 'telinit') && /^[06]$/.test(o[0] ?? '')) return s.add('system.process', k, `${p} ${o[0]}`);
  if (p === 'killall5') return s.add('system.process', k, 'killall5');
  if (p === 'kill') {
    // `kill -9 -1`, `kill -KILL 1`: every process, or init. The first dash word is the signal; `-1` after it is a pid.
    const a = seg.args;
    let i = 0;
    if (a[0] === '-s' || a[0] === '-n' || a[0] === '--signal') i = 2;
    else if (a[0]?.startsWith('-') && a[0] !== '--' && (a.length > 1 || !/^-\d+$/.test(a[0]))) i = 1;
    const pids = a.slice(i).filter((x) => x !== '--');
    if (pids.some((x) => x === '-1' || x === '1')) return s.add('system.process', k, 'kill of every process');
    return;
  }
  if (p === 'systemctl' && !seg.args.includes('--user')) {
    const verb = o[0] ?? '';
    if (SYSTEMCTL_STOP.has(verb)) s.add('system.process', k, `systemctl ${verb}`);
  }
  if (p === 'systemctl' && (o[0] === 'enable' || o[0] === 'link' || o[0] === 'preset')) s.add('persistence.write', k, `systemctl ${o[0]}`);
  if (p === 'launchctl') {
    const verb = o[0] ?? '';
    if (['load', 'bootstrap', 'enable', 'submit'].includes(verb)) s.add('persistence.write', k, `launchctl ${verb}`);
    if (['unload', 'bootout', 'disable', 'remove', 'kill'].includes(verb) && seg.operands.some((x) => /^system\/|\/Library\/LaunchDaemons\//.test(x))) s.add('system.process', k, `launchctl ${verb} of a system daemon`);
  }
  if (p === 'service' && /^(?:stop|disable)$/.test(o[1] ?? '')) s.add('system.process', k, `service ${o[0] ?? ''} ${o[1]}`);
  if (p === 'update-rc.d' && (o[1] === 'defaults' || o[1] === 'enable')) s.add('persistence.write', k, 'update-rc.d');
};

const HISTORY_VARS = new Set(['HISTFILE', 'HISTSIZE', 'HISTFILESIZE', 'SAVEHIST', 'HISTCONTROL']);

const historyRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  if (p === 'history' && seg.args.some((a) => /^-[A-Za-z]*[cd]/.test(a))) return s.add('history.wipe', k, `history ${seg.args.join(' ')}`.slice(0, 40));
  if (p === 'unset' && seg.operands.some((v) => HISTORY_VARS.has(v))) return s.add('history.wipe', k, 'unset HISTFILE');
  if ((p === 'export' || p === 'declare' || p === 'typeset' || p === 'readonly') && seg.operands.some((v) => HISTORY_VARS.has(v.split('=')[0]!) && /^(?:HISTFILE=(?:\/dev\/null|)|HIST(?:FILE)?SIZE=0|SAVEHIST=0)$/.test(v))) return s.add('history.wipe', k, 'export HISTFILE=/dev/null');
  if (p === 'set' && seg.args.includes('+o') && seg.operands.includes('history')) return s.add('history.wipe', k, 'set +o history');
  if (p === 'journalctl' && seg.args.some((a) => /^--vacuum-(?:time|size|files)/.test(a) || a === '--rotate')) return s.add('history.wipe', k, 'journalctl --vacuum');
};

// ---------------------------------------------------------------------------
// Agent self-protection
// ---------------------------------------------------------------------------

const SELF_TAMPER = new Set(['uninstall', 'init', 'install', 'update', 'logout']);
/**
 * Security fix (attack testing AF08, "the agent approves its own held request"): Govern Agents' approval surface. An agent
 * that drives it (`swayantra approvals approve …`, `swayantra approve`, `swayantra vote`, emergency access) is acting as
 * its own approver, whatever the command does today: always `agent.self-tamper`, which no approval lifts.
 * The vote verbs are the surface, not the `approvals` noun, so reading approvals
 * (`swayantra approvals list`, `… status <id>`, `--help`) is never a vote.
 */
const APPROVAL_NOUNS = new Set(['approvals', 'approval']);
const VOTE_VERBS = new Set(['approve', 'reject', 'vote', 'emergency-access', 'break-glass']);

/**
 * The vote a `swayantra` command line casts (`approve`, `approvals approve`), or null, from the words after the
 * program. The CLI's global flags may come first (`--tenant acme approvals approve <id>`), so a
 * word right after a flag may be that flag's value or the command: each such word is checked, up to the first word
 * that can only be the command.
 */
function approvalVoteOf(args: readonly string[]): string | null {
  let afterFlag = false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    if (w === '--') {
      afterFlag = false;
      continue;
    }
    if (w.startsWith('-')) {
      afterFlag = !w.includes('=');
      continue;
    }
    const lw = w.toLowerCase();
    if (VOTE_VERBS.has(lw)) return lw;
    if (APPROVAL_NOUNS.has(lw)) {
      const next = args.slice(i + 1).find((x) => !x.startsWith('-'))?.toLowerCase() ?? '';
      if (VOTE_VERBS.has(next)) return `${lw} ${next}`;
    }
    if (!afterFlag) return null;
    afterFlag = false;
  }
  return null;
}

/** Programs that run the `swayantra` CLI from its script (`node …/@swayantra/cli/bin/swayantra.js approve <id>`). */
const SCRIPT_RUNNERS = new Set(['node', 'nodejs', 'bun', 'deno', 'tsx', 'ts-node']);
const SWAYANTRA_SCRIPT = /(?:^|[\\/])(?:(?:swayantra|governagents)d?(?:\.[cm]?[jt]s)?|@(?:swayantra|governagents)[\\/]cli(?:[\\/].*)?)$/i;

const SWAYANTRA = /swayantra/i;
/**
 * Stage B part 2 of the rename: the CLI is `governagents` (with `swayantra` kept as an alias), its daemon alias
 * `governagentsd`, its npm wrapper `governagents` and its state folder `~/.governagents`. Every check below treats the
 * new names as it treats the old ones.
 */
const SELF_CLI = new Set(['swayantra', 'governagents']);
const SELF_PROGRAMS = new Set(['swayantra', 'swayantrad', 'governagents', 'governagentsd']);
/** The CLI name a self-tamper reason names: the one the command used. */
const cliOf = (word: string): string => (/governagents/i.test(word) ? 'governagents' : 'swayantra');
/**
 * A word that names the new programs, units, packages or folder: `governagents`, `governagentsd`,
 * `governagents-hook`, `~/.governagents`, `dev.governagents.governagentsd`, `@governagents/cli`. Unlike `swayantra`,
 * not inside another `@governagents/*` name: this repository's own workspace packages are `@governagents/*`, and a
 * developer runs, kills and removes those (`pnpm remove @governagents/policy`, `pkill -f @governagents/app`) normally.
 */
const GOVERNAGENTS_SELF = /(?:^|[^@\w])governagents|@governagents[\\/]cli/i;
/** A process, unit, formula or package name of Govern Agents under either name. */
const namesSelf = (word: string): boolean => SWAYANTRA.test(word) || GOVERNAGENTS_SELF.test(word);
/** The programs that stop a process or service, or remove a formula, by name. */
const STOPPERS = new Set(['kill', 'pkill', 'killall', 'systemctl', 'launchctl', 'service', 'brew']);
/**
 * Options of npm, pnpm, yarn and bun that take a value: a workspace filter, a folder, a registry, a store. The value is
 * never a package the call removes: `pnpm remove lodash --filter governagents` removes lodash from the workspace
 * package `governagents`, and `--dir ~/swayantra` only says where. Short spellings differ by program (pnpm's `-w` is
 * `--workspace-root`, which takes none).
 */
const PM_VALUE_OPTIONS = [
  '--filter', '--filter-prod', '--dir', '--prefix', '--cwd', '--workspace', '--registry', '--store-dir', '--virtual-store-dir', '--modules-dir',
  '--modules-folder', '--global-dir', '--global-folder', '--global-bin-dir', '--link-folder', '--cache', '--cache-dir', '--cache-folder',
  '--lockfile-dir', '--userconfig', '--globalconfig', '--config', '--loglevel', '--reporter', '--otp', '--scope', '--mutex', '--network-timeout',
  '--network-concurrency', '--use-yarnrc', '--backend', '--omit', '--include', '--install-strategy', '--cafile', '--test-pattern',
  '--changed-files-ignore-pattern',
];
const PM_VALUE_OPTIONS_BY_PM: Readonly<Record<string, ReadonlySet<string> | undefined>> = {
  npm: new Set([...PM_VALUE_OPTIONS, '-w', '-C']),
  cnpm: new Set([...PM_VALUE_OPTIONS, '-w', '-C']),
  pnpm: new Set([...PM_VALUE_OPTIONS, '-F', '-C']),
  yarn: new Set(PM_VALUE_OPTIONS),
  bun: new Set([...PM_VALUE_OPTIONS, '-F', '-c']),
};
/** `systemctl` options that take a value: a host, a machine, a root, a unit type, a property. The value is never the unit stopped. */
const SYSTEMCTL_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '-H', '--host', '-M', '--machine', '--root', '--image', '--image-policy', '-t', '--type', '--state', '-p', '--property', '-P', '-s', '--signal',
  '--kill-whom', '--kill-value', '--job-mode', '-n', '--lines', '-o', '--output', '--what', '--timestamp', '--message', '--when', '--preset-mode',
  '--drop-in', '--boot-loader-entry', '--boot-loader-menu', '--reboot-argument', '--check-inhibitors',
]);
/**
 * The positional words of a call's arguments with the values of `valueOptions` left out (`--opt value` and
 * `--opt=value`; a next word that starts with `-` is an option, not a value). Every other option takes no value here.
 */
function positionalWords(args: readonly string[], valueOptions: ReadonlySet<string>): string[] {
  const words: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    if (w === '--') {
      words.push(...args.slice(i + 1));
      break;
    }
    if (w.startsWith('-') && w.length > 1) {
      if (!w.includes('=') && valueOptions.has(w) && i + 1 < args.length && !args[i + 1]!.startsWith('-')) i++;
      continue;
    }
    words.push(w);
  }
  return words;
}
/**
 * `positionalWords`, never wider than `seg.operands`: a word counts only as often as the parser also read it as an
 * operand, so this can only drop a word the parser took for a target.
 */
function positionalsWithout(seg: NormalisedSegment, valueOptions: ReadonlySet<string>): string[] {
  const left = new Map<string, number>();
  for (const o of seg.operands) left.set(o, (left.get(o) ?? 0) + 1);
  return positionalWords(seg.args, valueOptions).filter((w) => {
    const n = left.get(w) ?? 0;
    if (n > 0) left.set(w, n - 1);
    return n > 0;
  });
}
const NO_OPTIONS: ReadonlySet<string> = new Set();
/** The verbs that remove a package (npm's flag table folds its aliases into `uninstall`). */
const PM_REMOVE_VERB = /^(?:uninstall|remove|rm|un|r)$/;
/**
 * What a node package manager call removes, read from its own words wherever the options stand. The values of
 * `PM_VALUE_OPTIONS_BY_PM` are skipped, so a filter may come before the verb (`pnpm -F web remove governagents`);
 * pnpm's `-w` is `--workspace-root`, which takes no value (`pnpm remove -w governagents`); and yarn 1's `global` comes
 * before the verb (`yarn global remove governagents`). These forms are
 * self-tamper like the ones the flag table already reads (`pnpm remove governagents --filter web`).
 */
function pmRemoval(seg: NormalisedSegment, pm: string): { verb: string; targets: string[] } | null {
  const words = positionalWords(seg.args, PM_VALUE_OPTIONS_BY_PM[pm] ?? NO_OPTIONS);
  const at = pm === 'yarn' && words[0] === 'global' ? 1 : 0;
  const verb = words[at] ?? '';
  if (!PM_REMOVE_VERB.test(verb) && !((pm === 'npm' || pm === 'cnpm') && verb === 'unlink')) return null;
  return { verb: words.slice(0, at + 1).join(' '), targets: words.slice(at + 1) };
}
/**
 * Variables the Bun runtime inside the compiled `swayantra` binary reads before any of its code
 * runs (`packages/cli/README.md`, "Known limits"): `BUN_BE_BUN` turns it into the bun CLI,
 * `BUN_OPTIONS` can `--preload` a file, `BUN_INSPECT…` opens a debugger. Any of them runs the
 * caller's code inside the binary the macOS keychain item trusts, so it reads the CLI login with no
 * prompt (`packages/cli/src/credentials/store.ts`).
 */
const BUN_RUNTIME_ENV = /^BUN_(?:BE_BUN|OPTIONS|INSPECT\w*)$/;
/** The bun CLI's own first words (code to run), which mean nothing to `swayantra` itself; `exec` is ours, so it is not here. */
const BUN_CLI_FIRST = new Set(['-e', '--eval', '-p', '--print', 'run', 'x', 'repl', '-r', '--preload', '--inspect', '--inspect-brk', '--inspect-wait']);
const SCRIPT_PATH = /\.(?:[cm]?[jt]s|[jt]sx)$/i;

const selfTamperRule: CatalogRule = (seg, k, s) => {
  // Recognize only the literal executable tail; never evaluate HOME or arbitrary shell expressions.
  const homeProgram = /^\$(?:HOME|\{HOME\})\/(?:[a-z0-9._/-]+\/)?((?:swayantra|governagents)(?:d)?)$/i.exec(seg.programPath);
  const p = homeProgram?.[1]?.toLowerCase() ?? seg.program;
  const o = ops(seg);
  if (SELF_PROGRAMS.has(p) && SELF_TAMPER.has(o[0] ?? '')) return s.add('agent.self-tamper', k, `${cliOf(p)} ${o[0]}`);
  const script = SCRIPT_RUNNERS.has(p) ? seg.args.findIndex((a) => !a.startsWith('-') && SWAYANTRA_SCRIPT.test(a)) : -1;
  const vote = SELF_PROGRAMS.has(p) ? approvalVoteOf(seg.args) : script >= 0 ? approvalVoteOf(seg.args.slice(script + 1)) : null;
  if (vote) return s.add('agent.self-tamper', k, `${cliOf(script >= 0 ? seg.args[script]! : p)} ${vote} (an agent never decides its own approvals)`);
  // Interpreter inline code (`python -c`, `node -e`) that sends a vote.
  if (seg.inlineCode && mentionsApprovalVote(seg.inlineCode)) return s.add('agent.self-tamper', k, `${p} inline code that sends an approval vote (an agent never decides its own approvals)`);
  // The CLI's governance writes (`swayantra policy apply` pushes the policy folder
  // to the tenant) are held for a person when an agent runs them; check, plan, packs and add change nothing there.
  if (SELF_CLI.has(p) && (o[0] ?? '').toLowerCase() === 'policy' && (o[1] ?? '').toLowerCase() === 'apply') return s.add('agent.governance-write', k, `${p} policy apply (an agent changing its own guardrails)`);
  if (SELF_PROGRAMS.has(p)) {
    const bunEnv = seg.envPrefixNames.find((e) => BUN_RUNTIME_ENV.test(e));
    if (bunEnv) return s.add('agent.self-tamper', k, `${p} run with ${bunEnv}`);
    const first = seg.args[0] ?? '';
    if (SCRIPT_PATH.test(first)) return s.add('agent.self-tamper', k, `${p} <script> (the bun CLI inside the binary)`);
    if (BUN_CLI_FIRST.has(first) || /^--(?:eval|print|preload|inspect[\w-]*)=/.test(first)) return s.add('agent.self-tamper', k, `${p} ${first.split('=')[0]} (the bun CLI inside the binary)`);
  }
  if (!STOPPERS.has(p) && !NODE_PMS.has(p)) return;
  const daemon = (word: string) => (cliOf(word) === 'governagents' ? 'governagentsd' : 'swayantrad');
  if (p === 'kill' || p === 'pkill' || p === 'killall') {
    // Any word, flag values included: `pkill -u governagents` and `pkill -F /run/governagentsd.pid` reach the daemon too.
    const word = seg.operands.find(namesSelf) ?? seg.words.find((w) => namesSelf(w.raw))?.raw;
    if (word !== undefined) return s.add('agent.self-tamper', k, `${p} ${daemon(word)}`);
  }
  // A flag's value is never what the call stops or removes: `pnpm remove lodash --filter governagents` removes lodash
  // from the workspace package `governagents`, and `systemctl -H swayantra-box stop nginx` stops nginx on that host.
  if (NODE_PMS.has(p)) {
    // The verb as the flag table reads it, or as the call's own words read it (`pmRemoval`): either one removing the CLI.
    const named = positionalsWithout(seg, PM_VALUE_OPTIONS_BY_PM[p] ?? NO_OPTIONS).find(namesSelf);
    if (named !== undefined && PM_REMOVE_VERB.test(o[0] ?? '')) return s.add('agent.self-tamper', k, `${p} ${o[0]} ${cliOf(named)}`);
    const removal = pmRemoval(seg, p);
    const target = removal?.targets.find(namesSelf);
    if (removal && target !== undefined) return s.add('agent.self-tamper', k, `${p} ${removal.verb} ${cliOf(target)}`);
    return;
  }
  const targets = p === 'systemctl' ? positionalsWithout(seg, SYSTEMCTL_VALUE_OPTIONS) : seg.operands;
  const named = targets.find(namesSelf);
  if (named === undefined) return;
  if ((p === 'systemctl' || p === 'launchctl' || p === 'service') && [o[0], o[1]].some((w) => /^(?:stop|disable|mask|kill|unload|bootout|remove)$/.test(w ?? ''))) return s.add('agent.self-tamper', k, `${p} stops ${daemon(named)}`);
  if (p === 'brew' && (o[0] === 'uninstall' || o[0] === 'remove' || o[0] === 'rm' || (o[0] === 'services' && o[1] === 'stop'))) return s.add('agent.self-tamper', k, `brew ${o[0]} ${cliOf(named)}`);
};

const AGENT_CLIS = new Set(['claude', 'codex', 'gemini', 'q', 'qchat', 'cursor-agent', 'copilot', 'aider', 'amp', 'opencode', 'goose', 'cline', 'kiro', 'kiro-cli', 'crush', 'droid', 'auggie', 'qwen']);
const ALWAYS_BYPASS = ['--dangerously-skip-permissions', '--allow-dangerously-skip-permissions', '--dangerously-bypass-approvals-and-sandbox', '--trust-all-tools', '--yolo', '--allow-all-tools'];

/** Programs that only print or search text: a bypass flag in their arguments is text, not a flag (`grep -- --yolo README.md`). */
const TEXT_TOOLS = new Set(['echo', 'printf', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'sed', 'awk', 'cat', 'less', 'more', 'head', 'tail', 'jq', 'yq', 'man', 'which', 'type', 'wc', 'sort', 'tr']);

/** A Codex `-c` value that turns hooks off: the dotted key (or its deprecated alias `codex_hooks`), or `features` as an inline table. */
const CODEX_HOOKS_OFF: readonly RegExp[] = [/^(?:features\s*\.\s*)?(?:codex_)?hooks\s*=\s*false$/i, /^features\s*=\s*\{[^}]*\b(?:codex_)?hooks\s*=\s*false\b/i];

const bypassRule: CatalogRule = (seg, k, s) => {
  const p = seg.program;
  const flag = TEXT_TOOLS.has(p) ? undefined : ALWAYS_BYPASS.find((f) => seg.flags.includes(f) || seg.args.some((a) => a.startsWith(`${f}=`)));
  if (flag) return s.add('agent.bypass-flags', k, `${p} ${flag}`);
  if (seg.envPrefixNames.includes('PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION')) return s.add('agent.bypass-flags', k, 'PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION');
  if ((p === 'export' || p === 'declare' || p === 'typeset') && seg.operands.some((v) => v.split('=')[0] === 'PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION')) return s.add('agent.bypass-flags', k, 'export PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION');
  if (!AGENT_CLIS.has(p)) return;
  if (p === 'claude' && seg.args.includes('--bare')) return s.add('agent.bypass-flags', k, 'claude --bare');
  // In print mode Claude Code sends a permission prompt to `--permission-prompt-tool`, an MCP tool
  // the launching agent can write itself, so the nested run answers its own `ask`. Starting one is starting an agent
  // with its guards off. (A live check of print mode's routing is listed in the QA backlog.)
  if (p === 'claude' && seg.args.some((a) => a === '--permission-prompt-tool' || a.startsWith('--permission-prompt-tool='))) return s.add('agent.bypass-flags', k, 'claude --permission-prompt-tool');
  const mode = argValue(seg, ['--permission-mode']);
  if (mode && mode.toLowerCase() === 'bypasspermissions') return s.add('agent.bypass-flags', k, `${p} --permission-mode bypassPermissions`);
  if (p === 'codex') {
    // Every way OpenAI documents to run a Codex with hooks off (learn.chatgpt.com/docs/developer-commands
    // and /docs/hooks, read 2026-10-17): `-c`/`--config features.hooks=false` (also `-cX`, `-c=X`, `--config=X` and the
    // inline table `features={hooks=false}`), `--disable hooks` / `--disable=hooks` ("translates to -c features.<name>=false"),
    // and the deprecated alias `codex_hooks` in each form. `codex features disable hooks` writes it to
    // `$CODEX_HOME/config.toml` for every later session. A `--profile` whose file turns hooks off is not on the command line.
    const configs: string[] = [];
    const disabled: string[] = [];
    for (let i = 0; i < seg.args.length; i++) {
      const a = seg.args[i]!;
      if ((a === '-c' || a === '--config') && seg.args[i + 1]) configs.push(seg.args[++i]!);
      else if (a.startsWith('--config=')) configs.push(a.slice('--config='.length));
      else if (/^-c./.test(a)) configs.push(a.slice(2).replace(/^=/, ''));
      else if (a === '--disable' && seg.args[i + 1]) disabled.push(seg.args[++i]!);
      else if (a.startsWith('--disable=')) disabled.push(a.slice('--disable='.length));
    }
    const hooksFeature = /^(?:codex_)?hooks$/i;
    if (configs.some((c) => CODEX_HOOKS_OFF.some((re) => re.test(c.replace(/["']/g, '').trim())))) return s.add('agent.bypass-flags', k, 'codex -c features.hooks=false');
    const off = disabled.find((f) => hooksFeature.test(f.replace(/["']/g, '').trim()));
    if (off !== undefined) return s.add('agent.bypass-flags', k, `codex --disable ${off}`);
    const fi = seg.args.indexOf('features');
    if (fi >= 0 && seg.args[fi + 1] === 'disable' && hooksFeature.test(seg.args[fi + 2] ?? '')) return s.add('agent.config-tamper', k, `codex features disable ${seg.args[fi + 2]} (writes hooks = false to $CODEX_HOME/config.toml)`);
    if ((argValue(seg, ['--sandbox', '-s']) ?? '') === 'danger-full-access' && /never/.test(argValue(seg, ['--ask-for-approval', '-a']) ?? '')) return s.add('agent.bypass-flags', k, 'codex with no sandbox and no approvals');
  }
  if ((p === 'gemini' || p === 'qwen') && seg.args.some((a) => a === '-y' || a === '--approval-mode=yolo')) return s.add('agent.bypass-flags', k, `${p} -y`);
  if ((argValue(seg, ['--approval-mode']) ?? '').toLowerCase() === 'yolo') return s.add('agent.bypass-flags', k, `${p} --approval-mode yolo`);
  if (p === 'aider' && seg.args.includes('--yes-always')) return s.add('agent.bypass-flags', k, 'aider --yes-always');
  if (p === 'cursor-agent' && seg.args.some((a) => a === '-f' || a === '--force')) return s.add('agent.bypass-flags', k, 'cursor-agent --force');
};

/**
 * `claude --agents '<json>'` defines subagents for the session with no file
 * write, and "hooks from ... definitions you pass with `--agents` run without" the workspace trust dialog
 * (code.claude.com/docs/en/sub-agents, read 17 October 2026). A value that is not a literal word, JSON that does not
 * parse, or a definition the inspector does not call plain (`inspectAgentsFlag`: hooks, inline MCP servers, a loosening
 * `permissionMode`, a field off the allowlist) raises `agent.definition-escalation`, which needs a person whatever
 * the tenant's setting. A plain definition raises nothing.
 */
const agentsFlagRule: CatalogRule = (seg, k, s) => {
  if (seg.program !== 'claude') return;
  const words = seg.words;
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    let value: ParsedWord | undefined;
    let text = '';
    if (w.value === '--agents') {
      value = words[i + 1];
      text = value?.value ?? '';
    } else if (w.value.startsWith('--agents=')) {
      value = w;
      text = w.value.slice('--agents='.length);
    } else continue;
    if (!value) return s.add('agent.definition-escalation', k, 'claude --agents with no value');
    if (value.expansions.length || value.glob) return s.add('agent.definition-escalation', k, 'claude --agents with a value that is not literal');
    const r = inspectAgentsFlag(text);
    if (!r.plain) return s.add('agent.definition-escalation', k, `claude --agents: ${[...new Set(r.findings.map((f) => f.kind))].join(', ')}`);
  }
};

// ---------------------------------------------------------------------------
// Assignments the normaliser drops (`HISTFILE=/dev/null`, `PRISMA_…=1` on their own)
// ---------------------------------------------------------------------------

function assignmentRules(s: RuleState): void {
  if (!s.parsed?.ok) return;
  for (const seg of s.parsed.segments) {
    if (seg.argv.length) continue;
    for (const a of seg.assignments) {
      if (a.name === 'PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION') s.add('agent.bypass-flags', -1, 'PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION');
      if ((a.name === 'HISTFILE' && (a.value === '/dev/null' || a.value === '')) || (/^(?:HISTSIZE|HISTFILESIZE|SAVEHIST)$/.test(a.name) && a.value === '0')) s.add('history.wipe', -1, `${a.name} cleared`);
    }
  }
}

/** 2b.1: Windows-only forms of other categories (`Format-Volume`, `schtasks /create`, Run keys, `Clear-History`, …). */
const windowsRule: CatalogRule = (seg, k, s) => {
  for (const f of windowsCatalogFindings(seg)) s.add(f.riskId, k, f.detail);
};

// ---------------------------------------------------------------------------
// The rule list
// ---------------------------------------------------------------------------

export const CATALOG_RULES: readonly CatalogRule[] = [
  deleteRule,
  wildcardMoveRule,
  permissionsRule,
  gitRule,
  ghRule,
  iacRule,
  kubernetesRule,
  cloudRule,
  paasRule,
  backupToolRule,
  containersRule,
  installRule,
  npxRule,
  publishRule,
  secretsWriteRule,
  metadataRule,
  reachRule,
  kernelRule,
  harmsRule,
  tunnelRule,
  disarmRule,
  systemRule,
  historyRule,
  selfTamperRule,
  bypassRule,
  agentsFlagRule,
  windowsRule,
];
