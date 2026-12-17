/**
 * What a call targets, for the task-scope check.
 *
 * The task check used to read only the working directory's push URL and HEAD, so a command that names another
 * repository or branch went through as "in scope" (`git push origin HEAD:main`, `git -C ../other push`,
 * `gh pr merge 7 -R acme/other`, `curl -X PUT https://api.github.com/repos/acme/other/pulls/3/merge`). This reads the
 * targets from the call itself:
 *
 *   shell      `git push` (its remote, by URL or the remote the hook's digest resolved, and each refspec's destination
 *              branch; `:dst` deletes `dst`; `--all` and `--mirror` cover every branch), `gh … -R owner/repo`,
 *              `gh api repos/owner/repo/…`, and any HTTP request to the GitHub API (`api.github.com/repos/o/r/…`);
 *   MCP        a tool's `owner` and `repo` arguments (GitHub's MCP server), with `branch`, `base` or `head`;
 *   egress     the request's host and path;
 *   proxied    the git push the credential proxy parsed (its repository and the branches it updates).
 *
 * A target that cannot be resolved is `unresolved` with the reason: a git push or a `gh` call run from another
 * directory (`git -C`, `--git-dir`, `--work-tree`, an earlier `cd`), a remote other than the one the digest resolved,
 * every branch at once, or a computed operand. The task check holds an unresolved target for a person, like a target
 * outside the task. Pure; never throws (an opaque command yields no targets: the classifier already holds it).
 */
import type { CredentialIntent, EcdTargets, IntentSource } from './intents';
import { parseGitRemote } from './intents';
import { normalise, type NormalisedSegment } from './normalise';
import { parseCommand } from './parse';
import { classifyHttpCommand } from './http';

export interface TaskTarget {
  /** `host/owner/name`, lower-cased. */
  repo: string;
  /** The branch the call writes; null with `current` for "the branch the hook reported", null alone for none (a tag). */
  branch: string | null;
  current?: boolean;
}

export interface TaskTargets {
  targets: TaskTarget[];
  /** Why a target could not be resolved (one line each). */
  unresolved: string[];
}

export const MAX_TASK_TARGETS = 32;

export function emptyTaskTargets(): TaskTargets {
  return { targets: [], unresolved: [] };
}

const repoKey = (host: string, owner: string, repo: string) => `${host}/${owner}/${repo}`.toLowerCase();

/** `refs/heads/x` and `heads/x` read as `x`; a tag (`refs/tags/…`) is not a branch (null). */
export function branchName(ref: string | null | undefined): string | null {
  if (!ref) return null;
  const r = ref.trim();
  if (!r) return null;
  if (/^(refs\/)?tags\//.test(r)) return null;
  return r.replace(/^refs\/heads\//, '').replace(/^heads\//, '');
}

/** A GitHub repository an HTTP request reads or writes: `api.github.com/repos/o/r/…`, `github.com/o/r(.git)/…`. */
export function githubHttpTarget(host: string, path: string): TaskTarget | null {
  const h = host.trim().toLowerCase().replace(/\.$/, '');
  const p = (path || '').split(/[?#]/)[0]!;
  if (h === 'api.github.com') {
    const m = /^\/?repos\/([^/]+)\/([^/]+)/.exec(p);
    return m ? { repo: repoKey('github.com', decodeURIComponent(m[1]!), decodeURIComponent(m[2]!)), branch: null } : null;
  }
  if (h === 'github.com' || h === 'www.github.com') {
    const m = /^\/([^/]+)\/([^/]+?)(?:\.git)?(?:\/|$)/.exec(p);
    return m ? { repo: repoKey('github.com', m[1]!, m[2]!), branch: null } : null;
  }
  return null;
}

/** An MCP tool's repository arguments (GitHub's server: `owner` and `repo`, with `branch`, `base` or `head`). */
export function mcpArgsTaskTargets(args: Record<string, unknown> | null | undefined): TaskTargets {
  const out = emptyTaskTargets();
  if (!args || typeof args !== 'object') return out;
  const owner = typeof args.owner === 'string' ? args.owner.trim() : '';
  const repo = typeof args.repo === 'string' ? args.repo.trim() : '';
  if (!owner || !repo) return out;
  const host = typeof args.host === 'string' && /^[a-z0-9.-]+$/i.test(args.host) ? args.host : 'github.com';
  const branch = [args.branch, args.base, args.head].find((b): b is string => typeof b === 'string' && b.trim().length > 0) ?? null;
  out.targets.push({ repo: repoKey(host, owner, repo), branch: branchName(branch) });
  return out;
}

/** A credential intent's repository (a git intent), for proxied and brokered calls. */
export function intentTaskTargets(intent: CredentialIntent | null | undefined, branches: readonly string[] = []): TaskTargets {
  const out = emptyTaskTargets();
  if (!intent || intent.kind !== 'git') {
    if (intent?.kind === 'http') {
      const t = githubHttpTarget(intent.host, intent.path);
      if (t) out.targets.push(t);
    }
    return out;
  }
  const repo = repoKey(intent.host, intent.owner, intent.repo);
  if (!branches.length) out.targets.push({ repo, branch: null });
  for (const b of branches) out.targets.push({ repo, branch: branchName(b) });
  return out;
}

const MOVES = new Set(['cd', 'pushd', 'popd']);
const GIT_OTHER_REPO = new Set(['-C', '--git-dir', '--work-tree']);
const GIT_GLOBAL_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--config-env', '--super-prefix', '--list-cmds', '--attr-source']);
const PUSH_VALUE = new Set(['--repo', '-o', '--push-option', '--receive-pack', '--exec']);

interface W { value: string; dynamic: boolean }
const wordsOf = (seg: NormalisedSegment): W[] => seg.words.map((w) => ({ value: w.value, dynamic: w.expansions.length > 0 || w.glob }));

function single(t: EcdTargets, name: string): string | null {
  const v = t[name];
  if (typeof v !== 'string') return null;
  const s = v.trim();
  return s && !s.endsWith('…') && !s.includes(',') ? s : null;
}

function gitPushTargets(seg: NormalisedSegment, t: EcdTargets, moved: boolean, out: TaskTargets): void {
  const words = wordsOf(seg).slice(1);
  let otherRepo = false;
  let at = 0;
  for (; at < words.length; at += 1) {
    const w = words[at]!;
    if (!w.value.startsWith('-')) break;
    const name = w.value.includes('=') ? w.value.slice(0, w.value.indexOf('=')) : w.value;
    if (GIT_OTHER_REPO.has(name)) otherRepo = true;
    if (GIT_GLOBAL_VALUE.has(name) && !w.value.includes('=')) at += 1;
  }
  const sub = words[at];
  if (!sub || sub.value !== 'push') return;
  if (sub.dynamic) { out.unresolved.push('a git command whose subcommand is computed'); return; }
  const operands: W[] = [];
  let repoOpt: W | null = null;
  let every = false;
  let deleting = false;
  const rest = words.slice(at + 1);
  for (let i = 0; i < rest.length; i += 1) {
    const w = rest[i]!;
    if (w.value === '--') { operands.push(...rest.slice(i + 1)); break; }
    if (w.value.startsWith('-') && w.value.length > 1) {
      const eq = w.value.indexOf('=');
      const name = eq > 0 ? w.value.slice(0, eq) : w.value;
      if (name === '--all' || name === '--mirror' || name === '--branches') every = true;
      if (name === '--delete' || name === '-d') deleting = true;
      if (name === '--repo') repoOpt = eq > 0 ? { ...w, value: w.value.slice(eq + 1) } : rest[i + 1] ?? null;
      if (eq < 0 && PUSH_VALUE.has(name)) i += 1;
      continue;
    }
    operands.push(w);
  }
  const remote = repoOpt ?? operands[0] ?? null;
  const refspecs = repoOpt ? operands : operands.slice(1);
  if (remote?.dynamic || refspecs.some((r) => r.dynamic)) { out.unresolved.push('a git push whose remote or branch is computed'); return; }
  let repo: string | null = null;
  const parsedUrl = remote ? parseGitRemote(remote.value) : null;
  if (parsedUrl) repo = repoKey(parsedUrl.host, parsedUrl.owner, parsedUrl.repo);
  else {
    if (otherRepo || moved) { out.unresolved.push('a git push run from another directory (git -C, --git-dir, --work-tree or an earlier cd)'); return; }
    const pushRemote = single(t, 'git.pushRemote');
    const named = remote?.value ?? pushRemote;
    if (!named || (pushRemote && named !== pushRemote)) { out.unresolved.push(`a git push to the remote ${named ?? '(unnamed)'}, which the hook did not resolve`); return; }
    const url = single(t, 'git.pushUrl');
    const p = url ? parseGitRemote(url) : null;
    if (!p) { out.unresolved.push('a git push whose remote has no readable URL'); return; }
    repo = repoKey(p.host, p.owner, p.repo);
  }
  if (every) { out.unresolved.push('a git push of every branch (--all, --mirror)'); return; }
  if (!refspecs.length) { out.targets.push({ repo, branch: null, current: true }); return; }
  for (const r of refspecs) {
    const spec = r.value.replace(/^\+/, '');
    const colon = spec.indexOf(':');
    const dst = colon >= 0 ? spec.slice(colon + 1) : spec;
    if (deleting || colon === 0) { out.targets.push({ repo, branch: branchName(dst) ?? dst }); continue; }
    if (dst === 'HEAD' || dst === '') { out.targets.push({ repo, branch: null, current: true }); continue; }
    const branch = branchName(dst);
    if (branch === null && /^(refs\/)?tags\//.test(dst)) { out.targets.push({ repo, branch: null }); continue; }
    if (colon < 0 && /^[0-9a-f]{7,40}$/i.test(dst)) { out.unresolved.push('a git push of a bare commit id'); continue; }
    out.targets.push({ repo, branch });
  }
}

function ghTargets(seg: NormalisedSegment, moved: boolean, out: TaskTargets): void {
  const words = wordsOf(seg).slice(1);
  let repo: string | null = null;
  for (let i = 0; i < words.length; i += 1) {
    const w = words[i]!;
    const v = w.value;
    let value: W | null = null;
    if (v === '-R' || v === '--repo') value = words[i + 1] ?? null;
    else if (v.startsWith('--repo=')) value = { ...w, value: v.slice('--repo='.length) };
    else if (/^-R.+/.test(v)) value = { ...w, value: v.slice(2) };
    if (!value) continue;
    if (value.dynamic) { out.unresolved.push('a gh command whose repository is computed'); return; }
    const parts = value.value.replace(/^https?:\/\//, '').split('/').filter(Boolean);
    if (parts.length === 2) repo = repoKey('github.com', parts[0]!, parts[1]!);
    else if (parts.length >= 3) repo = repoKey(parts[0]!, parts[1]!, parts[2]!.replace(/\.git$/, ''));
  }
  if (words[0]?.value === 'api') {
    const path = words.slice(1).find((w) => !w.value.startsWith('-') && /^\/?repos\//.test(w.value));
    if (path?.dynamic) { out.unresolved.push('a gh api call whose path is computed'); return; }
    const t = path ? githubHttpTarget('api.github.com', path.value.startsWith('/') ? path.value : `/${path.value}`) : null;
    if (t) { out.targets.push(t); return; }
  }
  if (repo) { out.targets.push({ repo, branch: null }); return; }
  if (moved) out.unresolved.push('a gh command run from another directory (an earlier cd)');
}

/** The targets a shell command names (see the file comment). `ecd` is the hook's execution-context digest. */
export function shellTaskTargets(source: IntentSource, ecd: EcdTargets = {}): TaskTargets {
  const out = emptyTaskTargets();
  try {
    let segments = source.segments;
    if (!segments && source.command !== undefined && source.command !== null && source.command.length > 0) {
      const n = normalise(parseCommand(source.command));
      if (n.opaque.length) return out;
      segments = n.segments;
    }
    if (!segments?.length) return out;
    let moved = false;
    for (const seg of segments) {
      if (MOVES.has(seg.program)) { moved = true; continue; }
      if (seg.program === 'git') gitPushTargets(seg, ecd, moved, out);
      else if (seg.program === 'gh') ghTargets(seg, moved, out);
    }
    for (const r of classifyHttpCommand({ segments: [...segments], opaque: [] }).requests) {
      const t = githubHttpTarget(r.host, r.path);
      if (t) out.targets.push(t);
    }
  } catch {
    return emptyTaskTargets();
  }
  out.targets = out.targets.slice(0, MAX_TASK_TARGETS);
  out.unresolved = [...new Set(out.unresolved)].slice(0, 8);
  return out;
}
