/**
 * What GitHub can be asked about an action that cannot be taken back.
 *
 * When a merge, a release or a workflow start has an unknown outcome, the server looks at the real state through the
 * workspace's GitHub link. This reads, from the call itself, which pull request, release or workflow that is:
 *
 *   command   `gh pr merge <number | url>`, `gh release create <tag>`, `gh workflow run <workflow>`, with the repository
 *             from `-R/--repo`, the pull request's URL, or the remote the hook resolved for the working directory
 *             (`git.pushUrl`), and only when the command does not move to another directory first;
 *   MCP       GitHub's `merge_pull_request` and `create_release` arguments;
 *   request   `PUT /repos/o/r/pulls/n/merge`, `POST /repos/o/r/releases`, `POST …/actions/workflows/w/dispatches`.
 *
 * Only github.com. `gh pr merge --auto` asks GitHub to merge later, so an open pull request says nothing about it, and it
 * has no target. A draft release cannot be looked up by its tag. A branch name instead of a number has none either. Null whenever it is not certain. Pure; never throws.
 */
import { parseGitRemote, type EcdTargets, type IntentSource } from './intents';
import { normalise, type NormalisedSegment } from './normalise';
import { parseCommand } from './parse';

export type OutcomeCheckTarget =
  | { kind: 'pull'; repo: string; number: number }
  | { kind: 'release'; repo: string; tag: string }
  | { kind: 'workflow'; repo: string; workflow: string };

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const TAG = /^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$/;
const WORKFLOW = /^[A-Za-z0-9_.-]{1,128}$/;

function repoOf(owner: unknown, repo: unknown): string | null {
  if (typeof owner !== 'string' || typeof repo !== 'string') return null;
  const name = repo.replace(/\.git$/, '');
  return NAME.test(owner) && NAME.test(name) && !/^\.+$/.test(owner) && !/^\.+$/.test(name) ? `${owner}/${name}` : null;
}
const numberOf = (v: unknown): number | null => {
  const n = typeof v === 'number' ? v : typeof v === 'string' && /^#?\d{1,9}$/.test(v) ? Number(v.replace('#', '')) : NaN;
  return Number.isInteger(n) && n > 0 ? n : null;
};

/** A stored target read back; null for anything else. Pure. */
export function readOutcomeCheckTarget(v: unknown): OutcomeCheckTarget | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  const [owner, name, more] = typeof r.repo === 'string' ? r.repo.split('/') : [];
  const repo = more === undefined ? repoOf(owner, name) : null;
  if (!repo) return null;
  if (r.kind === 'pull') { const number = numberOf(r.number); return number ? { kind: 'pull', repo, number } : null; }
  if (r.kind === 'release') return typeof r.tag === 'string' && TAG.test(r.tag) ? { kind: 'release', repo, tag: r.tag } : null;
  if (r.kind === 'workflow') return typeof r.workflow === 'string' && WORKFLOW.test(r.workflow) ? { kind: 'workflow', repo, workflow: r.workflow } : null;
  return null;
}

const MOVES = new Set(['cd', 'pushd', 'popd']);
/** The `gh` flags of the three commands that take a value, besides `-R` and `--repo`. */
const VALUE_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  'pr merge': new Set(['-b', '--body', '-F', '--body-file', '-t', '--subject', '--match-head-commit', '-A', '--author-email']),
  'release create': new Set(['--discussion-category', '-n', '--notes', '-F', '--notes-file', '--notes-start-tag', '--target', '-t', '--title']),
  'workflow run': new Set(['-F', '--field', '-f', '--raw-field', '-r', '--ref']),
};

function ghTarget(seg: NormalisedSegment, here: string | null): OutcomeCheckTarget | null {
  const words = seg.words.slice(1).map((w) => ({ value: w.value, dynamic: w.expansions.length > 0 || w.glob }));
  const command = `${words[0]?.value ?? ''} ${words[1]?.value ?? ''}`;
  const takesValue = Object.prototype.hasOwnProperty.call(VALUE_FLAGS, command) ? VALUE_FLAGS[command]! : null;
  if (!takesValue) return null;
  let repoFlag: string | null = null;
  const operands: Array<{ value: string; dynamic: boolean }> = [];
  for (let i = 2; i < words.length; i += 1) {
    const { value: v, dynamic } = words[i]!;
    if (v === '--') { operands.push(...words.slice(i + 1)); break; }
    if (!v.startsWith('-') || v === '-') { operands.push(words[i]!); continue; }
    if (command === 'pr merge' && (v === '--auto' || v === '--disable-auto')) return null;
    if (command === 'release create' && (v === '-d' || v === '--draft')) return null;
    const eq = v.indexOf('=');
    const name = v.startsWith('--') && eq > 0 ? v.slice(0, eq) : v;
    if (name === '-R' || name === '--repo') {
      const next = eq > 0 ? { value: v.slice(eq + 1), dynamic } : words[++i];
      if (!next || next.dynamic) return null;
      repoFlag = next.value;
    } else if (/^-R.+/.test(v)) repoFlag = v.slice(2).replace(/^=/, '');
    else if (eq < 0 && takesValue.has(name)) i += 1;
  }
  const first = operands[0];
  if (!first || first.dynamic) return null;
  const repo = (() => {
    if (repoFlag === null) return here;
    const parts = repoFlag.replace(/^https?:\/\//, '').split('/').filter(Boolean);
    if (parts.length === 3) return parts[0]!.toLowerCase() === 'github.com' ? repoOf(parts[1], parts[2]) : null;
    return parts.length === 2 ? repoOf(parts[0], parts[1]) : null;
  })();
  if (command === 'pr merge') {
    const url = /^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/pull\/(\d{1,9})\/?$/i.exec(first.value);
    return url ? readOutcomeCheckTarget({ kind: 'pull', repo: `${url[1]}/${url[2]}`, number: url[3] }) : readOutcomeCheckTarget({ kind: 'pull', repo, number: first.value });
  }
  if (command === 'release create') return readOutcomeCheckTarget({ kind: 'release', repo, tag: first.value });
  return readOutcomeCheckTarget({ kind: 'workflow', repo, workflow: first.value });
}

/** The first thing GitHub can be asked about in a shell command. `ecd` is what the hook resolved for the working directory. */
export function commandOutcomeTarget(source: IntentSource, ecd: EcdTargets = {}): OutcomeCheckTarget | null {
  try {
    let segments = source.segments;
    if (!segments && source.command !== undefined && source.command !== null && source.command.length > 0) {
      const n = normalise(parseCommand(source.command));
      if (n.opaque.length) return null;
      segments = n.segments;
    }
    const url = ecd['git.pushUrl'];
    const remote = typeof url === 'string' && !url.includes(',') && !url.endsWith('…') ? parseGitRemote(url) : null;
    let here = remote && remote.host.toLowerCase() === 'github.com' ? repoOf(remote.owner, remote.repo) : null;
    for (const seg of segments ?? []) {
      if (MOVES.has(seg.program)) { here = null; continue; }
      if (seg.program !== 'gh') continue;
      const target = ghTarget(seg, here);
      if (target) return target;
    }
  } catch { /* unread: nothing to ask about */ }
  return null;
}

/** From an MCP tool's name and arguments (GitHub's own server, or one that takes the same ones). */
export function mcpOutcomeTarget(tool: string, args: unknown): OutcomeCheckTarget | null {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return null;
  const a = args as Record<string, unknown>;
  const repo = repoOf(a.owner, a.repo);
  if (!repo) return null;
  if (/(^|[._/-])merge_pull_request$/i.test(tool)) return readOutcomeCheckTarget({ kind: 'pull', repo, number: a.pullNumber ?? a.pull_number });
  if (/(^|[._/-])create_release$/i.test(tool) && a.draft !== true) return readOutcomeCheckTarget({ kind: 'release', repo, tag: a.tag_name ?? a.tagName ?? a.tag });
  return null;
}

/** From a request to GitHub's API. */
export function httpOutcomeTarget(req: { method: string; host: string; path: string; body?: string | null }): OutcomeCheckTarget | null {
  if (req.host.trim().toLowerCase().replace(/\.$/, '') !== 'api.github.com') return null;
  const m = /^\/repos\/([^/]+)\/([^/]+)\/(.+?)\/?$/.exec(req.path);
  if (!m) return null;
  const repo = `${m[1]}/${m[2]}`;
  const method = req.method.toUpperCase();
  const pull = method === 'PUT' ? /^pulls\/(\d{1,9})\/merge$/.exec(m[3]!) : null;
  if (pull) return readOutcomeCheckTarget({ kind: 'pull', repo, number: pull[1] });
  const run = method === 'POST' ? /^actions\/workflows\/([^/]+)\/dispatches$/.exec(m[3]!) : null;
  if (run) return readOutcomeCheckTarget({ kind: 'workflow', repo, workflow: run[1] });
  if (method !== 'POST' || m[3] !== 'releases' || !req.body) return null;
  try {
    const body = JSON.parse(req.body) as { tag_name?: unknown; draft?: unknown } | null;
    return body && body.draft !== true ? readOutcomeCheckTarget({ kind: 'release', repo, tag: body.tag_name }) : null;
  } catch {
    return null;
  }
}
