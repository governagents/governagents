/**
 * Per-user rule files from the managed install. After the runtimes' managed files,
 * `governagents install --managed` writes each enrolled account's user-scope rules and skills where each runtime reads
 * them (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, the runtimes' skills folders; `planRuleFiles` decides).
 *
 * It does not write into a home directory as root: a root process writing paths a user controls races that user's
 * symbolic links. Instead it runs the installed binary's `rules sync --scope user --json` as the account itself
 * (its uid and gid, its home, a minimal environment), which signs with that account's agent keys (readable only by
 * the account), writes with the CLI's safe writer, keeps the account's own `~/.swayantra/rules-state.json`, and
 * reports to the control plane, which records the bundle as served and the result as applied for each agent. The
 * installer records what each account got in its summary.
 *
 * A failure for one account is noted and never fails the install or stops the other accounts. `--no-rules` skips
 * the step. Windows managed installs get the same files from each user's own `governagentsd` service (the automatic
 * sync, `../daemon/rules-sync.ts`).
 */
import { spawnSync } from 'node:child_process';
import type { ManagedAccount } from './accounts';

export type RunAs = (file: string, args: readonly string[], opts: { uid: number; gid: number; cwd: string; env: Record<string, string>; timeoutMs: number }) => { status: number | null; stdout: string; stderr: string; error?: string };

export const realRunAs: RunAs = (file, args, opts) => {
  const r = spawnSync(file, [...args], { uid: opts.uid, gid: opts.gid, cwd: opts.cwd, env: opts.env, timeout: opts.timeoutMs, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', ...(r.error ? { error: r.error.message } : {}) };
};

/** How long one account's sync may take (it is one signed GET and one POST per agent). */
export const MANAGED_RULES_TIMEOUT_MS = 120_000;

export interface ManagedRulesFile {
  path: string;
  state: string;
  reason?: string;
}

export interface ManagedRulesAccountSummary {
  osUser: string;
  status: 'applied' | 'partial' | 'unchanged' | 'failed' | 'skipped';
  /** The files the sync reported, relative to the account's home. */
  files: ManagedRulesFile[];
  digests: string[];
  detail?: string;
}

interface SyncJson {
  agents?: Array<{ agentId?: string; digest?: string | null; status?: string; error?: string; files?: ManagedRulesFile[] }>;
}

/** Read `rules sync --json`'s answer into an account summary. */
export function summarizeRulesSync(osUser: string, run: ReturnType<RunAs>): ManagedRulesAccountSummary {
  let parsed: SyncJson | null = null;
  try {
    parsed = JSON.parse(run.stdout) as SyncJson;
  } catch {
    parsed = null;
  }
  if (!parsed || !Array.isArray(parsed.agents)) {
    const why = run.error ?? (run.stderr.trim().split('\n').pop() || `exit status ${run.status}`);
    return { osUser, status: 'failed', files: [], digests: [], detail: `the rules sync did not answer (${why.slice(0, 300)})` };
  }
  const agents = parsed.agents;
  const files = agents.flatMap((a) => (Array.isArray(a.files) ? a.files : [])).filter((f) => f && typeof f.path === 'string').slice(0, 200);
  const errors = agents.filter((a) => a.error).map((a) => a.error!);
  const digests = [...new Set(agents.map((a) => a.digest).filter((d): d is string => typeof d === 'string'))];
  const okAgents = agents.length - errors.length;
  let status: ManagedRulesAccountSummary['status'];
  if (!agents.length) status = 'skipped';
  else if (okAgents === 0) status = 'failed';
  else if (errors.length || agents.some((a) => a.status === 'partial' || a.status === 'failed')) status = 'partial';
  else status = files.every((f) => f.state === 'unchanged') ? 'unchanged' : 'applied';
  return { osUser, status, files, digests, ...(errors.length ? { detail: errors.join('; ').slice(0, 300) } : !agents.length ? { detail: 'no enrolled agent' } : {}) };
}

/** Run the user-scope sync as each enrolled account. Never throws. */
export function writeManagedUserRules(input: { runAs: RunAs; binary: string; accounts: readonly ManagedAccount[]; timeoutMs?: number }): ManagedRulesAccountSummary[] {
  const out: ManagedRulesAccountSummary[] = [];
  for (const account of input.accounts) {
    try {
      const run = input.runAs(input.binary, ['rules', 'sync', '--scope', 'user', '--json'], {
        uid: account.uid,
        gid: account.gid,
        cwd: account.home,
        env: { HOME: account.home, USER: account.name, LOGNAME: account.name, PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C.UTF-8' },
        timeoutMs: input.timeoutMs ?? MANAGED_RULES_TIMEOUT_MS,
      });
      out.push(summarizeRulesSync(account.name, run));
    } catch (err) {
      out.push({ osUser: account.name, status: 'failed', files: [], digests: [], detail: `the rules sync could not start (${(err as Error).message})` });
    }
  }
  return out;
}

/** The install summary's lines for this step. */
export function managedRulesLines(rows: readonly ManagedRulesAccountSummary[]): string[] {
  return rows.map((r) => {
    const written = r.files.filter((f) => f.state === 'created' || f.state === 'updated' || f.state === 'removed').map((f) => `${f.state} ~/${f.path}`);
    return `- agent rules for ${r.osUser}: ${r.status}${written.length ? ` (${written.join(', ')})` : ''}${r.detail ? `: ${r.detail}` : ''}`;
  });
}
