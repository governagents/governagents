/**
 * Automatic rule sync in `governagentsd`. The hook stays spawn-free and inside its
 * budgets; the per-user daemon, which already runs for the account, keeps the account's managed rules current:
 *
 *   - Every `SWAYANTRA_RULES_SYNC_SECONDS` (default 900; `0` or `off` turns it off), for each agent the account is
 *     enrolled with, it asks for the agent's bundle with `If-None-Match: "<digest it holds>"`. An unchanged bundle is
 *     one 304 and nothing else.
 *   - A changed bundle is applied, as `governagents rules sync` applies it (`../rules/sync.ts`), to the user scope
 *     (the home directory) and to every repository an earlier `governagents rules sync` wrote to that is still a git
 *     repository. The control plane records the bundle as served (the GET) and what was applied (the report), per
 *     agent and digest, exactly as for the CLI.
 *   - One sync at a time; a failure is logged and the next tick tries again. Nothing here ever blocks an agent.
 *
 * The separate daemon user of a managed install (`governagentsd --system`) does not run it: it runs as its own account
 * and cannot write into the developers' homes. On managed machines the installer writes the per-user files
 * (`../managed/rules.ts`) and MDM re-runs it; a developer's own `governagentsd` keeps them current between runs.
 */
import { AGENT_RULE_RUNTIMES } from '@governagents/connectors/agent-rules';
import { readState, saveState, signersOf, stateFile, syncSigner, type RulesDeps, type RulesTarget, type SignerSyncResult } from '../rules/sync';

export const DEFAULT_RULES_SYNC_SECONDS = 900;

/** The interval in milliseconds, or null when the automatic sync is turned off. An unreadable value is the default. */
export function rulesSyncIntervalMs(env: Record<string, string | undefined> = process.env, warn: (line: string) => void = () => {}): number | null {
  const raw = (env.SWAYANTRA_RULES_SYNC_SECONDS ?? '').trim().toLowerCase();
  if (!raw) return DEFAULT_RULES_SYNC_SECONDS * 1000;
  if (raw === '0' || raw === 'off') return null;
  const n = Number(raw);
  if (Number.isFinite(n) && n > 0) return Math.round(n * 1000);
  warn(`SWAYANTRA_RULES_SYNC_SECONDS=${raw} is not a number of seconds; using ${DEFAULT_RULES_SYNC_SECONDS}`);
  return DEFAULT_RULES_SYNC_SECONDS * 1000;
}

/** What the daemon keeps current for one agent: the user scope, and the repositories an earlier sync wrote to. */
export function autoSyncTargets(deps: Pick<RulesDeps, 'homeDir' | 'gitRepo'>, agentId: string, stateKeys: readonly string[]): RulesTarget[] {
  const targets: RulesTarget[] = [{ scope: 'user', root: deps.homeDir, repo: null }];
  const prefix = `${agentId}|repo|`;
  for (const key of stateKeys) {
    if (!key.startsWith(prefix)) continue;
    const root = key.slice(prefix.length);
    const repo = deps.gitRepo(root);
    if (repo && repo.root === root) targets.push({ scope: 'repo', root, repo: repo.slug });
  }
  return targets;
}

export interface AutoSyncPass {
  /** Why nothing ran (not enrolled), or null. */
  skipped: string | null;
  agents: SignerSyncResult[];
}

/** One pass for this account. Never throws. */
export async function runRulesAutoSync(deps: RulesDeps): Promise<AutoSyncPass> {
  let loaded;
  try {
    loaded = deps.loadConfig();
  } catch (err) {
    return { skipped: (err as Error).message, agents: [] };
  }
  if (!loaded.ok) return { skipped: loaded.reason, agents: [] };
  const file = stateFile(loaded.config, deps);
  const state = readState(file, deps.fs);
  const agents: SignerSyncResult[] = [];
  for (const signer of signersOf(loaded.config, AGENT_RULE_RUNTIMES)) {
    const targets = autoSyncTargets(deps, signer.config.agentId, Object.keys(state.applied));
    agents.push(await syncSigner(deps, signer, targets, state, { platform: deps.platform, ifCurrent: true }));
  }
  if (agents.some((a) => !a.current && !a.error)) saveState(file, state, deps);
  return { skipped: null, agents };
}

/**
 * Start the loop: a first pass shortly after the daemon starts, then one every interval. Returns its stop function
 * (a no-op when the sync is turned off).
 */
export function startRulesAutoSync(opts: { deps: () => RulesDeps; env?: Record<string, string | undefined>; log?: (line: string) => void; firstDelayMs?: number }): () => void {
  const log = opts.log ?? (() => {});
  const every = rulesSyncIntervalMs(opts.env ?? process.env, log);
  if (every === null) return () => {};
  let running = false;
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      const pass = await runRulesAutoSync(opts.deps());
      for (const a of pass.agents) {
        if (a.error) log(`rules sync for agent ${a.agentId.slice(0, 8)} failed: ${a.error}`);
        else if (!a.current) log(`rules for agent ${a.agentId.slice(0, 8)} updated to ${a.digest?.slice(0, 12)} (${a.targets.map((t) => `${t.target.scope} ${t.status}`).join(', ')})`);
      }
    } catch (err) {
      log(`rules sync failed: ${(err as Error).message}`);
    } finally {
      running = false;
    }
  };
  const first = setTimeout(() => void tick(), opts.firstDelayMs ?? 30_000);
  const timer = setInterval(() => void tick(), every);
  for (const t of [first, timer] as Array<{ unref?: () => void }>) t.unref?.();
  return () => {
    clearTimeout(first);
    clearInterval(timer);
  };
}
