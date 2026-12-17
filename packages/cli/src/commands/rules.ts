/**
 * `governagents rules sync|status`: the tenant's managed CLAUDE.md, AGENTS.md, Copilot
 * instructions, Cursor rules and skills, written where each runtime on this machine reads them, and reported back.
 *
 *   rules sync [--scope repo|user|managed] [--dir <repo>] [--runtime <list>] [--platform darwin|linux|win32]
 *              [--dry-run] [--force] [--json]
 *   rules status [--json]
 *
 * For each runtime this machine is enrolled for (the hook configuration's agents), sync fetches that agent's bundle
 * (`GET /t/{tenant}/agent/rules-bundle`, signed with the agent's key), plans the files for the scope
 * (`planRuleFiles`, the same plan the console previews), writes them, removes what an earlier sync wrote that the
 * bundle no longer holds, and reports what it did (`POST /t/{tenant}/agent/rules-applied`), which the console records
 * per agent. Repo scope (the default inside a git repository) writes into the repository root; user scope into the
 * home directory; managed scope into the machine-wide path (run as root, or by MDM).
 *
 * Safe writes: a managed block inside CLAUDE.md / AGENTS.md / copilot-instructions.md leaves the rest of the file
 * alone; a skill or Cursor rule file Govern Agents did not write (no marker) is skipped unless --force; nothing is written
 * through a symbolic link; each write is a temporary file renamed into place. A file that cannot be written is
 * reported as skipped with the reason; the sync carries on with the rest.
 */
import * as path from 'node:path';
import { AGENT_RULE_RUNTIMES, isAgentDefinitionTargetId, type AgentRuleRuntime, type AgentRuleScope, type RuleFileReport } from '@governagents/connectors/agent-rules';
import { cliArgs } from '../cli-args';
import { defaultRulesDeps, readState, saveState, signersOf, stateFile, stateKey, syncSigner, type RulesDeps } from '../rules/sync';

export { applyRulePlan, defaultRulesDeps, gitRepoAt, realRulesFs, repoSlugFromRemote, signersOf, type ApplyResult, type RulesDeps, type RulesFs, type RulesState } from '../rules/sync';

const SCOPES = ['repo', 'user', 'managed'] as const;

export async function rulesMain(args: string[], deps: RulesDeps = defaultRulesDeps()): Promise<number> {
  const [sub, ...rest] = args;
  if (sub !== 'sync' && sub !== 'status') {
    deps.warn('usage: governagents rules sync [--scope repo|user|managed] [--dir <repo>] [--runtime <list>] [--dry-run] [--force] [--json] | rules status [--json]');
    return 2;
  }
  const a = cliArgs(rest);
  const opt = (name: string): string | undefined => {
    const v = a.opt(name, '');
    return v && !v.startsWith('--') ? v : undefined;
  };
  const flags = { json: a.flag('json'), 'dry-run': a.flag('dry-run'), force: a.flag('force'), runtime: opt('runtime'), dir: opt('dir'), scope: opt('scope'), platform: opt('platform') };
  const json = flags.json;
  const loaded = deps.loadConfig();
  if (!loaded.ok) { deps.warn(`governagents rules: this machine is not enrolled (${loaded.reason}); run governagents init first.`); return 1; }
  const runtimeWords = typeof flags.runtime === 'string' && flags.runtime !== 'all' ? flags.runtime.split(',').map((r) => r.trim()).filter(Boolean) : null;
  const wantedRuntimes = runtimeWords
    ? runtimeWords.filter((r): r is AgentRuleRuntime => (AGENT_RULE_RUNTIMES as readonly string[]).includes(r))
    : [...AGENT_RULE_RUNTIMES];
  // Agent definitions for tools no hook covers are written unless --runtime names only hook
  // runtimes; naming one of those tools (gemini-cli, kimi-code, custom-…) asks for them.
  const extraTargets = runtimeWords === null || runtimeWords.some((r) => !(AGENT_RULE_RUNTIMES as readonly string[]).includes(r) && isAgentDefinitionTargetId(r));
  const dir = typeof flags.dir === 'string' ? path.resolve(flags.dir) : deps.cwd;
  const repo = deps.gitRepo(dir);
  const scopeFlag = typeof flags.scope === 'string' ? flags.scope : null;
  if (scopeFlag !== null && !(SCOPES as readonly string[]).includes(scopeFlag)) { deps.warn(`governagents rules: unknown scope ${scopeFlag}`); return 2; }
  const scope: AgentRuleScope = (scopeFlag as AgentRuleScope | null) ?? (repo ? 'repo' : 'user');
  if (scope === 'repo' && !repo) { deps.warn(`governagents rules: ${dir} is not inside a git repository; use --scope user or --dir <repo>.`); return 1; }
  const root = scope === 'repo' ? repo!.root : scope === 'user' ? deps.homeDir : path.parse(deps.cwd).root;
  const platform = (['darwin', 'linux', 'win32'] as const).find((p) => p === flags.platform) ?? deps.platform;

  const signers = signersOf(loaded.config, wantedRuntimes, { extraTargets });
  const sFile = stateFile(loaded.config, deps);
  const state = readState(sFile, deps.fs);
  const target = { scope, root, repo: repo?.slug ?? null };
  const out: Array<{ agentId: string; runtimes: AgentRuleRuntime[]; digest: string | null; current?: boolean; status?: string; files?: RuleFileReport[]; error?: string }> = [];
  let failed = false;

  for (const s of signers) {
    if (sub === 'status') {
      // Status asks with If-None-Match: 304 means this machine holds the current digest; nothing is written.
      const held = state.applied[stateKey(s.config.agentId, target)]?.digest ?? null;
      const r = await syncSigner(deps, s, [target], { v: 1, applied: { ...state.applied } }, { platform, ifCurrent: true, dryRun: true, report: false });
      if (r.error) { failed = true; out.push({ agentId: r.agentId, runtimes: r.runtimes, digest: null, error: r.error }); continue; }
      out.push({ agentId: r.agentId, runtimes: r.runtimes, digest: r.digest, current: r.current || (held !== null && held === r.digest) });
      continue;
    }
    const r = await syncSigner(deps, s, [target], state, { platform, dryRun: flags['dry-run'] === true, force: flags.force === true });
    if (r.error) { failed = true; out.push({ agentId: r.agentId, runtimes: r.runtimes, digest: null, error: r.error }); continue; }
    const t = r.targets[0]!;
    out.push({ agentId: r.agentId, runtimes: r.runtimes, digest: r.digest, status: t.status, files: t.files });
  }
  if (sub === 'sync' && flags['dry-run'] !== true) saveState(sFile, state, deps);

  if (json) deps.write(JSON.stringify({ scope, root, repo: repo?.slug ?? null, agents: out }, null, 2));
  else {
    for (const a of out) {
      const who = `${a.runtimes.join(', ')} (agent ${a.agentId.slice(0, 8)})`;
      if (a.error) { deps.write(`${who}: ${a.error}`); continue; }
      if (sub === 'status') { deps.write(`${who}: ${a.current ? 'current' : 'out of date; run governagents rules sync'} (${a.digest!.slice(0, 12)})`); continue; }
      deps.write(`${who}: ${a.status}${flags['dry-run'] === true ? ' (dry run)' : ''}`);
      for (const f of a.files ?? []) deps.write(`  ${f.state.padEnd(9)} ${f.path}${f.reason ? ` — ${f.reason}` : ''}`);
    }
  }
  return failed ? 1 : 0;
}
