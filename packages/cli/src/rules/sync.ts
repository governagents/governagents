/**
 * The rules sync core, shared by `governagents rules sync|status` (`../commands/rules.ts`),
 * the daemon's automatic sync (`../daemon/rules-sync.ts`) and the managed install's per-user step
 * (`../managed/rules.ts`): fetch an agent's bundle (signed), plan the files for a scope (`planRuleFiles`), write them
 * safely (managed blocks, marker-owned files, no symbolic links, temporary file then rename), remove what an earlier
 * sync wrote that the bundle dropped, and report what was applied. The state of what was written is kept in
 * `~/.swayantra/rules-state.json`, per agent, scope and root.
 *
 * Each report also lists the skills found in the runtimes' skills folders that Govern
 * Agents did not write (`./found-skills.ts`: names, relative paths and hashes, never their text), for the console's
 * skill inventory. A changed list is reported on the next sync even when the bundle has not changed. A control plane
 * too old to know the field refuses the report (HTTP 400); the report is then sent again without it.
 *
 * Agent definitions go to each chosen coding tool's own folder. The four hook runtimes'
 * copies are written by the signer for that runtime; the tools no Govern Agents hook covers (Gemini CLI, Antigravity,
 * Qwen Code, Kimi Code, the workspace's own) by one signer per machine (`Signer.extraTargets`, the first), which also
 * reports the agent definition files it found that Govern Agents does not manage.
 */
import { execFileSync } from 'node:child_process';
import { chmodSync, lstatSync, mkdirSync, readFileSync, readdirSync, renameSync, rmdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { rootCertificates } from 'node:tls';
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import {
  agentDefinitionTargets,
  isManagedRuleFile,
  MANAGED_CLAUDE_MD,
  mergeManagedBlock,
  planRuleFiles,
  type AgentRuleRuntime,
  type AgentRuleScope,
  type AgentRulesBundle,
  type CustomAgentTool,
  type PlannedRuleFile,
  type RuleFileReport,
} from '@governagents/connectors/agent-rules';
import { configForRuntime, currentAccount, loadHookConfig, readAgentKey, type ConfigResult, type HookConfig } from '../hook/config';
import { loadCliLimits, type CliReplyLimits } from '../cli-limits';
import { resolveStateDir } from '../platform/state-dir';
import { hookFetch, type HookFetch } from '../hook/http-client';
import { findUnmanagedAgents, findUnmanagedSkills, foundSkillsHash, type FoundSkill } from './found-skills';

/** The hook runtime whose agent signs for each rule runtime (Copilot: the CLI agent, else VS Code). */
const SIGNER_FOR: Readonly<Record<AgentRuleRuntime, readonly string[]>> = Object.freeze({
  'claude-code': ['claude-code'],
  codex: ['codex'],
  cursor: ['cursor'],
  copilot: ['copilot-cli', 'copilot-vscode'],
});

export interface RulesFs {
  read(file: string): string | null;
  /** `mode` for a new file (default 0644); an existing file keeps its own permission bits. */
  write(file: string, content: string, mode?: number): void;
  remove(file: string): void;
  isSymlink(file: string): boolean;
  /** A folder's entry names, empty when it cannot be read (the skill inventory). Optional: without it, no skills are reported as found. */
  list?(dir: string): string[];
}

export const realRulesFs: RulesFs = {
  read: (f) => {
    try { return readFileSync(f, 'utf8'); } catch { return null; }
  },
  write: (f, content, mode) => {
    mkdirSync(path.dirname(f), { recursive: true });
    const tmp = path.join(path.dirname(f), `.${path.basename(f)}.${process.pid}.${Date.now()}.tmp`);
    // A developer's 0600 CLAUDE.md stays 0600: an existing file keeps its permission bits.
    let keep: number | null = null;
    try { keep = statSync(f).mode & 0o777; } catch { /* a new file */ }
    const bits = keep ?? mode ?? 0o644;
    try {
      writeFileSync(tmp, content, { mode: bits, flag: 'wx' });
      chmodSync(tmp, bits);
      renameSync(tmp, f);
    } finally {
      rmSync(tmp, { force: true });
    }
  },
  remove: (f) => {
    rmSync(f, { force: true });
    // A skill's folder that is now empty goes too.
    const dir = path.dirname(f);
    try { if (path.basename(f) === 'SKILL.md' && readdirSync(dir).length === 0) rmdirSync(dir); } catch { /* left in place */ }
  },
  isSymlink: (f) => {
    try { return lstatSync(f).isSymbolicLink(); } catch { return false; }
  },
  list: (d) => {
    try { return readdirSync(d); } catch { return []; }
  },
};

export interface RulesDeps {
  loadConfig: () => ConfigResult;
  readKey: (keyPath: string) => { ok: true; pem: string } | { ok: false; reason: string };
  fetch?: HookFetch;
  fs: RulesFs;
  homeDir: string;
  cwd: string;
  platform: 'darwin' | 'linux' | 'win32';
  /** `owner/name` and the root of the git repository at `dir`, or null. */
  gitRepo: (dir: string) => { slug: string | null; root: string } | null;
  write: (line: string) => void;
  warn: (line: string) => void;
}

export function gitRepoAt(dir: string): { slug: string | null; root: string } | null {
  try {
    const root = execFileSync('git', ['-C', dir, 'rev-parse', '--show-toplevel'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5_000 }).trim();
    let slug: string | null = null;
    try {
      const url = execFileSync('git', ['-C', root, 'remote', 'get-url', 'origin'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5_000 }).trim();
      slug = repoSlugFromRemote(url);
    } catch { /* no origin */ }
    return { slug, root };
  } catch {
    return null;
  }
}

/** `git@github.com:acme/api.git`, `https://github.com/acme/api` → `acme/api`. */
export function repoSlugFromRemote(url: string): string | null {
  const m = url.trim().match(/[:/]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/);
  return m ? `${m[1]}/${m[2]}` : null;
}

export function defaultRulesDeps(): RulesDeps {
  return {
    loadConfig: () => {
      const a = currentAccount();
      return a.ok ? loadHookConfig(a.account) : a;
    },
    readKey: (p) => readAgentKey(p),
    fs: realRulesFs,
    homeDir: os.homedir(),
    cwd: process.cwd(),
    platform: process.platform === 'win32' ? 'win32' : process.platform === 'darwin' ? 'darwin' : 'linux',
    gitRepo: gitRepoAt,
    write: (l) => process.stdout.write(`${l}\n`),
    warn: (l) => process.stderr.write(`${l}\n`),
  };
}

export interface Signer {
  config: HookConfig;
  runtimes: AgentRuleRuntime[];
  /** This signer also writes agent definitions for tools no hook covers (one per machine). */
  extraTargets?: boolean;
}

/**
 * The enrolled agents on this machine and the rule runtimes each signs for. The first also writes agent definitions
 * for the tools no Govern Agents hook covers, unless `extraTargets` is false; with no runtime wanted but those tools
 * wanted, the default agent signs for them alone.
 */
export function signersOf(config: HookConfig, wanted: readonly AgentRuleRuntime[], opts: { extraTargets?: boolean } = {}): Signer[] {
  const byAgent = new Map<string, Signer>();
  for (const r of wanted) {
    const named = SIGNER_FOR[r].find((hr) => config.runtimeAgents && Object.prototype.hasOwnProperty.call(config.runtimeAgents, hr));
    const cfg = configForRuntime(config, named ?? SIGNER_FOR[r][0]!);
    const s = byAgent.get(cfg.agentId) ?? { config: cfg, runtimes: [] };
    s.runtimes.push(r);
    byAgent.set(cfg.agentId, s);
  }
  const signers = [...byAgent.values()];
  if (opts.extraTargets !== false) {
    if (signers[0]) signers[0].extraTargets = true;
    else if (opts.extraTargets === true) signers.push({ config: configForRuntime(config, SIGNER_FOR['claude-code'][0]!), runtimes: [], extraTargets: true });
  }
  return signers;
}

export async function signedCall(deps: Pick<RulesDeps, 'readKey' | 'fetch' | 'fs'> & { limits?: (cfg: HookConfig) => CliReplyLimits }, cfg: HookConfig, method: 'GET' | 'POST', route: string, body: string | null, extraHeaders: Record<string, string> = {}): Promise<{ status: number; text: string }> {
  const key = deps.readKey(cfg.keyPath);
  if (!key.ok) throw new Error(key.reason);
  const p = `/t/${cfg.tenant}/agent/${route}`;
  const headers = signedHeaders({ agentId: cfg.agentId, method, path: p, body: body ?? '', privateKeyPem: key.pem });
  if (cfg.keyId) headers[HEADER_KEY_ID] = cfg.keyId;
  const extraCa = cfg.caFile ? (deps.fs.read(cfg.caFile)?.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? []) : [];
  // The reply size is operatingLimits.cliRulesSyncReplyMaxBytes (the kept ~/.swayantra/limits.json, else 4 MiB).
  const fetchImpl = deps.fetch ?? hookFetch(cfg.proxy, { maxBodyBytes: (deps.limits ? deps.limits(cfg) : loadCliLimits(cfg.stateDir)).rulesSyncReplyMaxBytes });
  const res = await fetchImpl(`${cfg.origin}${p}`, {
    method, headers: { ...headers, ...extraHeaders, accept: 'application/json', ...(body !== null ? { 'content-type': 'application/json' } : {}) },
    body, redirect: 'manual', signal: AbortSignal.timeout(15_000), tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...extraCa] },
  });
  return { status: res.status, text: await res.text() };
}

export interface RulesState {
  v: 1;
  /**
   * Per `${agentId}|${scope}|${root}`: the digest last applied, the files written, and whether every
   * file was written (`status`) and the control plane took the report (`reported`). A target that is not both is
   * fetched and applied again on the next sync even when the bundle is unchanged.
   */
  applied: Record<string, { digest: string; files: Array<{ path: string; mode: 'block' | 'file' }>; at: string; status?: RulesStatus; reported?: boolean; foundHash?: string; tools?: CustomAgentTool[] }>;
}

export function stateFile(cfg: HookConfig, deps: Pick<RulesDeps, 'homeDir'>): string {
  return path.join(cfg.stateDir ?? resolveStateDir(deps.homeDir), 'rules-state.json');
}

export function readState(file: string, fs: RulesFs): RulesState {
  try {
    const raw = fs.read(file);
    const parsed = raw ? (JSON.parse(raw) as RulesState) : null;
    return parsed && parsed.v === 1 && parsed.applied && typeof parsed.applied === 'object' ? parsed : { v: 1, applied: {} };
  } catch {
    return { v: 1, applied: {} };
  }
}

export interface ApplyResult {
  files: RuleFileReport[];
  written: Array<{ path: string; mode: 'block' | 'file' }>;
}

/** Write one plan under `root` (repo root, home, or '/' for managed absolute paths); remove what `previous` held and the plan no longer does. */
export function applyRulePlan(plan: readonly PlannedRuleFile[], previous: ReadonlyArray<{ path: string; mode: 'block' | 'file' }>, root: string, fs: RulesFs, opts: { dryRun?: boolean; force?: boolean } = {}): ApplyResult {
  const files: RuleFileReport[] = [];
  const written: ApplyResult['written'] = [];
  const abs = (p: string) => (path.isAbsolute(p) || /^[A-Za-z]:\\/.test(p) ? p : path.join(root, p));
  // And L8: a path from the plan or the state file is written only under `root`, or at one of the
  // machine-wide paths Govern Agents itself names (managed scope). A path that escapes (`../`) is skipped, never followed.
  const managed = new Set<string>(Object.values(MANAGED_CLAUDE_MD));
  const outsideRoot = (p: string): boolean => {
    if (path.isAbsolute(p) || /^[A-Za-z]:\\/.test(p)) return !managed.has(p);
    const rel = path.relative(root, path.join(root, p));
    return rel === '' || rel.startsWith('..') || path.isAbsolute(rel);
  };
  const linkedOnTheWay = (target: string): string | null => {
    let at = target;
    while (at.length > root.length && at !== path.dirname(at)) {
      if (fs.isSymlink(at)) return at;
      at = path.dirname(at);
    }
    return null;
  };
  for (const f of plan) {
    if (outsideRoot(f.path)) { files.push({ path: f.path.slice(0, 300), state: 'skipped', reason: 'the path is outside the folder rules are written to' }); continue; }
    const target = abs(f.path);
    const linked = linkedOnTheWay(target);
    if (linked) { files.push({ path: f.path, state: 'skipped', reason: `${linked} is a symbolic link` }); continue; }
    const existing = fs.read(target);
    let next: string | null;
    if (f.mode === 'block') next = mergeManagedBlock(existing, f.content);
    else {
      if (existing !== null && !isManagedRuleFile(existing) && !opts.force) { files.push({ path: f.path, state: 'skipped', reason: 'a file Govern Agents did not write is there (use --force to replace it)' }); continue; }
      next = f.content;
    }
    written.push({ path: f.path, mode: f.mode });
    if (existing === next) { files.push({ path: f.path, state: 'unchanged' }); continue; }
    if (!opts.dryRun) {
      try { fs.write(target, next ?? ''); } catch (err) { files.push({ path: f.path, state: 'skipped', reason: `cannot write it: ${(err as Error).message}`.slice(0, 300) }); written.pop(); continue; }
    }
    files.push({ path: f.path, state: existing === null ? 'created' : 'updated' });
  }
  const planned = new Set(plan.map((f) => f.path));
  for (const old of previous) {
    if (planned.has(old.path)) continue;
    if (typeof old.path !== 'string' || outsideRoot(old.path)) continue;
    const target = abs(old.path);
    if (linkedOnTheWay(target)) continue;
    const existing = fs.read(target);
    if (existing === null) continue;
    if (old.mode === 'block') {
      const next = mergeManagedBlock(existing, null);
      if (next === existing) continue;
      if (!opts.dryRun) {
        try { if (next === null) fs.remove(target); else fs.write(target, next); } catch { continue; }
      }
      files.push({ path: old.path, state: 'removed' });
    } else if (isManagedRuleFile(existing)) {
      if (!opts.dryRun) {
        try { fs.remove(target); } catch { continue; }
      }
      files.push({ path: old.path, state: 'removed' });
    }
  }
  return { files, written };
}

export type RulesStatus = 'applied' | 'partial' | 'failed';

/** The status a report carries: failed when every file was skipped, partial when some were. */
export function rulesStatusOf(files: readonly RuleFileReport[]): RulesStatus {
  if (!files.some((f) => f.state === 'skipped')) return 'applied';
  return files.length && files.every((f) => f.state === 'skipped') ? 'failed' : 'partial';
}

export interface RulesTarget {
  scope: AgentRuleScope;
  /** The repository root (repo), the home directory (user) or the file-system root (managed). */
  root: string;
  /** `owner/name` (repo scope); null when unknown. */
  repo: string | null;
}

export const stateKey = (agentId: string, t: Pick<RulesTarget, 'scope' | 'root'>): string => `${agentId}|${t.scope}|${t.root}`;

export interface SignerSyncResult {
  agentId: string;
  runtimes: AgentRuleRuntime[];
  digest: string | null;
  /** The control plane said the device already holds this digest for every target (`If-None-Match`, 304). */
  current: boolean;
  targets: Array<{ target: RulesTarget; status: RulesStatus; files: RuleFileReport[] }>;
  error?: string;
}

/**
 * One enrolled agent: fetch its bundle once and apply it to each target, then report each target's result
 * (`POST /agent/rules-applied`, which records it as applied for the agent). `ifCurrent` sends `If-None-Match` with
 * the digest every target already holds, so an unchanged bundle costs one 304 and writes nothing. Never throws.
 */
export async function syncSigner(deps: RulesDeps, signer: Signer, targets: readonly RulesTarget[], state: RulesState, opts: { platform: 'darwin' | 'linux' | 'win32'; dryRun?: boolean; force?: boolean; ifCurrent?: boolean; report?: boolean } = { platform: 'linux' }): Promise<SignerSyncResult> {
  const out: SignerSyncResult = { agentId: signer.config.agentId, runtimes: signer.runtimes, digest: null, current: false, targets: [] };
  try {
    const records = targets.map((t) => state.applied[stateKey(signer.config.agentId, t)]);
    const held = records.map((r) => r?.digest ?? null);
    // The skills Govern Agents does not manage, per target (none at managed scope).
    const found = targets.map((t, i) => foundSkillsAt(deps, t, signer, records[i]?.tools ?? []));
    const foundHashes = found.map((f) => (f ? foundSkillsHash(f) : undefined));
    // Ask "not changed?" only when every target holds the same digest, wrote every file, had its report taken and
    // has the same found skills as it last reported.
    const settled = records.every((r, i) => r !== undefined && r.status === 'applied' && r.reported === true && r.foundHash === foundHashes[i]);
    const same = held.length > 0 && settled && held.every((d) => d !== null && d === held[0]);
    const got = await signedCall(deps, signer.config, 'GET', 'rules-bundle', null, opts.ifCurrent && same ? { 'if-none-match': `"${held[0]}"` } : {});
    if (got.status === 304) return { ...out, digest: held[0] ?? null, current: true };
    if (got.status !== 200) throw new Error(`the control plane answered HTTP ${got.status}`);
    const bundle = JSON.parse(got.text) as AgentRulesBundle;
    if (!bundle || bundle.v !== 1 || !Array.isArray(bundle.entries) || typeof bundle.digest !== 'string') throw new Error('the bundle is not in a known format');
    out.digest = bundle.digest;
    const tools = Array.isArray(bundle.tools) ? bundle.tools : [];
    for (const [i, t] of targets.entries()) {
      const key = stateKey(signer.config.agentId, t);
      // The workspace's own tools changed since this target last looked: look in their folders too.
      if (signer.extraTargets && JSON.stringify(records[i]?.tools ?? []) !== JSON.stringify(tools)) {
        found[i] = foundSkillsAt(deps, t, signer, tools);
        foundHashes[i] = found[i] ? foundSkillsHash(found[i]!) : undefined;
      }
      const plan = planRuleFiles(bundle, { scope: t.scope, repo: t.repo, runtimes: signer.runtimes, platform: opts.platform, extraTargets: signer.extraTargets === true });
      const result = applyRulePlan(plan.files, state.applied[key]?.files ?? [], t.root, deps.fs, { dryRun: opts.dryRun, force: opts.force });
      const status = rulesStatusOf(result.files);
      out.targets.push({ target: t, status, files: result.files });
      if (opts.dryRun) continue;
      const record: RulesState['applied'][string] = { digest: bundle.digest, files: result.written, at: new Date().toISOString(), status, reported: false, ...(tools.length ? { tools } : {}) };
      state.applied[key] = record;
      // A sync told not to report has nothing pending to report.
      if (opts.report === false) { record.reported = true; record.foundHash = foundHashes[i]; continue; }
      const reportFiles: RuleFileReport[] = [...result.files, ...plan.skipped.map((x) => ({ path: `(${x.runtime})`, state: 'skipped' as const, reason: x.reason }))].slice(0, 100);
      try {
        const base = { digest: bundle.digest, status, scope: t.scope, files: reportFiles };
        let r = await signedCall(deps, signer.config, 'POST', 'rules-applied', reportBody(base, t, found[i] ?? null));
        // A control plane from before this feature refuses found agent files (`kind`): report the skills alone. One from
        // before the skill inventory refuses the found list: report again without it.
        const skillsOnly = found[i]?.filter((f) => f.kind !== 'agent');
        if (r.status === 400 && skillsOnly && skillsOnly.length !== found[i]!.length) r = await signedCall(deps, signer.config, 'POST', 'rules-applied', reportBody(base, t, skillsOnly));
        if (r.status === 400 && found[i]) r = await signedCall(deps, signer.config, 'POST', 'rules-applied', JSON.stringify(base));
        if (r.status >= 200 && r.status < 300) { record.reported = true; record.foundHash = foundHashes[i]; }
        else deps.warn(`governagents rules: applied, but the control plane answered the report with HTTP ${r.status}; the next sync applies and reports again.`);
      } catch (err) {
        deps.warn(`governagents rules: applied, but the report did not reach the control plane (${(err as Error).message}); the next sync applies and reports again.`);
      }
    }
  } catch (err) {
    out.error = (err as Error).message;
  }
  return out;
}

/** The control plane's bound on a report (`MAX_RULES_REPORT_BYTES`, 32 KB), with room to spare. */
const REPORT_MAX_BYTES = 30_000;

/** The report's body: what was applied, and (repo and user scope) the skills found, cut to fit the size bound. */
export function reportBody(base: { digest: string; status: RulesStatus; scope: AgentRuleScope; files: RuleFileReport[] }, t: RulesTarget, found: FoundSkill[] | null): string {
  if (!found) return JSON.stringify(base);
  let list = found;
  let body = JSON.stringify({ ...base, repo: t.scope === 'repo' ? t.repo : null, foundSkills: list });
  while (list.length && Buffer.byteLength(body, 'utf8') > REPORT_MAX_BYTES) {
    list = list.slice(0, Math.floor(list.length / 2));
    body = JSON.stringify({ ...base, repo: t.scope === 'repo' ? t.repo : null, foundSkills: list });
  }
  return body;
}

/**
 * The found skills for one target, and (the signer that writes for tools without a hook) the found agent definition
 * files; null at managed scope or on a file system that cannot list folders. Never throws.
 */
function foundSkillsAt(deps: Pick<RulesDeps, 'fs' | 'warn'>, t: RulesTarget, signer: Pick<Signer, 'runtimes' | 'extraTargets'>, tools: readonly CustomAgentTool[]): FoundSkill[] | null {
  if (t.scope === 'managed' || !deps.fs.list) return null;
  const list = deps.fs.list.bind(deps.fs);
  const fs = { read: (f: string) => deps.fs.read(f), list };
  try {
    const skills = findUnmanagedSkills(fs, t.root, t.scope, signer.runtimes);
    const agents = signer.extraTargets ? findUnmanagedAgents(fs, t.root, t.scope, agentDefinitionTargets(tools)) : [];
    return [...skills, ...agents];
  } catch (err) {
    deps.warn(`governagents rules: could not look for skills and agent files in ${t.root} (${(err as Error).message}); the report says nothing about them.`);
    return null;
  }
}

/** Save the state file; a failure is a warning (the next sync rewrites what it must). */
export function saveState(file: string, state: RulesState, deps: Pick<RulesDeps, 'fs' | 'warn'>): void {
  try {
    // The state names this account's repositories and files: readable by the account only.
    deps.fs.write(file, `${JSON.stringify(state, null, 2)}\n`, 0o600);
  } catch (err) {
    deps.warn(`governagents rules: could not save ${file} (${(err as Error).message}).`);
  }
}
