/**
 * Claude Code's optional managed sandbox.
 *
 * `governagents install --managed --sandbox --egress-host <host>` adds the `sandbox` block from `@governagents/connectors`
 * (`claudeCodeManagedSandbox`) to the managed drop-in `managed-settings.d/50-governagents.json`, as a whole key the writer
 * owns (`ManagedOwnedKey`): Bash commands run in Claude Code's sandbox with `failIfUnavailable`, no unsandboxed retry,
 * the managed-only network allowlist, the one allowlisted host (the tenant's Govern Agents egress host) and the Booleans
 * that would reopen a way out set to false. `--no-sandbox` takes the block out; with neither flag a later run keeps what
 * an earlier one wrote, as the installer keeps its other options.
 *
 * `verify` reads what Claude Code applies from the sources a machine installer can read (doctor's `claudeManagedPolicy`:
 * the MDM profile on macOS, `managed-settings.json` with the drop-ins). Where the drop-in is in force it fails when:
 *
 *   - an applied source sets a sandbox Boolean against ours (a later drop-in turning `enabled` off, for example);
 *   - the network allowlist is more than the egress host. While `allowManagedDomainsOnly` is on, Claude Code unions
 *     `sandbox.network.allowedDomains` and managed `WebFetch(domain:…)` allow rules across every admin source, so an
 *     entry in any of them widens it;
 *   - an admin source sets `sandbox.network.httpProxyPort` or `socksProxyPort`: Claude Code then stops applying its
 *     allowlist to traffic sent to that proxy.
 *
 * The plan notes say what the mode costs (tools that cannot send through egress lose network), the tier it is
 * expected to reach and that it is unconfirmed, what it does not cover (`CLAUDE_CODE_SANDBOX_GAPS`), the managed
 * `excludedCommands`, Unix sockets and Mach services an admin added, and, on Linux, a missing bubblewrap or socat
 * (Claude Code then refuses to start, which is what `failIfUnavailable` asks for). Codex and Copilot get no sandbox
 * from this step and no claim of one.
 */
import {
  CLAUDE_CODE_SANDBOX_COST,
  CLAUDE_CODE_SANDBOX_GAPS,
  CLAUDE_CODE_SANDBOX_LOCKS,
  CLAUDE_CODE_SANDBOX_TIER,
  claudeCodeManagedSandbox,
  type HookInstallModeSpec,
} from '@governagents/connectors';
import type { ClaudeManagedPolicy, ClaudeManagedSource } from '../../doctor/hook-files';
import { jsonEqual, type JsonObject } from '../common';
import type { VerifyCheck } from '../types';
import { jsonGet, managedFilePath, managedStore, readSystemFile, sysPath, type ManagedOwnedKey, type ManagedWriterEnv, type OwnedKeyRecord } from './common';

/** The whole key the sandbox block lives under in the drop-in. */
export const CLAUDE_SANDBOX_KEY = 'sandbox';

/** This run's wish for the sandbox key: set it (`--sandbox`), take ours out (`--no-sandbox`), or nothing (keep). */
export function claudeSandboxOwnedKeys(env: Pick<ManagedWriterEnv, 'options'>): ManagedOwnedKey[] {
  const s = env.options?.claudeSandbox;
  if (!s) return [];
  if (s.state === 'off') return [{ key: CLAUDE_SANDBOX_KEY, remove: true }];
  return [{ key: CLAUDE_SANDBOX_KEY, value: claudeCodeManagedSandbox(s.allowedDomain) as JsonObject[string] }];
}

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The allowlist entry a sandbox block holds (the first `network.allowedDomains` entry), or null. */
export function sandboxEntryOf(block: unknown): string | null {
  if (!isObject(block) || !isObject(block.network) || !Array.isArray(block.network.allowedDomains)) return null;
  const first = block.network.allowedDomains[0];
  return typeof first === 'string' ? first : null;
}

/** The sandbox record the index keeps for the drop-in, when the drop-in still holds it. */
function recordedSandbox(env: ManagedWriterEnv, dropin: string): OwnedKeyRecord | null {
  const rec = managedStore(env, 'claude-code').load().entries[dropin]?.owned.ownedKeys?.find((r) => r.key === CLAUDE_SANDBOX_KEY) ?? null;
  if (!rec) return null;
  let doc: JsonObject | null = null;
  try { const cur = readSystemFile(env, dropin); doc = cur.text === null ? null : (JSON.parse(cur.text) as JsonObject); } catch { doc = null; }
  return doc && jsonEqual(jsonGet(doc, CLAUDE_SANDBOX_KEY), rec.value) ? rec : null;
}

export type ClaudeSandboxState =
  | { state: 'on'; entry: string; kept: boolean }
  | { state: 'removed' }
  | { state: 'none' };

/** What this run leaves: the sandbox on (asked for, or kept from an earlier run), taken out, or never ours. */
export function claudeSandboxState(env: ManagedWriterEnv, spec: HookInstallModeSpec): ClaudeSandboxState {
  const s = env.options?.claudeSandbox;
  if (s?.state === 'on') return { state: 'on', entry: s.allowedDomain, kept: false };
  const rec = recordedSandbox(env, managedFilePath(env, spec.file));
  if (s?.state === 'off') return rec ? { state: 'removed' } : { state: 'none' };
  const entry = rec ? sandboxEntryOf(rec.value) : null;
  return entry ? { state: 'on', entry, kept: true } : { state: 'none' };
}

/** The sandbox entry the drop-in holds as ours on disk (for `verify`), or null. */
export function installedSandboxEntry(env: ManagedWriterEnv, spec: HookInstallModeSpec): string | null {
  const rec = recordedSandbox(env, managedFilePath(env, spec.file));
  return rec ? sandboxEntryOf(rec.value) : null;
}

/** Where Claude Code finds bubblewrap and socat on Linux when the managed settings name no path (`sandbox.bwrapPath`, `sandbox.socatPath`). */
const LINUX_BIN_DIRS = ['/usr/bin', '/bin', '/usr/local/bin', '/usr/sbin', '/sbin'];

/** The Linux dependencies the sandbox needs that this machine lacks (code.claude.com/docs/en/sandboxing, "Set up Linux and WSL2"). */
export function missingSandboxDependencies(env: ManagedWriterEnv, sources: readonly ClaudeManagedSource[] = []): string[] {
  if (env.platform.os !== 'linux') return [];
  const pathFor = (key: 'bwrapPath' | 'socatPath'): string | null => {
    for (const s of sources) { const v = s.doc ? jsonGet(s.doc, `sandbox.${key}`) : undefined; if (typeof v === 'string' && v) return v; }
    return null;
  };
  const exists = (p: string) => { try { env.fs.lstat(sysPath(env, p)); return true; } catch { return false; } };
  const out: string[] = [];
  for (const [name, key] of [['bwrap', 'bwrapPath'], ['socat', 'socatPath']] as const) {
    const named = pathFor(key);
    if (named ? !exists(named) : !LINUX_BIN_DIRS.some((d) => exists(`${d}/${name}`))) out.push(named ? `${name} (sandbox.${key} names ${named}, which does not exist)` : name);
  }
  return out;
}

/** The plan notes for the sandbox: the mode, its cost, its tier (unconfirmed), what it leaves out. */
export function claudeSandboxNotes(env: ManagedWriterEnv, state: ClaudeSandboxState, sources: readonly ClaudeManagedSource[] = []): string[] {
  if (state.state === 'none') return ['managed sandbox: off (pass --sandbox --egress-host <your tenant egress host> to turn it on); network from Claude Code\'s shell commands is governed by the managed hooks only'];
  if (state.state === 'removed') return ['managed sandbox: taken out (--no-sandbox): the sandbox block this installer wrote is removed, so Claude Code\'s shell commands run unsandboxed again, under the managed hooks'];
  const notes = [
    `managed sandbox: on${state.kept ? ' (kept from an earlier run)' : ''}. Claude Code runs Bash commands in its sandbox with failIfUnavailable (it refuses to start where the sandbox cannot run), no unsandboxed retry, and network only to ${state.entry}, the Govern Agents egress host`,
    CLAUDE_CODE_SANDBOX_COST,
    CLAUDE_CODE_SANDBOX_TIER,
    ...CLAUDE_CODE_SANDBOX_GAPS,
    'No equivalent of the managed sandbox is claimed for ChatGPT (Codex) or Copilot.',
  ];
  const listed = (key: string) => [...new Set(sources.flatMap((s) => { const v = s.doc ? jsonGet(s.doc, key) : undefined; return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []; }))];
  const excluded = listed('sandbox.excludedCommands');
  if (excluded.length) notes.push(`the managed settings exclude ${excluded.join(', ')} from the sandbox: those commands run unsandboxed, with full network, under the managed hooks`);
  const sockets = listed('sandbox.network.allowUnixSockets');
  if (sockets.length) notes.push(`the managed settings let sandboxed commands reach the Unix sockets ${sockets.join(', ')} (macOS): a socket such as Docker's is a way out the allowlist does not see`);
  const mach = listed('sandbox.network.allowMachLookup');
  if (mach.length) notes.push(`the managed settings let sandboxed commands look up the Mach services ${mach.join(', ')} (macOS)`);
  const missing = missingSandboxDependencies(env, sources);
  if (missing.length) notes.push(`this Linux machine lacks ${missing.join(' and ')}: Claude Code will refuse to start here (failIfUnavailable) until they are installed (code.claude.com/docs/en/sandboxing, "Set up Linux and WSL2")`);
  return notes;
}

/** The sources Claude Code applies under its rule: every one with a policy key under "merge", the first otherwise. */
export function appliedSources(policy: ClaudeManagedPolicy): ClaudeManagedSource[] {
  const withPolicy = policy.sources.filter((x) => x.policy && x.doc);
  return policy.behavior === 'merge' ? withPolicy : withPolicy.slice(0, 1);
}

const WEBFETCH_DOMAIN = /^WebFetch\(domain:(.+)\)$/;

/** Every host the sandbox would allow: `allowedDomains` and managed `WebFetch(domain:…)` allow rules, across every admin source (the lock unions them). */
export function sandboxAllowlist(sources: readonly ClaudeManagedSource[]): Array<{ entry: string; source: string }> {
  const out: Array<{ entry: string; source: string }> = [];
  for (const s of sources) {
    if (!s.doc) continue;
    const domains = jsonGet(s.doc, 'sandbox.network.allowedDomains');
    if (Array.isArray(domains)) for (const d of domains) if (typeof d === 'string') out.push({ entry: d, source: s.path });
    const allow = jsonGet(s.doc, 'permissions.allow');
    if (Array.isArray(allow)) for (const r of allow) { const m = typeof r === 'string' ? WEBFETCH_DOMAIN.exec(r.trim()) : null; if (m) out.push({ entry: m[1]!.trim(), source: s.path }); }
  }
  return out;
}

/** The `verify` checks for one account's applied managed policy, where the drop-in holds our sandbox block for `entry`. */
export function claudeSandboxChecks(policy: ClaudeManagedPolicy, entry: string, account: string | null, dropin: string): VerifyCheck[] {
  const tag = account ? `:${account}` : '';
  const who = account ? ` for ${account}` : '';
  const applied = appliedSources(policy);
  const checks: VerifyCheck[] = [];
  for (const lock of CLAUDE_CODE_SANDBOX_LOCKS) {
    const set = applied.map((s) => ({ s, v: jsonGet(s.doc!, lock.key) })).filter((x) => x.v !== undefined);
    const against = set.find((x) => x.v !== lock.value);
    const ok = set.length > 0 && !against;
    checks.push({
      id: `sandbox:${lock.key}${tag}`,
      ok,
      detail: ok ? `${lock.key} is ${String(lock.value)}${who} (${lock.why})` : `${against ? `${against.s.path} sets ${lock.key} to ${JSON.stringify(against.v)}${who}` : `the managed settings Claude Code applies${who} do not set ${lock.key}`}; the managed sandbox needs ${String(lock.value)} there (${lock.why})`,
      path: dropin,
    });
  }
  const wide = sandboxAllowlist(policy.sources).filter((x) => x.entry !== entry);
  checks.push({
    id: `sandbox:allowlist${tag}`,
    ok: wide.length === 0,
    detail: wide.length === 0 ? `sandboxed commands${who} reach only ${entry}` : `sandboxed commands${who} can also reach ${wide.map((x) => `${x.entry} (${x.source})`).join(', ')}: while allowManagedDomainsOnly is on, Claude Code joins every admin source's allowedDomains and WebFetch(domain:...) allow rules`,
    path: dropin,
  });
  const ports = policy.sources.flatMap((s) => (s.doc ? (['httpProxyPort', 'socksProxyPort'] as const).filter((k) => jsonGet(s.doc!, `sandbox.network.${k}`) !== undefined).map((k) => `${s.path} sets sandbox.network.${k}`) : []));
  checks.push({
    id: `sandbox:proxy-ports${tag}`,
    ok: ports.length === 0,
    detail: ports.length === 0 ? `no managed proxy port${who}: Claude Code's own proxy applies the allowlist` : `${ports.join('; ')}${who}: Claude Code stops applying its allowlist to traffic sent to that proxy`,
    path: dropin,
  });
  return checks;
}
