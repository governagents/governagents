/**
 * `governagents init` on a managed machine.
 *
 * The managed installer (5.7.2, `governagents install --managed --fleet-token …`, run by MDM as root)
 * enrolled this machine's agents through `POST /fleet/enroll` and wrote `/etc/governagents/config.json`
 * (root-owned) in 1.4's managed format, with one entry per OS account and, at the top level, the
 * `machineId` that `POST /fleet/enroll` answered:
 *
 *   {
 *     "version": 1, "url": "https://app.example.com", "pinnedHost": "app.example.com", "tenant": "acme",
 *     "machineId": "<agent_machines.id>",
 *     "agents": { "<os user>": { "agentId": "<id>", "keyPath": "/…/agent.pem", "keyId": "<id>", "runtimeAgents": { … } } }
 *   }
 *
 * The hook ignores `machineId`; init needs it for the claim. The account's key file is readable by
 * that account and not writable by it (5.7.2), so init, run as the developer, can sign the claim with
 * it (`signFleetClaim`) and nothing it writes can change the managed install.
 *
 * This module reads that file for the account init runs as (with the hook's own checks: a regular,
 * root-owned file not writable by group or others, `loadHookConfig`), and words the summary. The summary
 * names the tier each of the account's runtimes reached (`../managed/tier-summary.ts`): the 0.8
 * matrix's row, only where it `matches` and was observed on this OS, and "expected, unconfirmed"
 * otherwise. init runs as the developer, so it reads the runtimes' versions, which the installer (root)
 * does not.
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import { configLocations, loadHookConfig, realConfigFs, type ConfigFs, type ConfigLocations, type ConfigResult, type OsAccount } from '../hook/config';
import { capabilityOs, copilotFloorWritten, tierSummary, tierSummaryLines, type TierSummary, type TierSummaryRuntime } from '../managed/tier-summary';
import { VSCODE_COVERAGE_STATE_PATH } from '../managed/vscode';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** What init needs from the managed file, for the OS account it runs as. */
export interface ManagedMachineConfig {
  path: string;
  /** The control plane's origin. */
  origin: string;
  pinnedHost: string;
  tenant: string;
  /** `agent_machines.id`, as `POST /fleet/enroll` answered it. */
  machineId: string;
  /** This account's agent: the one that signs the claim. */
  agentId: string;
  keyPath: string;
}

export type ManagedConfigResult = { ok: true; config: ManagedMachineConfig } | { ok: false; reason: string };

/** The `machineId` of a managed file's text, or null when it has none (or not a uuid). */
export function managedMachineId(text: string): string | null {
  try {
    const raw = JSON.parse(text) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const id = (raw as Record<string, unknown>).machineId;
    return typeof id === 'string' && UUID_RE.test(id) ? id.toLowerCase() : null;
  } catch {
    return null;
  }
}

/**
 * Read `/etc/governagents/config.json` for `account`, with the hook's checks (`loadHookConfig`: owner,
 * mode, format, the account's entry). Total: a reason, never a throw.
 */
export function readManagedMachineConfig(account: OsAccount, locations: ConfigLocations = configLocations(account), fs: ConfigFs = realConfigFs): ManagedConfigResult {
  const loaded = loadHookConfig(account, locations, fs);
  if (!loaded.ok) return { ok: false, reason: loaded.reason.replace(/^(?:governagents|swayantra) hook: /, '') };
  if (loaded.config.source !== 'managed') return { ok: false, reason: `${locations.managedPath} is not there` };
  let text: string;
  try {
    text = fs.readFile(locations.managedPath);
  } catch {
    return { ok: false, reason: `cannot read ${locations.managedPath}` };
  }
  const machineId = managedMachineId(text);
  if (!machineId) return { ok: false, reason: `${locations.managedPath} names no machineId (the managed installer writes the id POST /fleet/enroll answered)` };
  const c = loaded.config;
  return { ok: true, config: { path: locations.managedPath, origin: c.origin, pinnedHost: c.pinnedHost, tenant: c.tenant, machineId, agentId: c.agentId, keyPath: c.keyPath } };
}

/**
 * The Windows managed file for this account, as the Windows hook loads it (`loadHookConfigWindows`: trusted
 * only when it and its folder pass the `isAdminOnly`, the `agents` entry looked up by the account's SID). Total.
 */
export function readManagedMachineConfigWindows(load: () => ConfigResult, managedPath: string, readFile: (file: string) => string): ManagedConfigResult {
  const loaded = load();
  if (!loaded.ok) return { ok: false, reason: loaded.reason.replace(/^(?:governagents|swayantra) hook: /, '') };
  if (loaded.config.source !== 'managed') return { ok: false, reason: `${managedPath} is not trusted (only an administrator-only file in a protected folder is), so the hook reads the user configuration` };
  let text: string;
  try { text = readFile(managedPath); } catch { return { ok: false, reason: `cannot read ${managedPath}` }; }
  const machineId = managedMachineId(text.replace(/^\uFEFF/, ''));
  if (!machineId) return { ok: false, reason: `${managedPath} names no machineId (the managed installer writes the id POST /fleet/enroll answered)` };
  const c = loaded.config;
  return { ok: true, config: { path: managedPath, origin: c.origin, pinnedHost: c.pinnedHost, tenant: c.tenant, machineId, agentId: c.agentId, keyPath: c.keyPath } };
}

// ---------------------------------------------------------------------------
// The summary
// ---------------------------------------------------------------------------

/** One claimed agent, as the summary words it. */
export interface ManagedAgentSummary {
  id: string;
  slug: string;
  runtime: string;
  /** `seen` (with the time), `not-yet-seen`, or `no-session-hook`. */
  heartbeat: { state: 'seen'; at: string } | { state: 'not-yet-seen' } | { state: 'no-session-hook' };
}

export interface ManagedClaimSummary {
  ok: boolean;
  mode: 'managed';
  tenant: { slug: string; name: string | null };
  user: { email: string };
  machine: { id: string; hostname: string | null };
  /** The OS account the claim was for (the server read it from the signing agent). */
  machineUser: string;
  agents: ManagedAgentSummary[];
  /** How many agents this run bound (0: they were already yours). */
  bound: number;
  factor: 'enrolled' | 'enrolled-now' | 'skipped';
  factorUrl: string;
  consoleUrl: string;
  configPath: string;
  notes: string[];
  /** The tier each of the account's runtimes reached on this machine (absent: none to name). */
  tiers?: TierSummary;
  /** Init wrote Codex's user hooks for this account (Windows, no machine-wide Codex location). */
  codexUserHooks?: boolean;
}

/** The managed install's tier sentence when no runtime of this account has a line. */
export const MANAGED_TIER_PENDING =
  'This is a managed install from your device management. The tier each coding agent reached is the guarantee matrix\'s, "expected, unconfirmed" where it has not been measured. A developer with local admin rights can remove a managed install.';

/**
 * The tier summary for this account's runtimes, with the versions `detect` read as the developer. Copilot CLI's
 * native floor counts only when the Copilot managed-settings file holds it (`readText` reads machine-wide files). VS Code gets the plugin route's line, and the Agent Host's when the installer kept the Copilot coverage opt-in
 * (`/etc/governagents/vscode-coverage.json`).
 */
/** Whether the managed installer kept the workspace's Copilot coverage opt-in on this machine. */
function keptCopilotCoverage(readText: (path: string) => string | null): boolean {
  try { const t = readText(VSCODE_COVERAGE_STATE_PATH); return t !== null && (JSON.parse(t) as { copilotCoverage?: unknown }).copilotCoverage === true; } catch { return false; }
}

export async function managedTierSummary(runtimes: readonly string[], detect: (runtime: string) => Promise<{ installed: boolean; version: string | null } | null>, platform: string, readText: (path: string) => string | null, opts: { codexUserInstall?: boolean } = {}): Promise<TierSummary> {
  const os = capabilityOs(platform);
  const list: TierSummaryRuntime[] = [];
  for (const runtime of [...new Set(runtimes)]) {
    const d = await detect(runtime).catch(() => null);
    // On Windows no Copilot managed-settings file, and Codex with no machine-wide location is a user install (16).
    list.push({ runtime, version: d?.installed ? d.version : null, ...(runtime === 'copilot-cli' ? { floorWritten: copilotFloorWritten(readText, os) } : {}), ...(runtime === 'copilot-vscode' ? { vscodeRoutes: keptCopilotCoverage(readText) && os !== 'windows' ? ['plugin', 'agent-host'] as const : ['plugin'] as const } : {}), ...(runtime === 'codex' && opts.codexUserInstall ? { windowsUserInstall: true } : {}) });
  }
  return tierSummary({ platform, runtimes: list });
}

export function managedSummaryLines(s: ManagedClaimSummary): string[] {
  const workspace = s.tenant.name ? `${s.tenant.name} (${s.tenant.slug})` : s.tenant.slug;
  const where = s.machine.hostname ?? 'this machine';
  const lines: string[] = [];
  lines.push(s.ok
    ? `Govern Agents is set up for ${s.user.email} in ${workspace}: you own the managed agents of the OS account ${s.machineUser} on ${where}${s.bound === 0 ? ' (they were already yours)' : ''}.`
    : `Govern Agents setup for ${workspace} did not finish; see the lines above.`);
  for (const a of s.agents) {
    lines.push(`- ${a.runtime}: agent ${a.slug}`);
    if (a.heartbeat.state === 'seen') lines.push(`    live: the hook reported in at ${a.heartbeat.at}`);
    else if (a.heartbeat.state === 'not-yet-seen') lines.push(`    not yet seen: no SessionStart heartbeat since the claim. Open a new session; \`governagents doctor\` reports it until then.`);
    else lines.push(`    not verified here: this runtime's hooks have no session-start event to report in with. Run one command in a new session; \`governagents doctor\` confirms it.`);
  }
  lines.push('These agents can now raise approvals, with you as their owner.');
  lines.push('');
  if (s.tiers?.lines.length) lines.push('This is a managed install from your device management.', ...tierSummaryLines(s.tiers));
  else lines.push(MANAGED_TIER_PENDING);
  lines.push(s.codexUserHooks
    ? `Nothing else was written to your account (the user hooks of ChatGPT (Codex) are, above): the configuration is ${s.configPath}, which your device management owns.`
    : `Nothing was written to your account: the configuration is ${s.configPath}, which your device management owns.`);
  if (s.factor === 'skipped') lines.push(`No second factor is enrolled, so self-approval stays unavailable: you cannot approve your own agents' requests until you enroll one at ${s.factorUrl}.`);
  for (const n of s.notes) lines.push(n);
  lines.push(`Console: ${s.consoleUrl}`);
  return lines;
}
