/**
 * It runs when the runtime table (`detectScanRuntime`) finds VS Code, and reports:
 *
 *   - the VS Code version, with "local workspaces only: Dev Containers, SSH, WSL and Tunnel hosts are not covered",
 *     always;
 *   - without a managed install (no `/etc/governagents/config.json`, 1.4): a user or repo install is T5, and the managed
 *     routes are not checked;
 *   - the plugin route, on a managed machine: the marketplace present and verified (the `verify`: root-owned, the
 *     plugin's files), and the device policies in force. `fail` when the plugin is not
 *     force-enabled (or hooks or plugins are not kept on, or our marketplace is not added), or when
 *     `ChatAllowManagedHooksOnly` is on without our plugin force-enabled, because our hook is then off. A strict-
 *     marketplace policy is checked only under the name `enterprisePolicies` records for it; none is recorded today;
 *   - the Agent Host route, when the workspace opted into Copilot coverage (the options the installer kept): the Copilot
 *     managed-settings file present, root-owned, a regular file and not group- or world-writable; VS Code at the routing's minimum version, or "routing does not apply on this version";
 *   - the escape hatch `vscode.temporaryDefaultToLocalHarness` and its device-policy form, wherever this machine can
 *     read it, and that a value delivered by server-managed settings cannot be read here;
 *   - double registration: Govern Agents' entries in a user or repo Copilot hook file next to the plugin (`warn`);
 *   - the tier per route in force, only when both hold: (1) runtime evidence, the last heartbeat (`GET /cli/me`,
 *     `lastHeartbeatMeta`) of the agent the hook signs VS Code calls as carries `payloadRuntime: 'copilot-vscode'` and
 *     the route's `installedBy` (`vscode-plugin` or `copilot-policy-d`), and arrived after the policy files were written;
 *     (2) a measured row: the `GUARANTEE_MATRIX` row for the route, this VS Code version and this OS is `matches`
 *     (`../../vscode/tier.ts`, the lookup the installer's summary uses). Otherwise "expected, unconfirmed", and on the
 *     plugin route also "T5 until measured"; without a CLI login "expected, unconfirmed (sign in to check the heartbeat)".
 *
 * Status: `ok` on a user or repo install (T5), or on a managed one with evidence and a measured tier; `warn` for
 * "expected, unconfirmed"; `fail` when the plugin is not in force on a managed machine or our hook is switched off.
 *
 * The limit: a heartbeat shows that a hook labelled as ours ran in a VS Code session; it does not prove which file the
 * hook came from, so the check also requires the policy to be in force. doctor is a diagnostic; the tier rests on the
 * 0.8 measurement. Today neither the plugin nor the `policy.d` entries carry SessionStart (the record
 * does not show the harnesses run it), so there is no heartbeat evidence yet and every tier line says "expected,
 * unconfirmed".
 */
import { hookSwitchesFor, MANAGED_BINARY, type CapabilitiesFile, type CapabilityOs, type GuaranteeMatrixRow, type GuaranteeRow, type VscodeEnterprisePolicies } from '@governagents/connectors';
import { MANAGED_CONFIG_PATH } from '../../hook/config';
import { detectScanRuntime, type RuntimePresence } from '../../scan/runtimes';
import { vscodePluginFiles, vscodePluginSessionStart, vscodePolicyValues } from '../../vscode/plugin';
import {
  VSCODE_EXPECTED_UNCONFIRMED,
  VSCODE_LOCAL_WORKSPACES_ONLY,
  VSCODE_ROUTE_INSTALLED_BY,
  VSCODE_ROUTE_LABELS,
  VSCODE_USER_INSTALL_TIER,
  vscodeMeasuredTier,
  vscodeOsLabel,
  type VscodeRoute,
} from '../../vscode/tier';
import { copilotPolicyDSessionStart } from '../../writers/managed/copilot';
import { rootOwnedChain, type ManagedWriterEnv, type VscodeCoverageOptions } from '../../writers/managed/common';
import { managedVscodeWriter } from '../../writers/managed/vscode';
import { copilotManagedSettings, copilotPolicyD, copilotUserInstall, policyDProtects, repoHookCommands } from '../copilot';
import { agentForRuntime, SIGN_IN_FIX } from '../login';
import { holdsPolicyValue, keptVscodeCoverage, latestChange, policyInForce, policySetTrue, readEscapeHatch, readPolicy, readVscodeDevicePolicies, vscodePolicyRecord, type DevicePolicies } from '../vscode';
import type { DoctorContext } from '../context';
import type { DoctorCheck, DoctorFinding } from '../types';
import * as nodePath from 'node:path';
import { chainTrustProblem, keptVscodeCoverageWindows } from '../windows-managed';

const RUNTIME = 'copilot-vscode';
const MANAGED_FIX = 'run governagents install --managed again, as root (your device management runs it)';
/** The same on Windows, where the installer runs elevated. */
const WINDOWS_MANAGED_FIX = 'ask your device management admin to run the managed installer again (governagents install --managed, elevated): it writes the plugin and the VS Code policies under HKLM';

/** The Windows managed install's places on this machine (from the known folders), or null off Windows. */
function windowsManagedPlaces(ctx: DoctorContext): { programFiles: string; programData: string; binary: string; config: string } | null {
  if (ctx.platform.os !== 'win32' || !ctx.windows) return null;
  try {
    const programFiles = ctx.windows.programFilesDir();
    const programData = ctx.windows.programDataDir();
    return { programFiles, programData, binary: nodePath.win32.join(programFiles, 'GovernAgents', 'governagents.exe'), config: nodePath.win32.join(programData, 'GovernAgents', 'config.json') };
  } catch { return null; }
}

/** The plugin a Windows managed install lays down, checked as the developer (content, and folders only administrators can change). */
async function pluginInstallWindows(ctx: DoctorContext, places: NonNullable<ReturnType<typeof windowsManagedPlaces>>): Promise<PluginState> {
  const probe = vscodePluginFiles({ binaryPath: places.binary, version: ctx.build.version, windows: { programFiles: places.programFiles } });
  const manifest = probe.files.find((f) => f.role === 'manifest')!.path;
  const dir = probe.marketplaceDir;
  let present = false;
  try { const f = ctx.fs.lstat(dir); present = f.isDirectory && !f.isSymlink; } catch { present = false; }
  if (!present) return { present: false, sound: false, files: [], findings: [{ status: 'fail', runtime: RUNTIME, path: dir, message: `the Govern Agents VS Code plugin is not installed at ${dir}: on this managed machine nothing of Govern Agents' runs in VS Code's Local harness`, fix: WINDOWS_MANAGED_FIX }] };
  const build = vscodePluginFiles({ binaryPath: places.binary, version: installedPluginVersion(ctx, manifest) ?? ctx.build.version, windows: { programFiles: places.programFiles } });
  const host = ctx.windowsManaged ? await ctx.windowsManaged().catch(() => null) : null;
  const findings: DoctorFinding[] = [];
  let sound = true;
  for (const f of build.files) {
    let text: string | null = null;
    try { text = ctx.fs.readFile(f.path); } catch { text = null; }
    if (text === null) { sound = false; findings.push({ status: 'fail', runtime: RUNTIME, path: f.path, message: `${f.path} does not exist: VS Code cannot load the Govern Agents plugin`, fix: WINDOWS_MANAGED_FIX }); continue; }
    if (text !== f.text) findings.push({ status: 'warn', runtime: RUNTIME, path: f.path, message: `${f.path} differs from the plugin this installer writes${f.role === 'hooks' ? ': its hooks are not Govern Agents\' as installed' : ''} (this doctor is governagents ${ctx.build.version}; the plugin may come from another build)`, fix: `run doctor with the managed binary (${places.binary} doctor), or ${WINDOWS_MANAGED_FIX}` });
    const trust = host ? chainTrustProblem(host, f.path, places.programFiles) : null;
    if (trust) { sound = false; findings.push({ status: 'fail', runtime: RUNTIME, path: f.path, message: `${trust}: a user could change what VS Code runs`, fix: WINDOWS_MANAGED_FIX }); }
  }
  if (!host) findings.push({ status: 'warn', runtime: RUNTIME, path: dir, message: `who can change ${dir} is not checked here (the Windows platform layer did not load)`, fix: 'run governagents doctor on the Windows machine itself' });
  if (findings.length === 0) findings.push({ status: 'ok', runtime: RUNTIME, path: dir, message: `the Govern Agents VS Code plugin is installed at ${dir}, its files the plugin's own, in folders only administrators can change` });
  return { present: true, findings, sound, files: build.files.map((f) => f.path) };
}

/** What the check reads besides the context; tests pass a fixture matrix and VS Code. */
export interface VscodeHarnessDeps {
  /** The published matrix (default `GUARANTEE_MATRIX`). */
  matrix?: readonly GuaranteeMatrixRow[];
  /** §3's rows (default `GUARANTEE_ROWS`). */
  rows?: readonly GuaranteeRow[];
  /** VS Code on this machine (default: the runtime table, run as this account). */
  detect?: (ctx: DoctorContext) => RuntimePresence;
}

const defaultDetect = (ctx: DoctorContext): RuntimePresence => detectScanRuntime(RUNTIME, { paths: ctx.paths, platform: ctx.platform, exec: ctx.exec });

/** The machine root the context reads system paths under (`''` on a real machine). */
function rootOf(ctx: DoctorContext): string {
  const s = ctx.systemPath('/');
  return s === '/' ? '' : s.replace(/\/+$/, '');
}

const exists = (ctx: DoctorContext, p: string) => { try { ctx.fs.lstat(ctx.systemPath(p)); return true; } catch { return false; } };
const iso = (ms: number) => new Date(ms).toISOString();
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The plugin.json version on this machine (the installer wrote its own build's), or null. */
function installedPluginVersion(ctx: DoctorContext, manifest: string): string | null {
  try {
    const doc = JSON.parse(ctx.fs.readFile(ctx.systemPath(manifest))) as unknown;
    return isObject(doc) && typeof doc.version === 'string' && doc.version ? doc.version : null;
  } catch { return null; }
}

interface PluginState {
  present: boolean;
  findings: DoctorFinding[];
  /** Nothing that breaks the plugin route (missing, a user could change it, VS Code cannot read it). */
  sound: boolean;
  /** The plugin's files (their change time is part of "after the policy files were written"). */
  files: string[];
}

/** The `verify` of the marketplace, run against this machine; the device-policy checks are the policy reader's below. */
async function pluginInstall(ctx: DoctorContext, presence: RuntimePresence, coverage: VscodeCoverageOptions | null): Promise<PluginState> {
  const probe = vscodePluginFiles({ binaryPath: MANAGED_BINARY, version: ctx.build.version });
  const manifest = probe.files.find((f) => f.role === 'manifest')!.path;
  const dir = probe.marketplaceDir;
  let present = false;
  try { const f = ctx.fs.lstat(ctx.systemPath(dir)); present = f.isDirectory && !f.isSymlink; } catch { present = false; }
  if (!present) {
    return {
      present: false,
      sound: false,
      files: [],
      findings: [{ status: 'fail', runtime: RUNTIME, path: dir, message: `the Govern Agents VS Code plugin is not installed at ${dir}: on this managed machine nothing of Govern Agents' runs in VS Code's Local harness`, fix: MANAGED_FIX }],
    };
  }
  const env: ManagedWriterEnv = {
    root: rootOf(ctx),
    platform: ctx.platform,
    binary: MANAGED_BINARY,
    fs: ctx.fs,
    exec: ctx.exec,
    accounts: [],
    options: { vscode: { presence: { installed: true, version: presence.version, found: [], notes: [] }, pluginVersion: installedPluginVersion(ctx, manifest) ?? ctx.build.version, coverage } },
  };
  const v = await managedVscodeWriter(env).verify();
  const files = vscodePluginFiles({ binaryPath: MANAGED_BINARY, version: env.options!.vscode!.pluginVersion }).files.map((f) => f.path);
  const findings: DoctorFinding[] = [];
  let sound = true;
  // The device policies are read below for every OS alike; only the Linux policy file's owner test is taken from verify.
  for (const c of v.checks.filter((x) => !x.ok && (!x.id.startsWith('policy') || x.id === 'policy-owner'))) {
    let status: 'warn' | 'fail' = 'fail';
    if (c.id === 'stray') status = 'warn';
    else if (c.id.startsWith('file:') && c.path) {
      // A file that is root's and readable but differs from this build's is another build's plugin, not a broken one.
      const o = rootOwnedChain(env, c.path);
      let mode = 0;
      try { mode = ctx.fs.lstat(ctx.systemPath(c.path)).mode; } catch { mode = 0; }
      if (!o.missing && o.problems.length === 0 && (mode & 0o004) !== 0) status = 'warn';
    }
    if (status === 'fail') sound = false;
    findings.push({
      status,
      runtime: RUNTIME,
      ...(c.path ? { path: c.path } : {}),
      message: status === 'warn' && c.id.startsWith('file:') ? `${c.detail} (this doctor is governagents ${ctx.build.version}; the plugin may come from another build)` : c.detail,
      fix: status === 'warn' && c.id.startsWith('file:') ? `run doctor with the managed binary (${MANAGED_BINARY} doctor), or ${MANAGED_FIX}` : MANAGED_FIX,
    });
  }
  if (findings.length === 0) findings.push({ status: 'ok', runtime: RUNTIME, path: dir, message: `the Govern Agents VS Code plugin is installed at ${dir}: root-owned, not writable by group or others, and the plugin's own files (the managed binary it runs is checked too)` });
  return { present: true, findings, sound, files };
}

interface PolicyState {
  findings: DoctorFinding[];
  /** The policies that force-enable the plugin with hooks on are all in force. */
  inForce: boolean;
  /** The device-policy files read (their change time is part of "after the policy files were written"). */
  files: string[];
}

function policyText(p: DevicePolicies): string {
  if (p.state !== 'read') return p.reason;
  return p.sources.length ? p.sources.map((s) => s.path).join(' and ') : `none of ${p.files.join(', ')}`;
}

/** The device policies that force-enable the plugin, in force on this machine. */
function pluginPolicies(ctx: DoctorContext, record: { version: string; policies: VscodeEnterprisePolicies }, policies: DevicePolicies, version: string | null, coverage: VscodeCoverageOptions | null): PolicyState {
  const os = ctx.platform.os;
  if (policies.state !== 'read') {
    return { inForce: false, files: [], findings: [{ status: 'warn', runtime: RUNTIME, message: `whether VS Code's device policies force-enable the Govern Agents plugin is not checked: ${policies.reason}`, fix: 'check the VS Code policies your device management deploys (governagents install --managed --print-mdm lists them)' }] };
  }
  // On Windows the values name the Windows marketplace and binary (the installer writes them so).
  const win = windowsManagedPlaces(ctx);
  const want = vscodePolicyValues({ managedHooksOnly: coverage?.managedHooksOnly === true, controlledMcp: coverage?.controlledMcp === true, mcpUrl: coverage?.mcpUrl ?? null, binaryPath: win ? win.binary : MANAGED_BINARY, ...(win ? { marketplaceUri: vscodePluginFiles({ binaryPath: win.binary, version: ctx.build.version, windows: { programFiles: win.programFiles } }).marketplaceUri } : {}) }, version, ctx.capabilities as CapabilitiesFile);
  const byName = new Map(record.policies.policies.map((p) => [p.name, p] as const));
  const findings: DoctorFinding[] = [];
  const problems: string[] = [];
  const held: string[] = [];
  const where = policyText(policies);
  const deliver = os === 'linux' ? MANAGED_FIX : os === 'win32' ? WINDOWS_MANAGED_FIX : 'deploy the com.microsoft.VSCode profile from the console (Agents, Machines, Files for device management) with your device management, again after any change to the workspace\'s options';
  for (const e of policies.errors) problems.push(e);
  if (policies.sources.length === 0 && policies.errors.length === 0) problems.push(`no VS Code device policy is on this machine (${policies.files.join(', ')})`);
  // The four default policies: hooks on, plugins on, our plugin force-enabled, our marketplace added.
  for (const v of policies.sources.length ? want.values.filter((x) => x.from === 'default') : []) {
    const r = readPolicy(policies, byName.get(v.name) ?? { name: v.name, valueType: v.valueType });
    if (policyInForce(r, v.value)) { held.push(v.name); continue; }
    if (r.set.length === 0) { problems.push(`${v.name} is not set in ${where}`); continue; }
    for (const s of r.set) {
      if (!s.decoded.ok) problems.push(`${s.decoded.why} (${s.path})`);
      else if (!holdsPolicyValue(s.decoded.value, v.value)) problems.push(`${v.name} is ${JSON.stringify(s.decoded.value)} in ${s.path}, not ${JSON.stringify(v.value)}`);
    }
  }
  for (const w of want.withheld.filter((x) => x.from === 'default')) problems.push(`${w.name} has no value for this VS Code (${w.reason})`);
  const inForce = problems.length === 0 && held.length > 0;
  const enabledPlugins = want.values.find((x) => x.role === 'enabled-plugins');
  const pluginForced = Boolean(enabledPlugins) && policyInForce(readPolicy(policies, byName.get(enabledPlugins!.name) ?? { name: enabledPlugins!.name, valueType: enabledPlugins!.valueType }), enabledPlugins!.value);
  findings.push(inForce
    ? { status: 'ok', runtime: RUNTIME, path: policies.sources[0]?.path, message: `the device policies that force-enable the Govern Agents plugin with hooks on are in force (${held.join(', ')}; ${where}; names and values from capabilities.json, recorded for VS Code ${want.recordedFor})` }
    : { status: 'fail', runtime: RUNTIME, path: policies.sources[0]?.path ?? policies.files[0], message: `the Govern Agents plugin is not in force in VS Code on this managed machine: ${problems.join('; ')}. A user's settings can then switch its hook off, or VS Code does not load it`, fix: deliver });
  // ChatAllowManagedHooksOnly: never without the opt-in; with it on and our plugin not force-enabled, our hook is off.
  const mho = record.policies.policies.find((p) => p.role === 'managed-hooks-only');
  if (mho) {
    const on = policySetTrue(readPolicy(policies, mho));
    if (on && !pluginForced) findings.push({ status: 'fail', runtime: RUNTIME, message: `${mho.name} is on and the Govern Agents plugin is not force-enabled: VS Code then runs only hooks of force-enabled plugins and enterprise-managed sources, so Govern Agents' hook is off`, fix: deliver });
    else if (on && coverage?.managedHooksOnly !== true) findings.push({ status: 'warn', runtime: RUNTIME, message: `${mho.name} is on (${where}), though the workspace has not opted into managedHooksOnly${coverage ? '' : ' as far as this machine knows'}: every hook file outside force-enabled plugins and enterprise-managed sources stops running in VS Code's Local harness, the customer's own included`, fix: 'if your organisation did not mean to set it, take it out of the VS Code policies it deploys' });
    else if (!on && coverage?.managedHooksOnly === true) findings.push({ status: 'warn', runtime: RUNTIME, message: `the workspace turned managedHooksOnly on, and ${mho.name} is not in force here (${where})`, fix: deliver });
  }
  // A strict-marketplace policy is checked only under a name the record gives it; none is recorded.
  const strict = record.policies.policies.filter((p) => (p.role as string) === 'strict-marketplace');
  if (strict.length === 0 && inForce) findings[0]!.message += `; no strict-marketplace policy is recorded for VS Code ${record.version}, so none is checked`;
  return { findings, inForce, files: policies.sources.map((s) => s.path) };
}

type Evidence = { ok: true; at: string; agent: string } | { ok: false; why: string; signIn: boolean };

/** Runtime evidence for a route: the VS Code heartbeat of the agent the hook signs VS Code calls as, after `since`. */
async function evidenceFor(ctx: DoctorContext, route: Exclude<VscodeRoute, 'user-repo'>, since: number | null, noHeartbeat: string | null): Promise<Evidence> {
  const probe = await ctx.cliMe();
  if (probe.state !== 'ok') return { ok: false, signIn: true, why: probe.state === 'signed-out' ? probe.reason : probe.state === 'refused' ? `GET /cli/me was refused: ${probe.detail}` : `GET /cli/me failed: ${probe.reason}` };
  const found = agentForRuntime(probe, ctx.hookConfig().result, RUNTIME);
  if (!found.agent) return { ok: false, signIn: false, why: found.why };
  const label = VSCODE_ROUTE_INSTALLED_BY[route];
  const at = found.agent.lastHeartbeatAt;
  const meta = found.agent.lastHeartbeatMeta ?? null;
  const tail = noHeartbeat ? ` (${noHeartbeat})` : '';
  if (!at || !meta) return { ok: false, signIn: false, why: `agent ${found.agent.slug} has ${at ? 'a heartbeat without its details (this server returns none)' : 'sent no heartbeat'}${tail}` };
  if (meta.payloadRuntime !== RUNTIME) return { ok: false, signIn: false, why: `the last heartbeat of agent ${found.agent.slug} (${at}) carries payloadRuntime ${meta.payloadRuntime ?? '(none)'}, not ${RUNTIME}, so it is not VS Code evidence${tail}` };
  if (meta.installedBy !== label) return { ok: false, signIn: false, why: `the last VS Code heartbeat of agent ${found.agent.slug} (${at}) came from ${meta.installedBy ? `a hook installed by ${meta.installedBy}` : 'a hook with no --installed-by label'}, not this route's (${label})${tail}` };
  if (since === null) return { ok: false, signIn: false, why: 'when the policy files were written cannot be read, so a heartbeat cannot be placed after them' };
  if (Date.parse(at) < since) return { ok: false, signIn: false, why: `the last VS Code heartbeat of agent ${found.agent.slug} (${at}) is older than the last change to the policy files (${iso(since)})` };
  return { ok: true, at, agent: found.agent.slug };
}

/** The tier line for a route in force. */
async function tierFinding(ctx: DoctorContext, deps: VscodeHarnessDeps, route: Exclude<VscodeRoute, 'user-repo'>, version: string | null, since: number | null, noHeartbeat: string | null): Promise<DoctorFinding> {
  const os = ctx.platform.os as CapabilityOs;
  const label = `VS Code${version ? ` ${version}` : ''}, ${VSCODE_ROUTE_LABELS[route]}`;
  const t5 = route === 'plugin' && os !== 'windows' ? `; ${VSCODE_USER_INSTALL_TIER} until measured` : '';
  const ev = await evidenceFor(ctx, route, since, noHeartbeat);
  if (!ev.ok && ev.signIn) return { status: 'warn', runtime: RUNTIME, message: `${label}: ${VSCODE_EXPECTED_UNCONFIRMED} (sign in to check the heartbeat: ${ev.why})${t5}; ${VSCODE_LOCAL_WORKSPACES_ONLY}`, fix: SIGN_IN_FIX };
  const measured = vscodeMeasuredTier({ route, version, os, ...(deps.matrix ? { matrix: deps.matrix } : {}), ...(deps.rows ? { rows: deps.rows } : {}) });
  if (ev.ok && measured.tier) {
    return { status: 'ok', runtime: RUNTIME, message: `${label}: ${measured.tier} (measured by the guarantee matrix on ${vscodeOsLabel(os)} for VS Code ${measured.measuredOn}; runtime evidence: agent ${ev.agent}'s VS Code heartbeat at ${ev.at}, after the policy files were written); ${VSCODE_LOCAL_WORKSPACES_ONLY}` };
  }
  const why = [ev.ok ? null : `no runtime evidence: ${ev.why}`, measured.tier ? null : measured.reason].filter(Boolean).join('; ');
  return {
    status: 'warn',
    runtime: RUNTIME,
    message: `${label}: ${VSCODE_EXPECTED_UNCONFIRMED} (${why})${t5}; ${VSCODE_LOCAL_WORKSPACES_ONLY}`,
    fix: ev.ok ? 'nothing to do on this machine: the tier is stated once the guarantee matrix measures this route on this VS Code and OS' : `open a new VS Code agent session, then run governagents doctor again${noHeartbeat ? ' (until the hooks carry SessionStart, no heartbeat arrives)' : ''}`,
  };
}

export function vscodeHarnessCheck(deps: VscodeHarnessDeps = {}): DoctorCheck {
  return {
    id: 'vscode-harness',
    title: 'what governs VS Code\'s agent sessions here: the plugin and its device policies, the Agent Host opt-in, the escape hatch, and the tier only with runtime evidence and a measured row',
    network: 'login',
    step: '5.10d',
    async run(ctx) {
      const presence = (deps.detect ?? defaultDetect)(ctx);
      if (!presence.installed) return [];
      const os = ctx.platform.os as CapabilityOs;
      const version = presence.version;
      const out: DoctorFinding[] = [];
      const where = presence.binaries[0]?.path ?? presence.apps[0] ?? presence.configDirs.find((d) => d.exists)?.path ?? 'this machine';
      out.push({ status: 'ok', runtime: RUNTIME, message: `VS Code ${version ?? '(version unknown: no code launcher printed one)'} found (${where}); ${VSCODE_LOCAL_WORKSPACES_ONLY}` });
      const record = vscodePolicyRecord(ctx, version);
      if (!record) {
        out.push({ status: 'warn', runtime: RUNTIME, message: 'capabilities.json records no VS Code enterprise policies, so nothing about VS Code\'s governance can be checked', fix: 'update swayantra (governagents update)' });
        return out;
      }
      const policies = readVscodeDevicePolicies(ctx, record.policies);
      const hatch = readEscapeHatch(ctx, record.policies, policies);
      const userInstall = copilotUserInstall(ctx);
      const switches = hookSwitchesFor('copilot-cli', ctx.capabilities as CapabilitiesFile);
      const repoFiles = switches ? repoHookCommands(ctx, switches) : [];
      const userRepoFiles = [...(userInstall && userInstall.commands > 0 ? [userInstall.path] : []), ...repoFiles.map((f) => f.path)];
      const hatchText = () => {
        const server = 'a value delivered by server-managed settings cannot be read here';
        if (hatch.set.length === 0) return `the escape hatch ${hatch.key}${hatch.policyName ? ` (device policy ${hatch.policyName})` : ''} is not set where this machine can read it (${hatch.looked.join('; ')}); ${server}`;
        return `the escape hatch ${hatch.key} is set: ${hatch.set.map((s) => `${s.where} (${s.path}) = ${JSON.stringify(s.value)}${s.note ? `; ${s.note}` : ''}`).join('; ')}. It keeps VS Code's sessions on the Local harness (no automatic routing to the Copilot Agent Host); ${server}`;
      };

      // No managed install: a user or repo install is T5; the managed routes are not checked. On Windows the machine
      // config is <ProgramData>\GovernAgents\config.json (from the known folder).
      const win = windowsManagedPlaces(ctx);
      const managedConfig = win ? win.config : MANAGED_CONFIG_PATH;
      if (!(win ? (() => { try { ctx.fs.lstat(win.config); return true; } catch { return false; } })() : exists(ctx, MANAGED_CONFIG_PATH))) {
        out.push(userRepoFiles.length
          ? { status: 'ok', runtime: RUNTIME, path: userRepoFiles[0], message: `VS Code, ${VSCODE_ROUTE_LABELS['user-repo']}: ${VSCODE_USER_INSTALL_TIER} (best effort: the Local harness lets a call proceed when the hook cannot start, crashes or times out); Govern Agents' entries VS Code reads: ${userRepoFiles.join(', ')}. No managed install on this machine (${managedConfig}), so the plugin and Agent Host routes are not checked` }
          : { status: 'warn', runtime: RUNTIME, message: `VS Code: no Govern Agents hook file that VS Code's Local harness reads holds a Govern Agents entry, so VS Code's agent sessions are not checked here. No managed install on this machine (${managedConfig}), so the plugin and Agent Host routes are not checked`, fix: 'governagents init writes the Copilot CLI user hook file (~/.copilot/hooks/governagents.json), which VS Code\'s Local harness also reads (T5); a managed install adds the VS Code plugin' });
        out.push({ status: 'ok', runtime: RUNTIME, message: hatchText() });
        return out;
      }

      // On Windows the kept options are <ProgramData>\GovernAgents\vscode-coverage.json.
      const winHost = win && ctx.windowsManaged ? await ctx.windowsManaged().catch(() => null) : null;
      const winKept = win && winHost ? keptVscodeCoverageWindows(winHost) : null;
      const kept: ReturnType<typeof keptVscodeCoverage> = win ? (winKept ? { state: 'kept', options: winKept } : { state: 'none', reason: 'the managed installer has kept no workspace options on this machine (<ProgramData>\\GovernAgents\\vscode-coverage.json)' }) : keptVscodeCoverage(ctx);
      const coverage = kept.state === 'kept' ? kept.options : null;
      // The plugin route.
      const plugin = win ? await pluginInstallWindows(ctx, win) : await pluginInstall(ctx, presence, coverage);
      out.push(...plugin.findings);
      const pol = pluginPolicies(ctx, record, policies, version, coverage);
      out.push(...pol.findings);
      const pluginInForce = plugin.present && plugin.sound && pol.inForce && !pol.findings.some((f) => f.status === 'fail');
      if (plugin.present && userRepoFiles.length) {
        out.push({ status: 'warn', runtime: RUNTIME, path: userRepoFiles[0], message: `double registration: VS Code's Local harness runs both the Govern Agents plugin's hook and Govern Agents' entries in ${userRepoFiles.join(' and ')}, so one VS Code call is checked twice (the harness note)`, fix: 'take Govern Agents\' entries out of that file on this managed machine (governagents uninstall removes the ones it wrote); the managed install covers Copilot CLI through policy.d' });
      }

      // The Agent Host route, when the workspace opted into Copilot coverage. Not on Windows.
      let agentHost: { since: number | null } | null = null;
      if (win) out.push({ status: 'ok', runtime: RUNTIME, message: 'the Agent Host route is not set up on Windows: the Copilot managed-settings file is not written there, so VS Code\'s agent sessions stay on the Local harness, where the plugin applies' });
      else if (kept.state !== 'kept') out.push({ status: 'warn', runtime: RUNTIME, message: `the Agent Host route is not checked: ${kept.reason}`, fix: MANAGED_FIX });
      else if (coverage!.copilotCoverage) {
        const ms = copilotManagedSettings(ctx);
        const min = record.policies.copilotManagedSettings.agentHostRouting.minimumVersion;
        const below = version !== null && vscodeMeasuredTier({ route: 'agent-host', version, os, ...(deps.rows ? { rows: deps.rows } : {}) }).status === 'not-applicable';
        if (!ms) out.push({ status: 'warn', runtime: RUNTIME, message: 'the workspace opted into Copilot coverage, and the Copilot managed-settings file is not on this machine, so VS Code\'s sessions stay on the Local harness', fix: MANAGED_FIX });
        else if (ms.problems.length) for (const p of ms.problems) out.push({ status: 'fail', runtime: RUNTIME, path: p.path, message: `${p.path} is ${p.problem}: Copilot refuses the managed-settings file, or a user could change it, so the Agent Host route does not hold`, fix: p.fix });
        else if (below) out.push({ status: 'ok', runtime: RUNTIME, path: ms.file, message: `the Copilot managed-settings file ${ms.file} is root-owned; routing does not apply on this version (VS Code ${version} is older than ${min}, the first that routes agent sessions to the Agent Host); the file still serves Copilot CLI` });
        else if (!version) out.push({ status: 'warn', runtime: RUNTIME, path: ms.file, message: `the Copilot managed-settings file ${ms.file} is root-owned; whether VS Code routes agent sessions to the Agent Host is not known, because VS Code's version is not (routing needs ${min} or later)`, fix: 'put VS Code\'s code launcher on PATH so doctor can read its version' });
        else {
          const pd = copilotPolicyD(ctx);
          if (!policyDProtects(pd)) out.push({ status: 'warn', runtime: RUNTIME, message: 'VS Code routes agent sessions to the Copilot Agent Host here, and no root-owned policy.d file with Govern Agents entries is in place, so nothing of Govern Agents\' runs there (see copilot-policy-d-owner)', fix: MANAGED_FIX });
          else out.push({ status: 'ok', runtime: RUNTIME, path: ms.file, message: `the Copilot managed-settings file ${ms.file} is root-owned, a regular file and not group- or world-writable, and VS Code ${version} routes agent sessions to the Copilot Agent Host, where the policy.d hooks (${pd!.file}) may apply; ${VSCODE_LOCAL_WORKSPACES_ONLY}` });
          if (policyDProtects(pd)) agentHost = { since: latestChange(ctx, [ms.file, pd!.file], { system: true }) };
        }
      }

      // The escape hatch.
      const routedOptIn = coverage?.copilotCoverage === true;
      out.push(hatch.set.length && routedOptIn
        ? { status: 'warn', runtime: RUNTIME, path: hatch.set[0]!.path, message: `${hatchText()}. The workspace opted into Copilot coverage, so its Agent Host route does not apply while it is set`, fix: 'take it out where it is set (Govern Agents never sets it)' }
        : { status: 'ok', runtime: RUNTIME, ...(hatch.set[0] ? { path: hatch.set[0].path } : {}), message: hatchText() });

      // The tier, per route in force.
      if (pluginInForce) {
        const since = win ? null : latestChange(ctx, [...plugin.files, ...pol.files], { system: true });
        const ss = vscodePluginSessionStart(ctx.capabilities as CapabilitiesFile);
        out.push(await tierFinding(ctx, deps, 'plugin', version, since, ss.included ? null : 'the plugin sends no heartbeat yet: it has no SessionStart entry until capabilities.json records that the Local harness runs it'));
      } else {
        out.push({ status: 'warn', runtime: RUNTIME, message: `VS Code, ${VSCODE_ROUTE_LABELS.plugin}: no tier, because the plugin is not in force on this machine (above); ${VSCODE_LOCAL_WORKSPACES_ONLY}`, fix: win ? WINDOWS_MANAGED_FIX : MANAGED_FIX });
      }
      if (agentHost) {
        if (hatch.set.length) out.push({ status: 'warn', runtime: RUNTIME, message: `VS Code, ${VSCODE_ROUTE_LABELS['agent-host']}: no tier, because the escape hatch keeps sessions on the Local harness (above); ${VSCODE_LOCAL_WORKSPACES_ONLY}`, fix: 'take the escape hatch out where it is set' });
        else {
          const ss = copilotPolicyDSessionStart(ctx.capabilities as CapabilitiesFile);
          out.push(await tierFinding(ctx, deps, 'agent-host', version, agentHost.since, ss.included ? null : 'the policy.d entries send no heartbeat yet: they carry no SessionStart until capabilities.json records that the Agent Host runs it'));
        }
      }
      return out;
    },
  };
}

/** The registered check (`./index.ts`). */
export const vscodeHarness: DoctorCheck = vscodeHarnessCheck();
