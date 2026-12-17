/**
 * The managed Copilot CLI writer.
 *
 * Writes `/etc/github-copilot/policy.d/governagents.json` (macOS and Linux; the path tables), from
 * `connector('copilot-cli').hookInstall.managed`, root-owned and not writable by group or others:
 *
 *   { version: 1, hooks: { PreToolUse: [{ type: "command", bash: "/usr/bin/env -i /usr/local/lib/governagents/governagents hook copilot-cli --timeout 600 --installed-by copilot-policy-d", timeoutSec: 600 }],
 *                          PostToolUse: [the same] } }
 *
 * GitHub: "On POSIX systems, policy files must be owned by root and must not be group- or world-writable" (hooks
 * reference, read 2026-10-16). `verify` reuses the `copilot-policy-d-owner` reading (`copilotPolicyD` in
 * `../../doctor/copilot.ts`), so a file that is not root-owned, or is group- or other-writable, and a binary a user
 * could replace, are reported by `verify` and `doctor` alike.
 *
 * The Copilot managed-settings file (`/etc/github-copilot/managed-settings.json` on Linux,
 * `/Library/Application Support/GitHubCopilot/managed-settings.json` on macOS) carries Copilot CLI's T2 floor:
 * `permissions.deny` from `compileNativeFloor('copilot')` (2b.3) and `permissions.disableBypassPermissionsMode:
 * "disable"`, from `hookInstall.managed.managedSettings` (`./floor.ts`). That file also changes VS Code (any key in it
 * turns off VS Code's built-in Claude and Codex agent sessions, and on VS Code 1.142 a permissions key moves Local chats
 * to the Copilot Agent Host), so it is written only when the install options carry the tenant's opt-in
 * (`ManagedInstallOptions.copilotCoverage`, from the `POST /fleet/enroll` answer). Without it nothing is written there,
 * a floor an earlier run wrote is taken out, and Copilot CLI has its `policy.d` hooks and no T2 floor (the installer's
 * summary says so).
 *
 * - any further key `enterprisePolicies` records as routing VS Code agent sessions to the Agent Host on the
 *     installed VS Code (`copilotManagedSettings.keys`, role `route-to-agent-host`). On 1.142 the record says a
 *     permissions key routes them, and the floor keys are such keys, so it records no value and none is added;
 *   - `allowedMcpServers` only for a controlled-MCP tenant (`ManagedInstallOptions.copilotMcp`): the gateway URL and the
 *     bridge commands of `governagents mcp --runtime copilot-vscode` and `--runtime copilot-cli`, each `serverCommand` the
 *     exact words of the bridge entry (`mcpBridgeWords`, with the managed binary), because GitHub matches "the exact
 *     command and each argument". Merged entry by entry, so an allowlist the organization keeps in the file stays.
 *
 * Every key is merged into an existing file and the customer's are kept; a path that is a symbolic link or not a
 * regular file is refused (`readSystemFile`); `verify` adds the owner and mode test of the `copilot-policy-d-owner`
 * (`copilotManagedSettings`); `remove` and an opt-out take out only ours, and delete the file only if we created it. On
 * VS Code older than the recorded routing minimum the file is still written for Copilot CLI, and the plan says the VS
 * Code routing does not apply there. The plan's notes print the opt-in's effects (`VSCODE_COVERAGE_EFFECTS`) every run
 * that writes or keeps the file. The `policy.d` entries carry `--installed-by copilot-policy-d` (connector data), and
 * SessionStart joins them only once `capabilities.json` records that the Agent Host runs policy.d hooks and runs
 * SessionStart (`copilotPolicyDSessionStart`); it records neither, so this has no Agent Host heartbeat evidence and
 * prints "expected, unconfirmed". No tier is claimed for VS Code on the Agent Host until a later change measure it.
 */
import {
  CAPABILITIES,
  MCP_BRIDGE_INSTALL,
  VSCODE_COVERAGE_EFFECTS,
  compareRuntimeVersions,
  connector,
  mcpBridgeWords,
  type CapabilitiesFile,
  type HookInstallEvent,
  type HookInstallSpec,
  type McpBridgeInstallModeSpec,
  type VscodeManagedSettingsKey,
} from '@governagents/connectors';
import { copilotManagedSettings, copilotPolicyD } from '../../doctor/copilot';
import { enterprisePoliciesFor } from '../../vscode/plugin';
import type { JsonObject } from '../common';
import type { VerifyCheck } from '../types';
import { managedDoctorContext } from './claude-code';
import { createManagedJsonWriter, managedFilePath, rootOwnedChain, type ManagedInstallOptions, type ManagedOwnedKey, type ManagedWriter, type ManagedWriterEnv } from './common';
import type { ManagedListKey } from './floor';

/** The `copilot-policy-d-owner` reading of the installed file, as checks. */
export function policyDChecks(env: ManagedWriterEnv): VerifyCheck[] {
  // On Windows the same fault as doctor's Windows branch: the file and its folders pass the administrator-only check.
  if (env.io) {
    const file = (() => { try { return managedFilePath(env, connector('copilot-cli')!.hookInstall!.managed!.file); } catch { return null; } })();
    if (!file) return [{ id: 'policy-d-owner', ok: false, detail: 'there is no Copilot CLI policy.d location on Windows in this table', path: 'policy.d' }];
    const o = rootOwnedChain(env, file);
    if (o.missing) return [{ id: 'policy-d-owner', ok: false, detail: `${file} does not exist`, path: file }];
    return o.problems.length
      ? o.problems.map((x, i) => ({ id: `policy-d-owner${i ? `:${i}` : ''}`, ok: false, detail: `${x.path} is ${x.problem}: a user could change the policy.d hooks (${x.fix})`, path: x.path }))
      : [{ id: 'policy-d-owner', ok: true, detail: `${file} and every folder above it pass the administrator-only check (copilot-policy-d-owner, Windows)`, path: file }];
  }
  const p = copilotPolicyD(managedDoctorContext(env));
  if (!p) return [{ id: 'policy-d-owner', ok: false, detail: 'there is no Copilot CLI policy.d file to check', path: '/etc/github-copilot/policy.d/governagents.json' }];
  const checks: VerifyCheck[] = p.problems.map((x, i) => ({ id: `policy-d-owner${i ? `:${i}` : ''}`, ok: false, detail: `${x.path} is ${x.problem}: Copilot CLI may refuse the policy.d hooks, or a user could change them (${x.fix})`, path: x.path }));
  if (p.readError) checks.push({ id: 'policy-d-read', ok: false, detail: `${p.readError}: Copilot CLI cannot load the Govern Agents policy.d hooks from it`, path: p.file });
  if (checks.length === 0) checks.push({ id: 'policy-d-owner', ok: true, detail: `${p.file} and ${p.dir} are owned by root and not writable by group or others (copilot-policy-d-owner)`, path: p.file });
  return checks;
}

/** The same owner and mode test on the Copilot managed-settings file, while the opt-in is on. */
export function managedSettingsOwnerChecks(env: ManagedWriterEnv): VerifyCheck[] {
  const s = copilotManagedSettings(managedDoctorContext(env));
  // A missing file is the floor check's to report (`./floor.ts`).
  if (!s) return [];
  if (s.problems.length === 0) return [{ id: 'managed-settings-owner', ok: true, detail: `${s.file} and ${s.dir} are a regular file and a directory owned by root and not writable by group or others (the copilot-policy-d-owner test)`, path: s.file }];
  return s.problems.map((x, i) => ({ id: `managed-settings-owner${i ? `:${i}` : ''}`, ok: false, detail: `${x.path} is ${x.problem}: Copilot CLI rejects a managed-settings file that is not a root-owned regular file nobody else can write, and a user could change it (${x.fix})`, path: x.path }));
}

/* --------------------------------------------------------- SessionStart */

/** Whether the `policy.d` entries carry SessionStart (the heartbeat this reads for the Agent Host), and why. */
export interface PolicyDSessionStart {
  included: boolean;
  reason: string;
}

/**
 * SessionStart goes in the `policy.d` file only when `capabilities.json` records, for the newest VS Code version
 * with a record, both that the Agent Host runs `policy.d` hooks (`vscode.harnesses['agent-host'].hookSources
 * ['policy-d'].reads` answered `yes` by a run) and that VS Code runs SessionStart (a captured `payloads.SessionStart`
 * fixture): the rule applies to the plugin. It records neither today.
 */
export function copilotPolicyDSessionStart(record: CapabilitiesFile = CAPABILITIES): PolicyDSessionStart {
  const versions = record.runtimes['copilot-vscode']?.versions ?? {};
  const version = Object.keys(versions).filter((v) => versions[v]!.vscode).sort(compareRuntimeVersions).at(-1);
  if (!version) return { included: false, reason: 'capabilities.json records no VS Code harness run, so the policy.d entries carry no SessionStart and send no heartbeat' };
  const entry = versions[version]!;
  const reads = entry.vscode?.harnesses?.['agent-host']?.hookSources?.['policy-d']?.reads?.answer ?? 'unverified';
  const captured = (entry.payloads?.SessionStart ?? []).length > 0;
  if (reads === 'yes' && captured) return { included: true, reason: `capabilities.json records that VS Code ${version}'s Agent Host runs policy.d hooks and runs SessionStart, so the policy.d entries carry SessionStart (the heartbeat, labelled copilot-policy-d)` };
  const missing = [
    ...(reads === 'yes' ? [] : [`that the Agent Host runs policy.d hooks (hookSources.policy-d.reads: ${reads})`]),
    ...(captured ? [] : ['a SessionStart payload from VS Code (payloads.SessionStart)']),
  ];
  return { included: false, reason: `capabilities.json (copilot-vscode ${version}) does not record ${missing.join(', or ')}: the policy.d entries carry no SessionStart, so they send no heartbeat, and doctor's vscode-harness check has no Agent Host evidence and says "expected, unconfirmed"` };
}

/** The `policy.d` entries' events: the connector's, with SessionStart only when the record says the Agent Host runs it. */
export function copilotPolicyDEvents(events: readonly HookInstallEvent[], record: CapabilitiesFile = CAPABILITIES): HookInstallEvent[] {
  const out = events.filter((e) => e.event !== 'SessionStart').map((e) => ({ ...e }));
  if (copilotPolicyDSessionStart(record).included && out.length) out.push({ event: 'SessionStart', timeoutSeconds: out[0]!.timeoutSeconds });
  return out;
}

/** Copilot CLI's install data with the `policy.d` events as `copilotPolicyDEvents` gives them. */
export function withPolicyDEvents(install: HookInstallSpec | undefined, record: CapabilitiesFile = CAPABILITIES): HookInstallSpec | undefined {
  const m = install?.managed;
  if (!m) return install;
  const events = copilotPolicyDEvents(m.events, record);
  if (events.length === m.events.length && events.every((e, i) => e.event === m.events[i]!.event)) return install;
  return { ...install, managed: { ...m, events } };
}

/* ------------------------------------------- the managed-settings extras */

/** The bridge runtimes `allowedMcpServers` names, in the record's order (VS Code first, then Copilot CLI). */
export const COPILOT_BRIDGE_RUNTIMES = ['copilot-vscode', 'copilot-cli'] as const;

/**
 * The exact words of `governagents mcp --runtime <runtime>`'s entry with the managed binary: the runtime's bridge install
 * data (managed, else user, else repo mode), with the binary named by its absolute path
 * (`/usr/bin/env -i <abs> mcp --runtime <runtime> --tool-timeout <s>`).
 */
export function copilotBridgeServerCommand(runtime: (typeof COPILOT_BRIDGE_RUNTIMES)[number], binary: string): string[] {
  const s = MCP_BRIDGE_INSTALL[runtime];
  const m = s.managed ?? s.user ?? s.repo;
  if (!m) throw new Error(`no governagents mcp install data for ${runtime}`);
  return mcpBridgeWords({ ...m, binary: { kind: 'absolute' } } as McpBridgeInstallModeSpec, binary);
}

/** Where the VS Code Agent Host routing stands on this machine. */
export type AgentHostRouting = 'applies' | 'older' | 'unknown' | 'not-installed' | 'not-looked-for';

export interface CopilotManagedSettingsExtras {
  /** The `enterprisePolicies` entry read (the installed VS Code's, else the newest at or before it, else the newest). */
  recordedFor: string;
  routing: AgentHostRouting;
  /** The routing keys with a recorded value (set) or none (named for removal, so a value an earlier record gave goes). */
  ownedKeys: ManagedOwnedKey[];
  /** `allowedMcpServers` with our entries, or none (ours taken out) without controlled MCP. */
  lists: ManagedListKey[];
  notes: string[];
}

const PLACEHOLDER = /\{\{([A-Za-z]+)\}\}/g;
const BRIDGE = '{{bridgeCommand}}';
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** `value` with `{{gatewayUrl}}` filled; throws naming a placeholder this install has no value for. */
function fillGateway(value: unknown, gatewayUrl: string | null): unknown {
  const one = (s: string) => s.replace(PLACEHOLDER, (_m, k: string) => {
    if (k === 'gatewayUrl' && gatewayUrl) return gatewayUrl;
    throw new Error(`{{${k}}}`);
  });
  if (typeof value === 'string') return one(value);
  if (Array.isArray(value)) return value.map((x) => fillGateway(x, gatewayUrl));
  if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [one(k), fillGateway(v, gatewayUrl)]));
  return value;
}

/**
 * The `allowedMcpServers` entries for a recorded value: an entry whose matcher is `{{bridgeCommand}}` becomes one entry
 * per bridge runtime with that runtime's exact words (GitHub: `serverCommand` "matches the exact command and each
 * argument", as an array); `{{gatewayUrl}}` is the workspace's gateway. Throws for a placeholder it cannot fill.
 */
export function allowedMcpServerEntries(value: unknown, input: { gatewayUrl: string | null; binary: string }): Array<JsonObject[string]> {
  if (!Array.isArray(value)) throw new Error('allowedMcpServers is not a list');
  const out: Array<JsonObject[string]> = [];
  for (const e of value) {
    if (isObject(e) && Object.values(e).includes(BRIDGE)) {
      for (const runtime of COPILOT_BRIDGE_RUNTIMES) {
        const words = copilotBridgeServerCommand(runtime, input.binary);
        out.push(Object.fromEntries(Object.entries(e).map(([k, v]) => [k, v === BRIDGE ? words : fillGateway(v, input.gatewayUrl)])) as JsonObject[string]);
      }
      continue;
    }
    out.push(fillGateway(e, input.gatewayUrl) as JsonObject[string]);
  }
  return out;
}

const writable = (k: VscodeManagedSettingsKey) => k.valueType !== 'unverified' && k.value !== null && k.value !== undefined;

/**
 * What the Copilot managed-settings file carries beside the floor, for the install options (the opt-in is
 * checked by the floor itself). Pure: reads `capabilities.json` (or `record`) and the options only.
 */
export function copilotManagedSettingsExtras(input: { options: ManagedInstallOptions | undefined; binary: string; record?: CapabilitiesFile }): CopilotManagedSettingsExtras {
  const record = input.record ?? CAPABILITIES;
  const presence = input.options?.vscode?.presence;
  const version = presence?.installed ? presence.version : null;
  const { version: recordedFor, policies } = enterprisePoliciesFor(version, record);
  const c = policies.copilotManagedSettings;
  const min = c.agentHostRouting.minimumVersion;
  const routing: AgentHostRouting = !presence ? 'not-looked-for' : !presence.installed ? 'not-installed' : !version ? 'unknown' : compareRuntimeVersions(version, min) < 0 ? 'older' : 'applies';
  const notes: string[] = [];
  notes.push(routing === 'applies'
    ? `VS Code ${version} is on this machine: ${c.agentHostRouting.rule} No tier is claimed for VS Code on the Agent Host until a later change measure it.`
    : routing === 'older'
      ? `VS Code ${version} is older than ${min}: the file is still written for Copilot CLI, and the VS Code Agent Host routing does not apply there.`
      : routing === 'unknown'
        ? `VS Code is on this machine but its version could not be read: the Agent Host routing applies only on VS Code ${min} and later. No tier is claimed for VS Code on the Agent Host until a later change measure it.`
        : routing === 'not-installed'
          ? `VS Code is not installed on this machine: the file serves Copilot CLI alone (its native floor); the Agent Host routing would apply on VS Code ${min} and later.`
          : `VS Code was not looked for on this run (--runtime without copilot-vscode): the Agent Host routing applies only on VS Code ${min} and later.`);
  const ownedKeys: ManagedOwnedKey[] = [];
  for (const k of c.keys.filter((x) => x.role === 'route-to-agent-host' && x.use === 'opt-in' && (x.optIn ?? 'copilotCoverage') === 'copilotCoverage')) {
    // A key with no recorded value (1.142's `permissions`: the floor keys route already) is named only so a value an
    // earlier record gave is taken out.
    if (!writable(k)) { ownedKeys.push({ key: k.key, remove: true }); continue; }
    const versionOk = routing === 'applies' && (k.minimumVersion === null || compareRuntimeVersions(version!, k.minimumVersion) >= 0);
    if (!versionOk) { ownedKeys.push({ key: k.key, remove: true }); notes.push(`${k.key} is not written: it routes VS Code ${k.minimumVersion ?? min} and later to the Agent Host, and this machine's VS Code is ${version ?? 'not known'}.`); continue; }
    try { ownedKeys.push({ key: k.key, value: fillGateway(k.value, null) as JsonObject[string] }); }
    catch (e) { ownedKeys.push({ key: k.key, remove: true }); notes.push(`${k.key} is not written: this install has no value for ${(e as Error).message}.`); }
  }
  const lists: ManagedListKey[] = [];
  const mcp = input.options?.copilotMcp;
  for (const k of c.keys.filter((x) => x.role === 'allowed-mcp-servers' && x.use === 'opt-in')) {
    
    if (!(k.optIn === 'controlledMcp' && mcp?.controlledMcp === true)) { lists.push({ key: k.key, entries: [] }); continue; }
    if (!writable(k)) { lists.push({ key: k.key, entries: [] }); notes.push(`Controlled MCP is on, but ${k.key} is not written: no vendor page states its value type yet.`); continue; }
    try {
      const entries = allowedMcpServerEntries(k.value, { gatewayUrl: mcp.mcpUrl, binary: input.binary });
      lists.push({ key: k.key, entries });
      notes.push(`Controlled MCP is on: ${k.key} in this file allows the Govern Agents gateway (${mcp.mcpUrl}) and the governagents mcp bridge (${COPILOT_BRIDGE_RUNTIMES.map((r) => `--runtime ${r}`).join(', ')}) for Copilot CLI and VS Code. GitHub takes the intersection of every source that sets it, and an allowlist your organization keeps in this file keeps its entries.`);
    } catch (e) {
      lists.push({ key: k.key, entries: [] });
      notes.push(`Controlled MCP is on, but ${k.key} is not written: this install has no value for ${(e as Error).message} (the enrollment answer named no gateway URL), and an allowlist without the gateway would block it.`);
    }
  }
  notes.push('Copilot managed settings from your MDM and from server-managed settings take precedence over this file (for most keys the highest source wins; permissions.deny combines), and the installer and doctor cannot read values delivered by server-managed settings.');
  return { recordedFor, routing, ownedKeys, lists, notes };
}

/* ---------------------------------------------------------- the writer */

const optedIn = (e: ManagedWriterEnv, option: string) => (e.options as Record<string, unknown> | undefined)?.[option] === true;

export function managedCopilotCliWriter(env: ManagedWriterEnv): ManagedWriter {
  const def = connector('copilot-cli');
  return createManagedJsonWriter({
    runtime: 'copilot-cli',
    label: 'Copilot CLI',
    // SessionStart joins the policy.d entries only where the record says the Agent Host runs it.
    install: withPolicyDEvents(def?.hookInstall),
    mcpBridge: def?.mcpBridgeInstall,
    notes: (e, spec) => {
      const label = `the policy.d entries carry --installed-by copilot-policy-d (a heartbeat label only, never a decision); ${copilotPolicyDSessionStart().reason}`;
      // No Copilot managed-settings file on Windows.
      if (e.io) return ['Copilot CLI: policy.d hooks, no T2 floor: the Copilot managed-settings file (where its floor keys live) is not written on Windows, whatever the workspace\'s Copilot coverage option', 'on Windows the entries carry the powershell key: Copilot CLI runs it in PowerShell, and a binary that cannot start there is a deny (exit 2); how Copilot CLI starts PowerShell is confirmed by the Windows capture (live)', label];
      const ms = spec.managedSettings;
      if (!ms) return ['no Copilot managed-settings file is written', label];
      const at = managedFilePath(e, ms.file);
      // The floor keys are written only with the tenant's Copilot coverage opt-in (`./floor.ts`).
      if (!optedIn(e, ms.optIn.option)) {
        return [`no Copilot managed-settings file is written (${at}): it also changes VS Code, so its floor keys are written only for a tenant that opted into Copilot coverage; this install has the policy.d hooks and no native floor for Copilot CLI`, label];
      }
      // The effects first, every run that writes or keeps the file, then what this machine's VS Code makes of it.
      const extras = copilotManagedSettingsExtras({ options: e.options, binary: e.binary });
      return [
        `the Copilot coverage opt-in is on: ${at} carries Copilot CLI's T2 floor (permissions.deny for the critical tier, and disableBypassPermissionsMode "disable"). It also changes VS Code on this machine:`,
        ...VSCODE_COVERAGE_EFFECTS.copilotCoverage.effects.map((x) => `effect: ${x}`),
        ...extras.notes,
        label,
      ];
    },
    verify: async (e, spec) => [
      ...policyDChecks(e),
      // The managed-settings file, with the owner and mode test, while the opt-in is on.
      ...(spec.managedSettings && optedIn(e, spec.managedSettings.optIn.option) && !e.io ? managedSettingsOwnerChecks(e) : []),
    ],
    // The Agent Host routing keys and the MCP allowlist, beside the floor in the managed-settings file.
    floorExtras: (e) => {
      const x = copilotManagedSettingsExtras({ options: e.options, binary: e.binary });
      return { ownedKeys: x.ownedKeys, lists: x.lists };
    },
  }, env);
}
