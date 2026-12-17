/**
 * `vscodePolicyValues(options, vscodeVersion)` gives the device policies for the tenant's options and the installed
 * VS Code, from `capabilities.json` `copilot-vscode` `enterprisePolicies`: every `default` policy (hooks on,
 * plugins on, the plugin force-enabled, our marketplace added), `ChatAllowManagedHooksOnly` only with
 * `managedHooksOnly`, `ChatAllowedMcpServers` only with `controlledMcp`, and never an escape hatch. A policy whose
 * recorded minimum VS Code version is above the installed one, whose value type no vendor page states, or whose
 * placeholder this install cannot fill, gets no value and the reason. This delivers the values per OS
 * (`./vscode-policy-payloads.ts`).
 *
 * Pure (`pnpm lint:oss`): reads `capabilities.json` (or the record passed in) only.
 */
import { pathToFileURL } from 'node:url';
import { CAPABILITIES, compareRuntimeVersions, type CapabilitiesFile, type CapabilityOs } from './capabilities';
import { MANAGED_BINARY } from './hook-install';
import { COPILOT_VSCODE_HOOK_INSTALL } from './kinds/copilot';
import type { VscodeCoverageOption, VscodeEnterprisePolicies, VscodeEnterprisePolicy, VscodePolicyLocation, VscodePolicyRole, VscodePolicyValueType } from './vscode-capabilities';

/** The tenant's VS Code coverage options (`POST /fleet/enroll`'s `vscode` block) and what the values name. */
export interface VscodePolicyOptions {
  managedHooksOnly: boolean;
  controlledMcp: boolean;
  /** The workspace's gateway, `https://<api host>/t/<slug>/mcp` (the enroll answer's `mcpUrl`). */
  mcpUrl: string | null;
  /** The binary the bridge command names (default the managed binary). */
  binaryPath?: string;
  /**
   * The plugin marketplace's `file:///` URL that `ChatExtraMarketplaces` names (default the POSIX managed
   * marketplace, `VSCODE_MARKETPLACE_DIR`). A Windows managed install passes `vscodeWindowsMarketplace(<ProgramFiles>).uri`.
   */
  marketplaceUri?: string;
}

/** The plugin marketplace on a Windows managed install, under `FOLDERID_ProgramFiles` (beside `governagents.exe`). */
export const VSCODE_WINDOWS_MARKETPLACE_RELATIVE = 'GovernAgents\\vscode-marketplace';
/** The default `FOLDERID_ProgramFiles` of an x64 Windows (what the console's Windows payloads assume; the installer reads the known folder). */
export const WINDOWS_DEFAULT_PROGRAM_FILES = 'C:\\Program Files';

/**
 * A Windows absolute path as a `file:///` URL, as `pathToFileURL` gives it on Windows: forward slashes, the
 * drive letter kept, every other segment percent-encoded (`C:\\Program Files\\x` is `file:///C:/Program%20Files/x`).
 * Pure, so it is the same on every OS this runs on.
 */
export function windowsFileUrl(p: string): string {
  const m = /^([A-Za-z]):\\(.*)$/.exec(p);
  if (!m || /[\0\r\n]/.test(p)) throw new Error(`${JSON.stringify(p)} is not an absolute Windows path on a drive`);
  const segments = m[2]!.split('\\').filter((s) => s !== '');
  if (segments.some((s) => s === '.' || s === '..')) throw new Error(`${JSON.stringify(p)} names a relative segment`);
  return `file:///${m[1]!.toUpperCase()}:/${segments.map((s) => encodeURIComponent(s)).join('/')}`;
}

/** The Windows marketplace folder and its URL for a `FOLDERID_ProgramFiles` (default `C:\\Program Files`). */
export function vscodeWindowsMarketplace(programFiles: string = WINDOWS_DEFAULT_PROGRAM_FILES): { dir: string; uri: string } {
  const dir = `${programFiles.replace(/\\+$/, '')}\\${VSCODE_WINDOWS_MARKETPLACE_RELATIVE}`;
  return { dir, uri: windowsFileUrl(dir) };
}

export interface VscodePolicyValue {
  name: string;
  role: VscodePolicyRole;
  /** The recorded value type, which picks the encoding per OS. */
  valueType: Exclude<VscodePolicyValueType, 'unverified'>;
  value: unknown;
  /** `default`, or the tenant option that added it. */
  from: 'default' | VscodeCoverageOption;
  /** The first VS Code version with the policy, as recorded (null: none stated). */
  minimumVersion: string | null;
  effect: string;
  source: string;
}

export interface VscodePolicyWithheld {
  name: string;
  role: VscodePolicyRole;
  from: 'default' | VscodeCoverageOption;
  reason: string;
}

export interface VscodePolicyValues {
  /** The `copilot-vscode` version whose `enterprisePolicies` the values come from. */
  recordedFor: string;
  /** The installed VS Code, as detected; null when unknown. */
  vscodeVersion: string | null;
  values: VscodePolicyValue[];
  withheld: VscodePolicyWithheld[];
  /** Where each OS keeps the device policies. */
  locations: Partial<Record<CapabilityOs, VscodePolicyLocation>>;
  notes: string[];
}

/** The plugin's id and marketplace, from the connector data (`copilotVscode.hookInstall.managed.plugin`). */
export function vscodePluginIdentity(): { pluginId: string; plugin: string; marketplace: string; marketplaceDir: string; marketplaceUri: string } {
  const p = COPILOT_VSCODE_HOOK_INSTALL.managed?.plugin;
  if (!p) throw new Error('copilotVscode.hookInstall.managed has no plugin');
  return { pluginId: `${p.name}@${p.marketplace}`, plugin: p.name, marketplace: p.marketplace, marketplaceDir: p.marketplaceDir, marketplaceUri: pathToFileURL(p.marketplaceDir).href };
}

/** The `enterprisePolicies` entry for an installed VS Code: its own version's, else the newest at or before it, else the newest. */
export function enterprisePoliciesFor(vscodeVersion: string | null, record: CapabilitiesFile = CAPABILITIES): { version: string; policies: VscodeEnterprisePolicies } {
  const versions = record.runtimes['copilot-vscode']?.versions ?? {};
  const recorded = Object.keys(versions).filter((v) => versions[v]!.enterprisePolicies).sort(compareRuntimeVersions);
  if (recorded.length === 0) throw new Error('capabilities.json records no copilot-vscode enterprisePolicies');
  const version = vscodeVersion && versions[vscodeVersion]?.enterprisePolicies ? vscodeVersion : (vscodeVersion ? recorded.filter((v) => compareRuntimeVersions(v, vscodeVersion) <= 0).at(-1) : undefined) ?? recorded.at(-1)!;
  return { version, policies: versions[version]!.enterprisePolicies! };
}

const PLACEHOLDER = /\{\{([A-Za-z]+)\}\}/g;

/** `value` with every placeholder filled; throws naming a placeholder this install has no value for. */
function fill(value: unknown, values: Readonly<Record<string, string | null>>): unknown {
  const one = (s: string) => s.replace(PLACEHOLDER, (_m, k: string) => {
    const v = values[k];
    if (typeof v !== 'string') throw new Error(`{{${k}}}`);
    return v;
  });
  if (typeof value === 'string') return one(value);
  if (Array.isArray(value)) return value.map((x) => fill(x, values));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [one(k), fill(v, values)]));
  return value;
}

/**
 * The device policies for the tenant's options and the installed VS Code (`vscodeVersion`, null when unknown). Pure:
 * reads `capabilities.json` (or `record`) only. `ChatAllowManagedHooksOnly` is returned only with `managedHooksOnly`
 * and `ChatAllowedMcpServers` only with `controlledMcp`; an escape hatch never.
 */
export function vscodePolicyValues(options: VscodePolicyOptions, vscodeVersion: string | null, record: CapabilitiesFile = CAPABILITIES): VscodePolicyValues {
  const { version, policies } = enterprisePoliciesFor(vscodeVersion, record);
  const id = vscodePluginIdentity();
  const binary = options.binaryPath ?? MANAGED_BINARY;
  const placeholders: Record<string, string | null> = {
    pluginId: id.pluginId,
    marketplace: id.marketplace,
    marketplaceUri: options.marketplaceUri ?? id.marketplaceUri,
    gatewayUrl: options.mcpUrl,
    bridgeCommand: `${binary} mcp --runtime copilot-vscode`,
  };
  const on = (p: VscodeEnterprisePolicy): boolean => {
    if (p.use === 'never') return false;
    if (p.use === 'default') return true;
    if (p.optIn === 'managedHooksOnly') return options.managedHooksOnly === true;
    if (p.optIn === 'controlledMcp') return options.controlledMcp === true;
    // Another opt-in (copilotCoverage) is the Copilot managed-settings file's, never a device policy here.
    return false;
  };
  const out: VscodePolicyValues = { recordedFor: version, vscodeVersion, values: [], withheld: [], locations: policies.locations, notes: [] };
  if (vscodeVersion && compareRuntimeVersions(vscodeVersion, version) < 0) out.notes.push(`VS Code ${vscodeVersion} is older than ${version}, the version these policies were recorded for: a policy with no recorded minimum may not exist on it.`);
  if (!vscodeVersion) out.notes.push('The installed VS Code version could not be read, so a policy with a recorded minimum version gets no value.');
  for (const p of policies.policies) {
    if (!on(p)) continue;
    const from = p.use === 'default' ? 'default' as const : p.optIn!;
    const withhold = (reason: string) => out.withheld.push({ name: p.name, role: p.role, from, reason });
    // Defence in depth, whatever the record says: the managed-hooks-only policy never without its opt-in.
    if (p.role === 'managed-hooks-only' && !(from === 'managedHooksOnly' && options.managedHooksOnly === true)) continue;
    if (p.role === 'allowed-mcp-servers' && !(from === 'controlledMcp' && options.controlledMcp === true)) continue;
    if (p.minimumVersion && (!vscodeVersion || compareRuntimeVersions(vscodeVersion, p.minimumVersion) < 0)) {
      withhold(vscodeVersion ? `VS Code ${vscodeVersion} is older than ${p.minimumVersion}, the first version with ${p.name}` : `${p.name} needs VS Code ${p.minimumVersion} or later, and the installed version could not be read`);
      continue;
    }
    if (p.valueType === 'unverified' || p.value === null) {
      withhold(`no vendor page states ${p.name}'s value type, so nothing is written for it until it is read from the vscode.admx of VS Code ${version}${p.note ? ` (${p.note})` : ''}`);
      continue;
    }
    let value: unknown;
    try { value = fill(p.value, placeholders); } catch (e) {
      withhold(`this install has no value for ${(e as Error).message} in ${p.name}`);
      continue;
    }
    out.values.push({ name: p.name, role: p.role, valueType: p.valueType, value, from, minimumVersion: p.minimumVersion, effect: p.effect, source: p.source });
  }
  return out;
}

/** One line per value: `ChatHooks = true`. */
export function policyValueLines(v: Pick<VscodePolicyValues, 'values'>): string[] {
  return v.values.map((x) => `${x.name} = ${JSON.stringify(x.value)}`);
}
