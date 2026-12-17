/**
 * - `VSCODE_COVERAGE_EFFECTS`: per tenant option, the console's label and what turning it on does.
 *     `GET` and `PUT /fleet/vscode-coverage` (module 47) return it, the console's "VS Code coverage"
 *     panel on `admin/machines` renders it from that answer, and the managed installer can
 *     print it. Both options are off by default (`tenants.settings.vscode_managed`, read by
 *     `readVscodeManagedSettings` in `@governagents/tenant`).
 *   - `vscodeCoveragePolicies(record)`: the VS Code device policies each option adds, read from the
 *     newest `copilot-vscode` `enterprisePolicies` in `capabilities.json`, never from memory, with
 *     whether the managed install can write each one yet. A policy whose value type no vendor page
 *     states (`valueType: 'unverified'`) is not written until it is read from that version's
 *     `vscode.admx`, so the console says so instead of implying it is in force.
 *
 * Its effects are here,
 * and `vscodeCoveragePolicies(record).copilotManagedSettings` says which file and which keys it
 * writes, from the same `enterprisePolicies` record. Nothing here states a guarantee tier: an
 * option's effect is what VS Code and GitHub document it does, and whether the plugin's or the
 * `policy.d` hook holds is what measure. Pure (`pnpm lint:oss`): no
 * database, no network.
 */
import { CAPABILITIES, type CapabilitiesFile } from './capabilities';
import { COPILOT_CLI_MANAGED_SETTINGS, newestVscodeEnterprisePolicies } from './kinds/copilot';
import type { VscodeCoverageOption, VscodeEnterprisePolicy, VscodeManagedSettingsKey } from './vscode-capabilities';

/**
 * The VS Code coverage options a tenant stores (the two, and the `copilotCoverage`): every opt-in
 * `capabilities.json` may name (`VSCODE_COVERAGE_OPTIONS`).
 */
export const VSCODE_COVERAGE_SETTING_OPTIONS = ['managedHooksOnly', 'controlledMcp', 'copilotCoverage'] as const satisfies readonly VscodeCoverageOption[];
export type VscodeCoverageSettingOption = (typeof VSCODE_COVERAGE_SETTING_OPTIONS)[number];

export interface VscodeCoverageEffect {
  /** The console's toggle label. */
  label: string;
  /** What turning the option on does, one plain sentence each, as VS Code documents it. */
  effects: readonly string[];
}

/** The first VS Code version that routes agent sessions to the Agent Host, as the newest record states it. */
const AGENT_HOST_MINIMUM = newestVscodeEnterprisePolicies().policies.copilotManagedSettings.agentHostRouting.minimumVersion;

/** Copilot CLI's floor keys in the Copilot managed-settings file, as the connector data names them. */
const COPILOT_FLOOR_KEYS = Object.freeze({ deny: COPILOT_CLI_MANAGED_SETTINGS.denyKey, settings: COPILOT_CLI_MANAGED_SETTINGS.settings.map((x) => x.key) });

/**
 * The first sentence of each is the one the file gives; the others say what that means for a customer's own hooks and servers.
 */
export const VSCODE_COVERAGE_EFFECTS: Readonly<Record<VscodeCoverageSettingOption, VscodeCoverageEffect>> = Object.freeze({
  managedHooksOnly: Object.freeze({
    label: 'Managed hooks only',
    effects: Object.freeze([
      'VS Code\'s Local harness then runs only hooks from enterprise-managed sources and from plugins that policy force-enables, so every other hook the customer uses stops running.',
      'That includes every standalone hook file in a workspace or a user profile, Govern Agents\' own user and repository hook files among them.',
    ]),
  }),
  controlledMcp: Object.freeze({
    label: 'Controlled MCP',
    effects: Object.freeze([
      'VS Code may then use only the Govern Agents gateway and bridge as MCP servers.',
      'Every other MCP server the customer uses can no longer be installed or run in VS Code on a managed machine.',
    ]),
  }),
  // The four effects the file lists, in its order, then where the file is written and what Controlled MCP
  // adds to it. "Native floor" stands for the T2 floor; no tier is named in an effect.
  copilotCoverage: Object.freeze({
    label: 'Copilot coverage (Agent Host)',
    effects: Object.freeze([
      `Any Copilot managed setting turns off VS Code's built-in Claude and Codex agent sessions: they disappear from the sessions list while the policy applies.`,
      `On VS Code ${AGENT_HOST_MINIMUM} and later, a permissions key in the Copilot managed-settings file moves Local chats to the Copilot Agent Host; inline chat stays on Local, and Govern Agents does not check it.`,
      'Local workspaces only: Dev Containers, SSH, WSL and Tunnel hosts are not covered.',
      'The same file also carries Copilot CLI\'s native floor: deny rules for the critical tier, and bypass mode turned off.',
      'macOS and Linux only: on Windows the managed install writes no Copilot managed-settings file, so neither the Agent Host routing nor Copilot CLI\'s native floor is set there.',
      'With Controlled MCP on as well, the same file\'s MCP allowlist (allowedMcpServers) limits Copilot CLI and VS Code to the Govern Agents gateway and bridge.',
    ]),
  }),
});

/** Every option starts off: none is written for a tenant that has not turned it on. */
export const VSCODE_COVERAGE_DEFAULTS: Readonly<Record<VscodeCoverageSettingOption, false>> = Object.freeze({ managedHooksOnly: false, controlledMcp: false, copilotCoverage: false });

/** How a change reaches a machine, in the words the API, the console and the docs share. */
export const VSCODE_COVERAGE_DELIVERY =
  'A change reaches a machine the next time your MDM runs the Govern Agents managed installer (governagents install --managed); until then the machine keeps the VS Code policies it has.';

/** What changing an option needs, in the words the API, the console and the docs share. */
export const VSCODE_COVERAGE_FACTOR =
  'Changing an option needs a second factor that is enrolled and verified in the last 10 minutes, whatever the workspace\'s MFA policy says, because it changes every managed VS Code in the fleet.';

/** One VS Code device policy an option adds, and whether the managed install can write it yet. */
export interface VscodeCoveragePolicy {
  /** The policy name, as the ADMX, the profile and `policy.json` spell it. */
  name: string;
  /** False while no vendor page states the value type: nothing is written for it until it is read from `vscode.admx`. */
  writable: boolean;
  /** Why it is not written yet, or null. */
  pending: string | null;
  /** The record's `<url> (read YYYY-MM-DD)`. */
  source: string;
}

export interface VscodeCoveragePolicies {
  /** The VS Code version whose `enterprisePolicies` were read. */
  recordedFor: string;
  /** Per option, the device policies it adds (`copilotCoverage` adds none: it writes the Copilot managed-settings file). */
  options: Record<VscodeCoverageSettingOption, VscodeCoveragePolicy[]>;
  /** The Copilot managed-settings file `copilotCoverage` writes, and its keys. */
  copilotManagedSettings: VscodeCopilotCoverageFile;
}

/** One key of the Copilot managed-settings file and whether the managed install writes it. */
export interface VscodeCopilotCoverageKey {
  key: string;
  role: VscodeManagedSettingsKey['role'];
  /** `copilotCoverage` alone, `copilotCoverage` and another option, or never (an escape hatch). */
  writtenWith: VscodeCoverageSettingOption[] | 'never';
  /** Whether the managed install writes it (with those options on); `why` says why not. */
  written: boolean;
  why: string | null;
  effect: string;
  source: string;
}

/** The Copilot managed-settings file the `copilotCoverage` option writes, from `enterprisePolicies.copilotManagedSettings`. */
export interface VscodeCopilotCoverageFile {
  /** Per OS (macOS and Linux; Windows writes none, `windows`). */
  file: Partial<Record<'linux' | 'darwin' | 'windows', string>>;
  windows: string;
  /** Copilot CLI's floor keys, always in the file with the opt-in. */
  floorKeys: string[];
  keys: VscodeCopilotCoverageKey[];
  /** The Agent Host routing rule and the VS Code version it starts at. */
  routing: { rule: string; minimumVersion: string };
  /** Govern Agents never sets it; `doctor` reports it. */
  escapeHatch: string;
  /** How the customer's own Copilot managed settings and the device policies combine with this file. */
  precedence: string;
}

function coveragePolicy(p: VscodeEnterprisePolicy, version: string): VscodeCoveragePolicy {
  const writable = p.valueType !== 'unverified' && p.value !== null && p.value !== undefined;
  return {
    name: p.name,
    writable,
    pending: writable ? null : `No vendor page states its value type, so the managed install writes nothing for ${p.name} until it is read from the vscode.admx of VS Code ${version}.`,
    source: p.source,
  };
}

/**
 * Whether the managed install (`packages/cli/src/writers/managed/copilot.ts`) writes a Copilot managed-settings
 * key: the Agent Host routing keys the record gives a value, and `allowedMcpServers` (with controlled MCP); never an
 * escape hatch, and not `enabledPlugins`, because the plan force-enables the plugin through the VS Code device policies.
 */
function copilotKeyWritten(k: VscodeManagedSettingsKey): { written: boolean; why: string | null } {
  const valued = k.valueType !== 'unverified' && k.value !== null && k.value !== undefined;
  if (k.use === 'never') return { written: false, why: 'Govern Agents never sets it.' };
  switch (k.role) {
    case 'route-to-agent-host':
      return valued ? { written: true, why: null } : { written: false, why: 'No further key is needed: the floor keys are permissions keys, and a permissions key routes the sessions.' };
    case 'allowed-mcp-servers':
      return valued ? { written: true, why: null } : { written: false, why: 'No vendor page states its value type yet.' };
    case 'enabled-plugins':
      return { written: false, why: 'Not written: the VS Code device policies force-enable the Govern Agents plugin (ChatEnabledPlugins).' };
    default:
      return { written: false, why: 'Not written by the managed install.' };
  }
}

/**
 * The device policies each stored option adds (`use: 'opt-in'` with that `optIn`), from the newest recorded VS Code
 * version's `enterprisePolicies`. Throws, as `newestVscodeEnterprisePolicies` does, when no version records any.
 */
export function vscodeCoveragePolicies(record: CapabilitiesFile = CAPABILITIES): VscodeCoveragePolicies {
  const { version, policies } = newestVscodeEnterprisePolicies(record);
  const options = {} as Record<VscodeCoverageSettingOption, VscodeCoveragePolicy[]>;
  for (const option of VSCODE_COVERAGE_SETTING_OPTIONS) {
    options[option] = policies.policies.filter((p) => p.use === 'opt-in' && p.optIn === option).map((p) => coveragePolicy(p, version));
  }
  const c = policies.copilotManagedSettings;
  const keys: VscodeCopilotCoverageKey[] = c.keys.map((k) => ({
    key: k.key,
    role: k.role,
    writtenWith: k.use === 'never' ? 'never' : k.optIn && k.optIn !== 'copilotCoverage' ? ['copilotCoverage', k.optIn] : ['copilotCoverage'],
    ...copilotKeyWritten(k),
    effect: k.effect,
    source: k.source,
  }));
  return {
    recordedFor: version,
    options,
    copilotManagedSettings: {
      file: { ...c.file },
      windows: 'Not written on Windows: the Windows managed install writes no Copilot managed-settings file at launch.',
      floorKeys: [COPILOT_FLOOR_KEYS.deny, ...COPILOT_FLOOR_KEYS.settings],
      keys,
      routing: { rule: c.agentHostRouting.rule, minimumVersion: c.agentHostRouting.minimumVersion },
      escapeHatch: c.escapeHatch.key,
      precedence: c.precedence,
    },
  };
}
