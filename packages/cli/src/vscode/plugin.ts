/**
 * A managed install (`governagents install --managed`, `../commands/install.ts`) lays the plugin down as a `file:///`
 * marketplace beside the managed binary, at `VSCODE_MARKETPLACE_DIR` (`/usr/local/lib/governagents/vscode-marketplace`),
 * through the managed writer `../writers/managed/vscode.ts`. The layout is the test plugin
 * (`packages/agent-harness/fixtures/vscode-test-plugin`) inside the marketplace the harness renders around a
 * plugin (`renderPluginCase` in `packages/agent-harness/src/matrix/vscode.ts`), and what `capabilities.json` records
 * (`copilotVscode.hookInstall.managed.plugin`: the plugin and marketplace names, `plugin.json`, `hooks.json`):
 *
 *   vscode-marketplace/marketplace.json                  { name: "governagents-managed", owner, plugins: [{ name: "governagents", source: "./governagents", description }] }
 *   vscode-marketplace/.claude-plugin/marketplace.json   the same document (the harness writes both places)
 *   vscode-marketplace/governagents/plugin.json          { name, version, description, author, hooks: "./hooks.json" }
 *   vscode-marketplace/governagents/hooks.json           { description, hooks: { PreToolUse: [{ matcher: "", hooks: [{ type: "command", command, timeout }] }], PostToolUse: … } }
 *
 * The hook entries come from `copilotVscode.hookInstall.managed`, never from this file: the command is
 * `/usr/bin/env -i <abs> hook copilot-vscode --timeout <n> --installed-by vscode-plugin`, `<n>` the entry's timeout
 * capped by any maximum `capabilitiesFor('copilot-vscode')` records. SessionStart, which carries the heartbeat, is
 * added only when `capabilities.json` records that the Local harness runs plugin hooks and runs SessionStart
 * (`vscodePluginSessionStart`); today it records neither, so the plugin sends no heartbeat and this has no
 * heartbeat evidence for the plugin route.
 *
 * `vscodePolicyValues(options, vscodeVersion)` gives the device policies for the tenant's options and the installed
 * VS Code, from `capabilities.json` `copilot-vscode` `enterprisePolicies`: every `default` policy (hooks on,
 * plugins on, the plugin force-enabled, our marketplace added), `ChatAllowManagedHooksOnly` only with
 * `managedHooksOnly`, `ChatAllowedMcpServers` only with `controlledMcp`, and never an escape hatch. A policy whose
 * recorded minimum VS Code version is above the installed one, whose value type no vendor page states, or whose
 * placeholder this install cannot fill, gets no value and the reason. Moved it to `@governagents/connectors`
 * (re-exported below) and delivers the values per OS (`./policy-payloads.ts`: `/etc/vscode/policy.json` on Linux,
 * written by the installer; a `com.microsoft.VSCode` profile on macOS and the registry values on Windows, generated
 * for the admin's MDM). Until they are in force, nothing makes VS Code load the plugin.
 *
 * Tier: the target is T4 (user settings cannot switch the force-enabled plugin's hook off in the Local harness).
 * Nothing here claims it: until the plugin leg on the shipped plugin records `matches`, the docs and every output
 * say T5. Open source (`packages/cli`): no tenant or database code.
 */
import { pathToFileURL } from 'node:url';
import * as path from 'node:path';
import {
  CAPABILITIES,
  COPILOT_VSCODE_HOOK_INSTALL,
  HOOK_TIMEOUT_RANGE,
  MANAGED_BINARY,
  compareRuntimeVersions,
  renderHookCommand,
  vscodeWindowsMarketplace,
  type CapabilitiesFile,
  type HookInstallEvent,
  type HookInstallModeSpec,
  type HookInstallPlugin,
} from '@governagents/connectors';
import { windowsHookBinaryProblem, windowsHookCommandLine } from '../writers/common';

/** The installed-by label every plugin entry carries (`--installed-by`), as the connector data spells it. */
export const VSCODE_PLUGIN_INSTALLED_BY = 'vscode-plugin';

/** The managed mode of `copilot-vscode` with its plugin, or a refusal naming what the connector data lacks. */
export function vscodeManagedSpec(spec: HookInstallModeSpec | undefined = COPILOT_VSCODE_HOOK_INSTALL.managed): HookInstallModeSpec & { plugin: HookInstallPlugin } {
  if (!spec?.plugin) throw new Error('copilotVscode.hookInstall.managed has no plugin');
  if (spec.command.runtime !== 'copilot-vscode') throw new Error(`the plugin entries must name hook copilot-vscode, not ${spec.command.runtime}`);
  const suffix = spec.command.suffix ?? [];
  if (!(suffix.length === 2 && suffix[0] === '--installed-by' && suffix[1] === VSCODE_PLUGIN_INSTALLED_BY)) throw new Error('the plugin entries must carry --installed-by vscode-plugin');
  return spec as HookInstallModeSpec & { plugin: HookInstallPlugin };
}

/* ------------------------------------------------------------ the record */

/** The `copilot-vscode` version entry a plugin built from `plugin.recordedFor` reads, else the newest. */
function versionEntry(record: CapabilitiesFile, version: string) {
  const versions = record.runtimes['copilot-vscode']?.versions ?? {};
  const key = versions[version] ? version : Object.keys(versions).sort(compareRuntimeVersions).at(-1);
  return key ? { version: key, entry: versions[key]! } : null;
}

/** The entry timeout: the connector's, capped by an observed maximum for the recorded VS Code version (none is recorded yet). */
export function vscodePluginTimeoutSeconds(eventTimeout: number, record: CapabilitiesFile = CAPABILITIES, version?: string): number {
  const v = versionEntry(record, version ?? vscodeManagedSpec().plugin.recordedFor);
  const max = v?.entry.hookTimeout?.maximumSeconds?.value;
  return typeof max === 'number' && max >= HOOK_TIMEOUT_RANGE.min ? Math.min(eventTimeout, Math.floor(max)) : eventTimeout;
}

/** Whether the plugin carries a SessionStart entry (the heartbeat), and why. */
export interface VscodeSessionStartRecord {
  included: boolean;
  reason: string;
}

/**
 * SessionStart goes in the plugin only when `capabilities.json` records, for the VS Code version the plugin data was
 * recorded for, both that the Local harness runs plugin hooks (`vscode.harnesses.local.hookSources.plugin.reads`
 * answered `yes` by a run) and that it runs SessionStart (a captured `payloads.SessionStart` fixture). It records
 * neither today, so the plugin has no SessionStart entry.
 */
export function vscodePluginSessionStart(record: CapabilitiesFile = CAPABILITIES, version?: string): VscodeSessionStartRecord {
  const v = versionEntry(record, version ?? vscodeManagedSpec().plugin.recordedFor);
  if (!v) return { included: false, reason: 'capabilities.json records no copilot-vscode version' };
  const reads = v.entry.vscode?.harnesses?.local?.hookSources?.plugin?.reads?.answer ?? 'unverified';
  const captured = (v.entry.payloads?.SessionStart ?? []).length > 0;
  if (reads === 'yes' && captured) return { included: true, reason: `capabilities.json records that VS Code ${v.version}'s Local harness runs plugin hooks and runs SessionStart` };
  const missing = [
    ...(reads === 'yes' ? [] : [`that the Local harness runs plugin hooks (hookSources.plugin.reads: ${reads})`]),
    ...(captured ? [] : ['a SessionStart payload from VS Code (payloads.SessionStart)']),
  ];
  return { included: false, reason: `capabilities.json (copilot-vscode ${v.version}) does not record ${missing.join(', or ')}: the plugin has no SessionStart entry, so it sends no heartbeat, and this has no heartbeat evidence for the plugin route` };
}

/** The plugin's hook events: the connector's, with SessionStart added only when the record says the Local harness runs it. */
export function vscodePluginEvents(record: CapabilitiesFile = CAPABILITIES, spec: HookInstallModeSpec = vscodeManagedSpec()): HookInstallEvent[] {
  const plugin = vscodeManagedSpec(spec).plugin;
  const events = spec.events.filter((e) => e.event !== 'SessionStart').map((e) => ({ ...e, timeoutSeconds: vscodePluginTimeoutSeconds(e.timeoutSeconds, record, plugin.recordedFor) }));
  if (vscodePluginSessionStart(record, plugin.recordedFor).included) {
    const t = spec.events[0]?.timeoutSeconds ?? HOOK_TIMEOUT_RANGE.min;
    events.push({ event: 'SessionStart', timeoutSeconds: vscodePluginTimeoutSeconds(t, record, plugin.recordedFor) });
  }
  return events;
}

/* ------------------------------------------------------------ the files */

export interface VscodePluginFile {
  /** The real absolute path (under `marketplaceDir`). */
  path: string;
  /** Relative to `marketplaceDir`. */
  relative: string;
  role: 'marketplace' | 'manifest' | 'hooks';
  text: string;
}

export interface VscodePluginBuild {
  /** `<plugin>@<marketplace>`: what `ChatEnabledPlugins` names. */
  pluginId: string;
  plugin: string;
  marketplace: string;
  marketplaceDir: string;
  /** `file:///usr/local/lib/governagents/vscode-marketplace`: what `ChatExtraMarketplaces` names. */
  marketplaceUri: string;
  /** The VS Code version the plugin data was recorded for (`plugin.recordedFor`). */
  recordedFor: string;
  /** The hook commands, one per event, in order. */
  commands: Array<{ event: string; command: string; timeoutSeconds: number }>;
  sessionStart: VscodeSessionStartRecord;
  files: VscodePluginFile[];
}

const json = (doc: unknown) => `${JSON.stringify(doc, null, 2)}\n`;

/**
 * The plugin's files: the marketplace manifest (in both places the harness writes it), `plugin.json` and
 * `hooks.json`, for the managed binary and this build's version. Pure.
 *
 * Its commands name the quoted
 * machine-wide `governagents.exe` in the quoted form (`"<exe>" hook copilot-vscode --timeout <n> --installed-by
 * vscode-plugin`, no `/usr/bin/env -i`): VS Code's hooks reference names no Windows shell for `command`, and the quoted
 * form runs as the program and its words under cmd.exe and Git Bash (capabilities.json copilot-vscode finding
 * `windows-plugin-command`, unverified until the Windows capture). Every other key is the same as on Linux and macOS.
 */
export function vscodePluginFiles(input: { binaryPath?: string; version: string; record?: CapabilitiesFile; spec?: HookInstallModeSpec; windows?: { programFiles: string } }): VscodePluginBuild {
  const spec = vscodeManagedSpec(input.spec);
  const record = input.record ?? CAPABILITIES;
  const binary = input.binaryPath ?? MANAGED_BINARY;
  const p = spec.plugin;
  if (!path.posix.isAbsolute(p.marketplaceDir)) throw new Error(`the marketplace directory must be absolute, not ${p.marketplaceDir}`);
  if (!/^[A-Za-z0-9._-]+$/.test(p.name) || !/^[A-Za-z0-9._-]+$/.test(p.marketplace)) throw new Error('the plugin and marketplace names must be plain words');
  if (!/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/.test(input.version)) throw new Error(`the plugin version must be a version string, not ${JSON.stringify(input.version)}`);
  // The hooks file the connector data names must be the plugin's own hooks file.
  if (spec.file.path !== path.posix.join(p.marketplaceDir, p.name, p.hooksFile)) throw new Error(`${spec.file.path} is not ${p.name}/${p.hooksFile} in ${p.marketplaceDir}`);
  // The Windows marketplace, and the quoted form of the machine-wide governagents.exe.
  const win = input.windows ? vscodeWindowsMarketplace(input.windows.programFiles) : null;
  if (win) { const problem = windowsHookBinaryProblem(binary); if (problem) throw new Error(problem); }
  const marketplaceDir = win ? win.dir : p.marketplaceDir;
  const join = (...parts: string[]) => (win ? path.win32.join(...parts) : path.posix.join(...parts));
  const commandFor = (timeoutSeconds: number) => (win ? windowsHookCommandLine(binary, ['hook', spec.command.runtime, '--timeout', String(timeoutSeconds), ...(spec.command.suffix ?? [])]) : renderHookCommand(spec.command, timeoutSeconds, binary));

  const events = vscodePluginEvents(record, spec);
  const commands = events.map((e) => ({ event: e.event, command: commandFor(e.timeoutSeconds), timeoutSeconds: e.timeoutSeconds }));
  const hooks: Record<string, unknown[]> = {};
  events.forEach((e, i) => {
    const entry: Record<string, unknown> = {};
    if (spec.shape.entryType) entry.type = spec.shape.entryType;
    entry[spec.shape.commandKey] = commands[i]!.command;
    entry[spec.shape.timeoutKey] = e.timeoutSeconds;
    for (const [k, v] of Object.entries(e.fields ?? {})) entry[k] = v;
    (hooks[e.event] ??= []).push(e.matcher === undefined ? { hooks: [entry] } : { matcher: e.matcher, hooks: [entry] });
  });
  const market = { name: p.marketplace, owner: { name: 'Govern Agents' }, plugins: [{ name: p.name, source: `./${p.name}`, description: 'The Govern Agents hook for VS Code agent mode, laid down by governagents install --managed.' }] };
  const manifest = { name: p.name, version: input.version, description: 'Govern Agents checks VS Code agent mode tool calls against your workspace policies (governagents hook copilot-vscode). Installed and force-enabled by your organization.', author: { name: 'Govern Agents' }, hooks: `./${p.hooksFile}` };
  const hooksDoc = { description: 'Govern Agents managed hooks: every entry runs governagents hook copilot-vscode, labelled --installed-by vscode-plugin. Written by governagents install --managed; do not edit.', hooks };
  const file = (relative: string, role: VscodePluginFile['role'], doc: unknown): VscodePluginFile => ({ path: join(marketplaceDir, ...relative.split('/')), relative, role, text: json(doc) });
  return {
    pluginId: `${p.name}@${p.marketplace}`,
    plugin: p.name,
    marketplace: p.marketplace,
    marketplaceDir,
    marketplaceUri: win ? win.uri : pathToFileURL(p.marketplaceDir).href,
    recordedFor: p.recordedFor,
    commands,
    sessionStart: vscodePluginSessionStart(record, p.recordedFor),
    files: [
      file('marketplace.json', 'marketplace', market),
      file('.claude-plugin/marketplace.json', 'marketplace', market),
      file(path.posix.join(p.name, p.manifest), 'manifest', manifest),
      file(path.posix.join(p.name, p.hooksFile), 'hooks', hooksDoc),
    ],
  };
}

/* ------------------------------------------------------ the policy values */

/**
 * The device-policy values (the `vscodePolicyValues`, `enterprisePoliciesFor`, `policyValueLines` and their types)
 * live in `@governagents/connectors` (`vscode-policy-values.ts`), so `GET /fleet/mdm-payloads` builds the same
 * payloads as the installer; they are re-exported here unchanged for the CLI.
 */
export {
  enterprisePoliciesFor,
  policyValueLines,
  vscodePolicyValues,
  type VscodePolicyOptions,
  type VscodePolicyValue,
  type VscodePolicyValues,
  type VscodePolicyWithheld,
} from '@governagents/connectors';
