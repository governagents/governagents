/**
 * linuxPolicyJson(values)                 our keys for `/etc/vscode/policy.json`: one flat JSON object keyed by policy
 *                                           name. The managed installer merges them into the file itself on Linux
 *                                           (`packages/cli/src/writers/managed/vscode.ts`).
 *   macosProfile(values, { tenantSlug })    a `.mobileconfig` whose one payload has the VS Code preference domain as its
 *                                           PayloadType and the policies as its keys, as VS Code's own sample profile
 *                                           is built; the profile and payload identifiers and UUIDs depend on the
 *                                           tenant slug alone, so a redeploy replaces the profile instead of adding a
 *                                           second one. The admin's MDM installs it (the installer writes no profile).
 *   windowsRegistry(values)                 the values under `HKLM\Software\Policies\Microsoft\VSCode`, typed per the
 *                                           vscode.admx (a boolean as REG_DWORD 1 or 0, an object as REG_MULTI_SZ
 *                                           holding its JSON), as a `.reg` file and as a list of hive, key, name, type
 *                                           and data for Intune or Group Policy. We
 *                                           ship no ADMX of our own.
 *
 * Names, value types and minimum versions come from `capabilities.json` `copilot-vscode` `enterprisePolicies`;
 * how a type is encoded at each OS comes from the location's `valueEncoding` there (read from VS Code's own policy
 * generator and readers), never from this file. A value whose type has no recorded encoding at a location is not
 * written there, and the payload says so (`withheld`). No payload carries `ChatAllowManagedHooksOnly` unless the tenant
 * opted in (`managedHooksOnly`), nor an escape hatch.
 *
 * `vscodeMdmPayloads(options)` builds the four downloads for a workspace's options, and `fleetMdmPayloads` adds them to
 * the list (`managedMdmPayloads`), for `governagents install --managed --print-mdm` and `GET /fleet/mdm-payloads`.
 *
 * Pure (`pnpm lint:oss`): no I/O.
 */
import { createHash } from 'node:crypto';
import { CAPABILITIES, type CapabilitiesFile, type CapabilityOs } from './capabilities';
import { MDM_NOT_TENANT_SPECIFIC, managedMdmPayloads, plistXml, type MdmJson, type MdmJsonObject, type MdmPayload, type MdmPayloadOptions, type MdmPayloads } from './managed-mdm';
import type { VscodePolicyEncoding, VscodePolicyLocation } from './vscode-capabilities';
import { enterprisePoliciesFor, vscodePolicyValues, vscodeWindowsMarketplace, WINDOWS_DEFAULT_PROGRAM_FILES, type VscodePolicyOptions, type VscodePolicyValue, type VscodePolicyValues } from './vscode-policy-values';
import { WINDOWS_PACKAGE_EXE, windowsDeploymentPayloads, type WindowsDeploymentOptions } from './windows-deployment';

/** The part of `vscodePolicyValues`' answer a payload is built from. */
export type VscodePayloadValues = Pick<VscodePolicyValues, 'values' | 'recordedFor' | 'locations'>;

/** A value one OS's payload does not carry, and why. */
export interface VscodePayloadWithheld {
  name: string;
  reason: string;
}

/** The Windows registry hive the policies are written under: Computer Configuration, which VS Code reads before HKCU. */
export const VSCODE_REGISTRY_HIVE = 'HKLM' as const;
const HIVE_LONG = 'HKEY_LOCAL_MACHINE';

/** The profile's reverse-DNS identifier for a tenant: the same on every generation, so a redeploy replaces it. */
export const vscodeProfileIdentifier = (tenantSlug: string) => `com.governagents.vscode-policies.${tenantSlug}`;

const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

/** The values that may go into a device payload: never the managed-hooks-only policy without its opt-in, never an escape hatch. */
function deliverable(values: VscodePayloadValues): VscodePolicyValue[] {
  return values.values.filter((v) => !(v.role === 'managed-hooks-only' && v.from !== 'managedHooksOnly') && v.role !== 'escape-hatch');
}

/** Each value with the encoding its type has at `os`, or the reason it has none. */
function encoded(values: VscodePayloadValues, os: CapabilityOs, kind: VscodePolicyLocation['kind']): { location: VscodePolicyLocation; values: Array<{ v: VscodePolicyValue; encoding: VscodePolicyEncoding }>; withheld: VscodePayloadWithheld[] } {
  const location = values.locations[os];
  if (!location) throw new Error(`capabilities.json records no ${os} location for the VS Code policies (copilot-vscode ${values.recordedFor} enterprisePolicies.locations)`);
  if (location.kind !== kind) throw new Error(`the ${os} location is a ${location.kind}, not a ${kind}`);
  const out: Array<{ v: VscodePolicyValue; encoding: VscodePolicyEncoding }> = [];
  const withheld: VscodePayloadWithheld[] = [];
  for (const v of deliverable(values)) {
    const encoding = location.valueEncoding?.[v.valueType as 'boolean' | 'object' | 'array'];
    if (!encoding) withheld.push({ name: v.name, reason: `capabilities.json records no ${v.valueType} encoding for the ${os} location (${location.path}), so ${v.name} is not written there` });
    else out.push({ v, encoding });
  }
  return { location, values: out, withheld };
}

/* ------------------------------------------------------------------ Linux */

export interface VscodeLinuxPolicyJson {
  /** `/etc/vscode/policy.json` (the recorded location). */
  path: string;
  /** The first VS Code version that reads the file. */
  minimumVersion: string | null;
  /** Our keys, as the file holds them. */
  policies: MdmJsonObject;
  /** `policies` as a file of its own (pretty JSON, a newline at the end). */
  text: string;
  withheld: VscodePayloadWithheld[];
}

/** Our keys for `/etc/vscode/policy.json`: a flat object keyed by policy name. */
export function linuxPolicyJson(values: VscodePayloadValues): VscodeLinuxPolicyJson {
  const e = encoded(values, 'linux', 'file');
  const policies: MdmJsonObject = {};
  for (const { v, encoding } of e.values) {
    if (encoding !== 'json') throw new Error(`${v.name}: ${encoding} is not a policy-file encoding`);
    policies[v.name] = structuredClone(v.value) as MdmJson;
  }
  return { path: e.location.path, minimumVersion: e.location.minimumVersion, policies, text: `${JSON.stringify(policies, null, 2)}\n`, withheld: e.withheld };
}

/* ------------------------------------------------------------------ macOS */

/** RFC 4122 name-based UUID, version 5 (SHA-1), in the URL namespace: the same name always gives the same UUID. */
export function uuidV5(name: string): string {
  const ns = Buffer.from('6ba7b8119dad11d180b400c04fd430c8', 'hex');
  const h = createHash('sha1').update(ns).update(name, 'utf8').digest().subarray(0, 16);
  h[6] = (h[6]! & 0x0f) | 0x50;
  h[8] = (h[8]! & 0x3f) | 0x80;
  const x = h.toString('hex').toUpperCase();
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

export interface VscodeMacosProfile {
  /** The preference domain the payload's PayloadType names (the recorded location's path). */
  domain: string;
  /** Whether a vendor page documents the domain (false: the plan names it; confirm it from the sample profile). */
  domainDocumented: boolean;
  minimumVersion: string | null;
  identifiers: { profile: string; profileUuid: string; payload: string; payloadUuid: string };
  /** The policies as the payload holds them (an object policy as its JSON in a string). */
  policies: MdmJsonObject;
  /** The `.mobileconfig` (an XML property list). */
  text: string;
  withheld: VscodePayloadWithheld[];
}

/**
 * A `.mobileconfig` for the admin's MDM: one payload whose PayloadType is the VS Code preference domain and whose keys
 * are the policies (a boolean as `<true/>`, an object as a `<string>` holding its JSON, as VS Code's sample profile has
 * them). The identifiers and UUIDs depend on `tenantSlug` alone.
 */
export function macosProfile(values: VscodePayloadValues, opts: { tenantSlug: string }): VscodeMacosProfile {
  if (!SLUG.test(opts.tenantSlug)) throw new Error(`${JSON.stringify(opts.tenantSlug)} is not a workspace slug`);
  const e = encoded(values, 'darwin', 'configuration-profile');
  const policies: MdmJsonObject = {};
  for (const { v, encoding } of e.values) {
    if (/^Payload/.test(v.name)) throw new Error(`${v.name} would clash with a profile key`);
    if (encoding === 'plist-boolean') {
      if (typeof v.value !== 'boolean') throw new Error(`${v.name} is recorded as a boolean but its value is not one`);
      policies[v.name] = v.value;
    } else if (encoding === 'plist-string-json') {
      policies[v.name] = JSON.stringify(v.value);
    } else throw new Error(`${v.name}: ${encoding} is not a profile encoding`);
  }
  const profile = vscodeProfileIdentifier(opts.tenantSlug);
  const identifiers = {
    profile,
    profileUuid: uuidV5(`swayantra:vscode-policies:${opts.tenantSlug}:profile`),
    payload: `${profile}.${e.location.path}`,
    payloadUuid: uuidV5(`swayantra:vscode-policies:${opts.tenantSlug}:payload:${e.location.path}`),
  };
  const doc: MdmJsonObject = {
    PayloadContent: [{
      PayloadDisplayName: 'Visual Studio Code: Govern Agents policies',
      PayloadIdentifier: identifiers.payload,
      PayloadType: e.location.path,
      PayloadUUID: identifiers.payloadUuid,
      PayloadVersion: 1,
      ...policies,
    }],
    PayloadDescription: `Force-enables the Govern Agents VS Code agent plugin with hooks on for the ${opts.tenantSlug} workspace (${Object.keys(policies).join(', ')}). Generated by Govern Agents from the workspace's VS Code coverage options; deploy it again after they change.`,
    PayloadDisplayName: `Govern Agents VS Code policies (${opts.tenantSlug})`,
    PayloadIdentifier: identifiers.profile,
    PayloadOrganization: 'Govern Agents',
    PayloadType: 'Configuration',
    PayloadUUID: identifiers.profileUuid,
    PayloadVersion: 1,
    TargetDeviceType: 5,
  };
  return { domain: e.location.path, domainDocumented: e.location.documented, minimumVersion: e.location.minimumVersion, identifiers, policies, text: plistXml(doc), withheld: e.withheld };
}

/* ---------------------------------------------------------------- Windows */

export interface VscodeRegistryValue {
  hive: typeof VSCODE_REGISTRY_HIVE;
  /** `Software\Policies\Microsoft\VSCode` (the recorded location). */
  key: string;
  name: string;
  type: 'REG_DWORD' | 'REG_MULTI_SZ';
  /** REG_DWORD: 1 or 0. REG_MULTI_SZ: the strings (one: the value's JSON). */
  data: number | string[];
}

export interface VscodeWindowsRegistry {
  hive: typeof VSCODE_REGISTRY_HIVE;
  key: string;
  minimumVersion: string | null;
  values: VscodeRegistryValue[];
  /** A registration file (`Windows Registry Editor Version 5.00`, CRLF line ends) setting the same values. */
  reg: string;
  withheld: VscodePayloadWithheld[];
}

/** UTF-16LE bytes of each string, each ended by a null, the list ended by one more (REG_MULTI_SZ), as `.reg` hex. */
function multiSzHex(strings: readonly string[]): string[] {
  const bytes: number[] = [];
  for (const s of strings) {
    if (s.includes('\0')) throw new Error('a REG_MULTI_SZ string cannot hold a null');
    for (const b of Buffer.from(s, 'utf16le')) bytes.push(b);
    bytes.push(0, 0);
  }
  bytes.push(0, 0);
  return bytes.map((b) => b.toString(16).padStart(2, '0'));
}

/** One `.reg` line, wrapped as regedit writes long hex data (`,\` and a two-space indent). */
function regLine(name: string, v: VscodeRegistryValue): string {
  if (!/^[A-Za-z0-9]+$/.test(name)) throw new Error(`${name} is not a registry value name this file writes`);
  if (v.type === 'REG_DWORD') return `"${name}"=dword:${(v.data as number).toString(16).padStart(8, '0')}`;
  const hex = multiSzHex(v.data as string[]);
  const lines: string[] = [];
  for (let i = 0; i < hex.length; i += 25) lines.push(hex.slice(i, i + 25).join(','));
  return `"${name}"=hex(7):${lines.join(',\\\r\n  ')}`;
}

/** The registry values under `HKLM\Software\Policies\Microsoft\VSCode`, typed per the vscode.admx, and the same as a `.reg` file. */
export function windowsRegistry(values: VscodePayloadValues): VscodeWindowsRegistry {
  const e = encoded(values, 'windows', 'registry');
  const key = e.location.path;
  const out: VscodeRegistryValue[] = [];
  for (const { v, encoding } of e.values) {
    if (encoding === 'reg-dword') {
      if (typeof v.value !== 'boolean') throw new Error(`${v.name} is recorded as a boolean but its value is not one`);
      out.push({ hive: VSCODE_REGISTRY_HIVE, key, name: v.name, type: 'REG_DWORD', data: v.value ? 1 : 0 });
    } else if (encoding === 'reg-multi-sz-json') {
      out.push({ hive: VSCODE_REGISTRY_HIVE, key, name: v.name, type: 'REG_MULTI_SZ', data: [JSON.stringify(v.value)] });
    } else throw new Error(`${v.name}: ${encoding} is not a registry encoding`);
  }
  const reg = ['Windows Registry Editor Version 5.00', '', `[${HIVE_LONG}\\${key}]`, ...out.map((v) => regLine(v.name, v)), ''].join('\r\n');
  return { hive: VSCODE_REGISTRY_HIVE, key, minimumVersion: e.location.minimumVersion, values: out, reg: `${reg}\r\n`, withheld: e.withheld };
}

/* --------------------------------------------------------------- payloads */

/** What `vscodeMdmPayloads` needs: the workspace (its slug names the profile) and its VS Code coverage options. */
export interface VscodeMdmOptions extends VscodePolicyOptions {
  tenantSlug: string;
  /** The VS Code the payloads are for; default the newest version `capabilities.json` records the policies for. */
  vscodeVersion?: string | null;
  record?: CapabilitiesFile;
}

/** What the VS Code payloads were generated with (`MdmPayloads.vscode`). */
export interface VscodeMdmSummary {
  tenantSlug: string;
  managedHooksOnly: boolean;
  controlledMcp: boolean;
  /** The `copilot-vscode` version whose `enterprisePolicies` were read. */
  recordedFor: string;
  /** The VS Code the values were computed for. */
  vscodeVersion: string | null;
  /** The policies the payloads set, and the ones no payload sets (with the reason). */
  policies: string[];
  withheld: Array<{ name: string; from: string; reason: string }>;
  /** The opt-in policies these payloads do not set (their option is off, or their value is withheld): where an earlier deployment set one, set it to Not Configured. */
  notConfigured: string[];
  redeploy: string;
}

export const VSCODE_MDM_REDEPLOY =
  'When the workspace\'s VS Code coverage options change (GET /fleet/vscode-coverage), download the VS Code payloads again and redeploy them: the profile and the registry values hold the options they were generated with. On Linux the managed installer writes /etc/vscode/policy.json itself, from the options of its last run that enrolled an account.';

const REG_SOURCES = (l: VscodePolicyLocation) => [l.source, ...(l.valueEncoding?.sources ?? [])];

/** The four VS Code downloads for a workspace's options (`--print-mdm`, `GET /fleet/mdm-payloads`). */
export function vscodeMdmPayloads(options: VscodeMdmOptions): { values: VscodePolicyValues; summary: VscodeMdmSummary; payloads: MdmPayload[] } {
  const record = options.record ?? CAPABILITIES;
  const version = options.vscodeVersion === undefined ? enterprisePoliciesFor(null, record).version : options.vscodeVersion;
  const values = vscodePolicyValues({ managedHooksOnly: options.managedHooksOnly === true, controlledMcp: options.controlledMcp === true, mcpUrl: options.mcpUrl, ...(options.binaryPath ? { binaryPath: options.binaryPath } : {}) }, version, record);
  const linux = linuxPolicyJson(values);
  const mac = macosProfile(values, { tenantSlug: options.tenantSlug });
  // The Windows values name the Windows managed install's marketplace and binary (under the default
  // FOLDERID_ProgramFiles, C:\Program Files; the installer itself writes them from the known folder it reads).
  const winValues = vscodePolicyValues({ managedHooksOnly: options.managedHooksOnly === true, controlledMcp: options.controlledMcp === true, mcpUrl: options.mcpUrl, binaryPath: `${WINDOWS_DEFAULT_PROGRAM_FILES}\\GovernAgents\\governagents.exe`, marketplaceUri: vscodeWindowsMarketplace().uri }, version, record);
  const win = windowsRegistry(winValues);
  const policies = record.runtimes['copilot-vscode']!.versions[values.recordedFor]!.enterprisePolicies!.policies;
  const set = new Set(values.values.map((v) => v.name));
  const summary: VscodeMdmSummary = {
    tenantSlug: options.tenantSlug,
    managedHooksOnly: options.managedHooksOnly === true,
    controlledMcp: options.controlledMcp === true,
    recordedFor: values.recordedFor,
    vscodeVersion: values.vscodeVersion,
    policies: values.values.map((v) => v.name),
    withheld: values.withheld.map((w) => ({ name: w.name, from: w.from, reason: w.reason })),
    notConfigured: policies.filter((p) => p.use === 'opt-in' && !set.has(p.name)).map((p) => p.name),
    redeploy: VSCODE_MDM_REDEPLOY,
  };
  const forVersion = `Generated for VS Code ${values.vscodeVersion ?? 'of any version'} from the policies capabilities.json records for VS Code ${values.recordedFor}; VS Code applies a policy only from the minimum version recorded for it`;
  const optionsText = `the workspace's options: managedHooksOnly ${summary.managedHooksOnly ? 'on' : 'off'}, controlledMcp ${summary.controlledMcp ? 'on' : 'off'}`;
  const withheldText = (w: VscodePayloadWithheld[]) => {
    const all = [...values.withheld.map((x) => `${x.name} (${x.from}): ${x.reason}`), ...w.map((x) => `${x.name}: ${x.reason}`)];
    return all.length ? ` Not set: ${all.join('; ')}.` : '';
  };
  const winList = { format: 1, hive: win.hive, key: win.key, minimumVersion: win.minimumVersion, values: win.values, notConfigured: summary.notConfigured, withheld: win.withheld };
  const payloads: MdmPayload[] = [
    {
      id: 'vscode.linux-policy-json', runtime: 'copilot-vscode', os: 'linux', format: 'json',
      filename: 'policy.json', mediaType: 'application/json', target: { path: linux.path },
      content: linux.text,
      description: `VS Code device policies for ${linux.path} (VS Code ${linux.minimumVersion ?? '?'} and later on Linux), ${optionsText}: ${Object.keys(linux.policies).join(', ')}. The managed installer (governagents install --managed) merges these keys into ${linux.path} itself, root-owned and 0644, keeping every other key; use this file only on a machine you configure another way, and add the keys to a policy.json you already ship rather than replacing it. ${forVersion}.${withheldText(linux.withheld)}`,
      sources: [...REG_SOURCES(values.locations.linux!)],
    },
    {
      id: 'vscode.macos-mobileconfig', runtime: 'copilot-vscode', os: 'darwin', format: 'mobileconfig',
      filename: `governagents-vscode-${options.tenantSlug}.mobileconfig`, mediaType: 'application/x-apple-aspen-config', target: { domain: mac.domain },
      content: mac.text,
      description: `A configuration profile for your MDM (Jamf, Intune or another; VS Code ${mac.minimumVersion ?? '?'} and later on macOS), ${optionsText}: one ${mac.domain} payload with ${Object.keys(mac.policies).join(', ')}. Its identifiers stay the same for this workspace (${mac.identifiers.profile}), so deploying it again replaces the installed profile. The managed installer writes no profile: installing it is the MDM's job, and governagents doctor reports whether the policies are in force.${mac.domainDocumented ? '' : ` The preference domain ${mac.domain} is the one the plan names; VS Code's own sample profile uses the app's bundle identifier as PayloadType, so confirm it against the sample .mobileconfig in Visual Studio Code.app/Contents/Resources/app/policies before you deploy.`} If your MDM already delivers a ${mac.domain} profile, add these keys to it instead of deploying a second profile for the same domain. ${forVersion}.${withheldText(mac.withheld)}`,
      sources: [...REG_SOURCES(values.locations.darwin!)],
    },
    {
      id: 'vscode.windows-reg', runtime: 'copilot-vscode', os: 'windows', format: 'reg',
      filename: 'governagents-vscode.reg', mediaType: 'text/plain', target: { registryKey: `${win.hive}\\${win.key}` },
      content: win.reg,
      description: `The same policies as registry values under ${win.hive}\\${win.key} (VS Code ${win.minimumVersion ?? '?'} and later on Windows), typed as the vscode.admx that ships with VS Code types them (a boolean as REG_DWORD 1 or 0, an object as REG_MULTI_SZ holding its JSON), ${optionsText}. The marketplace they name is the Windows managed install's (${vscodeWindowsMarketplace().dir}, the default Program Files folder); the Windows managed installer writes these values itself, so use this file only on a machine you configure another way. Govern Agents ships no ADMX of its own. ${forVersion}.${withheldText(win.withheld)}`,
      sources: [...REG_SOURCES(values.locations.windows!)],
    },
    {
      id: 'vscode.windows-registry-values', runtime: 'copilot-vscode', os: 'windows', format: 'json',
      filename: 'governagents-vscode-registry.json', mediaType: 'application/json', target: { registryKey: `${win.hive}\\${win.key}` },
      content: `${JSON.stringify(winList, null, 2)}\n`,
      description: `The registry values as a list of hive, key, name, type and data, for an Intune or Group Policy deployment that sets VS Code policy itself (the Windows managed installer writes the same list), ${optionsText}. notConfigured names the opt-in policies this list does not set (their option is off, or their value is withheld): set them to Not Configured where an earlier deployment set them. ${forVersion}.`,
      sources: [...REG_SOURCES(values.locations.windows!)],
    },
  ];
  return { values, summary, payloads };
}

/** Options for `fleetMdmPayloads`: the options, and the workspace's VS Code options when the payloads are for one. */
export interface FleetMdmPayloadOptions extends MdmPayloadOptions {
  vscode?: VscodeMdmOptions;
  /** The Windows managed install's deployment files for a workspace (pinned by the CLI's package build only). */
  windows?: WindowsDeploymentOptions;
}

/** The payloads (`managedMdmPayloads`) and, for a workspace, the four VS Code payloads and the Windows deployment files. */
export function fleetMdmPayloads(options: FleetMdmPayloadOptions = {}): MdmPayloads {
  const { windows, ...rest } = options;
  const all = fleetMdmPayloadsWithoutWindows(rest);
  if (!windows) return all;
  return {
    ...all,
    payloads: [...all.payloads, ...windowsDeploymentPayloads(windows)],
    notes: [
      ...all.notes,
      windows.release
        ? `The Windows deployment files deploy ${WINDOWS_PACKAGE_EXE} (pinned by its SHA-256 and Authenticode publisher) through an Intune Win32 app or a Group Policy computer startup script; README.md says how. The fleet token is a separate file, only when it was passed.`
        : `The Windows deployment files carry no release pin here (the console has no binary to vouch for): build the package folder with governagents install --managed --print-mdm --os windows --out <folder> --binary <${WINDOWS_PACKAGE_EXE}>, which copies the signed binary in and pins it. They never carry a fleet token.`,
    ],
  };
}

function fleetMdmPayloadsWithoutWindows(options: Omit<FleetMdmPayloadOptions, 'windows'>): MdmPayloads {
  const { vscode, ...base } = options;
  const all = managedMdmPayloads(base);
  if (!vscode) return all;
  const v = vscodeMdmPayloads(vscode.binaryPath || !base.binary ? vscode : { ...vscode, binaryPath: base.binary });
  return {
    ...all,
    payloads: [...all.payloads, ...v.payloads],
    notes: [
      ...all.notes.map((n) => n.replace(MDM_NOT_TENANT_SPECIFIC, 'the Claude Code and Codex payloads are not tenant-specific.')),
      `The VS Code payloads force-enable the Govern Agents plugin, which the managed installer lays down at /usr/local/lib/governagents/vscode-marketplace; they carry the ${vscode.tenantSlug} workspace's VS Code coverage options. ${VSCODE_MDM_REDEPLOY}`,
      'No VS Code tier is claimed from these payloads: VS Code is T5 until the plugin leg measures the shipped plugin with them installed.',
    ],
    vscode: v.summary,
  };
}
