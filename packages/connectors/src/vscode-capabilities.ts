/**
 * The VS Code record: what VS Code agent mode does with
 * hooks, per VS Code version, per harness and hook source, under
 * `capabilities.json` `runtimes['copilot-vscode'].versions[<VS Code version>].vscode`.
 *
 *   extension     the GitHub Copilot Chat version of the last leg run on this VS Code
 *                 version (null until a run records one); its fixtures are filed under
 *                 `test/fixtures/copilot-vscode/<VS Code version>-<extension version>/`
 *   harnesses     `local` (the Local harness) and `agent-host` (the Copilot Agent Host,
 *                 VS Code 1.142+): the hook timeout, and per hook source whether the
 *                 harness reads it (`reads`) and what the call did when a hook from it
 *                 crashed, timed out or printed invalid output (`onFailure`). `onFailure`
 *                 is a summary the leg writes from `failureModes` (the per-event detail):
 *                 `proceeds` if any event proceeded, `blocks` only if every one blocked.
 *   agentHost     the routing rule that sends agent sessions to the Agent Host, the
 *                 Copilot managed-settings file per OS, what the leg writes there to
 *                 route, the escape hatch, and whether the leg's sessions were routed
 *   leg           the setting and policy names the leg writes, from VS Code's docs for
 *                 this version: the leg reads them from here, never from its own code
 *
 * As everywhere in the record, nothing is assumed: an answer is observed (with the OS,
 * the date and `measuredBy`) or `unverified` with the reason, and what the vendor
 * documents sits beside it (`documented`) without replacing it. Guarantee table: the Local
 * harness lets a call proceed when the hook crashes, times out or prints invalid output;
 * the Agent Host is "per 0.8". No tier is derived from this record (`guarantees.ts`
 * reads `failureModes` and `matrixRuns` only).
 *
 * Types only from `./capabilities` (this module is imported by it, so a value import
 * would be circular); the observation checks are passed in. Pure (`pnpm lint:oss`).
 */
import type { CapabilityOs, InstallMode, Observation, SecondsObservation, VscodeHarness } from './capabilities';

/** The hook sources the record names. `custom-location` is a file added through `chat.hookFilesLocations`. */
export const VSCODE_HOOK_SOURCES = ['project', 'user', 'custom-location', 'claude-settings', 'plugin', 'policy-d'] as const;
export type VscodeHookSource = (typeof VSCODE_HOOK_SOURCES)[number];

/** The failures records per harness and hook source. */
export const VSCODE_SOURCE_FAILURES = ['crash', 'timeout', 'invalid-output'] as const;
export type VscodeSourceFailure = (typeof VSCODE_SOURCE_FAILURES)[number];

export const VSCODE_ANSWERS = ['yes', 'no', 'unverified'] as const;
export type VscodeAnswer = (typeof VSCODE_ANSWERS)[number];

/** A yes/no question a leg run settles, with what the vendors document beside it. */
export interface VscodeQuestion {
  answer: VscodeAnswer;
  os: CapabilityOs | null;
  date: string;
  /** Required while `unverified`. */
  reason?: string;
  evidence?: string;
  /** The step whose run answered it. Required once answered. */
  measuredBy?: string;
  /** `disputed` when the vendors' documents disagree. Never an observation. */
  documented?: { answer: 'yes' | 'no' | 'disputed'; source: string; note?: string };
  note?: string;
}

export interface VscodeHookSourceRecord {
  /** Where the source lives: `~/`-relative, workspace-relative, absolute, or how it is reached (a plugin). */
  location: string;
  /** The `failureModes` install mode the matrix files this source's cells under; null when the matrix does not install it. */
  install: InstallMode | null;
  /** Whether the harness runs hooks from this source. */
  reads: VscodeQuestion;
  /** What the call did when a hook from this source failed, summarised from `failureModes`. */
  onFailure: Record<VscodeSourceFailure, Observation>;
  /** `<url> (read YYYY-MM-DD)`: where the location is documented. */
  source: string;
  note?: string;
}

export interface VscodeHarnessRecord {
  /** The first VS Code version with this harness (the Agent Host: 1.142). */
  minimumVersion?: string;
  hookTimeout: { key: string; defaultSeconds: SecondsObservation; source: string };
  hookSources: Partial<Record<VscodeHookSource, VscodeHookSourceRecord>>;
  notes?: string[];
}

export interface VscodeAgentHostRecord {
  /** How VS Code routes agent sessions to the Agent Host, in the vendor's words. */
  rule: string;
  /** The Copilot managed-settings file, per OS (shared with Copilot CLI: `copilotCli.hookInstall.managed`). */
  managedSettingsFile: Partial<Record<CapabilityOs, string>>;
  /** The managed-settings content the leg writes to route sessions: one documented trigger. */
  routeWith: Record<string, unknown>;
  /** The escape hatch: a managed setting that keeps Local the default. The leg never sets it; each run records that it was not set. */
  escapeHatch: { setting: string; minimumVersion: string; source: string };
  /** Whether the leg's Agent Host sessions went to the Agent Host. */
  routed: VscodeQuestion;
  source: string;
  notes?: string[];
}

/** The names the leg writes, per role, for one VS Code version. */
export interface VscodeLegNames {
  /** User settings: the leg's own (auto-approval, hook locations) and the switch-off attempts'. */
  userSettings: { useHooks: string; hookFilesLocations: string; pluginsEnabled: string; enabledPlugins: string; autoApprove: string };
  /** Device policies the plugin leg writes. `allowManagedHooksOnly` is written only in its own case, never by default. */
  policies: { hooks: string; pluginsEnabled: string; enabledPlugins: string; extraMarketplaces: string; allowManagedHooksOnly: string };
  /** VS Code's device-policy file, per OS (Linux has a file; macOS and Windows use profiles and the registry). */
  policyFile: Partial<Record<CapabilityOs, string>>;
  /** Launch arguments the leg passes to every VS Code it starts. */
  launchArgs: string[];
  source: string;
  notes?: string[];
}

export interface VscodeVersionRecord {
  extension: string | null;
  harnesses: Record<VscodeHarness, VscodeHarnessRecord>;
  agentHost: VscodeAgentHostRecord;
  leg: VscodeLegNames;
}

type Check = (v: unknown, at: string, errors: string[], opts?: { requireMeasuredBy?: boolean }) => void;

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const OSES = ['linux', 'darwin', 'windows'];
const INSTALLS = ['user', 'project', 'managed'];
const HARNESSES = ['local', 'agent-host'];
const SETTING = /^[A-Za-z][A-Za-z0-9.]*$/;
const POLICY = /^[A-Z][A-Za-z0-9]*$/;
const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown) => typeof v === 'string' && v.trim() !== '';

function checkQuestion(q: unknown, at: string, errors: string[]): void {
  if (!isObject(q)) { errors.push(`${at} must be an object`); return; }
  if (!(VSCODE_ANSWERS as readonly unknown[]).includes(q.answer)) errors.push(`${at}.answer must be one of ${VSCODE_ANSWERS.join(', ')}`);
  if (typeof q.date !== 'string' || !DATE.test(q.date)) errors.push(`${at}.date must be YYYY-MM-DD`);
  const pending = q.answer === 'unverified';
  if (q.os === null) { if (!pending) errors.push(`${at}.os must name the OS an answer was observed on`); }
  else if (!OSES.includes(q.os as string)) errors.push(`${at}.os must be one of ${OSES.join(', ')} or null`);
  if (pending && !text(q.reason)) errors.push(`${at}.reason is required while unverified`);
  if (!pending && !text(q.measuredBy)) errors.push(`${at}.measuredBy is required once answered`);
  for (const k of ['reason', 'evidence', 'measuredBy', 'note'] as const) if (q[k] !== undefined && typeof q[k] !== 'string') errors.push(`${at}.${k} must be a string`);
  if (q.documented !== undefined) {
    const d = q.documented;
    if (!isObject(d) || !['yes', 'no', 'disputed'].includes(d.answer as string) || !text(d.source)) errors.push(`${at}.documented must be { answer: yes|no|disputed, source }`);
  }
}

/** Validates one `vscode` record; `checkObservation` and `checkSeconds` are the record's own checks. */
export function checkVscodeRecord(v: unknown, at: string, errors: string[], checks: { observation: Check; seconds: Check }): void {
  if (!isObject(v)) { errors.push(`${at} must be an object`); return; }
  if (v.extension !== null && !text(v.extension)) errors.push(`${at}.extension must name the Copilot Chat version, or be null`);
  const h = v.harnesses;
  if (!isObject(h)) errors.push(`${at}.harnesses must be an object`);
  else for (const name of HARNESSES) {
    const hat = `${at}.harnesses.${name}`;
    const r = h[name];
    if (!isObject(r)) { errors.push(`${hat} must be an object`); continue; }
    if (r.minimumVersion !== undefined && !text(r.minimumVersion)) errors.push(`${hat}.minimumVersion must be a version`);
    const t = r.hookTimeout;
    if (!isObject(t) || !text(t.key) || !text(t.source)) errors.push(`${hat}.hookTimeout must name its key and source`);
    else checks.seconds(t.defaultSeconds, `${hat}.hookTimeout.defaultSeconds`, errors);
    if (!isObject(r.hookSources)) { errors.push(`${hat}.hookSources must be an object`); continue; }
    for (const [src, s] of Object.entries(r.hookSources)) {
      const sat = `${hat}.hookSources.${src}`;
      if (!(VSCODE_HOOK_SOURCES as readonly string[]).includes(src)) { errors.push(`${sat}: ${src} is not a hook source (${VSCODE_HOOK_SOURCES.join(', ')})`); continue; }
      if (!isObject(s)) { errors.push(`${sat} must be an object`); continue; }
      if (!text(s.location)) errors.push(`${sat}.location must say where the source lives`);
      if (s.install !== null && !INSTALLS.includes(s.install as string)) errors.push(`${sat}.install must be an install mode or null`);
      if (!text(s.source)) errors.push(`${sat}.source must say where it is documented and when it was read`);
      checkQuestion(s.reads, `${sat}.reads`, errors);
      if (!isObject(s.onFailure)) errors.push(`${sat}.onFailure must be an object`);
      else for (const f of VSCODE_SOURCE_FAILURES) checks.observation(s.onFailure[f], `${sat}.onFailure.${f}`, errors, { requireMeasuredBy: true });
    }
  }
  const a = v.agentHost;
  if (!isObject(a)) errors.push(`${at}.agentHost must be an object`);
  else {
    if (!text(a.rule) || !text(a.source)) errors.push(`${at}.agentHost must state the routing rule and its source`);
    if (!isObject(a.managedSettingsFile) || !Object.entries(a.managedSettingsFile).every(([os, p]) => OSES.includes(os) && typeof p === 'string' && p.startsWith('/'))) errors.push(`${at}.agentHost.managedSettingsFile must map OSes to absolute paths`);
    if (!isObject(a.routeWith) || Object.keys(a.routeWith).length === 0) errors.push(`${at}.agentHost.routeWith must hold the managed setting that routes sessions`);
    const e = a.escapeHatch;
    if (!isObject(e) || !text(e.setting) || !text(e.minimumVersion) || !text(e.source)) errors.push(`${at}.agentHost.escapeHatch must name the setting, its minimum version and its source`);
    checkQuestion(a.routed, `${at}.agentHost.routed`, errors);
  }
  const l = v.leg;
  if (!isObject(l)) { errors.push(`${at}.leg must be an object`); return; }
  const us = l.userSettings;
  if (!isObject(us) || !['useHooks', 'hookFilesLocations', 'pluginsEnabled', 'enabledPlugins', 'autoApprove'].every((k) => typeof us[k] === 'string' && SETTING.test(us[k] as string))) errors.push(`${at}.leg.userSettings must name every setting the leg writes`);
  const p = l.policies;
  if (!isObject(p) || !['hooks', 'pluginsEnabled', 'enabledPlugins', 'extraMarketplaces', 'allowManagedHooksOnly'].every((k) => typeof p[k] === 'string' && POLICY.test(p[k] as string))) errors.push(`${at}.leg.policies must name every policy the plugin leg writes`);
  if (!isObject(l.policyFile) || !Object.entries(l.policyFile).every(([os, x]) => OSES.includes(os) && typeof x === 'string' && x.startsWith('/'))) errors.push(`${at}.leg.policyFile must map OSes to absolute paths`);
  if (!Array.isArray(l.launchArgs) || !l.launchArgs.every((x) => typeof x === 'string' && x.startsWith('--'))) errors.push(`${at}.leg.launchArgs must be a list of --flags`);
  if (!text(l.source)) errors.push(`${at}.leg.source must say where the names are documented`);
}

/** The VS Code version a fixture directory is filed under: `<VS Code version>-<extension version>`. */
export function vscodeFixtureDir(version: string, extension: string): string {
  return `${version}-${extension}`;
}

// ---------------------------------------------------------------------------
// The enterprise policies 5.10 reads (`enterprisePolicies`)
// ---------------------------------------------------------------------------

/**
 * `capabilities.json` `runtimes['copilot-vscode'].versions[<VS Code version>].enterprisePolicies`: the VS Code device
 * policies and the Copilot managed-settings keys Govern Agents' managed VS Code coverage (5.10) uses, per recorded VS Code
 * version (VS Code ships weekly, so each recorded version gets its own entry; the harness's record step carries the
 * entry to a new version for the recording engineer to re-read). locations              where the device policies live per OS: the Windows registry key (ADMX), the macOS
 *                          configuration profile's preference domain, Linux's `/etc/vscode/policy.json`
 *   policies               each device policy: its role, the setting it maps to, its value type (and whether a vendor
 *                          page states it), the value Govern Agents writes (with `{{pluginId}}`, `{{marketplace}}`,
 *                          `{{marketplaceUri}}`, `{{gatewayUrl}}`, `{{bridgeCommand}}` placeholders), and its use:
 *                          `default` (every managed install), `opt-in` (only with the named tenant option) or `never` (recorded so a check can see it, never written)
 *   copilotManagedSettings the Copilot managed-settings file VS Code also reads: written only with the tenant's
 *                          `copilotCoverage` opt-in (any key in it has side effects), its keys, the Agent Host routing
 *                          rule and the escape hatch `vscode.temporaryDefaultToLocalHarness` (never set), the side
 *                          effects and the precedence of the customer's own sources
 *
 * Hard rules the validator enforces: `ChatAllowManagedHooksOnly` (role `managed-hooks-only`) is an opt-in under
 * `managedHooksOnly` and nothing else, because on its own it drops every standalone hook file in the Local harness,
 * Govern Agents' own included; an escape hatch is `never`; no value is written for a type no page states.
 */

export const VSCODE_POLICY_ROLES = ['hooks', 'plugins-enabled', 'enabled-plugins', 'extra-marketplaces', 'managed-hooks-only', 'allowed-mcp-servers', 'escape-hatch'] as const;
export type VscodePolicyRole = (typeof VSCODE_POLICY_ROLES)[number];

export const VSCODE_POLICY_USES = ['default', 'opt-in', 'never'] as const;
export type VscodePolicyUse = (typeof VSCODE_POLICY_USES)[number];

/** The tenant options an opt-in names. */
export const VSCODE_COVERAGE_OPTIONS = ['managedHooksOnly', 'controlledMcp', 'copilotCoverage'] as const;
export type VscodeCoverageOption = (typeof VSCODE_COVERAGE_OPTIONS)[number];

export const VSCODE_POLICY_VALUE_TYPES = ['boolean', 'object', 'array', 'string', 'unverified'] as const;
export type VscodePolicyValueType = (typeof VSCODE_POLICY_VALUE_TYPES)[number];

/** Where a value type comes from: the type of the setting the policy maps to, the vendor's description of the policy, or nowhere yet. */
export const VSCODE_VALUE_TYPE_FROM = ['setting', 'description', 'documented', 'not-documented'] as const;
export type VscodeValueTypeFrom = (typeof VSCODE_VALUE_TYPE_FROM)[number];

/** The placeholders a policy value may carry; fills them. */
export const VSCODE_POLICY_PLACEHOLDERS = ['pluginId', 'marketplace', 'marketplaceUri', 'gatewayUrl', 'bridgeCommand'] as const;

export interface VscodeEnterprisePolicy {
  /** The policy name, as the ADMX, the profile and `policy.json` spell it. */
  name: string;
  role: VscodePolicyRole;
  /** The VS Code setting the policies page maps it to; null when it lists none. */
  setting: string | null;
  valueType: VscodePolicyValueType;
  valueTypeFrom: VscodeValueTypeFrom;
  /** What Govern Agents writes (placeholders allowed); null when it writes nothing (an unverified type, an escape hatch). */
  value: unknown;
  use: VscodePolicyUse;
  /** The tenant option that turns an opt-in on; only for `opt-in`. */
  optIn?: VscodeCoverageOption;
  /** The first VS Code version with the policy; null when no page states one (the version this entry is recorded on has it). */
  minimumVersion: string | null;
  /** The harnesses it acts on, as the vendor says. */
  appliesTo: VscodeHarness[];
  /** What it does, in plain words. */
  effect: string;
  /** `<url> (read YYYY-MM-DD)`. */
  source: string;
  note?: string;
}

export interface VscodePolicyLocation {
  kind: 'registry' | 'configuration-profile' | 'file';
  /** The registry key, the profile's preference domain, or the file's absolute path. */
  path: string;
  /** Whether a vendor page documents `path` (false: the plan names it and the recording engineer confirms it). */
  documented: boolean;
  /** The first VS Code version that reads policies there. */
  minimumVersion: string | null;
  /** How a value is encoded there. */
  encoding: string;
  /**
   * How a value of each type is written there, as VS Code's own policy code writes and reads it (its
   * ADMX and sample-profile generator, its policy readers). A value whose type has no entry here gets no value at that
   * location: the payload names it as withheld.
   */
  valueEncoding?: VscodePolicyValueEncoding;
  /**
   * Where `governagents doctor` reads the policies in force on this machine, and how, with dated sources:
   * the files (`{{account}}` is the OS account doctor runs as), or (a registry location) the hives and key
   * doctor reads the values from, in the order VS Code's policy watcher reads them.
   */
  read?: VscodePolicyRead;
  source: string;
  note?: string;
}

/** How doctor reads a location's policies (`VscodePolicyLocation.read`). */
export interface VscodePolicyRead {
  /** Absolute paths; `{{account}}` is the OS account doctor runs as. Empty for a registry location. */
  files: string[];
  /**
   * A registry location only: each hive and key doctor reads the policy values from (`RegGetValueW`), in the
   * order VS Code reads them (HKLM, then HKCU). A value under HKCU for a policy HKLM sets is reported, not assumed away.
   */
  registry?: Array<{ hive: 'HKLM' | 'HKCU'; key: string }>;
  how: string;
  /** `<url> (read YYYY-MM-DD): …`. */
  sources: string[];
  note?: string;
}

/**
 * Per location kind, the encodings a value type may have. `json`: the value as JSON in the policy
 * file. `plist-boolean`: `<true/>` or `<false/>`. `plist-string-json`: a `<string>` holding the value as JSON (VS Code
 * carries an object or array policy as a JSON string). `reg-dword`: REG_DWORD 1 or 0. `reg-multi-sz-json`: REG_MULTI_SZ
 * whose one string is the value as JSON (the ADMX's `multiText`).
 */
export const VSCODE_POLICY_ENCODINGS = Object.freeze({
  file: Object.freeze({ boolean: ['json'], object: ['json'], array: ['json'] }),
  'configuration-profile': Object.freeze({ boolean: ['plist-boolean'], object: ['plist-string-json'], array: ['plist-string-json'] }),
  registry: Object.freeze({ boolean: ['reg-dword'], object: ['reg-multi-sz-json'], array: ['reg-multi-sz-json'] }),
} as const);
export type VscodePolicyEncoding = 'json' | 'plist-boolean' | 'plist-string-json' | 'reg-dword' | 'reg-multi-sz-json';

export interface VscodePolicyValueEncoding {
  boolean?: VscodePolicyEncoding;
  object?: VscodePolicyEncoding;
  array?: VscodePolicyEncoding;
  /** `<url> (read YYYY-MM-DD): what it says`, one per source read. */
  sources: string[];
}

export interface VscodeManagedSettingsKey {
  /** The dotted key path in the Copilot managed-settings file. */
  key: string;
  role: 'enabled-plugins' | 'allowed-mcp-servers' | 'route-to-agent-host' | 'escape-hatch';
  valueType: VscodePolicyValueType;
  valueTypeFrom: VscodeValueTypeFrom;
  value: unknown;
  /** Every key sits in the opt-in file; `opt-in` keys need a further option on top of `copilotCoverage`. */
  use: 'opt-in' | 'never';
  optIn?: VscodeCoverageOption;
  minimumVersion: string | null;
  effect: string;
  source: string;
  note?: string;
}

export interface VscodeCopilotManagedSettings {
  /** Per OS; the same file `copilotCli.hookInstall.managed.managedSettings` and the `agentHost.managedSettingsFile` name. */
  file: Partial<Record<CapabilityOs, string>>;
  /** The whole file is written only with this tenant option. */
  optIn: 'copilotCoverage';
  keys: VscodeManagedSettingsKey[];
  /** The Agent Host routing rule, as the `vscode.agentHost.rule` records it. */
  agentHostRouting: { rule: string; minimumVersion: string; source: string };
  /** The escape hatch, as the `vscode.agentHost.escapeHatch` records it: never set by Govern Agents. */
  escapeHatch: { key: string; minimumVersion: string; use: 'never'; source: string };
  /** What writing any key does to the developer's VS Code, in plain words. */
  sideEffects: string[];
  /** How the customer's own managed sources and the device policies combine with this file. */
  precedence: string;
  source: string;
}

export interface VscodeEnterprisePolicies {
  /** The date the sources were read. */
  recordedOn: string;
  locations: Partial<Record<CapabilityOs, VscodePolicyLocation>>;
  policies: VscodeEnterprisePolicy[];
  copilotManagedSettings: VscodeCopilotManagedSettings;
  sources: string[];
  notes?: string[];
}

const VERSION = /^\d+\.\d+(?:\.\d+)?$/;
const PLACEHOLDER_IN = /\{\{([A-Za-z]+)\}\}/g;

function placeholderProblems(v: unknown, at: string, errors: string[]): void {
  if (typeof v === 'string') { for (const m of v.matchAll(PLACEHOLDER_IN)) if (!(VSCODE_POLICY_PLACEHOLDERS as readonly string[]).includes(m[1]!)) errors.push(`${at} uses an unknown placeholder {{${m[1]}}}`); }
  else if (Array.isArray(v)) v.forEach((x, i) => placeholderProblems(x, `${at}[${i}]`, errors));
  else if (isObject(v)) for (const [k, x] of Object.entries(v)) { placeholderProblems(k, `${at} key`, errors); placeholderProblems(x, `${at}.${k}`, errors); }
}

const typeOfValue = (v: unknown): VscodePolicyValueType | null => (typeof v === 'boolean' ? 'boolean' : typeof v === 'string' ? 'string' : Array.isArray(v) ? 'array' : isObject(v) ? 'object' : null);

function checkUse(p: Record<string, unknown>, at: string, errors: string[], uses: readonly string[]): void {
  if (!uses.includes(p.use as string)) errors.push(`${at}.use must be one of ${uses.join(', ')}`);
  if (p.use === 'opt-in') { if (!(VSCODE_COVERAGE_OPTIONS as readonly unknown[]).includes(p.optIn)) errors.push(`${at}.optIn must name the tenant option (${VSCODE_COVERAGE_OPTIONS.join(', ')})`); }
  else if (p.optIn !== undefined) errors.push(`${at}.optIn is only for an opt-in`);
  if (!(VSCODE_POLICY_VALUE_TYPES as readonly unknown[]).includes(p.valueType)) errors.push(`${at}.valueType must be one of ${VSCODE_POLICY_VALUE_TYPES.join(', ')}`);
  if (!(VSCODE_VALUE_TYPE_FROM as readonly unknown[]).includes(p.valueTypeFrom)) errors.push(`${at}.valueTypeFrom must be one of ${VSCODE_VALUE_TYPE_FROM.join(', ')}`);
  if ((p.valueType === 'unverified') !== (p.valueTypeFrom === 'not-documented')) errors.push(`${at}: a value type is unverified exactly when no page documents it`);
  if (p.value !== null) {
    if (p.valueType === 'unverified') errors.push(`${at}.value: nothing is written for a type no page states`);
    else if (typeOfValue(p.value) !== p.valueType) errors.push(`${at}.value is not a ${String(p.valueType)}`);
    placeholderProblems(p.value, `${at}.value`, errors);
  } else if (p.use === 'default') errors.push(`${at}.value: a default policy names the value it is written with`);
  if (p.minimumVersion !== null && !(typeof p.minimumVersion === 'string' && VERSION.test(p.minimumVersion))) errors.push(`${at}.minimumVersion must be a version or null`);
  if (!text(p.effect)) errors.push(`${at}.effect must say what it does`);
  if (!text(p.source)) errors.push(`${at}.source must say where it is documented and when it was read`);
}

/** Validates one `enterprisePolicies` record. */
export function checkVscodeEnterprisePolicies(v: unknown, at: string, errors: string[]): void {
  if (!isObject(v)) { errors.push(`${at} must be an object`); return; }
  if (typeof v.recordedOn !== 'string' || !DATE.test(v.recordedOn)) errors.push(`${at}.recordedOn must be YYYY-MM-DD`);
  if (!Array.isArray(v.sources) || v.sources.length === 0 || !v.sources.every(text)) errors.push(`${at}.sources must list the pages read`);
  if (!isObject(v.locations)) errors.push(`${at}.locations must be an object`);
  else for (const [os, l] of Object.entries(v.locations)) {
    const lat = `${at}.locations.${os}`;
    if (!OSES.includes(os)) { errors.push(`${lat}: ${os} is not an OS`); continue; }
    if (!isObject(l) || !['registry', 'configuration-profile', 'file'].includes(l.kind as string) || !text(l.path) || typeof l.documented !== 'boolean' || !text(l.encoding) || !text(l.source)) { errors.push(`${lat} must be { kind, path, documented, minimumVersion, encoding, source }`); continue; }
    if (l.minimumVersion !== null && !(typeof l.minimumVersion === 'string' && VERSION.test(l.minimumVersion))) errors.push(`${lat}.minimumVersion must be a version or null`);
    if (l.kind === 'file' && !(l.path as string).startsWith('/')) errors.push(`${lat}.path must be absolute`);
    // Where doctor reads the policies in force: absolute files (a file location's own path among them);
    // For a registry location, the hives and the location's own key (HKLM first), with no file.
    if (l.read !== undefined && l.kind === 'registry') {
      const r = l.read;
      const reg = isObject(r) && Array.isArray(r.registry) ? r.registry as unknown[] : null;
      if (!isObject(r) || !Array.isArray(r.files) || r.files.length !== 0 || !reg || reg.length === 0 || !text(r.how)) errors.push(`${lat}.read must be { files: [], registry: [{ hive, key }], how, sources } for a registry location`);
      else {
        if (!reg.every((x) => isObject(x) && (x.hive === 'HKLM' || x.hive === 'HKCU') && x.key === l.path)) errors.push(`${lat}.read.registry must name HKLM or HKCU with the location's key (${String(l.path)})`);
        if (!isObject(reg[0]) || (reg[0] as Record<string, unknown>).hive !== 'HKLM') errors.push(`${lat}.read.registry must read HKLM first, as VS Code does`);
        if (!Array.isArray(r.sources) || r.sources.length === 0 || !r.sources.every((s) => text(s) && /\(read \d{4}-\d{2}-\d{2}\)/.test(s as string))) errors.push(`${lat}.read.sources must list the sources read, each with (read YYYY-MM-DD)`);
      }
    } else if (l.read !== undefined) {
      const r = l.read;
      if (!isObject(r) || !Array.isArray(r.files) || r.files.length === 0 || !r.files.every((f) => text(f) && (f as string).startsWith('/')) || !text(r.how)) errors.push(`${lat}.read must be { files: absolute paths, how, sources }`);
      else {
        if (r.registry !== undefined) errors.push(`${lat}.read.registry is for a registry location only`);
        if (l.kind === 'file' && !(r.files as string[]).includes(l.path as string)) errors.push(`${lat}.read.files must include ${String(l.path)}`);
        if (l.kind === 'configuration-profile' && !(r.files as string[]).every((f) => f.endsWith(`/${String(l.path)}.plist`))) errors.push(`${lat}.read.files must be ${String(l.path)}.plist files`);
        if (!Array.isArray(r.sources) || r.sources.length === 0 || !r.sources.every((s) => text(s) && /\(read \d{4}-\d{2}-\d{2}\)/.test(s as string))) errors.push(`${lat}.read.sources must list the sources read, each with (read YYYY-MM-DD)`);
      }
    }
    // The per-type encodings, only those VS Code's policy code uses for that kind of location.
    if (l.valueEncoding !== undefined) {
      const e = l.valueEncoding;
      if (!isObject(e)) { errors.push(`${lat}.valueEncoding must be an object`); continue; }
      const allowed = VSCODE_POLICY_ENCODINGS[l.kind as keyof typeof VSCODE_POLICY_ENCODINGS] as Readonly<Record<string, readonly string[]>>;
      for (const [type, enc] of Object.entries(e)) {
        if (type === 'sources') continue;
        if (!Object.prototype.hasOwnProperty.call(allowed, type)) errors.push(`${lat}.valueEncoding.${type}: no encoding is defined for a ${type} value`);
        else if (!allowed[type]!.includes(enc as string)) errors.push(`${lat}.valueEncoding.${type} must be ${allowed[type]!.join(' or ')} at a ${String(l.kind)} location`);
      }
      if (!Array.isArray(e.sources) || e.sources.length === 0 || !e.sources.every((s) => text(s) && /\(read \d{4}-\d{2}-\d{2}\)/.test(s as string))) errors.push(`${lat}.valueEncoding.sources must list the sources read, each with (read YYYY-MM-DD)`);
    }
  }
  const names = new Set<string>();
  if (!Array.isArray(v.policies) || v.policies.length === 0) errors.push(`${at}.policies must list the policies`);
  else v.policies.forEach((p, i) => {
    const pat = `${at}.policies[${i}]`;
    if (!isObject(p)) { errors.push(`${pat} must be an object`); return; }
    if (typeof p.name !== 'string' || !POLICY.test(p.name)) errors.push(`${pat}.name must be a policy name`);
    else if (names.has(p.name)) errors.push(`${pat}.name ${p.name} is listed twice`);
    else names.add(p.name);
    if (!(VSCODE_POLICY_ROLES as readonly unknown[]).includes(p.role)) errors.push(`${pat}.role must be one of ${VSCODE_POLICY_ROLES.join(', ')}`);
    if (p.setting !== null && !(typeof p.setting === 'string' && SETTING.test(p.setting))) errors.push(`${pat}.setting must be a setting id or null`);
    if (!Array.isArray(p.appliesTo) || p.appliesTo.length === 0 || !p.appliesTo.every((h) => HARNESSES.includes(h as string))) errors.push(`${pat}.appliesTo must name the harnesses (${HARNESSES.join(', ')})`);
    checkUse(p, pat, errors, VSCODE_POLICY_USES);
    // The hard rules: ChatAllowManagedHooksOnly is a tenant opt-in only, and an escape hatch is never written.
    if (p.role === 'managed-hooks-only' && !(p.use === 'opt-in' && p.optIn === 'managedHooksOnly')) errors.push(`${pat}: the managed-hooks-only policy is an opt-in under managedHooksOnly, never a default`);
    if (p.role === 'escape-hatch' && p.use !== 'never') errors.push(`${pat}: an escape hatch is never written`);
    if (p.role === 'allowed-mcp-servers' && !(p.use === 'opt-in' && p.optIn === 'controlledMcp')) errors.push(`${pat}: the MCP allowlist is an opt-in under controlledMcp`);
  });
  const c = v.copilotManagedSettings;
  if (!isObject(c)) { errors.push(`${at}.copilotManagedSettings must be an object`); return; }
  const cat = `${at}.copilotManagedSettings`;
  if (!isObject(c.file) || !Object.entries(c.file).every(([os, p]) => OSES.includes(os) && typeof p === 'string' && p.startsWith('/'))) errors.push(`${cat}.file must map OSes to absolute paths`);
  if (c.optIn !== 'copilotCoverage') errors.push(`${cat}.optIn must be copilotCoverage: any key in the file has side effects`);
  if (!Array.isArray(c.keys) || c.keys.length === 0) errors.push(`${cat}.keys must list the keys`);
  else c.keys.forEach((k, i) => {
    const kat = `${cat}.keys[${i}]`;
    if (!isObject(k)) { errors.push(`${kat} must be an object`); return; }
    if (typeof k.key !== 'string' || !SETTING.test(k.key)) errors.push(`${kat}.key must be a dotted key path`);
    if (!['enabled-plugins', 'allowed-mcp-servers', 'route-to-agent-host', 'escape-hatch'].includes(k.role as string)) errors.push(`${kat}.role is not a managed-settings role`);
    checkUse(k, kat, errors, ['opt-in', 'never']);
    if (k.role === 'escape-hatch' && k.use !== 'never') errors.push(`${kat}: an escape hatch is never written`);
  });
  const r = c.agentHostRouting;
  if (!isObject(r) || !text(r.rule) || !text(r.source) || !(typeof r.minimumVersion === 'string' && VERSION.test(r.minimumVersion))) errors.push(`${cat}.agentHostRouting must state the rule, its minimum version and its source`);
  const e = c.escapeHatch;
  if (!isObject(e) || !text(e.key) || e.use !== 'never' || !text(e.source) || !(typeof e.minimumVersion === 'string' && VERSION.test(e.minimumVersion))) errors.push(`${cat}.escapeHatch must name the key, its minimum version and its source, with use never`);
  if (!Array.isArray(c.sideEffects) || c.sideEffects.length === 0 || !c.sideEffects.every(text)) errors.push(`${cat}.sideEffects must say what writing the file does`);
  if (!text(c.precedence) || !text(c.source)) errors.push(`${cat} must state the precedence and its source`);
}

/** The policies of a record that a managed install writes by default (never an opt-in or an escape hatch). */
export function vscodeDefaultPolicies(p: Pick<VscodeEnterprisePolicies, 'policies'>): VscodeEnterprisePolicy[] {
  return p.policies.filter((x) => x.use === 'default');
}
