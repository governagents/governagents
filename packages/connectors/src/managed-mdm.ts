/**
 * The generated MDM payloads for a managed install.
 *
 * Built from the same data the managed writers write (`packages/cli/src/writers/managed/`): each runtime's
 * `hookInstall.managed` mode (the hook entries, the settings keys) and the native floor for the critical tier
 * (`compileNativeFloor`, `@governagents/policy/floors`). `governagents install --managed --print-mdm`
 * prints them and `GET /fleet/mdm-payloads` serves them to the console, so both say the same thing:
 *
 *   claude-code.macos-plist        the `com.anthropic.claudecode` managed preferences: the drop-in's document
 *                                  (hooks with `onFailure: "block"`, `allowManagedHooksOnly`,
 *                                  `permissions.disableBypassPermissionsMode`, `allowManagedPermissionRulesOnly`
 *                                  and the `permissions.deny` floor) as a property list. Claude Code reads a
 *                                  configuration profile with "the same top-level keys as managed-settings.json,
 *                                  with nested settings as dictionaries and lists as plist arrays"
 *                                  (code.claude.com/docs/en/managed-settings, read 2026-10-19). Where an MDM profile
 *                                  already delivers Claude Code settings, the drop-in is ignored (first-wins), and
 *                                  these are the keys the installer's admin step asks for.
 *   codex.requirements-toml-base64 `requirements.toml` as the installer writes it on a new machine (the settings,
 *                                  `[hooks] managed_dir`, the hook tables, `[rules] prefix_rules` and
 *                                  `[permissions.filesystem] deny_read`), base64 with no line wrapping, for the macOS
 *                                  MDM key `requirements_toml_base64` in the `com.openai.codex` domain
 *                                  (learn.chatgpt.com/docs/enterprise/managed-configuration, read 2026-10-19).
 *   codex.macos-plist              the same value in a `com.openai.codex` property list.
 *
 * Nothing here is tenant-specific: the hooks run the managed binary, and the floor is the release's catalog.
 *
 * Pure: no I/O (`pnpm lint:oss`).
 */
import { compileNativeFloor, renderCodexRequirementsToml, NATIVE_FLOOR_CATALOG_VERSION, type CodexRequirementsOptions } from '@governagents/policy/floors';
import { MANAGED_BINARY, renderHookCommand } from './hook-install';
import { CLAUDE_CODE_HOOK_INSTALL } from './kinds/claude-code';
import { CODEX_HOOK_INSTALL } from './kinds/codex';
import type { HookInstallModeSpec } from './types';
import type { VscodeMdmSummary } from './vscode-policy-payloads';

export type MdmJson = null | boolean | number | string | MdmJson[] | { [k: string]: MdmJson };
export type MdmJsonObject = { [k: string]: MdmJson };

/** The Claude Code managed preferences domain (code.claude.com/docs/en/managed-settings, read 2026-10-19). */
export const CLAUDE_CODE_MDM_DOMAIN = 'com.anthropic.claudecode';
/** Codex's macOS MDM domain and its requirements key (learn.chatgpt.com/docs/enterprise/managed-configuration, read 2026-10-19). */
export const CODEX_MDM_DOMAIN = 'com.openai.codex';
export const CODEX_MDM_REQUIREMENTS_KEY = 'requirements_toml_base64';

export const MDM_PAYLOAD_IDS = ['claude-code.macos-plist', 'codex.requirements-toml-base64', 'codex.macos-plist'] as const;
/**
 * The VS Code device-policy payloads (`./vscode-policy-payloads.ts`), generated for a workspace with
 * its VS Code coverage options by `fleetMdmPayloads`: `/etc/vscode/policy.json`, a `com.microsoft.VSCode` profile, and
 * the Windows registry values as a `.reg` file and as a list.
 */
export const VSCODE_MDM_PAYLOAD_IDS = ['vscode.linux-policy-json', 'vscode.macos-mobileconfig', 'vscode.windows-reg', 'vscode.windows-registry-values'] as const;
/**
 * The Windows managed install's deployment files (`./windows-deployment.ts`), for a workspace: the install,
 * detection and uninstall scripts and the admin's README (`runtime: 'swayantra'`: they deploy the binary, not one runtime).
 */
export const WINDOWS_MDM_PAYLOAD_IDS = ['windows.install-ps1', 'windows.detect-ps1', 'windows.uninstall-ps1', 'windows.readme'] as const;
export type MdmPayloadId = (typeof MDM_PAYLOAD_IDS)[number] | (typeof VSCODE_MDM_PAYLOAD_IDS)[number] | (typeof WINDOWS_MDM_PAYLOAD_IDS)[number];

export interface MdmPayload {
  id: MdmPayloadId;
  runtime: 'claude-code' | 'codex' | 'copilot-vscode' | 'swayantra';
  /** The OS whose MDM takes it. */
  os: 'darwin' | 'linux' | 'windows';
  format: 'plist' | 'base64' | 'json' | 'mobileconfig' | 'reg' | 'powershell' | 'markdown';
  /** The file name to save it as. */
  filename: string;
  mediaType: string;
  /**
   * Where MDM delivers it: the managed preferences domain (and the key when the payload is one value), the file it
   * becomes (`path`), or the registry key its values go under (`registryKey`).
   */
  target: { domain?: string; key?: string; path?: string; registryKey?: string };
  content: string;
  description: string;
  sources: readonly string[];
}

export interface MdmPayloads {
  format: 1;
  /** The native floor's version (`NATIVE_FLOOR_CATALOG_VERSION`): a payload made from another catalog is stale. */
  catalogVersion: string;
  /** The binary every hook entry runs: the managed install puts it there. */
  binary: string;
  payloads: MdmPayload[];
  notes: string[];
  /** What the VS Code payloads were generated with, when the list carries them. */
  vscode?: VscodeMdmSummary;
}

/** Where a payload goes, in one line (`com.openai.codex key requirements_toml_base64`, `/etc/vscode/policy.json`). */
export function mdmTargetText(t: MdmPayload['target']): string {
  return [t.domain ? `${t.domain}${t.key ? ` key ${t.key}` : ''}` : null, t.path ?? null, t.registryKey ?? null].filter(Boolean).join(', ');
}

/* -------------------------------------------------------------- the documents */

/** One hook entry as the writers put it in a file (the `desiredEntries` order: type, command, timeout, a flat matcher, the event's fields). */
export function managedHookEntries(spec: HookInstallModeSpec, binary: string = MANAGED_BINARY): Array<{ event: string; matcher?: string; entry: MdmJsonObject }> {
  return spec.events.map((e) => {
    const entry: MdmJsonObject = {};
    if (spec.shape.entryType) entry.type = spec.shape.entryType;
    entry[spec.shape.commandKey] = renderHookCommand(spec.command, e.timeoutSeconds, binary);
    entry[spec.shape.timeoutKey] = e.timeoutSeconds;
    if (spec.shape.grouping === 'flat' && e.matcher !== undefined) entry.matcher = e.matcher;
    for (const [k, v] of Object.entries(e.fields ?? {})) entry[k] = v;
    return { event: e.event, ...(e.matcher !== undefined ? { matcher: e.matcher } : {}), entry };
  });
}

function setPath(doc: MdmJsonObject, key: string, value: MdmJson): void {
  const parts = key.split('.');
  let at = doc;
  for (const k of parts.slice(0, -1)) {
    const v = at[k];
    if (v === undefined) at[k] = {};
    else if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Error(`${key}: ${k} is not an object`);
    at = at[k] as MdmJsonObject;
  }
  at[parts.at(-1)!] = value;
}

/**
 * Claude Code's managed settings as the managed install's drop-in holds them on a new machine: the hooks, the mode's
 * settings keys and the native floor (`permissions.deny`, critical tier only).
 */
export function claudeCodeManagedSettings(binary: string = MANAGED_BINARY): MdmJsonObject {
  const spec = CLAUDE_CODE_HOOK_INSTALL.managed;
  if (!spec) throw new Error('claude-code has no managed install mode');
  const doc: MdmJsonObject = {};
  const hooks: MdmJsonObject = {};
  for (const d of managedHookEntries(spec, binary)) {
    const list = (hooks[d.event] ??= []) as MdmJson[];
    list.push(spec.shape.grouping === 'flat' ? d.entry : d.matcher !== undefined ? { matcher: d.matcher, hooks: [d.entry] } : { hooks: [d.entry] });
  }
  doc.hooks = hooks;
  for (const s of spec.settings) setPath(doc, s.key, s.value);
  if (spec.nativeFloor) setPath(doc, spec.nativeFloor.key, compileNativeFloor('claude-code').rules.map((r) => r.rule));
  return doc;
}

const BARE_KEY = /^[A-Za-z0-9_-]+$/;
const tomlString = (s: string) => JSON.stringify(s).replace(/\u007f/g, '\\u007f');
const tomlKey = (path: readonly string[]) => path.map((k) => (BARE_KEY.test(k) ? k : tomlString(k))).join('.');
function tomlValue(v: string | number | boolean): string {
  if (typeof v === 'string') return tomlString(v);
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (!Number.isFinite(v)) throw new Error(`a TOML number must be finite, not ${v}`);
  return String(v);
}

/**
 * Codex's `requirements.toml` as the managed install writes it on a new machine: `allow_managed_hooks_only`,
 * `[features] hooks`, `[hooks] managed_dir` (the binary's directory), the hook tables, then the native floor
 * (`[rules] prefix_rules`, and `[permissions.filesystem] deny_read` unless `denyRead` is false).
 */
export function codexManagedRequirementsToml(binary: string = MANAGED_BINARY, options: CodexRequirementsOptions = {}): string {
  const spec = CODEX_HOOK_INSTALL.managed;
  if (!spec) throw new Error('codex has no managed install mode');
  const managedDir = binary.slice(0, binary.lastIndexOf('/')) || '/';
  const settings = [...spec.settings.map((s) => ({ key: s.key, value: s.value })), { key: 'hooks.managed_dir', value: managedDir }];
  const lines = [`# Govern Agents managed requirements for Codex, floor ${NATIVE_FLOOR_CATALOG_VERSION}. Generated; the managed installer writes the same keys, hooks and rules into /etc/codex/requirements.toml.`];
  const root = settings.filter((s) => !s.key.includes('.'));
  for (const s of root) lines.push(`${tomlKey([s.key])} = ${tomlValue(s.value)}`);
  const tables = new Map<string, Array<{ key: string; value: string | number | boolean }>>();
  for (const s of settings.filter((x) => x.key.includes('.'))) {
    const parts = s.key.split('.');
    const table = tomlKey(parts.slice(0, -1));
    if (!tables.has(table)) tables.set(table, []);
    tables.get(table)!.push({ key: parts.at(-1)!, value: s.value });
  }
  for (const [table, keys] of tables) {
    lines.push('', `[${table}]`);
    for (const k of keys) lines.push(`${tomlKey([k.key])} = ${tomlValue(k.value)}`);
  }
  for (const d of managedHookEntries(spec, binary)) {
    lines.push('', `[[${tomlKey(['hooks', d.event])}]]`);
    if (d.matcher !== undefined) lines.push(`matcher = ${tomlString(d.matcher)}`);
    lines.push('', `[[${tomlKey(['hooks', d.event, 'hooks'])}]]`);
    for (const [k, v] of Object.entries(d.entry)) lines.push(`${tomlKey([k])} = ${tomlValue(v as string | number | boolean)}`);
  }
  lines.push('', renderCodexRequirementsToml(compileNativeFloor('codex'), options).trimEnd());
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------ property lists */

const XML_UNSAFE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]/;
const xmlText = (s: string): string => {
  if (XML_UNSAFE.test(s)) throw new Error('a property list string cannot hold control characters');
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
};

function plistValue(v: MdmJson, depth: number, out: string[]): void {
  const pad = '\t'.repeat(depth);
  if (v === null) throw new Error('a property list has no null');
  if (typeof v === 'string') out.push(`${pad}<string>${xmlText(v)}</string>`);
  else if (typeof v === 'boolean') out.push(`${pad}<${v ? 'true' : 'false'}/>`);
  else if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error(`a property list number must be finite, not ${v}`);
    out.push(Number.isInteger(v) ? `${pad}<integer>${v}</integer>` : `${pad}<real>${v}</real>`);
  } else if (Array.isArray(v)) {
    if (v.length === 0) { out.push(`${pad}<array/>`); return; }
    out.push(`${pad}<array>`);
    for (const x of v) plistValue(x, depth + 1, out);
    out.push(`${pad}</array>`);
  } else {
    const entries = Object.entries(v);
    if (entries.length === 0) { out.push(`${pad}<dict/>`); return; }
    out.push(`${pad}<dict>`);
    for (const [k, x] of entries) {
      out.push(`${pad}\t<key>${xmlText(k)}</key>`);
      plistValue(x, depth + 1, out);
    }
    out.push(`${pad}</dict>`);
  }
}

/** A document as an XML property list (Apple's `PropertyList-1.0` DTD): objects as `<dict>`, lists as `<array>`. */
export function plistXml(doc: MdmJsonObject): string {
  const out = ['<?xml version="1.0" encoding="UTF-8"?>', '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">', '<plist version="1.0">'];
  plistValue(doc, 0, out);
  out.push('</plist>');
  return `${out.join('\n')}\n`;
}

/** Standard base64 of the UTF-8 bytes, on one line (Codex: "encode it with base64 (no wrapping)"). */
export function base64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/* ----------------------------------------------------------------- payloads */

const CLAUDE_SOURCES = Object.freeze(['https://code.claude.com/docs/en/managed-settings (read 2026-10-19): the com.anthropic.claudecode managed preferences domain takes "the same top-level keys as managed-settings.json, with nested settings as dictionaries and lists as plist arrays"; MDM ranks above the managed settings files']);
const CODEX_SOURCES = Object.freeze(['https://learn.chatgpt.com/docs/enterprise/managed-configuration (read 2026-10-19): com.openai.codex:requirements_toml_base64, a base64-encoded TOML payload with no wrapping; the MDM layer ranks above /etc/codex/requirements.toml, and "Higher-precedence layers override ordinary scalar and list values from lower layers"']);

export interface MdmPayloadOptions {
  binary?: string;
  /** Codex `deny_read` (default true; Codex then rejects full-access permissions). */
  codexDenyRead?: boolean;
}

/** The closing words of the payloads' last note; `fleetMdmPayloads` rewords exactly this when it adds the per-workspace VS Code payloads. */
export const MDM_NOT_TENANT_SPECIFIC = 'nothing here is tenant-specific.';

/** Every payload this release generates (`governagents install --managed --print-mdm`, `GET /fleet/mdm-payloads`). */
export function managedMdmPayloads(options: MdmPayloadOptions = {}): MdmPayloads {
  const binary = options.binary ?? MANAGED_BINARY;
  const claude = claudeCodeManagedSettings(binary);
  const toml = codexManagedRequirementsToml(binary, { denyRead: options.codexDenyRead !== false });
  const b64 = base64Utf8(toml);
  return {
    format: 1,
    catalogVersion: NATIVE_FLOOR_CATALOG_VERSION,
    binary,
    payloads: [
      {
        id: 'claude-code.macos-plist', runtime: 'claude-code', os: 'darwin', format: 'plist',
        filename: `${CLAUDE_CODE_MDM_DOMAIN}.plist`, mediaType: 'application/x-plist', target: { domain: CLAUDE_CODE_MDM_DOMAIN },
        content: plistXml(claude),
        description: `Claude Code managed settings for the ${CLAUDE_CODE_MDM_DOMAIN} managed preferences domain (a custom settings profile in Jamf, Intune or another MDM): the Govern Agents hooks with onFailure "block", allowManagedHooksOnly, disableBypassPermissionsMode, allowManagedPermissionRulesOnly and the critical-tier permissions.deny floor. Use it where an MDM profile already delivers Claude Code settings (it then outranks the installer's drop-in): add these keys to that profile rather than deploying a second one.`,
        sources: CLAUDE_SOURCES,
      },
      {
        id: 'codex.requirements-toml-base64', runtime: 'codex', os: 'darwin', format: 'base64',
        filename: 'codex-requirements.toml.base64', mediaType: 'text/plain', target: { domain: CODEX_MDM_DOMAIN, key: CODEX_MDM_REQUIREMENTS_KEY },
        content: `${b64}\n`,
        description: `Codex requirements.toml as base64 for the ${CODEX_MDM_DOMAIN} key ${CODEX_MDM_REQUIREMENTS_KEY}: the managed hooks (allow_managed_hooks_only, [features] hooks, [hooks] managed_dir and the hook tables) and the critical-tier floor ([rules] prefix_rules, [permissions.filesystem] deny_read). It decodes to the requirements.toml the managed installer writes on a new machine. The MDM layer outranks /etc/codex/requirements.toml and its lists replace the file's, so if your profile already sets ${CODEX_MDM_REQUIREMENTS_KEY}, merge these tables into your TOML and encode it again.`,
        sources: CODEX_SOURCES,
      },
      {
        id: 'codex.macos-plist', runtime: 'codex', os: 'darwin', format: 'plist',
        filename: `${CODEX_MDM_DOMAIN}.plist`, mediaType: 'application/x-plist', target: { domain: CODEX_MDM_DOMAIN },
        content: plistXml({ [CODEX_MDM_REQUIREMENTS_KEY]: b64 }),
        description: `The same base64 requirements in a ${CODEX_MDM_DOMAIN} property list, for an MDM that takes a preference file.`,
        sources: CODEX_SOURCES,
      },
    ],
    notes: [
      `Every hook entry runs ${binary}, which the managed installer (governagents install --managed) puts there: deploy the installer with these payloads. Without the binary, Claude Code blocks every tool call (onFailure "block") and Codex lets calls through to its native rules.`,
      `The rules are the critical tier only, so a gated call can still be approved; ${MDM_NOT_TENANT_SPECIFIC}`,
    ],
  };
}
