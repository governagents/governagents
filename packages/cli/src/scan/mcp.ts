/**
 * The MCP servers in each coding agent's config. The files are the `mcp` lists of `SCAN_RUNTIME_TABLE`
 * (`./runtimes.ts`, checked against `capabilities.json`); one file read by two runtimes is read once
 * and lists both.
 *
 * A server is listed by name, transport, and command (its `command`, never its arguments) or the
 * URL's origin (never its path, query or user part). Its arguments, environment, headers and URL are
 * read only to find secrets with the hook's detector catalog: a server whose entry holds one is
 * listed with the count, and the config file appears among the credential files (type `mcp-config`)
 * with each secret's location and fingerprint. A value is never printed. `~/.claude.json` also holds
 * Claude Code's sign-in session; only its top-level servers map is read.
 *
 * On Windows the files resolve through the Windows path table, the reads go through the scan's
 * `ScanFs`, and VS Code's user `mcp.json` under `<APPDATA>\Code\User\` (`WINDOWS_EXTRA_MCP_FILES`) is read too: a
 * starting location  lists (VS Code documents its user settings folder there, not this file),
 * to confirm on the clean Windows VM (live).
 */
import * as path from 'node:path';
import { mcpEntryWords } from '@governagents/connectors';
import { configFileCandidates, pathApiFor, roamingAppDataDir, type PathContext, type PlatformTable } from '../platform/index';
import type { CredentialEntry, CredentialFileReport } from './credentials';
import { safeLabel } from './credentials';
import { octalMode, readableByOthers, realScanFs, type ScanFs } from './files';
import { SCAN_RUNTIME_TABLE, type McpConfigFile, type ScanRuntime } from './runtimes';
import type { SecretRedactor } from './secrets';

export interface McpServerReport {
  name: string;
  /** The config file (absolute). */
  file: string;
  scope: 'user' | 'project';
  /** The runtimes that read this file. */
  runtimes: ScanRuntime[];
  /** The entry's own `type`, else `stdio` for a command and `http` for a URL; `unknown` for neither. */
  transport: string;
  /** The program a stdio server runs (its `command`, as written, with any detected secret replaced by its token), else null. */
  command: string | null;
  /** How many arguments it passes (never what they are). */
  args: number;
  /** A remote server's origin (`https://mcp.example.com`), else null. */
  origin: string | null;
  /** How many secrets the detector found in the entry. */
  secrets: number;
  /** The entry runs Govern Agents' own `governagents mcp` bridge, which `governagents init` writes. */
  swayantra: boolean;
}

export interface McpConfigReport {
  file: string;
  scope: 'user' | 'project';
  runtimes: ScanRuntime[];
  /** Why the file could not be read as an MCP config. */
  unreadable?: string;
  servers: McpServerReport[];
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function parseConfig(text: string, format: 'json' | 'toml'): unknown {
  if (format === 'json') return JSON.parse(text);
  const toml = (globalThis as { Bun?: { TOML?: { parse(s: string): unknown } } }).Bun?.TOML;
  if (!toml) throw new Error('no TOML parser');
  return toml.parse(text);
}

/** Where a table entry is on this machine (the path table's overrides apply), or null (a project file outside a repository). */
export function mcpConfigPath(entry: McpConfigFile, platform: PlatformTable, ctx: PathContext): string | null {
  if (entry.scope === 'project' && !ctx.projectDir) return null;
  if (entry.platformId) {
    const loc = platform.configFiles[entry.platformId];
    if (loc) {
      try { return configFileCandidates(loc, ctx)[0] ?? null; } catch { return null; }
    }
  }
  const P = pathApiFor(ctx.home);
  if (entry.scope === 'project') return P.join(ctx.projectDir!, entry.path);
  return entry.path.startsWith('~/') ? P.join(ctx.home, entry.path.slice(2)) : null;
}

/** MCP files the scan reads on Windows beyond the shared table: VS Code's user `mcp.json` (the spec's starting location). */
export function windowsExtraMcpFiles(ctx: PathContext): Array<{ runtime: ScanRuntime; file: string; entry: McpConfigFile }> {
  return [{ runtime: 'copilot-vscode', file: path.win32.join(roamingAppDataDir(ctx), 'Code', 'User', 'mcp.json'), entry: { scope: 'user', path: '<APPDATA>\\Code\\User\\mcp.json', format: 'json', key: 'servers' } }];
}

/** An origin, never a path, query or user part; null for a value that is not an http(s) URL. */
function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? `${u.protocol}//${u.host}` : null;
  } catch {
    return null;
  }
}

/** A command entry that runs `<…/governagents> mcp …` (the bridge, under any binary path; `swayantra`, the earlier name, too). */
function isSwayantraBridge(entry: unknown): boolean {
  const words = mcpEntryWords(entry) ?? [];
  // `governagents.exe` too, by either separator and in any case.
  return words.some((w, i) => /^(?:governagents|swayantra)(?:\.exe)?$/i.test(path.win32.basename(w)) && words[i + 1] === 'mcp');
}

/** Every string in an entry with its key path (`env.GITHUB_TOKEN`, `args[2]`), for the detector. */
function leaves(v: unknown, at: string, out: Array<{ at: string; key: string | null; value: string }>, depth = 0): void {
  if (depth > 6) return;
  if (typeof v === 'string') { out.push({ at, key: at.split('.').pop()?.replace(/\[\d+\]$/, '') ?? null, value: v }); return; }
  if (Array.isArray(v)) { v.forEach((x, i) => leaves(x, `${at}[${i}]`, out, depth + 1)); return; }
  if (isObject(v)) for (const [k, x] of Object.entries(v)) leaves(x, at ? `${at}.${k}` : k, out, depth + 1);
}

/** The secrets in one server entry: each string scanned with its key as context (`KEY=value`, so assignment-shaped rules see a name). */
function entrySecrets(name: string, mapKey: string, entry: Record<string, unknown>, redactor: SecretRedactor): CredentialEntry[] {
  const found: CredentialEntry[] = [];
  const all: Array<{ at: string; key: string | null; value: string }> = [];
  leaves(entry, '', all);
  for (const leaf of all) {
    if (!leaf.value) continue;
    const prefix = leaf.key && !/\[\d+\]$/.test(leaf.at) ? `${leaf.key}=` : '';
    const text = `${prefix}${leaf.value}`;
    for (const d of redactor.detect(text)) {
      if (d.end <= prefix.length) continue;
      redactor.remember(leaf.value);
      found.push({ location: safeLabel(redactor, `${mapKey}.${name}.${leaf.at}`), detector: d.detector, confidence: d.confidence, fingerprint: d.fingerprint });
    }
  }
  return found;
}

/** The MCP servers of every runtime's config files on this machine, and the configs that hold secrets as credential files. */
export function scanMcpConfigs(platform: PlatformTable, ctx: PathContext, redactor: SecretRedactor, fs: ScanFs = realScanFs): { configs: McpConfigReport[]; credentialFiles: CredentialFileReport[] } {
  // One file, every runtime that reads it (the same path and servers map; on Windows, as Windows compares paths).
  const windows = platform.os === 'win32';
  const fileKey = (p: string) => (windows ? p.toLowerCase().replace(/\//g, '\\') : p);
  const byFile = new Map<string, { file: string; entry: McpConfigFile; runtimes: ScanRuntime[] }>();
  const add = (runtime: ScanRuntime, p: string, entry: McpConfigFile) => {
    const k = `${fileKey(p)}\0${entry.key}`;
    const have = byFile.get(k);
    if (have) have.runtimes.push(runtime);
    else byFile.set(k, { file: p, entry, runtimes: [runtime] });
  };
  for (const rt of SCAN_RUNTIME_TABLE) {
    for (const entry of rt.mcp) {
      const p = mcpConfigPath(entry, platform, ctx);
      if (p) add(rt.runtime, p, entry);
    }
  }
  if (windows) for (const x of windowsExtraMcpFiles(ctx)) add(x.runtime, x.file, x.entry);
  const configs: McpConfigReport[] = [];
  const credentialFiles: CredentialFileReport[] = [];
  for (const { file, entry, runtimes } of byFile.values()) {
    const r = fs.readCapped(file);
    if (r.state === 'absent') continue;
    const base = { file, scope: entry.scope, runtimes };
    if (r.state === 'error') { configs.push({ ...base, unreadable: r.reason, servers: [] }); continue; }
    if (r.truncated) { configs.push({ ...base, unreadable: 'larger than 1 MiB; not read', servers: [] }); continue; }
    let doc: unknown;
    // The parser's message is never kept: it can quote the text it stopped at.
    try { doc = parseConfig(r.text, entry.format); } catch { configs.push({ ...base, unreadable: `not valid ${entry.format.toUpperCase()}`, servers: [] }); continue; }
    const map = isObject(doc) ? doc[entry.key] : undefined;
    if (map === undefined) { configs.push({ ...base, servers: [] }); continue; }
    if (!isObject(map)) { configs.push({ ...base, unreadable: `${entry.key} is not a map`, servers: [] }); continue; }
    const servers: McpServerReport[] = [];
    const secrets: CredentialEntry[] = [];
    for (const [rawName, e] of Object.entries(map)) {
      const name = safeLabel(redactor, rawName);
      if (!isObject(e)) { servers.push({ name, file, scope: entry.scope, runtimes, transport: 'unknown', command: null, args: 0, origin: null, secrets: 0, swayantra: false }); continue; }
      const command = typeof e.command === 'string' && e.command.trim() ? safeLabel(redactor, e.command.trim()) : null;
      const url = typeof e.url === 'string' ? e.url : null;
      const origin = url ? originOf(url) : null;
      const transport = typeof e.type === 'string' && e.type ? safeLabel(redactor, e.type) : command ? 'stdio' : url ? 'http' : 'unknown';
      const found = entrySecrets(rawName, entry.key, e, redactor);
      secrets.push(...found);
      servers.push({ name, file, scope: entry.scope, runtimes, transport, command, args: Array.isArray(e.args) ? e.args.length : 0, origin: origin ? safeLabel(redactor, origin) : null, secrets: found.length, swayantra: isSwayantraBridge(e) });
    }
    configs.push({ ...base, servers });
    if (secrets.length) {
      credentialFiles.push({
        type: 'mcp-config',
        label: 'MCP config',
        path: file,
        scope: entry.scope === 'user' ? 'home' : 'project',
        mode: fs.modes ? octalMode(r.mode) : null,
        readableByOthers: fs.modes ? readableByOthers(r.mode) : null,
        symlink: r.symlink,
        truncated: false,
        helpers: [],
        credentials: secrets,
        source: `the ${entry.key} map of a file packages/connectors/src/capabilities.json records for ${runtimes.join(', ')} (mcp.configFiles)`,
      });
    }
  }
  return { configs, credentialFiles };
}
