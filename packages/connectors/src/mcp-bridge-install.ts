/**
 * The `governagents mcp` bridge's install data ("The installer sets each runtime's MCP tool timeout").
 *
 * Per runtime and install mode, the MCP server entry an installer writes so
 * the runtime starts the bridge, and the runtime's per-server tool-timeout
 * key. The facts (which file, which servers map, which key and unit, the
 * defaults) come from `capabilities.json`'s `mcp` entry, each with the
 * vendor page and the date it was read; this file adds only what we choose:
 *
 *   - the command: `/usr/bin/env -i <binary> mcp --runtime <runtime>
 *     --tool-timeout <s>`, the hook commands' empty environment (the Bun
 *     runtime inside the binary reads `BUN_OPTIONS` before our code runs);
 *   - the server name: `governagents`, or `governagents-bridge` when the user
 *     has an entry of their own called `governagents` (the writer never renames or
 *     replaces an entry that is not ours);
 *   - the tool timeout: `MCP_BRIDGE_TOOL_TIMEOUT_SECONDS` (600 s, the hook's
 *     approval wait) where the runtime has a key, written to that key and to
 *     `--tool-timeout`; where it has none (Cursor, VS Code), the recorded
 *     default (`mcpToolTimeoutDefault`: 30 s assumed until a live run
 *     measures one), on `--tool-timeout` alone;
 *   - in a committed project file, the standard user install path in the
 *     runtime's own variable syntax, never one machine's path.
 *
 * Who writes what: the Claude Code and Cursor writers
 * (`packages/cli/src/writers/`), the Codex and Copilot CLI writers, 5.7.2
 * the managed installs. No writer covers VS Code's user profile
 * `mcp.json` (no documented path); the guide shows the entry.
 *
 * Pure: no I/O beyond the capabilities JSON import (`pnpm lint:oss`).
 */
import { CAPABILITIES, mcpCapabilitiesFor, type CapabilitiesFile, type InstallMode } from './capabilities';
import { equivalentInstallBinaries, HOOK_ENV_PREFIX, HOOK_WAIT_TIMEOUT_SECONDS, shellWord } from './hook-install';
import { MCP_BRIDGE_RUNTIMES, MCP_BRIDGE_TIMEOUT_RANGE, isMcpBridgeRuntime, mcpToolTimeoutDefault, type McpBridgeRuntime } from './hooks/mcp-bridge';
import { HOOK_INSTALL_MODES, type HookInstallFile, type HookInstallMode, type HookInstallScope, type McpBridgeBinaryForm, type McpBridgeInstallModeSpec, type McpBridgeInstallSpec } from './types';

export { MCP_BRIDGE_RUNTIMES, type McpBridgeRuntime };

/** The entry's names, in order of preference. */
export const MCP_BRIDGE_SERVER_NAMES: readonly string[] = Object.freeze(['governagents', 'governagents-bridge']);

/** The tool timeout an installer sets where the runtime has a key: the hook's approval wait. */
export const MCP_BRIDGE_TOOL_TIMEOUT_SECONDS = HOOK_WAIT_TIMEOUT_SECONDS;

/** The standard user install path, after the runtime's home variable. */
const INSTALL_PATH_TAIL = '/.governagents/bin/governagents';

/** A per-machine spelling: one of the home variables the runtimes document, then the install path. */
const PER_MACHINE_SPELLING = /^\$\{(HOME|userHome)\}\/[A-Za-z0-9_@%+=:,./-]+$/;

const CAP_MODE: Readonly<Record<HookInstallMode, InstallMode>> = Object.freeze({ user: 'user', repo: 'project', managed: 'managed' });
const SCOPE: Readonly<Record<HookInstallMode, HookInstallScope>> = Object.freeze({ user: 'home', repo: 'project', managed: 'system' });

interface RuntimeChoice {
  /** The modes recorded here (5.7.2 adds managed). */
  modes: Partial<Record<HookInstallMode, { id: string; perMachine?: { spelling: string; confirmed: boolean; note: string }; backup?: 'hash-only'; notes?: readonly string[] }>>;
  entryType?: string;
  fields?: Readonly<Record<string, readonly string[]>>;
}

const CHOICES: Readonly<Record<McpBridgeRuntime, RuntimeChoice>> = Object.freeze({
  'claude-code': {
    entryType: 'stdio',
    modes: {
      user: {
        id: 'claude-code.mcp.user',
        backup: 'hash-only',
        notes: [
          'Claude Code writes ~/.claude.json for itself (code.claude.com/docs/en/settings): apply with no Claude Code session running, then run verify; a running session that saves the file can drop the entry',
          'the per-server timeout is documented for .mcp.json entries; whether ~/.claude.json honours it is not documented, and without it Claude Code waits about 28 hours, so the bridge\'s own --tool-timeout bounds the wait either way',
        ],
      },
      repo: {
        id: 'claude-code.mcp.project',
        perMachine: { spelling: `\${HOME}${INSTALL_PATH_TAIL}`, confirmed: true, note: 'Claude Code expands ${VAR} in a .mcp.json entry\'s command and args (code.claude.com/docs/en/mcp, read 2026-10-16)' },
        notes: ['an interactive Claude Code session asks before it uses a server from a project\'s .mcp.json; claude -p and the Agent SDK load it without asking (code.claude.com/docs/en/mcp)'],
      },
    },
  },
  cursor: {
    entryType: 'stdio',
    modes: {
      user: { id: 'cursor.mcp.user', notes: ['Cursor documents no MCP tool timeout, so the entry carries none and the bridge gives up at the assumed default less 10 s; the live run measures the real one'] },
      repo: {
        id: 'cursor.mcp.project',
        perMachine: { spelling: `\${userHome}${INSTALL_PATH_TAIL}`, confirmed: true, note: 'Cursor resolves ${userHome} in an mcp.json entry\'s command and args (cursor.com/docs/context/mcp, read 2026-10-16)' },
        notes: ['Cursor documents no MCP tool timeout, so the entry carries none and the bridge gives up at the assumed default less 10 s; the live run measures the real one'],
      },
    },
  },
  codex: {
    // TOML: `[mcp_servers.governagents]` with command, args and tool_timeout_sec. The writer writes it.
    modes: { user: { id: 'codex.config.user', notes: ['written by the Codex writer, in the same config.toml as features.hooks'] } },
  },
  'copilot-cli': {
    entryType: 'local',
    fields: { tools: Object.freeze(['*']) },
    modes: {
      user: { id: 'copilot-cli.mcp.user', notes: ['written by the Copilot CLI writer'] },
      repo: {
        id: 'copilot-cli.mcp.project',
        perMachine: { spelling: `\${HOME}${INSTALL_PATH_TAIL}`, confirmed: false, note: 'Copilot CLI documents $VAR expansion in a server\'s env only, not in command or args (docs.github.com/en/copilot/reference/cli-command-reference, read 2026-10-16); unconfirmed until a live run' },
        notes: ['written by the Copilot CLI writer; .github/mcp.json loads only in a trusted folder'],
      },
    },
  },
  'copilot-vscode': {
    entryType: 'stdio',
    modes: {
      repo: {
        id: 'copilot-vscode.mcp.project',
        perMachine: { spelling: `\${userHome}${INSTALL_PATH_TAIL}`, confirmed: false, note: 'the VS Code MCP reference shows ${userHome} only in an example and points to the predefined-variables reference (code.visualstudio.com/docs/copilot/reference/mcp-configuration, read 2026-10-16); unconfirmed until a live run' },
        notes: ['no writer covers VS Code; the copilot-vscode guide shows the entry', 'VS Code documents no MCP tool timeout, so the entry carries none and the bridge gives up at the assumed default less 10 s'],
      },
    },
  },
});

/** A capabilities path (`~/x`, `x`, `/x`) as a `HookInstallFile` path for the mode's scope. */
function installPath(capPath: string, mode: HookInstallMode): string {
  if (mode === 'user') {
    if (!capPath.startsWith('~/')) throw new Error(`a user MCP config path must start with ~/: ${capPath}`);
    return capPath.slice(2);
  }
  return capPath;
}

function formatOf(p: string): HookInstallFile['format'] {
  return p.endsWith('.toml') ? 'toml' : 'json';
}

/**
 * The bridge's install data for one runtime, from the record's `mcp` entry.
 * A mode is present when both the record names its config file and a choice
 * is recorded above. Throws when the record has no `mcp` entry for a bridge
 * runtime (a broken record is a bug, never a guess).
 */
export function mcpBridgeInstallFor(runtime: McpBridgeRuntime, record: CapabilitiesFile = CAPABILITIES): McpBridgeInstallSpec {
  const mcp = mcpCapabilitiesFor(runtime, record);
  if (!mcp) throw new Error(`capabilities.json has no mcp entry for ${runtime}`);
  const choice = CHOICES[runtime];
  const keyed = mcp.toolTimeout.key !== null && mcp.toolTimeout.unit !== null ? { key: mcp.toolTimeout.key, unit: mcp.toolTimeout.unit } : null;
  const seconds = keyed ? MCP_BRIDGE_TOOL_TIMEOUT_SECONDS : mcpToolTimeoutDefault(runtime, record).seconds;
  const out: McpBridgeInstallSpec = {};
  for (const mode of HOOK_INSTALL_MODES) {
    const c = choice.modes[mode];
    const f = mcp.configFiles[CAP_MODE[mode]];
    if (!c || !f) continue;
    const p = installPath(f.path, mode);
    const binary: McpBridgeBinaryForm = mode === 'repo' && c.perMachine ? Object.freeze({ kind: 'per-machine' as const, ...c.perMachine }) : Object.freeze({ kind: 'absolute' as const });
    const spec: McpBridgeInstallModeSpec = {
      file: Object.freeze({ id: c.id, scope: SCOPE[mode], path: p, format: formatOf(p) }),
      serversKey: f.key,
      serverNames: MCP_BRIDGE_SERVER_NAMES,
      ...(choice.entryType ? { entryType: choice.entryType } : {}),
      ...(choice.fields ? { fields: choice.fields } : {}),
      prefix: HOOK_ENV_PREFIX,
      binary,
      runtime,
      toolTimeout: keyed ? Object.freeze(keyed) : null,
      toolTimeoutSeconds: seconds,
      ...(c.backup ? { backup: c.backup } : {}),
      sources: Object.freeze([f.source, mcp.toolTimeout.source]),
      ...(c.notes ? { notes: Object.freeze([...c.notes]) } : {}),
    };
    out[mode] = Object.freeze(spec);
  }
  return Object.freeze(out);
}

/** Every bridge runtime's install data, from the committed record. */
export const MCP_BRIDGE_INSTALL: Readonly<Record<McpBridgeRuntime, McpBridgeInstallSpec>> = Object.freeze(
  Object.fromEntries(MCP_BRIDGE_RUNTIMES.map((r) => [r, mcpBridgeInstallFor(r)])) as Record<McpBridgeRuntime, McpBridgeInstallSpec>,
);

function checkAbsolute(binary: string | undefined): string {
  if (!binary) throw new Error('an absolute-path MCP entry needs the binary path (realpath of the installed binary)');
  if (!binary.startsWith('/')) throw new Error(`the bridge binary must be an absolute path, not ${JSON.stringify(binary)}`);
  if (/[\0\n\r]/.test(binary)) throw new Error('the bridge binary path has a control character');
  return binary;
}

/** The binary as the entry names it: the absolute path, or the per-machine spelling. */
export function mcpBridgeBinaryWord(spec: McpBridgeInstallModeSpec, binary?: string): string {
  if (spec.binary.kind === 'absolute') return checkAbsolute(binary);
  if (!PER_MACHINE_SPELLING.test(spec.binary.spelling)) throw new Error(`a per-machine binary must be \${HOME}/… or \${userHome}/…, not ${JSON.stringify(spec.binary.spelling)}`);
  return spec.binary.spelling;
}

/** The words the entry runs: `[...prefix, <binary>, 'mcp', '--runtime', <runtime>, '--tool-timeout', <s>]`. */
export function mcpBridgeWords(spec: McpBridgeInstallModeSpec, binary?: string): string[] {
  const s = spec.toolTimeoutSeconds;
  if (!Number.isInteger(s) || s < MCP_BRIDGE_TIMEOUT_RANGE.min || s > MCP_BRIDGE_TIMEOUT_RANGE.max) {
    throw new Error(`a bridge tool timeout must be a whole number of seconds from ${MCP_BRIDGE_TIMEOUT_RANGE.min} to ${MCP_BRIDGE_TIMEOUT_RANGE.max}, not ${s}`);
  }
  return [...spec.prefix, mcpBridgeBinaryWord(spec, binary), 'mcp', '--runtime', spec.runtime, '--tool-timeout', String(s)];
}

/** Words as one command line (each shell-quoted when needed): what messages show and what a writer records as ours. */
export function mcpCommandLine(words: readonly string[]): string {
  return words.map(shellWord).join(' ');
}

/** The entry's words, `[command, ...args]`, or null when it is not a command entry (an http server, a malformed one). */
export function mcpEntryWords(entry: unknown): string[] | null {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
  const e = entry as Record<string, unknown>;
  if (typeof e.command !== 'string' || e.command === '') return null;
  const args = e.args === undefined ? [] : e.args;
  if (!Array.isArray(args) || !args.every((a) => typeof a === 'string')) return null;
  return [e.command, ...(args as string[])];
}

export interface RenderedMcpBridgeEntry {
  /** The entry, keys in order: `type`, `command`, `args`, the runtime's fields, the timeout key. */
  entry: Record<string, unknown>;
  words: string[];
  commandLine: string;
}

/** The entry for one mode and binary. Throws on a binary or timeout it cannot write safely. */
export function renderMcpBridgeEntry(spec: McpBridgeInstallModeSpec, binary?: string): RenderedMcpBridgeEntry {
  const words = mcpBridgeWords(spec, binary);
  const entry: Record<string, unknown> = {};
  if (spec.entryType) entry.type = spec.entryType;
  entry.command = words[0];
  entry.args = words.slice(1);
  for (const [k, v] of Object.entries(spec.fields ?? {})) entry[k] = Array.isArray(v) ? [...v] : v;
  if (spec.toolTimeout) entry[spec.toolTimeout.key] = spec.toolTimeout.unit === 'milliseconds' ? spec.toolTimeoutSeconds * 1000 : spec.toolTimeoutSeconds;
  return { entry, words, commandLine: mcpCommandLine(words) };
}

const startsWith = (words: readonly string[], head: readonly string[]) => head.length <= words.length && head.every((w, i) => words[i] === w);

/**
 * Whether an entry is ours (the ownership rule): its words
 * start with `/usr/bin/env -i <binary> mcp` or `<binary> mcp` (a hand-made
 * registration of this binary), or its command line is one a writer recorded
 * writing (`known`: an older binary path). Nothing else, whatever its name.
 */
export function isOwnedMcpBridgeEntry(entry: unknown, spec: McpBridgeInstallModeSpec, binary?: string, known: ReadonlySet<string> = new Set()): boolean {
  const words = mcpEntryWords(entry);
  if (!words) return false;
  if (known.has(mcpCommandLine(words))) return true;
  let bin: string;
  try { bin = mcpBridgeBinaryWord(spec, binary); } catch { return false; }
  // The user install's binary under every spelling from before or after the rename (`equivalentInstallBinaries`).
  return equivalentInstallBinaries(bin).some((b) => startsWith(words, [...spec.prefix, b, 'mcp']) || startsWith(words, [b, 'mcp']));
}

const NAME = /^[A-Za-z0-9_-]{1,64}$/;

/** What would make a mode's data unsafe or impossible to write, as messages; empty when it is sound. */
export function mcpBridgeInstallProblems(spec: McpBridgeInstallSpec): string[] {
  const out: string[] = [];
  for (const mode of HOOK_INSTALL_MODES) {
    const m = spec[mode];
    if (!m) continue;
    const at = `mcpBridgeInstall.${mode}`;
    if (m.file.scope !== SCOPE[mode]) out.push(`${at}.file: a ${mode} install writes ${SCOPE[mode]} files, not ${m.file.scope}`);
    if (SCOPE[mode] !== 'system' && (m.file.path.startsWith('/') || m.file.path.startsWith('~') || m.file.path.split('/').includes('..'))) out.push(`${at}.file.path must be relative to the ${SCOPE[mode]} root: ${m.file.path}`);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(m.serversKey)) out.push(`${at}.serversKey is not a key: ${m.serversKey}`);
    if (m.serverNames.length === 0 || !m.serverNames.every((n) => NAME.test(n))) out.push(`${at}.serverNames must be plain names`);
    if (m.prefix.join(' ') !== HOOK_ENV_PREFIX.join(' ')) out.push(`${at}.prefix must be ${HOOK_ENV_PREFIX.join(' ')}`);
    const want = mode === 'repo' ? 'per-machine' : 'absolute';
    if (m.binary.kind !== want) out.push(`${at}.binary: a ${mode} install names the binary ${want === 'absolute' ? 'by its absolute path' : 'in the per-machine form'}`);
    if (m.binary.kind === 'per-machine' && !PER_MACHINE_SPELLING.test(m.binary.spelling)) out.push(`${at}.binary: ${m.binary.spelling} is not \${HOME}/… or \${userHome}/…`);
    if (!isMcpBridgeRuntime(m.runtime)) out.push(`${at}.runtime is not a bridge runtime: ${m.runtime}`);
    if (!Number.isInteger(m.toolTimeoutSeconds) || m.toolTimeoutSeconds < MCP_BRIDGE_TIMEOUT_RANGE.min || m.toolTimeoutSeconds > MCP_BRIDGE_TIMEOUT_RANGE.max) out.push(`${at}.toolTimeoutSeconds ${m.toolTimeoutSeconds} is outside ${MCP_BRIDGE_TIMEOUT_RANGE.min}..${MCP_BRIDGE_TIMEOUT_RANGE.max}`);
    const reserved = new Set(['type', 'command', 'args', ...(m.toolTimeout ? [m.toolTimeout.key] : [])]);
    for (const k of Object.keys(m.fields ?? {})) if (reserved.has(k)) out.push(`${at}.fields.${k} would shadow the entry's own key`);
    if (m.sources.length === 0) out.push(`${at}.sources: name the documentation the values come from`);
  }
  return out;
}
