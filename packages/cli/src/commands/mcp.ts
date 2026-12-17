/**
 * `governagents mcp --runtime <runtime> [--tool-timeout <s>]`: the stdio MCP bridge a coding-agent runtime registers as an MCP
 * server (`../mcp-bridge.ts`). The installer writes the entry
 * (`/usr/bin/env -i <binary> mcp --runtime <runtime> --tool-timeout <s>`,
 * `@governagents/connectors` `mcpBridgeInstall`).
 *
 *   - `--runtime` is one of `MCP_BRIDGE_RUNTIMES` (claude-code, cursor,
 *     codex, copilot-cli, copilot-vscode);
 *   - `--tool-timeout` is the runtime's MCP tool timeout in seconds (1 to
 *     86400), which the bridge gives up 10 s before; without it, the
 *     runtime's recorded default (`mcpToolTimeoutDefault`).
 *
 * Configuration is the hook's (`../hook/config.ts`): no environment variable
 * is read. Exit codes: 0 when stdin closes; 2 for bad arguments (on stderr,
 * so the runtime shows why the server did not start).
 */
import { isMcpBridgeRuntime, MCP_BRIDGE_RUNTIMES, MCP_BRIDGE_TIMEOUT_RANGE, mcpToolTimeoutDefault, type McpBridgeRuntime } from '@governagents/connectors/hooks';
import { currentAccount, loadHookConfig, type ConfigResult } from '../hook/config';
import { runMcpBridge } from '../mcp-bridge';

export const MCP_USAGE = `usage: governagents mcp --runtime <${MCP_BRIDGE_RUNTIMES.join('|')}> [--tool-timeout <seconds>]`;

export interface McpArgs {
  runtime: McpBridgeRuntime;
  /** Seconds; null when the flag was not given (the recorded default applies). */
  toolTimeoutSec: number | null;
}

/** Parse the flags (`--name value` or `--name=value`); anything else is refused. */
export function parseMcpArgs(argv: readonly string[]): { ok: true; args: McpArgs } | { ok: false; error: string } | { ok: 'help' } {
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === '--help' || a === '-h') return { ok: 'help' };
    if (!a.startsWith('--')) return { ok: false, error: `unexpected argument ${JSON.stringify(a)}` };
    const eq = a.indexOf('=');
    const name = eq >= 0 ? a.slice(2, eq) : a.slice(2);
    if (name !== 'runtime' && name !== 'tool-timeout') return { ok: false, error: `unknown flag ${a.split('=')[0]}` };
    let v: string | undefined;
    if (eq >= 0) v = a.slice(eq + 1);
    else { v = argv[i + 1]; i += 1; }
    if (v === undefined || v === '' || v.startsWith('--')) return { ok: false, error: `--${name} needs a value` };
    if (flags.has(name)) return { ok: false, error: `--${name} given twice` };
    flags.set(name, v);
  }
  const runtime = flags.get('runtime');
  if (!isMcpBridgeRuntime(runtime)) return { ok: false, error: `--runtime must be one of ${MCP_BRIDGE_RUNTIMES.join(', ')}` };
  const raw = flags.get('tool-timeout');
  let toolTimeoutSec: number | null = null;
  if (raw !== undefined) {
    const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
    if (!Number.isSafeInteger(n) || n < MCP_BRIDGE_TIMEOUT_RANGE.min || n > MCP_BRIDGE_TIMEOUT_RANGE.max) return { ok: false, error: `--tool-timeout must be a whole number of seconds from ${MCP_BRIDGE_TIMEOUT_RANGE.min} to ${MCP_BRIDGE_TIMEOUT_RANGE.max}` };
    toolTimeoutSec = n;
  }
  return { ok: true, args: { runtime, toolTimeoutSec } };
}

export interface McpMainDeps {
  loadConfig(): ConfigResult;
  input: AsyncIterable<string | Uint8Array>;
  output(text: string): Promise<void>;
  stderr(line: string): void;
  run: typeof runMcpBridge;
}

const realDeps = (): McpMainDeps => ({
  loadConfig: () => { const a = currentAccount(); return a.ok ? loadHookConfig(a.account) : a; },
  input: process.stdin as unknown as AsyncIterable<Uint8Array>,
  output: (text) => new Promise<void>((resolve) => { try { process.stdout.write(text, () => resolve()); } catch { resolve(); } }),
  stderr: (line) => { try { process.stderr.write(`${line}\n`); } catch { /* stderr closed */ } },
  run: runMcpBridge,
});

export async function mcpMain(argv: string[], deps: McpMainDeps = realDeps()): Promise<number> {
  const parsed = parseMcpArgs(argv);
  if (parsed.ok === 'help') { await deps.output(`${MCP_USAGE}\n`); return 0; }
  if (!parsed.ok) { deps.stderr(`governagents mcp: ${parsed.error}\n${MCP_USAGE}`); return 2; }
  const { runtime } = parsed.args;
  const fallback = mcpToolTimeoutDefault(runtime);
  const toolTimeoutSec = parsed.args.toolTimeoutSec ?? fallback.seconds;
  if (parsed.args.toolTimeoutSec === null) deps.stderr(`governagents mcp: no --tool-timeout; using ${runtime}'s ${fallback.basis} MCP tool timeout, ${toolTimeoutSec}s${fallback.capped ? ' (capped)' : ''}`);
  return deps.run({ runtime, input: deps.input, output: deps.output, stderr: deps.stderr, config: deps.loadConfig(), toolTimeoutSec });
}
