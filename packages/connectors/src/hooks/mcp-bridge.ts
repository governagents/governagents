/**
 * The `governagents mcp` bridge's shared constants ("MCP from coding agents" and "The bridge waits like the
 * hook does").
 *
 * The bridge (`packages/cli/src/mcp-bridge.ts`) is a stdio MCP server a
 * coding-agent runtime registers; it signs every request to
 * `/t/{slug}/mcp` with the runtime's agent key and, on a gated
 * `tools/call`, waits for the approval and re-sends the identical call.
 * It gives up with the `request_created` result before the runtime's MCP
 * tool timeout. This file says which runtimes may run it and what that
 * timeout is when the installer passed none (`--tool-timeout`), from the
 * capabilities record's `mcp` entry (`../capabilities.json`):
 *
 *   - an observed default (a live run measured it);
 *   - else the vendor's documented default (Codex `tool_timeout_sec` 60 s,
 *     Copilot CLI `timeout` 30 000 ms, Claude Code about 28 hours);
 *   - else `MCP_BRIDGE_ASSUMED_TIMEOUT_SECONDS` (30 s, the shortest
 *     documented default among these runtimes) for a runtime that documents
 *     none (Cursor, VS Code), so an assumption never lets the bridge outlive
 *     the client;
 *
 * and never more than `MCP_BRIDGE_DEFAULT_CAP_SECONDS` (600 s, the hook's
 * own approval wait): a runtime whose default is hours still gets an answer
 * within ten minutes unless the installer asked for longer.
 *
 * Pure and cedar-free (the bridge is walked by `scripts/lint-hook-imports.mjs`).
 */
import { CAPABILITIES, type CapabilitiesFile, type CapabilityRuntime } from './capabilities';
import { mcpCapabilitiesFor } from '../capabilities';

/** The runtimes `governagents mcp --runtime` accepts: the coding agents whose MCP config the record covers. The cloud agent has no local MCP config. */
export const MCP_BRIDGE_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'] as const;
export type McpBridgeRuntime = (typeof MCP_BRIDGE_RUNTIMES)[number];

/** The tool timeout assumed for a runtime that documents none and has not been measured. */
export const MCP_BRIDGE_ASSUMED_TIMEOUT_SECONDS = 30;
/** The most a default (not an explicit `--tool-timeout`) may be. */
export const MCP_BRIDGE_DEFAULT_CAP_SECONDS = 600;
/** The range `--tool-timeout` accepts, as `governagents hook --timeout` does. */
export const MCP_BRIDGE_TIMEOUT_RANGE = Object.freeze({ min: 1, max: 86_400 });

export function isMcpBridgeRuntime(v: unknown): v is McpBridgeRuntime {
  return typeof v === 'string' && (MCP_BRIDGE_RUNTIMES as readonly string[]).includes(v);
}

export interface McpToolTimeoutDefault {
  seconds: number;
  /** Where the number comes from. */
  basis: 'observed' | 'documented' | 'assumed';
  /** True when the cap (`MCP_BRIDGE_DEFAULT_CAP_SECONDS`) lowered it. */
  capped: boolean;
}

/** The tool timeout the bridge assumes for `runtime` when the installer passed none. Total: never throws. */
export function mcpToolTimeoutDefault(runtime: McpBridgeRuntime, record: CapabilitiesFile = CAPABILITIES): McpToolTimeoutDefault {
  const d = mcpCapabilitiesFor(runtime as CapabilityRuntime, record)?.toolTimeout.defaultSeconds;
  const observed = typeof d?.value === 'number' && d.value >= MCP_BRIDGE_TIMEOUT_RANGE.min ? d.value : null;
  const documented = typeof d?.documented?.value === 'number' && d.documented.value >= MCP_BRIDGE_TIMEOUT_RANGE.min ? d.documented.value : null;
  const raw = observed ?? documented ?? MCP_BRIDGE_ASSUMED_TIMEOUT_SECONDS;
  const basis = observed !== null ? 'observed' : documented !== null ? 'documented' : 'assumed';
  const seconds = Math.min(Math.floor(raw), MCP_BRIDGE_DEFAULT_CAP_SECONDS);
  return { seconds, basis, capped: seconds < Math.floor(raw) };
}
