/**
 * What a connected MCP tool says about itself, as a fingerprint.
 *
 * A tool's description and input schema are text the model reads and acts on. A server can serve a harmless description
 * when the tool is approved and a different one later. The gateway and the proxy keep the fingerprint of the definition
 * that was approved and compare it with what the server serves now.
 *
 * The text is compared exactly. Nothing is trimmed or normalised, because invisible characters are one way to hide an
 * instruction. The order of keys in the input schema does not count: two servers may write the same schema differently.
 */
import { createHash } from 'node:crypto';

export interface ToolDefinition {
  description: string | null;
  inputSchema: unknown;
}

/** The parts of a definition that can change, in the order a person reads them. */
export const TOOL_DEFINITION_FIELDS = ['description', 'inputs'] as const;
export type ToolDefinitionField = (typeof TOOL_DEFINITION_FIELDS)[number];

/** JSON with every object's keys sorted, so the same value always gives the same text. */
function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value && typeof value === 'object') {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${stableJson(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/** The definition a server's `tools/list` row carries. A missing description and a missing schema are both `null`. */
export function toolDefinitionOf(tool: { description?: unknown; inputSchema?: unknown }): ToolDefinition {
  return { description: typeof tool.description === 'string' ? tool.description : null, inputSchema: tool.inputSchema ?? null };
}

/** `sha256:<hex>` of a definition. */
export function toolFingerprint(d: ToolDefinition): string {
  return `sha256:${createHash('sha256').update(stableJson({ description: d.description, inputSchema: d.inputSchema ?? null })).digest('hex')}`;
}

/** Which parts differ between two definitions; empty when they are the same. */
export function toolDefinitionChanges(before: ToolDefinition, after: ToolDefinition): ToolDefinitionField[] {
  const changed: ToolDefinitionField[] = [];
  if (before.description !== after.description) changed.push('description');
  if (stableJson(before.inputSchema ?? null) !== stableJson(after.inputSchema ?? null)) changed.push('inputs');
  return changed;
}
