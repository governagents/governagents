/**
 * The capabilities record, for the hook adapters.
 *
 * This re-exports the loader (`../capabilities.ts`: what each runtime
 * and version does with hook output, observed by the live-agent harness) and
 * adds the two questions the adapters ask of it. It imports that file
 * directly, never `../index.ts`, so `@governagents/connectors/hooks` stays
 * cedar-free. There is one loader; this is not a second one.
 *
 * What the adapters read: whether a rewrite field works on a surface
 * (`outputRewrite.<surface>.<field>`, and the optional
 * `inputRewrite.<surface>.<field>`). A field is emitted only when the record
 * says `blocks` for it: the rewrite was observed to replace what ran or what
 * the model saw. `unverified`, `proceeds`, `n/a` and an absent entry all mean
 * the adapter leaves the field out.
 *
 * Whether a deny may also carry a context field (`denyContext.<field>`,
 * 1.11): only when the record says `blocks` for it.
 *
 * And (the Cursor adapter) whether a recorded run saw the runtime let
 * a call run after the hook answered `ask` (`blocking.<mode>.ask` is
 * `proceeds`, in the CLI entry or the IDE entry for that exact version): the
 * adapter then prints a deny in place of the ask (`askProceeds`).
 *
 * The record holds no per-event output schema; each adapter keeps the
 * runtime's documented output keys itself (`CLAUDE_CODE_OUTPUT_KEYS` in
 * `./claude.ts`, `CURSOR_OUTPUT_KEYS` in `./cursor.ts`).
 */
import type { ToolFamily } from './event';
import type { ResolvedCapabilities, ResolvedIdeCapabilities, RewriteSurface } from '../capabilities';

export {
  CAPABILITIES,
  CAPABILITY_RUNTIMES,
  REWRITE_SURFACES,
  capabilitiesFor,
  ideCapabilitiesFor,
  compareRuntimeVersions,
  validateCapabilities,
  type CapabilitiesFile,
  type CapabilityRuntime,
  type CapabilityValue,
  type Observation,
  type ResolvedCapabilities,
  type ResolvedIdeCapabilities,
  type RewriteSurface,
  type RuntimeVersionCapabilities,
} from '../capabilities';

/** The rewrite surface a tool family's input and output belong to; null for families no rewrite field covers (prompts, web, agents, other). */
export function rewriteSurfaceFor(family: ToolFamily): RewriteSurface | null {
  switch (family) {
    case 'shell':
      return 'shell';
    case 'file.read':
    case 'file.write':
    case 'file.delete':
      return 'file';
    case 'mcp':
      return 'mcp';
    default:
      return null;
  }
}

/** Whether the record observed `field` replacing the tool's input (`input`) or its output (`output`) on `surface`. False when anything is missing. */
export function rewriteWorks(caps: ResolvedCapabilities | undefined, kind: 'input' | 'output', surface: RewriteSurface | null, field: string): boolean {
  if (!caps || !surface) return false;
  const fields = kind === 'output' ? caps.outputRewrite?.[surface] : caps.inputRewrite?.[surface];
  const obs = fields && Object.prototype.hasOwnProperty.call(fields, field) ? fields[field] : undefined;
  return obs?.value === 'blocks';
}

/**
 * Whether the record observed a pre-tool deny that also carries the context
 * field `field` (Claude Code `additionalContext`) still stopping the call
 * (`denyContext.<field>` is `blocks`, 1.11). False when anything is missing:
 * the adapter then prints the plain deny, whose reason carries the same text.
 */
export function denyContextWorks(caps: ResolvedCapabilities | undefined, field: string): boolean {
  const fields = caps?.denyContext;
  const obs = fields && Object.prototype.hasOwnProperty.call(fields, field) ? fields[field] : undefined;
  return obs?.value === 'blocks';
}

/**
 * Whether a recorded run of this exact runtime version, CLI or IDE, saw the
 * call run after the hook answered `ask` (`blocking.nonInteractive.ask` or
 * `blocking.interactive.ask` is `proceeds`). An adapter then prints a deny in
 * place of the ask, so a gated call never runs unasked. False when nothing is
 * recorded for the version, or every recorded value is `blocks`,
 * `unverified` or `n/a`: the runtime's documented `ask` stands.
 */
export function askProceeds(caps: ResolvedCapabilities | undefined, ide?: ResolvedIdeCapabilities): boolean {
  const seen = [caps?.blocking?.nonInteractive?.ask, caps?.blocking?.interactive?.ask, ide?.blocking?.interactive?.ask];
  return seen.some((o) => o?.value === 'proceeds');
}
