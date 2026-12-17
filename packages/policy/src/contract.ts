/**
 * The coding-agent contract: the types
 * every parallel track builds on, published as `@swayantra/policy/contract`.
 *
 * This module never loads Cedar. It imports only `./model` (which imports
 * nothing), so the compiled hook, `@swayantra/connectors/hooks`,
 * the command classifier (2.1) and the incident library can use it
 * without reaching cedar-wasm. `packages/policy/test/contract.test.ts` holds
 * that boundary.
 *
 * What it defines:
 *   - the tool-family enum (`TOOL_FAMILIES`);
 *   - the resource id scheme `SwaYantra::Tool::"coding-agent/<family>"`
 *     (`codingAgentResourceId`), with the coding-agent resource attributes;
 *   - the classifier output (`ClassifierOutput`), which lands as top-level
 *     resource attributes: `op`, `command.*`, `file.*`, `classifierVersion`;
 *   - the DLP surfaces (`DLP_SURFACES`) that the `onRequestBySurface` and
 *     the snapshot use.
 * The `prompt.submit` action is `ACTIONS.promptSubmit` in `./model`.
 *
 * Any change after this step lands goes through a contract PR that the owners review, not an ad hoc edit in a feature step.
 */
import { TOOL_TYPE, toolResourceId } from './model';

// ---------------------------------------------------------------------------
// Tool families
// ---------------------------------------------------------------------------

/**
 * What a coding-agent tool call does, whatever the runtime calls the tool. The hook adapters map each runtime's raw tool name to one
 * family; a tool they do not know is `other` with `known: false` on the event.
 */
export const TOOL_FAMILIES = ['shell', 'file.read', 'file.write', 'file.delete', 'mcp', 'web.fetch', 'web.search', 'prompt', 'agent', 'other'] as const;
export type ToolFamily = (typeof TOOL_FAMILIES)[number];

export function isToolFamily(v: unknown): v is ToolFamily {
  return typeof v === 'string' && (TOOL_FAMILIES as readonly string[]).includes(v);
}

// ---------------------------------------------------------------------------
// Resource ids and attributes for coding-agent tools
// ---------------------------------------------------------------------------

/** The `server` of every coding-agent resource; its `name` is the family. */
export const CODING_AGENT_SERVER = 'coding-agent';

export type CodingAgentResourceId = `${typeof CODING_AGENT_SERVER}/${ToolFamily}`;

/**
 * `coding-agent/<family>`, built on `toolResourceId` like every other tool id.
 * The Cedar entity is `SwaYantra::Tool::"coding-agent/<family>"`
 * (`codingAgentEntityRef`). This moves hook resources onto these ids; a tenant
 * inside its behaviour-snapshot window keeps today's `claude-code/<Tool>` and
 * `<server>/<tool>` ids (`snapshotActive` in `@swayantra/tenant`).
 */
export function codingAgentResourceId(family: ToolFamily): CodingAgentResourceId {
  return toolResourceId(CODING_AGENT_SERVER, family) as CodingAgentResourceId;
}

/** The Cedar entity reference for a family, as a policy writes it: `SwaYantra::Tool::"coding-agent/shell"`. */
export function codingAgentEntityRef(family: ToolFamily): string {
  return `${TOOL_TYPE}::"${codingAgentResourceId(family)}"`;
}

/**
 * The attributes puts on a coding-agent resource, beside the built-in
 * `server` (`coding-agent`), `name` (the family), `actionClass`,
 * `irreversible` and `riskStatus`:
 *   - `runtime`: the coding-agent runtime (`claude-code`, `cursor`, …), a
 *     top-level attribute;
 *   - `family`: the tool family;
 *   - `toolName`: the runtime's raw tool name (`Bash`, `Shell`, `bash`, …);
 *   - `mcpServer`, `mcpTool`: for the `mcp` family, the MCP server and tool
 *     names; `""` for every other family.
 * `family`, `toolName`, `mcpServer` and `mcpTool` are the proposal, for
 * the contract-week review to confirm. No value is ever null.
 */
export const CODING_AGENT_RESOURCE_ATTRIBUTES = ['runtime', 'family', 'toolName', 'mcpServer', 'mcpTool'] as const;
export type CodingAgentResourceAttribute = (typeof CODING_AGENT_RESOURCE_ATTRIBUTES)[number];

export interface CodingAgentResourceAttributes {
  runtime: string;
  family: ToolFamily;
  toolName: string;
  /** `""` unless `family` is `mcp`. */
  mcpServer: string;
  /** `""` unless `family` is `mcp`. */
  mcpTool: string;
}

// ---------------------------------------------------------------------------
// Classifier output (filled)
// ---------------------------------------------------------------------------

/**
 * The classifier's result, as top-level resource attributes ("Output contract"): `resource.op`, `resource.command.*`, `resource.file.*`
 * and `resource.classifierVersion`. That is how `cedar.ts` puts
 * `ToolResource.attributes` on the entity. The `toResourceAttributes`
 * returns exactly this shape, and the names win over any other spelling.
 *
 * Two rules, which 2.1 enforces on every corpus case (and
 * `classifierContractViolations` checks):
 *   1. No value is ever null or undefined. Absence is a sentinel: `""` for a
 *      string, `false` for a boolean, `[]` for a list. A policy can then read
 *      any contract field without a missing-attribute error, which would skip
 *      a forbid and let the call through.
 *   2. Nesting is at most `CLASSIFIER_MAX_NESTING` (3) levels, counted from
 *      the attribute value (`command` is one level, `command.http` two,
 *      `command.http.graphqlOperations` three). `toCedarValue` in `cedar.ts`
 *      stringifies a list or record at its depth 4, which is the fifth level
 *      by this count, so it keeps four; the contract stays a level under that
 *      cap and nothing a policy reads is flattened.
 *
 * Numbers are not used: the sentinels are `""`, `false` and `[]` only.
 *
 * The sub-fields of `command` and `file` are the proposal for the
 * contract-week review; each names an output 2.1 already describes.
 */
export interface ClassifierOutput {
  /**
   * The operation the classifier recognised, as a dotted name. `""` when nothing
   * was classified.
   */
  op: string;
  command: ClassifierCommand;
  file: ClassifierFile;
  /** `CLASSIFIER_VERSION` from `@swayantra/policy/commands`; `""` before the classify step runs. */
  classifierVersion: string;
}

/**
 * What the command classifier found: shell commands from hooks, and the SQL
 * and HTTP sub-classifiers over MCP arguments and egress.
 */
export interface ClassifierCommand {
  /**
   * Every risk id (2.2's catalog) the command raised at any tier, server-side
   * and from the hook's local verdicts, unique and sorted. Local verdicts only
   * add ids; they never remove or lower one.
   */
  riskIds: string[];
  /** The ids in `riskIds` at the critical tier for this call (2.2's `tierFor`); the critical-tier packs read this. */
  criticalRiskIds: string[];
  /** The ids in `riskIds` at the approve tier for this call. An id raised by two segments at different tiers is in both lists. */
  approveRiskIds: string[];
  /** The normalised program of each segment, in order: absolute paths, `VAR=x` prefixes and wrappers stripped. */
  programs: string[];
  /** The wrappers that were unwrapped (`sudo`, `env`, `npx`, `ssh`, `swayantra exec`, …), unique, in first-seen order. */
  wrappers: string[];
  /** Where a wrapper runs the command instead (`ssh host`, `docker exec`, `kubectl exec`); `""` when it runs locally. */
  remote: string;
  /** True only when the parser and normaliser understood all of the call (2.2's low-risk rule needs it); `false` otherwise and when there is no command. */
  parsed: boolean;
  /** The production signal: a production marker, or a target that cannot be resolved, which counts as production. */
  production: boolean;
  /** The HTTP request a `curl`-style command or an egress call makes; every field `""` or `[]` when there is none. */
  http: ClassifierHttp;
}

export interface ClassifierHttp {
  /** Upper-case method, including `-X` and the POST that `-d` implies. */
  method: string;
  host: string;
  path: string;
  /** GraphQL operation names, aliases resolved, across a batch. */
  graphqlOperations: string[];
}

/**
 * What the path and patch classifiers found for the call's file targets: file tools (Write, Edit, `apply_patch`, reads and deletes) and the
 * redirect and delete targets of a shell command.
 */
export interface ClassifierFile {
  /** Every risk id the file targets raised (for example `agent.config-tamper`), unique and sorted. */
  riskIds: string[];
  criticalRiskIds: string[];
  approveRiskIds: string[];
  /** The sensitivity classes of the targets (secret files, SSH keys, cloud credentials, agent config, CI config, …; names them), unique and sorted. */
  pathClasses: string[];
  /** A target lies outside the workspace root the hook reported. */
  outsideWorkspace: boolean;
  /** A target is the file-system root. */
  targetsRoot: boolean;
  /** A target is the home directory. */
  targetsHome: boolean;
  /** A target resolves through a symlink or junction to somewhere else (a local verdict, `FileReader.realpath`). */
  symlinkEscape: boolean;
}

/** The four top-level attributes the classifier owns. */
export const CLASSIFIER_OUTPUT_ATTRIBUTES = ['op', 'command', 'file', 'classifierVersion'] as const satisfies readonly (keyof ClassifierOutput)[];

/** Rule 2 above: at most this many levels of lists and records under a top-level attribute. */
export const CLASSIFIER_MAX_NESTING = 3;

/**
 * The output with every field at its sentinel: what an unclassified call, or a
 * surface with nothing to classify, carries. A fresh object each call, so callers may fill it.
 */
export function emptyClassifierOutput(): ClassifierOutput {
  return {
    op: '',
    command: {
      riskIds: [],
      criticalRiskIds: [],
      approveRiskIds: [],
      programs: [],
      wrappers: [],
      remote: '',
      parsed: false,
      production: false,
      http: { method: '', host: '', path: '', graphqlOperations: [] },
    },
    file: {
      riskIds: [],
      criticalRiskIds: [],
      approveRiskIds: [],
      pathClasses: [],
      outsideWorkspace: false,
      targetsRoot: false,
      targetsHome: false,
      symlinkEscape: false,
    },
    classifierVersion: '',
  };
}

/**
 * Levels of lists and records in a value: 0 for a scalar, 1 for a list or
 * record of scalars (an empty one included), and so on.
 */
export function contractNesting(value: unknown): number {
  if (Array.isArray(value)) return 1 + value.reduce<number>((m, v) => Math.max(m, contractNesting(v)), 0);
  if (value !== null && typeof value === 'object') return 1 + Object.values(value as Record<string, unknown>).reduce<number>((m, v) => Math.max(m, contractNesting(v)), 0);
  return 0;
}

/**
 * Every place a value breaks the two classifier rules, as `<path>: <problem>`
 * (empty when it keeps both). Pass the whole output, or any record of
 * top-level resource attributes: nesting is measured per top-level key.
 */
export function classifierContractViolations(output: unknown): string[] {
  const problems: string[] = [];
  const walk = (v: unknown, path: string) => {
    if (v === null || v === undefined) { problems.push(`${path}: ${v === null ? 'null' : 'undefined'} (use "", false or [])`); return; }
    if (Array.isArray(v)) { v.forEach((x, i) => walk(x, `${path}[${i}]`)); return; }
    if (typeof v === 'object') for (const [k, x] of Object.entries(v as Record<string, unknown>)) walk(x, path ? `${path}.${k}` : k);
  };
  walk(output, '');
  if (output !== null && typeof output === 'object' && !Array.isArray(output)) {
    for (const [k, v] of Object.entries(output as Record<string, unknown>)) {
      const depth = contractNesting(v);
      if (depth > CLASSIFIER_MAX_NESTING) problems.push(`${k}: nested ${depth} levels (at most ${CLASSIFIER_MAX_NESTING})`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// DLP surfaces
// ---------------------------------------------------------------------------

/**
 * The surfaces a DLP rule can set per surface (the `onRequestBySurface`).
 * This writes each existing tenant's DLP settings as a complete map over
 * this list, so old settings never inherit new defaults.
 */
export const DLP_SURFACES = ['shell', 'web.fetch', 'mcp', 'egress', 'prompt', 'file.write', 'sampling'] as const;
export type DlpSurface = (typeof DLP_SURFACES)[number];

export function isDlpSurface(v: unknown): v is DlpSurface {
  return typeof v === 'string' && (DLP_SURFACES as readonly string[]).includes(v);
}
