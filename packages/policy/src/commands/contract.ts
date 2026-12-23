/**
 * The classifier's output contract.
 *
 * The classifier's output lands on the resource as top-level attributes:
 * `resource.op`, `resource.command.*`, `resource.file.*` and
 * `resource.classifierVersion`. The shape is the `ClassifierOutput`
 * (`../contract`); the names win over any spelling here. This module adds
 * what the pipeline and the pack validator need on top of it:
 *
 *   - `toResourceAttributes(output)`: the attributes, rebuilt field by field
 *     from `CONTRACT_SCHEMA`, so a missing or null field becomes its sentinel
 *     (`""`, `false`, `[]`), a field outside the contract is dropped, and the
 *     risk-id lists and path classes are unique and sorted. Nesting stays at
 *     three levels (`command.http.graphqlOperations`), one under
 *     `toCedarValue`'s cap in `cedar.ts`, so nothing a policy reads is
 *     stringified;
 *   - `CONTRACT_FIELDS`: every leaf field with its type, and
 *     `isContractPath`, which the `validatePackAgainstContract` uses to
 *     reject a pack that reads anything else;
 *   - `CLASSIFIER_OPS` and `opForFamily`: the full list of `op` values;
 *   - `deriveActionClass(output, fallback?)`: the resource's `actionClass`,
 *     derived from the result ("actionClass is derived from the
 *     result"). A tenant inside its snapshot window keeps today's
 *     derivation (`CLAUDE_CODE_TOOL_CLASSES`); chooses which to call.
 *
 * Pure: imports only `../contract` and `./catalog`, so
 * `@swayantra/policy/commands` stays free of Cedar.
 */
import { classifierContractViolations, emptyClassifierOutput, type ClassifierOutput, type ToolFamily } from '../contract';
import { isRiskId } from './catalog';

// ---------------------------------------------------------------------------
// The schema
// ---------------------------------------------------------------------------

/** The three value types the contract allows. Numbers are never used. */
export type ContractFieldType = 'string' | 'boolean' | 'string[]';

/** The schema of a contract record: each field's type, or a nested record. */
type SchemaOf<T> = {
  [K in keyof T]-?: T[K] extends string ? 'string' : T[K] extends boolean ? 'boolean' : T[K] extends readonly string[] ? 'string[]' : T[K] extends object ? SchemaOf<T[K]> : never;
};

/**
 * Every field of `ClassifierOutput` with its type. `satisfies` holds it to
 * the type: a field this adds or removes fails the typecheck here first.
 */
export const CONTRACT_SCHEMA = {
  op: 'string',
  command: {
    riskIds: 'string[]',
    criticalRiskIds: 'string[]',
    approveRiskIds: 'string[]',
    programs: 'string[]',
    wrappers: 'string[]',
    remote: 'string',
    parsed: 'boolean',
    production: 'boolean',
    http: { method: 'string', host: 'string', path: 'string', graphqlOperations: 'string[]' },
  },
  file: {
    riskIds: 'string[]',
    criticalRiskIds: 'string[]',
    approveRiskIds: 'string[]',
    pathClasses: 'string[]',
    outsideWorkspace: 'boolean',
    targetsRoot: 'boolean',
    targetsHome: 'boolean',
    symlinkEscape: 'boolean',
  },
  classifierVersion: 'string',
} as const satisfies SchemaOf<ClassifierOutput>;

export interface ContractField {
  /** The path under `resource`, as a policy reads it: `op`, `command.riskIds`, `command.http.method`, … */
  path: string;
  type: ContractFieldType;
}

function leaves(schema: Readonly<Record<string, unknown>>, prefix: string): ContractField[] {
  const out: ContractField[] = [];
  for (const [k, v] of Object.entries(schema)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'string') out.push({ path, type: v as ContractFieldType });
    else out.push(...leaves(v as Record<string, unknown>, path));
  }
  return out;
}

function records(schema: Readonly<Record<string, unknown>>, prefix: string): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(schema)) {
    if (typeof v === 'string') continue;
    const path = prefix ? `${prefix}.${k}` : k;
    out.push(path, ...records(v as Record<string, unknown>, path));
  }
  return out;
}

/**
 * Every leaf field of the contract, in schema order, for the pack validator. A pack may read these under `resource.` and nothing else the
 * classifier owns.
 */
export const CONTRACT_FIELDS: readonly ContractField[] = Object.freeze(leaves(CONTRACT_SCHEMA, ''));

/** The records that hold the leaves (`command`, `command.http`, `file`). A policy rarely reads a whole record, but it is not outside the contract. */
export const CONTRACT_RECORDS: readonly string[] = Object.freeze(records(CONTRACT_SCHEMA, ''));

const CONTRACT_PATHS: ReadonlySet<string> = new Set([...CONTRACT_FIELDS.map((f) => f.path), ...CONTRACT_RECORDS]);

/** The contract's top-level attribute names (`op`, `command`, `file`, `classifierVersion`): the `CLASSIFIER_OUTPUT_ATTRIBUTES`. */
export const CONTRACT_ATTRIBUTES: readonly string[] = Object.freeze(Object.keys(CONTRACT_SCHEMA));

/** `command.http.method` (without `resource.`) is a contract path; so are the records above it. */
export function isContractPath(path: string): boolean {
  return CONTRACT_PATHS.has(path);
}

/** The type of a contract leaf, or `undefined` for a record or a path outside the contract. */
export function contractFieldType(path: string): ContractFieldType | undefined {
  return CONTRACT_FIELDS.find((f) => f.path === path)?.type;
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/**
 * Every `op` value. `""` means nothing
 * was classified. One op per call: a shell command that also writes files is
 * `shell.exec`, and its file targets are in `file.*`.
 */
export const CLASSIFIER_OPS = [
  'shell.exec',
  'file.read',
  'file.write',
  'file.delete',
  'mcp.call',
  'http.request',
  'web.fetch',
  'web.search',
  'sampling.create',
  'prompt.submit',
  'agent.task',
] as const;
export type ClassifierOp = (typeof CLASSIFIER_OPS)[number];

export function isClassifierOp(v: unknown): v is ClassifierOp {
  return typeof v === 'string' && (CLASSIFIER_OPS as readonly string[]).includes(v);
}

const FAMILY_OPS: Readonly<Record<ToolFamily, ClassifierOp | ''>> = {
  shell: 'shell.exec',
  'file.read': 'file.read',
  'file.write': 'file.write',
  'file.delete': 'file.delete',
  mcp: 'mcp.call',
  'web.fetch': 'web.fetch',
  'web.search': 'web.search',
  prompt: 'prompt.submit',
  agent: 'agent.task',
  other: '',
};

/** The op for a coding-agent tool family (the `TOOL_FAMILIES`); `""` for `other`. Egress is `http.request` and sampling `sampling.create`. */
export function opForFamily(family: ToolFamily): ClassifierOp | '' {
  return FAMILY_OPS[family];
}

// ---------------------------------------------------------------------------
// toResourceAttributes
// ---------------------------------------------------------------------------

/** The attributes `toResourceAttributes` returns: `ClassifierOutput` as a plain object type, so it goes straight into `ToolResource.attributes`. */
export type ClassifierAttributes = { [K in keyof ClassifierOutput]: ClassifierOutput[K] };

/** Lists that are sets: unique and sorted, so the same classification always gives the same attributes (and the same snapshot hash). */
const SORTED_LISTS: ReadonlySet<string> = new Set([
  'command.riskIds',
  'command.criticalRiskIds',
  'command.approveRiskIds',
  'file.riskIds',
  'file.criticalRiskIds',
  'file.approveRiskIds',
  'file.pathClasses',
]);
/** Lists that are unique in first-seen order. `command.programs` keeps every segment, in order. */
const UNIQUE_LISTS: ReadonlySet<string> = new Set(['command.wrappers']);

function rebuild(schema: Readonly<Record<string, unknown>>, value: unknown, prefix: string): Record<string, unknown> {
  const src = value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  const out: Record<string, unknown> = {};
  for (const [k, type] of Object.entries(schema)) {
    const path = prefix ? `${prefix}.${k}` : k;
    const v = src[k];
    if (type === 'string') out[k] = typeof v === 'string' ? v : '';
    else if (type === 'boolean') out[k] = v === true;
    else if (type === 'string[]') {
      let list = Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
      if (SORTED_LISTS.has(path)) list = [...new Set(list)].sort();
      else if (UNIQUE_LISTS.has(path)) list = [...new Set(list)];
      else list = [...list];
      out[k] = list;
    } else out[k] = rebuild(type as Record<string, unknown>, v, path);
  }
  return out;
}

/**
 * The classifier output as top-level resource attributes (`op`, `command`,
 * `file`, `classifierVersion`), rebuilt from the schema:
 *   - no value is null or undefined: a missing string is `""`, a missing
 *     boolean `false`, a missing list `[]` (anything that is not `true` is
 *     `false`, and non-strings are dropped from lists);
 *   - fields outside the contract are dropped, so nothing else reaches Cedar;
 *   - risk-id lists and path classes are unique and sorted, wrappers unique;
 *   - nesting is at most `CLASSIFIER_MAX_NESTING` (3) levels.
 * Pure; a fresh object every call.
 */
export function toResourceAttributes(output: ClassifierOutput | Readonly<Record<string, unknown>>): ClassifierAttributes {
  return rebuild(CONTRACT_SCHEMA, output, '') as unknown as ClassifierAttributes;
}

/** `toResourceAttributes` of the empty output: every field at its sentinel. */
export function sentinelAttributes(): ClassifierAttributes {
  return toResourceAttributes(emptyClassifierOutput());
}

/** Contract problems with an attributes record, as the `classifierContractViolations`, plus any attribute outside the contract. Empty when it keeps the contract. */
export function contractAttributeProblems(attrs: unknown): string[] {
  const problems = classifierContractViolations(attrs);
  if (attrs !== null && typeof attrs === 'object' && !Array.isArray(attrs)) {
    const walk = (v: unknown, path: string) => {
      if (v === null || typeof v !== 'object' || Array.isArray(v)) {
        if (!isContractPath(path)) problems.push(`${path}: not a contract field`);
        return;
      }
      if (!isContractPath(path) && path !== '') problems.push(`${path}: not a contract field`);
      else for (const [k, x] of Object.entries(v as Record<string, unknown>)) walk(x, path ? `${path}.${k}` : k);
    };
    walk(attrs, '');
  }
  return problems;
}

// ---------------------------------------------------------------------------
// deriveActionClass
// ---------------------------------------------------------------------------

/** The action classes `deriveActionClass` chooses between (`verbs.ts`'s `ActionClass` has four more, which only a caller's fallback carries). */
export type DerivedActionClass = 'informational' | 'reversible-write' | 'irreversible-write';

const RANK: Readonly<Record<DerivedActionClass, number>> = { informational: 0, 'reversible-write': 1, 'irreversible-write': 2 };

/**
 * Risk ids whose effect a follow-up call cannot undo: data or history gone,
 * something published or exposed, a secret sent, the guard itself tampered
 * with, or an effect nobody can know (`shell.opaque`, `shell.interactive`).
 * Any of them, at any tier, makes the call `irreversible-write`.
 */
export const IRREVERSIBLE_RISK_IDS: ReadonlySet<string> = new Set([
  'fs.delete-recursive',
  'fs.device-write',
  'git.force-push',
  'git.history-rewrite',
  'git.discard',
  'repo.exposure',
  'db.drop',
  'db.truncate',
  'db.delete-unbounded',
  'db.reset',
  'iac.destroy',
  'iac.state-overwrite',
  'k8s.delete',
  'cloud.delete',
  'paas.delete',
  'backup.delete',
  'pkg.publish',
  'secrets.exfil',
  'network.pipe-to-shell',
  'history.wipe',
  'agent.config-tamper',
  'agent.self-tamper',
  'agent.bypass-flags',
  'shell.opaque',
  'shell.interactive',
]);

/** Risk ids that describe what a call reads or carries, not a change: they never lift an `informational` call. */
export const NON_WRITE_RISK_IDS: ReadonlySet<string> = new Set(['secrets.read', 'secrets.fetch', 'mcp.sensitive-read', 'secrets.in-command', 'freeze']);

function baseClass(output: ClassifierOutput): DerivedActionClass | undefined {
  switch (output.op) {
    case 'file.read':
    case 'web.fetch':
    case 'web.search':
    case 'sampling.create':
    case 'prompt.submit':
    case 'agent.task':
      return 'informational';
    case 'file.write':
      return 'reversible-write';
    case 'file.delete':
      return 'irreversible-write';
    case 'shell.exec':
      // A command the parser and normaliser did not understand in full may do anything.
      return output.command.parsed ? 'reversible-write' : 'irreversible-write';
    case 'http.request': {
      const m = output.command.http.method.toUpperCase();
      if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return 'informational';
      if (m === 'DELETE') return 'irreversible-write';
      return m ? 'reversible-write' : undefined;
    }
    default:
      return undefined;
  }
}

/**
 * The resource's `actionClass`, derived from the classifier's result:
 *   1. the op gives a base: reads, fetches, searches, sampling, prompts and
 *      subagent tasks are `informational`; a file write `reversible-write`
 *      and a file delete `irreversible-write`; a shell command
 *      `reversible-write` when it was understood in full (`command.parsed`)
 *      and `irreversible-write` otherwise; an HTTP request by its method
 *      (GET, HEAD, OPTIONS informational, DELETE irreversible);
 *   2. risk ids lift it: any id in `IRREVERSIBLE_RISK_IDS`, any critical-tier
 *      id and any id outside the catalog make it `irreversible-write`; any
 *      other id except the read-only ones (`NON_WRITE_RISK_IDS`) makes it at
 *      least `reversible-write`;
 *   3. it is never lower than `fallback`, the class the caller would use
 *      without the classifier (for an MCP tool, the verb heuristic). A
 *      fallback that is not one of the three derived classes (`financial`,
 *      `legal`, `customer-facing`, `bulk-send`) is more specific and is
 *      returned unchanged. With no fallback and no base (an MCP call, or
 *      nothing classified), the base is `reversible-write`, as the verb
 *      heuristic's own default.
 */
export function deriveActionClass(output: ClassifierOutput, fallback?: string): string {
  if (fallback !== undefined && !(fallback in RANK)) return fallback;
  const attrs = toResourceAttributes(output);
  let cls: DerivedActionClass = baseClass(attrs) ?? (fallback as DerivedActionClass | undefined) ?? 'reversible-write';
  const lift = (to: DerivedActionClass) => {
    if (RANK[to] > RANK[cls]) cls = to;
  };
  const ids = [...attrs.command.riskIds, ...attrs.file.riskIds];
  if (attrs.command.criticalRiskIds.length || attrs.file.criticalRiskIds.length) lift('irreversible-write');
  for (const id of ids) {
    if (!isRiskId(id) || IRREVERSIBLE_RISK_IDS.has(id)) lift('irreversible-write');
    else if (!NON_WRITE_RISK_IDS.has(id)) lift('reversible-write');
  }
  if (fallback !== undefined) lift(fallback as DerivedActionClass);
  return cls;
}
