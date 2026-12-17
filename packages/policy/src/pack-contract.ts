/**
 * The pack contract validator ("A CI pack validator rejects any policy that reads a
 * field outside the contract").
 *
 * `validatePackAgainstContract(cedar)` lists every `resource.*` and
 * `context.*` path a policy reads, by walking each statement's JSON form
 * (`policyToJson`), and rejects any path outside:
 *   - the classifier contract (`CONTRACT_FIELDS` and the records above them,
 *     `./commands/contract.ts`): `resource.op`, `resource.command.*`,
 *     `resource.file.*`, `resource.classifierVersion`;
 *   - the entity model (`./model.ts`): a tool's `server`, `name`,
 *     `actionClass`, `irreversible` and `riskStatus`; an egress resource's
 *     `host`, `method`, `path`, `scheme` and `port`; the coding-agent
 *     attributes (`CODING_AGENT_RESOURCE_ATTRIBUTES`: `runtime`, `family`,
 *     `toolName`, `mcpServer`, `mcpTool`); and the context `buildCedarRequest`
 *     always sets (`arguments`, `argumentKeys`, `dataClasses`, `spendCents`,
 *     `hourUtc`, `approved`, `mode`, `delegation` with `depth`, `root` and
 *     `chain`, and the `freeze` with `active`, `windowId` and `endsAt`).
 *     `context.arguments` is the call's own arguments, a free-form record, so
 *     any path under it is accepted.
 * A read is an attribute access (`resource.command.riskIds`, also written
 * `resource["command"]`) or a `has` test of one. Entity tags (`getTag`,
 * `hasTag`) on the resource or the context are outside the model and are
 * rejected. `principal.*` is not checked here.
 *
 * Later steps extend the model lists, in the step that adds the attribute:
 * Added `context.freeze`; `context.session` (`tainted`, `secretRead`,
 * `secretInOutput`, `untrusted`, `sources`); this adds `context.risk`.
 *
 * `validateFloorPack(cedar)` is the floor packs' extra rule: no forbid
 * in them reads `context.approved`, so no approval lifts a floor deny.
 *
 * This module loads cedar-wasm, so it is part of the `@swayantra/policy` main
 * entry only, never a hook subpath.
 */
import * as cedar from '@cedar-policy/cedar-wasm/nodejs';
import { parsePolicySet } from './cedar';
import { CONTRACT_FIELDS, isContractPath } from './commands/contract';
import { CODING_AGENT_RESOURCE_ATTRIBUTES } from './contract';
import { LLM_MODEL_RESOURCE_ATTRIBUTES } from './model';

/** Resource attributes the entity model defines, beside the classifier contract. */
export const MODEL_RESOURCE_ATTRIBUTES: readonly string[] = Object.freeze([
  // every SwaYantra::Tool (cedar.ts `buildCedarRequest`)
  'server',
  'name',
  'actionClass',
  'irreversible',
  'riskStatus',
  // SwaYantra::Egress (`egressResourceFor`)
  'host',
  'method',
  'path',
  'scheme',
  'port',
  // coding-agent tools (`CODING_AGENT_RESOURCE_ATTRIBUTES`)
  ...CODING_AGENT_RESOURCE_ATTRIBUTES,
  // SwaYantra::CredentialSource (`credential.issue`)
  'provider',
  'delivery',
  'sourceName',
  // What a Postgres source hands out (`masked` | `real` | `none`; `dataAccessModeFor`)
  'dataAccess',
  // SwaYantra::Model (`model.invoke` through the LLM gateway): the ones not listed above
  ...LLM_MODEL_RESOURCE_ATTRIBUTES.filter((a) => a !== 'provider' && a !== 'family'),
]);

/** Context paths `buildCedarRequest` always sets (records and their fields). `freeze`, with its sentinels. `parentDecision`, with its sentinels. `risk`, with its sentinels. `task`, with its sentinels. */
export const MODEL_CONTEXT_PATHS: readonly string[] = Object.freeze(['arguments', 'argumentKeys', 'dataClasses', 'spendCents', 'hourUtc', 'approved', 'mode', 'delegation', 'delegation.depth', 'delegation.root', 'delegation.chain', 'freeze', 'freeze.active', 'freeze.windowId', 'freeze.endsAt', 'session', 'session.tainted', 'session.secretRead', 'session.secretInOutput', 'session.untrusted', 'session.sources', 'parentDecision', 'parentDecision.outcome', 'parentDecision.source', 'parentDecision.riskIds', 'risk', 'risk.private', 'risk.untrusted', 'risk.exfil', 'risk.sources', 'task', 'task.active', 'task.id', 'task.provider', 'task.repo', 'task.kind', 'task.number', 'task.branch', 'task.environments', 'task.inScope']);

/** Context records whose fields are the caller's own data: any path under them is accepted. */
export const OPEN_CONTEXT_RECORDS: readonly string[] = Object.freeze(['arguments']);

/** One path a statement reads. */
export interface PackRead {
  /** `resource.command.riskIds`, `context.approved`, … */
  path: string;
  /** The statement's index as `parsePolicySet` returns it, the `#n` of the bundle key `compileBundle` gives it. */
  statement: number;
  via: 'attr' | 'has' | 'tag';
}

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

const isObj = (v: Json | undefined): v is { [k: string]: Json } => v !== null && typeof v === 'object' && !Array.isArray(v);

/** The `resource.a.b` chain an expression names, when its root is the resource or the context; null otherwise. */
function chainOf(expr: Json | undefined): string[] | null {
  if (!isObj(expr)) return null;
  if (typeof expr.Var === 'string') return expr.Var === 'resource' || expr.Var === 'context' ? [expr.Var] : null;
  const dot = expr['.'];
  if (isObj(dot) && typeof dot.attr === 'string') {
    const left = chainOf(dot.left);
    return left ? [...left, dot.attr] : null;
  }
  return null;
}

function walk(node: Json | undefined, statement: number, out: PackRead[]): void {
  if (Array.isArray(node)) {
    for (const n of node) walk(n, statement, out);
    return;
  }
  if (!isObj(node)) return;
  for (const [key, value] of Object.entries(node)) {
    if ((key === '.' || key === 'has') && isObj(value) && typeof value.attr === 'string') {
      const left = chainOf(value.left);
      if (left) out.push({ path: [...left, value.attr].join('.'), statement, via: key === '.' ? 'attr' : 'has' });
    }
    if ((key === 'getTag' || key === 'hasTag') && isObj(value)) {
      const left = chainOf(value.left);
      if (left) out.push({ path: `${left.join('.')}.${key}()`, statement, via: 'tag' });
    }
    walk(value, statement, out);
  }
}

/**
 * Every `resource.*` and `context.*` path the policy text reads, statement by
 * statement (`parsePolicySet`'s order, which is the bundle's `#n`). `errors`
 * holds parse failures: a text that does not parse reads nothing anyone can
 * check.
 */
export function packReads(text: string): { reads: PackRead[]; errors: string[] } {
  const parsed = parsePolicySet(text);
  if (!parsed.ok) return { reads: [], errors: parsed.errors.map((e) => `does not parse: ${e.message}`) };
  const reads: PackRead[] = [];
  const errors: string[] = [];
  parsed.statements.forEach((statement, i) => {
    const answer = cedar.policyToJson(statement) as { type: string; json?: Json; errors?: Array<{ message: string }> };
    if (answer.type !== 'success' || answer.json === undefined) {
      errors.push(`statement ${i}: could not be read (${answer.errors?.[0]?.message ?? 'policyToJson failed'})`);
      return;
    }
    walk(isObj(answer.json) ? answer.json.conditions : undefined, i, reads);
  });
  return { reads, errors };
}

/** Whether a `resource.*` or `context.*` path is in the contract or the entity model. */
export function isAllowedPackPath(path: string): boolean {
  const [root, ...rest] = path.split('.');
  const sub = rest.join('.');
  if (!sub) return true;
  if (root === 'resource') return isContractPath(sub) || (rest.length === 1 && MODEL_RESOURCE_ATTRIBUTES.includes(sub));
  if (root === 'context') return MODEL_CONTEXT_PATHS.includes(sub) || OPEN_CONTEXT_RECORDS.some((r) => sub.startsWith(`${r}.`));
  return false;
}

/**
 * One message per read outside the classifier contract and the entity model,
 * and per statement that cannot be read; empty when the policy keeps the
 * contract. Each message names the statement (its bundle `#n`) and the path.
 */
export function validatePackAgainstContract(text: string): string[] {
  const { reads, errors } = packReads(text);
  const problems = [...errors];
  const seen = new Set<string>();
  for (const r of reads) {
    if (r.via !== 'tag' && isAllowedPackPath(r.path)) continue;
    const key = `${r.statement}:${r.path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    problems.push(r.via === 'tag' ? `statement ${r.statement}: ${r.path} reads an entity tag, which is outside the entity model` : `statement ${r.statement}: ${r.path} is not a classifier contract field or an entity-model attribute`);
  }
  return problems;
}

/** The contract's leaf paths as a policy reads them (`resource.command.riskIds`, …), for messages and docs. */
export const CONTRACT_RESOURCE_PATHS: readonly string[] = Object.freeze(CONTRACT_FIELDS.map((f) => `resource.${f.path}`));

/**
 * The floor-pack validator ("the pack validator
 * fails if a floor forbid reads `context.approved`"). One message for every
 * forbid that reads `context.approved` (an attribute access or a `has` test, in
 * a `when` or an `unless` clause), and for text that does not parse or a
 * statement that cannot be read. `cedar.ts` sets `context.approved` from the
 * approval lookup, so a forbid written as `… && !context.approved`, or ending in
 * `unless { context.approved }`, would let an approval raised by another pack
 * satisfy it even in enforce mode: no approval of any kind may lift a floor
 * deny. `floorPackCedar` output must pass (`packages/policy/test/pack-contract.test.ts`).
 */
export function validateFloorPack(text: string): string[] {
  const parsed = parsePolicySet(text);
  if (!parsed.ok) return parsed.errors.map((e) => `does not parse: ${e.message}`);
  const problems: string[] = [];
  parsed.statements.forEach((statement, i) => {
    const answer = cedar.policyToJson(statement) as { type: string; json?: Json; errors?: Array<{ message: string }> };
    if (answer.type !== 'success' || !isObj(answer.json)) {
      problems.push(`statement ${i}: could not be read (${answer.errors?.[0]?.message ?? 'policyToJson failed'})`);
      return;
    }
    const json = answer.json;
    if (json.effect !== 'forbid') return;
    const kinds: string[] = [];
    for (const condition of Array.isArray(json.conditions) ? json.conditions : []) {
      if (!isObj(condition)) continue;
      const reads: PackRead[] = [];
      walk(condition.body, i, reads);
      const kind = typeof condition.kind === 'string' ? condition.kind : 'when';
      if (reads.some((r) => r.path === 'context.approved') && !kinds.includes(kind)) kinds.push(kind);
    }
    if (kinds.length === 0) return;
    const annotations = isObj(json.annotations) ? json.annotations : {};
    const label = Object.entries(annotations).find(([, v]) => typeof v === 'string');
    const named = label ? ` (@${label[0]}(${JSON.stringify(label[1])}))` : '';
    problems.push(`statement ${i}${named}: a floor forbid reads context.approved in its ${kinds.join(' and ')} clause, so an approval could lift the deny`);
  });
  return problems;
}
