/**
 * The resource a Cedar statement can apply to, read from its scope (the offline bundle lists the tool families whose online outcome
 * depends on custom policy, and `packages/tenant/src/offline-bundles.ts`
 * reads each custom statement's resource scope to find them).
 *
 * Only the scope is read. A `when` or `unless` condition can only narrow what
 * a statement applies to, never widen it, so a statement whose scope is
 * `resource == SwaYantra::Tool::"coding-agent/shell"` applies to that tool
 * and nothing else, whatever its conditions say. Every other scope (`All`,
 * `in`, `is`, a template slot) is reported as it is, and callers that cannot
 * be sure treat it as applying to everything.
 *
 * This module loads cedar-wasm (`policyToJson`), so it is part of the
 * `@swayantra/policy` main entry only, never a hook subpath.
 */
import * as cedar from '@cedar-policy/cedar-wasm/nodejs';

export type ResourceScope =
  /** `resource` with no constraint. */
  | { kind: 'any' }
  /** `resource == Type::"id"`. */
  | { kind: 'entity'; type: string; id: string }
  /** `resource in Type::"id"`: the entity and anything under it. */
  | { kind: 'in'; type: string; id: string }
  /** `resource is Type` (with or without `in`). */
  | { kind: 'type'; type: string }
  /** A template slot, or a statement that does not convert. */
  | { kind: 'unknown' };

type EntityJson = { __entity?: { type?: unknown; id?: unknown }; type?: unknown; id?: unknown };

function entityOf(raw: unknown): { type: string; id: string } | null {
  if (!raw || typeof raw !== 'object') return null;
  const e = raw as EntityJson;
  const inner = e.__entity ?? e;
  return typeof inner.type === 'string' && typeof inner.id === 'string' ? { type: inner.type, id: inner.id } : null;
}

/** The resource scope of one Cedar statement (one `permit` or `forbid`). Never throws. */
export function statementResourceScope(statement: string): ResourceScope {
  let answer: { type: string; json?: { resource?: Record<string, unknown> } };
  try {
    answer = cedar.policyToJson(statement) as typeof answer;
  } catch {
    return { kind: 'unknown' };
  }
  const resource = answer.type === 'success' ? answer.json?.resource : undefined;
  if (!resource || typeof resource.op !== 'string') return { kind: 'unknown' };
  switch (resource.op) {
    case 'All':
      return { kind: 'any' };
    case '==': {
      const e = entityOf(resource.entity);
      return e ? { kind: 'entity', ...e } : { kind: 'unknown' };
    }
    case 'in': {
      const e = entityOf(resource.entity);
      return e ? { kind: 'in', ...e } : { kind: 'unknown' };
    }
    case 'is':
      return typeof resource.entity_type === 'string' ? { kind: 'type', type: resource.entity_type } : { kind: 'unknown' };
    default:
      return { kind: 'unknown' };
  }
}
