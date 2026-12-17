import * as crypto from 'node:crypto';
import { classifyToolByVerb } from '@governagents/policy';

export function sha256(value: unknown): string {
  return crypto.createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value ?? null)).digest('hex');
}

/** A JSON array, an object with a `records`/`runs`/`data` array, NDJSON text, or a single object. */
export function parseRecords(input: string | unknown): unknown[] {
  if (typeof input !== 'string') return toArray(input);
  const text = input.trim();
  if (!text) return [];
  if (text.startsWith('[') || text.startsWith('{')) {
    try {
      return toArray(JSON.parse(text));
    } catch {
      /* fall through to NDJSON */
    }
  }
  const out: unknown[] = [];
  for (const line of text.split(/\r?\n/)) {
    const l = line.trim();
    if (!l) continue;
    try { out.push(JSON.parse(l)); } catch { /* skip */ }
  }
  return out;
}

function toArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (value && typeof value === 'object') {
    const o = value as Record<string, unknown>;
    for (const k of ['records', 'runs', 'events', 'data', 'items', 'spans', 'executions', 'tasks']) if (Array.isArray(o[k])) return o[k] as unknown[];
    return [value];
  }
  return [];
}

export function toDate(value: unknown, fallback: Date = new Date()): Date {
  if (value instanceof Date) return value;
  if (typeof value === 'number') return new Date(value > 1e11 ? value : value * 1000);
  if (typeof value === 'string') { const d = new Date(value); if (!Number.isNaN(d.getTime())) return d; }
  return fallback;
}

const SECRET_KEY = /(token|secret|password|passwd|api[_-]?key|authorization|cookie|private[_-]?key)/i;

/** Keys plus a bounded preview; secret-looking keys and long strings are masked. */
export function argumentPreview(args: unknown, depth = 0): unknown {
  if (args === null || args === undefined) return null;
  if (typeof args === 'string') return args.length > 120 ? `${args.slice(0, 117)}…` : args;
  if (typeof args !== 'object') return args;
  if (depth > 3) return '[nested]';
  if (Array.isArray(args)) return args.slice(0, 10).map((a) => argumentPreview(a, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args as Record<string, unknown>).slice(0, 40)) out[k] = SECRET_KEY.test(k) ? '[redacted]' : argumentPreview(v, depth + 1);
  return out;
}

export function argKeys(args: unknown): string[] {
  return args && typeof args === 'object' && !Array.isArray(args) ? Object.keys(args as Record<string, unknown>).sort() : [];
}

export function str(v: unknown, fallback = ''): string {
  return typeof v === 'string' ? v : v === undefined || v === null ? fallback : String(v);
}

/**
 * The attributes of an OTLP record as one flat object (moved here from
 * `kinds/copilot-studio.ts`, which had it as `attrs()`, so the Codex OTLP import reads them the
 * same way). An OTLP/JSON list, `[{ key, value: { stringValue | intValue | boolValue | … } }]`,
 * becomes `{ key: value }` with each value the one field of its `AnyValue` (an `intValue` stays
 * the string OTLP/JSON writes it as); an `attributes` object that is already flat is returned as
 * it is; anything else is `{}`. A list entry that is not an object is skipped, never thrown on.
 */
export function otlpAttributes(r: Record<string, unknown>): Record<string, unknown> {
  const a = r.attributes;
  if (Array.isArray(a)) {
    const out: Record<string, unknown> = {};
    for (const kv of a as unknown[]) {
      if (!kv || typeof kv !== 'object') continue;
      const { key, value } = kv as { key?: unknown; value?: unknown };
      out[str(key)] = value && typeof value === 'object' ? Object.values(value as Record<string, unknown>)[0] : value;
    }
    return out;
  }
  return (a && typeof a === 'object' ? a : {}) as Record<string, unknown>;
}

export function get(o: unknown, path: string): unknown {
  let cur: unknown = o;
  for (const part of path.split('.')) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/** Action class for a tool the runtime named; the verb heuristic unless a runtime-specific table knows better. */
export function actionClassFor(toolName: string, description?: string, table?: Record<string, string>): string {
  if (table && table[toolName]) return table[toolName]!;
  return classifyToolByVerb(toolName, description).actionClass;
}
