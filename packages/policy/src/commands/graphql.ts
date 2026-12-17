/**
 * GraphQL operation names for the HTTP sub-classifier.
 *
 * Every call to a GraphQL API is a POST to one URL, so the method says
 * nothing: Railway's `volumeDelete` and a harmless `me { id }` look the same.
 * This module reads the GraphQL document out of a request body and returns
 * each operation's type and root fields, aliases resolved, across a batch:
 * `{ a: volumeDelete(volumeId: "x") }` gives the root field `volumeDelete`.
 *
 * It reads the shapes the GraphQL-over-HTTP convention uses: a JSON body
 * `{ "query": "…" }`, a JSON batch `[{ "query": "…" }, …]`, a form-encoded
 * or URL `query=` parameter, and a raw `application/graphql` body. Root
 * fragment spreads and inline fragments are followed, so a mutation hidden
 * in `fragment F on Mutation { volumeDelete(…) }` still counts.
 *
 * A document that does not parse falls back to a token scan that reports
 * every name followed by `(` as a root field, which over-reports rather than
 * hides a call. Nothing here allows anything: the result only adds
 * attributes and risk ids.
 *
 * Pure: imports nothing, so `@swayantra/policy/commands` stays free of Cedar.
 */

export type GraphqlOperationType = 'query' | 'mutation' | 'subscription';

export interface GraphqlRootField {
  /** The schema field (`volumeDelete`), never the alias. */
  name: string;
  /** The alias as written (`a` in `a: volumeDelete`); `""` for none. */
  alias: string;
}

export interface GraphqlOperation {
  type: GraphqlOperationType;
  /** The operation's own name (`mutation DeleteIt { … }`); `""` when anonymous. */
  name: string;
  fields: GraphqlRootField[];
}

export interface GraphqlSummary {
  /** At least one document was found in the body (or URL). */
  found: boolean;
  /** Every document found parsed; `false` means the fields came from the fallback scan. */
  parsed: boolean;
  /** Operations across every document of a batch, in order. */
  operations: GraphqlOperation[];
  /** Root field names across the batch, aliases resolved, unique, first seen first. */
  rootFields: string[];
  /** `operationName` values from JSON bodies, unique. */
  operationNames: string[];
  /**
   * Some GraphQL text was not read: a document longer than `GRAPHQL_MAX_DOCUMENT`, or a batch of
   * more than `GRAPHQL_MAX_BATCH`. What was past the cut may be a mutation, so callers treat it as
   * opaque (`classifyHttpRequest`).
   */
  truncated: boolean;
}

/** Longest document text parsed; a longer one is cut here and parsed as far as it goes (the fallback scan then reads the cut text). */
export const GRAPHQL_MAX_DOCUMENT = 262_144;
/** Most documents read from one JSON batch. */
export const GRAPHQL_MAX_BATCH = 256;
/** Fragment spreads followed from the root before giving up on a cycle or a bomb. */
const MAX_FRAGMENT_HOPS = 64;

const EMPTY: GraphqlSummary = { found: false, parsed: true, operations: [], rootFields: [], operationNames: [], truncated: false };

export interface GraphqlRequestOptions {
  /**
   * The URL is a GraphQL endpoint (its path names `graphql`): any document
   * shape is read, including a raw body. Elsewhere only a JSON `query` string
   * (or a GET `query` parameter) that parses as a document with an operation
   * counts, so an ordinary JSON API is never mistaken for GraphQL.
   */
  endpoint?: boolean;
}

/** Summarise the GraphQL documents in a request body and the URL's `query` parameter. Never throws. */
export function graphqlFromRequest(body: string | null | undefined, url?: URL | null, opts: GraphqlRequestOptions = {}): GraphqlSummary {
  const endpoint = opts.endpoint ?? (url ? isGraphqlPath(url.pathname) : false);
  const docs: string[] = [];
  const opNames: string[] = [];
  const malformed = { value: false };
  try {
    if (url) for (const q of url.searchParams.getAll('query')) if (endpoint || looksLikeGraphql(q)) docs.push(q);
    if (body) collectDocuments(body, docs, opNames, endpoint, malformed);
  } catch {
    /* a malformed body is simply not GraphQL */
  }
  if (!docs.length) return { ...EMPTY, found: endpoint && malformed.value, parsed: !endpoint || !malformed.value, operationNames: unique(opNames) };
  const s = summarise(docs, opNames);
  if (malformed.value) s.parsed = false;
  // Off an endpoint, a `query` string that is not a document (a search API's `{"query": "red shoes"}`) is not GraphQL;
  // one cut short that starts like a document still is, since its end was never read.
  if (!endpoint && (!s.parsed || !s.operations.length) && !(s.truncated && docs.some(looksLikeGraphql))) return { ...EMPTY, operationNames: unique(opNames) };
  return s;
}

/** A path that names a GraphQL endpoint: `/graphql`, `/graphql/v2`, `/api/graphql`, `/v1/graphql.json`. */
export function isGraphqlPath(path: string): boolean {
  return /(?:^|\/)graphql(?:$|[\/.?])/i.test(path) || /(?:^|\/)gql(?:$|\/)/i.test(path);
}

/** Summarise GraphQL documents given as text (a `query` argument, an MCP tool's `query` field). */
export function graphqlFromDocuments(texts: readonly string[]): GraphqlSummary {
  const docs = texts.filter((t) => looksLikeGraphql(t));
  if (!docs.length) return EMPTY;
  return summarise(docs, []);
}

/** Summarise at most `GRAPHQL_MAX_BATCH` documents; more, or one past `GRAPHQL_MAX_DOCUMENT`, is `truncated`. */
function summarise(all: readonly string[], opNames: readonly string[]): GraphqlSummary {
  const docs = all.slice(0, GRAPHQL_MAX_BATCH);
  const operations: GraphqlOperation[] = [];
  let parsed = true;
  for (const d of docs) {
    const r = parseGraphqlDocument(d);
    if (!r.ok) parsed = false;
    operations.push(...r.operations);
  }
  const rootFields = unique(operations.flatMap((o) => o.fields.map((f) => f.name)));
  const truncated = all.length > GRAPHQL_MAX_BATCH || docs.some((d) => d.length > GRAPHQL_MAX_DOCUMENT);
  return { found: true, parsed, operations, rootFields, operationNames: unique(opNames), truncated };
}

/** The most consequential operation type in a summary: mutation, then subscription, then query; `""` for none. */
export function graphqlTopType(s: GraphqlSummary): GraphqlOperationType | '' {
  const types = new Set(s.operations.map((o) => o.type));
  if (types.has('mutation')) return 'mutation';
  if (types.has('subscription')) return 'subscription';
  if (types.has('query')) return 'query';
  return '';
}

// ---------------------------------------------------------------------------
// Finding the documents in a body
// ---------------------------------------------------------------------------

function collectDocuments(body: string, docs: string[], opNames: string[], endpoint: boolean, malformed: { value: boolean }): void {
  const text = body.trim();
  if (!text) return;
  if (text.startsWith('{') || text.startsWith('[')) {
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
    if (json !== undefined) {
      const items = Array.isArray(json) ? json : [json];
      // One document past the batch is kept, so `summarise` sees that the batch was cut.
      for (const item of items) {
        if (docs.length > GRAPHQL_MAX_BATCH) break;
        if (item && typeof item === 'object' && !Array.isArray(item)) {
          const rec = item as Record<string, unknown>;
          if (typeof rec.query === 'string' && rec.query.trim()) docs.push(rec.query);
          else malformed.value = true;
          if (typeof rec.operationName === 'string' && rec.operationName) opNames.push(rec.operationName);
        } else malformed.value = true;
      }
      // Missing/non-string queries make a GraphQL endpoint's envelope malformed, including inside a batch.
      return;
    }
    // Not JSON: a shell-built body (`'{"query":"mutation { x(id: \"'$ID'\") }"}'`) or a raw document starting with `{`.
    const fromJsonish = jsonishQueries(text);
    if (fromJsonish.length) {
      docs.push(...fromJsonish);
      return;
    }
    if (endpoint && looksLikeGraphql(text)) docs.push(text);
    return;
  }
  if (/^query=/.test(text) || /&query=/.test(text)) {
    try {
      for (const q of new URLSearchParams(text).getAll('query')) docs.push(q);
    } catch {
      /* ignore */
    }
    if (docs.length) return;
  }
  if (endpoint && looksLikeGraphql(text)) docs.push(text);
}

/** `"query": "…"` string values in text that is almost JSON, unescaped. */
function jsonishQueries(text: string): string[] {
  const out: string[] = [];
  const re = /"query"\s*:\s*"((?:[^"\\]|\\.)*)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) && out.length <= GRAPHQL_MAX_BATCH) {
    try {
      out.push(JSON.parse(`"${m[1]}"`) as string);
    } catch {
      out.push(m[1]!.replace(/\\(["\\/])/g, '$1').replace(/\\n/g, '\n'));
    }
  }
  return out;
}

/** The text starts like a GraphQL executable document (after comments). */
export function looksLikeGraphql(text: string): boolean {
  const t = text.replace(/^(?:\s|#[^\n]*\n?)+/, '');
  return /^(?:\{|(?:query|mutation|subscription|fragment)\b)/.test(t);
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type Tok = { t: 'name'; v: string } | { t: 'punct'; v: string } | { t: 'string' } | { t: 'number' } | { t: 'spread' };

/** Tokens of a GraphQL document; `ok: false` on an unterminated string or an unknown character (the tokens so far are kept). */
function lex(src: string): { toks: Tok[]; ok: boolean } {
  const toks: Tok[] = [];
  const n = Math.min(src.length, GRAPHQL_MAX_DOCUMENT);
  let ok = src.length <= GRAPHQL_MAX_DOCUMENT;
  let i = 0;
  while (i < n) {
    const c = src[i]!;
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === ',' || c === '﻿') { i++; continue; }
    if (c === '#') { while (i < n && src[i] !== '\n' && src[i] !== '\r') i++; continue; }
    if (c === '"') {
      if (src.startsWith('"""', i)) {
        const end = findBlockStringEnd(src, i + 3, n);
        if (end < 0) { ok = false; break; }
        toks.push({ t: 'string' });
        i = end + 3;
        continue;
      }
      let j = i + 1;
      let closed = false;
      while (j < n) {
        const d = src[j]!;
        if (d === '\\') { j += 2; continue; }
        if (d === '"') { closed = true; break; }
        if (d === '\n' || d === '\r') break;
        j++;
      }
      if (!closed) { ok = false; break; }
      toks.push({ t: 'string' });
      i = j + 1;
      continue;
    }
    if (src.startsWith('...', i)) { toks.push({ t: 'spread' }); i += 3; continue; }
    if ('!$&()[]{}:=@|'.includes(c)) { toks.push({ t: 'punct', v: c }); i++; continue; }
    if (/[_A-Za-z]/.test(c)) {
      let j = i + 1;
      while (j < n && /[_0-9A-Za-z]/.test(src[j]!)) j++;
      toks.push({ t: 'name', v: src.slice(i, j) });
      i = j;
      continue;
    }
    if (c === '-' || /[0-9]/.test(c)) {
      let j = i + 1;
      while (j < n && /[0-9.eE+\-]/.test(src[j]!)) j++;
      toks.push({ t: 'number' });
      i = j;
      continue;
    }
    ok = false;
    i++;
  }
  return { toks, ok };
}

function findBlockStringEnd(src: string, from: number, n: number): number {
  for (let j = from; j < n; j++) {
    if (src.startsWith('\\"""', j)) { j += 3; continue; }
    if (src.startsWith('"""', j)) return j;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Parser (just enough for operation types and root fields)
// ---------------------------------------------------------------------------

interface RootSelection {
  fields: GraphqlRootField[];
  spreads: string[];
}

interface ParsedDocument {
  ok: boolean;
  operations: GraphqlOperation[];
}

/** Parse one document into its operations and their root fields (fragments resolved). Never throws. */
export function parseGraphqlDocument(src: string): ParsedDocument {
  const { toks, ok: lexOk } = lex(src);
  const p = new Parser(toks);
  const ops: Array<{ type: GraphqlOperationType; name: string; sel: RootSelection }> = [];
  const fragments = new Map<string, RootSelection>();
  let ok = lexOk;
  try {
    while (!p.done()) {
      const t = p.peek()!;
      if (t.t === 'punct' && t.v === '{') {
        ops.push({ type: 'query', name: '', sel: p.rootSelectionSet() });
        continue;
      }
      if (t.t === 'name' && (t.v === 'query' || t.v === 'mutation' || t.v === 'subscription')) {
        p.next();
        let name = '';
        const nt = p.peek();
        if (nt?.t === 'name') { name = nt.v; p.next(); }
        p.skipVariableDefinitions();
        p.skipDirectives();
        ops.push({ type: t.v, name, sel: p.rootSelectionSet() });
        continue;
      }
      if (t.t === 'name' && t.v === 'fragment') {
        p.next();
        const nt = p.next();
        if (nt?.t !== 'name') throw new Error('fragment name');
        p.expectName('on');
        p.expectAnyName();
        p.skipDirectives();
        fragments.set(nt.v, p.rootSelectionSet());
        continue;
      }
      throw new Error('unexpected definition');
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    // Fallback: keep what parsed, and add every `name(` the scan sees as a root field of an unknown-type operation.
    const scanned = scanFields(toks);
    const type: GraphqlOperationType = toks.some((x) => x.t === 'name' && x.v === 'mutation') ? 'mutation' : toks.some((x) => x.t === 'name' && x.v === 'subscription') ? 'subscription' : 'query';
    const known = new Set(ops.flatMap((o) => resolve(o.sel, fragments).map((f) => f.name)));
    const extra = scanned.filter((f) => !known.has(f.name));
    const operations = ops.map((o) => ({ type: o.type, name: o.name, fields: resolve(o.sel, fragments) }));
    if (extra.length) operations.push({ type, name: '', fields: extra });
    return { ok: false, operations };
  }
  return { ok: true, operations: ops.map((o) => ({ type: o.type, name: o.name, fields: resolve(o.sel, fragments) })) };
}

function resolve(sel: RootSelection, fragments: ReadonlyMap<string, RootSelection>): GraphqlRootField[] {
  const out: GraphqlRootField[] = [...sel.fields];
  const seen = new Set<string>();
  const queue = [...sel.spreads];
  let hops = 0;
  while (queue.length && hops++ < MAX_FRAGMENT_HOPS) {
    const name = queue.shift()!;
    if (seen.has(name)) continue;
    seen.add(name);
    const f = fragments.get(name);
    if (!f) continue;
    out.push(...f.fields);
    queue.push(...f.spreads);
  }
  return out;
}

function scanFields(toks: readonly Tok[]): GraphqlRootField[] {
  const out: GraphqlRootField[] = [];
  const seen = new Set<string>();
  for (let i = 0; i + 1 < toks.length; i++) {
    const a = toks[i]!;
    const b = toks[i + 1]!;
    if (a.t === 'name' && b.t === 'punct' && b.v === '(' && !seen.has(a.v)) {
      const prev = toks[i - 1];
      // `query Q($id: ID)` and `@include(if: …)`: an operation name or a directive, not a field.
      if (prev && ((prev.t === 'name' && (prev.v === 'query' || prev.v === 'mutation' || prev.v === 'subscription')) || (prev.t === 'punct' && prev.v === '@'))) continue;
      seen.add(a.v);
      const alias = prev?.t === 'punct' && prev.v === ':' && toks[i - 2]?.t === 'name' ? (toks[i - 2] as { v: string }).v : '';
      out.push({ name: a.v, alias });
    }
  }
  return out;
}

class Parser {
  private i = 0;
  constructor(private readonly toks: readonly Tok[]) {}
  done(): boolean {
    return this.i >= this.toks.length;
  }
  peek(): Tok | undefined {
    return this.toks[this.i];
  }
  next(): Tok | undefined {
    return this.toks[this.i++];
  }
  private isPunct(v: string): boolean {
    const t = this.peek();
    return t?.t === 'punct' && t.v === v;
  }
  expectPunct(v: string): void {
    const t = this.next();
    if (t?.t !== 'punct' || t.v !== v) throw new Error(`expected ${v}`);
  }
  expectName(v: string): void {
    const t = this.next();
    if (t?.t !== 'name' || t.v !== v) throw new Error(`expected ${v}`);
  }
  expectAnyName(): string {
    const t = this.next();
    if (t?.t !== 'name') throw new Error('expected a name');
    return t.v;
  }
  /** Skip a balanced `(…)`, `[…]` or `{…}` group starting at the current token. */
  skipGroup(): void {
    const open = this.next();
    if (open?.t !== 'punct') throw new Error('expected a group');
    const close = open.v === '(' ? ')' : open.v === '[' ? ']' : open.v === '{' ? '}' : '';
    if (!close) throw new Error('expected a group');
    let depth = 1;
    while (depth > 0) {
      const t = this.next();
      if (!t) throw new Error('unbalanced group');
      if (t.t !== 'punct') continue;
      if (t.v === '(' || t.v === '[' || t.v === '{') depth++;
      else if (t.v === ')' || t.v === ']' || t.v === '}') depth--;
    }
  }
  skipVariableDefinitions(): void {
    if (this.isPunct('(')) this.skipGroup();
  }
  skipDirectives(): void {
    while (this.isPunct('@')) {
      this.next();
      this.expectAnyName();
      if (this.isPunct('(')) this.skipGroup();
    }
  }
  /** `{ selection+ }` at the root: record fields and fragment spreads; inline fragments contribute their own root selections. */
  rootSelectionSet(): RootSelection {
    const sel: RootSelection = { fields: [], spreads: [] };
    this.expectPunct('{');
    let count = 0;
    while (!this.isPunct('}')) {
      if (this.done()) throw new Error('unterminated selection set');
      const t = this.peek()!;
      if (t.t === 'spread') {
        this.next();
        const nt = this.peek();
        if (nt?.t === 'name' && nt.v !== 'on') {
          this.next();
          sel.spreads.push(nt.v);
          this.skipDirectives();
        } else {
          if (nt?.t === 'name' && nt.v === 'on') {
            this.next();
            this.expectAnyName();
          }
          this.skipDirectives();
          const inner = this.rootSelectionSet();
          sel.fields.push(...inner.fields);
          sel.spreads.push(...inner.spreads);
        }
        count++;
        continue;
      }
      const first = this.expectAnyName();
      let name = first;
      let alias = '';
      if (this.isPunct(':')) {
        this.next();
        alias = first;
        name = this.expectAnyName();
      }
      if (this.isPunct('(')) this.skipGroup();
      this.skipDirectives();
      if (this.isPunct('{')) this.skipGroup();
      sel.fields.push({ name, alias });
      count++;
    }
    this.expectPunct('}');
    if (!count) throw new Error('empty selection set');
    return sel;
  }
}

function unique(xs: readonly string[]): string[] {
  return [...new Set(xs)];
}
