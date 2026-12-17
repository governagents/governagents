/**
 * Line-by-line TOML edits (`[features] hooks = true`
 * in `~/.codex/config.toml`, "read with Bun's built-in `Bun.TOML.parse`, edit only our key line by
 * line, no new dependency").
 *
 * People write `config.toml` by hand, with comments and their own layout, so a writer never
 * re-serialises it. `scanToml` follows the file statement by statement (headers, key/value lines, and
 * the values that span lines: arrays and multi-line strings), and the edits below change only the
 * statements that define a key or table of ours:
 *
 *   - `tomlSetKey`: a key's value. A statement that defines it is replaced in place; otherwise the
 *     key goes right under its `[table]` header, or a new `[table]` is appended at the end;
 *   - `tomlRestoreKey`: undoes `tomlSetKey` while the statement is still the one it wrote;
 *   - `tomlReplaceTable` / `tomlRemoveTable`: a `[a.b]` table and its sub-tables (the bridge's
 *     `[mcp_servers.governagents]`), from its header to its last key line.
 *
 * Nothing here decides whether an edit is right: the caller parses the result and compares it with
 * the document it expects (`parseToml`, `pruneEmptyTables`), and refuses to write when they differ,
 * so a form this scanner reads differently from TOML (an inline table, dotted keys) stops the write
 * instead of changing someone's settings. Line ends are kept as they are (a CRLF file gets CRLF
 * lines from us).
 *
 * Pure: no I/O, no dependency (`pnpm lint:oss`).
 */

export type TomlDoc = { [k: string]: unknown };
export type TomlScalar = string | number | boolean;
export type TomlValue = TomlScalar | readonly TomlValue[] | { readonly [k: string]: TomlValue };

/** `Bun.TOML.parse`, the only TOML parser the binary carries. Throws on a document it refuses. */
export function parseToml(text: string): TomlDoc {
  const toml = (globalThis as { Bun?: { TOML?: { parse(s: string): unknown } } }).Bun?.TOML;
  if (!toml) throw new Error('this runtime has no TOML parser');
  const v = toml.parse(text);
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Error('not a TOML table');
  return v as TomlDoc;
}

const isTable = (v: unknown): v is TomlDoc => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The document without empty tables, at any depth: TOML cannot tell an empty implicit table from none. */
export function pruneEmptyTables(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(pruneEmptyTables);
  if (!isTable(v)) return v;
  const out: TomlDoc = {};
  for (const [k, x] of Object.entries(v)) {
    const p = pruneEmptyTables(x);
    if (isTable(p) && Object.keys(p).length === 0) continue;
    out[k] = p;
  }
  return out;
}

/** The value at a key path, or undefined. */
export function tomlGet(doc: TomlDoc, path: readonly string[]): unknown {
  let at: unknown = doc;
  for (const k of path) {
    if (!isTable(at) || !Object.prototype.hasOwnProperty.call(at, k)) return undefined;
    at = at[k];
  }
  return at;
}

/** Sets (or, with `undefined`, deletes) the value at a key path, creating tables on the way. */
export function tomlPut(doc: TomlDoc, path: readonly string[], value: unknown): void {
  let at: TomlDoc = doc;
  for (const k of path.slice(0, -1)) {
    if (!isTable(at[k])) { if (value === undefined) return; at[k] = {}; }
    at = at[k] as TomlDoc;
  }
  const leaf = path.at(-1)!;
  if (value === undefined) delete at[leaf];
  else at[leaf] = value;
}

/* ------------------------------------------------------------------ render */

const BARE_KEY = /^[A-Za-z0-9_-]+$/;

/** A TOML basic string: JSON's escapes are TOML's, and DEL, which JSON leaves raw, is escaped too. */
function basicString(s: string): string {
  return JSON.stringify(s).replace(/\u007f/g, '\\u007f');
}

/** A dotted key, each part bare when it can be. */
export function renderTomlKey(path: readonly string[]): string {
  if (path.length === 0) throw new Error('an empty key');
  return path.map((k) => (BARE_KEY.test(k) ? k : basicString(k))).join('.');
}

/** A value as TOML text: strings, finite numbers, booleans, arrays and inline tables. */
export function renderTomlValue(v: TomlValue): string {
  if (typeof v === 'string') return basicString(v);
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error(`a TOML number must be finite, not ${v}`);
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map(renderTomlValue).join(', ')}]`;
  const entries = Object.entries(v as { readonly [k: string]: TomlValue });
  return entries.length === 0 ? '{}' : `{ ${entries.map(([k, x]) => `${renderTomlKey([k])} = ${renderTomlValue(x)}`).join(', ')} }`;
}

/** A `[table]` with one `key = value` line per entry, in the entry's key order. */
export function renderTomlTable(path: readonly string[], entry: { readonly [k: string]: TomlValue }): string[] {
  return [`[${renderTomlKey(path)}]`, ...Object.entries(entry).map(([k, v]) => `${renderTomlKey([k])} = ${renderTomlValue(v)}`)];
}

/* -------------------------------------------------------------------- scan */

export interface TomlStatement {
  kind: 'blank' | 'comment' | 'header' | 'kv';
  /** The first and last line (0-based, inclusive): a value that spans lines makes them differ. */
  first: number;
  last: number;
  /** A header: its table; anything else: the table in force. */
  table: string[];
  /** A header: `[[array]]`; anything else: the table in force is an element of an array of tables. */
  array: boolean;
  /** A key/value statement: its key path as written, relative to `table`, and that text. */
  key?: string[];
  keyText?: string;
}

export interface TomlScan {
  /** The text split on `\n` (a CRLF file's lines keep their `\r`). */
  lines: string[];
  statements: TomlStatement[];
}

const skipWs = (s: string, i: number) => { while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++; return i; };
const lineOf = (raw: string) => (raw.endsWith('\r') ? raw.slice(0, -1) : raw);

/** The index of the quote that closes the basic string opened at `i`, or -1. */
function closeBasic(s: string, i: number): number {
  for (let j = i + 1; j < s.length; j++) {
    if (s[j] === '\\') { j++; continue; }
    if (s[j] === '"') return j;
  }
  return -1;
}

/** A key path (`a."b c".d`) starting at `i`, and where it ends; null when it is not one. */
function scanKey(s: string, i: number): { path: string[]; end: number } | null {
  const path: string[] = [];
  for (;;) {
    i = skipWs(s, i);
    if (s[i] === '"') {
      const j = closeBasic(s, i);
      if (j < 0) return null;
      try { path.push(JSON.parse(s.slice(i, j + 1)) as string); } catch { return null; }
      i = j + 1;
    } else if (s[i] === "'") {
      const j = s.indexOf("'", i + 1);
      if (j < 0) return null;
      path.push(s.slice(i + 1, j));
      i = j + 1;
    } else {
      const m = /^[A-Za-z0-9_-]+/.exec(s.slice(i));
      if (!m) return null;
      path.push(m[0]);
      i += m[0].length;
    }
    const after = skipWs(s, i);
    if (s[after] !== '.') return { path, end: i };
    i = after + 1;
  }
}

interface ValueState {
  depth: number;
  str: null | 'basic' | 'literal' | 'mlbasic' | 'mllit';
}

/** Follows a value through one line; false when a single-line string is left open or a bracket closes what was never opened. */
function scanValue(s: string, from: number, st: ValueState): boolean {
  let i = from;
  while (i < s.length) {
    const c = s[i]!;
    switch (st.str) {
      case null:
        if (s.startsWith('"""', i)) { st.str = 'mlbasic'; i += 3; continue; }
        if (s.startsWith("'''", i)) { st.str = 'mllit'; i += 3; continue; }
        if (c === '"') st.str = 'basic';
        else if (c === "'") st.str = 'literal';
        else if (c === '#') return st.depth >= 0;
        else if (c === '[' || c === '{') st.depth++;
        else if (c === ']' || c === '}') { st.depth--; if (st.depth < 0) return false; }
        i++;
        continue;
      case 'basic':
        if (c === '\\') { i += 2; continue; }
        if (c === '"') st.str = null;
        i++;
        continue;
      case 'literal':
        if (c === "'") st.str = null;
        i++;
        continue;
      case 'mlbasic':
      case 'mllit': {
        const q = st.str === 'mlbasic' ? '"' : "'";
        if (st.str === 'mlbasic' && c === '\\') { i += 2; continue; }
        if (s.startsWith(q.repeat(3), i)) {
          // Up to two quotes may sit right before the closing delimiter.
          let j = i + 3;
          while (j < s.length && s[j] === q && j - i < 5) j++;
          st.str = null;
          i = j;
          continue;
        }
        i++;
        continue;
      }
    }
  }
  return st.str !== 'basic' && st.str !== 'literal';
}

/**
 * The file's statements, or null when the scanner cannot follow it (a malformed line): the caller then
 * refuses to edit it, whatever `Bun.TOML.parse` says.
 */
export function scanToml(text: string): TomlScan | null {
  const lines = text.split('\n');
  const statements: TomlStatement[] = [];
  let table: string[] = [];
  let array = false;
  for (let i = 0; i < lines.length; i++) {
    const s = lineOf(lines[i]!);
    const at = skipWs(s, 0);
    if (at === s.length) { statements.push({ kind: 'blank', first: i, last: i, table, array }); continue; }
    if (s[at] === '#') { statements.push({ kind: 'comment', first: i, last: i, table, array }); continue; }
    if (s[at] === '[') {
      const isArray = s.startsWith('[[', at);
      const k = scanKey(s, at + (isArray ? 2 : 1));
      if (!k) return null;
      const close = skipWs(s, k.end);
      if (!s.startsWith(isArray ? ']]' : ']', close)) return null;
      const rest = skipWs(s, close + (isArray ? 2 : 1));
      if (rest < s.length && s[rest] !== '#') return null;
      table = k.path;
      array = isArray;
      statements.push({ kind: 'header', first: i, last: i, table, array });
      continue;
    }
    const k = scanKey(s, at);
    if (!k) return null;
    const eq = skipWs(s, k.end);
    if (s[eq] !== '=') return null;
    const st: ValueState = { depth: 0, str: null };
    if (!scanValue(s, eq + 1, st)) return null;
    let last = i;
    while (st.str !== null || st.depth > 0) {
      last += 1;
      if (last >= lines.length) return null;
      if (!scanValue(lineOf(lines[last]!), 0, st)) return null;
    }
    statements.push({ kind: 'kv', first: i, last, table, array, key: k.path, keyText: s.slice(at, k.end) });
    i = last;
  }
  return { lines, statements };
}

const samePath = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);
const underPath = (a: readonly string[], prefix: readonly string[]) => a.length >= prefix.length && prefix.every((x, i) => x === a[i]);

function scanOrThrow(text: string): TomlScan {
  const scan = scanToml(text);
  if (!scan) throw new Error('a line this writer cannot follow');
  return scan;
}

/** The key/value statement that defines `path` (absolute), outside arrays of tables; null when none does. */
export function definingStatement(scan: TomlScan, path: readonly string[]): TomlStatement | null {
  return scan.statements.find((s) => s.kind === 'kv' && !s.array && samePath([...s.table, ...s.key!], path)) ?? null;
}

/** What a CRLF file's lines end with before `\n`: `\r`, else nothing. */
const crOf = (text: string) => (/\r\n/.test(text) ? '\r' : '');

/** The lines without the empty element after a final newline, and whether there was one. */
function bodyOf(lines: readonly string[]): string[] {
  return lines.length > 0 && lines[lines.length - 1] === '' ? lines.slice(0, -1) : [...lines];
}

/** `block` appended at the end, after one blank line when the file has content and does not end with a blank line. */
function appendBlock(lines: readonly string[], block: readonly string[], cr: string): string {
  const body = bodyOf(lines);
  const hasContent = body.some((l) => lineOf(l).trim() !== '');
  const endsBlank = body.length === 0 || lineOf(body[body.length - 1]!).trim() === '';
  const out = [...body];
  if (hasContent && !endsBlank) out.push(cr);
  out.push(...block.map((l) => l + cr), '');
  return out.join('\n');
}

/** Takes out lines `[first, last]`, and the blank line before them when what follows is blank or the end (so a block we appended leaves no gap). */
function cut(lines: string[], first: number, last: number): void {
  lines.splice(first, last - first + 1);
  const before = first - 1;
  const next = lines[first];
  const nextBlank = next === undefined || (first === lines.length - 1 && next === '') || lineOf(next).trim() === '';
  if (before >= 0 && lineOf(lines[before]!).trim() === '' && nextBlank) lines.splice(before, 1);
}

/* ------------------------------------------------------------------- edits */

/** What `tomlSetKey` changed, so `tomlRestoreKey` can undo it. */
export interface TomlKeyEdit {
  /** The line written, without its line end. */
  line: string;
  /** The statement's lines before (joined with `\n`, line ends kept), or null when the key was not there. */
  original: string | null;
  /** A `[table]` header was appended for it; `tomlRestoreKey` takes it out again once the table holds nothing else. */
  createdTable: boolean;
}

/**
 * Sets `path` to `value`: the statement that defines it is replaced (its indent and key spelling
 * kept); else the key goes right under its table's header; else a new `[table]` is appended (a root
 * key goes before the first header). Throws when the scanner cannot follow the file.
 */
export function tomlSetKey(text: string, path: readonly string[], value: TomlValue): { text: string; edit: TomlKeyEdit } {
  const scan = scanOrThrow(text);
  const cr = crOf(text);
  const lines = [...scan.lines];
  const rendered = renderTomlValue(value);
  const def = definingStatement(scan, path);
  if (def) {
    const raw = lineOf(lines[def.first]!);
    const line = `${raw.slice(0, skipWs(raw, 0))}${def.keyText} = ${rendered}`;
    const original = lines.slice(def.first, def.last + 1).join('\n');
    lines.splice(def.first, def.last - def.first + 1, line + cr);
    return { text: lines.join('\n'), edit: { line, original, createdTable: false } };
  }
  const table = path.slice(0, -1);
  const line = `${renderTomlKey([path.at(-1)!])} = ${rendered}`;
  if (table.length === 0) {
    const header = scan.statements.find((s) => s.kind === 'header');
    if (!header) return { text: appendBlock(lines, [line], cr), edit: { line, original: null, createdTable: false } };
    lines.splice(header.first, 0, line + cr);
    return { text: lines.join('\n'), edit: { line, original: null, createdTable: false } };
  }
  const header = scan.statements.find((s) => s.kind === 'header' && !s.array && samePath(s.table, table));
  if (header) {
    lines.splice(header.last + 1, 0, line + cr);
    return { text: lines.join('\n'), edit: { line, original: null, createdTable: false } };
  }
  return { text: appendBlock(lines, [`[${renderTomlKey(table)}]`, line], cr), edit: { line, original: null, createdTable: true } };
}

/**
 * Undoes `tomlSetKey` while the statement that defines `path` is still the line it wrote: the
 * original statement goes back, or the line goes (with the `[table]` it appended, once that table
 * holds nothing else). A statement changed since is the user's, and is left alone.
 */
export function tomlRestoreKey(text: string, path: readonly string[], edit: TomlKeyEdit): { text: string; changed: boolean } {
  const scan = scanOrThrow(text);
  const def = definingStatement(scan, path);
  if (!def) return { text, changed: false };
  const lines = [...scan.lines];
  const now = lines.slice(def.first, def.last + 1).map(lineOf).join('\n');
  if (now.trim() !== edit.line.trim()) return { text, changed: false };
  if (edit.original !== null) {
    lines.splice(def.first, def.last - def.first + 1, ...edit.original.split('\n'));
    return { text: lines.join('\n'), changed: true };
  }
  lines.splice(def.first, def.last - def.first + 1);
  let out = lines.join('\n');
  if (edit.createdTable) {
    const after = scanToml(out);
    const table = path.slice(0, -1);
    const k = after ? after.statements.findIndex((s) => s.kind === 'header' && !s.array && samePath(s.table, table)) : -1;
    if (after && k >= 0) {
      let end = k + 1;
      while (end < after.statements.length && after.statements[end]!.kind !== 'header') end++;
      const section = after.statements.slice(k + 1, end);
      if (section.every((s) => s.kind === 'blank')) {
        const l = [...after.lines];
        cut(l, after.statements[k]!.first, after.statements[k]!.last);
        out = l.join('\n');
      }
    }
  }
  return { text: out, changed: true };
}

/** The line ranges of the `[path]` table and every table under it (`[path.env]`), each from its header to its last key line. */
export function tableBlocks(scan: TomlScan, path: readonly string[]): Array<{ first: number; last: number }> {
  const out: Array<{ first: number; last: number }> = [];
  const st = scan.statements;
  for (let k = 0; k < st.length; k++) {
    const s = st[k]!;
    if (s.kind !== 'header' || !underPath(s.table, path)) continue;
    let last = s.last;
    for (let m = k + 1; m < st.length && st[m]!.kind !== 'header'; m++) if (st[m]!.kind === 'kv') last = st[m]!.last;
    out.push({ first: s.first, last });
  }
  return out;
}

/** The `[path]` table (and its sub-tables) replaced by `block`, in place; appended at the end when there is none. */
export function tomlReplaceTable(text: string, path: readonly string[], block: readonly string[]): string {
  const scan = scanOrThrow(text);
  const cr = crOf(text);
  const blocks = tableBlocks(scan, path);
  if (blocks.length === 0) return appendBlock(scan.lines, block, cr);
  const lines = [...scan.lines];
  for (const b of [...blocks].reverse()) lines.splice(b.first, b.last - b.first + 1);
  lines.splice(blocks[0]!.first, 0, ...block.map((l) => l + cr));
  return lines.join('\n');
}

/** The text without the `[path]` table and its sub-tables; `removed` false when it has none in `[header]` form. */
export function tomlRemoveTable(text: string, path: readonly string[]): { text: string; removed: boolean } {
  const scan = scanOrThrow(text);
  const blocks = tableBlocks(scan, path);
  if (blocks.length === 0) return { text, removed: false };
  const lines = [...scan.lines];
  for (const b of [...blocks].reverse()) cut(lines, b.first, b.last);
  return { text: lines.join('\n'), removed: true };
}
