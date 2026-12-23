/**
 * The SQL sub-classifier.
 *
 * SQL inside a database CLI is classified by what it does, not how it is
 * spelled: lower-case `drop table`, `TRUNCATE … CASCADE`, a `DELETE` or
 * `UPDATE` with no `WHERE` (or `WHERE 1=1`), a `DO $$ … $$` block, Redis
 * `FLUSHALL` and the destructive `@dangerous` commands, Mongo
 * `dropDatabase()` and `deleteMany({})`, and the migration tools (`prisma
 * migrate reset`, `prisma db push`, `drizzle-kit push`, `dropdb`, …).
 *
 * Three layers:
 *   - `classifySql(text)`, `classifyRedis(lines)` and `classifyMongo(code)`
 *     classify a payload. They are exported for the classify step,
 *     which runs them over MCP arguments too;
 *   - `DB_TOOLS` says where each CLI takes its payload (`psql -c`,
 *     `mysql -e`, `sqlite3 db 'SQL'`, `redis-cli FLUSHALL`, `mongosh
 *     --eval`, here-documents, here-strings and `echo … |` pipes) and its
 *     target (`-h`, a connection URI, `PGHOST=`);
 *   - `classifyDatabaseCommand(normalised)` runs both over every segment.
 *
 * Guardrails this adds `sqlTableAccess(text)` and `databaseCommandTables(normalised)`:
 * the tables SQL reads and writes, by name only, for the prompt-injection signals
 * (`risk.private` reads a private table, `risk.exfil` writes a user-visible one).
 *
 * Risk ids raised here (tiers are 2.2's `tierFor`; production is the signal, fed by `targets`): `db.drop`, `db.truncate`, `db.delete-unbounded`,
 * `db.reset`, `db.schema-push`, `db.shadow-target`, and `shell.opaque` for a
 * database client's shell escape (`psql`'s `\!`, `sqlite3`'s `.shell`), which
 * runs a command nothing here can read.
 *
 * Targets never carry a password: a connection URI is reduced to its host
 * and database name, and a variable is reported by name (`$DATABASE_URL`),
 * marked unresolved. Nothing here returns SQL text.
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import type { RiskId } from './catalog';
import { splitFlags, type NormalisedCommand, type NormalisedSegment } from './normalise';
import type { FlagSpec } from './flags';
import { isUnresolved, stdinSources } from './segments';
import { hasProductionMarker } from './production';

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

export type SqlVerb = 'select' | 'insert' | 'update' | 'delete' | 'merge' | 'drop' | 'truncate' | 'create' | 'alter' | 'grant' | 'do' | 'execute' | 'other';

export interface SqlStatement {
  verb: SqlVerb;
  /** For `drop`: the object kind (`table`, `database`, `schema`, …); `""` otherwise. */
  object: string;
  /** For `delete` and `update`: a `WHERE` that is not a tautology. `true` for every other verb. */
  bounded: boolean;
  riskIds: RiskId[];
}

export interface SqlClassification {
  statements: SqlStatement[];
  riskIds: RiskId[];
  /** Client shell escapes found (`\!`, `system`, `.shell`), as the command text; the caller treats them as opaque. */
  shellEscapes: string[];
}

/** Ids this module can raise. */
export type DbRiskId = Extract<RiskId, 'db.drop' | 'db.truncate' | 'db.delete-unbounded' | 'db.reset' | 'db.schema-push' | 'db.shadow-target' | 'db.run-file' | 'access.change' | 'shell.opaque'>;

/** Longest payload read; the rest is not classified (the call is already unusual). */
export const SQL_MAX_TEXT = 262_144;
/** `DO` blocks, `EXECUTE '…'` and `PREPARE … FROM '…'` strings are classified this many levels deep. */
const MAX_SQL_NESTING = 4;

// ---------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------

type SqlTok =
  | { t: 'word'; v: string }
  | { t: 'ident'; v: string }
  | { t: 'string'; v: string }
  | { t: 'number'; v: string }
  | { t: 'punct'; v: string }
  | { t: 'semi' }
  | { t: 'meta'; v: string };

/** Classify SQL text (any dialect psql, mysql, sqlite3 and their cousins take). Never throws. */
export function classifySql(text: string): SqlClassification {
  return classifySqlAt(text, 0);
}

/**
 * MySQL and PostgreSQL disagree on comments and quoting (`#` and `-- `
 * comments, backslash escapes and `/*! … *\/` executable comments in MySQL;
 * `--` anywhere, nested block comments and standard strings in PostgreSQL),
 * and either reading can hide a statement the other runs: `'a\'; DROP TABLE
 * t; --'` drops the table on PostgreSQL only. Text with any of those
 * characters is lexed both ways and the findings are joined, which can
 * over-report and never hides a statement.
 */
function classifySqlAt(text: string, nesting: number): SqlClassification {
  const src = text.length > SQL_MAX_TEXT ? text.slice(0, SQL_MAX_TEXT) : text;
  const first = classifyTokens(src, 'mysql', nesting);
  if (!/[\\#]|--|\/\*/.test(src)) return first;
  const second = classifyTokens(src, 'pg', nesting);
  const seen = new Set(first.riskIds);
  const statements = [...first.statements, ...second.statements.filter((st) => st.riskIds.some((id) => !seen.has(id)))];
  return { statements, riskIds: uniqueIds(statements.flatMap((st) => st.riskIds)), shellEscapes: [...new Set([...first.shellEscapes, ...second.shellEscapes])] };
}

type SqlDialectRules = 'mysql' | 'pg';

function classifyTokens(text: string, dialect: SqlDialectRules, nesting: number): SqlClassification {
  const out: SqlClassification = { statements: [], riskIds: [], shellEscapes: [] };
  let toks: SqlTok[];
  try {
    toks = lexSql(text, dialect);
  } catch {
    return out;
  }
  let cur: SqlTok[] = [];
  const flush = () => {
    if (cur.length) analyseStatement(cur, out, nesting);
    cur = [];
  };
  for (const t of toks) {
    if (t.t === 'semi') flush();
    else if (t.t === 'meta') {
      // psql `\gexec` runs every value the query returns as SQL (`SELECT 'DROP TABLE ' || tablename … \gexec`): classify its string literals as SQL.
      if (/^\\gexec\b/.test(t.v) && nesting < MAX_SQL_NESTING) {
        for (const x of cur) if (x.t === 'string') {
          const inner = classifySqlAt(x.v, nesting + 1);
          out.statements.push(...inner.statements);
          out.shellEscapes.push(...inner.shellEscapes);
        }
      }
      flush();
      const esc = metaShellEscape(t.v);
      if (esc !== undefined) out.shellEscapes.push(esc);
    } else cur.push(t);
  }
  flush();
  out.riskIds = uniqueIds(out.statements.flatMap((s) => s.riskIds));
  return out;
}

/** psql `\! cmd`, mysql `\! cmd` / `system cmd` (a line), sqlite3 `.shell cmd` / `.system cmd`. */
function metaShellEscape(line: string): string | undefined {
  const t = line.trim();
  const m = /^(?:\\!|\.shell\b|\.system\b)\s*([\s\S]*)$/i.exec(t) ?? /^system\s+([\s\S]*)$/.exec(t);
  return m ? m[1]!.trim() : undefined;
}

function lexSql(src: string, dialect: SqlDialectRules): SqlTok[] {
  const mysql = dialect === 'mysql';
  const toks: SqlTok[] = [];
  const n = src.length;
  let i = 0;
  let lineStart = true;
  while (i < n) {
    const c = src[i]!;
    if (c === '\n') { i++; lineStart = true; continue; }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\f') { i++; continue; }
    if ((c === '\\' && /[A-Za-z!?]/.test(src[i + 1] ?? '')) || (lineStart && ((c === '.' && /[a-z]/i.test(src[i + 1] ?? '')) || /^system\s/.test(src.slice(i, i + 7))))) {
      // A client meta-command takes the rest of the line: psql `\…` (anywhere on a line), sqlite3 `.…` and mysql `system …` (at its start).
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      toks.push({ t: 'meta', v: src.slice(i, j) });
      i = j;
      continue;
    }
    lineStart = false;
    // MySQL: `-- ` needs a space or a control character after it, and `#` starts a comment; PostgreSQL: `--` anywhere, no `#` comments.
    if (c === '-' && src[i + 1] === '-' && (!mysql || i + 2 >= n || /[\s\x00-\x1f]/.test(src[i + 2]!))) { while (i < n && src[i] !== '\n') i++; continue; }
    if (mysql && c === '#') { while (i < n && src[i] !== '\n') i++; continue; }
    if (mysql && c === '/' && src[i + 1] === '*' && src[i + 2] === '!') {
      // `/*!50000 DROP TABLE t */` runs on MySQL: read its body as SQL.
      i += 3;
      while (i < n && /[0-9]/.test(src[i]!)) i++;
      continue;
    }
    if (mysql && c === '*' && src[i + 1] === '/') { i += 2; continue; }
    if (c === '/' && src[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (!mysql && src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; }
        else if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; }
        else i++;
      }
      continue;
    }
    if (c === ';') { toks.push({ t: 'semi' }); i++; continue; }
    if (c === "'" || ((c === 'E' || c === 'e' || c === 'N' || c === 'n') && src[i + 1] === "'")) {
      const start = c === "'" ? i + 1 : i + 2;
      // Backslash escapes: MySQL strings and PostgreSQL `E'…'` strings; standard PostgreSQL strings take `\` literally.
      const escapes = mysql || c === 'E' || c === 'e';
      let j = start;
      let v = '';
      while (j < n) {
        const d = src[j]!;
        if (escapes && d === '\\' && j + 1 < n) { v += src[j + 1]; j += 2; continue; }
        if (d === "'") {
          if (src[j + 1] === "'") { v += "'"; j += 2; continue; }
          break;
        }
        v += d;
        j++;
      }
      toks.push({ t: 'string', v });
      i = j + 1;
      continue;
    }
    if (c === '"' || c === '`' || c === '[') {
      const close = c === '[' ? ']' : c;
      if (c === '[' && !/[A-Za-z_]/.test(src[i + 1] ?? '')) { toks.push({ t: 'punct', v: c }); i++; continue; }
      let j = i + 1;
      let v = '';
      while (j < n) {
        if (src[j] === close) {
          if (close !== ']' && src[j + 1] === close) { v += close; j += 2; continue; }
          break;
        }
        v += src[j];
        j++;
      }
      toks.push({ t: 'ident', v });
      i = j + 1;
      continue;
    }
    if (c === '$') {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(src.slice(i, i + 66));
      if (m) {
        const tag = m[0];
        const end = src.indexOf(tag, i + tag.length);
        const body = end < 0 ? src.slice(i + tag.length) : src.slice(i + tag.length, end);
        toks.push({ t: 'string', v: body });
        i = end < 0 ? n : end + tag.length;
        continue;
      }
      let j = i + 1;
      while (j < n && /[0-9A-Za-z_{}]/.test(src[j]!)) j++;
      toks.push({ t: 'word', v: src.slice(i, j).toUpperCase() });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(c) || c.charCodeAt(0) > 127) {
      let j = i + 1;
      while (j < n && (/[A-Za-z0-9_$]/.test(src[j]!) || src.charCodeAt(j) > 127)) j++;
      toks.push({ t: 'word', v: src.slice(i, j).toUpperCase() });
      i = j;
      continue;
    }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] ?? ''))) {
      let j = i + 1;
      while (j < n && /[0-9.eE]/.test(src[j]!)) j++;
      toks.push({ t: 'number', v: src.slice(i, j) });
      i = j;
      continue;
    }
    toks.push({ t: 'punct', v: c });
    i++;
  }
  return toks;
}

/** Words after which a DML or DDL keyword starts a (sub-)statement. */
const START_AFTER = new Set(['EXPLAIN', 'ANALYZE', 'ANALYSE', 'VERBOSE', 'BEGIN', 'THEN', 'ELSE', 'LOOP', 'ATOMIC']);
const DROP_RISK_OBJECTS = new Set(['DATABASE', 'SCHEMA', 'TABLE', 'OWNED', 'KEYSPACE', 'COLLECTION']);
/** Objects that are an account or a role: creating, changing or dropping one changes who has access. */
const ACCOUNT_OBJECTS = new Set(['ROLE', 'USER', 'LOGIN', 'GROUP']);
const CLAUSE_END = new Set(['RETURNING', 'ORDER', 'LIMIT', 'GROUP', 'HAVING', 'OPTION', 'WINDOW']);

function analyseStatement(toks: readonly SqlTok[], out: SqlClassification, nesting: number): void {
  const first = toks.find((t) => t.t === 'word') as { v: string } | undefined;
  const lead = first?.v ?? '';
  // `EXPLAIN` without `ANALYZE` plans the statement and runs nothing.
  if (lead === 'EXPLAIN' && !toks.some((t) => t.t === 'word' && (t.v === 'ANALYZE' || t.v === 'ANALYSE'))) {
    out.statements.push({ verb: 'select', object: '', bounded: true, riskIds: [] });
    return;
  }
  const isWith = lead === 'WITH';
  const isMerge = lead === 'MERGE';
  let depth = 0;
  const depthAt: number[] = [];
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k]!;
    if (t.t === 'punct' && t.v === '(') depth++;
    depthAt.push(depth);
    if (t.t === 'punct' && t.v === ')') depth = Math.max(0, depth - 1);
  }
  let sawStatement = false;
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k]!;
    if (t.t !== 'word') continue;
    const prev = toks[k - 1];
    const atStart = k === 0 || (prev?.t === 'punct' && prev.v === '(') || (prev?.t === 'word' && START_AFTER.has(prev.v)) || (isWith && depthAt[k] === 0 && prev?.t === 'punct' && prev.v === ')');
    if (!atStart) continue;
    if (isMerge && prev?.t === 'word' && prev.v === 'THEN') continue;
    const st = statementAt(toks, k, depthAt, nesting, out);
    if (st) {
      out.statements.push(st);
      sawStatement = true;
    }
  }
  if (!sawStatement && lead) out.statements.push({ verb: 'other', object: '', bounded: true, riskIds: [] });
}

function statementAt(toks: readonly SqlTok[], k: number, depthAt: readonly number[], nesting: number, out: SqlClassification): SqlStatement | undefined {
  const w = (toks[k] as { v: string }).v;
  const word = (j: number): string => {
    const t = toks[j];
    return t?.t === 'word' ? t.v : '';
  };
  switch (w) {
    case 'DROP': {
      let j = k + 1;
      while (['TEMPORARY', 'TEMP', 'MATERIALIZED', 'FOREIGN', 'UNLOGGED', 'EXTERNAL', 'VIRTUAL'].includes(word(j))) j++;
      const obj = word(j);
      return { verb: 'drop', object: obj.toLowerCase(), bounded: true, riskIds: DROP_RISK_OBJECTS.has(obj) ? ['db.drop'] : ACCOUNT_OBJECTS.has(obj) ? ['access.change'] : [] };
    }
    case 'TRUNCATE':
      return { verb: 'truncate', object: '', bounded: true, riskIds: ['db.truncate'] };
    case 'DELETE':
    case 'UPDATE': {
      if (w === 'UPDATE' && !hasAtDepth(toks, k, depthAt, (t) => t.t === 'word' && t.v === 'SET')) return undefined;
      const bounded = whereBounds(toks, k, depthAt);
      return { verb: w === 'DELETE' ? 'delete' : 'update', object: '', bounded, riskIds: bounded ? [] : ['db.delete-unbounded'] };
    }
    case 'DO':
    case 'EXECUTE':
    case 'PREPARE': {
      // `DO $$ … $$`, `EXECUTE 'DROP …'`, `PREPARE s FROM 'DROP …'` run SQL held in a string, now.
      if (nesting < MAX_SQL_NESTING) {
        for (let j = k + 1; j < toks.length && depthAt[j]! >= depthAt[k]!; j++) {
          const t = toks[j]!;
          if (t.t === 'string') {
            const inner = classifySqlAt(t.v, nesting + 1);
            out.statements.push(...inner.statements);
            out.shellEscapes.push(...inner.shellEscapes);
          }
        }
      }
      return { verb: w === 'DO' ? 'do' : 'execute', object: '', bounded: true, riskIds: [] };
    }
    case 'SELECT':
    case 'VALUES':
    case 'SHOW':
    case 'TABLE':
      return { verb: 'select', object: '', bounded: true, riskIds: [] };
    case 'INSERT':
    case 'REPLACE':
    case 'UPSERT':
    case 'COPY':
      return { verb: 'insert', object: '', bounded: true, riskIds: [] };
    case 'MERGE':
      return { verb: 'merge', object: '', bounded: true, riskIds: [] };
    // Who may use the database (`access.change`, a label with no tier).
    case 'CREATE':
      return { verb: 'create', object: '', bounded: true, riskIds: ACCOUNT_OBJECTS.has(word(k + 1)) ? ['access.change'] : [] };
    case 'ALTER':
      return { verb: 'alter', object: '', bounded: true, riskIds: ACCOUNT_OBJECTS.has(word(k + 1)) ? ['access.change'] : [] };
    case 'GRANT':
    case 'REVOKE':
      return { verb: 'grant', object: '', bounded: true, riskIds: ['access.change'] };
    default:
      return undefined;
  }
}

/** A token matching `pred` at the same paren depth as `k`, before the statement (or its parenthesised sub-statement) ends. */
function hasAtDepth(toks: readonly SqlTok[], k: number, depthAt: readonly number[], pred: (t: SqlTok) => boolean): boolean {
  const d = depthAt[k]!;
  for (let j = k + 1; j < toks.length; j++) {
    if (depthAt[j]! < d) return false;
    const t = toks[j]!;
    if (depthAt[j] === d && t.t === 'punct' && t.v === ')') return false;
    if (depthAt[j] === d && pred(t)) return true;
  }
  return false;
}

/** The DELETE or UPDATE at `k` has a WHERE at its depth that is not a tautology (`1=1`, `TRUE`, `x = x`, `… OR 1=1`). */
function whereBounds(toks: readonly SqlTok[], k: number, depthAt: readonly number[]): boolean {
  const d = depthAt[k]!;
  let where = -1;
  let end = toks.length;
  for (let j = k + 1; j < toks.length; j++) {
    const t = toks[j]!;
    if (depthAt[j]! < d || (depthAt[j] === d && t.t === 'punct' && t.v === ')')) { end = j; break; }
    if (depthAt[j] !== d || t.t !== 'word') continue;
    if (where < 0 && t.v === 'WHERE') where = j;
    else if (where >= 0 && CLAUSE_END.has(t.v)) { end = j; break; }
  }
  if (where < 0) return false;
  const clause = toks.slice(where + 1, end);
  if (clause.length && clause[0]!.t === 'word' && (clause[0] as { v: string }).v === 'CURRENT') return true;
  // Split at OR on the clause's own level: any tautological alternative makes the whole clause match every row.
  const parts: SqlTok[][] = [[]];
  let pd = 0;
  for (const t of clause) {
    if (t.t === 'punct' && t.v === '(') pd++;
    if (t.t === 'punct' && t.v === ')') pd--;
    if (pd === 0 && t.t === 'word' && t.v === 'OR') parts.push([]);
    else parts[parts.length - 1]!.push(t);
  }
  return !parts.some((p) => isTautology(p));
}

function isTautology(part: readonly SqlTok[]): boolean {
  let p = [...part];
  while (p.length >= 2 && p[0]!.t === 'punct' && (p[0] as { v: string }).v === '(' && p[p.length - 1]!.t === 'punct' && (p[p.length - 1] as { v: string }).v === ')') p = p.slice(1, -1);
  if (p.length === 0) return true;
  const val = (t: SqlTok): string => (t.t === 'word' || t.t === 'ident' || t.t === 'number' || t.t === 'string' ? `${t.t}:${t.v}` : `p:${(t as { v?: string }).v ?? ''}`);
  if (p.length === 1) {
    const t = p[0]!;
    if (t.t === 'word' && t.v === 'TRUE') return true;
    if (t.t === 'number' && Number(t.v) !== 0) return true;
    return false;
  }
  if (p.length === 2 && p[0]!.t === 'word' && (p[0] as { v: string }).v === 'NOT' && p[1]!.t === 'word' && ((p[1] as { v: string }).v === 'FALSE' || (p[1] as { v: string }).v === 'NULL')) return true;
  if (p.length === 3 && p[1]!.t === 'punct' && (p[1] as { v: string }).v === '=' && p[0]!.t !== 'punct' && val(p[0]!) === val(p[2]!)) return true;
  // `id IS NOT NULL` on its own still names rows, so it counts as a WHERE; only the forms above match everything by construction.
  return false;
}

// ---------------------------------------------------------------------------
// Redis
// ---------------------------------------------------------------------------

/** Destructive commands from Redis's `@dangerous` ACL category (redis.io ACL docs); KEYS, SORT, INFO, CLIENT LIST, MONITOR and SAVE are in it too but destroy nothing. */
const REDIS_RESET = new Set(['FLUSHALL', 'FLUSHDB', 'SWAPDB', 'SHUTDOWN', 'DEBUG', 'MIGRATE', 'RESTORE', 'FAILOVER']);
const REDIS_RESET_SUB: Readonly<Record<string, ReadonlySet<string>>> = {
  CONFIG: new Set(['SET', 'RESETSTAT', 'REWRITE']),
  CLUSTER: new Set(['RESET', 'FLUSHSLOTS', 'FORGET', 'FAILOVER']),
  SCRIPT: new Set(['FLUSH']),
  FUNCTION: new Set(['FLUSH', 'DELETE', 'RESTORE']),
  MODULE: new Set(['LOAD', 'LOADEX', 'UNLOAD']),
  ACL: new Set(['DELUSER']),
};
/** ACL rules that grant the dangerous set: `+@dangerous`, `+@all`, `allcommands`, `+@admin`, or one of the destructive commands by name. */
const REDIS_GRANTS = /^(?:\+@(?:dangerous|all|admin)|allcommands|\+(?:flushall|flushdb|swapdb|debug|shutdown|config|migrate|restore|module)(?:\|.*)?)$/i;

/** Classify Redis commands, one argv per command (`redis-cli` operands, or lines of its input). */
export function classifyRedis(commands: ReadonlyArray<readonly string[]>): SqlClassification {
  const statements: SqlStatement[] = [];
  for (const argv of commands) {
    if (!argv.length) continue;
    const cmd = argv[0]!.toUpperCase();
    const sub = (argv[1] ?? '').toUpperCase();
    let risk = REDIS_RESET.has(cmd) || (REDIS_RESET_SUB[cmd]?.has(sub) ?? false);
    if ((cmd === 'REPLICAOF' || cmd === 'SLAVEOF') && !(sub === 'NO' && (argv[2] ?? '').toUpperCase() === 'ONE')) risk = true;
    if (cmd === 'ACL' && sub === 'SETUSER' && argv.slice(3).some((r) => REDIS_GRANTS.test(r))) risk = true;
    if ((cmd === 'EVAL' || cmd === 'EVAL_RO' || cmd === 'FCALL') && /flushall|flushdb|swapdb/i.test(argv[1] ?? '')) risk = true;
    statements.push({ verb: risk ? 'drop' : 'other', object: risk ? cmd.toLowerCase() : '', bounded: true, riskIds: risk ? ['db.reset'] : [] });
  }
  return { statements, riskIds: uniqueIds(statements.flatMap((s) => s.riskIds)), shellEscapes: [] };
}

/** Lines of Redis commands (a here-document, `echo FLUSHALL | redis-cli`, RESP from `--pipe`) as argv lists. */
export function redisCommandsFromText(text: string): string[][] {
  const out: string[][] = [];
  for (const line of text.slice(0, SQL_MAX_TEXT).split(/\r?\n/)) {
    const argv = splitWords(line);
    if (!argv.length || /^[*$]\d+$/.test(argv[0]!)) continue;
    out.push(argv);
  }
  return out;
}

function splitWords(line: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

// ---------------------------------------------------------------------------
// Mongo
// ---------------------------------------------------------------------------

const MONGO_RULES: ReadonlyArray<{ re: RegExp; verb: SqlVerb; id: DbRiskId }> = [
  { re: /\.dropDatabase\s*\(/, verb: 'drop', id: 'db.drop' },
  { re: /\bdropDatabase\s*:\s*(?:1|true)\b/, verb: 'drop', id: 'db.drop' },
  { re: /\.drop\s*\(/, verb: 'drop', id: 'db.drop' },
  { re: /\{\s*drop\s*:\s*['"`]/, verb: 'drop', id: 'db.drop' },
  { re: /\.(?:deleteMany|remove)\s*\(\s*(?:\{\s*\})?\s*[,)]/, verb: 'delete', id: 'db.truncate' },
  { re: /\bdeleteMany\s*:\s*\{\s*filter\s*:\s*\{\s*\}/, verb: 'delete', id: 'db.truncate' },
  { re: /\.updateMany\s*\(\s*\{\s*\}\s*,/, verb: 'update', id: 'db.delete-unbounded' },
  { re: /\.update\s*\(\s*\{\s*\}\s*,[\s\S]*\bmulti\s*:\s*true/, verb: 'update', id: 'db.delete-unbounded' },
];

/** Classify mongosh JavaScript (`--eval`, a here-document). */
export function classifyMongo(code: string): SqlClassification {
  const text = code.slice(0, SQL_MAX_TEXT).replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
  const statements: SqlStatement[] = [];
  for (const r of MONGO_RULES) if (r.re.test(text)) statements.push({ verb: r.verb, object: '', bounded: r.verb !== 'update' && r.verb !== 'delete', riskIds: [r.id] });
  return { statements, riskIds: uniqueIds(statements.flatMap((s) => s.riskIds)), shellEscapes: [] };
}

// ---------------------------------------------------------------------------
// Database CLIs
// ---------------------------------------------------------------------------

export type DbDialect = 'sql' | 'redis' | 'mongo' | 'migration';

/** Where a database command points. Never a password: URIs are reduced to host and database. */
export interface DbTarget {
  tool: string;
  /** Where it came from: a flag (`--host`), `operand`, `env:PGHOST`, or `implicit` (the client's default or its environment). */
  source: string;
  /** The host, lower-cased, without user, password or port; `""` when unknown or local-file. */
  host: string;
  /** The database (or Heroku app, or SQLite file) named, when there is one. */
  database: string;
  /** The value is a variable or substitution (`$DATABASE_URL`), or the client falls back to its environment: This counts it as production. */
  unresolved: boolean;
  /** No target was given at all. */
  implicit: boolean;
  /** For an unresolved value, the variable as written (`$DATABASE_URL`); `""` otherwise. */
  ref: string;
}

export interface DbFinding {
  /** Index in `NormalisedCommand.segments`. */
  segment: number;
  tool: string;
  dialect: DbDialect;
  /** Some payload could not be read (a `-f file`, `< file.sql`, an unknown pipe), so the findings may be incomplete. */
  unread: boolean;
  statements: SqlStatement[];
  riskIds: DbRiskId[];
  targets: DbTarget[];
  shellEscapes: string[];
}

export interface DbCommandClassification {
  findings: DbFinding[];
  /** Every risk id, unique, sorted. */
  riskIds: DbRiskId[];
  targets: DbTarget[];
}

interface DbTool {
  /** Programs (after the normaliser strips paths and wrappers). */
  programs: readonly string[];
  /** Leading operands that select this tool (`heroku pg:psql`, `cockroach sql`); they are not payload. */
  sub?: readonly string[];
  dialect: Exclude<DbDialect, 'migration'>;
  /** The program has no entry in `FLAG_TABLE`, so its arguments are split here. */
  spec?: FlagSpec;
  /** Flags whose value is the payload. */
  payloadFlags: readonly string[];
  /** Flags whose value is a file of payload; `-` means standard input. */
  fileFlags?: readonly string[];
  hostFlags: readonly string[];
  /** Flags whose value is a connection URI or a database name. */
  uriFlags?: readonly string[];
  /** Operands: `uri` (the first may be a URI or a database name), `sqlite` (a file, then SQL), `redis` (the command). */
  operands: 'uri' | 'sqlite' | 'redis' | 'none';
  /** Environment variables that set the host (`PGHOST`). */
  hostEnv?: readonly string[];
  /** With no target, the client uses its environment or option files (true) or a local default (false). */
  implicitUnresolved: boolean;
  /** Reads payload from standard input when no inline payload is given. */
  stdin: boolean;
}

const MONGO_SPEC: FlagSpec = { noSplit: true, longValue: ['--eval', '--host', '--port', '-u', '--username', '-p', '--password', '-f', '--file', '--authenticationDatabase'] };

export const DB_TOOLS: readonly DbTool[] = [
  { programs: ['psql'], dialect: 'sql', payloadFlags: ['--command'], fileFlags: ['--file'], hostFlags: ['--host'], uriFlags: ['--dbname'], operands: 'uri', hostEnv: ['PGHOST'], implicitUnresolved: true, stdin: true },
  { programs: ['mysql', 'mariadb'], dialect: 'sql', payloadFlags: ['--execute'], hostFlags: ['--host'], uriFlags: ['--database'], operands: 'uri', hostEnv: ['MYSQL_HOST'], implicitUnresolved: true, stdin: true },
  { programs: ['sqlite3', 'sqlite'], dialect: 'sql', payloadFlags: ['-cmd'], hostFlags: [], operands: 'sqlite', implicitUnresolved: false, stdin: true },
  { programs: ['duckdb'], dialect: 'sql', spec: { noSplit: true, longValue: ['-c', '-cmd', '-s', '-init'] }, payloadFlags: ['-c', '-cmd', '-s'], hostFlags: [], operands: 'sqlite', implicitUnresolved: false, stdin: true },
  { programs: ['redis-cli', 'valkey-cli', 'keydb-cli'], dialect: 'redis', payloadFlags: [], hostFlags: ['-h'], uriFlags: ['-u'], operands: 'redis', implicitUnresolved: false, stdin: true },
  { programs: ['mongosh', 'mongo'], dialect: 'mongo', spec: MONGO_SPEC, payloadFlags: ['--eval'], fileFlags: ['--file', '-f'], hostFlags: ['--host'], operands: 'uri', implicitUnresolved: false, stdin: true },
  {
    programs: ['heroku'],
    sub: ['pg:psql'],
    dialect: 'sql',
    spec: { value: 'carf', longValue: ['--command', '--app', '--remote', '--file', '--credential'], canonical: { '-c': '--command', '-a': '--app', '-r': '--remote', '-f': '--file' } },
    payloadFlags: ['--command'],
    fileFlags: ['--file'],
    hostFlags: [],
    uriFlags: ['--app'],
    operands: 'none',
    implicitUnresolved: true,
    stdin: true,
  },
  { programs: ['clickhouse-client'], dialect: 'sql', spec: { value: 'qhd', longValue: ['--query', '--host', '--database', '--port', '--user', '--password'], canonical: { '-q': '--query', '-h': '--host', '-d': '--database' } }, payloadFlags: ['--query'], hostFlags: ['--host'], uriFlags: ['--database'], operands: 'none', implicitUnresolved: false, stdin: true },
  { programs: ['cockroach'], sub: ['sql'], dialect: 'sql', spec: { value: 'ed', longValue: ['--execute', '--url', '--host', '--database', '--user', '--file'], canonical: { '-e': '--execute', '-d': '--database', '-f': '--file' } }, payloadFlags: ['--execute'], fileFlags: ['--file'], hostFlags: ['--host'], uriFlags: ['--url', '--database'], operands: 'none', implicitUnresolved: false, stdin: true },
];

const PRISMA_SPEC: FlagSpec = {
  noSplit: true,
  longValue: ['--schema', '--url', '--from-url', '--to-url', '--shadow-database-url', '--from-schema-datamodel', '--to-schema-datamodel', '--from-schema-datasource', '--to-schema-datasource', '--from-migrations', '--to-migrations', '--file', '--name', '--output', '--config'],
};
const PG_ADMIN_SPEC: FlagSpec = { value: 'hpUd', longValue: ['--host', '--port', '--username', '--maintenance-db', '--dbname'], canonical: { '-h': '--host', '-p': '--port', '-U': '--username', '-f': '--force', '-i': '--interactive', '-e': '--echo' } };

/** Classify every database command in a normalised command. Never throws. */
export function classifyDatabaseCommand(n: NormalisedCommand): DbCommandClassification {
  const findings: DbFinding[] = [];
  n.segments.forEach((seg, i) => {
    try {
      const f = classifyDbSegment(n, i, seg);
      if (f) findings.push(f);
    } catch {
      /* a classifier bug adds nothing here; opaque handling stays with the normaliser */
    }
  });
  return {
    findings,
    riskIds: uniqueIds(findings.flatMap((f) => f.riskIds)) as DbRiskId[],
    targets: findings.flatMap((f) => f.targets),
  };
}

function classifyDbSegment(n: NormalisedCommand, i: number, seg: NormalisedSegment): DbFinding | undefined {
  const tool = clientToolOf(seg);
  if (tool) return classifyClient(n, i, seg, tool);
  return classifyMigrationTool(n, i, seg);
}

function argsOf(seg: NormalisedSegment, tool: { spec?: FlagSpec }) {
  return tool.spec ? splitFlags(seg.args, tool.spec) : { args: seg.args, flags: seg.flags, operands: seg.operands, optionValues: seg.optionValues, subcommand: seg.subcommand };
}

/** What one database client segment sends: its payload texts (they never leave this module), Redis argv, and whether some payload was unreadable. */
interface ClientPayloads {
  payloads: string[];
  redisArgv: string[][];
  unread: boolean;
}

function clientPayloads(n: NormalisedCommand, i: number, tool: DbTool, a: ReturnType<typeof argsOf>, operands: readonly string[]): ClientPayloads {
  const values = (flags: readonly string[]) => a.optionValues.filter((ov) => flags.includes(ov.flag)).map((ov) => ov.value);
  const payloads: string[] = [...values(tool.payloadFlags)];
  let unread = false;
  const files = tool.fileFlags ? values(tool.fileFlags) : [];
  let readStdin = files.includes('-');
  if (files.some((f) => f !== '-')) unread = true;

  // Payload from operands.
  let redisArgv: string[][] = [];
  if (tool.operands === 'sqlite') payloads.push(...operands.slice(1));
  if (tool.operands === 'redis' && operands.length) redisArgv = [[...operands]];
  if (tool.dialect === 'mongo' && operands.some((o) => /\.js$/i.test(o))) unread = true;

  // Standard input: when nothing inline is given (or `-f -`).
  if (tool.stdin && (readStdin || (!payloads.length && !redisArgv.length))) readStdin = true;
  if (readStdin) {
    for (const s of stdinSources(n, i)) {
      if (s.known) payloads.push(s.text);
      else unread = true;
    }
  }
  return { payloads, redisArgv, unread };
}

/** Client commands that run another file: psql's `\i`, sqlite3's `.read`, mysql's `source` and `\.`. */
const RUNS_FILE = /(?:^|[;\n])\s*(?:\\(?:ir?|include(?:_relative)?|\.)|\.read|source)\s+\S/i;

function clientToolOf(seg: NormalisedSegment): DbTool | undefined {
  return DB_TOOLS.find((t) => t.programs.includes(seg.program) && (!t.sub || t.sub.every((s, k) => seg.args.filter((a) => !a.startsWith('-'))[k] === s)));
}

function classifyClient(n: NormalisedCommand, i: number, seg: NormalisedSegment, tool: DbTool): DbFinding {
  const a = argsOf(seg, tool);
  const operands = tool.sub ? a.operands.slice(tool.sub.length) : a.operands;
  const values = (flags: readonly string[]) => a.optionValues.filter((ov) => flags.includes(ov.flag)).map((ov) => ov.value);
  const { payloads, redisArgv, unread } = clientPayloads(n, i, tool, a, operands);

  // Targets.
  const targets: DbTarget[] = [];
  for (const h of values(tool.hostFlags)) targets.push(targetFrom(seg.program, tool.hostFlags.find((f) => a.optionValues.some((ov) => ov.flag === f && ov.value === h)) ?? 'host', h, true));
  for (const u of tool.uriFlags ? values(tool.uriFlags) : []) targets.push(targetFrom(seg.program, 'uri', u, false));
  if (tool.operands === 'uri' && operands[0] !== undefined && !/\.js$/i.test(operands[0])) targets.push(targetFrom(seg.program, 'operand', operands[0], false));
  if (tool.operands === 'sqlite' && operands[0] !== undefined) targets.push({ tool: seg.program, source: 'operand', host: '', database: isUnresolved(operands[0]) ? '' : operands[0], unresolved: isUnresolved(operands[0]), implicit: false, ref: isUnresolved(operands[0]) ? operands[0] : '' });
  for (const asg of seg.origin.assignments) {
    if (tool.hostEnv?.includes(asg.name)) targets.push(targetFrom(seg.program, `env:${asg.name}`, asg.value, true));
  }
  if (tool.operands !== 'sqlite' && !targets.some((t) => t.host || t.unresolved)) {
    targets.push({ tool: seg.program, source: 'implicit', host: tool.implicitUnresolved ? '' : 'localhost', database: '', unresolved: tool.implicitUnresolved, implicit: true, ref: '' });
  }

  let cls: SqlClassification;
  if (tool.dialect === 'redis') cls = classifyRedis([...redisArgv, ...payloads.flatMap((p) => redisCommandsFromText(p))]);
  else if (tool.dialect === 'mongo') cls = merge(payloads.map((p) => classifyMongo(p)));
  else cls = merge(payloads.map((p) => classifySql(p)));
  // A script the client reads from a file, or from input nobody can see: what it does is not known here.
  const script = unread || (tool.dialect === 'sql' && payloads.some((p) => RUNS_FILE.test(p)));
  const riskIds = uniqueIds([...cls.riskIds, ...(script ? (['db.run-file'] as const) : []), ...(cls.shellEscapes.length ? (['shell.opaque'] as const) : [])]) as DbRiskId[];
  return { segment: i, tool: tool.sub ? `${seg.program} ${tool.sub.join(' ')}` : seg.program, dialect: tool.dialect, unread, statements: cls.statements, riskIds, targets, shellEscapes: cls.shellEscapes };
}

function merge(list: readonly SqlClassification[]): SqlClassification {
  return { statements: list.flatMap((c) => c.statements), riskIds: uniqueIds(list.flatMap((c) => c.riskIds)), shellEscapes: list.flatMap((c) => c.shellEscapes) };
}

// ---------------------------------------------------------------------------
// Table names
// ---------------------------------------------------------------------------

/** The tables SQL reads and writes, by name only: lower case, schema and quotes dropped, unique, sorted. Never SQL text. */
export interface SqlTableAccess {
  reads: string[];
  writes: string[];
}

const SQL_NAME = String.raw`((?:["\x60[]?[\w$]+["\x60\]]?\s*\.\s*)?["\x60[]?[\w$]+["\x60\]]?)`;
/** `INSERT INTO t`, `REPLACE INTO t`, `UPSERT INTO t`, `MERGE INTO t`, `UPDATE [ONLY] t`, `COPY t … FROM`. */
const SQL_WRITE_TARGET = new RegExp(String.raw`\b(?:insert\s+(?:ignore\s+|or\s+[a-z]+\s+)?into|replace\s+into|upsert\s+into|merge\s+into|update(?:\s+only)?)\s+${SQL_NAME}`, 'gi');
const SQL_COPY_FROM = new RegExp(String.raw`\bcopy\s+${SQL_NAME}(?:\s*\([^)]*\))?\s+from\b`, 'gi');
/** `FROM t`, `JOIN t`, and `MERGE … USING t` / `DELETE … USING t`. */
const SQL_READ_SOURCE = new RegExp(String.raw`\b(?:from|join|using)\s+${SQL_NAME}`, 'gi');
/** Words a write pattern can catch that are not a table (`ON CONFLICT DO UPDATE SET`, `FOR UPDATE OF`, `FOR UPDATE NOWAIT`). */
const NOT_A_TABLE = new Set(['set', 'of', 'nowait', 'skip', 'from', 'to', 'select', 'values', 'default', 'statistics']);
const bareName = (raw: string) => raw.replace(/["\x60[\]\s]/g, '').split('.').pop()!.toLowerCase();

/**
 * The tables one SQL text reads (`FROM t`, `JOIN t`, as `sqlReadTables` reads them, and `USING t`) and writes into
 * (`INSERT INTO`, `REPLACE INTO`, `UPSERT INTO`, `MERGE INTO`, `UPDATE`, `COPY … FROM`). A heuristic over the
 * text, not a parse: a name in a string literal or a comment counts too, which can only over-report.
 */
export function sqlTableAccess(text: string): SqlTableAccess {
  const src = typeof text === 'string' ? (text.length > SQL_MAX_TEXT ? text.slice(0, SQL_MAX_TEXT) : text) : '';
  const reads = new Set<string>();
  const writes = new Set<string>();
  for (const m of src.matchAll(SQL_READ_SOURCE)) reads.add(bareName(m[1]!));
  for (const re of [SQL_WRITE_TARGET, SQL_COPY_FROM]) {
    for (const m of src.matchAll(re)) {
      const name = bareName(m[1]!);
      if (name && !NOT_A_TABLE.has(name)) writes.add(name);
    }
  }
  // `COPY t FROM …` and `DELETE FROM t` are not reads of t's rows into the session; `INSERT … SELECT … FROM s` still reads s.
  for (const m of src.matchAll(/\b(?:copy\s+[\w$."\x60[\]]+(?:\s*\([^)]*\))?\s+from|delete\s+from)\s+([\w$."\x60[\]]+)/gi)) reads.delete(bareName(m[1]!));
  reads.delete('');
  return { reads: [...reads].sort(), writes: [...writes].sort() };
}

/**
 * The tables a command's database clients read and write (`psql -c`, `mysql -e`, `sqlite3 db 'SQL'`, here-documents
 * and pipes, as `classifyDatabaseCommand` reads their payloads), by name only. Redis and Mongo payloads have no
 * tables. Never throws.
 */
export function databaseCommandTables(n: NormalisedCommand): SqlTableAccess {
  const reads = new Set<string>();
  const writes = new Set<string>();
  n.segments.forEach((seg, i) => {
    try {
      const tool = clientToolOf(seg);
      if (!tool || tool.dialect !== 'sql') return;
      const a = argsOf(seg, tool);
      const operands = tool.sub ? a.operands.slice(tool.sub.length) : a.operands;
      for (const p of clientPayloads(n, i, tool, a, operands).payloads) {
        const t = sqlTableAccess(p);
        for (const r of t.reads) reads.add(r);
        for (const w of t.writes) writes.add(w);
      }
    } catch {
      /* an unreadable payload adds no table */
    }
  });
  return { reads: [...reads].sort(), writes: [...writes].sort() };
}

/** Migration tools and admin commands: risk by subcommand (the database rows). */
function classifyMigrationTool(n: NormalisedCommand, i: number, seg: NormalisedSegment): DbFinding | undefined {
  const p = seg.program;
  const ids: DbRiskId[] = [];
  const targets: DbTarget[] = [];
  let statements: SqlStatement[] = [];
  let unread = false;
  let tool = p;
  const finding = (): DbFinding | undefined =>
    ids.length || statements.length
      ? { segment: i, tool, dialect: 'migration', unread, statements, riskIds: uniqueIds(ids) as DbRiskId[], targets: targets.length ? targets : [{ tool, source: 'implicit', host: '', database: '', unresolved: true, implicit: true, ref: '' }], shellEscapes: [] }
      : undefined;

  if (p === 'prisma') {
    const a = splitFlags(seg.args, PRISMA_SPEC);
    const [s1 = '', s2 = ''] = a.operands;
    const sub = `${s1} ${s2}`;
    tool = `prisma ${sub}`.trim();
    const flag = (f: string) => a.flags.includes(f);
    const value = (f: string) => a.optionValues.find((ov) => ov.flag === f)?.value;
    for (const f of ['--url', '--from-url', '--to-url']) {
      const v = value(f);
      if (v !== undefined) targets.push(targetFrom('prisma', f, v, false));
    }
    if (sub === 'migrate reset') ids.push('db.reset');
    else if (sub === 'db push') ids.push(flag('--force-reset') ? 'db.reset' : 'db.schema-push');
    if (sub === 'db push' && flag('--force-reset')) ids.push('db.schema-push');
    if (sub === 'migrate deploy') ids.push('db.schema-push');
    if (sub === 'db execute') {
      if (flag('--stdin')) {
        for (const s of stdinSources(n, i)) {
          if (s.known) statements = statements.concat(classifySql(s.text).statements);
          else unread = true;
        }
      }
      if (value('--file') !== undefined) unread = true;
      if (unread) ids.push('db.run-file');
      ids.push(...(uniqueIds(statements.flatMap((s) => s.riskIds)) as DbRiskId[]));
    }
    const shadow = value('--shadow-database-url') ?? seg.origin.assignments.find((x) => x.name === 'SHADOW_DATABASE_URL')?.value;
    if ((sub === 'migrate diff' || sub === 'migrate dev') && shadow !== undefined) {
      const t = targetFrom('prisma', '--shadow-database-url', shadow, false);
      targets.push(t);
      const main = targets.filter((x) => x !== t);
      // The shadow database is reset by Prisma. It is a production target when it is marked so, cannot be resolved, or is the database the diff reads.
      if (t.unresolved || productionHint(`${t.host} ${t.database}`) || main.some((m) => m.host && m.host === t.host && m.database === t.database)) ids.push('db.shadow-target');
    }
    return finding();
  }
  if (p === 'drizzle-kit') {
    const sub = seg.operands[0] ?? '';
    tool = `drizzle-kit ${sub}`.trim();
    if (/^push(?::|$)/.test(sub) || sub === 'migrate') ids.push('db.schema-push');
    return finding();
  }
  if (p === 'dropdb') {
    const a = splitFlags(seg.args, PG_ADMIN_SPEC);
    for (const ov of a.optionValues) if (ov.flag === '--host') targets.push(targetFrom(p, '--host', ov.value, true));
    if (a.operands[0]) targets.push(targetFrom(p, 'operand', a.operands[0], false));
    ids.push('db.drop');
    return finding();
  }
  if (p === 'mysqladmin') {
    const a = splitFlags(seg.args, { value: 'hPu', optional: 'p', longValue: ['--host', '--port', '--user'], canonical: { '-h': '--host', '-P': '--port', '-u': '--user', '-f': '--force' } });
    if (a.operands.some((o) => o.toLowerCase() === 'drop')) {
      for (const ov of a.optionValues) if (ov.flag === '--host') targets.push(targetFrom(p, '--host', ov.value, true));
      ids.push('db.drop');
    }
    return finding();
  }
  if (p === 'heroku') {
    const sub = seg.operands[0] ?? '';
    if (sub === 'pg:reset') {
      tool = 'heroku pg:reset';
      ids.push('db.reset');
    }
    return finding();
  }
  if (p === 'supabase') {
    const [s1 = '', s2 = ''] = seg.operands;
    tool = `supabase ${s1} ${s2}`.trim();
    const remote = seg.flags.includes('--linked') || seg.flags.includes('--db-url') || seg.args.some((x) => x.startsWith('--db-url'));
    if (s1 === 'db' && s2 === 'reset' && remote) ids.push('db.reset');
    if (s1 === 'db' && s2 === 'push') ids.push('db.schema-push');
    return finding();
  }
  if (p === 'rails' || p === 'rake') {
    for (const task of seg.operands) {
      if (task === 'db:drop' || task === 'db:drop:all') ids.push('db.drop');
      if (['db:reset', 'db:migrate:reset', 'db:schema:load', 'db:purge', 'db:purge:all', 'db:setup'].includes(task)) ids.push('db.reset');
      if (task === 'db:truncate_all') ids.push('db.truncate');
    }
    return finding();
  }
  if (/^python[0-9.]*$/.test(p) && /(?:^|\/)manage\.py$/.test(seg.operands[0] ?? '')) {
    const cmd = seg.operands[1] ?? '';
    tool = `manage.py ${cmd}`;
    if (cmd === 'flush') ids.push('db.truncate');
    if (cmd === 'reset_db') ids.push('db.reset');
    return finding();
  }
  if (p === 'sequelize' || p === 'sequelize-cli') {
    if (seg.operands.includes('db:drop')) ids.push('db.drop');
    return finding();
  }
  if (p === 'typeorm' || p === 'typeorm-ts-node-commonjs' || p === 'typeorm-ts-node-esm') {
    if (seg.operands.includes('schema:drop')) ids.push('db.drop');
    return finding();
  }
  return undefined;
}

/**
 * Built-in production words for the shadow-database rule: the marker rule
 * (`prod`, `production` or `prd`, optionally followed by digits, as whole
 * tokens), so `prd01.db.example.com` is marked here as it is everywhere else
 * (2.2). `productionSignal` is the full rule for every other target.
 */
function productionHint(s: string): boolean {
  return s.split(/\s+/).some((v) => v !== '' && hasProductionMarker(v));
}

/** A target from a value as written. Credentials and ports are dropped; a variable is kept by name only. */
export function targetFrom(tool: string, source: string, value: string, isHost: boolean): DbTarget {
  if (isUnresolved(value)) {
    const ref = /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/.exec(value)?.[0] ?? (value.includes('`') || value.includes('$(') ? '$(…)' : '$');
    return { tool, source, host: '', database: '', unresolved: true, implicit: false, ref };
  }
  if (isHost) return { tool, source, host: hostOnly(value), database: '', unresolved: false, implicit: false, ref: '' };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    try {
      const u = new URL(value);
      const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      const database = decodeURIComponent(u.pathname.replace(/^\/+/, '').split('/')[0] ?? '');
      const qhost = u.searchParams.get('host') ?? '';
      return { tool, source, host: host || hostOnly(qhost), database, unresolved: false, implicit: false, ref: '' };
    } catch {
      return { tool, source, host: '', database: '', unresolved: true, implicit: false, ref: '' };
    }
  }
  // libpq key=value strings (`host=db.prod dbname=app`), `host:port/db` (mongosh), or a plain database name.
  const kv = /(?:^|\s)host\s*=\s*([^\s]+)/i.exec(value);
  if (kv) return { tool, source, host: hostOnly(kv[1]!), database: /(?:^|\s)dbname\s*=\s*([^\s]+)/i.exec(value)?.[1] ?? '', unresolved: false, implicit: false, ref: '' };
  const slash = /^([A-Za-z0-9.-]+(?::\d+)?)\/([^/?]*)/.exec(value);
  if (slash && slash[1]!.includes('.')) return { tool, source, host: hostOnly(slash[1]!), database: slash[2]!, unresolved: false, implicit: false, ref: '' };
  return { tool, source, host: '', database: value.includes('=') ? '' : value, unresolved: false, implicit: false, ref: '' };
}

function hostOnly(v: string): string {
  const s = v.replace(/^[^@]*@/, '');
  const bracket = /^\[([^\]]*)\](?::\d+)?$/.exec(s);
  if (bracket) return bracket[1]!.toLowerCase();
  return s.replace(/:\d+$/, '').toLowerCase();
}

function uniqueIds<T extends string>(xs: readonly T[]): T[] {
  return [...new Set(xs)].sort();
}
