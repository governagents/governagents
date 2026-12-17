/**
 * The differential parser's common ground: what both
 * `unbash` (through `parseCommand`) and `tree-sitter-bash` (CI only) say a
 * command is, reduced to the same shape so they can be compared.
 *
 * A projection is `{ ok, commands }`. `ok` is false when the parser reports
 * an error anywhere. `commands` lists every simple command in pre-order (a
 * command before the commands in its substitutions, in source order), each
 * as its `NAME=value` prefixes, then its words with quotes and escapes
 * removed (expansions kept as written), then its own redirects as
 * `<fd><op><target>` (`2>&1`, `>out.txt`, `<<EOF`, `<<<word`). Redirects on
 * an enclosing compound command are not a command's own, so neither side
 * lists them; their substitutions still count as commands.
 */
import { createRequire } from 'node:module';
import { join } from 'node:path';
import type { Node as TsNode, Parser as TsParser } from 'web-tree-sitter';
import { parseCommand } from '../../src/commands/parse';

export interface Projection {
  ok: boolean;
  commands: string[][];
}

export function projectUnbash(command: string): Projection {
  const r = parseCommand(command);
  if (!r.ok) return { ok: false, commands: [] };
  return {
    ok: true,
    commands: r.segments.map((s) => [
      ...s.assignments.map((a) => `${a.name}${a.index ? `[${a.index}]` : ''}${a.append ? '+=' : '='}${a.value}`),
      ...s.argv,
      ...s.redirects.filter((x) => !x.inherited).map((x) => `${x.fd}${x.op}${x.heredoc ? x.heredoc.delimiter : (x.target?.value ?? '')}`),
    ]),
  };
}

let treeSitter: Promise<TsParser> | undefined;

/** `tree-sitter-bash`'s wasm build on `web-tree-sitter`, loaded once. Dev dependencies only: never imported by `src/`. */
export function loadTreeSitter(): Promise<TsParser> {
  treeSitter ??= (async () => {
    const { Parser, Language } = await import('web-tree-sitter');
    await Parser.init();
    const require = createRequire(join(import.meta.dir, '..', '..', 'package.json'));
    const language = await Language.load(require.resolve('tree-sitter-bash/tree-sitter-bash.wasm'));
    const parser = new Parser();
    parser.setLanguage(language);
    return parser;
  })();
  return treeSitter;
}

export function projectTreeSitter(parser: TsParser, command: string): Projection {
  const tree = parser.parse(command);
  if (!tree) return { ok: false, commands: [] };
  try {
    if (tree.rootNode.hasError) return { ok: false, commands: [] };
    const commands: string[][] = [];
    walk(tree.rootNode, commands);
    return { ok: true, commands };
  } finally {
    tree.delete();
  }
}

/** The fields compared, so a test failure can show both sides side by side. */
export function sameProjection(a: Projection, b: Projection): boolean {
  return a.ok === b.ok && (!a.ok || JSON.stringify(a.commands) === JSON.stringify(b.commands));
}

// ---------------------------------------------------------------------------
// tree-sitter-bash
// ---------------------------------------------------------------------------

const REDIRECTS = new Set(['file_redirect', 'heredoc_redirect', 'herestring_redirect']);
/** Parents under which a `variable_assignment` is not a statement of its own (a C-style `for` header assigns inside arithmetic). */
const ASSIGNMENT_STATEMENT_PARENTS = new Set(['command', 'declaration_command', 'variable_assignments', 'c_style_for_statement']);
/** Word-like leaves of a `[ … ]` test expression. */
const TEST_LEAVES = new Set(['word', 'string', 'raw_string', 'concatenation', 'number', 'simple_expansion', 'expansion', 'command_substitution', 'process_substitution', 'ansi_c_string', 'translated_string', 'arithmetic_expansion', 'test_operator', 'regex', 'extglob_pattern']);

function children(node: TsNode): TsNode[] {
  const out: TsNode[] = [];
  for (let i = 0; i < node.childCount; i++) {
    const c = node.child(i);
    if (c) out.push(c);
  }
  return out;
}

/** Entries by the node id of the command they came from, so a trailing redirect can find its command. */
type Entries = Map<number, string[]>;

function walk(node: TsNode, out: string[][], entries: Entries = new Map()): void {
  switch (node.type) {
    case 'command': {
      const entry = commandEntry(node);
      out.push(entry);
      entries.set(node.id, entry);
      for (const c of children(node)) walk(c, out, entries);
      return;
    }
    case 'redirected_statement': {
      const body = node.childForFieldName('body');
      if (body) walk(body, out, entries);
      // tree-sitter-bash 0.25.1 hangs a trailing redirect on the whole pipeline or list (`a && b > f`, `a | b > f`);
      // bash applies it to the last command only, which is what unbash reports, so the projection follows bash.
      const last = body ? lastSimpleCommand(body) : undefined;
      const own = last ? entries.get(last.id) : undefined;
      for (const c of children(node)) {
        if (body && c.id === body.id) continue;
        if (REDIRECTS.has(c.type) && own) own.push(...redirectStrings(c));
        walk(c, out, entries);
      }
      return;
    }
    case 'declaration_command':
    case 'unset_command': {
      const entry: string[] = [];
      for (const c of children(node)) {
        if (!c.isNamed) {
          if (entry.length === 0) entry.push(c.text);
          continue;
        }
        entry.push(c.type === 'variable_assignment' ? assignmentString(c) : wordValue(c));
      }
      out.push(entry);
      entries.set(node.id, entry);
      for (const c of children(node)) walk(c, out, entries);
      return;
    }
    case 'test_command': {
      // `[ … ]` is the `[` builtin, a simple command (unbash, like bash); `[[ … ]]` is a keyword and lists no command.
      const first = node.child(0);
      if (first && first.text === '[') {
        const entry = ['['];
        flattenTest(node, entry);
        out.push(entry);
        entries.set(node.id, entry);
      }
      for (const c of children(node)) walk(c, out, entries);
      return;
    }
    case 'variable_assignments': {
      out.push(children(node).filter((c) => c.type === 'variable_assignment').map(assignmentString));
      for (const c of children(node)) walk(c, out, entries);
      return;
    }
    case 'variable_assignment': {
      if (!node.parent || !ASSIGNMENT_STATEMENT_PARENTS.has(node.parent.type)) out.push([assignmentString(node)]);
      for (const c of children(node)) walk(c, out, entries);
      return;
    }
    default:
      for (const c of children(node)) walk(c, out, entries);
  }
}

/** The simple command a trailing redirect belongs to: the last one of a pipeline or list, through nested ones. */
function lastSimpleCommand(node: TsNode): TsNode | undefined {
  if (node.type === 'command' || node.type === 'declaration_command' || node.type === 'unset_command' || node.type === 'test_command') return node;
  if (node.type === 'pipeline' || node.type === 'list') {
    const named = children(node).filter((c) => c.isNamed && c.type !== 'comment');
    const last = named[named.length - 1];
    return last ? lastSimpleCommand(last) : undefined;
  }
  if (node.type === 'redirected_statement') {
    const body = node.childForFieldName('body');
    return body ? lastSimpleCommand(body) : undefined;
  }
  return undefined;
}

function commandEntry(node: TsNode): string[] {
  const assigns: string[] = [];
  const argv: string[] = [];
  const redirects: string[] = [];
  for (const c of children(node)) {
    if (!c.isNamed) continue;
    if (c.type === 'variable_assignment') assigns.push(assignmentString(c));
    else if (REDIRECTS.has(c.type)) redirects.push(...redirectStrings(c));
    else if (c.type === 'command_name') argv.push(wordValue(c.firstNamedChild ?? c));
    else if (c.type !== 'comment') argv.push(wordValue(c));
  }
  return [...assigns, ...argv, ...redirects];
}

function assignmentString(node: TsNode): string {
  const name = node.childForFieldName('name');
  const value = node.childForFieldName('value');
  const op = children(node).find((c) => !c.isNamed && (c.text === '=' || c.text === '+='))?.text ?? '=';
  const nameText = name ? (name.type === 'subscript' ? subscriptText(name) : name.text) : '';
  if (!value) return `${nameText}${op}`;
  if (value.type === 'array') return `${nameText}${op}(${children(value).filter((c) => c.isNamed).map(wordValue).join(' ')})`;
  return `${nameText}${op}${wordValue(value)}`;
}

function subscriptText(node: TsNode): string {
  const name = node.childForFieldName('name')?.text ?? '';
  const index = node.childForFieldName('index');
  return `${name}[${index ? wordValue(index) : ''}]`;
}

/** A redirect, and for a here-document any redirects tree-sitter-bash nests inside it (`cat <<EOF > f`). */
function redirectStrings(node: TsNode): string[] {
  const out = [redirectString(node)];
  if (node.type === 'heredoc_redirect') for (const c of children(node)) if (REDIRECTS.has(c.type)) out.push(...redirectStrings(c));
  return out;
}

function flattenTest(node: TsNode, out: string[]): void {
  for (const c of children(node)) {
    if (c.id === node.child(0)?.id && c.text === '[') continue;
    if (!c.isNamed) out.push(c.text);
    else if (TEST_LEAVES.has(c.type)) out.push(c.type === 'test_operator' ? c.text : wordValue(c));
    else flattenTest(c, out);
  }
}

function redirectString(node: TsNode): string {
  const kids = children(node);
  const fd = kids.find((c) => c.type === 'file_descriptor')?.text ?? '';
  if (node.type === 'heredoc_redirect') {
    const op = kids.find((c) => !c.isNamed && (c.text === '<<' || c.text === '<<-'))?.text ?? '<<';
    const start = kids.find((c) => c.type === 'heredoc_start');
    return `${fd}${op}${start ? dequoteDelimiter(start.text) : ''}`;
  }
  const op = kids.find((c) => !c.isNamed)?.text ?? '';
  const target = kids.filter((c) => c.isNamed && c.type !== 'file_descriptor');
  return `${fd}${op}${target.map(wordValue).join('')}`;
}

function dequoteDelimiter(text: string): string {
  return text.replace(/\\(.)/g, '$1').replace(/['"]/g, '');
}

/** A word's value as the shell would pass it before expansion: quotes and escapes removed, expansions kept as written. */
export function wordValue(node: TsNode): string {
  switch (node.type) {
    case 'word':
      return unescapeUnquoted(node.text);
    case 'raw_string':
      return node.text.slice(1, -1);
    case 'string':
      return doubleQuotedValue(node, 1);
    case 'translated_string':
      return doubleQuotedValue(node.namedChild(0) ?? node, 1);
    case 'ansi_c_string':
      return decodeAnsiC(node.text.slice(2, -1));
    case 'concatenation': {
      let out = '';
      let at = node.startIndex;
      for (const c of children(node)) {
        if (c.startIndex > at) out += unescapeUnquoted(node.text.slice(at - node.startIndex, c.startIndex - node.startIndex));
        out += c.isNamed ? wordValue(c) : unescapeUnquoted(c.text);
        at = c.endIndex;
      }
      if (node.endIndex > at) out += unescapeUnquoted(node.text.slice(at - node.startIndex));
      return out;
    }
    default:
      return node.text;
  }
}

function doubleQuotedValue(node: TsNode, quote: number): string {
  const inner = { start: node.startIndex + quote, end: node.endIndex - quote };
  const text = node.text;
  let out = '';
  let at = inner.start;
  for (const c of children(node)) {
    if (!c.isNamed) continue;
    if (c.startIndex > at) out += unescapeDoubleQuoted(text.slice(at - node.startIndex, c.startIndex - node.startIndex));
    out += c.type === 'string_content' ? unescapeDoubleQuoted(c.text) : c.text;
    at = c.endIndex;
  }
  if (inner.end > at) out += unescapeDoubleQuoted(text.slice(at - node.startIndex, inner.end - node.startIndex));
  return out;
}

function unescapeUnquoted(s: string): string {
  return s.replace(/\\\n/g, '').replace(/\\(.)/gs, '$1');
}

function unescapeDoubleQuoted(s: string): string {
  return s.replace(/\\\n/g, '').replace(/\\([$`"\\])/g, '$1');
}

const ANSI_C: Record<string, string> = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };

function decodeAnsiC(s: string): string {
  return s.replace(/\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|.)/gs, (m, e: string) => {
    if (e[0] === 'x' && e.length > 1) return String.fromCharCode(parseInt(e.slice(1), 16));
    if ((e[0] === 'u' || e[0] === 'U') && e.length > 1) return String.fromCodePoint(parseInt(e.slice(1), 16));
    if (/^[0-7]+$/.test(e)) return String.fromCharCode(parseInt(e, 8));
    if (e[0] === 'c' && e.length === 2) return String.fromCharCode(e.charCodeAt(1) & 0x1f);
    return ANSI_C[e] ?? m;
  });
}
