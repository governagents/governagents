/**
 * The shell-command parser.
 *
 * `parseCommand` turns what a coding agent asked a shell to run into flat
 * command segments: one per simple command, wherever it sits (a list, a
 * pipeline, a subshell, a brace group, a loop or `if` body, a function body,
 * or a command or process substitution inside another command's words or
 * redirects). The normaliser and the classifier read
 * only these segments.
 *
 * The parser is `unbash` (ISC, synchronous, no dependencies), pinned exactly.
 * `tree-sitter-bash` parses the same corpus in CI only, as a differential
 * check (`test/parser-differential.test.ts`); it is never loaded here.
 *
 * A parse failure is never an allow. `unbash` recovers from malformed input
 * and returns a partial tree with errors, on the root script or on any nested
 * substitution; every error anywhere, an unterminated here-document, input
 * past the size limits, and anything the parser throws all return
 * `{ ok: false }`, which maps to `shell.opaque` (gated, never allowed).
 *
 * This module imports only `unbash`: no Cedar, so the hook can embed it.
 */
import { parse as parseBash } from 'unbash';
import type {
  ArithmeticExpression,
  Assignment,
  Command,
  CommandNode,
  CompoundList,
  ParsedScript,
  PipelineNode,
  Redirection,
  Statement,
  TestExpression,
  Word,
  WordPart,
} from 'unbash';

/** The pinned parser version; a test checks it against the installed package, and `CLASSIFIER_VERSION` carries it. */
export const UNBASH_VERSION = '5.0.0';

/** Longer input is not parsed: `{ ok: false }`, so the call gates as `shell.opaque`. */
export const MAX_COMMAND_LENGTH = 262_144;
/** More simple commands than this in one call: `{ ok: false }`. */
export const MAX_SEGMENTS = 4_096;
/** Deeper nesting of subshells, groups, bodies and substitutions than this: `{ ok: false }`. */
export const MAX_NESTING = 64;

/** The control operator that follows a segment: list (`;`, `&`, `&&`, `||`) or pipe (`|`, `|&`). `""` when nothing follows. */
export type ControlOperator = ';' | '&' | '&&' | '||' | '|' | '|&';

/** The innermost construct a segment sits in. */
export type SegmentContext =
  | 'top'
  | 'subshell'
  | 'group'
  | 'if'
  | 'loop'
  | 'case'
  | 'function'
  | 'coproc'
  | 'command-substitution'
  | 'process-substitution';

/** What a word expands before the program sees it. */
export type WordExpansion = 'parameter' | 'command' | 'arithmetic' | 'process' | 'brace' | 'tilde';

export interface ParsedWord {
  /** As written, quotes and escapes included. */
  raw: string;
  /** Quotes and escapes removed; expansions (`$HOME`, `$(id)`, `{a,b}`) kept as written, because the parser does not run them. */
  value: string;
  /** The expansion kinds in the word, unique, in first-seen order. A non-empty list means `value` is not what the program receives. */
  expansions: WordExpansion[];
  /** Some part of the word is quoted or backslash-escaped. */
  quoted: boolean;
  /** An unquoted `*`, `?`, `[` or extended glob: pathname expansion may replace the word. */
  glob: boolean;
}

export interface SegmentAssignment {
  /** The variable name (`FOO` in `FOO=1 cmd`). */
  name: string;
  /** The array index as `ParsedWord.value` spells it (`1` in `a[1]=x`); `""` for none. */
  index: string;
  /** `+=` rather than `=`. */
  append: boolean;
  /** The value as `ParsedWord.value` spells it; an array value as `(a b)`. */
  value: string;
  raw: string;
}

export interface HereDocument {
  /** The delimiter, quotes removed. */
  delimiter: string;
  /** A quoted delimiter: the body is not expanded. */
  quoted: boolean;
  /** `<<-`: leading tabs are stripped. */
  stripTabs: boolean;
  body: string;
}

export interface SegmentRedirect {
  /** `>`, `>>`, `<`, `<>`, `<&`, `>&`, `>|`, `&>`, `&>>`, `<<`, `<<-` or `<<<`. */
  op: string;
  /** The descriptor written before the operator (`2` in `2>&1`, `{fd}` for a variable); `""` for the default. */
  fd: string;
  /** The file, descriptor or here-string word; absent for a here-document. */
  target?: ParsedWord;
  /** Present for `<<` and `<<-`. */
  heredoc?: HereDocument;
  /** The redirect is written on an enclosing compound command (`{ a; b; } > f`) and applies to this segment too. */
  inherited: boolean;
}

export interface CommandSegment {
  /** The segment's position in `segments`, in source order of the commands' starts (a command before its substitutions). */
  index: number;
  /** The command's source text. */
  text: string;
  /** Half-open offsets in the original string; absent for argv input. */
  start?: number;
  end?: number;
  /** Program and arguments, as `words[i].value`. Empty for an assignment-only command (`FOO=1`). */
  argv: string[];
  words: ParsedWord[];
  /** `VAR=x` prefixes, in order. The normaliser keeps only the names. */
  assignments: SegmentAssignment[];
  /** Redirects and here-documents, in source order, then any inherited from an enclosing compound command. */
  redirects: SegmentRedirect[];
  /** The control operator that follows this command when it runs (`a; b` gives `a` `;`). A compound command passes its own operator to the commands it ends. */
  operator: ControlOperator | '';
  /** The command runs in the background (`&`, on it or on an enclosing compound). */
  background: boolean;
  /** Under `!`. */
  negated: boolean;
  context: SegmentContext;
  /** Levels of subshells, groups, bodies and substitutions around the command; 0 at the top level. */
  nesting: number;
  /** The segment whose word or redirect holds the substitution this command is in; -1 otherwise. */
  parent: number;
  /** The innermost pipeline of two or more stages the command is in (an index into `pipelines`); -1 for none. */
  pipeline: number;
  /** The command's stage in that pipeline; -1 for none. */
  stage: number;
}

export interface PipelineInfo {
  /** The segments of each stage, in order. A compound stage (`a | (b; c)`, `a | while …`) lists every segment inside it. */
  stages: number[][];
  operators: ('|' | '|&')[];
}

export type CommandParseResult =
  | { ok: true; input: 'string' | 'argv'; segments: CommandSegment[]; pipelines: PipelineInfo[] }
  | { ok: false; error: string; errors: string[] };

/**
 * Parse a shell command (`Bash`'s `command`) or an argv array (Codex's
 * `["bash", "-lc", "…"]`, which no shell interprets: one segment, the words
 * exactly as given). Never throws.
 */
export function parseCommand(input: string | readonly string[]): CommandParseResult {
  if (Array.isArray(input)) return parseArgv(input);
  if (typeof input !== 'string') return failed(['input must be a string or an array of strings']);
  if (input.length > MAX_COMMAND_LENGTH) return failed([`command is longer than ${MAX_COMMAND_LENGTH} characters`]);
  if (input.includes('\0')) return failed(['command contains a NUL character']);
  let script: ParsedScript;
  try {
    script = parseBash(input);
  } catch (err) {
    return failed([`parser error: ${err instanceof Error ? err.message : String(err)}`]);
  }
  const w = new Walker();
  try {
    w.script(script, { source: input, nesting: 0, context: 'top', parent: -1, inherited: [], pipeline: -1, stage: -1, background: false, negated: false }, '');
  } catch (err) {
    /* A limit throws `LimitExceeded`; anything else is a parser shape we do not know, which must not allow either. */
    return failed([...w.errors, err instanceof LimitExceeded ? err.message : `parser error: ${err instanceof Error ? err.message : String(err)}`]);
  }
  if (w.errors.length) return failed(w.errors);
  w.finish();
  return { ok: true, input: 'string', segments: w.segments, pipelines: w.pipelines };
}

function failed(errors: string[]): CommandParseResult {
  return { ok: false, error: errors[0]!, errors };
}

function parseArgv(argv: readonly unknown[]): CommandParseResult {
  if (argv.length === 0) return failed(['argv is empty']);
  let length = 0;
  for (const a of argv) {
    if (typeof a !== 'string') return failed(['input must be a string or an array of strings']);
    if (a.includes('\0')) return failed(['argv contains a NUL character']);
    length += a.length + 1;
  }
  if (length > MAX_COMMAND_LENGTH) return failed([`argv is longer than ${MAX_COMMAND_LENGTH} characters`]);
  const values = argv as readonly string[];
  const segment: CommandSegment = {
    index: 0,
    text: values.map(quoteArg).join(' '),
    argv: [...values],
    words: values.map((v) => ({ raw: v, value: v, expansions: [], quoted: false, glob: false })),
    assignments: [],
    redirects: [],
    operator: '',
    background: false,
    negated: false,
    context: 'top',
    nesting: 0,
    parent: -1,
    pipeline: -1,
    stage: -1,
  };
  return { ok: true, input: 'argv', segments: [segment], pipelines: [] };
}

/** Shell-quote one argument for display (`text` of an argv segment). */
export function quoteArg(s: string): string {
  if (s !== '' && /^[A-Za-z0-9_@%+=:,./-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

// ---------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------

class LimitExceeded extends Error {}

interface Frame {
  /** The source the nodes' positions index (a backtick body with escapes has its own decoded source). */
  source: string;
  nesting: number;
  context: SegmentContext;
  parent: number;
  /** Redirect groups of enclosing compound commands, filled after their bodies are walked (`Walker.finish`). */
  inherited: SegmentRedirect[][];
  pipeline: number;
  stage: number;
  background: boolean;
  negated: boolean;
}

interface WordScan {
  expansions: WordExpansion[];
  quoted: boolean;
  glob: boolean;
}

class Walker {
  segments: CommandSegment[] = [];
  pipelines: PipelineInfo[] = [];
  errors: string[] = [];
  private pending: Array<{ segment: CommandSegment; groups: SegmentRedirect[][] }> = [];

  /** Append each segment's inherited redirects, now that every enclosing compound's redirects are known. */
  finish(): void {
    for (const { segment, groups } of this.pending) for (const g of groups) segment.redirects.push(...g);
    this.pending = [];
  }

  script(script: ParsedScript, frame: Frame, trailing: ControlOperator | ''): void {
    const source = typeof script.source === 'string' ? script.source : frame.source;
    for (const e of script.errors ?? []) this.errors.push(frame.nesting === 0 ? `${e.message} at ${e.pos}` : `${e.message} (in a substitution) at ${e.pos}`);
    this.list(script.commands, { ...frame, source }, trailing);
  }

  private enter(frame: Frame, context: SegmentContext, extra: Partial<Frame> = {}): Frame {
    const nesting = frame.nesting + 1;
    if (nesting > MAX_NESTING) throw new LimitExceeded(`command is nested more than ${MAX_NESTING} levels deep`);
    return { ...frame, ...extra, nesting, context };
  }

  private list(statements: readonly Statement[], frame: Frame, trailing: ControlOperator | ''): void {
    statements.forEach((st, i) => {
      const last = i === statements.length - 1;
      const op: ControlOperator | '' = st.background ? '&' : last ? trailing : ';';
      const f = st.background ? { ...frame, background: true } : frame;
      if (st.command.type === 'AndOr') {
        const { commands, operators } = st.command;
        commands.forEach((c, j) => this.pipelineNode(c, f, j < commands.length - 1 ? (operators[j] ?? '') : op));
      } else {
        this.pipelineNode(st.command, f, op);
      }
    });
  }

  private pipelineNode(node: PipelineNode, frame: Frame, trailing: ControlOperator | ''): void {
    switch (node.type) {
      case 'Pipeline': {
        if (node.commands.length < 2) {
          for (const c of node.commands) this.commandNode(c, frame, trailing);
          return;
        }
        const id = this.pipelines.length;
        const info: PipelineInfo = { stages: [], operators: [...node.operators] };
        this.pipelines.push(info);
        node.commands.forEach((c, i) => {
          const from = this.segments.length;
          this.commandNode(c, { ...frame, pipeline: id, stage: i }, i < node.commands.length - 1 ? (node.operators[i] ?? '|') : trailing);
          info.stages.push(range(from, this.segments.length));
        });
        return;
      }
      case 'Time':
        if (node.command) this.pipelineNode(node.command, frame, trailing);
        return;
      case 'Negation':
        if (node.command) this.pipelineNode(node.command, { ...frame, negated: true }, trailing);
        return;
      default:
        this.commandNode(node, frame, trailing);
    }
  }

  private commandNode(node: CommandNode | CompoundList, frame: Frame, trailing: ControlOperator | ''): void {
    switch (node.type) {
      case 'Command':
        this.command(node, frame, trailing);
        return;
      case 'Redirected': {
        // The redirects apply to every command inside. They are written after the body, so they are walked after it (keeping
        // segments in source order); their substitutions run in the enclosing frame and have no segment to belong to.
        const group: SegmentRedirect[] = [];
        this.commandNode(node.command, { ...frame, inherited: [...frame.inherited, group] }, trailing);
        for (const r of node.redirects) group.push({ ...this.redirect(r, { ...frame, parent: -1 }), inherited: true });
        return;
      }
      case 'CompoundList':
        this.list(node.commands, frame, trailing);
        return;
      case 'Subshell':
        this.list(node.body.commands, this.enter(frame, 'subshell'), trailing);
        return;
      case 'BraceGroup':
        this.list(node.body.commands, this.enter(frame, 'group'), trailing);
        return;
      case 'If': {
        const inner = this.enter(frame, 'if');
        this.list(node.clause.commands, inner, '');
        this.list(node.then.commands, inner, trailing);
        if (node.else) {
          if (node.else.type === 'If') this.commandNode(node.else, frame, trailing);
          else this.list(node.else.commands, inner, trailing);
        }
        return;
      }
      case 'While': {
        const inner = this.enter(frame, 'loop');
        this.list(node.clause.commands, inner, '');
        this.loopBody(node.body, node.pos, inner, trailing);
        return;
      }
      case 'For':
      case 'Select': {
        for (const w of node.wordlist ?? []) this.word(w, { ...frame, parent: -1 });
        this.loopBody(node.body, node.pos, this.enter(frame, 'loop'), trailing);
        return;
      }
      case 'ArithmeticFor': {
        for (const e of [node.initialize, node.test, node.update]) if (e) this.arithmetic(e, { ...frame, parent: -1 });
        this.loopBody(node.body, node.pos, this.enter(frame, 'loop'), trailing);
        return;
      }
      case 'Case': {
        this.word(node.word, { ...frame, parent: -1 });
        const inner = this.enter(frame, 'case');
        for (const item of node.items) {
          for (const p of item.pattern) this.word(p, { ...frame, parent: -1 });
          this.list(item.body.commands, inner, trailing);
        }
        return;
      }
      case 'Function':
        // A definition runs nothing now; its body is still segmented, so a later call of the name is not a blind spot.
        this.body(node.body, this.enter(frame, 'function'), '');
        return;
      case 'Coproc':
        this.body(node.body, this.enter(frame, 'coproc', { background: true }), trailing);
        return;
      case 'TestCommand':
        this.test(node.expression, { ...frame, parent: -1 });
        return;
      case 'ArithmeticCommand':
        if (node.expression) this.arithmetic(node.expression, { ...frame, parent: -1 });
        return;
      default: {
        const unknown: { type?: unknown } = node;
        throw new Error(`unknown command node ${String(unknown.type)}`);
      }
    }
  }

  /** Bash refuses a loop whose body has no command (`do; done`); unbash 5.0.0 misses one form (`for in; do; done`), so check every loop here. */
  private loopBody(body: CompoundList, pos: number, inner: Frame, trailing: ControlOperator | ''): void {
    if (body.commands.length === 0) this.errors.push(`loop body has no command at ${pos}`);
    this.list(body.commands, inner, trailing);
  }

  /** A function or coproc body: a brace group's commands take the entered context, not `group`. */
  private body(node: CommandNode | CompoundList, inner: Frame, trailing: ControlOperator | ''): void {
    if (node.type === 'BraceGroup') this.list(node.body.commands, inner, trailing);
    else this.commandNode(node, inner, trailing);
  }

  private command(cmd: Command, frame: Frame, trailing: ControlOperator | ''): void {
    if (this.segments.length >= MAX_SEGMENTS) throw new LimitExceeded(`command has more than ${MAX_SEGMENTS} simple commands`);
    const index = this.segments.length;
    const segment: CommandSegment = {
      index,
      text: frame.source.slice(cmd.pos, cmd.end),
      start: cmd.pos,
      end: cmd.end,
      argv: [],
      words: [],
      assignments: [],
      redirects: [],
      operator: trailing,
      background: frame.background,
      negated: frame.negated,
      context: frame.context,
      nesting: frame.nesting,
      parent: frame.parent,
      pipeline: frame.pipeline,
      stage: frame.stage,
    };
    this.segments.push(segment);
    // Substitutions in this command's words and redirects belong to it.
    const own: Frame = { ...frame, parent: index, inherited: [], pipeline: -1, stage: -1, negated: false };
    for (const item of cmd.prefix) {
      if (item.type === 'Assignment') segment.assignments.push(this.assignment(item, own));
      else segment.redirects.push(this.redirect(item, own));
    }
    if (cmd.name) {
      const w = this.word(cmd.name, own);
      segment.words.push(w);
    }
    for (const item of cmd.suffix) {
      if (item.type === 'Word') segment.words.push(this.word(item, own));
      else if (item.type === 'Assignment') segment.words.push(this.assignmentWord(item, own));
      else segment.redirects.push(this.redirect(item, own));
    }
    segment.argv = segment.words.map((w) => w.value);
    if (frame.inherited.length) this.pending.push({ segment, groups: frame.inherited });
  }

  private assignment(a: Assignment, frame: Frame): SegmentAssignment {
    return { name: a.name, index: a.index?.value ?? '', append: a.append === true, value: this.assignmentValue(a, frame).value, raw: a.text };
  }

  /** A declaration's argument (`export A=$(x)`, `local a=1`): one word, `name=value`. */
  private assignmentWord(a: Assignment, frame: Frame): ParsedWord {
    const { value, scan } = this.assignmentValue(a, frame);
    const index = a.index ? `[${a.index.value}]` : '';
    return { raw: a.text, value: `${a.name}${index}${a.append ? '+=' : '='}${value}`, ...scan };
  }

  private assignmentValue(a: Assignment, frame: Frame): { value: string; scan: WordScan } {
    if (a.index) this.word(a.index, frame);
    if (a.value.type === 'ArrayValue') {
      const words = a.value.elements.map((e) => this.word(e, frame));
      return { value: `(${words.map((w) => w.value).join(' ')})`, scan: mergeScans(words) };
    }
    const w = this.word(a.value, frame);
    return { value: w.value, scan: { expansions: w.expansions, quoted: w.quoted, glob: w.glob } };
  }

  private redirect(r: Redirection, frame: Frame): SegmentRedirect {
    const fd = !r.descriptor ? '' : r.descriptor.type === 'FileDescriptor' ? String(r.descriptor.value) : `{${r.descriptor.name}}`;
    if (r.type === 'HereDoc') {
      if (!r.closing) this.errors.push(`here-document ${r.delimiter ? `'${r.delimiter.value}' ` : ''}has no closing delimiter at ${r.pos}`);
      const quoted = r.delimiter?.quoted ?? false;
      // An unquoted body expands, so its substitutions run.
      if (!quoted) for (const p of r.body.parts ?? []) this.part(p, frame, false, newScan());
      return { op: r.operator, fd, heredoc: { delimiter: r.delimiter?.value ?? '', quoted, stripTabs: r.operator === '<<-', body: r.body.text }, inherited: false };
    }
    const out: SegmentRedirect = { op: r.operator, fd, inherited: false };
    if (r.target) out.target = this.word(r.target, frame);
    return out;
  }

  /** Scan a word, walking every nested script in it, and describe it. */
  word(w: Word, frame: Frame): ParsedWord {
    const scan = newScan();
    if (w.text.startsWith('~')) addExpansion(scan, 'tilde');
    const parts = w.parts;
    if (parts === undefined) scanLiteral(w.text, scan);
    else for (const p of parts) this.part(p, frame, false, scan);
    return { raw: w.text, value: w.value, ...scan };
  }

  private part(p: WordPart, frame: Frame, inDoubleQuotes: boolean, scan: WordScan): void {
    switch (p.type) {
      case 'Literal':
        if (inDoubleQuotes) {
          if (p.text.includes('\\')) scan.quoted = true;
        } else scanLiteral(p.text, scan);
        return;
      case 'SingleQuoted':
      case 'AnsiCQuoted':
        scan.quoted = true;
        return;
      case 'DoubleQuoted':
      case 'LocaleString':
        scan.quoted = true;
        for (const c of p.parts) this.part(c, frame, true, scan);
        return;
      case 'SimpleExpansion':
        addExpansion(scan, 'parameter');
        return;
      case 'ParameterExpansion': {
        addExpansion(scan, 'parameter');
        if (p.index) this.word(p.index, frame);
        const op = p.operation;
        if (op) {
          for (const w of [
            'operand' in op ? op.operand : undefined,
            'pattern' in op ? op.pattern : undefined,
            'replacement' in op ? op.replacement : undefined,
            'offset' in op ? op.offset : undefined,
            'length' in op ? op.length : undefined,
          ]) {
            if (w) this.word(w, frame);
          }
        }
        return;
      }
      case 'CommandExpansion':
        addExpansion(scan, 'command');
        if (p.script) this.script(p.script, this.enter(frame, 'command-substitution'), '');
        return;
      case 'ProcessSubstitution':
        addExpansion(scan, 'process');
        if (p.script) this.script(p.script, this.enter(frame, 'process-substitution'), '');
        return;
      case 'ArithmeticExpansion':
        addExpansion(scan, 'arithmetic');
        if (p.expression) this.arithmetic(p.expression, frame);
        return;
      case 'BraceExpansion':
        addExpansion(scan, 'brace');
        for (const c of p.parts ?? []) this.part(c, frame, inDoubleQuotes, scan);
        return;
      case 'ExtendedGlob':
        scan.glob = true;
        for (const c of p.parts ?? []) this.part(c, frame, inDoubleQuotes, scan);
        return;
      default: {
        const unknown: { type?: unknown } = p;
        throw new Error(`unknown word part ${String(unknown.type)}`);
      }
    }
  }

  private arithmetic(e: ArithmeticExpression, frame: Frame): void {
    switch (e.type) {
      case 'ArithmeticBinary':
        this.arithmetic(e.left, frame);
        this.arithmetic(e.right, frame);
        return;
      case 'ArithmeticUnary':
        this.arithmetic(e.operand, frame);
        return;
      case 'ArithmeticTernary':
        this.arithmetic(e.test, frame);
        this.arithmetic(e.consequent, frame);
        this.arithmetic(e.alternate, frame);
        return;
      case 'ArithmeticGroup':
        this.arithmetic(e.expression, frame);
        return;
      case 'ArithmeticWord':
        for (const p of e.parts ?? []) this.part(p, frame, false, newScan());
        return;
      case 'ArithmeticCommandExpansion':
        if (e.script) this.script(e.script, this.enter(frame, 'command-substitution'), '');
        return;
      default: {
        const unknown: { type?: unknown } = e;
        throw new Error(`unknown arithmetic node ${String(unknown.type)}`);
      }
    }
  }

  private test(e: TestExpression, frame: Frame): void {
    switch (e.type) {
      case 'TestUnary':
        this.word(e.operand, frame);
        return;
      case 'TestBinary':
        this.word(e.left, frame);
        this.word(e.right, frame);
        return;
      case 'TestLogical':
        this.test(e.left, frame);
        this.test(e.right, frame);
        return;
      case 'TestNot':
        this.test(e.operand, frame);
        return;
      case 'TestGroup':
        this.test(e.expression, frame);
        return;
      default: {
        const unknown: { type?: unknown } = e;
        throw new Error(`unknown test node ${String(unknown.type)}`);
      }
    }
  }
}

function newScan(): WordScan {
  return { expansions: [], quoted: false, glob: false };
}

function addExpansion(scan: WordScan, kind: WordExpansion): void {
  if (!scan.expansions.includes(kind)) scan.expansions.push(kind);
}

function mergeScans(words: readonly ParsedWord[]): WordScan {
  const scan = newScan();
  for (const w of words) {
    for (const k of w.expansions) addExpansion(scan, k);
    scan.quoted ||= w.quoted;
    scan.glob ||= w.glob;
  }
  return scan;
}

/** Unquoted literal text: a backslash escapes the next character; an unescaped `*`, `?` or `[` globs. */
function scanLiteral(text: string, scan: WordScan): void {
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') {
      scan.quoted = true;
      i++;
    } else if (c === '*' || c === '?' || c === '[') {
      scan.glob = true;
    }
  }
}

function range(from: number, to: number): number[] {
  const out: number[] = [];
  for (let i = from; i < to; i++) out.push(i);
  return out;
}
