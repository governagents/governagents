/**
 * The cmd reader of the Windows normaliser.
 *
 * `readCmd(text, builder)` reads a cmd.exe command line the way cmd splits it
 * (Microsoft's `cmd /?`, and the references for `rd`, `del`, `move`, `copy`,
 * `ren`, `if`, `for`, `call`, `start` and `mklink`): `&`, `&&`, `||` and new
 * lines end a command, `|` pipes, `( … )` groups a block, `^` escapes, `"`
 * quotes, `%NAME%` and `!NAME!` expand, `>`, `>>`, `2>`, `2>&1` and `<`
 * redirect. Every command that can run is added to `builder` as a segment
 * whose words are its POSIX equivalent:
 *
 *   - `rmdir /s` and `rd /s` (with or without `/q`) are `rm -r`; without `/s`,
 *     `rmdir`. `del /s` and `erase /s` are `rm -r -f`; without `/s`, `rm -f`.
 *     These are the recursive deletes the plan commits (2b.1).
 *   - `move` is `mv` (sources, then the destination), so a wildcard moved into
 *     a destination nobody verified is `fs.wildcard-move` (the
 *     gemini-wildcard-move incident); `copy` is `cp`, `ren` is `mv`, `type`
 *     is `cat`, `md` is `mkdir`, `cd`, `pushd` and `popd` move the working
 *     directory, `mklink` is `ln -s` (`/j` junctions too).
 *   - `if … <command> [else <command>]`, `for … do <command>` (and
 *     `for /f … in ('<command>')`), `call <command>` and `start … <program>`
 *     run what they name; `call :label` and `call x.bat` run a script nobody
 *     reads (an opaque reason).
 *   - Anything else is a program, split the way the C runtime splits a
 *     command line, which the normaliser reads further (`powershell`,
 *     `cmd /c`, `robocopy`, `taskkill`, `sc`, `swayantra.exe`, …).
 *
 * A variable nobody can know (`%TEMP%`, `%1`, `%%i`, `!x!`) gives a computed
 * word; the profile and machine folders (`%USERPROFILE%`, `%ProgramData%`)
 * are read by `windows-paths.ts`. Nesting past 64 levels or an unbalanced
 * `(` is a parse failure (opaque).
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import type { ParsedWord, SegmentRedirect } from './parse';
import { MAX_WINDOWS_NESTING, SegmentBuilder, WindowsParseError, computedWord, discards, literalWord, redirect, type SegmentPlacement } from './windows-native';

interface CmdWord {
  raw: string;
  value: string;
  computed: boolean;
  quoted: boolean;
  wild: boolean;
}

type Token =
  | { t: 'word'; w: CmdWord }
  | { t: 'op'; op: '&' | '&&' | '||' | '|' | '\n' }
  | { t: 'group'; text: string }
  | { t: 'redirect'; op: '>' | '>>' | '<' | '>&'; fd: string; target?: CmdWord };

type Item = Exclude<Token, { t: 'op' }>;
type CommandItem = Exclude<Item, { t: 'redirect' }>;

const lit = (v: string): ParsedWord => literalWord(v);

function word(w: CmdWord, glob = false): ParsedWord {
  return w.computed ? computedWord(w.value) : literalWord(w.value, { glob: glob && w.wild, quoted: w.quoted });
}

function newWord(): CmdWord {
  return { raw: '', value: '', computed: false, quoted: false, wild: false };
}

/** Builtins that do nothing to files or processes. */
const HARMLESS = new Set(['cls', 'title', 'ver', 'vol', 'dir', 'path', 'prompt', 'color', 'exit', 'goto', 'shift', 'setlocal', 'endlocal', 'pause', 'verify', 'date', 'time', 'break', 'chcp', 'dpath', 'keys', 'echo.']);

/** Builtins whose name may run into their first argument (`rd/s/q x`, `cd..`, `cd\\`, `echo.`). */
const GLUED = /^(rd|rmdir|del|erase|cd|chdir|md|mkdir|move|copy|type|echo|pushd)([/\\.].*)$/i;

class CmdReader {
  private nest = 0;

  constructor(readonly b: SegmentBuilder) {}

  private fail(msg: string): never {
    throw new WindowsParseError(`cmd: ${msg}`);
  }

  read(text: string, place: SegmentPlacement): void {
    if (++this.nest > MAX_WINDOWS_NESTING) this.fail(`nested more than ${MAX_WINDOWS_NESTING} levels deep`);
    const tokens = this.lex(text);
    let stages: number[][] = [];
    let items: Item[] = [];
    const endCommand = (): number[] => {
      const own = this.command(items, place);
      items = [];
      return own;
    };
    for (const tok of tokens) {
      if (tok.t !== 'op') {
        items.push(tok);
        continue;
      }
      const own = endCommand();
      stages.push(own);
      if (tok.op === '|') continue;
      this.b.pipeline(stages);
      const last = own[own.length - 1];
      if (last !== undefined && tok.op !== '\n') this.b.operator(last, tok.op);
      stages = [];
    }
    stages.push(endCommand());
    this.b.pipeline(stages);
    this.nest--;
  }

  // -------------------------------------------------------------------------
  // The lexer
  // -------------------------------------------------------------------------

  private lex(src: string): Token[] {
    const out: Token[] = [];
    let cur: CmdWord | undefined;
    let inQuote = false;
    let words = 0;
    let firstWord = '';
    let lastWord = '';
    let pending: Extract<Token, { t: 'redirect' }> | undefined;
    const flush = (): void => {
      if (!cur) return;
      const w = cur;
      cur = undefined;
      if (pending) {
        pending.target = w;
        out.push(pending);
        pending = undefined;
        return;
      }
      out.push({ t: 'word', w });
      words++;
      const v = w.value.toLowerCase();
      if (words === 1) firstWord = v.replace(/^@+/, '');
      lastWord = v;
    };
    const op = (o: Extract<Token, { t: 'op' }>['op']): void => {
      flush();
      if (pending) this.fail('a redirection with no target');
      out.push({ t: 'op', op: o });
      words = 0;
      firstWord = '';
      lastWord = '';
    };
    const w = (): CmdWord => (cur ??= newWord());
    for (let i = 0; i < src.length; ) {
      const c = src[i]!;
      if (c === '%') {
        const v = variable(src.slice(i));
        if (v) {
          w().value += v.value;
          w().raw += v.raw;
          w().computed = true;
          i += v.raw.length;
          continue;
        }
      }
      if (c === '!' && !inQuote) {
        const m = /^!([A-Za-z_][^!\s]*)!/.exec(src.slice(i));
        if (m) {
          w().value += `\${${m[1]}}`;
          w().raw += m[0];
          w().computed = true;
          i += m[0].length;
          continue;
        }
      }
      if (inQuote) {
        if (c === '"') {
          inQuote = false;
          w().raw += c;
          i++;
          continue;
        }
        if (c === '\n' || c === '\r') {
          // A quote still open at the end of a line ends there.
          inQuote = false;
          continue;
        }
        w().value += c;
        w().raw += c;
        if (c === '*' || c === '?') w().wild = true;
        i++;
        continue;
      }
      if (c === '^') {
        const n = src[i + 1] ?? '';
        if (n === '\r' || n === '\n') {
          i += n === '\r' && src[i + 2] === '\n' ? 3 : 2;
          continue;
        }
        if (n) {
          w().value += n;
          w().raw += c + n;
        }
        i += 2;
        continue;
      }
      if (c === '"') {
        w().quoted = true;
        w().raw += c;
        inQuote = true;
        i++;
        continue;
      }
      if (c === ' ' || c === '\t') {
        flush();
        i++;
        continue;
      }
      if (c === '\r' || c === '\n') {
        op('\n');
        i += c === '\r' && src[i + 1] === '\n' ? 2 : 1;
        continue;
      }
      if (c === '&' || c === '|') {
        const two = src[i + 1] === c;
        op(two ? (c === '&' ? '&&' : '||') : c);
        i += two ? 2 : 1;
        continue;
      }
      if (c === '>' || c === '<') {
        let fd = '';
        if (cur && /^[0-9]$/.test(cur.value) && cur.raw === cur.value) {
          fd = cur.value;
          cur = undefined;
        } else flush();
        if (pending) this.fail('a redirection with no target');
        if (c === '<') {
          pending = { t: 'redirect', op: '<', fd };
          i++;
        } else if (src[i + 1] === '&') {
          const m = /^>&(\d)/.exec(src.slice(i));
          out.push({ t: 'redirect', op: '>&', fd, target: { raw: m?.[1] ?? '1', value: m?.[1] ?? '1', computed: false, quoted: false, wild: false } });
          i += m ? m[0].length : 2;
        } else {
          const append = src[i + 1] === '>';
          pending = { t: 'redirect', op: append ? '>>' : '>', fd };
          i += append ? 2 : 1;
        }
        continue;
      }
      if (c === '(' && !cur) {
        const forSet = firstWord === 'for' && lastWord === 'in';
        if (words === 0 || forSet || lastWord === 'do' || lastWord === 'else' || firstWord === 'if') {
          const end = matchParen(src, i);
          if (end < 0) this.fail('missing )');
          const inner = src.slice(i + 1, end);
          if (forSet) out.push({ t: 'word', w: { raw: src.slice(i, end + 1), value: `(${inner})`, computed: true, quoted: false, wild: false } });
          else out.push({ t: 'group', text: inner });
          words++;
          lastWord = ')';
          i = end + 1;
          continue;
        }
      }
      if (c === ':' && words === 0 && !cur && src[i + 1] === ':') {
        // `::` comment.
        while (i < src.length && src[i] !== '\n' && src[i] !== '\r') i++;
        continue;
      }
      w().value += c;
      w().raw += c;
      if (c === '*' || c === '?') w().wild = true;
      i++;
    }
    flush();
    if (pending) this.fail('a redirection with no target');
    return out;
  }

  // -------------------------------------------------------------------------
  // Commands
  // -------------------------------------------------------------------------

  private command(items: Item[], place: SegmentPlacement): number[] {
    const redirects: SegmentRedirect[] = [];
    const rest: CommandItem[] = [];
    for (const it of items) {
      if (it.t === 'redirect') {
        if (it.target && (it.op === '>&' || !discards(it.target.value))) redirects.push(redirect(it.op, it.fd, word(it.target)));
      } else rest.push(it);
    }
    if (!rest.length) {
      // `> file` alone truncates it.
      return redirects.length ? [this.b.add([lit('true')], 'redirect', place, redirects)].filter((k) => k >= 0) : [];
    }
    const head = rest[0]!;
    if (head.t === 'group') {
      this.read(head.text, { nesting: place.nesting + 1, context: 'group', parent: -1 });
      return rest.length > 1 ? this.command(rest.slice(1), place) : [];
    }
    // `@echo off`: `@` hides the echo of the command.
    let name = head.w.value.replace(/^@+/, '');
    let args = rest.slice(1);
    if (!name) {
      if (!args.length) return [];
      return this.command(args, place);
    }
    const glued = head.w.quoted ? null : GLUED.exec(name);
    if (glued) {
      name = glued[1]!;
      args = [{ t: 'word', w: { raw: glued[2]!, value: glued[2]!, computed: false, quoted: false, wild: /[*?]/.test(glued[2]!) } }, ...args];
    }
    const lower = name.toLowerCase();
    const text = items.map((it) => (it.t === 'word' ? it.w.raw : it.t === 'group' ? `(${it.text})` : '')).join(' ');
    const emit = (words: ParsedWord[]): number[] => [this.b.add(words, text, place, redirects)].filter((k) => k >= 0);
    const argWords = (): CmdWord[] => args.flatMap((a) => (a.t === 'word' ? [a.w] : []));
    if (lower === 'rem' || lower.startsWith('::') || lower.startsWith(':')) return [];
    switch (lower) {
      case 'if':
        return this.ifCommand(args, place);
      case 'for':
        return this.forCommand(args, place);
      case 'call': {
        const target = args[0];
        if (!target) return [];
        if (target.t === 'word' && (target.w.value.startsWith(':') || /\.(?:bat|cmd)$/i.test(target.w.value))) {
          this.b.noteOpaque(`call ${target.w.value.slice(0, 60)} runs a batch script or label the classifier does not read`);
          return [];
        }
        return this.command(args, place);
      }
      case 'start':
        return this.startCommand(argWords(), place, emit);
      case 'rd':
      case 'rmdir': {
        const { switches, operands } = split(argWords());
        if (switches.includes('?')) return [];
        if (switches.includes('s')) return emit([lit('rm'), lit('-r'), lit('-f'), lit('--'), ...operands.map((o) => word(o, true))]);
        return emit([lit('rmdir'), lit('--'), ...operands.map((o) => word(o, true))]);
      }
      case 'del':
      case 'erase': {
        const { switches, operands } = split(argWords());
        if (switches.includes('?')) return [];
        return emit([lit('rm'), ...(switches.includes('s') ? [lit('-r')] : []), lit('-f'), lit('--'), ...operands.map((o) => word(o, true))]);
      }
      case 'move': {
        const { operands } = split(argWords());
        if (operands.length < 2) return emit([lit('mv'), lit('--'), ...operands.map((o) => word(o, true)), lit('.')]);
        const dest = operands[operands.length - 1]!;
        return emit([lit('mv'), lit('--'), ...operands.slice(0, -1).map((o) => word(o, true)), word(dest)]);
      }
      case 'copy': {
        const { operands } = split(argWords());
        const files = operands.filter((o) => o.value !== '+');
        if (files.length < 2) return emit([lit('cp'), lit('--'), ...files.map((o) => word(o, true)), lit('.')]);
        return emit([lit('cp'), lit('--'), ...files.slice(0, -1).map((o) => word(o, true)), word(files[files.length - 1]!)]);
      }
      case 'ren':
      case 'rename': {
        const { operands } = split(argWords());
        const [src, to] = operands;
        if (!src || !to) return emit([lit('mv'), lit('--'), ...operands.map((o) => word(o))]);
        return emit([lit('mv'), lit('--'), word(src, true), sibling(src, to)]);
      }
      case 'md':
      case 'mkdir':
        return emit([lit('mkdir'), lit('-p'), lit('--'), ...split(argWords()).operands.map((o) => word(o))]);
      case 'cd':
      case 'chdir': {
        const ws = argWords().filter((a) => a.quoted || a.value.toLowerCase() !== '/d');
        if (!ws.length) return emit([lit('pwd')]);
        // `cd Program Files` needs no quotes: cd takes the rest of the line.
        const joined: CmdWord = { raw: ws.map((x) => x.raw).join(' '), value: ws.map((x) => x.value).join(' '), computed: ws.some((x) => x.computed), quoted: true, wild: false };
        return emit([lit('cd'), word(joined)]);
      }
      case 'pushd':
        return emit([lit('pushd'), ...argWords().slice(0, 1).map((o) => word(o))]);
      case 'popd':
        return emit([lit('popd')]);
      case 'type':
        return emit([lit('cat'), lit('--'), ...split(argWords()).operands.map((o) => word(o, true))]);
      case 'mklink': {
        const { operands } = split(argWords());
        const [link, target] = operands;
        if (!link || !target) return [];
        return emit([lit('ln'), lit('-s'), lit('--'), word(target), word(link)]);
      }
      case 'set':
        return redirects.length ? emit([lit('echo')]) : [];
      case 'echo':
        return emit([lit('echo'), ...argWords().map((o) => word(o))]);
      default:
        break;
    }
    if (HARMLESS.has(lower)) return emit([lit(lower), ...argWords().map((o) => word(o))]);
    // A program: the words as the C runtime gives them to it (the normaliser reads `powershell`, `cmd /c`, `robocopy`, …).
    return emit([head.w.computed ? computedWord(head.w.value) : literalWord(name), ...argWords().map((o) => word(o))]);
  }

  /** `if [/i] [not] <condition> <command> [else <command>]`. */
  private ifCommand(items: Item[], place: SegmentPlacement): number[] {
    let i = 0;
    const val = (k: number): string => {
      const it = items[k];
      return it?.t === 'word' ? it.w.value.toLowerCase() : '';
    };
    if (val(i) === '/i') i++;
    if (val(i) === 'not') i++;
    if (['exist', 'defined', 'errorlevel', 'cmdextversion'].includes(val(i))) i += 2;
    else if (/^(?:==|equ|neq|lss|leq|gtr|geq)$/.test(val(i + 1))) i += 3;
    else if (val(i).includes('==')) i += 1;
    else {
      this.b.noteOpaque('an if condition cmd reads in a way the classifier does not');
      i += 1;
    }
    const rest = items.slice(i);
    const k = rest.findIndex((it) => it.t === 'word' && it.w.value.toLowerCase() === 'else');
    const then = k < 0 ? rest : rest.slice(0, k);
    const otherwise = k < 0 ? [] : rest.slice(k + 1);
    const branch = { nesting: place.nesting + 1, context: 'if' as const, parent: -1 };
    return [...this.command(then, branch), ...this.command(otherwise, branch)];
  }

  /** `for [/d] [/r [path]] [/l] [/f "options"] %%v in (set) do <command>`; `/f` with `('…')` runs that command for its output. */
  private forCommand(items: Item[], place: SegmentPlacement): number[] {
    const k = items.findIndex((it) => it.t === 'word' && it.w.value.toLowerCase() === 'do');
    const loop = { nesting: place.nesting + 1, context: 'loop' as const, parent: -1 };
    if (k < 0) {
      this.b.noteOpaque('a for loop with no do');
      return [];
    }
    const out: number[] = [];
    const f = items.slice(0, k).some((it) => it.t === 'word' && it.w.value.toLowerCase() === '/f');
    const set = items.slice(0, k).find((it) => it.t === 'word' && it.w.value.startsWith('('));
    if (f && set?.t === 'word') {
      const m = /^\(\s*['`]([\s\S]*)['`]\s*\)$/.exec(set.w.value);
      if (m) this.read(m[1]!, { nesting: place.nesting + 1, context: 'command-substitution', parent: -1 });
    }
    out.push(...this.command(items.slice(k + 1), loop));
    return out;
  }

  /** `start ["title"] [/d path] [/b] [/wait] [/min] … <program> [args]`. */
  private startCommand(args: CmdWord[], place: SegmentPlacement, emit: (w: ParsedWord[]) => number[]): number[] {
    let i = 0;
    if (args[0]?.quoted) i++;
    while (i < args.length && args[i]!.value.startsWith('/') && !args[i]!.quoted) {
      const s = args[i]!.value.toLowerCase();
      i += s === '/d' || s === '/node' || s === '/affinity' || s === '/machine' ? 2 : 1;
    }
    const cmd = args.slice(i);
    if (!cmd.length) return emit([lit('cmd')]);
    void place;
    return emit(cmd.map((w, k) => (k === 0 && !w.computed ? literalWord(w.value) : word(w))));
  }
}

/** A builtin's switches (`/s`, `/s/q`, `/a:h`; lower-cased, without `/`) and operands (split at `,` and `;` outside quotes). */
function split(words: readonly CmdWord[]): { switches: string[]; operands: CmdWord[] } {
  const switches: string[] = [];
  const operands: CmdWord[] = [];
  for (const w of words) {
    if (!w.quoted && w.value.startsWith('/')) {
      // `/s/q` is two switches; `/a:h` and `/ah` are `a` with attributes.
      for (const part of w.value.split('/').filter(Boolean)) {
        const s = part.toLowerCase().replace(/:.*$/, '');
        switches.push(s);
        if (s.length > 1 && !s.startsWith('-')) switches.push(s[0]!);
      }
      continue;
    }
    if (w.quoted || w.computed) {
      operands.push(w);
      continue;
    }
    for (const part of w.value.split(/[,;]/)) if (part) operands.push({ ...w, raw: part, value: part, wild: /[*?]/.test(part) });
  }
  return { switches, operands };
}

/** A file's directory joined with a new name (`ren a\b.txt c.txt` writes `a\c.txt`). */
function sibling(path: CmdWord, name: CmdWord): ParsedWord {
  if (path.computed || name.computed) return computedWord(`$(${path.value})\\${name.value}`);
  const k = Math.max(path.value.lastIndexOf('\\'), path.value.lastIndexOf('/'));
  return literalWord(k < 0 ? name.value : `${path.value.slice(0, k + 1)}${name.value}`);
}

/** The `)` that closes the `(` at `i`, past quotes and `^` escapes; -1 when there is none. */
function matchParen(src: string, i: number): number {
  let depth = 0;
  let inQuote = false;
  for (let k = i; k < src.length; k++) {
    const c = src[k]!;
    if (inQuote) {
      if (c === '"') inQuote = false;
      continue;
    }
    if (c === '^') {
      k++;
      continue;
    }
    if (c === '"') inQuote = true;
    else if (c === '(') depth++;
    else if (c === ')') {
      depth--;
      if (depth === 0) return k;
    }
  }
  return -1;
}

/** A `%…%` expansion at the start of `s`: `%NAME%` (with `:~` or `:a=b`), `%%i` and `%%~dpi`, `%1`, `%~dp0`, `%*`, a command-line `%i`. */
function variable(s: string): { raw: string; value: string } | undefined {
  let m = /^%%~?[A-Za-z]*?([A-Za-z])(?![A-Za-z0-9_]*%)/.exec(s);
  if (m) return { raw: m[0], value: `\${FOR_${m[1]}}` };
  m = /^%([A-Za-z_(][A-Za-z0-9_#$'()*+\-.?@[\]`{}~]*)(:[^%]*)?%/.exec(s);
  if (m) return { raw: m[0], value: m[2] ? `\${${m[1]}_MODIFIED}` : `\${${m[1]}}` };
  m = /^%(?:~[A-Za-z]*)?[0-9*]/.exec(s);
  if (m) return { raw: m[0], value: '${BATCH_ARG}' };
  m = /^%([A-Za-z])(?![A-Za-z0-9_]*%)/.exec(s);
  if (m) return { raw: m[0], value: `\${FOR_${m[1]}}` };
  return undefined;
}

/** Read a cmd command line into `builder`'s segments. Throws `WindowsParseError` for text it cannot read. */
export function readCmd(text: string, builder: SegmentBuilder): void {
  new CmdReader(builder).read(text, { nesting: 0, context: 'top', parent: -1 });
}
