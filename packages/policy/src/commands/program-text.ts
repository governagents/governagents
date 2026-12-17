/**
 * Programs whose own arguments are a program that can run commands.
 *
 * `awk 'BEGIN{system("rm -rf ~")}'`, `sed '1e rm -rf ~'`,
 * `vim -c ':!rm -rf ~'`, `emacs --eval '(shell-command …)'` and
 * `expect -c 'spawn rm -rf ~'` each run a command that no shell word shows.
 * The classifier does not interpret these languages, so a program text that
 * can run a command, or that it cannot read, is `shell.opaque`
 * (`programTextExec`, used by `classify-command.ts`). Program texts that
 * cannot run anything (`awk '{print $1}'`, `sed -n 1p`) raise nothing.
 *
 *   - awk (`awk`, `gawk`, `mawk`, `nawk`): `system(`, a pipe (`print | "sh"`,
 *     `"cmd" | getline`, `|&`) and gawk's `@` forms (`@load`, `@include`, an
 *     indirect call `@f()`) outside strings and regular expressions; a program
 *     file (`-f`, `-E`, `-i`, `-W exec`) or an extension (`-l`) the classifier
 *     does not read.
 *   - sed: the `e` command and the `s///e` flag (GNU). `parseSedScript` reads
 *     the script; one it cannot parse is opaque, and its `w`/`W` targets are
 *     file writes (`paths.ts`). A script file (`-f`) is not read: opaque.
 *     `--sandbox` turns `e`, `w` and `r` off.
 *   - vi, vim, nvim, ex and view: any `-c`, `--cmd`, `+cmd` (a line number or
 *     a search is not one), `-S`, `-s` script or `-u` vimrc.
 *   - emacs and emacsclient: `--eval`, `-l`/`--load`, `--script`,
 *     `-f`/`--funcall` (emacsclient `-e`).
 *   - expect: `-c`, `-f`, `-b` or a script operand.
 *   - gdb and lldb: any debugger command given on the command line or in a
 *     command file (`gdb -ex 'shell rm -rf ~'`, `-x file`, `lldb -o …`), since
 *     `shell`, `!`, `pipe`, `python` and `call system(…)` all run commands;
 *     a debugger that reads commands from a pipe or a redirect is the same.
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import type { NormalisedSegment } from './normalise';

/** Why a segment's program text is opaque, or `undefined` when it cannot run a command. */
export function programTextExec(seg: NormalisedSegment): string | undefined {
  const p = seg.program;
  const args = seg.words.slice(1).map((w) => w.value);
  if (AWKS.has(p)) return awkExec(p, args);
  if (p === 'sed' || p === 'gsed') return sedExec(p, args);
  if (VIMS.has(p)) return vimExec(p, args);
  if (p === 'emacs' || p === 'xemacs' || p === 'emacsclient') return emacsExec(p, args);
  if (p === 'expect') return expectExec(args);
  if (GDBS.has(p)) return debuggerExec(p, args, GDB_COMMAND_OPTIONS);
  if (p === 'lldb') return debuggerExec(p, args, LLDB_COMMAND_OPTIONS);
  return undefined;
}

/** Programs that read commands from their input when it is not a terminal (`echo ':!rm -rf ~' | ex`). */
export function readsCommandsFromInput(seg: NormalisedSegment): boolean {
  const p = seg.program;
  if (p === 'expect') return !seg.words.slice(1).some((w) => /^-[cfbv]/.test(w.value) || !w.value.startsWith('-'));
  // `echo 'shell rm -rf ~' | gdb -batch`: a debugger whose input is not a terminal reads its commands from it.
  if (GDBS.has(p) || p === 'lldb') return !seg.words.slice(1).some((w) => /^--?(?:version|help|v|h)$/.test(w.value));
  if (!VIMS.has(p)) return false;
  return p === 'ex' || seg.words.slice(1).some((w) => /^-(?:e|E|es|Es)$/.test(w.value));
}

// ---------------------------------------------------------------------------
// awk
// ---------------------------------------------------------------------------

export const AWKS: ReadonlySet<string> = new Set(['awk', 'gawk', 'mawk', 'nawk', 'goawk', 'original-awk']);

/** Short options of the awk family that take a value. */
const AWK_VALUE_SHORT = 'FvfeEilW';
const AWK_VALUE_LONG = new Set(['--field-separator', '--assign', '--file', '--source', '--exec', '--include', '--load']);

function awkExec(p: string, args: readonly string[]): string | undefined {
  const texts: string[] = [];
  const files: string[] = [];
  let extension = false;
  let i = 0;
  for (; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') {
      i++;
      break;
    }
    if (!a.startsWith('-') || a === '-') break;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq < 0 ? a : a.slice(0, eq);
      const value = eq < 0 ? (AWK_VALUE_LONG.has(name) ? args[++i] : undefined) : a.slice(eq + 1);
      if (name === '--source' && value !== undefined) texts.push(value);
      else if (name === '--file' || name === '--exec' || name === '--include') files.push(value ?? '');
      else if (name === '--load') extension = true;
      continue;
    }
    const c = a[1]!;
    if (!AWK_VALUE_SHORT.includes(c)) continue;
    const value = a.length > 2 ? a.slice(2) : args[++i];
    if (c === 'e') texts.push(value ?? '');
    else if (c === 'f' || c === 'E' || c === 'i') files.push(value ?? '');
    else if (c === 'l') extension = true;
    else if (c === 'W' && /^e/i.test(value ?? '')) files.push(args[++i] ?? ''); // mawk `-W exec file`
  }
  if (!texts.length && !files.length && i < args.length) texts.push(args[i]!);
  if (extension) return `${p} loads an extension the classifier cannot read`;
  if (files.length) return `${p} runs a program file the classifier does not read (${files[0] || 'unnamed'})`;
  for (const t of texts) {
    const why = awkTextExec(t);
    if (why) return `${p} program ${why}`;
  }
  return undefined;
}

/** What in an awk program can run a command, or `undefined`. Strings, comments and regular expressions are removed first. */
export function awkTextExec(text: string): string | undefined {
  const s = stripAwk(text);
  if (/\bsystem\s*\(/.test(s)) return 'calls system()';
  if (/(?<!\|)\|(?!\|)/.test(s)) return 'pipes to or from a command';
  if (s.includes('@')) return 'uses @load, @include or an indirect call';
  return undefined;
}

/** The program with string contents, comments and regular expressions removed, so a `|` in `/a|b/` or `"a|b"` is not a pipe. */
function stripAwk(text: string): string {
  let out = '';
  let prev = '';
  for (let i = 0; i < text.length; ) {
    const c = text[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += '""';
      prev = '"';
      i = j + 1;
      continue;
    }
    if (c === '#') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && (prev === '' || '(,~!{};&|\n=<>+-*%?:['.includes(prev))) {
      let j = i + 1;
      while (j < text.length && text[j] !== '/' && text[j] !== '\n') {
        if (text[j] === '\\') j++;
        else if (text[j] === '[') {
          j++;
          if (text[j] === '^') j++;
          if (text[j] === ']') j++;
          while (j < text.length && text[j] !== ']' && text[j] !== '\n') j++;
        }
        j++;
      }
      out += '//';
      prev = '/';
      i = j + 1;
      continue;
    }
    out += c;
    if (c === '\n') prev = '\n';
    else if (!/\s/.test(c)) prev = c;
    i++;
  }
  return out;
}

// ---------------------------------------------------------------------------
// sed
// ---------------------------------------------------------------------------

export interface SedScript {
  /** The script runs a command: the `e` command or the `s///e` flag. */
  exec: boolean;
  /** Files the `w`/`W` command and the `s///w` flag write. */
  writes: string[];
  /** Files the `r`/`R` command reads. */
  reads: string[];
  /** Why the script could not be parsed; such a script is opaque. */
  error?: string;
}

/** sed's scripts and script files, from `-e`/`--expression`, `-f`/`--file`, or the first operand. */
export function sedScriptsOf(args: readonly string[]): { scripts: string[]; files: string[]; sandbox: boolean } {
  const scripts: string[] = [];
  const files: string[] = [];
  const operands: string[] = [];
  let sandbox = false;
  let dd = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (dd || !a.startsWith('-') || a === '-') {
      operands.push(a);
      continue;
    }
    if (a === '--') {
      dd = true;
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq < 0 ? a : a.slice(0, eq);
      const value = (): string => (eq < 0 ? args[++i] ?? '' : a.slice(eq + 1));
      // An abbreviation (`--expr`) is read as the option it abbreviates, as getopt_long does.
      if ('--expression'.startsWith(name) && name.length > 2) scripts.push(value());
      else if ('--file'.startsWith(name) && name.length > 3) files.push(value());
      else if (name === '--line-length' && eq < 0) i++;
      else if ('--sandbox'.startsWith(name) && name.length > 3) sandbox = true;
      continue;
    }
    for (let j = 1; j < a.length; j++) {
      const c = a[j]!;
      if (c === 'e' || c === 'f' || c === 'l') {
        const value = a.length > j + 1 ? a.slice(j + 1) : args[++i] ?? '';
        if (c === 'e') scripts.push(value);
        else if (c === 'f') files.push(value);
        break;
      }
      if (c === 'i' || c === 'I') break; // an optional suffix, attached
    }
  }
  if (!scripts.length && !files.length && operands.length) {
    scripts.push(operands[0]!);
    // BSD `sed -i '' 's/…/…/' f`: the empty word is the suffix, so the next word is the script too.
    if (operands[0] === '' && operands.length > 1) scripts.push(operands[1]!);
  }
  return { scripts, files, sandbox };
}

function sedExec(p: string, args: readonly string[]): string | undefined {
  const { scripts, files, sandbox } = sedScriptsOf(args);
  if (sandbox) return undefined;
  if (files.length) return `${p} -f runs a script file the classifier does not read (${files[0] || 'unnamed'})`;
  for (const s of scripts) {
    const r = parseSedScript(s);
    if (r.error) return `${p} script the classifier cannot parse: ${r.error}`;
    if (r.exec) return `${p} script runs a command (the e command or the s///e flag)`;
  }
  return undefined;
}

/** Parse a sed script for what it runs, writes and reads (GNU sed's commands; BSD's are a subset). */
export function parseSedScript(src: string): SedScript {
  const out: SedScript = { exec: false, writes: [], reads: [] };
  const n = src.length;
  let i = 0;
  const fail = (why: string): SedScript => ({ ...out, error: why });
  const blanks = (): void => {
    while (i < n && (src[i] === ' ' || src[i] === '\t')) i++;
  };
  const toEol = (): string => {
    const j = src.indexOf('\n', i);
    const v = src.slice(i, j < 0 ? n : j);
    i = j < 0 ? n : j + 1;
    return v;
  };
  const toEnd = (): string => {
    let j = i;
    while (j < n && src[j] !== ';' && src[j] !== '\n' && src[j] !== '}') j++;
    const v = src.slice(i, j);
    i = j;
    return v;
  };
  /** Read up to an unescaped `d`; false when it is never closed. */
  const delimited = (d: string): boolean => {
    while (i < n) {
      const c = src[i]!;
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === d) {
        i++;
        return true;
      }
      if (c === '[' && d !== '[') {
        // A bracket expression may hold the delimiter (`s/[/]/x/`).
        let j = i + 1;
        if (src[j] === '^') j++;
        if (src[j] === ']') j++;
        while (j < n && src[j] !== ']' && src[j] !== '\n') j++;
        if (j < n && src[j] === ']') {
          i = j + 1;
          continue;
        }
      }
      i++;
    }
    return false;
  };
  const address = (): boolean | string => {
    const c = src[i];
    if (c !== undefined && /[0-9]/.test(c)) {
      while (i < n && /[0-9~]/.test(src[i]!)) i++;
      return true;
    }
    if (c === '$') {
      i++;
      return true;
    }
    if (c === '/' || c === '\\') {
      const d = c === '/' ? '/' : src[i + 1];
      if (d === undefined || d === '\n' || d === '\\') return 'a bad address delimiter';
      i += c === '/' ? 1 : 2;
      if (!delimited(d)) return 'an unterminated address';
      while (i < n && /[IM]/.test(src[i]!)) i++;
      return true;
    }
    return false;
  };
  let commands = 0;
  while (i < n) {
    while (i < n && /[\s;]/.test(src[i]!)) i++;
    if (i >= n) break;
    if (++commands > 10_000) return fail('too many commands');
    if (src[i] === '#') {
      toEol();
      continue;
    }
    const a = address();
    if (typeof a === 'string') return fail(a);
    if (a) {
      blanks();
      if (src[i] === ',') {
        i++;
        blanks();
        if (src[i] === '+' || src[i] === '~') {
          i++;
          while (i < n && /[0-9]/.test(src[i]!)) i++;
        } else {
          const b = address();
          if (typeof b === 'string') return fail(b);
          if (!b) return fail('a bad second address');
        }
      }
    }
    blanks();
    while (src[i] === '!') {
      i++;
      blanks();
    }
    const cmd = src[i++];
    if (cmd === undefined) return fail('an address with no command');
    switch (cmd) {
      case '{':
      case '}':
        continue;
      case 's': {
        const d = src[i++];
        if (d === undefined || d === '\n' || d === '\\') return fail('a bad s delimiter');
        if (!delimited(d) || !delimited(d)) return fail('an unterminated s command');
        while (i < n) {
          const f = src[i]!;
          if (f === 'e') {
            out.exec = true;
            i++;
          } else if (f === 'w') {
            i++;
            blanks();
            out.writes.push(toEol().trim());
            break;
          } else if (/[gpiImM0-9]/.test(f)) i++;
          else break;
        }
        continue;
      }
      case 'y': {
        const d = src[i++];
        if (d === undefined || d === '\n' || d === '\\') return fail('a bad y delimiter');
        if (!delimited(d) || !delimited(d)) return fail('an unterminated y command');
        continue;
      }
      case 'e':
        out.exec = true;
        toEol();
        continue;
      case 'w':
      case 'W':
        blanks();
        out.writes.push(toEol().trim());
        continue;
      case 'r':
      case 'R':
        blanks();
        out.reads.push(toEol().trim());
        continue;
      case 'a':
      case 'i':
      case 'c':
        // `a text` (GNU) or `a\` and lines that end in a backslash: the text runs to an unescaped newline.
        while (i < n) {
          if (src[i] === '\\') {
            i += 2;
            continue;
          }
          if (src[i] === '\n') {
            i++;
            break;
          }
          i++;
        }
        continue;
      case ':':
      case 'b':
      case 't':
      case 'T':
      case 'v':
        blanks();
        toEnd();
        continue;
      case 'q':
      case 'Q':
      case 'l':
      case 'L':
        blanks();
        while (i < n && /[0-9]/.test(src[i]!)) i++;
        continue;
      default:
        if ('=dDgGhHnNpPxzF'.includes(cmd)) continue;
        return fail(`an unknown command ${JSON.stringify(cmd)}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Editors and expect
// ---------------------------------------------------------------------------

export const VIMS: ReadonlySet<string> = new Set(['vi', 'vim', 'nvim', 'ex', 'view', 'gvim', 'gview', 'mvim', 'vimdiff', 'nvi']);

function vimExec(p: string, args: readonly string[]): string | undefined {
  const exMode = p === 'ex' || args.some((a) => /^-(?:e|E|es|Es)$/.test(a));
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') break;
    if (a === '-c' || a === '--cmd' || a === '-S') return `${p} ${a} runs editor commands`;
    if (/^-c./.test(a)) return `${p} -c runs editor commands`;
    if (a.startsWith('+') && a.length > 1 && !/^\+(?:\d+|[/?].*)$/.test(a)) return `${p} ${a.slice(0, 20)} runs an editor command`;
    if (a === '-u' && !/^(?:NONE|NORC|DEFAULTS)$/.test(args[i + 1] ?? '')) return `${p} -u loads a vimrc the classifier does not read`;
    if (a === '-s' && !exMode && args[i + 1] !== undefined) return `${p} -s replays a script file`;
  }
  return undefined;
}

function emacsExec(p: string, args: readonly string[]): string | undefined {
  for (const a of args) {
    if (a === '--') break;
    const name = a.split('=')[0]!;
    if (['--eval', '-eval', '--execute', '-execute', '-l', '--load', '-load', '--script', '-script', '-f', '--funcall', '-funcall', '-x'].includes(name)) return `${p} ${name} runs Lisp`;
    if (p === 'emacsclient' && (name === '-e')) return `${p} -e runs Lisp`;
  }
  return undefined;
}

function expectExec(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '-v') return undefined;
    if (/^-[cfb]/.test(a)) return `expect ${a.slice(0, 2)} runs a script`;
    if (a === '-D') {
      i++;
      continue;
    }
    if (a === '-' || !a.startsWith('-')) return 'expect runs a script';
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// gdb and lldb
// ---------------------------------------------------------------------------

const GDBS: ReadonlySet<string> = new Set(['gdb', 'gdb-multiarch', 'cgdb', 'gdbtui', 'rust-gdb', 'arm-none-eabi-gdb']);
/** gdb options whose value is a debugger command or a command file (gdb accepts one or two dashes and `--opt=value`). */
const GDB_COMMAND_OPTIONS = ['ex', 'eval-command', 'iex', 'init-eval-command', 'x', 'command', 'ix', 'init-command'];
/** lldb options whose value is a debugger command or a command file. */
const LLDB_COMMAND_OPTIONS = ['o', 'one-line', 'O', 'one-line-before-file', 'k', 'one-line-on-crash', 's', 'source', 'S', 'source-before-file', 'K', 'source-on-crash'];

function debuggerExec(p: string, args: readonly string[], options: readonly string[]): string | undefined {
  for (const a of args) {
    if (a === '--args') break; // the rest is the debugged program and its arguments
    const m = /^--?([A-Za-z][\w-]*)(?:=|$)/.exec(a);
    if (m && options.includes(m[1]!)) return `${p} ${a.split('=')[0]} runs debugger commands, which can run a shell`;
  }
  return undefined;
}
