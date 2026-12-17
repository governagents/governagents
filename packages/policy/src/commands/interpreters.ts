/**
 * Shell-outs in interpreter one-liners.
 *
 * `python -c "import os; os.system('rm -rf ~')"` runs `rm -rf ~`. The
 * normaliser hands the inline code to `scanInlineCode`, which finds the calls
 * that run a command and returns what each one runs:
 *
 *   - a shell string (`os.system('…')`, `execSync('…')`, Ruby and Perl
 *     backticks, `subprocess.run('…', shell=True)`), which the normaliser
 *     parses and normalises one level deeper;
 *   - an argv (`subprocess.run(['rm', '-rf', p])`, `spawn('rm', ['-rf'])`,
 *     `system('rm', '-rf', '~')`);
 *   - more code in the same language (`exec('…')`, `eval('…')`, Perl
 *     `s/…/…/e`), which is scanned again one level deeper.
 *
 * It fails closed. A shell-out whose command is computed (a variable, an
 * f-string, `%` formatting, `#{}` or `$x` interpolation), a reference to a
 * shell-out facility that is not a call it understands (`f = os.system`,
 * `getattr(os, name)`, `send(:system, …)`, `cp[m](…)`), dynamic imports and
 * code it cannot tokenise are all reported in `unresolved`, which the
 * normaliser turns into an opaque reason (`shell.opaque`).
 *
 * File deletion through the language's own API (`shutil.rmtree`,
 * `fs.rmSync(p, { recursive: true })`, `FileUtils.rm_rf`, Perl `rmtree`,
 * `os.remove`, `fs.unlinkSync`, `Path(p).unlink()`) is a `delete`: the
 * normaliser models it as the `rm` it equals (`rm -r -f -- <targets>` for a
 * recursive one, `rm -f -- <targets>` otherwise), so the path rules and
 * `fs.delete-recursive` judge it as they judge `rm`. A literal target is
 * classified by `paths.ts`; a computed one is an unresolved target. Beyond
 * shell-outs and these deletes, the code itself is not judged, so
 * `classifyCommand` never counts inline code as understood in full
 * (`command.parsed` is false).
 *
 * Pure: no imports, so `@swayantra/policy/commands` stays free of Cedar.
 */

export type InlineLanguage = 'python' | 'javascript' | 'ruby' | 'perl';

export type ShellOut =
  | { kind: 'shell'; via: string; command: string }
  | { kind: 'argv'; via: string; argv: string[] }
  | { kind: 'code'; via: string; code: string }
  /** A file deletion through the language's API: each target literal, or `null` when it is computed. */
  | { kind: 'delete'; via: string; recursive: boolean; targets: Array<string | null> };

export interface InlineScan {
  shellOuts: ShellOut[];
  /** Why part of the code could not be resolved; any entry makes the call opaque. */
  unresolved: string[];
}

/** Longer inline code is not scanned: it is opaque. */
export const MAX_INLINE_CODE = 65_536;

export function scanInlineCode(language: InlineLanguage, code: string): InlineScan {
  const out: InlineScan = { shellOuts: [], unresolved: [] };
  if (code.length > MAX_INLINE_CODE) {
    out.unresolved.push(`inline code is longer than ${MAX_INLINE_CODE} characters`);
    return out;
  }
  let toks: Tok[];
  try {
    toks = tokenize(language, code, out);
  } catch (err) {
    out.unresolved.push(`inline ${language} code could not be tokenised: ${err instanceof Error ? err.message : String(err)}`);
    return out;
  }
  new Resolver(language, toks, out).run();
  return out;
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

type Tok =
  | { k: 'id'; v: string }
  /** A string literal. `dyn`: it interpolates something. `cmd`: it runs as a shell command (backticks, `%x`, `qx`). */
  | { k: 'str'; v: string; dyn: boolean; cmd: boolean }
  /** A module expression (`require('child_process')`, `__import__('os')`), already resolved to its module name. */
  | { k: 'mod'; v: string }
  /** A Ruby symbol (`:system`) or a Perl or Ruby variable (`$x`, `@a`). */
  | { k: 'sym'; v: string }
  | { k: 'var'; v: string }
  | { k: 'num' }
  | { k: 'p'; v: string };

const ID_START = /[A-Za-z_$]/;
const ID_CHAR = /[A-Za-z0-9_$]/;

class Lexer {
  i = 0;
  toks: Tok[] = [];
  constructor(readonly lang: InlineLanguage, readonly src: string, readonly out: InlineScan) {}

  peek(o = 0): string {
    return this.src[this.i + o] ?? '';
  }

  /** The last significant token: a `/` after an operand divides, otherwise it starts a regular expression. */
  regexAllowed(): boolean {
    for (let j = this.toks.length - 1; j >= 0; j--) {
      const t = this.toks[j]!;
      if (t.k === 'p' && t.v === '\n') continue;
      if (t.k === 'id') return /^(?:return|typeof|in|of|and|or|not|if|unless|split|grep|map|join|when|case)$/.test(t.v);
      if (t.k === 'str' || t.k === 'num' || t.k === 'var' || t.k === 'mod' || t.k === 'sym') return false;
      return !(t.v === ')' || t.v === ']' || t.v === '}');
    }
    return true;
  }
}

function tokenize(lang: InlineLanguage, src: string, out: InlineScan): Tok[] {
  const L = new Lexer(lang, src, out);
  while (L.i < src.length) {
    const c = src[L.i]!;
    if (c === '\n') {
      L.toks.push({ k: 'p', v: '\n' });
      L.i++;
      continue;
    }
    if (/\s/.test(c)) {
      L.i++;
      continue;
    }
    // Comments.
    if ((lang === 'python' || lang === 'ruby' || lang === 'perl') && c === '#') {
      while (L.i < src.length && src[L.i] !== '\n') L.i++;
      continue;
    }
    if (lang === 'javascript' && c === '/' && L.peek(1) === '/') {
      while (L.i < src.length && src[L.i] !== '\n') L.i++;
      continue;
    }
    if (lang === 'javascript' && c === '/' && L.peek(1) === '*') {
      const end = src.indexOf('*/', L.i + 2);
      if (end < 0) throw new Error('unterminated comment');
      L.i = end + 2;
      continue;
    }
    // Strings.
    if (lang === 'python' && /[rRbBuUfF'"]/.test(c)) {
      const m = /^([rRbBuUfF]{0,2})(['"])/.exec(src.slice(L.i, L.i + 3));
      if (m && (m[1]!.length > 0 || c === "'" || c === '"')) {
        L.i += m[1]!.length;
        L.toks.push(pythonString(L, m[1]!.toLowerCase()));
        continue;
      }
    }
    if (lang !== 'python' && (c === '"' || c === "'" || c === '`')) {
      L.i++;
      L.toks.push(quoted(L, c, c, lang));
      continue;
    }
    // `%x(…)` and the other lettered forms are literals wherever they appear (a modulo is never written `%x(`); a bare `%(…)` only where an operand may start.
    if (lang === 'ruby' && c === '%' && (/^[xqQwWiIr][^\w\s=]/.test(src.slice(L.i + 1, L.i + 3)) || (/^[^\w\s=]/.test(L.peek(1)) && L.regexAllowed()))) {
      const kind = /[A-Za-z]/.test(L.peek(1)) ? L.peek(1) : 'Q';
      L.i += kind === 'Q' && !/[A-Za-z]/.test(L.peek(1)) ? 1 : 2;
      const open = src[L.i]!;
      L.i++;
      const body = delimited(L, open);
      const t: Tok = { k: 'str', v: kind === 'q' ? body : unescape(body, 'ruby'), dyn: kind === 'r' || (kind !== 'q' && /#\{/.test(body)), cmd: kind === 'x' };
      if (kind === 'w' || kind === 'W' || kind === 'i' || kind === 'I') L.toks.push({ k: 'p', v: 'words' });
      else L.toks.push(t);
      continue;
    }
    if (lang === 'ruby' && c === ':' && ID_START.test(L.peek(1)) && L.peek(-1) !== ':') {
      let j = L.i + 1;
      while (j < src.length && /[A-Za-z0-9_?!]/.test(src[j]!)) j++;
      L.toks.push({ k: 'sym', v: src.slice(L.i + 1, j) });
      L.i = j;
      continue;
    }
    if ((lang === 'perl' || lang === 'ruby') && (c === '$' || c === '@') && /[A-Za-z_{:]/.test(L.peek(1))) {
      let j = L.i + 1;
      if (src[j] === '{') {
        const end = src.indexOf('}', j);
        j = end < 0 ? src.length : end + 1;
      } else while (j < src.length && /[A-Za-z0-9_:]/.test(src[j]!)) j++;
      L.toks.push({ k: 'var', v: src.slice(L.i, j) });
      L.i = j;
      continue;
    }
    if (lang === 'perl' && c === '%' && /[A-Za-z_]/.test(L.peek(1)) && L.regexAllowed()) {
      let j = L.i + 1;
      while (j < src.length && /[A-Za-z0-9_:]/.test(src[j]!)) j++;
      L.toks.push({ k: 'var', v: src.slice(L.i, j) });
      L.i = j;
      continue;
    }
    if (ID_START.test(c) && !(lang === 'perl' && c === '$')) {
      let j = L.i + 1;
      while (j < src.length && (ID_CHAR.test(src[j]!) || (lang === 'ruby' && /[?!]/.test(src[j]!) && !/[=]/.test(src[j + 1] ?? '')))) j++;
      const word = src.slice(L.i, j);
      if (lang === 'perl' && /^(?:q|qq|qx|qw|m|s|tr|y)$/.test(word) && /[^\w\s,;)=]/.test(src[j] ?? '') && !(src[j] === '=' && src[j + 1] === '>')) {
        L.i = j;
        perlQuoteLike(L, word);
        continue;
      }
      L.toks.push({ k: 'id', v: word });
      L.i = j;
      continue;
    }
    if (/[0-9]/.test(c)) {
      while (L.i < src.length && /[0-9A-Za-z_.]/.test(src[L.i]!)) L.i++;
      L.toks.push({ k: 'num' });
      continue;
    }
    if (c === '/' && (lang === 'javascript' || lang === 'ruby' || lang === 'perl') && L.regexAllowed()) {
      L.i++;
      delimited(L, '/');
      while (/[A-Za-z]/.test(L.peek())) L.i++;
      L.toks.push({ k: 'str', v: '', dyn: true, cmd: false });
      continue;
    }
    if (c === ':' && L.peek(1) === ':') {
      L.toks.push({ k: 'p', v: '::' });
      L.i += 2;
      continue;
    }
    if (c === '-' && L.peek(1) === '>') {
      L.toks.push({ k: 'p', v: '->' });
      L.i += 2;
      continue;
    }
    if (c === '=' && L.peek(1) === '>') {
      L.toks.push({ k: 'p', v: '=>' });
      L.i += 2;
      continue;
    }
    if ((c === '&' && L.peek(1) === '&') || (c === '|' && L.peek(1) === '|')) {
      L.toks.push({ k: 'p', v: c + c });
      L.i += 2;
      continue;
    }
    if (c === '=' && L.peek(1) === '=') {
      L.toks.push({ k: 'p', v: '==' });
      L.i += 2;
      continue;
    }
    L.toks.push({ k: 'p', v: c });
    L.i++;
  }
  return joinDotted(L.toks, lang);
}

function pythonString(L: Lexer, prefix: string): Tok {
  const src = L.src;
  const q = src[L.i]!;
  const triple = src.slice(L.i, L.i + 3) === q.repeat(3);
  const close = triple ? q.repeat(3) : q;
  L.i += close.length;
  const raw = prefix.includes('r');
  let body = '';
  while (true) {
    if (L.i >= src.length) throw new Error('unterminated string');
    if (src.startsWith(close, L.i)) {
      L.i += close.length;
      break;
    }
    const ch = src[L.i]!;
    if (ch === '\\') {
      body += src.slice(L.i, L.i + 2);
      L.i += 2;
      continue;
    }
    if (ch === '\n' && !triple) throw new Error('unterminated string');
    body += ch;
    L.i++;
  }
  const f = prefix.includes('f');
  const dyn = f && /\{(?!\{)/.test(body.replace(/\{\{/g, ''));
  return { k: 'str', v: raw ? body : unescape(body, 'python'), dyn, cmd: false };
}

/** A string closed by `close`, with backslash escapes. Backticks run as shell commands in Ruby and Perl; JavaScript backticks are templates. */
function quoted(L: Lexer, open: string, close: string, lang: InlineLanguage): Tok {
  const body = delimited(L, open, close);
  const interpolates = open === '"' || open === '`';
  let dyn = false;
  if (interpolates) {
    if (lang === 'javascript') dyn = open === '`' && /\$\{/.test(body);
    else if (lang === 'ruby') dyn = /#\{/.test(body);
    else if (lang === 'perl') dyn = /(?:^|[^\\])[$@][\w{:]/.test(body);
  }
  const literal = open === "'" ? body.replace(/\\([\\'])/g, '$1') : unescape(body, lang);
  return { k: 'str', v: literal, dyn, cmd: open === '`' && lang !== 'javascript' };
}

const PAIRS: Record<string, string> = { '(': ')', '[': ']', '{': '}', '<': '>' };

/** Read up to the closing delimiter (nesting bracket pairs), returning the raw body. `L.i` is just after the opening delimiter. */
function delimited(L: Lexer, open: string, closeOverride?: string): string {
  const src = L.src;
  const close = closeOverride ?? PAIRS[open] ?? open;
  let depth = 0;
  const start = L.i;
  while (true) {
    if (L.i >= src.length) throw new Error('unterminated string');
    const ch = src[L.i]!;
    if (ch === '\\') {
      L.i += 2;
      continue;
    }
    if (close !== open && ch === open) depth++;
    else if (ch === close) {
      if (depth === 0) {
        const body = src.slice(start, L.i);
        L.i++;
        return body;
      }
      depth--;
    }
    L.i++;
  }
}

function perlQuoteLike(L: Lexer, op: string): void {
  const src = L.src;
  const open = src[L.i]!;
  L.i++;
  const first = delimited(L, open);
  let second: string | undefined;
  if (op === 's' || op === 'tr' || op === 'y') {
    if (PAIRS[open]) {
      while (/\s/.test(L.peek())) L.i++;
      const o2 = src[L.i]!;
      L.i++;
      second = delimited(L, o2);
    } else second = delimited(L, open);
  }
  let flags = '';
  if (op === 'm' || op === 's' || op === 'tr' || op === 'y') while (/[A-Za-z]/.test(L.peek())) flags += src[L.i++];
  if (op === 's' && second !== undefined && flags.includes('e')) {
    if ((flags.match(/e/g) ?? []).length > 1) L.out.unresolved.push('perl s///ee evaluates computed code');
    else L.out.shellOuts.push({ kind: 'code', via: 's///e', code: second });
  }
  if (op === 'qw') {
    L.toks.push({ k: 'p', v: 'words' });
    return;
  }
  const interpolates = open !== "'" && (op === 'qq' || op === 'qx');
  L.toks.push({
    k: 'str',
    v: op === 'q' ? first.replace(/\\([\\'])/g, '$1') : unescape(first, 'perl'),
    dyn: op === 'm' || op === 's' || op === 'tr' || op === 'y' || (interpolates && /(?:^|[^\\])[$@][\w{:]/.test(first)),
    cmd: op === 'qx',
  });
}

function unescape(s: string, lang: InlineLanguage): string {
  return s.replace(/\\(x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]+\}|u[0-9A-Fa-f]{4}|[0-7]{1,3}|[\s\S])/g, (_m, e: string) => {
    switch (e[0]) {
      case 'n':
        return '\n';
      case 't':
        return '\t';
      case 'r':
        return '\r';
      case 'x':
        return String.fromCharCode(parseInt(e.slice(1), 16));
      case 'u':
        return String.fromCodePoint(parseInt(e.replace(/[u{}]/g, ''), 16));
      case '\n':
        return '';
      case 'a':
        return '\x07';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'v':
        return '\v';
      default:
        if (/^[0-7]+$/.test(e)) return String.fromCharCode(parseInt(e, 8));
        if (lang === 'python' && !/['"\\]/.test(e)) return `\\${e}`;
        return e;
    }
  });
}

/** Join `a . b` into one `a.b` id (and Ruby and Perl `A::B`), and resolve module expressions into `mod` tokens. */
function joinDotted(toks: Tok[], lang: InlineLanguage): Tok[] {
  // Module expressions first: require('x'), __import__('x'), importlib.import_module('x').
  const pre: Tok[] = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    const a = toks[i + 1];
    const b = toks[i + 2];
    const c = toks[i + 3];
    if (t.k === 'id' && a?.k === 'p' && a.v === '(' && b?.k === 'str' && !b.dyn && c?.k === 'p' && c.v === ')') {
      const isRequire = lang === 'javascript' && (t.v === 'require' || /(?:^|\.)require$/.test(t.v));
      const isImport = lang === 'python' && (t.v === '__import__' || t.v === 'importlib.import_module');
      if (isRequire || isImport) {
        pre.push({ k: 'mod', v: b.v.replace(/^node:/, '') });
        i += 3;
        continue;
      }
    }
    pre.push(t);
  }
  const out: Tok[] = [];
  for (let i = 0; i < pre.length; i++) {
    const t = pre[i]!;
    const prev = out[out.length - 1];
    // Perl's `.` concatenates strings; its packages use `::`.
    const sep = lang === 'perl' ? ['::'] : lang === 'ruby' ? ['.', '::'] : ['.'];
    if (t.k === 'p' && sep.includes(t.v) && prev && (prev.k === 'id' || prev.k === 'mod') && pre[i + 1]?.k === 'id') {
      const next = pre[i + 1] as { k: 'id'; v: string };
      out[out.length - 1] = { k: prev.k, v: `${prev.v}.${next.v}` };
      i++;
      continue;
    }
    // A member after a call's `)` or an index's `]` keeps its dot, so `foo().exec` is not a bare `exec` (Perl: `->`).
    if (t.k === 'p' && (lang === 'perl' ? t.v === '->' : t.v === '.') && pre[i + 1]?.k === 'id') {
      out.push({ k: 'id', v: `.${(pre[i + 1] as { v: string }).v}` });
      i++;
      continue;
    }
    out.push(t);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

type ArgValue = { k: 'str'; v: string } | { k: 'list'; v: string[] } | { k: 'dyn' } | { k: 'kw'; name: string; value: Tok[] } | { k: 'hash'; toks: Tok[] };

const PY_SHELL = new Set(['os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput', 'commands.getoutput', 'commands.getstatusoutput', 'asyncio.create_subprocess_shell', 'platform.popen']);
const PY_POPEN = new Set(['subprocess.run', 'subprocess.call', 'subprocess.check_call', 'subprocess.check_output', 'subprocess.Popen']);
const PY_SUBPROCESS_CONSTANTS = new Set(['PIPE', 'STDOUT', 'DEVNULL', 'CalledProcessError', 'TimeoutExpired', 'CompletedProcess', 'SubprocessError']);
const PY_CODE = new Set(['exec', 'eval', 'compile', 'builtins.exec', 'builtins.eval', 'builtins.compile']);
const PY_MODULE_FUNCS: Record<string, readonly string[]> = {
  os: ['system', 'popen', 'execv', 'execve', 'execvp', 'execvpe', 'execl', 'execle', 'execlp', 'execlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe', 'spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'posix_spawn', 'posix_spawnp'],
  subprocess: ['run', 'call', 'check_call', 'check_output', 'Popen', 'getoutput', 'getstatusoutput'],
  pty: ['spawn'],
  commands: ['getoutput', 'getstatusoutput'],
};

const JS_SHELL = new Set(['child_process.exec', 'child_process.execSync']);
const JS_SPAWN = new Set(['child_process.spawn', 'child_process.spawnSync', 'child_process.execFile', 'child_process.execFileSync']);
const JS_CODE = new Set(['eval', 'Function', 'vm.runInThisContext', 'vm.runInNewContext', 'vm.runInContext', 'vm.Script', 'vm.compileFunction']);

const RUBY_RUN = new Set([
  'system', 'exec', 'spawn', 'Kernel.system', 'Kernel.exec', 'Kernel.spawn', 'Process.spawn', 'Process.exec', 'PTY.spawn', 'IO.popen',
  'Open3.capture2', 'Open3.capture2e', 'Open3.capture3', 'Open3.popen2', 'Open3.popen2e', 'Open3.popen3',
  'Open3.pipeline', 'Open3.pipeline_r', 'Open3.pipeline_w', 'Open3.pipeline_rw', 'Open3.pipeline_start',
]);
const RUBY_CODE = new Set(['eval', 'Kernel.eval', 'instance_eval', 'class_eval', 'module_eval', 'binding.eval', 'instance_exec']);
const RUBY_DANGEROUS_SYMBOLS = new Set(['system', 'exec', 'spawn', 'popen', 'eval', 'instance_eval', 'class_eval', 'module_eval', 'syscall', '`']);

/** Shell-out method names that, called on a receiver the resolver could not name (`(os).system`, `[cp][0].execSync`), are opaque. */
const MEMBER_SHELL_OUTS: Record<InlineLanguage, RegExp> = {
  python: /^(?:system|popen|Popen|check_output|check_call|getoutput|getstatusoutput|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|create_subprocess_(?:shell|exec))$/,
  javascript: /^(?:execSync|execFile|execFileSync|spawnSync)$/,
  ruby: /^(?:system|spawn|popen|popen[23]e?|capture[23]e?|pipeline(?:_\w+)?)$/,
  perl: /^(?:system)$/,
};

/** Dotted names that end in a shell-out method name but are not one. */
const SAFE_MEMBERS = new Set(['platform.system', 'os.uname.system']);

const PERL_RUN = new Set(['system', 'exec', 'CORE.system', 'CORE.exec', 'CORE.GLOBAL.system', 'CORE.GLOBAL.exec']);

/**
 * File deletion APIs, by canonical name: `true` deletes a tree, `false` a file
 * or an empty directory, `'option'` a tree when its options say
 * `recursive: true` (Node's `fs.rm`, Deno's `remove`).
 */
const DELETE_APIS: Readonly<Record<InlineLanguage, ReadonlyMap<string, boolean | 'option'>>> = {
  python: new Map<string, boolean | 'option'>([
    ['shutil.rmtree', true],
    ['os.remove', false],
    ['os.unlink', false],
    ['os.rmdir', false],
    ['os.removedirs', false],
    ['pathlib.Path.unlink', false],
    ['pathlib.Path.rmdir', false],
  ]),
  javascript: new Map<string, boolean | 'option'>([
    ...['fs.rm', 'fs.rmSync', 'fs.promises.rm', 'fs.rmdir', 'fs.rmdirSync', 'fs.promises.rmdir', 'Deno.remove', 'Deno.removeSync'].map((n) => [n, 'option'] as const),
    ...['fs.unlink', 'fs.unlinkSync', 'fs.promises.unlink'].map((n) => [n, false] as const),
    ...['rimraf', 'rimraf.sync', 'rimraf.rimraf', 'rimraf.rimrafSync', 'rimraf.native', 'rimraf.nativeSync', 'fs-extra.remove', 'fs-extra.removeSync', 'fs-extra.rm', 'fs-extra.rmSync'].map((n) => [n, true] as const),
  ]),
  ruby: new Map<string, boolean | 'option'>([
    ...['FileUtils.rm_r', 'FileUtils.rm_rf', 'FileUtils.rmtree', 'FileUtils.remove_dir', 'FileUtils.remove_entry', 'FileUtils.remove_entry_secure'].map((n) => [n, true] as const),
    ...['FileUtils.rm', 'FileUtils.rm_f', 'FileUtils.remove', 'FileUtils.remove_file', 'FileUtils.rmdir', 'File.delete', 'File.unlink', 'Dir.rmdir', 'Dir.delete', 'Dir.unlink'].map((n) => [n, false] as const),
  ]),
  perl: new Map<string, boolean | 'option'>([
    ['rmtree', true],
    ['remove_tree', true],
    ['File.Path.rmtree', true],
    ['File.Path.remove_tree', true],
    ['unlink', false],
    ['CORE.unlink', false],
    ['rmdir', false],
  ]),
};

class Resolver {
  private alias = new Map<string, string>();
  private star = new Set<string>();
  private consumed = new Set<number>();

  constructor(readonly lang: InlineLanguage, readonly toks: Tok[], readonly out: InlineScan) {}

  run(): void {
    if (this.lang === 'python') this.pythonImports();
    if (this.lang === 'javascript') this.jsBindings();
    for (let i = 0; i < this.toks.length; i++) {
      if (this.consumed.has(i)) continue;
      const t = this.toks[i]!;
      if (t.k === 'str' && t.cmd) {
        this.consumed.add(i);
        this.shell(t.dyn ? null : t.v, this.lang === 'perl' ? 'qx' : '`');
        continue;
      }
      if (t.k === 'mod' || t.k === 'id') this.call(i);
    }
    this.mentions();
  }

  private canonical(name: string): string {
    const dot = name.indexOf('.');
    const head = dot < 0 ? name : name.slice(0, dot);
    const rest = dot < 0 ? '' : name.slice(dot);
    const a = this.alias.get(head);
    if (a !== undefined) return a + rest;
    if (dot < 0 && this.lang === 'python') {
      for (const mod of this.star) if (PY_MODULE_FUNCS[mod]?.includes(name)) return `${mod}.${name}`;
    }
    return name;
  }

  private pythonImports(): void {
    const T = this.toks;
    for (let i = 0; i < T.length; i++) {
      const t = T[i]!;
      if (t.k !== 'id') continue;
      if (t.v === 'import' && (i === 0 || isStmtStart(T[i - 1]))) {
        let j = i + 1;
        while (j < T.length) {
          const m = T[j];
          if (m?.k !== 'id') break;
          let local = m.v.split('.')[0]!;
          let target = m.v.split('.')[0]!;
          j++;
          if (T[j]?.k === 'id' && (T[j] as { v: string }).v === 'as' && T[j + 1]?.k === 'id') {
            local = (T[j + 1] as { v: string }).v;
            target = m.v;
            j += 2;
          }
          this.alias.set(local, target);
          if (!(T[j]?.k === 'p' && (T[j] as { v: string }).v === ',')) break;
          j++;
        }
        for (let k = i; k < j; k++) this.consumed.add(k);
        i = j - 1;
      } else if (t.v === 'from' && T[i + 1]?.k === 'id' && T[i + 2]?.k === 'id' && (T[i + 2] as { v: string }).v === 'import') {
        const mod = (T[i + 1] as { v: string }).v;
        let j = i + 3;
        if (T[j]?.k === 'p' && (T[j] as { v: string }).v === '(') j++;
        if (T[j]?.k === 'p' && (T[j] as { v: string }).v === '*') {
          this.star.add(mod);
          j++;
        } else {
          while (j < T.length) {
            const m = T[j];
            if (m?.k !== 'id') break;
            let local = m.v;
            j++;
            if (T[j]?.k === 'id' && (T[j] as { v: string }).v === 'as' && T[j + 1]?.k === 'id') {
              local = (T[j + 1] as { v: string }).v;
              j += 2;
            }
            this.alias.set(local, `${mod}.${m.v}`);
            if (!(T[j]?.k === 'p' && (T[j] as { v: string }).v === ',')) break;
            j++;
          }
          if (T[j]?.k === 'p' && (T[j] as { v: string }).v === ')') j++;
        }
        for (let k = i; k < j; k++) this.consumed.add(k);
        i = j - 1;
      } else if (T[i + 1]?.k === 'p' && (T[i + 1] as { v: string }).v === '=' && T[i + 2]?.k === 'mod' && isStmtEnd(T[i + 3])) {
        // os = __import__('os')
        this.alias.set(t.v, (T[i + 2] as { v: string }).v);
        this.consumed.add(i).add(i + 1).add(i + 2);
      }
    }
  }

  private jsBindings(): void {
    const T = this.toks;
    for (let i = 0; i < T.length; i++) {
      const t = T[i]!;
      // const x = require('m') / const { a, b: c } = require('m')
      if (t.k === 'id' && /^(?:const|let|var)$/.test(t.v)) {
        const n = T[i + 1];
        if (n?.k === 'id' && isP(T[i + 2], '=') && T[i + 3]?.k === 'mod' && (isStmtEnd(T[i + 4]) || isP(T[i + 4], ','))) {
          this.alias.set(n.v, (T[i + 3] as { v: string }).v);
          for (let k = i; k <= i + 3; k++) this.consumed.add(k);
        } else if (isP(n, '{')) {
          const close = findClose(T, i + 1);
          if (close > 0 && isP(T[close + 1], '=') && T[close + 2]?.k === 'mod') {
            const mod = (T[close + 2] as { v: string }).v;
            this.destructure(T.slice(i + 2, close), mod);
            for (let k = i; k <= close + 2; k++) this.consumed.add(k);
          }
        }
      }
      // import x from 'm' / import * as x from 'm' / import { a as b } from 'm'
      if (t.k === 'id' && t.v === 'import' && !isP(T[i + 1], '(')) {
        let j = i + 1;
        const names: Array<[string, string]> = [];
        let def: string | undefined;
        if (T[j]?.k === 'id' && (T[j] as { v: string }).v !== 'from') {
          def = (T[j] as { v: string }).v;
          j++;
          if (isP(T[j], ',')) j++;
        }
        if (isP(T[j], '*') && T[j + 1]?.k === 'id' && T[j + 2]?.k === 'id') {
          def = (T[j + 2] as { v: string }).v;
          j += 3;
        }
        if (isP(T[j], '{')) {
          const close = findClose(T, j);
          const inner = T.slice(j + 1, close);
          for (let k = 0; k < inner.length; k++) {
            const a = inner[k];
            if (a?.k !== 'id') continue;
            const b = inner[k + 1];
            if (b?.k === 'id' && b.v === 'as' && inner[k + 2]?.k === 'id') {
              names.push([(inner[k + 2] as { v: string }).v, a.v]);
              k += 2;
            } else names.push([a.v, a.v]);
          }
          j = close + 1;
        }
        if (T[j]?.k === 'id' && (T[j] as { v: string }).v === 'from' && T[j + 1]?.k === 'str') {
          const mod = (T[j + 1] as { v: string }).v.replace(/^node:/, '');
          if (def) this.alias.set(def, mod);
          for (const [local, name] of names) this.alias.set(local, `${mod}.${name}`);
          for (let k = i; k <= j + 1; k++) this.consumed.add(k);
        }
      }
    }
  }

  private destructure(inner: Tok[], mod: string): void {
    for (let k = 0; k < inner.length; k++) {
      const a = inner[k];
      if (a?.k !== 'id') continue;
      if (isP(inner[k + 1], ':') && inner[k + 2]?.k === 'id') {
        this.alias.set((inner[k + 2] as { v: string }).v, `${mod}.${a.v}`);
        k += 2;
      } else this.alias.set(a.v, `${mod}.${a.v}`);
    }
  }

  /** Resolve a call at token `i`, if it is one this language runs commands with. */
  private call(i: number): void {
    const T = this.toks;
    const t = T[i] as { k: 'id' | 'mod'; v: string };
    if (t.v.startsWith('.')) {
      // `Path(p).unlink()`, `Path.home().rmdir()`: pathlib on a receiver the resolver does not name, so the target is computed.
      if (this.lang === 'python' && (t.v === '.unlink' || t.v === '.rmdir') && isP(T[i + 1], '(')) {
        this.consumed.add(i);
        this.out.shellOuts.push({ kind: 'delete', via: `pathlib.Path${t.v}`, recursive: false, targets: [null] });
      }
      return;
    }
    const name = t.k === 'mod' ? t.v : this.canonical(t.v);
    const open = isP(T[i + 1], '(');
    const lang = this.lang;
    const args = (): { args: ArgValue[]; end: number } | null => (open ? this.parenArgs(i + 1) : lang === 'ruby' || lang === 'perl' ? this.bareArgs(i + 1) : null);
    const del = DELETE_APIS[lang].get(name.replace(/^fs\/promises\./, 'fs.promises.'));
    if (del !== undefined) {
      this.consumed.add(i);
      const parsed = args();
      const a = parsed ? this.positional(parsed.args).filter((x) => x.k !== 'hash') : [];
      const targets: Array<string | null> = [];
      const first = a[0];
      // Perl's `unlink` and Ruby's FileUtils take a list; the others take one path.
      for (const x of lang === 'perl' || lang === 'ruby' ? a : a.slice(0, 1)) {
        if (x.k === 'str') targets.push(x.v);
        else if (x.k === 'list') targets.push(...x.v);
        else targets.push(null);
      }
      if (!parsed || first === undefined) targets.push(null);
      const recursive = del === 'option' ? (parsed ? this.objectHasTruthy(parsed.args, 'recursive') : true) : del;
      this.out.shellOuts.push({ kind: 'delete', via: name, recursive, targets });
      return;
    }

    if (lang === 'python') {
      if (PY_SHELL.has(name)) return this.resolve(i, name, args(), (a) => this.firstShell(a, name));
      if (PY_POPEN.has(name)) return this.resolve(i, name, args(), (a) => this.popen(a, name));
      if (/^os\.(?:execv|execve|execvp|execvpe|posix_spawn|posix_spawnp)$/.test(name)) return this.resolve(i, name, args(), (a) => this.pathAndList(a, 0, name));
      if (/^os\.spawnv(?:e|p|pe)?$/.test(name)) return this.resolve(i, name, args(), (a) => this.pathAndList(a, 1, name));
      if (/^os\.execl(?:e|p|pe)?$/.test(name)) return this.resolve(i, name, args(), (a) => this.pathAndArgs(a, 0, name.endsWith('e')));
      if (/^os\.spawnl(?:e|p|pe)?$/.test(name)) return this.resolve(i, name, args(), (a) => this.pathAndArgs(a, 1, name.endsWith('e')));
      if (name === 'pty.spawn') return this.resolve(i, name, args(), (a) => this.listOrProgram(a, name));
      if (name === 'asyncio.create_subprocess_exec') return this.resolve(i, name, args(), (a) => this.allStrings(a, name));
      if (PY_CODE.has(name) && open) return this.resolve(i, name, args(), (a) => this.code(a, name));
      return;
    }
    if (lang === 'javascript') {
      if (JS_SHELL.has(name)) return this.resolve(i, name, args(), (a) => this.firstShell(a, name));
      if (JS_SPAWN.has(name)) return this.resolve(i, name, args(), (a) => this.spawn(a, name));
      if (name === 'child_process.fork') {
        return this.resolve(i, name, args(), (a) => {
          const p = a[0];
          const l = a[1];
          if (p?.k !== 'str' || (l && l.k !== 'list' && l.k !== 'hash')) return false;
          this.out.shellOuts.push({ kind: 'argv', via: name, argv: ['node', p.v, ...(l?.k === 'list' ? l.v : [])] });
          return true;
        });
      }
      if (name === 'Bun.spawn' || name === 'Bun.spawnSync' || name === 'Deno.run') {
        return this.resolve(i, name, args(), (a) => {
          const first = a[0];
          if (first?.k === 'list') {
            this.out.shellOuts.push({ kind: 'argv', via: name, argv: first.v });
            return true;
          }
          return false;
        });
      }
      if (name === 'Deno.Command') return this.resolve(i, name, args(), (a) => this.spawn(a, name));
      if (name === 'Bun.$' && T[i + 1]?.k === 'str') {
        this.consumed.add(i).add(i + 1);
        const s = T[i + 1] as { v: string; dyn: boolean };
        this.shell(s.dyn ? null : s.v, name);
        return;
      }
      if (JS_CODE.has(name) && open) return this.resolve(i, name, args(), (a) => this.code(a, name, name === 'Function' ? 'last' : 'first'));
      return;
    }
    if (lang === 'ruby') {
      if (RUBY_RUN.has(name)) return this.resolve(i, name, args(), (a) => this.rubyRun(a, name));
      if (RUBY_CODE.has(name)) return this.resolve(i, name, args(), (a) => this.code(a, name));
      if ((name === 'open' || name === 'Kernel.open') && (open || T[i + 1]?.k === 'str')) {
        return this.resolve(i, name, args(), (a) => {
          const f = a[0];
          if (f?.k !== 'str') return true; // a computed file name; Ruby 4 removes the pipe form
          if (f.v.startsWith('|')) this.shell(f.v.slice(1), name);
          return true;
        });
      }
      return;
    }
    // perl
    if (PERL_RUN.has(name)) {
      if (isP(T[i + 1], '{')) {
        this.consumed.add(i);
        this.out.unresolved.push(`perl ${name} with an indirect program block`);
        return;
      }
      return this.resolve(i, name, args(), (a) => this.perlRun(a, name));
    }
    if (name === 'readpipe') return this.resolve(i, name, args(), (a) => this.firstShell(a, name));
    if (name === 'open' || name === 'CORE.open') return this.resolve(i, name, args(), (a) => this.perlOpen(a));
    if (name === 'eval' && !isP(T[i + 1], '{')) return this.resolve(i, name, args(), (a) => this.code(a, name));
  }

  /** Mark the call consumed and apply `fn`; a call whose command cannot be resolved is opaque. */
  private resolve(i: number, name: string, parsed: { args: ArgValue[]; end: number } | null, fn: (a: ArgValue[]) => boolean): void {
    this.consumed.add(i);
    if (!parsed) {
      this.out.unresolved.push(`${name} is referenced but not called with arguments the normaliser can read`);
      return;
    }
    if (!fn(parsed.args)) this.out.unresolved.push(`${name} runs a command the normaliser cannot read (computed arguments)`);
  }

  private shell(command: string | null, via: string): void {
    if (command === null) this.out.unresolved.push(`${via} runs an interpolated command`);
    else this.out.shellOuts.push({ kind: 'shell', via, command });
  }

  private positional(a: ArgValue[]): ArgValue[] {
    return a.filter((x) => x.k !== 'kw');
  }

  private kw(a: ArgValue[], name: string): Tok[] | undefined {
    for (const x of a) if (x.k === 'kw' && x.name === name) return x.value;
    return undefined;
  }

  private firstShell(a: ArgValue[], via: string): boolean {
    const p = this.positional(a)[0] ?? (this.kw(a, 'cmd') ? evalTokens(this.kw(a, 'cmd')!, this.lang) : undefined);
    if (p?.k !== 'str') return false;
    this.shell(p.v, via);
    return true;
  }

  private popen(a: ArgValue[], via: string): boolean {
    const kwArgs = this.kw(a, 'args');
    const first = this.positional(a)[0] ?? (kwArgs ? evalTokens(kwArgs, 'python') : undefined);
    const shellKw = this.kw(a, 'shell');
    const shell = shellKw !== undefined && !isFalsy(shellKw);
    if (first?.k === 'str') {
      if (shell) this.shell(first.v, via);
      else this.out.shellOuts.push({ kind: 'argv', via, argv: [first.v] });
      return true;
    }
    if (first?.k === 'list') {
      if (shell) this.shell(first.v[0] ?? '', via);
      else this.out.shellOuts.push({ kind: 'argv', via, argv: first.v });
      return true;
    }
    return false;
  }

  private pathAndList(a: ArgValue[], skip: number, via: string): boolean {
    const p = this.positional(a);
    const path = p[skip];
    const list = p[skip + 1];
    if (path?.k !== 'str' || list?.k !== 'list') return false;
    this.out.shellOuts.push({ kind: 'argv', via, argv: [path.v, ...list.v.slice(1)] });
    return true;
  }

  private pathAndArgs(a: ArgValue[], skip: number, env: boolean): boolean {
    const p = this.positional(a).slice(skip);
    const rest = env ? p.slice(0, -1) : p;
    const path = rest[0];
    if (path?.k !== 'str') return false;
    const words = rest.slice(2);
    if (!words.every((w) => w.k === 'str')) return false;
    this.out.shellOuts.push({ kind: 'argv', via: 'os.exec', argv: [path.v, ...words.map((w) => (w as { v: string }).v)] });
    return true;
  }

  private listOrProgram(a: ArgValue[], via: string): boolean {
    const p = this.positional(a)[0];
    if (p?.k === 'str') this.out.shellOuts.push({ kind: 'argv', via, argv: [p.v] });
    else if (p?.k === 'list') this.out.shellOuts.push({ kind: 'argv', via, argv: p.v });
    else return false;
    return true;
  }

  private allStrings(a: ArgValue[], via: string): boolean {
    const p = this.positional(a);
    if (!p.length || !p.every((x) => x.k === 'str')) return false;
    this.out.shellOuts.push({ kind: 'argv', via, argv: p.map((x) => (x as { v: string }).v) });
    return true;
  }

  private spawn(a: ArgValue[], via: string): boolean {
    const p = a.filter((x) => x.k !== 'kw');
    const program = p[0];
    if (program?.k !== 'str') return false;
    let args: string[] = [];
    let rest = p.slice(1);
    if (rest[0]?.k === 'list') {
      args = rest[0].v;
      rest = rest.slice(1);
    } else if (rest[0] && rest[0].k !== 'hash') return false;
    const shell = this.objectHasTruthy(a, 'shell');
    if (via === 'Deno.Command') {
      const argsList = this.objectList(a, 'args');
      if (argsList === null) return false;
      args = argsList ?? [];
    }
    if (shell) this.shell([program.v, ...args].join(' '), via);
    else this.out.shellOuts.push({ kind: 'argv', via, argv: [program.v, ...args] });
    return true;
  }

  private objectHasTruthy(a: ArgValue[], key: string): boolean {
    for (const x of a) if (x.k === 'hash') {
      const toks = x.toks;
      for (let k = 0; k < toks.length; k++) {
        const t = toks[k]!;
        if (t.k === 'id' && t.v === key && isP(toks[k + 1], ':')) return !isFalsy(toks.slice(k + 2, k + 3));
      }
    }
    return false;
  }

  /** `{ args: [...] }`: the list, `undefined` when absent, `null` when it is not literal. */
  private objectList(a: ArgValue[], key: string): string[] | undefined | null {
    for (const x of a) if (x.k === 'hash') {
      const toks = x.toks;
      for (let k = 0; k < toks.length; k++) {
        const t = toks[k]!;
        if (t.k === 'id' && t.v === key && isP(toks[k + 1], ':')) {
          if (!isP(toks[k + 2], '[')) return null;
          const close = findClose(toks, k + 2);
          const v = evalTokens(toks.slice(k + 2, close + 1), this.lang);
          return v.k === 'list' ? v.v : null;
        }
      }
    }
    return undefined;
  }

  private rubyRun(a: ArgValue[], via: string): boolean {
    let p = a.filter((x) => x.k !== 'kw');
    if (p[0]?.k === 'hash') p = p.slice(1); // an environment hash
    if (p[p.length - 1]?.k === 'hash') p = p.slice(0, -1); // options
    if (via.startsWith('Open3.pipeline')) {
      if (!p.length) return false;
      for (const c of p) {
        if (c.k === 'str') this.shell(c.v, via);
        else if (c.k === 'list') this.out.shellOuts.push({ kind: 'argv', via, argv: c.v });
        else return false;
      }
      return true;
    }
    if (p.length === 1 && p[0]!.k === 'str') {
      this.shell((p[0] as { v: string }).v, via);
      return true;
    }
    if (p.length === 1 && p[0]!.k === 'list') {
      this.out.shellOuts.push({ kind: 'argv', via, argv: (p[0] as { v: string[] }).v });
      return true;
    }
    if (p.length > 1 && p.every((x) => x.k === 'str')) {
      this.out.shellOuts.push({ kind: 'argv', via, argv: p.map((x) => (x as { v: string }).v) });
      return true;
    }
    return false;
  }

  private perlRun(a: ArgValue[], via: string): boolean {
    const p = a.filter((x) => x.k !== 'kw');
    const flat: string[] = [];
    for (const x of p) {
      if (x.k === 'str') flat.push(x.v);
      else if (x.k === 'list') flat.push(...x.v);
      else return false;
    }
    if (!flat.length) return false;
    if (flat.length === 1) this.shell(flat[0]!, via);
    else this.out.shellOuts.push({ kind: 'argv', via, argv: flat });
    return true;
  }

  private perlOpen(a: ArgValue[]): boolean {
    const p = a.filter((x) => x.k !== 'kw');
    if (p.length === 2) {
      const spec = p[1];
      if (spec?.k !== 'str') return false;
      const s = spec.v.trim();
      if (s.startsWith('|')) this.shell(s.slice(1), 'open');
      else if (s.endsWith('|')) this.shell(s.slice(0, -1), 'open');
      return true;
    }
    if (p.length >= 3) {
      const mode = p[1];
      if (mode?.k !== 'str') return false;
      const m = mode.v.trim().replace(/:.*$/, '');
      if (m !== '-|' && m !== '|-') return true; // a file
      const rest = p.slice(2);
      if (rest.length === 1 && rest[0]!.k === 'str') this.shell((rest[0] as { v: string }).v, 'open');
      else if (rest.every((x) => x.k === 'str')) this.out.shellOuts.push({ kind: 'argv', via: 'open', argv: rest.map((x) => (x as { v: string }).v) });
      else return false;
      return true;
    }
    return false;
  }

  private code(a: ArgValue[], via: string, which: 'first' | 'last' = 'first'): boolean {
    const p = this.positional(a);
    const c = which === 'first' ? p[0] : p[p.length - 1];
    if (c?.k !== 'str') return false;
    this.out.shellOuts.push({ kind: 'code', via, code: c.v });
    return true;
  }

  /** Arguments inside `( … )` starting at the `(` token. */
  private parenArgs(openIdx: number): { args: ArgValue[]; end: number } | null {
    const close = findClose(this.toks, openIdx);
    if (close < 0) return null;
    return { args: splitArgs(this.toks.slice(openIdx + 1, close), this.lang), end: close };
  }

  /** Ruby and Perl calls without parentheses: up to the end of the statement or a low-precedence `or`/`and`/`if`. */
  private bareArgs(start: number): { args: ArgValue[]; end: number } | null {
    const T = this.toks;
    let depth = 0;
    let j = start;
    for (; j < T.length; j++) {
      const t = T[j]!;
      if (t.k === 'p') {
        if ('([{'.includes(t.v)) depth++;
        else if (')]}'.includes(t.v)) {
          if (depth === 0) break;
          depth--;
        } else if (depth === 0 && (t.v === ';' || t.v === '\n' || t.v === '||' || t.v === '&&')) break;
      } else if (depth === 0 && t.k === 'id' && /^(?:or|and|if|unless|while|until|do)$/.test(t.v)) break;
    }
    if (j === start) return null;
    return { args: splitArgs(T.slice(start, j), this.lang), end: j };
  }

  /** References to shell-out facilities that were not resolved as calls. */
  private mentions(): void {
    const T = this.toks;
    for (let i = 0; i < T.length; i++) {
      if (this.consumed.has(i)) continue;
      const t = T[i]!;
      if (t.k === 'mod') {
        const reason = this.mentionReason(t.v, T[i + 1]);
        if (reason) this.out.unresolved.push(reason);
        else if (/^(?:child_process|vm|subprocess|pty|ctypes|cffi)$/.test(t.v)) this.out.unresolved.push(`${t.v} is imported in a way the normaliser cannot follow`);
        continue;
      }
      if (t.k === 'sym') {
        if (this.lang === 'ruby' && RUBY_DANGEROUS_SYMBOLS.has(t.v)) this.out.unresolved.push(`ruby refers to :${t.v} indirectly (send, method, …)`);
        continue;
      }
      if (t.k !== 'id') continue;
      if (t.v.startsWith('.')) {
        if (MEMBER_SHELL_OUTS[this.lang].test(t.v.slice(1))) this.out.unresolved.push(`${this.lang} calls ${t.v.slice(1)} on a computed receiver`);
        continue;
      }
      const name = this.canonical(t.v);
      const reason = this.mentionReason(name, T[i + 1]);
      if (reason) this.out.unresolved.push(reason);
      else if (name.includes('.') && MEMBER_SHELL_OUTS[this.lang].test(name.slice(name.lastIndexOf('.') + 1)) && !SAFE_MEMBERS.has(name)) {
        this.out.unresolved.push(`${this.lang} calls ${name} on a receiver the normaliser cannot name`);
      }
    }
  }

  private mentionReason(name: string, next: Tok | undefined): string | undefined {
    switch (this.lang) {
      case 'python': {
        if (/^subprocess\./.test(name) && !PY_SUBPROCESS_CONSTANTS.has(name.slice('subprocess.'.length))) return `python refers to ${name} indirectly`;
        if (/^os\.(?:system|popen|exec|spawn|posix_spawn)/.test(name)) return `python refers to ${name} indirectly`;
        if (/^(?:pty\.spawn|asyncio\.create_subprocess_|commands\.)/.test(name)) return `python refers to ${name} indirectly`;
        if (PY_CODE.has(name)) return `python uses ${name} on computed code`;
        if (/^(?:__import__|importlib|ctypes|cffi|getattr|__builtins__|builtins)(?:\.|$)/.test(name) && name !== 'builtins') return `python uses ${name}, which can reach a shell-out the normaliser cannot follow`;
        return undefined;
      }
      case 'javascript': {
        if (/^child_process(?:\.|$)/.test(name)) return `javascript refers to ${name} indirectly`;
        if (/^(?:Bun\.spawn|Bun\.\$|Deno\.run|Deno\.Command|process\.binding|process\._linkedBinding|process\.dlopen|vm\.)/.test(name)) return `javascript refers to ${name} indirectly`;
        if (name === 'eval') return 'javascript uses eval on computed code';
        if (name === 'Function') return 'javascript uses Function on computed code';
        if (name === 'require' || name === 'import' && isP(next, '(')) return `javascript uses a computed ${name}()`;
        return undefined;
      }
      case 'ruby': {
        if (RUBY_RUN.has(name) || RUBY_CODE.has(name) || /^(?:Open3|PTY|IO\.popen)(?:\.|$)/.test(name)) return `ruby refers to ${name} indirectly`;
        if (/^(?:send|public_send|__send__|syscall)$/.test(name)) return `ruby uses ${name}, which can reach a shell-out the normaliser cannot follow`;
        return undefined;
      }
      case 'perl': {
        if (PERL_RUN.has(name) || name === 'readpipe' || name === 'syscall') return `perl refers to ${name} indirectly`;
        if (name === 'eval' && !isP(next, '{')) return 'perl uses eval on computed code';
        return undefined;
      }
    }
  }
}

function isP(t: Tok | undefined, v: string): boolean {
  return t?.k === 'p' && t.v === v;
}

function isStmtStart(t: Tok | undefined): boolean {
  return t === undefined || (t.k === 'p' && (t.v === ';' || t.v === '\n' || t.v === ':'));
}

function isStmtEnd(t: Tok | undefined): boolean {
  return t === undefined || (t.k === 'p' && (t.v === ';' || t.v === '\n'));
}

function isFalsy(toks: readonly Tok[]): boolean {
  if (toks.length !== 1) return false;
  const t = toks[0]!;
  if (t.k === 'id') return /^(?:False|false|None|nil|null|undefined)$/.test(t.v);
  if (t.k === 'str') return t.v === '' && !t.dyn;
  return false;
}

/** Index of the bracket closing the one at `openIdx`, or -1. */
function findClose(T: readonly Tok[], openIdx: number): number {
  const open = (T[openIdx] as { v: string }).v;
  const close = PAIRS[open] ?? ')';
  let depth = 0;
  for (let j = openIdx; j < T.length; j++) {
    const t = T[j]!;
    if (t.k !== 'p') continue;
    if (t.v === open) depth++;
    else if (t.v === close && --depth === 0) return j;
  }
  return -1;
}

/** Split argument tokens on top-level commas and evaluate each. */
function splitArgs(toks: readonly Tok[], lang: InlineLanguage): ArgValue[] {
  const parts: Tok[][] = [[]];
  let depth = 0;
  for (const t of toks) {
    if (t.k === 'p' && '([{'.includes(t.v)) depth++;
    if (t.k === 'p' && ')]}'.includes(t.v)) depth--;
    if (depth === 0 && t.k === 'p' && (t.v === ',' || (lang === 'perl' && t.v === '=>'))) parts.push([]);
    else parts[parts.length - 1]!.push(t);
  }
  if (parts.length === 1 && parts[0]!.length === 0) return [];
  return parts.map((p) => argValue(p, lang));
}

function argValue(p: Tok[], lang: InlineLanguage): ArgValue {
  // name=value (Python) or name: value (Ruby, JS object shorthand at top level is not an argument form)
  if (p.length >= 2 && p[0]!.k === 'id' && isP(p[1], '=') && lang === 'python') return { k: 'kw', name: (p[0] as { v: string }).v, value: p.slice(2) };
  if (p.length >= 2 && (p[0]!.k === 'id' || p[0]!.k === 'sym') && isP(p[1], ':') && lang === 'ruby') return { k: 'kw', name: (p[0] as { v: string }).v, value: p.slice(2) };
  if (p.length >= 2 && p[0]!.k === 'sym' && isP(p[1], '=>') && lang === 'ruby') return { k: 'kw', name: (p[0] as { v: string }).v, value: p.slice(2) };
  if (isP(p[0], '{') && findClose(p, 0) === p.length - 1) return { k: 'hash', toks: p.slice(1, -1) };
  return evalTokens(p, lang);
}

/** A literal string (concatenated with `+`, Perl `.`, or Python adjacency) or a list of literal strings; anything else is computed. */
function evalTokens(p: readonly Tok[], lang: InlineLanguage): ArgValue {
  if (!p.length) return { k: 'dyn' };
  const first = p[0]!;
  if (first.k === 'p' && (first.v === '[' || (first.v === '(' && lang !== 'javascript'))) {
    const close = findClose(p, 0);
    if (close !== p.length - 1) return { k: 'dyn' };
    const items = splitArgs(p.slice(1, -1), lang);
    const v: string[] = [];
    for (const it of items) {
      if (it.k === 'str') v.push(it.v);
      else return { k: 'dyn' };
    }
    return { k: 'list', v };
  }
  let s = '';
  let expectOperand = true;
  for (const t of p) {
    if (expectOperand) {
      if (t.k !== 'str' || t.dyn || t.cmd) return { k: 'dyn' };
      s += t.v;
      expectOperand = false;
    } else if (t.k === 'p' && (t.v === '+' || (lang === 'perl' && t.v === '.'))) {
      expectOperand = true;
    } else if (t.k === 'str' && lang === 'python' && !t.dyn) {
      s += t.v;
    } else return { k: 'dyn' };
  }
  return expectOperand ? { k: 'dyn' } : { k: 'str', v: s };
}
