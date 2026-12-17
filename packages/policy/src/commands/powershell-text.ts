/**
 * PowerShell's character classes (about_Quoting_Rules, about_Parsing, the
 * language specification's lexical grammar) and two small readers of written
 * text the PowerShell reader (`powershell.ts`) uses for the
 * cmdlets that run what they are given (the 2b.1 review):
 *
 *   - `hashtableString(source, key)`: the literal string a flat hashtable's
 *     key holds (`Invoke-CimMethod -Arguments @{ CommandLine = '…' }`), or
 *     `null` for anything it does not read;
 *   - `invokeItemKind(path)`: what `Invoke-Item` does with a literal path
 *     (run a program, open it to be viewed, or anything else), which
 *     `windows.ts` also uses for an `Invoke-Item` read as POSIX.
 *
 * Pure: imports nothing, so `@swayantra/policy/commands` stays free of Cedar.
 */

/** Whitespace PowerShell skips between tokens. */
export const WS = /[ \t\f\v   -   　﻿]/;
/** PowerShell's single quotes (the typographic ones too). */
export const SQ = /['‘’‚‛]/;
/** PowerShell's double quotes (the typographic ones too). */
export const DQ = /["“”„]/;
export const isNl = (c: string): boolean => c === '\n' || c === '\r';

/**
 * The literal string a hashtable's `key` holds (`@{ CommandLine = 'notepad.exe'; … }`, keys in any case, quoted or
 * not); `null` when the key holds anything else (a variable, an expression, a command) or the hashtable is not
 * one this reads; `undefined` when it has no such key. Only flat hashtables of quoted strings, words and numbers are
 * read: a parenthesis, a brace, an `@`, an escape or a comment anywhere inside (a subexpression, a nested hashtable
 * or script block, a here-string) makes the whole hashtable `null`, so a key inside a string can never be mistaken
 * for one.
 */
export function hashtableString(source: string, key: string): string | null | undefined {
  if (!source.startsWith('@{') || !source.endsWith('}') || /[`#(){}@]/.test(source.slice(2, -1))) return null;
  const n = source.length;
  let i = 2;
  let found: string | null | undefined;
  const blank = (c: string | undefined): boolean => c !== undefined && c !== '' && (WS.test(c) || isNl(c));
  /** A quoted string from `i` (its quote included); `null` when it does not end. */
  const quoted = (): string | null => {
    const sq = SQ.test(source[i]!);
    const same = sq ? SQ : DQ;
    let s = '';
    for (i++; i < n; i++) {
      const c = source[i]!;
      if (same.test(c)) {
        if (same.test(source[i + 1] ?? '')) {
          s += c;
          i++;
          continue;
        }
        i++;
        return s;
      }
      s += c;
    }
    return null;
  };
  for (;;) {
    while (i < n && (blank(source[i]) || source[i] === ';')) i++;
    if (i >= n) return null;
    if (source[i] === '}') return i === n - 1 ? found : null;
    let name: string;
    if (SQ.test(source[i]!) || DQ.test(source[i]!)) {
      const dq = DQ.test(source[i]!);
      const q = quoted();
      if (q === null || (dq && q.includes('$'))) return null;
      name = q;
    } else {
      const m = /^[A-Za-z_][\w.-]*/.exec(source.slice(i));
      if (!m) return null;
      name = m[0];
      i += m[0].length;
    }
    while (i < n && WS.test(source[i]!) && source[i] !== '') i++;
    if (source[i] !== '=') return null;
    i++;
    while (i < n && blank(source[i])) i++;
    let value: string | null = null;
    if (SQ.test(source[i] ?? '') || DQ.test(source[i] ?? '')) {
      const dq = DQ.test(source[i]!);
      const q = quoted();
      if (q === null) return null;
      value = dq && q.includes('$') ? null : q;
    }
    // Anything after the string up to the entry's end makes it an expression (`'a' + $b`), not a literal.
    let rest = '';
    while (i < n && !isNl(source[i]!) && source[i] !== ';' && source[i] !== '}') {
      const c = source[i]!;
      if (SQ.test(c) || DQ.test(c)) {
        if (quoted() === null) return null;
        rest += 'x';
        continue;
      }
      rest += c;
      i++;
    }
    if (rest.trim() !== '') value = null;
    if (name.toLowerCase() === key) {
      if (found !== undefined) return null;
      found = value;
    }
  }
}
/** Files whose default action opens them to read or view (`Invoke-Item README.md`): no code runs. */
const VIEWED = new Set(['txt', 'md', 'markdown', 'log', 'csv', 'tsv', 'json', 'yaml', 'yml', 'toml', 'xml', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'svg', 'webp', 'ico', 'diff', 'patch']);

/** What `Invoke-Item` does with a literal path: run a program, open it to be viewed (a directory too), or anything else. */
export function invokeItemKind(path: string): 'program' | 'viewed' | 'other' {
  // A directory opens in Explorer: a trailing separator, `.`, `..`, `~` or a drive (`C:`).
  if (/[\\/]$/.test(path) || /^[A-Za-z]:$/.test(path)) return 'viewed';
  const base = path.replace(/^.*[\\/]/, '');
  if (base === '' || base === '.' || base === '..' || base === '~') return 'viewed';
  // An alternate data stream or a stream name (`x.txt:y.exe`, `x.bat::$DATA`) is never a plain document.
  if (base.includes(':')) return 'other';
  // Windows ignores trailing dots and spaces in a file name (`x.bat.` is x.bat).
  const name = base.replace(/[.\s]+$/, '');
  const dot = name.lastIndexOf('.');
  if (dot <= 0) return 'viewed';
  const ext = name.slice(dot + 1).toLowerCase();
  if (ext === 'exe' || ext === 'com') return 'program';
  return VIEWED.has(ext) ? 'viewed' : 'other';
}
