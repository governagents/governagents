/**
 * The macOS tools that edit a property list in place: `plutil`, `PlistBuddy` and `defaults`. Without them a write to a managed-preferences profile
 * (`/Library/Managed Preferences/<domain>.plist`, `paths.ts`) raised nothing unless it went through `rm`, `tee`, `cp` or a
 * file tool. Each reader below follows the tool's own manual page on macOS (read 2026-10-17):
 *
 *   - plutil(1): the first option is the operation. `-insert keypath -type [value] [-append]`, `-replace keypath -type
 *     value`, `-remove keypath`, `-convert fmt` and `-create fmt` write the named files back ("before writing it out",
 *     "write back to the file system"), or `-o path` instead; `-p`, `-lint` (the default), `-extract keypath fmt
 *     [-expect type]`, `-type keypath [-expect type]` and `-help` only read. `-o path` and `-e extension` take a value,
 *     `--` ends the options. The type options (`-bool`, `-integer`, `-float`, `-string`, `-date`, `-data`, `-xml`,
 *     `-json`, `-array`, `-dictionary`) take the value after them, except `-array` and `-dictionary`.
 *   - PlistBuddy (`/usr/libexec/PlistBuddy -h`): `PlistBuddy [-cxh] <file.plist>`; each `-c "<command>"` runs one
 *     command. `Set`, `Add`, `Copy`, `Delete`, `Merge`, `Import`, `Clear` and `Save` change the file (`Merge` and
 *     `Import` read the file they name); `Print`, `Help`, `Exit` and `Revert` do not. Without `-c` it reads its commands
 *     from standard input, which the classifier cannot see, so the file counts as written.
 *   - defaults(1): `[-currentHost | -host name] [-container id] [-verbose] <command> <domain> …`. A domain that is a path
 *     is a plist file "with or without the '.plist' extension". `write`, `delete`, `delete-all`, `rename` and `import`
 *     change it (`import domain path` reads `path`); `export domain path` writes `path`; `read`, `read-type`, `domains`,
 *     `find` and `help` only read. A domain name (`com.openai.codex`) is the user's own preferences, not a file named here.
 */

export interface PlistToolTarget {
  path: string;
  access: 'read' | 'write';
}

const PLUTIL_WRITES = new Set(['-insert', '-replace', '-remove', '-convert', '-create']);
const PLUTIL_READS = new Set(['-p', '-lint', '-extract', '-type', '-help']);
/** plutil's type options that take the value after them. */
const PLUTIL_TYPED = new Set(['-bool', '-integer', '-float', '-string', '-date', '-data', '-xml', '-json']);
const PLUTIL_UNTYPED = new Set(['-array', '-dictionary']);

/** The files a `plutil` command line (the words after the program) reads or writes. */
export function plutilTargets(words: readonly string[]): PlistToolTarget[] {
  let mode: 'read' | 'write' = 'read';
  let out: string | null = null;
  const files: string[] = [];
  let i = 0;
  let endOfOptions = false;
  // The operation's own arguments: keypath and fmt words, and the typed value.
  const skip = (n: number) => { i += n; };
  while (i < words.length) {
    const w = words[i]!;
    i += 1;
    if (endOfOptions || !w.startsWith('-') || w === '-') {
      if (w !== '-') files.push(w);
      continue;
    }
    if (w === '--') { endOfOptions = true; continue; }
    if (PLUTIL_WRITES.has(w)) {
      mode = 'write';
      // -insert/-replace/-remove take a keypath; -convert/-create take a format.
      skip(1);
      if (w === '-insert' || w === '-replace') {
        const type = words[i];
        if (type && PLUTIL_TYPED.has(type)) skip(2);
        else if (type && PLUTIL_UNTYPED.has(type)) skip(1);
      }
      continue;
    }
    if (PLUTIL_READS.has(w)) {
      if (w === '-extract') skip(2);
      else if (w === '-type') skip(1);
      continue;
    }
    if (w === '-expect') { skip(1); continue; }
    if (w === '-o') { out = words[i] ?? null; skip(1); continue; }
    if (w === '-e') { skip(1); continue; }
    // -s, -r, -n, -append, -header and anything else take no value.
  }
  // `-o path`: the result goes there (`-o -`: to standard output) and the named files are only read.
  if (out !== null) return [...files.map((path) => ({ path, access: 'read' as const })), ...(out !== '-' ? [{ path: out, access: 'write' as const }] : [])];
  return files.map((path) => ({ path, access: mode }));
}

const PLISTBUDDY_CHANGES = /^\s*(?:set|add|copy|delete|merge|import|clear|save)\b/i;

/** The files a `PlistBuddy` command line reads or writes. */
export function plistBuddyTargets(words: readonly string[]): PlistToolTarget[] {
  const commands: string[] = [];
  const operands: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    if (w === '-c') { commands.push(words[i + 1] ?? ''); i += 1; continue; }
    if (/^-[xh]+$/.test(w)) continue;
    operands.push(w);
  }
  const file = operands[operands.length - 1];
  if (file === undefined) return [];
  // Interactive (no -c): the commands come from standard input.
  const writes = commands.length === 0 || commands.some((c) => PLISTBUDDY_CHANGES.test(c));
  const out: PlistToolTarget[] = [{ path: file, access: writes ? 'write' : 'read' }];
  for (const c of commands) {
    const m = /^\s*(merge)\s+(\S+)/i.exec(c) ?? /^\s*(import)\s+\S+\s+(\S+)/i.exec(c);
    if (m) out.push({ path: m[2]!, access: 'read' });
  }
  return out;
}

const DEFAULTS_CHANGES = new Set(['write', 'delete', 'delete-all', 'rename', 'import']);

/** A `defaults` domain that names a file: a path (absolute, home-relative or with a separator), as the file it is. */
function domainFile(domain: string): string | null {
  if (!/^(?:\/|~|\.{1,2}\/)/.test(domain) && !domain.includes('/')) return null;
  return /\.plist$/i.test(domain) ? domain : `${domain}.plist`;
}

/** The files a `defaults` command line reads or writes. */
export function defaultsTargets(words: readonly string[]): PlistToolTarget[] {
  let i = 0;
  while (i < words.length) {
    const w = words[i]!;
    if (w === '-currentHost' || w === '-verbose') i += 1;
    else if (w === '-host' || w === '-container') i += 2;
    else break;
  }
  const command = (words[i] ?? '').toLowerCase();
  const domain = words[i + 1];
  if (!domain || domain === '-app' || domain === '-g' || domain === '-globalDomain') return [];
  const file = domainFile(domain);
  const out: PlistToolTarget[] = [];
  if (file) out.push({ path: file, access: DEFAULTS_CHANGES.has(command) ? 'write' : 'read' });
  if (command === 'import' && words[i + 2] && words[i + 2] !== '-') out.push({ path: words[i + 2]!, access: 'read' });
  if (command === 'export' && words[i + 2] && words[i + 2] !== '-') out.push({ path: words[i + 2]!, access: 'write' });
  return out;
}
