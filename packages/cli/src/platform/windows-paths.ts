/**
 * Windows path spellings.
 *
 * NTFS paths are case-insensitive, and one folder has several spellings:
 * `C:\Users\Ada`, `c:/users/ada` and, in Claude Code's Git Bash shell (to be
 * confirmed by the capture), `/c/Users/Ada`. Pure and total: string work only, so the hook graph may import it and the
 * tests run it on any host. A path is "Windows-shaped" when it starts with a
 * drive (`C:\` or `C:/`) or is a UNC path (`\\server\share`); a POSIX home
 * from the account database never is, so the helpers never change POSIX
 * behaviour.
 */

/** A drive (`C:\`, `c:/`) or UNC (`\\server\share`) path. */
export function isWindowsPath(p: string): boolean {
  return /^[A-Za-z]:[\\/]/.test(p) || /^\\\\[^\\/]/.test(p);
}

/** `/c/Users/ada` (Git Bash, MSYS2, Cygwin's /cygdrive aside) as `C:\Users\ada`; null for any other form. */
export function fromGitBashPath(p: string): string | null {
  const m = /^\/([A-Za-z])(?:\/(.*))?$/.exec(p);
  if (!m) return null;
  const rest = (m[2] ?? '').replace(/\/+/g, '\\').replace(/\\+$/, '');
  return `${m[1]!.toUpperCase()}:\\${rest}`;
}

interface Parsed {
  /** `c:` or `\\server\share`, lower case. */
  root: string;
  segments: string[];
  drive: string | null;
}

function parse(p: string): Parsed | null {
  const gitBash = fromGitBashPath(p);
  const s = gitBash ?? p;
  if (/^[A-Za-z]:[\\/]/.test(s) || /^[A-Za-z]:$/.test(s)) {
    const drive = s[0]!.toUpperCase();
    return { root: `${drive.toLowerCase()}:`, drive, segments: s.slice(2).split(/[\\/]+/).filter((x) => x !== '' && x !== '.') };
  }
  const unc = /^\\\\([^\\/]+)[\\/]+([^\\/]+)(.*)$/.exec(s);
  if (unc) return { root: `\\\\${unc[1]!.toLowerCase()}\\${unc[2]!.toLowerCase()}`, drive: null, segments: unc[3]!.split(/[\\/]+/).filter((x) => x !== '' && x !== '.') };
  return null;
}

/**
 * The comparison key of a Windows path: lower case, `\` separators, the
 * drive letter normalised, `.` segments and trailing separators dropped,
 * `..` applied. Null for a path that is not Windows-shaped (nor Git Bash).
 */
export function windowsPathKey(p: string): string | null {
  const parsed = parse(p);
  if (!parsed) return null;
  const out: string[] = [];
  for (const seg of parsed.segments) {
    if (seg === '..') out.pop();
    else out.push(seg.toLowerCase());
  }
  return out.length ? `${parsed.root}\\${out.join('\\')}` : `${parsed.root}\\`;
}

/** Whether two spellings name the same Windows path (case, separators, drive letter, Git Bash form). */
export function sameWindowsPath(a: string, b: string): boolean {
  const ka = windowsPathKey(a);
  return ka !== null && ka === windowsPathKey(b);
}

/** Whether `child` is `parent` or under it, as Windows compares paths. */
export function isUnderWindowsPath(child: string, parent: string): boolean {
  const c = windowsPathKey(child);
  const p = windowsPathKey(parent);
  if (c === null || p === null) return false;
  if (c === p) return true;
  return c.startsWith(p.endsWith('\\') ? p : `${p}\\`);
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** What may follow a home path inside a longer string, as the POSIX `tildeAll` allows. */
const AFTER = `(?=$|[\\\\/"'\\s:;,)\\]}])`;

/**
 * A pattern for every spelling of the Windows home `home`: the drive form
 * with either separator (and runs of them, as JSON escapes `\` as `\\`), and
 * the Git Bash form `/c/…`. Case-insensitive. Null when `home` is not a
 * Windows path, or is a drive root (which would match every path).
 */
export function windowsHomePattern(home: string): string | null {
  const parsed = parse(home);
  if (!parsed || parsed.segments.length === 0 || parsed.segments.includes('..')) return null;
  const segs = parsed.segments.map(escape).join('[\\\\/]+');
  if (parsed.drive) {
    // The drive form, not inside a longer token (`XC:\…`); the Git Bash form only at the start of a word, so a
    // WSL path such as `/mnt/c/Users/ada` is left alone.
    const drive = `(?<![A-Za-z0-9])${parsed.drive}:[\\\\/]+${segs}`;
    const gitBash = `(?<=^|[\\s"'=(\\[{,;:|&<>])/${parsed.drive}/+${segs.replace(/\[\\\\\/\]\+/g, '/+')}`;
    return `(?:${drive}|${gitBash})${AFTER}`;
  }
  const uncRoot = parsed.root.slice(2).split('\\').map(escape).join('[\\\\/]+');
  return `(?<![A-Za-z0-9])[\\\\/]{2}${uncRoot}[\\\\/]+${segs}${AFTER}`;
}

/** `value` with every spelling of the Windows home `home` as `~` (the Windows form of the hook's `tildeAll`). */
export function tildeAllWindows(value: string, home: string): string {
  const pattern = windowsHomePattern(home);
  if (!pattern) return value;
  return value.replace(new RegExp(pattern, 'gi'), '~');
}

/** True when `text` holds a spelling of the Windows home `home` as a path. */
export function mentionsWindowsHome(text: string, home: string): boolean {
  const pattern = windowsHomePattern(home);
  return pattern !== null && new RegExp(pattern, 'i').test(text);
}

/**
 * `p` with a leading spelling of the Windows home `home` as `~` (`C:\Users\ada\x` and `/c/Users/ada/x` both give
 * `~` and the rest as written); unchanged when `p` does not start at home.
 */
export function windowsHomeRelative(p: string, home: string): string {
  const pattern = windowsHomePattern(home);
  if (!pattern) return p;
  const m = new RegExp(`^${pattern}`, 'i').exec(p);
  if (!m) return p;
  const rest = p.slice(m[0].length);
  return rest === '' ? '~' : `~${rest}`;
}
