/**
 * A fake Windows file system for the digest: an
 * in-memory tree keyed case-insensitively (`windowsPathKey`, as NTFS compares
 * paths), with junctions and symlinks that `realpath` follows, file identities
 * (volume serial number and file index) and a read log, so
 * `../../src/hook/ecd-windows.ts` and the Windows `governagents exec` run on
 * Linux and macOS. It implements `EcdFs` over Windows paths (`C:\x`), the
 * `base` that `gitBashFormFs` maps the digest's Git Bash form onto.
 *
 * Also here: a `.bunx` encoder that follows Bun's own (`BinLinkingShim.rs`,
 * oven-sh/bun at c1df64b): `[WSTR bin_path][u16 '"'][u16 0](shebang)[u16 flags]`.
 */
import type { EcdFs, EcdStat } from '../../src/hook/ecd';
import { windowsPathKey } from '../../src/platform/windows-paths';

interface Node {
  kind: 'file' | 'dir';
  /** The spelling the path was created with (what `realpath` gives back). */
  path: string;
  bytes: Uint8Array;
  ino: bigint;
  mtimeMs: number;
  /** A junction or symlink: where it points. */
  link?: string;
}

const keyOf = (p: string): string => {
  const k = windowsPathKey(p);
  if (k === null) throw new Error(`fake-windows-fs: not a Windows path: ${p}`);
  return k;
};
const split = (p: string): { root: string; segs: string[] } => {
  const m = /^([A-Za-z]):[\\/]*(.*)$/.exec(p);
  if (!m) throw new Error(`fake-windows-fs: only drive paths: ${p}`);
  return { root: `${m[1]!.toUpperCase()}:\\`, segs: m[2]!.split(/[\\/]+/).filter((s) => s && s !== '.') };
};
const join = (dir: string, name: string) => (dir.endsWith('\\') ? `${dir}${name}` : `${dir}\\${name}`);

export class FakeWindowsFs implements EcdFs {
  private readonly nodes = new Map<string, Node>();
  private nextIno = 1_000n;
  private clock = 1_700_000_000_000;
  /** The volume serial number every file reports as `dev`. */
  readonly volume = 305_419_896n;
  /** Every path a read touched (`readFile`, `readBytes`, `readHead`). */
  readonly reads: string[] = [];

  constructor() {
    this.nodes.set(keyOf('C:\\'), { kind: 'dir', path: 'C:\\', bytes: new Uint8Array(), ino: this.nextIno++, mtimeMs: this.clock });
  }

  /** A folder (and its parents). */
  dir(p: string): this {
    const { root, segs } = split(p);
    let cur = root;
    for (const s of segs) {
      cur = join(cur, s);
      if (!this.nodes.has(keyOf(cur))) this.nodes.set(keyOf(cur), { kind: 'dir', path: cur, bytes: new Uint8Array(), ino: this.nextIno++, mtimeMs: this.clock });
    }
    return this;
  }

  /** A file with `content` (the folders above it created); rewriting keeps the file's index and moves its time. */
  file(p: string, content: string | Uint8Array): this {
    const { root, segs } = split(p);
    if (segs.length > 1) this.dir(`${root}${segs.slice(0, -1).join('\\')}`);
    const bytes = typeof content === 'string' ? new Uint8Array(Buffer.from(content, 'utf8')) : content;
    const old = this.nodes.get(keyOf(p));
    this.clock += 1_000;
    this.nodes.set(keyOf(p), { kind: 'file', path: old?.path ?? p, bytes, ino: old?.ino ?? this.nextIno++, mtimeMs: this.clock });
    return this;
  }

  /** A junction (or a directory symlink) at `p` pointing at `target`. */
  link(p: string, target: string): this {
    const { root, segs } = split(p);
    if (segs.length > 1) this.dir(`${root}${segs.slice(0, -1).join('\\')}`);
    this.nodes.set(keyOf(p), { kind: 'dir', path: p, bytes: new Uint8Array(), ino: this.nextIno++, mtimeMs: this.clock, link: target });
    return this;
  }

  remove(p: string): this {
    this.nodes.delete(keyOf(p));
    return this;
  }

  /** The node's real path with every link followed, in the spelling it was created with; null when missing. */
  private resolve(p: string, depth = 0): string | null {
    if (depth > 16) return null;
    let parts: { root: string; segs: string[] };
    try { parts = split(p); } catch { return null; }
    let cur = parts.root;
    for (const s of parts.segs) {
      if (s === '..') { const up = cur.replace(/\\[^\\]+$/, ''); cur = /^[A-Z]:$/.test(up) ? `${up}\\` : up; continue; }
      const node = this.nodes.get(keyOf(join(cur, s)));
      if (!node) return null;
      if (node.link) {
        const t = this.resolve(node.link, depth + 1);
        if (!t) return null;
        cur = t;
      } else cur = node.path;
    }
    return cur;
  }

  private node(p: string): Node | null {
    const r = this.resolve(p);
    return r ? this.nodes.get(keyOf(r)) ?? null : null;
  }

  readFile(p: string, maxBytes: number): string | null {
    this.reads.push(p);
    const n = this.node(p);
    return n && n.kind === 'file' && n.bytes.length <= maxBytes ? Buffer.from(n.bytes).toString('utf8') : null;
  }

  readBytes(p: string, maxBytes: number): Uint8Array | null {
    this.reads.push(p);
    const n = this.node(p);
    return n && n.kind === 'file' && n.bytes.length <= maxBytes ? n.bytes.slice() : null;
  }

  readHead(p: string, count: number): Uint8Array | null {
    this.reads.push(p);
    const n = this.node(p);
    return n && n.kind === 'file' ? n.bytes.slice(0, count) : null;
  }

  realpath(p: string): string | null {
    return this.resolve(p);
  }

  stat(p: string): EcdStat | null {
    const n = this.node(p);
    if (!n) return null;
    return { kind: n.kind, dev: this.volume.toString(), ino: n.ino.toString(), size: n.bytes.length, mtimeMs: n.mtimeMs, mode: n.kind === 'dir' ? 0o40777 : 0o100666 };
  }

  listDir(p: string): string[] | null {
    const r = this.resolve(p);
    if (!r) return null;
    const k = keyOf(r);
    const prefix = k.endsWith('\\') ? k : `${k}\\`;
    return [...this.nodes.values()].filter((n) => { const nk = keyOf(n.path); return nk.startsWith(prefix) && !nk.slice(prefix.length).includes('\\') && nk !== k; }).map((n) => n.path.slice(n.path.lastIndexOf('\\') + 1)).slice(0, 1_024);
  }
}

/**
 * A `.bunx` file as Bun's encoder writes it: the target relative to the parent of the shim's directory (`binPath`,
 * UTF-16LE), then `"` and a NUL, then for a shebang the launcher, a space, the two lengths (u32) and the flags (u16:
 * is_node_or_bun, is_node, has_shebang, is_absolute_target, then the 12-bit version tag, V5 = 2739).
 */
export function encodeBunx(binPath: string, opts: { launcher?: string; absolute?: boolean; version?: number } = {}): Uint8Array {
  const path16 = Buffer.from(binPath, 'utf16le');
  const parts: Buffer[] = [path16, Buffer.from('"\0', 'utf16le')];
  const launcher = opts.launcher;
  const isNodeOrBun = launcher !== undefined && /^(?:node|bun)\b/.test(launcher);
  const isNode = launcher !== undefined && /^node(?: |$)/.test(launcher);
  if (launcher !== undefined) {
    const l16 = Buffer.from(`${launcher} `, 'utf16le');
    parts.push(l16);
    const lens = Buffer.alloc(8);
    lens.writeUInt32LE(path16.length, 0);
    lens.writeUInt32LE(l16.length, 4);
    parts.push(lens);
  }
  const flags = Buffer.alloc(2);
  flags.writeUInt16LE((isNodeOrBun ? 1 : 0) | (isNode ? 2 : 0) | (launcher !== undefined ? 4 : 0) | (opts.absolute ? 8 : 0) | ((opts.version ?? 2739) << 4), 0);
  parts.push(flags);
  return new Uint8Array(Buffer.concat(parts));
}
