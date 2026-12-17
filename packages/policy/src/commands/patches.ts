/**
 * Patch and file-tool targets.
 *
 * The files a call changes, read from what the tool was given:
 *
 *   - `apply_patch` envelopes (Codex's format, which Copilot's agent mode
 *     also uses): `*** Add File:`, `*** Update File:` (with `*** Move to:`)
 *     and `*** Delete File:` between `*** Begin Patch` and `*** End Patch`;
 *   - unified diffs (`git apply`, `patch`): `diff --git`, `---`/`+++`,
 *     `rename from`/`rename to`, `/dev/null` for an added or deleted file;
 *   - Write, Edit, MultiEdit and NotebookEdit, Read and Grep, and deletes:
 *     the path field the runtime sends (`file_path`, `filePath`,
 *     `notebook_path`, `path`, `target_file`, …).
 *
 * `patchTargetsFromText` and `fileToolTargets` return `FileTarget`s, which
 * `paths.ts` classifies into `resource.file.*` and risk ids
 * (`agent.config-tamper`, `git.hooks-write`, `persistence.write`,
 * `iac.state-overwrite`, …). An `apply_patch` call whose targets cannot be
 * read is reported as unreadable, and the classifier raises `shell.opaque`
 * for it: a patch nobody can read is never an allow.
 *
 * Pure: imports only types, so `@swayantra/policy/commands` stays free of
 * Cedar.
 */
import type { ToolFamily } from '../contract';
import type { FileAccess, FileTarget } from './paths';

/** At most this many targets are read from one patch; more is unreadable. */
export const MAX_PATCH_TARGETS = 256;
/** Patch text longer than this is not read: unreadable. */
export const MAX_PATCH_BYTES = 4_194_304;

export interface PatchTargets {
  /** True when the text was read as a patch with at least one target. */
  ok: boolean;
  targets: FileTarget[];
  /** Why it could not be read, when `ok` is false. */
  error: string;
  /** `apply_patch` (the envelope) or `diff` (a unified diff). */
  format: 'apply_patch' | 'diff' | '';
}

const BEGIN = /^\*\*\* Begin Patch\s*$/;
const END = /^\*\*\* End Patch\s*$/;
const ENVELOPE_OP = /^\*\*\* (Add|Update|Delete) File:\s*(.+?)\s*$/;
const MOVE_TO = /^\*\*\* Move to:\s*(.+?)\s*$/;

function target(path: string, access: FileAccess, source: string): FileTarget {
  // Patch paths are literal: no shell expands them.
  return { path, access, source, literal: true };
}

function envelopeTargets(lines: readonly string[], start: number): PatchTargets {
  const targets: FileTarget[] = [];
  let ended = false;
  let last: FileTarget | undefined;
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (END.test(line)) {
      ended = true;
      break;
    }
    // The target limit is checked on the `***` lines alone, so the hook's patch skeleton (which keeps
    // only those) reads exactly as the whole patch does.
    const tooMany = (): PatchTargets => ({ ok: false, targets: targets.slice(0, MAX_PATCH_TARGETS), error: `more than ${MAX_PATCH_TARGETS} files`, format: 'apply_patch' });
    const op = ENVELOPE_OP.exec(line);
    if (op) {
      const access: FileAccess = op[1] === 'Delete' ? 'delete' : 'write';
      last = target(op[2]!, access, `apply_patch ${op[1]!.toLowerCase()}`);
      targets.push(last);
      if (targets.length > MAX_PATCH_TARGETS) return tooMany();
      continue;
    }
    const mv = MOVE_TO.exec(line);
    if (mv && last && last.source === 'apply_patch update') {
      // The file moves: the old path goes away and the new one is written.
      last.access = 'delete';
      last.source = 'apply_patch move';
      targets.push(target(mv[1]!, 'write', 'apply_patch move'));
      if (targets.length > MAX_PATCH_TARGETS) return tooMany();
      continue;
    }
    if (line.startsWith('*** ') && !/^\*\*\* End of File\s*$/.test(line)) {
      return { ok: false, targets, error: `unknown patch line: ${line.slice(0, 80)}`, format: 'apply_patch' };
    }
  }
  if (!ended) return { ok: false, targets, error: 'no *** End Patch line', format: 'apply_patch' };
  if (!targets.length) return { ok: false, targets, error: 'no file in the patch', format: 'apply_patch' };
  return { ok: true, targets, error: '', format: 'apply_patch' };
}

function diffPath(spec: string): string | undefined {
  let p = spec.replace(/\t.*$/, '').trim();
  if (p.startsWith('"') && p.endsWith('"') && p.length > 1) p = p.slice(1, -1);
  if (p === '/dev/null' || p === '') return undefined;
  return p.replace(/^[ab]\//, '');
}

const HUNK = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/;

/**
 * The lines of a unified diff outside its hunks, the `@@` headers left out: from an
 * `@@ -a,b +c,d @@` header (a count left out is 1) the next `b` old lines (`-` and ` `) and `d` new lines (`+` and
 * ` `) are content whatever follows their first character, as `git apply` and `patch` count them, so a removed
 * `-- comment` (`--- comment`) or an added `++ x` (`+++ x`) is never read as a file header; an empty line is a context
 * line, and `\ No newline at end of file` belongs to the hunk. A line that cannot be content (its count is spent, or it
 * starts with anything else) ends the hunk and is read as a header again. `diffTargets` reads these lines and the
 * hook's patch skeleton (`patchSkeleton` in `@swayantra/connectors/hooks`) keeps their header lines, so both read the
 * same targets.
 */
export function diffLinesOutsideHunks(lines: readonly string[]): string[] {
  const out: string[] = [];
  let oldLeft = 0;
  let newLeft = 0;
  for (const line of lines) {
    if (oldLeft > 0 || newLeft > 0) {
      const c = line[0];
      if (line === '' || c === ' ') {
        if (oldLeft > 0 && newLeft > 0) { oldLeft -= 1; newLeft -= 1; continue; }
      } else if (c === '-') {
        if (oldLeft > 0) { oldLeft -= 1; continue; }
      } else if (c === '+') {
        if (newLeft > 0) { newLeft -= 1; continue; }
      } else if (c === '\\') continue;
      // Not a content line of this hunk: the hunk ends here.
      oldLeft = 0;
      newLeft = 0;
    }
    const h = HUNK.exec(line);
    if (h) {
      oldLeft = h[1] === undefined ? 1 : Number(h[1]);
      newLeft = h[2] === undefined ? 1 : Number(h[2]);
      continue;
    }
    out.push(line);
  }
  return out;
}

/** True when a line outside a hunk is one `diffTargets` reads (`diff --git`, `--- `, `+++ `, `rename from/to`, `deleted file mode`). */
export function isDiffHeaderLine(line: string): boolean {
  return /^diff --git /.test(line) || line.startsWith('--- ') || line.startsWith('+++ ') || /^rename (?:from|to) /.test(line) || /^deleted file mode /.test(line);
}

/**
 * The lines of a patch its reader reads, and nothing else (the hook's `patchSkeleton`): for an
 * `apply_patch` envelope (a `*** Begin Patch` line anywhere, as `patchTargetsFromText` decides it), its `*** ` lines
 * from that line through the first `*** End Patch` (every content line starts with `+`, `-`, ` ` or `@@`, and the
 * reader skips them); for a unified diff, the header lines outside its hunks (`diffLinesOutsideHunks`,
 * `isDiffHeaderLine`). `patchTargetsFromText` reads the same targets, or the same error, from them as from the text.
 */
export function patchHeaderLines(text: string): string[] {
  const lines = text.split(/\r?\n/);
  const begin = lines.findIndex((l) => BEGIN.test(l));
  if (begin < 0) return diffLinesOutsideHunks(lines).filter(isDiffHeaderLine);
  const kept: string[] = [];
  for (let i = begin; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.startsWith('*** ')) kept.push(line);
    if (i > begin && END.test(line)) break;
  }
  return kept;
}

function diffTargets(lines: readonly string[]): PatchTargets {
  const seen = new Map<string, FileTarget>();
  const put = (path: string | undefined, access: FileAccess) => {
    if (!path) return;
    const existing = seen.get(path);
    if (existing) {
      if (access === 'delete') existing.access = 'delete';
      return;
    }
    if (seen.size >= MAX_PATCH_TARGETS) return;
    seen.set(path, target(path, access, 'diff'));
  };
  let minus: string | undefined;
  let minusNull = false;
  let current: string | undefined;
  // Only the lines outside the hunks are headers (an in-hunk `--- x` is a removed `-- x`).
  for (const line of diffLinesOutsideHunks(lines)) {
    const git = /^diff --git (\S+) (\S+)\s*$/.exec(line);
    if (git) {
      current = diffPath(git[2]!);
      put(diffPath(git[1]!), 'write');
      put(current, 'write');
      continue;
    }
    if (line.startsWith('--- ')) {
      minus = diffPath(line.slice(4));
      minusNull = minus === undefined;
      continue;
    }
    if (line.startsWith('+++ ')) {
      const plus = diffPath(line.slice(4));
      if (plus === undefined) put(minus, 'delete');
      else {
        put(plus, 'write');
        if (!minusNull && minus && minus !== plus) put(minus, 'write');
      }
      minus = undefined;
      continue;
    }
    const ren = /^rename (from|to) (.+?)\s*$/.exec(line);
    if (ren) {
      put(ren[2]!, ren[1] === 'from' ? 'delete' : 'write');
      continue;
    }
    if (/^deleted file mode /.test(line)) put(current, 'delete');
  }
  const targets = [...seen.values()];
  if (!targets.length) return { ok: false, targets, error: 'no file in the diff', format: '' };
  return { ok: true, targets, error: '', format: 'diff' };
}

/**
 * The files a patch changes: an `apply_patch` envelope, or else a unified
 * diff. `ok: false` when the text is neither, or an envelope is malformed
 * (an unknown `***` line, no end line, no file), or it is too large.
 */
export function patchTargetsFromText(text: string): PatchTargets {
  if (typeof text !== 'string') return { ok: false, targets: [], error: 'not text', format: '' };
  if (text.length > MAX_PATCH_BYTES) return { ok: false, targets: [], error: `longer than ${MAX_PATCH_BYTES} bytes`, format: '' };
  const lines = text.split(/\r?\n/);
  const begin = lines.findIndex((l) => BEGIN.test(l));
  if (begin >= 0) return envelopeTargets(lines, begin);
  return diffTargets(lines);
}

/** One `*** Add File` of an `apply_patch` envelope and its body. */
export interface PatchAddedFile {
  /** The path as the patch names it. */
  path: string;
  /**
   * The new file's text: each body line with its `+` removed, each followed by a newline (an empty body is an empty
   * file). `null` when a body line does not start with `+`: the body is unparsed, and an agent definition written
   * that way escalates.
   */
  text: string | null;
}

/**
 * The Add File bodies of an `apply_patch` envelope, for the server's inspection
 * of an agent definition a Codex patch adds. `null` when the text is not an envelope `patchTargetsFromText` reads in
 * full (`ok`), so a patch whose targets cannot be read never yields a body.
 */
export function patchAddedFiles(text: string): PatchAddedFile[] | null {
  const r = patchTargetsFromText(text);
  if (!r.ok || r.format !== 'apply_patch') return null;
  const lines = text.split(/\r?\n/);
  const begin = lines.findIndex((l) => BEGIN.test(l));
  const out: PatchAddedFile[] = [];
  let current: { path: string; lines: string[]; ok: boolean } | undefined;
  const close = (): void => {
    if (current) out.push({ path: current.path, text: current.ok ? current.lines.map((l) => `${l}\n`).join('') : null });
    current = undefined;
  };
  for (let i = begin + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (END.test(line)) break;
    // `*** End of File` belongs to an Update's hunks; inside an Add File body it is not a `+` line, so the body is unparsed.
    if (current && /^\*\*\* End of File\s*$/.test(line)) {
      current.ok = false;
      continue;
    }
    const op = ENVELOPE_OP.exec(line);
    if (op || MOVE_TO.test(line) || line.startsWith('*** ')) {
      close();
      if (op && op[1] === 'Add') current = { path: op[2]!, lines: [], ok: true };
      continue;
    }
    if (!current) continue;
    if (line.startsWith('+')) current.lines.push(line.slice(1));
    else current.ok = false;
  }
  close();
  return out;
}

/** Path fields the runtimes send for file tools (Claude Code, Cursor, Codex, Copilot), in the order they are tried. */
export const FILE_PATH_FIELDS = ['file_path', 'filePath', 'notebook_path', 'notebookPath', 'target_file', 'targetFile', 'path', 'filename', 'file'] as const;
/** List fields holding several paths. */
export const FILE_PATHS_FIELDS = ['paths', 'filePaths', 'files'] as const;
/** Fields that may hold an `apply_patch` envelope or a diff. */
export const PATCH_FIELDS = ['patch', 'input', 'command', 'diff'] as const;

/** Tools of the `file.read` family that list names without reading content. */
export const LISTING_TOOLS: ReadonlySet<string> = new Set(['Glob', 'LS', 'list_dir', 'listDirectory', 'file_search']);
/** Tools of the `file.read` family that search the content of every file under a directory (a search of `~/.swayantra` reads its keys). */
export const CONTENT_SEARCH_TOOLS: ReadonlySet<string> = new Set(['Grep', 'grep', 'grep_search', 'search_file_content', 'searchFileContent']);
/** Tool names that take a patch. */
export const PATCH_TOOLS: ReadonlySet<string> = new Set(['apply_patch', 'applyPatch', 'ApplyPatch']);

export interface FileToolInput {
  family: ToolFamily;
  /** The runtime's raw tool name (`Write`, `Edit`, `apply_patch`, …). */
  toolName: string;
  /** The tool's normalised arguments (`HookEventV2.args`). */
  args: Readonly<Record<string, unknown>>;
  /** The tool input exactly as received (`HookEventV2.rawInput`), for a patch sent as a bare string. */
  rawInput?: unknown;
}

export interface FileToolTargets {
  targets: FileTarget[];
  /** Why some targets cannot be read; the classifier raises `shell.opaque`. */
  unreadable: string[];
}

function accessFor(family: ToolFamily): FileAccess | undefined {
  if (family === 'file.read') return 'read';
  if (family === 'file.write') return 'write';
  if (family === 'file.delete') return 'delete';
  return undefined;
}

/**
 * The targets of a file tool call: a patch tool's envelope, or the path
 * fields with the family's access (`file.read` reads, `file.write` writes,
 * `file.delete` deletes). A `file.write` or `file.delete` call that names no
 * path, and a patch that does not parse, are unreadable.
 */
export function fileToolTargets(input: FileToolInput): FileToolTargets {
  const out: FileToolTargets = { targets: [], unreadable: [] };
  const args = input.args ?? {};
  const patchText = (): string | undefined => {
    for (const f of PATCH_FIELDS) {
      const v = args[f];
      if (typeof v === 'string' && v.trim()) return v;
    }
    return typeof input.rawInput === 'string' ? input.rawInput : undefined;
  };
  const text = patchText();
  const isPatch = PATCH_TOOLS.has(input.toolName) || (text !== undefined && /^\*\*\* Begin Patch\s*$/m.test(text));
  if (isPatch) {
    if (text === undefined) {
      out.unreadable.push(`${input.toolName || 'patch'}: no patch text`);
      return out;
    }
    const r = patchTargetsFromText(text);
    out.targets.push(...r.targets.map((t) => ({ ...t, source: `${input.toolName || 'apply_patch'} ${t.source.replace(/^apply_patch /, '')}`.trim() })));
    if (!r.ok) out.unreadable.push(`${input.toolName || 'patch'}: ${r.error}`);
    return out;
  }
  const access = accessFor(input.family);
  if (!access) return out;
  if (access === 'read' && LISTING_TOOLS.has(input.toolName)) return out;
  const paths: string[] = [];
  for (const f of FILE_PATH_FIELDS) {
    const v = args[f];
    if (typeof v === 'string' && v) {
      paths.push(v);
      break;
    }
  }
  for (const f of FILE_PATHS_FIELDS) {
    const v = args[f];
    if (Array.isArray(v)) for (const x of v) if (typeof x === 'string' && x) paths.push(x);
  }
  const search = access === 'read' && CONTENT_SEARCH_TOOLS.has(input.toolName);
  for (const p of paths) out.targets.push({ path: p, access, source: input.toolName || input.family, literal: true, ...(search ? { recursive: true } : {}) });
  if (!paths.length && access !== 'read') out.unreadable.push(`${input.toolName || input.family}: no file path`);
  return out;
}
