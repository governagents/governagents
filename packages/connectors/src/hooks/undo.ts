/**
 * The copy of a project the hook saves before a risky command: its settings, shared by the command line tool and the
 * control plane, and what the hook reports about it. Pure.
 */

export interface UndoSettings {
  /** Whether a copy is saved before a risky command. */
  enabled: boolean;
  /** Copies kept for each project; the oldest goes first. */
  keep: number;
  /** Disk the copies of every project may use together, in megabytes. */
  maxDiskMb: number;
  /** A copy that takes longer is given up, and the command carries on without one. */
  maxSeconds: number;
  /** Folder names left out at any depth: they can be made again from the project. */
  skip: string[];
}

export const UNDO_DEFAULTS: Readonly<UndoSettings> = Object.freeze({
  enabled: true,
  keep: 10,
  maxDiskMb: 5_120,
  maxSeconds: 10,
  skip: ['node_modules', '.venv', 'venv', '__pycache__', '.tox', '.gradle', '.next', '.nuxt', '.turbo'],
});

/** What a setting may be. The upper ends only keep a typing mistake out. */
export const UNDO_BOUNDS = Object.freeze({
  keep: Object.freeze({ min: 1, max: 1_000 }),
  maxDiskMb: Object.freeze({ min: 10, max: 10_485_760 }),
  maxSeconds: Object.freeze({ min: 1, max: 600 }),
  skip: 200,
});

export type UndoSettingsPatch = Partial<UndoSettings>;

const whole = (v: unknown, b: { min: number; max: number }): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= b.min && v <= b.max;
/** One folder name: no separator, not `.` or `..`, and never `.git`, whose history a copy is for. */
export const isSkipName = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 255 && !/[\\/\u0000-\u001f]/.test(v) && v !== '.' && v !== '..' && v !== '.git';

/** The values of `v` that read; anything else in it is left out. Total. */
export function undoSettingsFrom(v: unknown): UndoSettingsPatch {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return {};
  const r = v as Record<string, unknown>;
  const out: UndoSettingsPatch = {};
  if (typeof r.enabled === 'boolean') out.enabled = r.enabled;
  if (whole(r.keep, UNDO_BOUNDS.keep)) out.keep = r.keep;
  if (whole(r.maxDiskMb, UNDO_BOUNDS.maxDiskMb)) out.maxDiskMb = r.maxDiskMb;
  if (whole(r.maxSeconds, UNDO_BOUNDS.maxSeconds)) out.maxSeconds = r.maxSeconds;
  if (Array.isArray(r.skip)) out.skip = [...new Set(r.skip.filter(isSkipName))].slice(0, UNDO_BOUNDS.skip);
  return out;
}

/** The field that says whether the hook saved a copy of the project before a risky command. */
export const WIRE_UNDO_FIELD = 'swayantra_undo_copy';

/** Never a path, a file or the command: only what the person who decides needs to know. */
export type WireUndoCopy =
  | { v: 1; state: 'saved'; /** What `governagents undo <id>` takes. */ id: string; files: number; bytes: number; /** Folder names the settings leave out. */ leftOut?: string[]; /** Files that could not be read. */ unread?: number; /** The project's git history is kept outside its folder, so it is not in the copy. */ gitOutside?: boolean }
  | { v: 1; state: 'failed'; code: string; reason: string };

const COPY_ID_RE = /^\d{8}-\d{6}-[0-9a-f]{4}$/;
const CODE_RE = /^[a-z][a-z-]{0,39}$/;
const count = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
// eslint-disable-next-line no-control-regex
const plain = (v: unknown, max: number): v is string => typeof v === 'string' && v.length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v);

/** A `WireUndoCopy` from untrusted JSON, every field checked and anything else dropped; null when it does not read. Pure. */
export function parseWireUndoCopy(v: unknown): WireUndoCopy | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (r.v !== 1) return null;
  if (r.state === 'failed') return typeof r.code === 'string' && CODE_RE.test(r.code) && plain(r.reason, 200) ? { v: 1, state: 'failed', code: r.code, reason: r.reason } : null;
  if (r.state !== 'saved' || typeof r.id !== 'string' || !COPY_ID_RE.test(r.id) || !count(r.files) || !count(r.bytes)) return null;
  const leftOut = Array.isArray(r.leftOut) ? r.leftOut.filter((n): n is string => plain(n, 255)).slice(0, 20) : [];
  return { v: 1, state: 'saved', id: r.id, files: r.files, bytes: r.bytes, ...(leftOut.length ? { leftOut } : {}), ...(count(r.unread) && r.unread > 0 ? { unread: r.unread } : {}), ...(r.gitOutside === true ? { gitOutside: true } : {}) };
}
