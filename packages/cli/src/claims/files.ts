/**
 * The files a "changed" claim names, looked at on this computer. Only counts and one time leave it: how many were
 * found or are missing, and when the oldest was last written.
 */
import { readdirSync, statSync } from 'node:fs';
import * as path from 'node:path';

const SKIP = new Set(['.git', 'node_modules', '.next', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__', '.turbo', 'vendor']);
export const FILE_SEARCH_MAX = 20_000;
export const FILE_SEARCH_MS = 400;

export interface ClaimedFiles { named: number; missing: number; oldestChangeAt: string | null }

const writtenAt = (file: string): number | null => { try { const s = statSync(file); return s.isFile() ? s.mtimeMs : null; } catch { return null; } };

/**
 * Agents often shorten a path, so a name that is not at the folder or the project's root is searched for by its ending.
 * A name the search could not settle in time is left out: it counts neither as found nor as missing.
 */
export function lookAtClaimedFiles(names: readonly string[], cwd: string, root: string, opts: { max?: number; ms?: number } = {}): ClaimedFiles | null {
  const times: number[] = [];
  const open: string[] = [];
  for (const name of new Set(names)) {
    const at = (path.isAbsolute(name) ? [name] : [path.resolve(cwd, name), path.resolve(root, name)]).map(writtenAt).find((t) => t !== null);
    if (at !== undefined && at !== null) times.push(at);
    else open.push(name.replace(/^\.\//, ''));
  }
  let missing = 0;
  if (open.length) {
    const found = new Map<string, number>();
    const stopAt = Date.now() + (opts.ms ?? FILE_SEARCH_MS);
    const queue = [root];
    let seen = 0;
    let whole = true;
    while (queue.length && whole) {
      const dir = queue.pop()!;
      let entries: import('node:fs').Dirent[] = [];
      try { entries = readdirSync(dir, { withFileTypes: true }); } catch { continue; }
      for (const e of entries) {
        seen += 1;
        if (seen > (opts.max ?? FILE_SEARCH_MAX) || Date.now() > stopAt) { whole = false; break; }
        const full = path.join(dir, e.name);
        if (e.isDirectory()) { if (!SKIP.has(e.name)) queue.push(full); continue; }
        for (const name of open) if (full.endsWith(`${path.sep}${name}`)) found.set(name, Math.max(found.get(name) ?? 0, writtenAt(full) ?? 0));
      }
    }
    times.push(...found.values());
    if (whole) missing = open.length - found.size;
  }
  const named = times.length + missing;
  return named ? { named, missing, oldestChangeAt: times.length ? new Date(Math.min(...times)).toISOString() : null } : null;
}
