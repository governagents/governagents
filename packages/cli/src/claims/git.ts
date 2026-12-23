/** The commit a folder is on and its GitHub repository, read from Git's files; no Git process is started. */
import { readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';

const SHA = /^[0-9a-f]{40}$/;
const read = (file: string, max = 4_000_000): string | null => {
  try { return statSync(file).size > max ? null : readFileSync(file, 'utf8'); } catch { return null; }
};

export interface GitPlace { root: string; sha: string | null; /** `owner/name`, for a GitHub remote only. */ repo: string | null }

/** `owner/name` of a github.com remote, however it is written; null for any other. Pure. */
export function githubRepoOf(url: string): string | null {
  const m = /^(?:https?:\/\/(?:[^@/]+@)?github\.com\/|(?:ssh:\/\/)?git@github\.com[:/])([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?$/.exec(url.trim());
  return m ? `${m[1]}/${m[2]}` : null;
}

export function gitPlace(cwd: string): GitPlace | null {
  let root = path.resolve(cwd);
  let dir: string | null = null;
  for (let up = 0; up < 64 && !dir; up += 1) {
    const dot = path.join(root, '.git');
    try {
      if (statSync(dot).isDirectory()) dir = dot;
      else { const link = /^gitdir:\s*(.+)\s*$/m.exec(read(dot) ?? '')?.[1]; if (link) dir = path.resolve(root, link.trim()); }
    } catch { /* look one folder up */ }
    if (dir) break;
    const parent = path.dirname(root);
    if (parent === root) return null;
    root = parent;
  }
  if (!dir) return null;
  const common = path.resolve(dir, read(path.join(dir, 'commondir'))?.trim() || '.');
  const head = read(path.join(dir, 'HEAD'))?.trim() ?? '';
  const ref = /^ref:\s*(refs\/[A-Za-z0-9/._+@-]+)$/.exec(head)?.[1];
  let sha: string | null = SHA.test(head) ? head : null;
  if (ref && !ref.includes('..')) {
    const loose = [dir, common].map((d) => read(path.join(d, ref))?.trim() ?? '').find((s) => SHA.test(s));
    const packed = loose ? null : (read(path.join(common, 'packed-refs')) ?? '').split('\n').find((l) => l.endsWith(` ${ref}`))?.slice(0, 40);
    sha = loose ?? (packed && SHA.test(packed) ? packed : null);
  }
  const config = read(path.join(common, 'config')) ?? '';
  const url = /\[remote "origin"\][^[]*?\n\s*url\s*=\s*(\S+)/.exec(config)?.[1];
  return { root, sha, repo: url ? githubRepoOf(url) : null };
}
