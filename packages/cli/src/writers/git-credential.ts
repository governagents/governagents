import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, unlinkSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { shellQuote } from '../hook/exec-lease';
import { atomicWriteFile, refuseRootIntoUserHome, withFileLock, WriterError } from './common';
import type { WriterFs } from './fs';
import type { WriterEnv } from './types';
import { stateFile } from '../platform/state-dir';
import type { CredentialClientSource } from '@governagents/broker';

const START = '# BEGIN Govern Agents GitHub credentials\n';
const END = '# END Govern Agents GitHub credentials\n';
const hash = (s: string) => createHash('sha256').update(s).digest('hex');
function read(file: string): string | null {
  try {
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 * 1024) throw new WriterError('unsupported', `${file}: not a regular bounded config file`);
    return readFileSync(file, 'utf8');
  } catch (e) { if (e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT') return null; throw e; }
}
const quote = (s: string) => `"${s.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('\t', '\\t')}"`;
/** A Windows writer environment (the `windowsWriterFs`): the files go through the primitives. */
const winFs = (env: WriterEnv): WriterFs | null => (env.fs?.os === 'win32' ? env.fs : null);
const paths = (env: WriterEnv) => {
  const w = winFs(env);
  if (w) return { file: w.path.join(env.paths.home, '.gitconfig'), manifest: stateFile(env.paths.home, 'git-credential.json'), locks: stateFile(env.paths.home, 'locks') };
  return { file: join(env.paths.home, '.gitconfig'), manifest: stateFile(env.paths.home, 'git-credential.json'), locks: stateFile(env.paths.home, 'locks') };
};
/** A bounded regular file through the Windows writer layer; null when it does not exist. */
function readWin(fs: WriterFs, file: string): string | null {
  const st = fs.lstat(file);
  if (st === null) return null;
  if (st.kind !== 'file') throw new WriterError('unsupported', `${file}: not a regular bounded config file`);
  const bytes = fs.readFile(file);
  if (bytes === null) return null;
  if (bytes.length > 1024 * 1024) throw new WriterError('unsupported', `${file}: not a regular bounded config file`);
  return bytes.toString('utf8');
}
const readFor = (env: WriterEnv) => { const w = winFs(env); return (file: string) => (w ? readWin(w, file) : read(file)); };
/**
 * The helper git runs: `!'<binary>' git-credential`. On Windows Git runs a `!` helper through its own sh,
 * so the path is written with forward slashes (`C:/Users/…/swayantra.exe`), which sh leaves alone and Windows opens.
 */
export const gitHelperLine = (binary: string, windows: boolean): string => `!${shellQuote(windows ? binary.replace(/\\/g, '/') : binary)} git-credential`;
function ownedBlock(before: string, manifest: string | null): string {
  const start = before.indexOf(START);
  if (start < 0) {
    if (before.includes(END) || manifest !== null) throw new WriterError('conflict', 'GitHub helper block missing or edited; run doctor');
    return '';
  }
  const end = before.indexOf(END, start) + END.length;
  const block = before.slice(start, end);
  if (end < start + START.length + END.length || before.indexOf(START, start + START.length) >= 0 || hash(block) !== manifest) {
    throw new WriterError('conflict', 'GitHub helper block unowned or edited; left unchanged');
  }
  return block;
}

export function planGitCredentialConfig(env: WriterEnv, binary: string, sources: readonly CredentialClientSource[] = []) {
  if (env.mode !== 'user') throw new WriterError('unsupported', 'GitHub helper requires a user install');
  const w = winFs(env);
  if (!(w ? w.path.isAbsolute(binary) : isAbsolute(binary)) || /[\r\n\0]/.test(binary) || (w && /'/.test(binary))) throw new WriterError('no-binary', 'GitHub helper requires an absolute installed binary');
  const readAt = readFor(env);
  const p = paths(env), before = readAt(p.file), old = ownedBlock(before ?? '', readAt(p.manifest));
  const helper = gitHelperLine(binary, w !== null);
  const proxySources = sources.filter((s) => s.provider === 'github-app' && s.delivery === 'proxied');
  const endpoints = new Set(proxySources.map((s) => s.proxyEndpoint));
  if (endpoints.size > 1 || endpoints.has(null)) throw new WriterError('unsupported', 'GitHub proxy sources require one configured proxy endpoint');
  const endpoint = [...endpoints][0];
  let proxy = '';
  if (endpoint) {
    const url = new URL(endpoint);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new WriterError('unsupported', 'GitHub proxy endpoint must be an HTTPS origin');
    const origin = url.origin;
    // The proxied helper is the same `!'<binary>' git-credential` line (forward slashes on Windows) plus `--proxy <origin>`.
    proxy += `[credential ${quote(origin)}]\n\thelper =\n\thelper = ${quote(`${helper} --proxy ${shellQuote(origin)}`)}\n\tuseHttpPath = true\n`;
    for (const owner of new Set(proxySources.map((s) => s.targets.repoOwner?.toLowerCase()))) {
      if (!owner || !/^[A-Za-z0-9_-]+$/.test(owner)) throw new WriterError('unsupported', 'GitHub proxy source requires one repository owner');
      proxy += `[url ${quote(`${origin}/github.com/${owner}/`)}]\n\tinsteadOf = https://github.com/${owner}/\n\tinsteadOf = git@github.com:${owner}/\n\tinsteadOf = ssh://git@github.com/${owner}/\n`;
    }
  }
  const block = `${START}[credential "https://github.com"]\n\thelper =\n\thelper = ${quote(helper)}\n\tuseHttpPath = true\n${proxy}${END}`;
  const rest = old ? (before ?? '').replace(old, '') : before ?? '';
  const after = `${rest}${rest && !rest.endsWith('\n') ? '\n' : ''}${block}`;
  return { ...p, before, after, block };
}

export async function installGitCredentialConfig(env: WriterEnv, binary: string, sources: readonly CredentialClientSource[] = []): Promise<void> {
  refuseRootIntoUserHome(env);
  const w = winFs(env);
  if (w) {
    // The Windows writer layer (LockFileEx, atomicReplace with the private DACL, private backups).
    await w.lock(paths(env).locks, 'git-credential', () => {
      const p = planGitCredentialConfig(env, binary, sources);
      if (p.before === p.after) return;
      if (p.before !== null) {
        const dir = stateFile(env.paths.home, 'backups', 'git-credential');
        w.ensurePrivateDir(dir);
        w.writeNewPrivate(w.path.join(dir, `${Date.now()}-${hash(p.before)}.config`), Buffer.from(p.before, 'utf8'));
      }
      w.atomicWrite(p.file, p.after);
      w.atomicWrite(p.manifest, hash(p.block));
    }, env.lock);
    return;
  }
  await withFileLock(paths(env).locks, 'git-credential', () => {
    const p = planGitCredentialConfig(env, binary, sources);
    if (p.before === p.after) return;
    if (p.before !== null) atomicWriteFile(join(stateFile(env.paths.home, 'backups', 'git-credential'), `${Date.now()}-${hash(p.before)}.config`), p.before, { mode: 0o600 });
    atomicWriteFile(p.file, p.after, { mode: 0o600 });
    atomicWriteFile(p.manifest, hash(p.block), { mode: 0o600 });
  }, env.lock);
}

export async function removeGitCredentialConfig(env: WriterEnv): Promise<void> {
  refuseRootIntoUserHome(env);
  const w = winFs(env);
  if (w) {
    await w.lock(paths(env).locks, 'git-credential', () => {
      const p = paths(env), before = readWin(w, p.file), manifest = readWin(w, p.manifest);
      if (before === null && manifest === null) return;
      const block = ownedBlock(before ?? '', manifest);
      if (!block) return;
      w.atomicWrite(p.file, before!.replace(block, ''));
      w.unlink(p.manifest);
    }, env.lock);
    return;
  }
  await withFileLock(paths(env).locks, 'git-credential', () => {
    const p = paths(env), before = read(p.file), manifest = read(p.manifest);
    if (before === null && manifest === null) return;
    const block = ownedBlock(before ?? '', manifest);
    if (!block) return;
    atomicWriteFile(p.file, before!.replace(block, ''), { mode: 0o600 });
    unlinkSync(p.manifest);
  }, env.lock);
}
