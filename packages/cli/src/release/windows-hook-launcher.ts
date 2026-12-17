import { createHash, randomBytes } from 'node:crypto';
import { win32 as W } from 'node:path';
import type { ReleaseFile } from './manifest';
import { DEFAULT_MOVE_ATTEMPTS, moveRetrying, renameAside, type WindowsInstallFs } from './update-windows';

import { windowsHookLauncherPath } from '../platform/state-dir';

/** The native hook launcher beside `governagents.exe`, and beside `swayantra.exe` (an install from before the rename, the managed install). */
export { isWindowsHookLauncherName, LEGACY_WINDOWS_HOOK_LAUNCHER_NAME as LEGACY_WINDOWS_HOOK_LAUNCHER, WINDOWS_HOOK_LAUNCHER_NAME as WINDOWS_HOOK_LAUNCHER, windowsHookLauncherName, windowsHookLauncherPath } from '../platform/state-dir';

export function launcherMatches(artifact: ReleaseFile | undefined, actual: { sha256: string; size: number } | null): boolean {
  return !!artifact && !!actual && artifact.sha256 === actual.sha256 && artifact.size === actual.size;
}

/** Called under the binary's update lock, after both release files have been authenticated. */
export function placeWindowsHookLauncher(fs: WindowsInstallFs, binary: string, artifact: ReleaseFile | undefined, bytes: Uint8Array, o: { random?: () => string; authenticate?: (file: string) => string | null } = {}): { rollback(): void; finish(): void } {
  const digest = { sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length };
  if (!launcherMatches(artifact, digest)) throw new Error('the native hook launcher does not match the signed release manifest');
  const target = windowsHookLauncherPath(binary);
  const kind = fs.kind(target);
  if (kind && kind !== 'file') throw new Error(`${target} is not a plain file`);
  if (kind === 'file' && launcherMatches(artifact, fs.hash(target))) return { rollback() {}, finish() {} };
  const random = o.random ?? (() => randomBytes(12).toString('hex'));
  const temp = W.join(W.dirname(binary), `.governagents-hook-${random()}.exe`);
  let old: string | null = null;
  let placed = false;
  const remove = (p: string) => { try { fs.deleteFile(p); } catch { /* a running old image is retained */ } };
  try {
    fs.createNew(temp, bytes);
    if (!launcherMatches(artifact, fs.hash(temp))) throw new Error('the native hook launcher changed when written');
    const problem = o.authenticate?.(temp);
    if (problem) throw new Error(problem);
    if (kind === 'file') {
      const aside = renameAside(fs, target, 'launcher', random);
      if (!aside.ok) throw new Error(`cannot rename the old native hook launcher: ${aside.detail}`);
      old = aside.path;
    }
    moveRetrying(fs, temp, target, DEFAULT_MOVE_ATTEMPTS);
    placed = true;
  } catch (e) {
    if (old) moveRetrying(fs, old, target, DEFAULT_MOVE_ATTEMPTS);
    throw e;
  } finally {
    if (!placed) remove(temp);
  }
  return {
    rollback() {
      // Never overwrite a running image: use the same rename-aside protocol as the binary.
      const aside = renameAside(fs, target, 'rollback', random);
      if (!aside.ok) throw new Error(`cannot roll back the native hook launcher: ${aside.detail}`);
      if (old) moveRetrying(fs, old, target, DEFAULT_MOVE_ATTEMPTS);
      remove(aside.path);
    },
    finish() { if (old) remove(old); },
  };
}
