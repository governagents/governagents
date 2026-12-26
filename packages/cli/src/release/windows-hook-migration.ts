import { win32 as W } from 'node:path';
import { sameWindowsPath } from '../platform/windows-paths';
import { isWindowsHookLineFor, PS_BRIDGE_INPUT, PS_BRIDGE_INPUT_BEFORE_0_5_5, windowsHookLineBinary } from '../writers/common';
import type { WindowsInstallFs } from './update-windows';
import { windowsHookLauncherPath } from './windows-hook-launcher';
import { stateFile } from '../platform/state-dir';

const MAX_HOOK_FILE = 4 * 1024 * 1024;
const USER_HOOK_FILES = [['claude-code', '.claude\\settings.json'], ['cursor', '.cursor\\hooks.json'], ['codex', '.codex\\hooks.json'], ['copilot-cli', '.copilot\\hooks\\governagents.json']] as const;

/** Upgrade previously emitted direct-Bun entries and the Copilot bridge that read its input in the console's code page; leave other commands and all POSIX spellings alone. */
export function migrateWindowsHookDocument(value: unknown, binary: string): boolean {
  const launcher = windowsHookLauncherPath(binary);
  let changed = false;
  const visit = (v: unknown): void => {
    if (!v || typeof v !== 'object') return;
    if (Array.isArray(v)) { for (const entry of v) visit(entry); return; }
    const object = v as Record<string, unknown>;
    for (const key of ['command', 'powershell']) {
      const written = object[key];
      if (typeof written !== 'string') continue;
      let command = written;
      if (command.includes(PS_BRIDGE_INPUT_BEFORE_0_5_5) && isWindowsHookLineFor(command, binary)) {
        command = command.replace(PS_BRIDGE_INPUT_BEFORE_0_5_5, () => PS_BRIDGE_INPUT);
        object[key] = command;
        changed = true;
      }
      if (key === 'command' && Array.isArray(object.args) && object.args[0] === 'hook' && sameWindowsPath(command, binary)) {
        object[key] = launcher;
        changed = true;
      } else {
        const named = windowsHookLineBinary(command);
        if (!named || !sameWindowsPath(named, binary)) continue;
        const quoted = command.startsWith('"') ? `"${named}"` : `'${named.replace(/'/g, "''")}'`;
        const replacement = command.startsWith('"') ? `"${launcher}"` : `'${launcher.replace(/'/g, "''")}'`;
        object[key] = command.replace(quoted, replacement);
        changed = true;
      }
    }
    for (const entry of Object.values(object)) visit(entry);
  };
  visit(value);
  return changed;
}

/** Called under the update lock. Per-file locks interoperate with init's writers, including rollback. */
export function migrateWindowsHookFiles(fs: WindowsInstallFs, home: string, binary: string, skipRuntime?: string): { rollback(): void } {
  const changes: Array<{ file: string; lock: string; before: string; after: string }> = [];
  const rollback = (): void => {
    for (const change of [...changes].reverse()) fs.withLock(change.lock, () => {
      const current = fs.read(change.file, MAX_HOOK_FILE);
      const text = current ? Buffer.from(current).toString('utf8') : null;
      if (text === change.before) return;
      if (text !== change.after) throw new Error(`${change.file} changed during hook migration; refusing to overwrite it`);
      fs.replace(change.file, change.before);
    }, 30_000);
  };
  try {
    for (const [runtime, relative] of USER_HOOK_FILES) {
      if (runtime === skipRuntime) continue;
      const lock = stateFile(home, 'locks', runtime);
      fs.withLock(lock, () => {
        const files = new Set([W.join(home, relative)]);
        const indexFile = stateFile(home, 'backups', runtime, 'index.json');
        const indexKind = fs.kind(indexFile);
        if (indexKind) {
          if (indexKind !== 'file') throw new Error(`${indexFile} is not a plain backup index`);
          const bytes = fs.read(indexFile, MAX_HOOK_FILE);
          if (!bytes) throw new Error(`${indexFile} cannot be read for the native hook upgrade`);
          const index = JSON.parse(Buffer.from(bytes).toString('utf8').replace(/^\uFEFF/, '')) as { version?: unknown; entries?: unknown };
          if (index.version !== 1 || !index.entries || typeof index.entries !== 'object' || Array.isArray(index.entries)) throw new Error(`${indexFile} is not a supported backup index`);
          for (const entry of Object.values(index.entries)) {
            if (entry && typeof entry === 'object' && entry.runtime === runtime && entry.mode === 'user' &&
                typeof entry.path === 'string' && W.isAbsolute(entry.path) && (!entry.owned?.format || entry.owned.format === 'json')) files.add(entry.path);
          }
        }
        for (const file of files) {
          const kind = fs.kind(file);
          if (!kind) continue;
          if (kind !== 'file') throw new Error(`${file} is not a plain hook configuration file`);
          const bytes = fs.read(file, MAX_HOOK_FILE);
          if (!bytes) throw new Error(`${file} cannot be read for the native hook upgrade`);
          const before = Buffer.from(bytes).toString('utf8');
          if (!/governagents|swayantra/i.test(before)) continue;
          const bom = before.startsWith('\uFEFF') ? '\uFEFF' : '';
          const value: unknown = JSON.parse(before.slice(bom.length));
          if (!migrateWindowsHookDocument(value, binary)) continue;
          const newline = before.includes('\r\n') ? '\r\n' : '\n';
          const after = bom + JSON.stringify(value, null, 2).replace(/\n/g, newline) + newline;
          changes.push({ file, lock, before, after });
          fs.replace(file, after);
        }
      }, 30_000);
    }
  } catch (e) { rollback(); throw e; }
  return { rollback };
}
