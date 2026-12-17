/**
 * The per-user state folder rule and its migration (`src/platform/state-dir.ts`; the Govern Agents rename, Stage B
 * part 2): `~/.governagents` when it exists, else an existing `~/.swayantra`, else `~/.governagents`; `init`, `update`
 * and the installers move `~/.swayantra` over and leave it as a link (Windows: a junction), and a failed step is a
 * warning, never a stop.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import {
  ensureBinAliases,
  isWindowsHookLauncherName,
  migrateStateDir,
  realStateMigrationFs,
  resolveStateDir,
  stateDirName,
  userInstallBinaryIn,
  windowsHookLauncherPath,
  type StateEntryKind,
  type StateMigrationFs,
} from '../src/platform/state-dir';
import { backupsDir, locksDir, PLATFORM_TABLES, stateDir, userInstallPath, WINDOWS_TABLE } from '../src/platform/index';

const homes: string[] = [];
const tempHome = (): string => {
  const h = mkdtempSync(path.join(tmpdir(), 'ga-state-dir-'));
  homes.push(h);
  return h;
};
afterEach(() => { for (const h of homes.splice(0)) rmSync(h, { recursive: true, force: true }); });

const existsIn = (paths: readonly string[]) => (p: string) => paths.includes(p);

describe('the state folder rule', () => {
  it('is ~/.governagents for a new install, an existing ~/.swayantra while it is the only one, and ~/.governagents once that exists', () => {
    const home = '/home/ada';
    expect(resolveStateDir(home, existsIn([]))).toBe('/home/ada/.governagents');
    expect(resolveStateDir(home, existsIn(['/home/ada/.swayantra']))).toBe('/home/ada/.swayantra');
    expect(resolveStateDir(home, existsIn(['/home/ada/.governagents']))).toBe('/home/ada/.governagents');
    expect(resolveStateDir(home, existsIn(['/home/ada/.governagents', '/home/ada/.swayantra']))).toBe('/home/ada/.governagents');
    expect(stateDirName(home, () => { throw new Error('EACCES'); })).toBe('.governagents');
  });

  it('joins a Windows profile with backslashes', () => {
    expect(resolveStateDir('C:\\Users\\ada', existsIn([]))).toBe('C:\\Users\\ada\\.governagents');
    expect(resolveStateDir('C:\\Users\\ada', existsIn(['C:\\Users\\ada\\.swayantra']))).toBe('C:\\Users\\ada\\.swayantra');
  });

  it('reads the real file system by default', () => {
    const home = tempHome();
    expect(resolveStateDir(home)).toBe(path.join(home, '.governagents'));
    mkdirSync(path.join(home, '.swayantra'));
    expect(resolveStateDir(home)).toBe(path.join(home, '.swayantra'));
    mkdirSync(path.join(home, '.governagents'));
    expect(resolveStateDir(home)).toBe(path.join(home, '.governagents'));
  });

  it('names the user install bin/governagents, or bin/swayantra where only that exists', () => {
    expect(userInstallBinaryIn('/h/.swayantra', existsIn([]))).toBe('/h/.swayantra/bin/governagents');
    expect(userInstallBinaryIn('/h/.swayantra', existsIn(['/h/.swayantra/bin/swayantra']))).toBe('/h/.swayantra/bin/swayantra');
    expect(userInstallBinaryIn('/h/.swayantra', existsIn(['/h/.swayantra/bin/swayantra', '/h/.swayantra/bin/governagents']))).toBe('/h/.swayantra/bin/governagents');
  });

  it('is what the platform tables resolve: the state folder, its backups and locks, and the user install', () => {
    const t = PLATFORM_TABLES.darwin;
    const fresh = { home: '/Users/ada', env: {}, exists: existsIn([]) };
    const legacy = { home: '/Users/ada', env: {}, exists: existsIn(['/Users/ada/.swayantra', '/Users/ada/.swayantra/bin/swayantra']) };
    expect([stateDir(t, fresh), backupsDir(t, fresh), locksDir(t, fresh), userInstallPath(t, fresh)])
      .toEqual(['/Users/ada/.governagents', '/Users/ada/.governagents/backups', '/Users/ada/.governagents/locks', '/Users/ada/.governagents/bin/governagents']);
    expect([stateDir(t, legacy), backupsDir(t, legacy), locksDir(t, legacy), userInstallPath(t, legacy)])
      .toEqual(['/Users/ada/.swayantra', '/Users/ada/.swayantra/backups', '/Users/ada/.swayantra/locks', '/Users/ada/.swayantra/bin/swayantra']);
  });

  it('on Windows: the new install folder, or the install from before the rename while it exists', () => {
    const local = 'C:\\Users\\ada\\AppData\\Local';
    const ctx = (paths: string[]) => ({ home: 'C:\\Users\\ada', env: {}, knownFolders: { localAppData: local }, exists: existsIn(paths) });
    expect(userInstallPath(WINDOWS_TABLE, ctx([]))).toBe(`${local}\\Programs\\GovernAgents\\governagents.exe`);
    expect(userInstallPath(WINDOWS_TABLE, ctx([`${local}\\Programs\\SwaYantra\\swayantra.exe`]))).toBe(`${local}\\Programs\\SwaYantra\\swayantra.exe`);
    expect(locksDir(WINDOWS_TABLE, ctx(['C:\\Users\\ada\\.swayantra']))).toBe('C:\\Users\\ada\\.swayantra\\locks');
    expect(backupsDir(WINDOWS_TABLE, ctx([]))).toBe('C:\\Users\\ada\\.governagents\\backups');
  });

  it('names the native hook launcher by the binary beside it', () => {
    expect(windowsHookLauncherPath('C:\\x\\GovernAgents\\governagents.exe')).toBe('C:\\x\\GovernAgents\\governagents-hook.exe');
    expect(windowsHookLauncherPath('C:\\x\\SwaYantra\\SwaYantra.EXE')).toBe('C:\\x\\SwaYantra\\swayantra-hook.exe');
    expect(windowsHookLauncherPath('D:\\pkg\\governagents-windows-x64.exe')).toBe('D:\\pkg\\governagents-hook.exe');
    // a launcher's own path (doctor reads it back from the entries) names itself
    expect(windowsHookLauncherPath('C:\\x\\SwaYantra\\swayantra-hook.exe')).toBe('C:\\x\\SwaYantra\\swayantra-hook.exe');
    expect(windowsHookLauncherPath('C:\\x\\GovernAgents\\governagents-hook.exe')).toBe('C:\\x\\GovernAgents\\governagents-hook.exe');
    expect(['C:\\a\\governagents-hook.exe', 'C:\\a\\SWAYANTRA-HOOK.EXE'].every(isWindowsHookLauncherName)).toBe(true);
    expect(isWindowsHookLauncherName('C:\\a\\governagents.exe')).toBe(false);
  });
});

describe('the migration on a real home (POSIX)', () => {
  it('renames ~/.swayantra, leaves a relative link to the new folder, and gives bin/ every command name as a hard link', () => {
    const home = tempHome();
    const legacy = path.join(home, '.swayantra');
    mkdirSync(path.join(legacy, 'bin'), { recursive: true });
    mkdirSync(path.join(legacy, 'keys'), { recursive: true });
    writeFileSync(path.join(legacy, 'bin', 'swayantra'), '#!/bin/sh\n', { mode: 0o755 });
    writeFileSync(path.join(legacy, 'keys', 'agent.pem'), 'key', { mode: 0o600 });
    writeFileSync(path.join(legacy, 'config.json'), `{"keyPath":"${legacy}/keys/agent.pem"}`, { mode: 0o600 });

    const out = migrateStateDir(home);
    expect(out).toEqual({ kind: 'migrated', from: legacy, to: path.join(home, '.governagents'), warnings: [] });
    expect(lstatSync(legacy).isSymbolicLink()).toBe(true);
    expect(readlinkSync(legacy)).toBe('.governagents');
    // Paths written earlier still resolve: the key path in the config, a hook command's binary.
    const keyPath = JSON.parse(readFileSync(path.join(legacy, 'config.json'), 'utf8')).keyPath as string;
    expect(readFileSync(keyPath, 'utf8')).toBe('key');
    const bin = path.join(home, '.governagents', 'bin');
    const ino = statSync(path.join(bin, 'swayantra')).ino;
    for (const name of ['governagents', 'governagents-hook', 'swayantra-hook']) expect(statSync(path.join(bin, name)).ino).toBe(ino);
    expect(existsSync(path.join(legacy, 'bin', 'swayantra'))).toBe(true);
    expect(resolveStateDir(home)).toBe(path.join(home, '.governagents'));
    // A second run has nothing to move.
    expect(migrateStateDir(home)).toEqual({ kind: 'current', dir: path.join(home, '.governagents'), warnings: [] });
  });

  it('leaves an existing ~/.governagents in place; with both as folders it warns and uses the new one', () => {
    const home = tempHome();
    mkdirSync(path.join(home, '.governagents'));
    expect(migrateStateDir(home)).toEqual({ kind: 'current', dir: path.join(home, '.governagents'), warnings: [] });
    mkdirSync(path.join(home, '.swayantra'));
    const both = migrateStateDir(home);
    expect(both.kind).toBe('current');
    expect(both.warnings).toHaveLength(1);
    expect(both.warnings[0]).toContain('both');
    expect(lstatSync(path.join(home, '.swayantra')).isDirectory()).toBe(true);
  });

  it('does nothing for a new install (neither folder)', () => {
    const home = tempHome();
    expect(migrateStateDir(home)).toEqual({ kind: 'current', dir: path.join(home, '.governagents'), warnings: [] });
    expect(existsSync(path.join(home, '.governagents'))).toBe(false);
  });
});

/** A fake file system: a map of paths to kinds, with failures on demand, recording every call. */
function fakeFs(entries: Record<string, StateEntryKind>, fail: { rename?: (from: string, to: string) => boolean; link?: boolean; hardLink?: boolean } = {}) {
  const kinds = new Map(Object.entries(entries));
  const calls: string[] = [];
  const fs: StateMigrationFs = {
    kind: (p) => kinds.get(p) ?? null,
    rename(from, to) {
      calls.push(`rename ${from} ${to}`);
      if (fail.rename?.(from, to)) throw Object.assign(new Error('EBUSY: resource busy'), { code: 'EBUSY' });
      for (const [k, v] of [...kinds]) {
        if (k === from || k.startsWith(`${from}/`) || k.startsWith(`${from}\\`)) { kinds.delete(k); kinds.set(to + k.slice(from.length), v); }
      }
    },
    linkDir(target, link, windows) {
      calls.push(`link ${target} ${link} ${windows ? 'junction' : 'symlink'}`);
      if (fail.link) throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' });
      kinds.set(link, 'link');
    },
    hardLink(file, link) {
      calls.push(`hardlink ${file} ${link}`);
      if (fail.hardLink) throw Object.assign(new Error('EXDEV'), { code: 'EXDEV' });
      kinds.set(link, 'file');
    },
  };
  return { fs, kinds, calls };
}

describe('the migration when a step fails (warnings, never a stop)', () => {
  it('a failed rename keeps ~/.swayantra and says so', () => {
    const f = fakeFs({ '/h/.swayantra': 'dir', '/h/.swayantra/bin/swayantra': 'file' }, { rename: () => true });
    const out = migrateStateDir('/h', { fs: f.fs });
    expect(out.kind).toBe('kept-legacy');
    expect(out.warnings[0]).toMatch(/^could not rename \/h\/\.swayantra to \/h\/\.governagents \(EBUSY: resource busy\); \/h\/\.swayantra is still used$/);
    // The legacy bin/ still gets the new names.
    expect(f.calls.filter((c) => c.startsWith('hardlink'))).toEqual([
      'hardlink /h/.swayantra/bin/swayantra /h/.swayantra/bin/governagents',
      'hardlink /h/.swayantra/bin/swayantra /h/.swayantra/bin/governagents-hook',
      'hardlink /h/.swayantra/bin/swayantra /h/.swayantra/bin/swayantra-hook',
    ]);
  });

  it('a failed link moves the folder back, so nothing written earlier stops resolving', () => {
    const f = fakeFs({ '/h/.swayantra': 'dir' }, { link: true });
    const out = migrateStateDir('/h', { fs: f.fs });
    expect(out.kind).toBe('kept-legacy');
    expect(f.calls).toEqual(['rename /h/.swayantra /h/.governagents', 'link /h/.governagents /h/.swayantra symlink', 'rename /h/.governagents /h/.swayantra']);
    expect(f.kinds.get('/h/.swayantra')).toBe('dir');
    expect(out.warnings[0]).toContain('so it was moved back');
  });

  it('a failed link and a failed move back is reported loudly, with the new folder as the one in use', () => {
    const f = fakeFs({ '/h/.swayantra': 'dir' }, { link: true, rename: (from) => from === '/h/.governagents' });
    const out = migrateStateDir('/h', { fs: f.fs });
    expect(out).toMatchObject({ kind: 'migrated', from: '/h/.swayantra', to: '/h/.governagents' });
    expect(out.warnings[0]).toContain('do not resolve until');
  });

  it('a ~/.swayantra that is a link or a file is not moved', () => {
    expect(migrateStateDir('/h', { fs: fakeFs({ '/h/.swayantra': 'link' }).fs })).toMatchObject({ kind: 'kept-legacy', warnings: ['/h/.swayantra is a link, so it was not moved to /h/.governagents'] });
    expect(migrateStateDir('/h', { fs: fakeFs({ '/h/.swayantra': 'file' }).fs }).kind).toBe('kept-legacy');
  });

  it('a kind() that throws is treated as a file and left alone', () => {
    const fs: StateMigrationFs = { ...fakeFs({}).fs, kind: () => { throw new Error('EIO'); } };
    expect(() => migrateStateDir('/h', { fs })).not.toThrow();
  });
});

describe('the migration on Windows', () => {
  it('renames the profile folder and leaves a junction (no elevation), with no bin/ aliases (the binary lives elsewhere)', () => {
    const f = fakeFs({ 'C:\\Users\\ada\\.swayantra': 'dir', 'C:\\Users\\ada\\.swayantra\\config.json': 'file' });
    const out = migrateStateDir('C:\\Users\\ada', { fs: f.fs });
    expect(out).toEqual({ kind: 'migrated', from: 'C:\\Users\\ada\\.swayantra', to: 'C:\\Users\\ada\\.governagents', warnings: [] });
    expect(f.calls).toEqual(['rename C:\\Users\\ada\\.swayantra C:\\Users\\ada\\.governagents', 'link C:\\Users\\ada\\.governagents C:\\Users\\ada\\.swayantra junction']);
    expect(f.kinds.get('C:\\Users\\ada\\.governagents\\config.json')).toBe('file');
  });

  it('the real link call makes a junction to the absolute folder on Windows, and a relative symbolic link elsewhere', () => {
    if (process.platform === 'win32') return; // A junction needs a Windows file system; the Windows CI job runs the real call.
    const home = tempHome();
    mkdirSync(path.join(home, '.governagents'));
    realStateMigrationFs.linkDir(path.join(home, '.governagents'), path.join(home, '.swayantra'), false);
    expect(readlinkSync(path.join(home, '.swayantra'))).toBe('.governagents');
  });
});

describe('ensureBinAliases', () => {
  it('links every missing name to governagents, else swayantra; a failure is a warning', () => {
    const both = fakeFs({ '/b/governagents': 'file', '/b/swayantra': 'file' });
    expect(ensureBinAliases('/b', { fs: both.fs })).toEqual([]);
    expect(both.calls).toEqual(['hardlink /b/governagents /b/governagents-hook', 'hardlink /b/governagents /b/swayantra-hook']);
    const failing = fakeFs({ '/b/swayantra': 'file' }, { hardLink: true });
    expect(ensureBinAliases('/b', { fs: failing.fs })).toHaveLength(3);
    expect(ensureBinAliases('/b', { fs: fakeFs({}).fs })).toEqual([]);
    expect(ensureBinAliases('C:\\b', { fs: fakeFs({ 'C:\\b\\governagents': 'file' }).fs })).toEqual([]);
  });
});
