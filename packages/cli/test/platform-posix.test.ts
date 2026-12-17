/**
 * The POSIX platform (`../src/platform/posix.ts`): the
 * `Platform` interface over the rules first wrote, on this
 * machine's real file system (macOS or Linux). The account lookup itself is
 * covered by `hook-config.test.ts` (`currentAccount`, `parseAccountLine`).
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { LockTimeoutError, type Platform } from '../src/platform/host';
import { POSIX_LOCK_STALE_MS, POSIX_MACHINE_CONFIG_PATH, posixAccount, posixPlatform, realAccountDeps } from '../src/platform/posix';

const posix = process.platform === 'darwin' || process.platform === 'linux';
const describePosix = posix ? describe : describe.skip;
const root = mkdtempSync(path.join(tmpdir(), 'sy-posix-platform-'));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const uid = process.getuid?.() ?? -1;
const fresh = (name: string) => { const d = path.join(root, name); mkdirSync(d, { recursive: true, mode: 0o700 }); return d; };
const os = process.platform === 'darwin' ? 'darwin' : 'linux';

describePosix('the POSIX platform', () => {
  const p: Platform = posixPlatform({ os, managedOwnerUid: uid });

  it('takes the account from the account database (never HOME), with its state directory under it', () => {
    const saved = process.env.HOME;
    process.env.HOME = '/tmp/decoy-home';
    try {
      const a = p.currentAccount();
      expect(a.ok).toBe(true);
      if (!a.ok) return;
      expect(a.account.uid).toBe(uid);
      expect(a.account.home).not.toBe('/tmp/decoy-home');
      expect(p.homeDir()).toBe(a.account.home);
      expect(p.stateDir()).toBe(path.join(a.account.home, '.governagents'));
      expect(p.machineConfigPath()).toBe(POSIX_MACHINE_CONFIG_PATH);
      // cached
      expect(p.currentAccount()).toEqual(a);
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
    const none = posixPlatform({ os, deps: { ...realAccountDeps(), getuid: undefined } });
    expect(none.currentAccount()).toMatchObject({ ok: false });
    expect(() => none.homeDir()).toThrow('cannot tell which OS account');
    expect(posixAccount({ ...realAccountDeps(), platform: 'aix' })).toMatchObject({ ok: false, reason: expect.stringContaining('aix is not supported') });
  });

  it('restrictToCurrentUser is 0600 for a file and 0700 for a folder, and never follows a symlink', () => {
    const d = fresh('restrict');
    const f = path.join(d, 'f');
    writeFileSync(f, 'x', { mode: 0o644 });
    chmodSync(f, 0o644);
    p.restrictToCurrentUser(f);
    expect(statSync(f).mode & 0o777).toBe(0o600);
    const sub = path.join(d, 'sub');
    mkdirSync(sub, { mode: 0o755 });
    chmodSync(sub, 0o755);
    p.restrictToCurrentUser(sub);
    expect(statSync(sub).mode & 0o777).toBe(0o700);
    symlinkSync(f, path.join(d, 'link'));
    expect(() => p.restrictToCurrentUser(path.join(d, 'link'))).toThrow('symlink');
  });

  it('isAdminOnly applies the managed file rule; isPrivateToCurrentUser the user file rule', () => {
    const d = fresh('trust');
    chmodSync(d, 0o755);
    const f = path.join(d, 'config.json');
    writeFileSync(f, '{}', { mode: 0o644 });
    chmodSync(f, 0o644);
    expect(p.isAdminOnly(f)).toEqual({ ok: true });
    chmodSync(f, 0o664);
    expect(p.isAdminOnly(f)).toMatchObject({ ok: false, missing: false, reason: expect.stringContaining('group or others') });
    expect(p.isAdminOnly(path.join(d, 'none.json'))).toMatchObject({ ok: false, missing: true });
    expect(posixPlatform({ os, managedOwnerUid: uid + 1 }).isAdminOnly(f)).toMatchObject({ ok: false, reason: expect.stringContaining('owned by root') });
    expect(p.isAdminOnly(path.join(f, 'below'))).toMatchObject({ ok: false, missing: true });
    chmodSync(f, 0o600);
    expect(p.isPrivateToCurrentUser(f)).toEqual({ ok: true });
    chmodSync(f, 0o640);
    expect(p.isPrivateToCurrentUser(f)).toEqual({ ok: true });
    expect(p.isPrivateToCurrentUser(f, { secret: true })).toMatchObject({ ok: false, reason: expect.stringContaining('readable by group or others') });
    chmodSync(f, 0o620);
    expect(p.isPrivateToCurrentUser(f)).toMatchObject({ ok: false, reason: expect.stringContaining('writable by group or others') });
    expect(p.isPrivateToCurrentUser(path.join(d, 'none'))).toMatchObject({ ok: false, missing: true });
    symlinkSync(f, path.join(d, 'l'));
    expect(p.isPrivateToCurrentUser(path.join(d, 'l'))).toMatchObject({ ok: false, reason: expect.stringContaining('symlink') });
  });

  it('resolveProgram searches PATH for a bare name, resolves a relative path, and gives null for what it cannot find', () => {
    const d = fresh('bin');
    const tool = path.join(d, 'tool');
    writeFileSync(tool, '#!/bin/sh\n', { mode: 0o755 });
    chmodSync(tool, 0o755);
    writeFileSync(path.join(d, 'plain'), 'x', { mode: 0o644 });
    expect(p.resolveProgram('tool', { PATH: `relative:${d}` }, '/', 'sh')).toBe(tool);
    expect(p.resolveProgram('plain', { PATH: d }, '/', 'sh')).toBeNull();
    expect(p.resolveProgram('./tool', {}, d, 'bash')).toBe(tool);
    expect(p.resolveProgram('missing', { PATH: d }, '/', 'sh')).toBeNull();
    expect(p.resolveProgram('', { PATH: d }, '/', 'sh')).toBeNull();
    expect(p.resolveProgram('tool', {}, '/', 'sh')).toBeNull();
    const id = p.fileIdentity(tool)!;
    expect(id.ino).toBe(statSync(tool, { bigint: true }).ino);
    expect(p.fileIdentity(path.join(d, 'nope'))).toBeNull();
    expect(p.envGet({ PATH: '/x' }, 'PATH')).toBe('/x');
    expect(p.envGet({ PATH: '/x' }, 'Path')).toBeUndefined();
  });

  it('atomicReplace writes 0600 through a temporary file; withFileLock is exclusive and takes over a stale lock; appendLocked appends', () => {
    const d = fresh('writes');
    const f = path.join(d, 'nested', 'state.json');
    p.atomicReplace(f, 'one');
    p.atomicReplace(f, new TextEncoder().encode('two'));
    expect(readFileSync(f, 'utf8')).toBe('two');
    expect(statSync(f).mode & 0o777).toBe(0o600);
    expect(p.withFileLock(f, () => 5)).toBe(5);
    expect(existsSync(`${f}.lock`)).toBe(false);
    expect(() => p.withFileLock(f, () => p.withFileLock(f, () => 1, { waitMs: 20 }))).toThrow(LockTimeoutError);
    // a crashed writer's lock (older than the stale age) is taken over
    writeFileSync(`${f}.lock`, '1\n');
    const old = (Date.now() - POSIX_LOCK_STALE_MS - 1_000) / 1000;
    utimesSync(`${f}.lock`, old, old);
    expect(p.withFileLock(f, () => 'taken')).toBe('taken');
    const log = path.join(d, 'logs', 'hook.ndjson');
    mkdirSync(path.dirname(log), { recursive: true, mode: 0o700 });
    p.appendLocked(log, 'a\n');
    p.appendLocked(log, 'b\n');
    expect(readFileSync(log, 'utf8')).toBe('a\nb\n');
    chmodSync(log, 0o666);
    expect(() => p.appendLocked(log, 'c\n')).toThrow('private file');
    expect(() => p.atomicReplace(path.join(d, 'nested', 'state.json', 'below'), 'x')).toThrow();
  });

  it('the store primitives keep the stores\' POSIX rules', () => {
    const d = fresh('files');
    const files = p.privateFiles(d);
    expect(files.path).toBe(path.posix);
    const keys = path.join(d, 'keys');
    expect(files.ensureDir(keys)).toBeNull();
    expect(lstatSync(keys).mode & 0o777).toBe(0o700);
    chmodSync(keys, 0o755);
    expect(files.checkDir(keys, { secret: true })).toContain('readable by group or others');
    expect(files.ensureDir(keys)).toBeNull();
    expect(files.checkDir(keys, { secret: true })).toBeNull();
    const f = path.join(keys, 'k');
    expect(files.atomicReplace(f, 'hello world')).toBe(true);
    expect(files.checkFile(f)).toEqual({ ok: true, size: 11 });
    expect(files.readText(f)).toBe('hello world');
    expect(files.readText(f, { maxBytes: 5, fromEnd: true })).toBe('world');
    expect(files.readText(path.join(keys, 'none'))).toBeNull();
    expect(files.checkFile(path.join(keys, 'none'))).toMatchObject({ ok: false, missing: true });
    chmodSync(f, 0o644);
    expect(files.checkFile(f, { secret: true })).toMatchObject({ ok: false, missing: false });
    expect(files.readText(f, { secret: true })).toBeNull();
    symlinkSync(f, path.join(keys, 'l'));
    expect(files.checkFile(path.join(keys, 'l'))).toMatchObject({ ok: false, reason: expect.stringContaining('not a regular file') });
    expect(files.checkDir(path.join(keys, 'l'))).toContain('not a directory');
    expect(files.checkDir(path.join(keys, 'none'))).toContain('cannot be read');
    expect(files.ensureDir(path.join(keys, 'l'))).toContain('cannot be created');
    expect(files.withLock(f, () => 'x')).toBe('x');
    expect(files.withLock(f, () => files.withLock(f, () => 'y', 10))).toBeNull();
    expect(files.appendLine(path.join(keys, 'log'), 'one\n')).toBe(true);
    expect(files.appendLine(path.join(keys, 'missing-dir', 'log'), 'one\n')).toBe(false);
    expect(files.atomicReplace(path.join(f, 'below'), 'x')).toBe(false);
    expect(() => files.withLock(path.join(f, 'below'), () => 1)).toThrow();
  });
});
