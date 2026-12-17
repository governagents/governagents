/**
 * `key-permissions`: the files that let a process act as this machine's
 * agents are this account's alone.
 *
 *   - `~/.swayantra` and `~/.swayantra/keys/` are directories owned by this account, mode 0700 (no
 *     group or other bits);
 *   - every file in `keys/` (the agent keys `<agentId>.pem`, the fingerprint keys
 *     `<agentId>.fpkey`, the local-profile cache) and the configured agent key (`keyPath`, when
 *     it lives elsewhere) is a regular file owned by this account, mode 0600: a symbolic link, another
 *     owner or a group or other bit is a `fail`; a configured key that is missing is a `fail` (the hook
 *     denies every call without it);
 *   - the credential-file fallback (`~/.swayantra/credentials.json`, only with
 *     `--allow-file-credentials`) is a `warn`, because any process of this user can read it, and
 *     a `fail` when the group or others can.
 *
 * Owner checks need a uid; on an OS without one they are skipped.
 *
 * That DACL keeps other accounts out; it
 * gives no protection from the same user.
 */
import * as path from 'node:path';
import { CREDENTIALS_FILE, FILE_CREDENTIALS_WARNING } from '../../credentials/store';
import type { FileFacts } from '../../hook/config';
import { stateDir } from '../../platform/index';
import { sameWindowsPath } from '../../platform/windows-paths';
import type { DoctorContext } from '../context';
import type { DoctorCheck, DoctorFinding } from '../types';

export const KEYS_DIR = 'keys';
const octal = (mode: number) => `0${(mode & 0o777).toString(8)}`;
const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

function lstatOrNull(ctx: DoctorContext, p: string): FileFacts | null {
  try { return ctx.fs.lstat(p); } catch (e) { if (errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR') return null; throw e; }
}

/** Another owner than this account (or, for a managed install's key, than root). */
function ownerProblem(ctx: DoctorContext, f: FileFacts, rootOk = false): string | null {
  if (ctx.uid === null || f.uid === ctx.uid || (rootOk && f.uid === 0)) return null;
  return `owned by uid ${f.uid}, not you (uid ${ctx.uid})`;
}

function checkDir(ctx: DoctorContext, dir: string, out: DoctorFinding[]): boolean {
  const f = lstatOrNull(ctx, dir);
  if (!f) return false;
  const problem = f.isSymlink ? 'a symbolic link' : !f.isDirectory ? 'not a directory' : ownerProblem(ctx, f) ?? ((f.mode & 0o077) !== 0 ? `mode ${octal(f.mode)}, readable or writable by the group or others` : null);
  if (problem) out.push({ status: 'fail', message: `${dir} is ${problem}`, fix: f.isSymlink || !f.isDirectory ? `replace ${dir} with a directory of your own (governagents init recreates it)` : `chmod 700 ${dir}${ownerProblem(ctx, f) ? ` and chown it to yourself` : ''}`, path: dir });
  return true;
}

function checkKeyFile(ctx: DoctorContext, file: string, out: DoctorFinding[], what: string, rootOk = false): boolean {
  const f = lstatOrNull(ctx, file);
  if (!f) return false;
  const owner = ownerProblem(ctx, f, rootOk);
  const problem = f.isSymlink ? 'a symbolic link (the hook refuses a key it cannot pin to one file)' : !f.isFile ? 'not a regular file' : owner ?? ((f.mode & 0o077) !== 0 ? `mode ${octal(f.mode)}, readable by the group or others` : null);
  if (problem) out.push({ status: 'fail', message: `${what} ${file} is ${problem}`, fix: f.isSymlink || !f.isFile ? `put the key itself at ${file}, or run governagents init --rotate-key` : `chmod 600 ${file}${owner ? ' and chown it to yourself' : ''}; if another account could read it, rotate the key (governagents init --rotate-key)`, path: file });
  return true;
}

const RESECURE = 'run governagents init (it re-creates the folder with the protected DACL); if another account could read a key, rotate it (governagents init --rotate-key)';

/** The Windows form of this check, over the DACL rules (`ctx.windows`). */
function windowsFindings(ctx: DoctorContext): DoctorFinding[] {
  const out: DoctorFinding[] = [];
  const state = stateDir(ctx.platform, ctx.paths);
  const win = ctx.windows;
  if (!win) return [{ status: 'fail', message: `cannot check ${state}: the Windows platform layer did not load, so the DACLs cannot be read`, fix: 'reinstall governagents (the Windows build), then run governagents doctor again', path: state }];
  const files = win.privateFiles(state);
  const P = ctx.path;
  const dirProblem = (dir: string): string | null | 'missing' => {
    try { ctx.fs.lstat(dir); } catch { return 'missing'; }
    return files.checkDir(dir, { secret: true });
  };
  const d = dirProblem(state);
  if (d === 'missing') return [{ status: 'warn', message: `${state} does not exist: Govern Agents is not installed for this account`, fix: 'run the install line, then governagents init', path: state }];
  if (d) out.push({ status: 'fail', message: `${d} (it must grant no one but you and SYSTEM)`, fix: RESECURE, path: state });
  const keys = P.join(state, KEYS_DIR);
  let checked = 0;
  const k = dirProblem(keys);
  if (k !== 'missing') {
    if (k) out.push({ status: 'fail', message: `${k} (it must grant no one but you and SYSTEM)`, fix: RESECURE, path: keys });
    let names: string[] = [];
    try { names = ctx.fs.readdir(keys).sort(); } catch (e) { out.push({ status: 'fail', message: `cannot list ${keys} (${errCode(e) || 'error'})`, path: keys }); }
    for (const name of names) {
      const file = P.join(keys, name);
      const c = win.isPrivateToCurrentUser(file, { secret: true });
      checked++;
      if (!c.ok) out.push({ status: 'fail', message: `key file ${c.reason}`, fix: `delete ${file} and run governagents init --rotate-key: another account may have read it`, path: file });
    }
  }
  const config = ctx.hookConfig().result;
  if (config.ok) {
    const key = config.config.keyPath;
    const inKeys = sameWindowsPath(P.dirname(key), keys);
    const c = win.isPrivateToCurrentUser(key, { secret: true });
    if (!c.ok && c.missing) out.push({ status: 'fail', message: `the agent key ${key} named by ${config.config.path} is missing: the hook denies every call`, fix: 'run governagents init --rotate-key to make a new key', path: key });
    // A key in keys\ was checked above; a managed install's key is readable by the account by design.
    else if (!inKeys && !c.ok && config.config.source !== 'managed') out.push({ status: 'fail', message: `the agent key ${c.reason}`, fix: 'run governagents init --rotate-key to make a new key', path: key });
    else if (!inKeys) checked++;
  }
  const creds = P.join(state, CREDENTIALS_FILE);
  const cc = win.isPrivateToCurrentUser(creds, { secret: true });
  if (!cc.ok && !cc.missing) out.push({ status: 'fail', message: `the CLI login file ${cc.reason}`, fix: `delete ${creds}, run governagents logout, then governagents init`, path: creds });
  else if (cc.ok) out.push({ status: 'warn', message: `The Govern Agents CLI login is kept in ${creds} because Windows Credential Manager was not available; any process running as your user can read it.`, fix: 'run governagents logout and governagents init, so the login moves into Windows Credential Manager', path: creds });
  if (out.length === 0) out.push({ status: 'ok', message: `${state}${checked ? ` and ${checked} key file${checked === 1 ? '' : 's'}` : ''} are yours alone (a protected DACL for you and SYSTEM; no protection from your own account)`, path: state });
  return out;
}

export const keyPermissions: DoctorCheck = {
  id: 'key-permissions',
  title: 'key files are 0600 and ~/.governagents and keys/ 0700, owned by you',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    if (ctx.platform.os === 'win32') return windowsFindings(ctx);
    const out: DoctorFinding[] = [];
    const state = stateDir(ctx.platform, ctx.paths);
    if (!checkDir(ctx, state, out)) return [{ status: 'warn', message: `${state} does not exist: Govern Agents is not installed for this account`, fix: 'run the install line, then governagents init', path: state }];
    const keys = path.join(state, KEYS_DIR);
    let checked = 0;
    if (checkDir(ctx, keys, out)) {
      let names: string[] = [];
      try { names = ctx.fs.readdir(keys).sort(); } catch (e) { out.push({ status: 'fail', message: `cannot list ${keys} (${errCode(e) || 'error'})`, path: keys }); }
      for (const name of names) {
        // Everything in keys/ is secret: keys, fingerprint keys and the local-profile cache alike.
        if (checkKeyFile(ctx, path.join(keys, name), out, 'key file')) checked++;
      }
    }
    const config = ctx.hookConfig().result;
    if (config.ok && path.dirname(config.config.keyPath) !== keys) {
      // A managed install (5.7.2) may keep the key root-owned; it must still be 0600.
      if (checkKeyFile(ctx, config.config.keyPath, out, 'the agent key', config.config.source === 'managed')) checked++;
      else out.push({ status: 'fail', message: `the agent key ${config.config.keyPath} named by ${config.config.path} is missing: the hook denies every call`, fix: 'run governagents init --rotate-key to make a new key', path: config.config.keyPath });
    } else if (config.ok && !lstatOrNull(ctx, config.config.keyPath)) {
      out.push({ status: 'fail', message: `the agent key ${config.config.keyPath} named by ${config.config.path} is missing: the hook denies every call`, fix: 'run governagents init --rotate-key to make a new key', path: config.config.keyPath });
    }
    const creds = path.join(state, CREDENTIALS_FILE);
    const cf = lstatOrNull(ctx, creds);
    if (cf) {
      const before = out.length;
      checkKeyFile(ctx, creds, out, 'the CLI login file');
      if (out.length === before) out.push({ status: 'warn', message: FILE_CREDENTIALS_WARNING, fix: 'install a keychain (Secret Service on Linux), then run governagents logout and governagents init', path: creds });
    }
    if (out.length === 0) out.push({ status: 'ok', message: `${state}${checked ? ` and ${checked} key file${checked === 1 ? '' : 's'}` : ''} are yours alone (0700 directories, 0600 files)`, path: state });
    return out;
  },
};
