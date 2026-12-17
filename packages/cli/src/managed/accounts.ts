/**
 * The OS accounts a managed install enrolls.
 *
 * The installer runs as root, so it never reads `$HOME` or `$USER`: each account comes from the account database
 * (`/usr/bin/id -P <name>` on macOS, `/etc/passwd` then `getent` on Linux, as 1.4's hook reads its own account), with
 * its uid, primary gid and home. `--user <name>` names them; with none, macOS takes the account logged in at the
 * console (the owner of `/dev/console`), and Linux asks for `--user`.
 *
 * The git email (`user.email` in `~/.gitconfig` or `~/.config/git/config`) is read for seat attribution only and sent
 * once, at enrollment. Root reads it from a file the account owns, so a file that is a symbolic link, is
 * not the account's, or is large is skipped (opened with `O_NOFOLLOW`, checked on the open file), and only a value
 * shaped like an email is kept. `--no-git-email` sends
 * none.
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import { spawnSync } from 'node:child_process';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import * as path from 'node:path';

export interface ManagedAccount {
  name: string;
  uid: number;
  gid: number;
  home: string;
}

/** The OS account names `POST /fleet/enroll` takes (the server's `FLEET_OS_USER_RE`, copied: the CLI never imports tenant code). */
export const OS_USER_RE = /^[A-Za-z0-9._@\\-][A-Za-z0-9._@\\ -]{0,63}$/;
const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;
const MAX_GITCONFIG_BYTES = 64 * 1024;

/** One account-database line: Linux `/etc/passwd` (7 fields) or macOS `id -P` (10 fields), with the gid. */
export function parsePasswdLine(line: string): ManagedAccount | null {
  const f = line.replace(/\r?\n$/, '').split(':');
  const home = f.length === 10 ? f[8] : f.length === 7 ? f[5] : undefined;
  const uid = Number(f[2]);
  const gid = Number(f[3]);
  if (!f[0] || !Number.isInteger(uid) || uid < 0 || !Number.isInteger(gid) || gid < 0 || !home || !path.isAbsolute(home)) return null;
  return { name: f[0], uid, gid, home };
}

export type AccountLookup = { ok: true; account: ManagedAccount } | { ok: false; reason: string };

/** What the lookups need from the system; tests pass fakes. */
export interface AccountSystem {
  platform: string;
  readFile(file: string): string;
  /** Runs an absolute-path command with an empty environment; stdout, or null when it failed. */
  run(command: string, args: string[]): string | null;
  /** The uid owning `/dev/console` (macOS), or null. */
  consoleUid(): number | null;
}

export const realAccountSystem = (): AccountSystem => ({
  platform: process.platform,
  readFile: (f) => readFileSync(f, 'utf8'),
  run: (command, args) => {
    const r = spawnSync(command, args, { env: {}, encoding: 'utf8', timeout: 5_000, stdio: ['ignore', 'pipe', 'ignore'] });
    return r.status === 0 && typeof r.stdout === 'string' ? r.stdout : null;
  },
  consoleUid: () => { try { return lstatSync('/dev/console').uid; } catch { return null; } },
});

function matching(out: string | null, test: (a: ManagedAccount) => boolean): ManagedAccount | null {
  for (const line of (out ?? '').split('\n')) {
    const a = parsePasswdLine(line);
    if (a && test(a)) return a;
  }
  return null;
}

/** An account by name, from the account database; root and malformed names are refused. */
export function lookupAccount(name: string, sys: AccountSystem): AccountLookup {
  if (!OS_USER_RE.test(name)) return { ok: false, reason: `${JSON.stringify(name)} is not an OS account name` };
  let a: ManagedAccount | null = null;
  if (sys.platform === 'darwin') a = matching(sys.run('/usr/bin/id', ['-P', name]), (x) => x.name === name);
  else if (sys.platform === 'linux') {
    let local: string | null = null;
    try { local = sys.readFile('/etc/passwd'); } catch { local = null; }
    a = matching(local, (x) => x.name === name) ?? matching(sys.run('/usr/bin/getent', ['passwd', name]), (x) => x.name === name) ?? matching(sys.run('/bin/getent', ['passwd', name]), (x) => x.name === name);
  } else return { ok: false, reason: `${sys.platform} is not supported yet` };
  if (!a) return { ok: false, reason: `the OS account ${name} is not in the account database` };
  if (a.uid === 0) return { ok: false, reason: `${name} is root; a managed install enrolls the developer accounts coding agents run as` };
  return { ok: true, account: a };
}

/** The accounts to enroll: `--user` names, else the console account on macOS. */
export function resolveAccounts(names: readonly string[], sys: AccountSystem): { ok: true; accounts: ManagedAccount[] } | { ok: false; reason: string } {
  const wanted = [...new Set(names)];
  if (wanted.length === 0) {
    if (sys.platform !== 'darwin') return { ok: false, reason: 'name the developer accounts to enroll with --user <name> (repeat it, or give a comma list)' };
    const uid = sys.consoleUid();
    if (uid === null || uid === 0) return { ok: false, reason: 'no one is logged in at the console, so there is no account to enroll: pass --user <name>' };
    const a = matching(sys.run('/usr/bin/id', ['-P', String(uid)]), (x) => x.uid === uid);
    if (!a) return { ok: false, reason: `the console account (uid ${uid}) is not in the account database: pass --user <name>` };
    wanted.push(a.name);
  }
  const accounts: ManagedAccount[] = [];
  for (const n of wanted) {
    const r = lookupAccount(n, sys);
    if (!r.ok) return { ok: false, reason: r.reason };
    if (accounts.some((x) => x.uid === r.account.uid)) continue;
    accounts.push(r.account);
  }
  return { ok: true, accounts };
}

/** `user.email` of one git config text (`[user]` section, `email = …`), or null. */
export function gitEmailOf(text: string): string | null {
  let section = '';
  let email: string | null = null;
  for (const raw of text.split('\n')) {
    const line = raw.replace(/[#;].*$/, '').trim();
    if (!line) continue;
    const h = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"[^"]*")?\s*\]$/.exec(line);
    if (h) { section = h[1]!.toLowerCase(); continue; }
    if (section !== 'user') continue;
    const kv = /^email\s*=\s*(.*)$/i.exec(line);
    if (kv) email = kv[1]!.replace(/^"(.*)"$/, '$1').trim();
  }
  return email && email.length <= 320 && EMAIL_RE.test(email) ? email : null;
}

/** Reads a file the account owns, as root: null unless it is a regular file (never through a symbolic link), owned by `uid`, at most `max` bytes. */
export type ReadOwnedFile = (file: string, uid: number, max: number) => string | null;

/** `ReadOwnedFile` on the real file system: opened with `O_NOFOLLOW`, and the checks made on the open file, so a swap after a check cannot redirect the read. */
export const readOwnedFile: ReadOwnedFile = (file, uid, max) => {
  let fd: number;
  try { fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); } catch { return null; }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.uid !== uid || st.size > max) return null;
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) { const n = readSync(fd, buf, off, st.size - off, off); if (n <= 0) break; off += n; }
    return buf.subarray(0, off).toString('utf8');
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
};

/** The account's git email, from files it owns; null when there is none (or it cannot be read safely). */
export function readGitEmail(account: ManagedAccount, read: ReadOwnedFile = readOwnedFile): string | null {
  // The global file wins over the XDG one, as git reads them (the later of the two overrides).
  let email: string | null = null;
  for (const f of [path.join(account.home, '.config', 'git', 'config'), path.join(account.home, '.gitconfig')]) {
    const text = read(f, account.uid, MAX_GITCONFIG_BYTES);
    if (text !== null) email = gitEmailOf(text) ?? email;
  }
  return email;
}
