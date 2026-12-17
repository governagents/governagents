import { spawn } from 'node:child_process';
import { accessSync, constants, mkdtempSync, realpathSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as nodePath from 'node:path';
import { basename, delimiter, isAbsolute, resolve } from 'node:path';
import { flagSpecFor, splitFlags } from '@governagents/policy/commands';
import { type DaemonCredential, type DaemonRequest } from '../daemon/protocol';
import { childEnvironment } from '../hook/exec-lease';
import { awsSessionOutput } from '../helpers/aws-credential-process';
import { fetchNativeCredential } from '../helpers/native-credential';
import { proxyAwsAccessKeyId } from '@governagents/agent-identity/token-family';
import { EXEC_NOT_FOUND_EXIT, EXEC_REFUSED_EXIT, type ExecProcess } from './main';
import { windowsChildEnvironment, windowsLaunch } from './windows';

const BLOCKED = /^(?:sh|bash|zsh|fish|dash|ash|ksh\d*|csh|tcsh|pwsh|powershell|cmd|python(?:w|\d+(?:\.\d+)*)?|pypy\d*|node(?:js)?|bun|deno|ruby(?:\d+(?:\.\d+)*)?|perl(?:\d+(?:\.\d+)*)?|php\d*|lua(?:\d+(?:\.\d+)*)?|luajit|julia|rscript|r|osascript|tclsh\d*|wish\d*|awk|gawk|mawk|nawk|expect|busybox|env|xargs|sudo|su|doas|command|exec|nohup|nice|timeout|time|chroot|setsid|wscript|cscript)$/i;
const programName = (s: string) => basename(s.replace(/\\/g, '/')).replace(/\.exe$/i, '');
const W = nodePath.win32;
export interface ExecSourceDeps {
  env: Readonly<Record<string, string | undefined>>;
  now(): number;
  fetch(request: Extract<DaemonRequest, { op: 'fetch' }>): Promise<DaemonCredential>;
  resolve(program: string, env: Readonly<Record<string, string | undefined>>): string;
  /**
   * There is no `execve`, so the wrapper starts the command with the credential environment, its
   * stdin, stdout and stderr the wrapper's own, waits for it and exits with its code. Present only on Windows.
   */
  run?(file: string, argv: string[], env: Record<string, string>): Promise<number>;
  /** `win32` reads variable names without case and allows only an `.exe` or `.com` target. */
  os?: 'posix' | 'win32';
  /**
   * A new, empty directory for `gh`'s configuration (`GH_CONFIG_DIR`) when a GitHub App token is injected, so no
   * `hosts.yml`, alias or setting from the user's own gh configuration can send the token elsewhere (P1 review of
   * f658e4d8). The default is a fresh 0700 directory under the temporary folder.
   */
  emptyDir?(): string;
}

const freshEmptyDir = (): string => mkdtempSync(nodePath.join(tmpdir(), 'swayantra-gh-'));

/** A variable by Windows's rule (any case), and its removal in every spelling. */
const winGet = (env: Readonly<Record<string, string | undefined>>, name: string): string | undefined => Object.entries(env).find(([k]) => k.toUpperCase() === name)?.[1];
const winDelete = (env: Record<string, string>, name: string): void => { for (const k of Object.keys(env)) if (k.toUpperCase() === name) delete env[k]; };

/**
 * The program on Windows as `CreateProcess` is given it here: an absolute path, or the first `<dir>\<name><ext>`
 * over `PATH` and `PATHEXT` (`.COM;.EXE;.BAT;.CMD` when unset), never the current folder, which a repository controls.
 */
export function resolveSourceProgramWindows(program: string, env: Readonly<Record<string, string | undefined>>, fs: { isFile(p: string): boolean; realpath(p: string): string } = {
  isFile: (p) => { try { return statSync(p).isFile(); } catch { return false; } },
  realpath: (p) => realpathSync.native(p),
}): string {
  const exts = W.extname(program) ? [''] : (winGet(env, 'PATHEXT') ?? '.COM;.EXE;.BAT;.CMD').split(';').filter((e) => /^\.[A-Za-z0-9]+$/.test(e));
  const dirs = W.isAbsolute(program) ? [''] : /[\\/]/.test(program) ? null : (winGet(env, 'PATH') ?? '').split(';').filter((d) => W.isAbsolute(d));
  if (dirs === null) throw new Error('a relative program path is refused on Windows; give the program name or its absolute path');
  for (const dir of dirs) for (const ext of exts) {
    const file = dir ? W.join(dir, `${program}${ext.toLowerCase()}`) : `${program}${ext.toLowerCase()}`;
    if (fs.isFile(file)) return fs.realpath(file);
  }
  throw new Error('program not found');
}

/** A Windows target that is not a program file runs inside a shell or a script host, which holds the credential too. */
export function windowsTargetRefusal(file: string): string | null {
  return /\.(?:exe|com)$/i.test(file) ? null : `${W.basename(file)} is not a program file (.exe or .com): batch files and scripts run inside cmd.exe, PowerShell or a script host, so a credential is not injected into them`;
}

export function resolveSourceProgram(program: string, env: Readonly<Record<string, string | undefined>>): string {
  const candidates = isAbsolute(program) || program.includes('/') ? [resolve(program)]
    : (env.PATH ?? '/usr/bin:/bin').split(delimiter).map((dir) => resolve(dir || '.', program));
  for (const file of candidates) {
    try {
      if (!statSync(file).isFile()) continue;
      accessSync(file, constants.X_OK);
      return realpathSync(file);
    } catch (e) {
      if (e && typeof e === 'object' && 'code' in e && ['ENOENT', 'ENOTDIR', 'EACCES'].includes(String(e.code))) continue;
      throw new Error('could not inspect the executable');
    }
  }
  throw new Error('program not found or not executable');
}

function parse(args: readonly string[]) {
  const at = args.indexOf('--');
  const flags = at < 0 ? [] : args.slice(0, at);
  const source = flags.length === 2 && flags[0] === '--source' ? flags[1]
    : flags.length === 1 && flags[0]!.startsWith('--source=') ? flags[0]!.slice(9) : undefined;
  const argv = at < 0 ? [] : [...args.slice(at + 1)];
  if (!source || source.length > 128 || /[\r\n\0]/.test(source) || !argv.length || argv.length > 1024
    || argv.some((s) => s.length > 8192 || s.includes('\0'))) throw new Error('expected exec --source <source> -- <program> [args]');
  return { source, argv };
}

export function sourceCommandRefusal(argv: readonly string[], resolved = argv[0]!): string | null {
  const program = programName(argv[0]!), actual = programName(resolved);
  if (BLOCKED.test(program) || BLOCKED.test(actual)) return 'credential injection into shells, interpreters or command-launch wrappers is refused';
  if (argv.some((arg) => arg.includes('\\!'))) return 'psql shell escape (\\!) is refused';
  const gh = splitFlags(argv.slice(1), { value: 'R', longValue: ['--repo', '--hostname'], canonical: { '-R': '--repo' } }).operands;
  if ((program === 'gh' || actual === 'gh') && (gh[0] === 'alias' || (gh[0] === 'extension' && gh[1] === 'exec'))) return 'gh aliases and extension exec are refused';
  const railway = splitFlags(argv.slice(1), { value: 'pse', longValue: ['--project', '--service', '--environment'] }).operands;
  if ((program === 'railway' || actual === 'railway') && railway[0] === 'run'
    && railway[1] && BLOCKED.test(programName(railway[1]))) return 'railway run with a shell or interpreter is refused';
  return null;
}

/**
 * The host a `GH_REPO` value names (`HOST/OWNER/REPO`, a URL, or `git@HOST:OWNER/REPO`), lower case, or null when it
 * names none (`OWNER/REPO`, which gh resolves against GH_HOST).
 */
export function ghRepoHost(value: string): string | null {
  const url = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?([^/:?#]+)/i.exec(value);
  if (url) return url[1]!.toLowerCase();
  const scp = /^[^@\s/]+@([^:/\s]+):/.exec(value);
  if (scp) return scp[1]!.toLowerCase();
  const parts = value.split('/').filter(Boolean);
  return parts.length >= 3 ? parts[0]!.toLowerCase() : null;
}

/** github.com and its own subdomains: the hosts a GitHub App token for github.com belongs to. */
export const isGithubComHost = (host: string): boolean => host === 'github.com' || host.endsWith('.github.com');

function credentialEnvironment(credential: DaemonCredential, argv: string[], file: string, original: ExecSourceDeps['env'], windows = false, emptyDir: () => string = freshEmptyDir, warn: (message: string) => void = () => {}): Record<string, string> {
  const env = windows ? windowsChildEnvironment(original) : childEnvironment(original);
  // On Windows a name is one variable in any case (`Path`, `PATH`): a removal removes every spelling.
  const drop = (name: string) => { if (windows) winDelete(env, name); else delete env[name]; };
  const program = programName(argv[0]!);
  if (!credential.secret || credential.secret.includes('\0')) throw new Error('invalid provider credential');
  switch (credential.provider) {
    case 'postgres-role': {
      if (credential.delivery === 'proxied') {
        const endpoint = credential.scope.proxyEndpoint;
        if (typeof endpoint !== 'string') throw new Error('Postgres proxy endpoint missing');
        const url = new URL(endpoint);
        const user = proxyAwsAccessKeyId(credential.secret);
        if (url.protocol !== 'postgresql:' || url.username || url.password || url.search || url.hash || !user) throw new Error('invalid Postgres proxy configuration');
        // On Windows a PG* or DATABASE_URL variable in any case is the same variable.
        for (const key of Object.keys(env)) if ((windows ? key.toUpperCase() : key).startsWith('PG')) delete env[key];
        drop('DATABASE_URL');
        env.PGHOST = url.hostname.replace(/^\[|\]$/g, '');
        env.PGPORT = url.port || '5432';
        env.PGUSER = user;
        env.PGPASSWORD = credential.secret;
        env.PGSSLMODE = 'verify-full';
        env.PGSSLROOTCERT = 'system';
        if (typeof credential.scope.database !== 'string' || !credential.scope.database) throw new Error('Postgres proxy database missing');
        env.PGDATABASE = credential.scope.database;
        // libpq connection strings and flags override PG*; a proxied helper must not send its lease elsewhere.
        const flags = splitFlags(argv.slice(1), flagSpecFor('psql'));
        if (flags.flags.some((flag) => ['--host', '--port', '--username', '--dbname', '--service'].includes(flag))
          || flags.operands.length || argv.some((arg) => /(?:postgres(?:ql)?:\/\/|(?:host|hostaddr|service|password)=)/i.test(arg))) {
          throw new Error('explicit Postgres connection overrides are refused for proxied credentials');
        }
        break;
      }
      const flags = splitFlags(argv.slice(1), flagSpecFor('psql'));
      if ((program === 'psql' || programName(file) === 'psql') && !['--command', '--file', '-l', '--list', '-V', '--version', '-?', '--help'].some((flag) => flags.flags.includes(flag))) {
        throw new Error('interactive psql with a returned credential is refused; use -c or -f');
      }
      let url: URL;
      try { url = new URL(credential.secret); } catch { throw new Error('invalid Postgres credential'); }
      if (!['postgres:', 'postgresql:'].includes(url.protocol) || !url.hostname || !url.username || !url.password || !url.pathname.slice(1)
        || url.hash || [...url.searchParams.keys()].some((key) => key !== 'sslmode')) throw new Error('unsupported Postgres credential');
      for (const key of Object.keys(env)) if ((windows ? key.toUpperCase() : key).startsWith('PG')) delete env[key];
      drop('DATABASE_URL');
      env.DATABASE_URL = credential.secret;
      try {
        env.PGHOST = url.hostname.replace(/^\[|\]$/g, ''); env.PGPORT = url.port || '5432';
        env.PGUSER = decodeURIComponent(url.username); env.PGPASSWORD = decodeURIComponent(url.password); env.PGDATABASE = decodeURIComponent(url.pathname.slice(1));
      } catch { throw new Error('invalid Postgres credential encoding'); }
      if (url.searchParams.has('sslmode')) env.PGSSLMODE = url.searchParams.get('sslmode')!;
      break;
    }
    case 'github-app':
      drop('GITHUB_TOKEN'); drop('GH_ENTERPRISE_TOKEN'); drop('GITHUB_ENTERPRISE_TOKEN'); drop('GH_TOKEN');
      // P1 review of f658e4d8: the token is the lease's, for the lease's host. gh authenticates GH_TOKEN only on
      // github.com-family hosts (an app token for GitHub Enterprise Server would need GH_ENTERPRISE_TOKEN), so the
      // lease's host is github.com. A caller's GH_HOST (`GH_HOST=github.localhost`) or gh configuration (hosts.yml,
      // aliases, `http_unix_socket`) must not choose where it goes: GH_HOST is pinned and the configuration is empty.
      drop('GH_HOST'); drop('GH_CONFIG_DIR');
      {
        // A GH_REPO naming another host (`GH_REPO=github.localhost/o/r`) would point gh, and the token, there: it is
        // not passed to the command, and the host (never the token) is reported. Nothing is refused; the argv the
        // lease binds is untouched (P1 review follow-up).
        const repo = windows ? winGet(env, 'GH_REPO') : env.GH_REPO;
        const host = repo === undefined ? null : ghRepoHost(repo);
        if (host !== null && !isGithubComHost(host)) {
          drop('GH_REPO');
          warn(`warning: GH_REPO names ${JSON.stringify(host.slice(0, 253))}, not github.com, the host of this GitHub App token; it was not passed to the command`);
        }
      }
      env.GH_TOKEN = credential.secret; env.GH_HOST = 'github.com'; env.GH_CONFIG_DIR = emptyDir(); break;
    case 'railway-project-token':
      drop('RAILWAY_API_TOKEN'); drop('RAILWAY_TOKEN'); env.RAILWAY_TOKEN = credential.secret; break;
    case 'aws-sts': {
      if (argv.some((arg) => arg === '--profile' || arg.startsWith('--profile='))) throw new Error('explicit AWS --profile can bypass environment credentials; use the native credential_process profile instead');
      const aws = awsSessionOutput(credential);
      drop('AWS_SECURITY_TOKEN'); drop('AWS_ACCESS_KEY_ID'); drop('AWS_SECRET_ACCESS_KEY'); drop('AWS_SESSION_TOKEN');
      env.AWS_ACCESS_KEY_ID = aws.AccessKeyId; env.AWS_SECRET_ACCESS_KEY = aws.SecretAccessKey; env.AWS_SESSION_TOKEN = aws.SessionToken;
      break;
    }
    default: throw new Error('provider has no supported exec environment mapping');
  }
  return env;
}

/**
 * Start the command on Windows (`ExecSourceDeps.run`): the program directly (never cmd.exe, which
 * `windowsTargetRefusal` keeps out), each argument quoted by the C runtime's rules (`windowsLaunch`), the wrapper's
 * console and stdio; Ctrl+C reaches the child through the console the two share and the wrapper waits for it.
 */
export function windowsRunChild(systemDir: string | null): NonNullable<ExecSourceDeps['run']> {
  return (file, argv, env) => {
    const launch = windowsLaunch([file, ...argv.slice(1)], systemDir);
    if (!launch.ok) return Promise.reject(new Error(launch.reason));
    return new Promise<number>((resolveExit, reject) => {
      const ignore = () => {};
      const sigs = ['SIGINT', 'SIGBREAK'] as const;
      for (const sig of sigs) process.on(sig, ignore);
      const done = () => { for (const sig of sigs) process.off(sig, ignore); };
      const child = spawn(launch.file, launch.rest ? [launch.rest] : [], { env, stdio: 'inherit', windowsVerbatimArguments: true, argv0: launch.argv0, windowsHide: false });
      child.once('error', (e) => { done(); reject(e); });
      child.once('exit', (code) => { done(); resolveExit(typeof code === 'number' ? code : 1); });
    });
  };
}

function defaultSourceDeps(): ExecSourceDeps {
  // Only an `.exe` or `.com` is started on Windows, never cmd.exe, so no System folder is needed.
  if (process.platform === 'win32') return { env: { ...process.env }, now: () => Date.now(), fetch: fetchNativeCredential, resolve: (p, env) => resolveSourceProgramWindows(p, env), run: windowsRunChild(null), os: 'win32' };
  return { env: { ...process.env }, now: () => Date.now(), fetch: fetchNativeCredential, resolve: resolveSourceProgram };
}

export async function execSourceMain(args: readonly string[], proc: ExecProcess, deps: ExecSourceDeps = defaultSourceDeps()): Promise<void> {
  let ready: { file: string; argv: string[]; env: Record<string, string> };
  const windows = deps.os === 'win32';
  const nonceOf = () => (windows ? winGet(deps.env, 'SWAYANTRA_LEASE') : deps.env.SWAYANTRA_LEASE);
  try {
    const { source, argv } = parse(args);
    const staticRefusal = sourceCommandRefusal(argv);
    if (staticRefusal) throw new Error(staticRefusal);
    const file = deps.resolve(argv[0]!, deps.env);
    const resolvedRefusal = sourceCommandRefusal(argv, file) ?? (windows ? windowsTargetRefusal(file) : null);
    if (resolvedRefusal) throw new Error(resolvedRefusal);
    const nonce = nonceOf();
    const credential = await deps.fetch({ op: 'fetch', source, argv, ...(nonce ? { nonce } : {}) });
    if ((credential.expiresAt === null && ['aws-sts', 'postgres-role', 'github-app'].includes(credential.provider))
      || (credential.expiresAt !== null && (!Number.isFinite(Date.parse(credential.expiresAt)) || Date.parse(credential.expiresAt) <= deps.now()))) throw new Error('provider credential has no valid expiry');
    const warn = (message: string) => { proc.stderr.write(`governagents exec: ${message.replace(/[\r\n\0]/g, ' ')}\n`); };
    ready = { file, argv, env: credentialEnvironment(credential, argv, file, deps.env, windows, deps.emptyDir ?? freshEmptyDir, warn) };
  } catch (e) {
    const raw = e instanceof Error ? e.message : 'credential request failed', nonce = nonceOf();
    const reason = (nonce ? raw.split(nonce).join('[redacted]') : raw).replace(/[\r\n\0]/g, ' ').slice(0, 400);
    proc.stderr.write(`governagents exec: refused: ${reason}\n`); proc.exit(EXEC_REFUSED_EXIT); return;
  }
  // Windows starts the command and waits for it (no execve there).
  if (deps.run) {
    let code: number;
    try { code = await deps.run(ready.file, ready.argv, ready.env); }
    catch (e) {
      const errno = e && typeof e === 'object' && 'code' in e ? e.code : undefined;
      proc.stderr.write('governagents exec: could not start the command\n'); proc.exit(errno === 'ENOENT' ? EXEC_NOT_FOUND_EXIT : EXEC_REFUSED_EXIT); return;
    }
    proc.exit(code); return;
  }
  if (!proc.execve) {
    proc.stderr.write('governagents exec: refused: this build cannot replace itself with the command\n'); proc.exit(EXEC_REFUSED_EXIT); return;
  }
  try { proc.execve(ready.file, ready.argv, ready.env); }
  catch (e) {
    const code = e && typeof e === 'object' && 'code' in e ? e.code : undefined;
    proc.stderr.write('governagents exec: could not start the command\n'); proc.exit(code === 'ENOENT' ? EXEC_NOT_FOUND_EXIT : EXEC_REFUSED_EXIT); return;
  }
  proc.exit(0);
}
