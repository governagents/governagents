import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { SessionRegistry } from '../daemon/ancestry';

export async function processArgv(pid: number): Promise<string[]> {
  if (process.platform === 'linux') return readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0$/, '').split('\0');
  // Windows reads its ancestors' command lines in one WMI call (`parentGitArgv`, `parentCommandArgv` below).
  if (process.platform !== 'darwin') throw new Error('a single process argv is read on macOS and Linux only; Windows reads the ancestors together');
  const { dlopen, ptr } = await import('bun:ffi');
  const lib = dlopen('/usr/lib/libSystem.B.dylib', { sysctl: { args: ['ptr', 'u32', 'ptr', 'ptr', 'ptr', 'u64'], returns: 'i32' } });
  try {
    // Darwin KERN_PROCARGS2 returns argc, the executable path, then NUL-separated argv.
    const mib = new Int32Array([1, 49, pid]), bytes = Buffer.alloc(1024 * 1024), length = new BigUint64Array([BigInt(bytes.length)]);
    if (lib.symbols.sysctl(ptr(mib), 3, ptr(bytes), ptr(length), null, 0) !== 0) throw new Error('could not read parent argv');
    const argc = bytes.readInt32LE(0), end = Number(length[0]);
    if (argc < 1 || argc > 1024 || end > bytes.length) throw new Error('invalid parent argv');
    let at = bytes.indexOf(0, 4);
    if (at < 0) throw new Error('invalid parent argv');
    while (at < end && bytes[at] === 0) at++;
    const argv: string[] = [];
    for (let i = 0; i < argc; i++) {
      const next = bytes.indexOf(0, at);
      if (next < at || next >= end) throw new Error('invalid parent argv');
      argv.push(bytes.subarray(at, next).toString('utf8'));
      at = next + 1;
    }
    return argv;
  } finally { lib.close(); }
}

/**
 * What one of the helper's ancestors is to the git walk. Pure. For HTTPS, git asks for credentials from its transport:
 * `git fetch …` runs `git remote-https <remote> <url>`, which runs `git-remote-https`, which runs the helper (through
 * `sh`). Those two are git's own processes, never the command the agent ran, so the walk goes past them (before,
 * it stopped at `git remote-https` and refused every HTTPS fetch and push). Any other `git` is the command: a network
 * command, or refused (`git -c …`, global overrides). `parentGitArgv` reports it with `git` as the first word, as the
 * Windows walk does, since the lease binds the command as the agent wrote it (macOS's /usr/bin/git runs Xcode's git,
 * whose argv[0] is a full path).
 */
export function gitAncestorKind(argv: readonly string[]): 'other' | 'transport' | 'network' | 'refused' {
  const name = basename(argv[0] ?? '');
  if (/^git-remote-[A-Za-z0-9+.-]+$/.test(name)) return 'transport';
  if (name !== 'git') return 'other';
  if (/^remote-[A-Za-z0-9+.-]+$/.test(argv[1] ?? '')) return 'transport';
  return ['push', 'fetch', 'pull', 'clone', 'ls-remote'].includes(argv[1] ?? '') ? 'network' : 'refused';
}

/**
 * The walk from the helper up to the Git command it answers, nearest ancestor first. Only Git itself is answered: its
 * transport must be what asked, and the command must have started that transport. A program in between is one the
 * command ran, such as a `pre-push` hook: the command's variables reach it, the lease nonce among them, so without this
 * it could ask with the command's own argv and be given the credential. That is why a repository with hooks can be
 * served at all. `next` answers the command, or null to go on to the next ancestor.
 */
export function gitWalk(): { next(kind: ReturnType<typeof gitAncestorKind>, argv: readonly string[]): string[] | null } {
  let transport = false;
  const program = () => new Error('a program that the git command runs, such as a hook, asked for the credential; only git itself is given it');
  return {
    next(kind, argv) {
      if (kind === 'refused') throw new Error('parent git command is not a supported network command (global overrides are refused)');
      if (kind === 'transport') { transport = true; return null; }
      if (kind === 'network') {
        if (!transport) throw program();
        return ['git', ...argv.slice(1)];
      }
      if (transport) throw program();
      return null;
    },
  };
}

export async function parentGitArgv(): Promise<string[]> {
  if (process.platform === 'win32') return (await import('../daemon/windows-calls')).parentGitArgv();
  const walk = gitWalk();
  for (const proc of new SessionRegistry().ancestors(process.ppid)) {
    const argv = await processArgv(proc.pid);
    const command = walk.next(gitAncestorKind(argv), argv);
    if (command) return command;
  }
  throw new Error('no parent git network command');
}

export async function parentCommandArgv(command: 'aws' | 'kubectl' | 'docker'): Promise<string[]> {
  if (process.platform === 'win32') return (await import('../daemon/windows-calls')).parentCommandArgv(command);
  let client: string[] | undefined;
  for (const proc of new SessionRegistry().ancestors(process.ppid)) {
    const argv = await processArgv(proc.pid);
    if (basename(argv[0] ?? '') === command) return argv;
    // A Python console script's kernel argv contains its shebang interpreter.
    if (command === 'aws' && /^python(?:\d+(?:\.\d+)?)?$/.test(basename(argv[0] ?? '')) && basename(argv[1] ?? '') === 'aws') {
      return ['aws', ...argv.slice(2)];
    }
    // SDKs also invoke credential_process/exec plugins; the daemon still requires their exact lease argv.
    if (!client && argv.length && !['sh', 'bash', 'zsh', 'dash', 'fish', 'env'].includes(basename(argv[0]!))) client = argv;
  }
  if (client) return client;
  throw new Error(`no Govern Agents lease for this command: no parent ${command} process; run it through your coding agent`);
}
