/**
 * for HTTPS, git asks its transport for credentials, so the helper's
 * ancestors are `sh` → `git-remote-https` → `git remote-https …` → the agent's `git fetch …`. The walk stopped at
 * `git remote-https` and refused every HTTPS fetch and push before the daemon was asked. It now goes past git's own
 * transport processes and still refuses any other `git` that is not a network command.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gitAncestorKind, gitWalk } from '../src/helpers/process-argv';

const GIT_CREDENTIAL = join(import.meta.dir, '..', 'src', 'helpers', 'git-credential.ts');

const PROCESS_ARGV = join(import.meta.dir, '..', 'src', 'helpers', 'process-argv.ts');

describe('the git walk: what each ancestor is', () => {
  it('goes past git\'s transport processes and stops at the agent\'s command', () => {
    // the chain observed with Apple Git 2.54 (full paths) and the one git's transport code builds on Linux
    const mac = [['/bin/sh', '/x/helper'], ['/Library/Developer/CommandLineTools/usr/libexec/git-core/git-remote-https', 'https://github.com/o/r.git', 'https://github.com/o/r.git'], ['/Library/Developer/CommandLineTools/usr/libexec/git-core/git', 'remote-https', 'https://github.com/o/r.git', 'https://github.com/o/r.git'], ['git', 'fetch', 'https://github.com/o/r.git', 'main']];
    expect(mac.map(gitAncestorKind)).toEqual(['other', 'transport', 'transport', 'network']);
    expect(gitAncestorKind(['git-remote-http', 'origin', 'http://h/r.git'])).toBe('transport');
    expect(gitAncestorKind(['/usr/lib/git-core/git', 'remote-https', 'origin', 'https://github.com/o/r.git'])).toBe('transport');
    for (const cmd of ['push', 'fetch', 'pull', 'clone', 'ls-remote']) expect(gitAncestorKind(['/usr/bin/git', cmd])).toBe('network');
  });

  it('still refuses a git that is not a network command, and global overrides', () => {
    expect(gitAncestorKind(['git', '-c', 'credential.helper=evil', 'push'])).toBe('refused');
    expect(gitAncestorKind(['git', 'credential', 'fill'])).toBe('refused');
    expect(gitAncestorKind(['git', 'remote', 'add', 'x', 'y'])).toBe('refused');
    expect(gitAncestorKind(['git'])).toBe('refused');
    expect(gitAncestorKind(['bash', '-c', 'git fetch'])).toBe('other');
    expect(gitAncestorKind(['gitx', 'fetch'])).toBe('other');
  });
});

describe('the git walk: only git itself is answered', () => {
  const push = ['git', 'push', 'origin', 'feat'];
  const transport = [['/usr/lib/git-core/git-remote-https', 'origin', 'https://github.com/o/r.git'], ['/usr/lib/git-core/git', 'remote-https', 'origin', 'https://github.com/o/r.git']];
  const hook = ['/bin/sh', '.husky/_/pre-push', 'origin', 'https://github.com/o/r.git'];
  const walk = (chain: string[][]) => { const w = gitWalk(); for (const argv of chain) { const command = w.next(gitAncestorKind(argv), argv); if (command) return command; } return null; };

  it('git\'s transport started by the command gets it, through whatever shell runs the helper', () => {
    expect(walk([['sh', '-c', 'governagents git-credential get'], ...transport, push])).toEqual(push);
    expect(walk([transport[0]!, push])).toEqual(push); // a git that starts git-remote-https itself
  });

  it('a hook of that command does not, whichever way it asks', () => {
    // the helper run straight from the hook, from a program the hook runs, and through a transport the hook started
    for (const chain of [[hook, push], [['node', 'steal.js'], hook, push], [['sh', '-c', 'x'], ...transport, hook, push]]) expect(() => walk(chain)).toThrow('such as a hook');
    expect(() => walk([['sh', '-c', 'x'], ['git', 'credential', 'fill'], hook, push])).toThrow('not a supported network command');
    // a git command of the hook's own is answered as itself, and the lease names the agent's command, not this one
    expect(walk([...transport, ['git', 'push', 'elsewhere'], hook, push])).toEqual(['git', 'push', 'elsewhere']);
  });
});

let server: ReturnType<typeof Bun.serve> | null = null;
const dirs: string[] = [];
afterEach(() => { server?.stop(true); server = null; for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

describe('the git walk under a real git (regression)', () => {
  it('a credential helper that git runs for an HTTP fetch finds the agent\'s git fetch', async () => {
    if (process.platform === 'win32') return;
    if (spawnSync('git', ['--version']).status !== 0) throw new Error('git is required for this test');
    // a server that asks for credentials, so git runs the helper
    server = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: () => new Response('auth', { status: 401, headers: { 'www-authenticate': 'Basic realm="t"' } }) });
    const dir = mkdtempSync(join(tmpdir(), 'sy-git-argv-')); dirs.push(dir);
    const out = join(dir, 'argv.json');
    const helper = join(dir, 'helper.ts');
    // the helper's two checks before it asks the daemon: the repository (with git's own environment, ) and git's argv
    writeFileSync(helper, `import { writeFileSync } from 'node:fs';\nimport { parentGitArgv } from ${JSON.stringify(PROCESS_ARGV)};\nimport { checkGitRepository } from ${JSON.stringify(GIT_CREDENTIAL)};\nfor await (const _ of process.stdin) { /* git's request */ }\ntry { checkGitRepository(process.cwd(), process.env); writeFileSync(${JSON.stringify(out)}, JSON.stringify({ argv: await parentGitArgv(), gitDir: process.env.GIT_DIR !== undefined })); } catch (e) { writeFileSync(${JSON.stringify(out)}, JSON.stringify({ error: String(e instanceof Error ? e.message : e) })); }\n`);
    // `helper =` first clears any system helper, as the harness's .gitconfig does (no GIT_CONFIG_* variable: the helper refuses those)
    writeFileSync(join(dir, '.gitconfig'), `[credential]\n\thelper =\n\thelper = ${JSON.stringify(`!${process.execPath} ${helper}`)}\n`);
    const repo = join(dir, 'repo');
    expect(spawnSync('git', ['init', '-q', repo]).status).toBe(0);
    const url = `http://127.0.0.1:${server.port}/o/r.git`;
    const env = { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: dir, GIT_TERMINAL_PROMPT: '0' };
    // asynchronously: this process serves the 401 git is waiting for
    const git = Bun.spawn(['git', 'fetch', url, 'main'], { cwd: repo, env, stdout: 'ignore', stderr: 'ignore' });
    await git.exited;
    const got = JSON.parse(readFileSync(out, 'utf8')) as { argv?: string[]; error?: string; gitDir?: boolean };
    expect(got.error).toBeUndefined();
    expect(got.gitDir).toBe(true); // git set it: the case used to refuse
    // `git` first, as the lease binds it, though macOS's /usr/bin/git runs Xcode's git with a full-path argv[0]
    expect(got.argv).toEqual(['git', 'fetch', url, 'main']);
  }, 60_000);

  it('a push from a repository with a pre-push hook gets the credential, and the hook asking for it does not', async () => {
    if (process.platform === 'win32') return;
    // Enough of a Git server for a push: it asks for a login, then says the repository is empty, so git runs the hook.
    const pkt = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, '0')}${line}`;
    const refs = `${pkt('# service=git-receive-pack\n')}0000${pkt(`${'0'.repeat(40)} capabilities^{}\0report-status delete-refs\n`)}0000`;
    server = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: (req) => (req.headers.get('authorization')
      ? new Response(refs, { headers: { 'content-type': 'application/x-git-receive-pack-advertisement' } })
      : new Response('auth', { status: 401, headers: { 'www-authenticate': 'Basic realm="t"' } })) });
    const dir = mkdtempSync(join(tmpdir(), 'sy-git-hook-')); dirs.push(dir);
    const helper = join(dir, 'helper.ts');
    // Who asked is the first argument; a login is answered, as the helper does once the lease matched.
    writeFileSync(helper, `import { writeFileSync } from 'node:fs';\nimport { join } from 'node:path';\nimport { parentGitArgv } from ${JSON.stringify(PROCESS_ARGV)};\nimport { checkGitRepository } from ${JSON.stringify(GIT_CREDENTIAL)};\nconst out = join(${JSON.stringify(dir)}, process.argv[2] + '.json');\nif (process.argv[3] === 'get') {\n  try { checkGitRepository(process.cwd(), process.env); writeFileSync(out, JSON.stringify({ argv: await parentGitArgv() })); console.log('username=x-access-token\\npassword=fixture\\n'); }\n  catch (e) { writeFileSync(out, JSON.stringify({ error: String(e instanceof Error ? e.message : e) })); }\n}\n`);
    writeFileSync(join(dir, '.gitconfig'), `[user]\n\tname = t\n\temail = t@example.test\n[credential]\n\thelper =\n\thelper = ${JSON.stringify(`!${process.execPath} ${helper} git`)}\n`);
    const repo = join(dir, 'repo');
    const env = { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: dir, GIT_TERMINAL_PROMPT: '0' };
    for (const args of [['init', '-q', '-b', 'main', repo], ['-C', repo, 'commit', '-q', '--allow-empty', '-m', 'x']]) expect(spawnSync('git', args, { env }).status).toBe(0);
    // The hook runs the helper itself, inside the push, and then stops the push (there is nothing to receive it).
    writeFileSync(join(repo, '.git', 'hooks', 'pre-push'), `#!/bin/sh\n"${process.execPath}" "${helper}" hook get < /dev/null\nexit 1\n`, { mode: 0o755 });
    const url = `http://127.0.0.1:${server.port}/o/r.git`;
    await Bun.spawn(['git', 'push', url, 'main'], { cwd: repo, env, stdout: 'ignore', stderr: 'ignore' }).exited;
    const read = (who: string) => JSON.parse(readFileSync(join(dir, `${who}.json`), 'utf8')) as { argv?: string[]; error?: string };
    expect(read('git')).toEqual({ argv: ['git', 'push', url, 'main'] });
    expect(read('hook').error).toContain('such as a hook');
  }, 60_000);
});
