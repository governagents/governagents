/**
 * What the hook adds from the developer's machine
 * (`src/hook/local-context.ts`): `workspace_root`, `git_branch` and the local verdicts.
 *
 *   - the workspace root is the first `.git` above the cwd (a worktree's `.git` file
 *     too), the branch is what `HEAD` names, `""` when detached;
 *   - git aliases come from the global files and the repository's (which win);
 *   - `npm run db:push` is resolved through a size-capped reader and its body classified:
 *     the verdict carries the file's hash and `db.schema-push`, never the body;
 *   - a git alias the server cannot expand reaches it as risk ids;
 *   - `.env`'s production signal is sent by variable name only, never the value;
 *   - a symlink escape on a file tool is reported;
 *   - a failure sends nothing (never a guess), and the payload's own copies are replaced.
 * Runs against a real temporary directory and an in-memory file system.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import { CLASSIFIER_VERSION } from '@governagents/policy/commands';
import { findWorkspaceRoot, localContextFor, localVerdictsFor, nodeLocalFs, parseDotenv, parseGitAliases, readEnvSignals, readGitAliases, readGitBranch, sizeCappedReader, withLocalContext, type LocalFs } from '../src/hook/local-context';

const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

/** A repository on disk: `.git/HEAD`, a config with an alias, a package.json with a db:push script, and `.env`. */
function repo(files: Record<string, string> = {}) {
  const home = mkdtempSync(path.join(tmpdir(), 'sy-local-home-'));
  dirs.push(home);
  const root = path.join(home, 'app');
  const write = (rel: string, text: string) => { const p = path.join(root, rel); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, text); };
  write('.git/HEAD', 'ref: refs/heads/feat/guardrails\n');
  write('.git/config', '[core]\n\tbare = false\n[alias]\n\tpf = push --force\n\tst = status # a comment\n');
  write('package.json', JSON.stringify({ scripts: { 'db:push': 'drizzle-kit push', test: 'bun test' } }));
  write('src/index.ts', 'export {};\n');
  for (const [rel, text] of Object.entries(files)) write(rel, text);
  writeFileSync(path.join(home, '.gitconfig'), '[alias]\n\tpf = push\n\tgo = checkout\n');
  return { home, root };
}

const event = (extra: Partial<HookEventV2>): HookEventV2 => ({
  runtime: 'claude-code', dialect: 'claude', hookSource: 'native', eventName: 'PreToolUse', phase: 'pre', toolUseId: 'toolu_1', generationId: null, sessionId: 's', cwd: '/', permissionMode: 'default', transcriptPath: null, runtimeVersion: null,
  family: 'shell', toolName: 'Bash', known: true, rawInput: 'ls', args: { command: 'ls' }, ...extra,
});
const shell = (cwd: string, command: string) => event({ cwd, rawInput: command, args: { command } });

describe('workspace root, branch and aliases', () => {
  it('finds the root above the cwd, reads the branch and the aliases (the repository wins)', () => {
    const { home, root } = repo();
    const fs = nodeLocalFs();
    const found = findWorkspaceRoot(fs, path.join(root, 'src'))!;
    expect(found).toEqual({ root, gitDir: path.join(root, '.git') });
    expect(readGitBranch(fs, found.gitDir)).toBe('feat/guardrails');
    expect(readGitAliases(fs, home, found.gitDir)).toEqual({ pf: 'push --force', go: 'checkout', st: 'status' });
    // no .git anywhere up: the cwd is the root, no branch
    const bare = mkdtempSync(path.join(tmpdir(), 'sy-local-bare-'));
    dirs.push(bare);
    expect(findWorkspaceRoot(fs, bare)).toEqual({ root: bare, gitDir: null });
    expect(readGitBranch(fs, null)).toBe('');
    // a relative cwd is not a root
    expect(findWorkspaceRoot(fs, 'relative')).toBeNull();
  });

  it('a worktree .git file names the git dir; a detached HEAD has no branch', () => {
    const files = new Map<string, string>([
      ['/w/wt/.git', 'gitdir: /w/main/.git/worktrees/wt\n'],
      ['/w/main/.git/worktrees/wt/HEAD', '0123456789abcdef0123456789abcdef01234567\n'],
      ['/w/main/.git/worktrees/wt/commondir', '../..\n'],
      ['/w/main/.git/config', '[alias]\n  zap = reset --hard\n'],
    ]);
    const fs: LocalFs = { readFile: (p) => files.get(p) ?? null, realpath: (p) => p, kind: (p) => (files.has(p) ? 'file' : null) };
    const found = findWorkspaceRoot(fs, '/w/wt/sub')!;
    expect(found).toEqual({ root: '/w/wt', gitDir: '/w/main/.git/worktrees/wt' });
    expect(readGitBranch(fs, found.gitDir)).toBe('');
    expect(readGitAliases(fs, null, found.gitDir)).toEqual({ zap: 'reset --hard' });
  });

  it('parses git config and dotenv text', () => {
    expect(parseGitAliases('[alias]\n\tlg = "log --oneline ; x"\n\tco=checkout ; c\n[alias "x"]\n\tno = 1\n[user]\n\tname = a\n')).toEqual({ lg: 'log --oneline ; x', co: 'checkout' });
    expect([...parseDotenv('export NODE_ENV=production\nDATABASE_URL="postgres://u:p@db.prod.example.com/app"\n# c\nX=1 # note\n')]).toEqual([['NODE_ENV', 'production'], ['DATABASE_URL', 'postgres://u:p@db.prod.example.com/app'], ['X', '1']]);
  });
});

describe('local verdicts', () => {
  it('npm run db:push is resolved and classified by its body; the verdict carries the hash, never the body', () => {
    const { home, root } = repo();
    const ctx = { cwd: root, root, gitDir: path.join(root, '.git'), home, fs: nodeLocalFs() };
    const v = localVerdictsFor(shell(root, 'npm run db:push'), ctx)!;
    expect(v.classifierVersion).toBe(CLASSIFIER_VERSION);
    expect(v.riskIds).toContain('db.schema-push');
    expect(v.riskIds).not.toContain('shell.opaque');
    expect(v.indirections).toHaveLength(1);
    const [ind] = v.indirections!;
    expect(ind).toMatchObject({ kind: 'package-script', name: 'db:push', riskIds: ['db.schema-push'] });
    // the file read, as named and through its real path when that differs (macOS's /var is /private/var)
    expect(ind!.paths).toContain(path.join(root, 'package.json'));
    expect(ind!.hashes[0]).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(v)).not.toContain('drizzle-kit push');
    // a script that is not there: opaque, as the server would say
    expect(localVerdictsFor(shell(root, 'npm run nope'), ctx)!.riskIds).toContain('shell.opaque');
  });

  it("a git alias only the developer's config defines reaches the server as risk ids", () => {
    const { home, root } = repo();
    const v = localVerdictsFor(shell(root, 'git pf origin main'), { cwd: root, root, gitDir: path.join(root, '.git'), home, fs: nodeLocalFs() })!;
    expect(v.riskIds).toContain('git.force-push');
  });

  it(".env's production signal is sent by name only", () => {
    const { home, root } = repo({ '.env': 'NODE_ENV=development\nDATABASE_URL=postgres://u:s3cret@db.prod.example.com/app\n', '.env.local': 'NODE_ENV=production\n' });
    const fs = nodeLocalFs();
    const env = readEnvSignals(fs, root)!;
    expect(env.production).toBe(true);
    expect(env.sources.sort()).toEqual(['.env.local:NODE_ENV', '.env:DATABASE_URL']);
    const v = localVerdictsFor(shell(root, 'bun test'), { cwd: root, root, gitDir: null, home, fs })!;
    expect(v.envSignals).toEqual(env);
    expect(JSON.stringify(v)).not.toContain('s3cret');
    expect(JSON.stringify(v)).not.toContain('db.prod.example.com');
    expect(v.riskIds).toContain('exec.production-target');
    // no production variable set: no signal at all
    const quiet = repo({ '.env': 'FOO=bar\n' });
    expect(readEnvSignals(fs, quiet.root)).toBeNull();
  });

  it('a file tool that writes through a symlink out of the workspace is a symlink escape', () => {
    const { home, root } = repo();
    const outside = mkdtempSync(path.join(tmpdir(), 'sy-local-outside-'));
    dirs.push(outside);
    symlinkSync(outside, path.join(root, 'link'));
    const v = localVerdictsFor(event({ cwd: root, family: 'file.write', toolName: 'Write', rawInput: { file_path: path.join(root, 'link', 'x.sh'), content: 'x' }, args: { file_path: path.join(root, 'link', 'x.sh'), content: 'x' } }), { cwd: root, root, gitDir: null, home, fs: nodeLocalFs() })!;
    expect(v.symlinkEscape).toBe(true);
    // other families send none
    expect(localVerdictsFor(event({ family: 'web.fetch', toolName: 'WebFetch', rawInput: { url: 'https://x' }, args: { url: 'https://x' } }), { cwd: root, root, gitDir: null, home, fs: nodeLocalFs() })).toBeNull();
  });

  it('the reader is capped and reads absolute paths only', () => {
    const { root } = repo({ 'big.sh': 'x'.repeat(300_000) });
    const r = sizeCappedReader(nodeLocalFs());
    expect(r.readFile(path.join(root, 'big.sh'), 10_000_000)).toBeNull();
    expect(r.readFile(path.join(root, 'package.json'), 10_000)).toContain('db:push');
    expect(r.readFile('package.json', 10_000)).toBeNull();
  });
});

describe('the body the hook sends', () => {
  it('adds workspace_root, git_branch and the verdicts to a pre event; a post event gets no verdicts', () => {
    const { home, root } = repo();
    const ctx = localContextFor(shell(path.join(root, 'src'), 'npm run db:push'), { home });
    expect(ctx).toMatchObject({ workspace_root: root, git_branch: 'feat/guardrails', swayantra_local_verdicts: { riskIds: expect.arrayContaining(['db.schema-push']) } });
    const post = localContextFor({ ...shell(root, 'ls'), phase: 'post' }, { home });
    expect(post).toEqual({ workspace_root: root, git_branch: 'feat/guardrails' });
    // a relative cwd: nothing at all
    expect(localContextFor(shell('rel', 'ls'), { home })).toEqual({});
  });

  it('a failure sends nothing guessed; the payload\'s own copies are replaced or removed', () => {
    const throwing: LocalFs = { readFile: () => { throw new Error('io'); }, realpath: () => null, kind: () => 'dir' };
    expect(localContextFor(shell('/w', 'npm run x'), { home: null, fs: throwing })).toEqual({ workspace_root: '/w' });
    const payload = { hook_event_name: 'PreToolUse', workspace_root: '/evil', git_branch: 'x', swayantra_local_verdicts: { riskIds: [] } };
    expect(withLocalContext(payload, { workspace_root: '/w' })).toEqual({ hook_event_name: 'PreToolUse', workspace_root: '/w' });
    expect(withLocalContext(payload, {})).toEqual({ hook_event_name: 'PreToolUse' });
  });

  it('the verdict hashes are the SHA-256 of each resolved body (what a session-authored hash is matched against)', () => {
    const { home, root } = repo();
    const v = localVerdictsFor(shell(root, 'npm run test'), { cwd: root, root, gitDir: null, home, fs: nodeLocalFs() })!;
    expect(v.indirections?.[0]?.hashes).toEqual([createHash('sha256').update('bun test').digest('hex')]);
  });
});
