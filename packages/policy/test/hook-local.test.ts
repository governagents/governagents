/**
 * The browser-safe local pass and the Cedar engine type:
 * `@swayantra/policy/hook-local` (the hook's local context and local secret scan with file access and path handling
 * injected), `@swayantra/policy/cedar-engine` (types only) and `@swayantra/policy/offline` (the Cedar-free modules
 * the offline replay runs). The compiled hook binds hook-local to `node:path` (`packages/cli/src/hook/local-context.ts`,
 * whose tests and `packages/cli/test/replay.test.ts` hold the two equal); this file covers the module itself.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve, win32 } from 'node:path';
import ts from 'typescript';
import { nodeCedar, CODING_AGENT_PACKS } from '../src';
import { fingerprintToken, VENDOR_SAMPLES, vendorSampleValue } from '../src/classify';
import {
  BUILTIN_SECRET_DETECTORS,
  findWorkspaceRoot,
  hookLocalPass,
  localContextFor,
  localSecretScan,
  localVerdictsFor,
  LOCAL_SCAN_INCOMPLETE,
  LOCAL_SCAN_SPLIT_SECRET,
  parseDotenv,
  parseGitAliases,
  posixNormalize,
  posixPath,
  readEnvSignals,
  readGitAliases,
  readGitBranch,
  scanShellCommandOf,
  shellCommandOf,
  sizeCappedReader,
  splitSecretInCommand,
  type HookLocalEvent,
  type LocalFs,
} from '../src/hook-local';

const PKG = join(import.meta.dir, '..');

/** An in-memory file system: files by absolute path, directories implied by them, plus `dirs`. */
function memFs(files: Record<string, string>, dirs: string[] = []): LocalFs {
  const allDirs = new Set(dirs);
  for (const p of [...Object.keys(files), ...dirs]) for (let d = posix.dirname(p); ; d = posix.dirname(d)) { allDirs.add(d); if (d === '/') break; }
  return {
    readFile: (p, max) => (p in files && new TextEncoder().encode(files[p]!).length <= max ? files[p]! : null),
    realpath: (p) => (p in files || allDirs.has(p) ? p : null),
    kind: (p) => (p in files ? 'file' : allDirs.has(p) ? 'dir' : null),
  };
}

const shell = (command: string, cwd = '/work/app'): HookLocalEvent => ({ runtime: 'claude-code', phase: 'pre', family: 'shell', toolName: 'Bash', cwd, rawInput: command, args: { command } });
const SECRET = VENDOR_SAMPLES.find((s) => s.detector === 'secret.stripe-test-key')!;
const KEY = new Uint8Array(32).fill(7);

describe('posixPath', () => {
  it('matches node:path.posix', () => {
    for (const p of ['', '/', '/a/b/', '/a//b/./c/..', 'a/../..', './x', '/..', 'a/b', '//x']) expect({ p, n: posixNormalize(p) }).toEqual({ p, n: posix.normalize(p) });
    for (const parts of [['/a', 'b'], ['/a/', '../c'], ['a', '', 'b'], [], ['/']]) expect({ parts, j: posixPath.join(...parts) }).toEqual({ parts, j: posix.join(...parts) });
    for (const parts of [['/a/b/'], ['/a', 'b', '../c'], ['/a', '/b', 'c'], ['/']]) expect({ parts, r: posixPath.resolve(...parts) }).toEqual({ parts, r: posix.resolve(...parts) });
    expect(posixPath.resolve('rel')).toBe('/rel');
    for (const p of ['/a/b', '/a', '/', 'a', '', '/a/b/']) expect({ p, d: posixPath.dirname(p) }).toEqual({ p, d: posix.dirname(p) });
    expect(posixPath.isAbsolute('/x')).toBe(true);
    expect(posixPath.isAbsolute('x')).toBe(false);
  });
});

describe('the local context', () => {
  const fs = memFs({
    '/work/app/.git/HEAD': 'ref: refs/heads/main\n',
    '/work/app/.git/config': '[alias]\n  wipe = clean -fdx\n',
    '/home/dev/.gitconfig': '[alias]\n  st = status # comment\n',
    '/work/app/package.json': JSON.stringify({ scripts: { reset: 'rm -rf ./data' } }),
    '/work/app/.env': 'DATABASE_URL=postgres://db.prod.example.com/app\n',
    '/work/wt/.git': 'gitdir: /work/app/.git/worktrees/wt\n',
    '/work/app/.git/worktrees/wt/HEAD': 'a1b2c3\n',
    '/work/app/.git/worktrees/wt/commondir': '../..\n',
  }, ['/work/app/.git', '/work/app/src']);

  it('finds the workspace root and branch, a worktree\'s git dir, and the cwd when there is no repository', () => {
    expect(findWorkspaceRoot(fs, '/work/app/src')).toEqual({ root: '/work/app', gitDir: '/work/app/.git' });
    expect(findWorkspaceRoot(fs, '/work/wt')).toEqual({ root: '/work/wt', gitDir: '/work/app/.git/worktrees/wt' });
    expect(findWorkspaceRoot(fs, '/elsewhere')).toEqual({ root: '/elsewhere', gitDir: null });
    expect(findWorkspaceRoot(fs, 'relative')).toBeNull();
    expect(readGitBranch(fs, '/work/app/.git')).toBe('main');
    expect(readGitBranch(fs, '/work/app/.git/worktrees/wt')).toBe('');
    expect(readGitBranch(fs, null)).toBe('');
  });

  it('reads git aliases (the repository wins, a worktree reads its common dir), dotenv lines and the production signal', () => {
    expect(parseGitAliases('[alias]\n  co = "checkout"  ; c\n[core]\n  x = y\n[alias "x"]\n  z = q\n  a\\tb\n')).toEqual({ co: 'checkout' });
    expect(readGitAliases(fs, '/home/dev', '/work/app/.git')).toEqual({ st: 'status', wipe: 'clean -fdx' });
    expect(readGitAliases(fs, null, '/work/app/.git/worktrees/wt')).toEqual({ wipe: 'clean -fdx' });
    expect([...parseDotenv('export A="1"\nB=\'2\'\nC=3 # note\n# skip\nbad line\n')]).toEqual([['A', '1'], ['B', '2'], ['C', '3']]);
    expect(readEnvSignals(fs, '/work/app')).toEqual({ production: true, sources: ['.env:DATABASE_URL'] });
    expect(readEnvSignals(fs, '/work/wt')).toBeNull();
  });

  it('local verdicts resolve a package script through the capped reader and follow a file tool', () => {
    const v = localVerdictsFor(shell('npm run reset'), { cwd: '/work/app', root: '/work/app', gitDir: '/work/app/.git', home: '/home/dev', fs });
    expect(v?.riskIds).toContain('fs.delete-recursive');
    expect(v?.indirections?.[0]).toMatchObject({ kind: 'package-script', name: 'reset' });
    expect(v?.envSignals).toEqual({ production: true, sources: ['.env:DATABASE_URL'] });
    const file: HookLocalEvent = { runtime: 'claude-code', phase: 'pre', family: 'file.write', toolName: 'Write', cwd: '/work/app', rawInput: null, args: { file_path: '/home/dev/.ssh/authorized_keys', content: 'x' } };
    expect(localVerdictsFor(file, { cwd: '/work/app', root: '/work/app', gitDir: null, home: '/home/dev', fs })?.fileRiskIds?.length).toBeGreaterThan(0);
    expect(localVerdictsFor({ ...shell(''), family: 'web.fetch', rawInput: null, args: {} }, { cwd: '/w', root: '/w', gitDir: null, home: null, fs })).toBeNull();
    expect(localVerdictsFor({ ...shell(''), rawInput: null, args: {} }, { cwd: '/w', root: '/w', gitDir: null, home: null, fs })).toBeNull();
    expect(sizeCappedReader(fs).readFile('relative', 10)).toBeNull();
    expect(sizeCappedReader(fs).realpath('/work/app/.env')).toBe('/work/app/.env');
    expect(sizeCappedReader(fs, posixPath, 4).readFile('/work/app/.env', 1_000)).toBeNull();
  });

  it('resolves package scripts through canonical drive paths on a Windows filesystem', () => {
    const pkg = 'C:\\work\\app\\package.json';
    const text = JSON.stringify({ scripts: { test: 'echo parity' } });
    const reads: string[] = [];
    const fs: LocalFs = {
      readFile: (p, max) => { reads.push(p); return win32.normalize(p).toLowerCase() === pkg.toLowerCase() && text.length <= max ? text : null; },
      realpath: (p) => win32.normalize(p),
      kind: () => null,
    };
    const reader = sizeCappedReader(fs, win32);
    expect(reader.readFile('/c/work/app/package.json', 1000)).toBe(text);
    expect(reader.readFile('/c/work/app/package.json', 1)).toBeNull();
    expect(reader.readFile('relative', 1000)).toBeNull();
    expect(reader.realpath!('/c/work/app/package.json')).toBe('c:\\work\\app\\package.json');
    const v = localVerdictsFor(shell('npm test', 'C:\\work\\app'), { cwd: 'C:\\work\\app', root: 'C:\\work\\app', gitDir: null, home: null, fs, path: win32 });
    expect(v?.riskIds).toEqual([]);
    expect(v?.indirections).toEqual([expect.objectContaining({ kind: 'package-script', name: 'test' })]);
    expect(reads).toContain('c:/work/app/package.json');
    // The same spelling must not become a drive path on POSIX hosts.
    sizeCappedReader(fs, posixPath).readFile('/c/work/app/package.json', 1000);
    expect(reads.at(-1)).toBe('/c/work/app/package.json');
  });

  it('localContextFor: root and branch on every event, verdicts on pre events (and what verdictsAlsoFor names); never throws', () => {
    const pre = localContextFor(shell('npm run reset', '/work/app/src'), { home: '/home/dev', fs });
    expect(pre).toMatchObject({ workspace_root: '/work/app', git_branch: 'main' });
    expect(pre.swayantra_local_verdicts).toBeDefined();
    const post = localContextFor({ ...shell('npm run reset'), phase: 'post' }, { home: null, fs });
    expect(post).toEqual({ workspace_root: '/work/app', git_branch: 'main' });
    const paired = localContextFor({ ...shell('npm run reset'), phase: 'permission-request' }, { home: null, fs, verdictsAlsoFor: (e) => e.phase === 'permission-request' });
    expect(paired.swayantra_local_verdicts).toBeDefined();
    expect(localContextFor(shell('ls', 'relative'), { home: null, fs })).toEqual({});
    // A file system that throws sends nothing it could not read (and never throws itself).
    const throwing: LocalFs = { ...fs, kind: () => { throw new Error('boom'); } };
    expect(localContextFor(shell('npm run reset'), { home: null, fs: throwing })).toEqual({});
  });

  it('reads the shell command as the hook does', () => {
    expect(shellCommandOf({ rawInput: ['ls', '-la'], args: {} })).toEqual(['ls', '-la']);
    expect(shellCommandOf({ rawInput: null, args: { command: ['git', 'push'] } })).toEqual(['git', 'push']);
    expect(shellCommandOf({ rawInput: null, args: {} })).toBeNull();
    expect(scanShellCommandOf({ family: 'shell', rawInput: null, args: { command: 'ls' } })).toBe('ls');
    expect(scanShellCommandOf({ family: 'shell', rawInput: null, args: { command: ['ls'] } })).toBeNull();
    expect(scanShellCommandOf({ family: 'mcp', rawInput: 'x', args: {} })).toBeNull();
  });
});

describe('the local context with tenant production markers (2b.2)', () => {
  const fs = memFs({
    '/work/app/.git/HEAD': 'ref: refs/heads/feature/x\n',
    '/work/app/package.json': JSON.stringify({ scripts: { deploy: 'kubectl --context eks-main delete ns payments', push: 'git push --force origin deploy/eu', migrate: 'prisma migrate reset --force' } }),
    '/work/app/.env': 'DATABASE_URL=postgres://app@pg.acme.internal/app\n',
  }, ['/work/app/.git']);
  const MARKERS = { kubeContexts: ['eks-main'], protectedBranches: ['deploy/*'], databaseHosts: ['*.acme.internal'] };
  const ctx = (markers?: typeof MARKERS) => ({ cwd: '/work/app', root: '/work/app', gitDir: '/work/app/.git', home: '/home/dev', fs, ...(markers ? { markers } : {}) });

  it('a resolved script that targets a marker carries its ids at the critical tier; without markers it does not', () => {
    for (const [command, id] of [['npm run deploy', 'k8s.delete'], ['npm run push', 'git.force-push'], ['npm run migrate', 'db.reset']] as const) {
      const without = localVerdictsFor(shell(command), ctx());
      expect({ command, ids: without?.indirections?.[0]?.riskIds.includes(id) }).toEqual({ command, ids: true });
      expect({ command, critical: without?.indirections?.[0]?.criticalRiskIds ?? [] }).toEqual({ command, critical: [] });
      const withMarkers = localVerdictsFor(shell(command), ctx(MARKERS));
      expect({ command, critical: withMarkers?.indirections?.[0]?.criticalRiskIds?.includes(id) }).toEqual({ command, critical: true });
      expect({ command, top: withMarkers?.criticalRiskIds?.includes(id) }).toEqual({ command, top: true });
    }
  });

  it('.env on a database-host marker is a production environment (names only leave the machine)', () => {
    expect(readEnvSignals(fs, '/work/app')).toEqual({ production: false, sources: [] });
    expect(readEnvSignals(fs, '/work/app', posixPath, MARKERS)).toEqual({ production: true, sources: ['.env:DATABASE_URL'] });
    const v = localVerdictsFor(shell('npx jest'), ctx(MARKERS));
    expect(v?.envSignals).toEqual({ production: true, sources: ['.env:DATABASE_URL'] });
    expect(JSON.stringify(v)).not.toContain('acme.internal');
  });

  it('localContextFor and hookLocalPass pass the markers on; empty markers change nothing', () => {
    const withMarkers = localContextFor(shell('npm run deploy'), { home: '/home/dev', fs, markers: MARKERS });
    expect((withMarkers.swayantra_local_verdicts as { criticalRiskIds?: string[] }).criticalRiskIds).toContain('k8s.delete');
    expect(localContextFor(shell('npm run deploy'), { home: '/home/dev', fs, markers: {} })).toEqual(localContextFor(shell('npm run deploy'), { home: '/home/dev', fs }));
    const pass = hookLocalPass(shell('npm run deploy'), { tool_input: { command: 'npm run deploy' } }, { home: '/home/dev', fs, markers: MARKERS }, null);
    expect(pass.ok && (pass.context.swayantra_local_verdicts as { criticalRiskIds?: string[] }).criticalRiskIds).toContain('k8s.delete');
  });
});

describe('the local secret scan', () => {
  const secret = vendorSampleValue(SECRET);
  const profile = { key: KEY, detectors: BUILTIN_SECRET_DETECTORS };

  it('replaces a secret with its fingerprint token, keeps a token it finds, and leaves clean values as they are', () => {
    const r = localSecretScan({ command: `curl -H "Authorization: ${secret}" x` }, profile);
    if (!r.ok) throw new Error(r.reason);
    expect(r.replaced).toBe(1);
    expect(r.value.command).not.toContain(secret);
    expect(r.value.command).toContain('⟦secret:secret.stripe-test-key:');
    const again = localSecretScan(r.value, profile);
    expect(again).toEqual({ ok: true, value: r.value, replaced: again.ok ? again.replaced : -1 });
    const clean = { a: 'nothing here' };
    expect(localSecretScan(clean, profile)).toEqual({ ok: true, value: clean, replaced: 0 });
    expect(fingerprintToken('secret.x', 'ab')).toContain('secret.x');
  });

  it('refuses text past the scan limit and a shell secret split by quoting', () => {
    expect(localSecretScan({ big: 'x'.repeat(1_100_000) }, profile)).toEqual({ ok: false, reason: LOCAL_SCAN_INCOMPLETE });
    const split = `echo "${secret.slice(0, 10)}""${secret.slice(10)}"`;
    expect(splitSecretInCommand(split, BUILTIN_SECRET_DETECTORS)).toBe(true);
    expect(localSecretScan({ command: split }, profile, split)).toEqual({ ok: false, reason: LOCAL_SCAN_SPLIT_SECRET });
    expect(splitSecretInCommand('ls -la', BUILTIN_SECRET_DETECTORS)).toBe(false);
    expect(splitSecretInCommand(null, BUILTIN_SECRET_DETECTORS)).toBe(false);
  });

  it('hookLocalPass: the context, then the payload and the context scanned; no profile skips the scan; a failure sends nothing', () => {
    const fs = memFs({ '/w/.git/HEAD': `ref: refs/heads/${secret}\n` }, ['/w/.git']);
    const ev = shell(`echo ${secret}`, '/w');
    const payload = { tool_input: { command: `echo ${secret}` } };
    const r = hookLocalPass(ev, payload, { home: null, fs }, profile);
    if (!r.ok) throw new Error(r.reason);
    expect(JSON.stringify(r)).not.toContain(secret);
    expect(r.replaced).toBe(2);
    expect(r.context.workspace_root).toBe('/w');
    const none = hookLocalPass(ev, payload, { home: null, fs }, null);
    expect(none).toEqual({ ok: true, payload, context: expect.objectContaining({ git_branch: secret }), replaced: 0 });
    expect(hookLocalPass(ev, { big: 'x'.repeat(1_100_000) }, { home: null, fs }, profile)).toEqual({ ok: false, reason: LOCAL_SCAN_INCOMPLETE });
    expect(hookLocalPass(ev, payload, { home: null, fs, context: { big: 'x'.repeat(1_100_000) } }, profile)).toEqual({ ok: false, reason: LOCAL_SCAN_INCOMPLETE });
    const empty = hookLocalPass(shell('ls', 'relative'), { a: 1 }, { home: null, fs }, profile);
    expect(empty).toEqual({ ok: true, payload: { a: 1 }, context: {}, replaced: 0 });
    const broken = hookLocalPass(ev, payload, { home: null, fs, context: new Proxy({}, { ownKeys: () => { throw new TypeError('x'); } }) }, profile);
    expect(broken).toEqual({ ok: false, reason: 'the local pass failed (TypeError), so the hook sends nothing' });
  });
});

describe('nodeCedar and the cedar-free entries', () => {
  it('nodeCedar is the CedarEngine of ./cedar', () => {
    const b = nodeCedar.compileBundle([{ policyId: 'p', policySlug: CODING_AGENT_PACKS[0]!.slug, version: 1, cedar: CODING_AGENT_PACKS[0]!.cedar, bindingId: 'b', mode: 'enforce' }]);
    expect(b.rejected).toEqual([]);
    const ev = nodeCedar.evaluate(b, { principal: { id: 'a', slug: 'a', runtime: 'claude-code', riskTier: 'standard' }, action: 'tool.call', resource: { id: 'coding-agent/shell', server: 'coding-agent', name: 'shell', actionClass: 'informational' } });
    expect(nodeCedar.resolveOutcome(ev, b).outcome).toBe('denied');
  });

  function importsOf(file: string): string[] {
    const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const out: string[] = [];
    const visit = (n: ts.Node): void => {
      if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) out.push(n.moduleSpecifier.text);
      ts.forEachChild(n, visit);
    };
    visit(sf);
    return out;
  }

  it('./hook-local, ./cedar-engine and ./offline import no node: module, no ./cedar and no @cedar-policy, type imports included', () => {
    for (const entry of ['src/hook-local.ts', 'src/cedar-engine.ts', 'src/offline.ts']) {
      const seen = new Set<string>();
      const queue = [join(PKG, entry)];
      const problems: string[] = [];
      while (queue.length) {
        const f = queue.shift()!;
        if (seen.has(f) || f.endsWith('.json')) continue;
        seen.add(f);
        if (f === join(PKG, 'src/cedar.ts') || f === join(PKG, 'src/index.ts')) { problems.push(`${relative(PKG, f)} reached from ${entry}`); continue; }
        for (const spec of importsOf(f)) {
          if (spec.startsWith('node:') || spec.startsWith('@cedar-policy/')) problems.push(`${relative(PKG, f)} imports ${spec}`);
          else if (spec.startsWith('.')) {
            const base = resolve(dirname(f), spec);
            const target = [`${base}.ts`, join(base, 'index.ts'), base].find((c) => { try { return readFileSync(c) && true; } catch { return false; } });
            if (target) queue.push(target); else problems.push(`${relative(PKG, f)}: ${spec} does not resolve`);
          }
        }
      }
      expect({ entry, problems }).toEqual({ entry, problems: [] });
    }
  });
});
