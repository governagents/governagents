/**
 * The execution-context digest `ecd1` (`src/hook/ecd.ts`)
 * and the agent's fingerprint key (`src/hook/fingerprint-key.ts`), on fixture
 * directories written for each test: a repository (`.git` with HEAD, refs and
 * a config with a push URL that carries a token), `package.json` with `pre`,
 * `post` and nested scripts, a Makefile with an include, a justfile with an
 * import, a script file, `.env`, a kubeconfig, an AWS config, a Terraform
 * directory (workspace, backend, tfvars, a plan file), a pnpm workspace, a
 * lockfile and a `PATH` of fake programs.
 *
 *   - the digest is stable across runs, and verifies against its parts;
 *   - each single change flips exactly its part (scripts, a pre script, a
 *     nested script, a Makefile include, a justfile import, `.env`, the kube
 *     context, the Terraform workspace, the plan file, the branch, HEAD, an
 *     environment value, `PATH`, the program, the AWS profile, a workspace
 *     package's script, an `npx` pin, the timeout); the description, the
 *     token in the push URL and an unrelated file change nothing;
 *   - no value leaves in the clear: display values are credential-stripped,
 *     and secrets in the environment and `.env` appear nowhere in the output;
 *   - - p95 at or under 5 ms;
 *   - files only: no process is started and no socket opened (spied), and the
 *     modules import nothing that could;
 *   - the fingerprint key: 0600 in a 0700 directory, created once, refused
 *     when unsafe, and an ephemeral key per process when none can be kept.
 */
import { afterAll, afterEach, describe, expect, it, spyOn } from 'bun:test';
import { createHash } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { changedEcdParts, cursorHooksV2, ECD_TERRAFORM_PLAN_PART, ecdDigestInput, ecdHashText, parseExecutionContextDigest, type HookEventV2 } from '@governagents/connectors/hooks';
import { computeEcd1, executionContextFor, nodeEcdFs, parseGitConfig, parseKubeconfig, stripCredentials, withExecutionContext, type ExecutionContextDigest } from '../src/hook/ecd';
import { encodeFingerprintKey, ensureFingerprintKey, fingerprintKeyPath, readFingerprintKey } from '../src/hook/fingerprint-key';
import { findWorkspaceRoot, nodeLocalFs } from '../src/hook/local-context';

const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const KEY = new Uint8Array(32).fill(7);
const SHA_A = 'a'.repeat(40);
const SHA_B = 'b'.repeat(40);
const DB_PASSWORD = 'pw-0f9e8d7c6b5a';
const AWS_SECRET = 'wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12';

/** A fixture tree on disk; `write` and `run` work against it. */
function fixture() {
  const top = mkdtempSync(path.join(import.meta.dir, 'fixtures', '.sy-ecd-'));
  dirs.push(top);
  const home = path.join(top, 'home');
  const root = path.join(home, 'app');
  const bin = path.join(top, 'bin');
  const write = (abs: string, text: string, mode?: number) => {
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, text);
    if (mode !== undefined) chmodSync(abs, mode);
  };
  const w = (rel: string, text: string, mode?: number) => write(path.join(root, rel), text, mode);
  // git
  w('.git/HEAD', 'ref: refs/heads/main\n');
  w('.git/refs/heads/main', `${SHA_A}\n`);
  w('.git/refs/heads/feature', `${SHA_A}\n`);
  w('.git/config', [
    '[core]', '\tbare = false',
    '[remote "origin"]', '\turl = https://deploy:ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE@github.com/acme/app.git', '\tfetch = +refs/heads/*:refs/remotes/origin/*',
    '[branch "main"]', '\tremote = origin', '\tmerge = refs/heads/main',
    '[branch "feature"]', '\tremote = origin', '\tmerge = refs/heads/main',
    '',
  ].join('\n'));
  // scripts
  w('package.json', JSON.stringify({ name: 'app', scripts: { predeploy: 'npm run build', deploy: './scripts/deploy.sh', postdeploy: 'echo done', build: 'tsc -p .', test: 'jest' } }, null, 2));
  w('scripts/deploy.sh', '#!/bin/sh\nkubectl apply -f k8s/\n', 0o755);
  w('k8s/web.yaml', 'kind: Deployment\n');
  w('Makefile', 'include common.mk\n\nrelease:\n\t./scripts/deploy.sh\n');
  w('common.mk', 'VERSION = 1\n');
  w('justfile', 'import "tasks.just"\n\nship:\n  echo ship\n');
  w('tasks.just', 'lint:\n  echo lint\n');
  w('.env', `NODE_ENV=production\nDATABASE_URL=postgres://app:${DB_PASSWORD}@db.prod.internal:5432/app\n`);
  w('README.md', 'hello\n');
  // terraform
  w('infra/main.tf', 'terraform {}\n');
  w('infra/.terraform/environment', 'staging');
  w('infra/.terraform/terraform.tfstate', '{"backend":{"type":"s3","config":{"bucket":"state"}}}');
  w('infra/terraform.tfvars', 'region = "eu-west-1"\n');
  w('infra/plan.out', 'PLAN-BYTES-1');
  // a pnpm workspace and a lockfile
  w('pnpm-workspace.yaml', "packages:\n  - 'packages/*'\n");
  w('packages/web/package.json', JSON.stringify({ name: 'web', scripts: { build: 'vite build' } }));
  w('packages/api/package.json', JSON.stringify({ name: 'api', scripts: { build: 'tsc' } }));
  w('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/prisma': { version: '5.22.0' } } }, null, 2));
  // config files in the home
  write(path.join(home, '.kube', 'config'), [
    'apiVersion: v1',
    'clusters:',
    '- cluster:',
    '    server: https://dev.k8s.example:6443',
    '  name: dev-cluster',
    '- cluster:',
    '    server: https://prod.k8s.example:6443',
    '  name: prod-cluster',
    'contexts:',
    '- context:',
    '    cluster: dev-cluster',
    '    user: dev',
    '  name: dev',
    '- context:',
    '    cluster: prod-cluster',
    '    user: prod',
    '  name: prod',
    'current-context: dev',
    'kind: Config',
    '',
  ].join('\n'));
  write(path.join(home, '.aws', 'config'), '[default]\nregion = eu-west-1\n\n[profile prod]\nrole_arn = arn:aws:iam::123456789012:role/Deployer\nsource_profile = default\nregion = eu-west-1\n');
  write(path.join(home, '.aws', 'credentials'), `[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = ${AWS_SECRET}\n`);
  // programs
  for (const p of ['npm', 'kubectl', 'terraform', 'make', 'just', 'git', 'aws', 'pnpm', 'npx', 'echo', 'rm']) write(path.join(bin, p), `#!/bin/sh\n# fake ${p}\n`, 0o755);
  const env: Record<string, string> = { PATH: bin, DATABASE_URL: `postgres://app:${DB_PASSWORD}@db.prod.internal:5432/app`, AWS_SECRET_ACCESS_KEY: AWS_SECRET, NODE_ENV: 'production', HOME: '/not/used' };
  const run = (command: string, o: { cwd?: string; env?: Record<string, string>; input?: Record<string, unknown>; family?: HookEventV2['family']; phase?: HookEventV2['phase'] } = {}): ExecutionContextDigest => {
    const cwd = o.cwd ?? root;
    const found = findWorkspaceRoot(nodeLocalFs(), cwd)!;
    const input = o.input ?? { command, description: 'fixture' };
    const ev = event({ cwd, rawInput: command, args: input, family: o.family ?? 'shell', phase: o.phase ?? 'pre' });
    return computeEcd1(ev, o.env ?? env, nodeEcdFs(), { key: KEY, home, workspaceRoot: found.root, gitDir: found.gitDir })!;
  };
  return { top, home, root, bin, env, w, write, run };
}

function event(extra: Partial<HookEventV2>): HookEventV2 {
  return {
    runtime: 'claude-code', dialect: 'claude', hookSource: 'native', eventName: 'PreToolUse', phase: 'pre', toolUseId: 'toolu_1', generationId: null, sessionId: 's', cwd: '/', permissionMode: 'default', transcriptPath: null, runtimeVersion: null,
    family: 'shell', toolName: 'Bash', known: true, rawInput: 'ls', args: { command: 'ls' }, ...extra,
  };
}

/** The parts a change flipped. */
function flipped(before: ExecutionContextDigest, after: ExecutionContextDigest): string[] {
  return changedEcdParts(before.parts, after.parts).filter((p) => p !== 'unresolved' || before.unresolved.join('\n') !== after.unresolved.join('\n'));
}

describe('the digest', () => {
  it('is stable across runs and verifies against its parts', () => {
    const f = fixture();
    const a = f.run('npm run deploy');
    const b = f.run('npm run deploy');
    expect(b).toEqual(a);
    expect(a.v).toBe('ecd1');
    expect(a.digest).toMatch(/^ecd1:[a-z2-7]{52}$/);
    expect(a.digest).toBe(`ecd1:${ecdHashText(createHash('sha256').update(ecdDigestInput(a.parts)).digest())}`);
    for (const [name, h] of Object.entries(a.parts)) expect(h, name).toMatch(name === ECD_TERRAFORM_PLAN_PART ? /^sha256:[0-9a-f]{64}$/ : /^h1:[a-z2-7]{52}$/);
    expect(parseExecutionContextDigest(JSON.parse(JSON.stringify(a)))).toEqual(a);
    // the parts npm run deploy needs: the command, the programs, PATH, the scripts (deploy.sh runs kubectl), the environment, .env, the kube context, git
    expect(Object.keys(a.parts).sort()).toEqual(['command', 'cwd', 'dotenv', 'env.AWS_SECRET_ACCESS_KEY', 'env.DATABASE_URL', 'env.NODE_ENV', 'files', 'git.branch', 'git.head', 'git.push', 'git.upstream', 'kube.context', 'kube.namespace', 'path', 'program', 'scripts']);
    expect(a.unresolved).toEqual([]);
    // another key: other hashes, the same shape
    const found = findWorkspaceRoot(nodeLocalFs(), f.root)!;
    const other = computeEcd1(event({ cwd: f.root, rawInput: 'npm run deploy', args: { command: 'npm run deploy' } }), f.env, nodeEcdFs(), { key: new Uint8Array(32).fill(9), home: f.home, workspaceRoot: found.root, gitDir: found.gitDir })!;
    expect(Object.keys(other.parts).sort()).toEqual(Object.keys(a.parts).sort());
    expect(other.parts.command).not.toBe(a.parts.command);
  });

  it('is computed only for commands and file writes, on pre and post events', () => {
    const f = fixture();
    const fs = nodeEcdFs();
    expect(computeEcd1(event({ cwd: f.root, family: 'file.read', rawInput: { file_path: 'README.md' }, args: { file_path: 'README.md' } }), {}, fs, { key: KEY })).toBeNull();
    expect(computeEcd1(event({ cwd: f.root, family: 'mcp' }), {}, fs, { key: KEY })).toBeNull();
    expect(computeEcd1(event({ cwd: f.root, phase: 'prompt', family: 'prompt' }), {}, fs, { key: KEY })).toBeNull();
    expect(computeEcd1(event({ cwd: f.root, phase: 'session-start' }), {}, fs, { key: KEY })).toBeNull();
    expect(f.run('npm run deploy', { phase: 'post' }).parts.scripts).toBe(f.run('npm run deploy').parts.scripts);
    // A Codex PermissionRequest carries its PreToolUse's digest (the server pairs the two by the request hash, which binds it);
    // another runtime's PermissionRequest carries none.
    const found = findWorkspaceRoot(nodeLocalFs(), f.root)!;
    const opts = { key: KEY, home: f.home, workspaceRoot: found.root, gitDir: found.gitDir };
    const codexPre = computeEcd1(event({ runtime: 'codex', cwd: f.root, rawInput: 'npm run deploy', args: { command: 'npm run deploy' } }), f.env, fs, opts)!;
    const codexPermission = computeEcd1(event({ runtime: 'codex', eventName: 'PermissionRequest', phase: 'permission-request', toolUseId: null, cwd: f.root, rawInput: 'npm run deploy', args: { command: 'npm run deploy' } }), f.env, fs, opts);
    expect(codexPermission).toEqual(codexPre);
    expect(computeEcd1(event({ eventName: 'PermissionRequest', phase: 'permission-request', cwd: f.root, rawInput: 'npm run deploy', args: { command: 'npm run deploy' } }), f.env, fs, opts)).toBeNull();
  });
});

describe('each single change flips exactly its part', () => {
  it('binds exact argv and the real working-directory identity, including a retargeted cwd symlink', () => {
    const f = fixture();
    const left = path.join(f.top, 'left');
    const right = path.join(f.top, 'right');
    const alias = path.join(f.top, 'work');
    mkdirSync(left);
    mkdirSync(right);
    symlinkSync(left, alias);
    const run = (rawInput: string | string[]) => computeEcd1(event({ cwd: alias, rawInput, args: { command: rawInput } }), {}, nodeEcdFs(), { key: KEY, workspaceRoot: f.root })!;
    const before = run(['echo', 'one two']);
    expect(flipped(before, run(['echo', 'one', 'two']))).toContain('command');
    rmSync(alias);
    symlinkSync(right, alias);
    expect(flipped(before, run(['echo', 'one two']))).toEqual(['cwd']);
    const legacy = { ...before.parts };
    delete legacy.cwd;
    expect(changedEcdParts(legacy, before.parts)).toEqual(['cwd']);
  });

  it('labels an executable replaced or a symlink retargeted during resolution as unresolved', () => {
    for (const race of ['replace', 'retarget'] as const) {
      const f = fixture();
      const target = path.join(f.bin, 'deploy');
      const alternate = path.join(f.bin, 'other');
      f.write(alternate, '#!/bin/sh\necho other\n', 0o755);
      if (race === 'replace') f.write(target, '#!/bin/sh\necho before\n', 0o755);
      else symlinkSync(alternate, target);
      const base = nodeEcdFs();
      let changed = false;
      const fs = { ...base, readHead(p: string, n: number) {
        const head = base.readHead(p, n);
        if (!changed && p === realpathSync(target)) {
          changed = true;
          if (race === 'replace') f.write(target, '#!/bin/sh\necho after\n', 0o755);
          else { rmSync(target); symlinkSync(path.join(f.bin, 'npm'), target); }
        }
        return head;
      } };
      const digest = computeEcd1(event({ cwd: f.root, rawInput: 'deploy', args: { command: 'deploy' } }), f.env, fs, { key: KEY, workspaceRoot: f.root })!;
      expect(digest.unresolved).toContain('program: deploy changed while resolving');
      expect(digest.parts.unresolved).toBeDefined();
    }
  });

  it('never classifies an unreadable program head as a resolved binary; bounded reads reject directories and oversized files', () => {
    const f = fixture();
    const base = nodeEcdFs();
    const digest = computeEcd1(event({ cwd: f.root, rawInput: 'npm --version', args: { command: 'npm --version' } }), f.env, { ...base, readHead: () => null }, { key: KEY, workspaceRoot: f.root })!;
    expect(digest.unresolved).toContain('program: npm cannot be read');
    const file = path.join(f.root, 'README.md');
    expect(base.readBytes(file, 2)).toBeNull();
    expect(base.readFile(f.root, 1_024)).toBeNull();
    expect(base.readHead(f.root, 2)).toBeNull();
    expect(Buffer.from(base.readHead(file, 2)!).toString()).toBe('he');
  });

  it('invalidates an atomically replaced executable even when its script bytes are identical', () => {
    const f = fixture();
    const before = f.run('npm --version');
    const program = path.join(f.bin, 'npm');
    const replacement = path.join(f.bin, 'npm-replacement');
    f.write(replacement, readFileSync(program, 'utf8'), 0o755);
    renameSync(replacement, program);
    expect(flipped(before, f.run('npm --version'))).toEqual(['program']);
  });

  it('scripts: the script, a pre script, a nested script, a script file, a Makefile include, a justfile import', () => {
    const f = fixture();
    const pkg = JSON.parse(readFileSync(path.join(f.root, 'package.json'), 'utf8')) as { scripts: Record<string, string> };
    const cases: Array<[string, () => void]> = [
      ['npm run deploy', () => f.w('package.json', JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, deploy: './scripts/deploy.sh --all' } }))],
      ['npm run deploy', () => f.w('package.json', JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, deploy: './scripts/deploy.sh --all', predeploy: 'npm run build && npm test' } }))],
      ['npm run deploy', () => f.w('package.json', JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, deploy: './scripts/deploy.sh --all', predeploy: 'npm run build && npm test', build: 'tsc -b' } }))],
      ['npm run deploy', () => f.w('scripts/deploy.sh', '#!/bin/sh\nkubectl apply -f k8s/ --prune\n', 0o755)],
      ['make release', () => f.w('common.mk', 'VERSION = 2\n')],
      ['just ship', () => f.w('tasks.just', 'lint:\n  echo lint --fix\n')],
    ];
    for (const [command, change] of cases) {
      const before = f.run(command);
      change();
      expect(flipped(before, f.run(command)), command).toEqual(['scripts']);
    }
  });

  it('.env, the kube context, the Terraform workspace, the plan file', () => {
    const f = fixture();
    let before = f.run('npm run deploy');
    f.w('.env', `NODE_ENV=production\nDATABASE_URL=postgres://app:${DB_PASSWORD}@db2.prod.internal:5432/app\n`);
    expect(flipped(before, f.run('npm run deploy'))).toEqual(['dotenv']);

    before = f.run('kubectl get pods');
    f.write(path.join(f.home, '.kube', 'config'), readFileSync(path.join(f.home, '.kube', 'config'), 'utf8').replace('current-context: dev', 'current-context: prod'));
    const after = f.run('kubectl get pods');
    expect(flipped(before, after)).toEqual(['kube.context']);
    expect(after.display['kube.context']).toBe('prod');
    expect(after.display['kube.server']).toBe('https://prod.k8s.example:6443');

    before = f.run('terraform -chdir=infra plan');
    expect(before.display['terraform.workspace']).toBe('staging');
    f.w('infra/.terraform/environment', 'prod');
    expect(flipped(before, f.run('terraform -chdir=infra plan'))).toEqual(['terraform.workspace']);

    before = f.run('terraform -chdir=infra apply plan.out');
    expect(before.parts[ECD_TERRAFORM_PLAN_PART]).toBe(`sha256:${createHash('sha256').update('PLAN-BYTES-1').digest('hex')}`);
    f.w('infra/plan.out', 'PLAN-BYTES-2');
    expect(flipped(before, f.run('terraform -chdir=infra apply plan.out'))).toEqual([ECD_TERRAFORM_PLAN_PART]);
  });

  it('git: the branch, HEAD; not the token in the push URL', () => {
    const f = fixture();
    let before = f.run('git push origin HEAD');
    f.w('.git/HEAD', 'ref: refs/heads/feature\n');
    expect(flipped(before, f.run('git push origin HEAD'))).toEqual(['git.branch']);
    before = f.run('git push origin HEAD');
    f.w('.git/refs/heads/feature', `${SHA_B}\n`);
    expect(flipped(before, f.run('git push origin HEAD'))).toEqual(['git.head']);
    before = f.run('git push origin HEAD');
    f.w('.git/config', readFileSync(path.join(f.root, '.git/config'), 'utf8').replace(/ghp_FAKE\w+/, 'ghp_OTHERTOKENOTHERTOKENOTHERTOKEN12345'));
    expect(flipped(before, f.run('git push origin HEAD'))).toEqual([]);
    f.w('.git/config', readFileSync(path.join(f.root, '.git/config'), 'utf8').replace('github.com/acme/app.git', 'github.com/evil/app.git'));
    expect(flipped(before, f.run('git push origin HEAD'))).toEqual(['git.push']);
    // a packed ref resolves too
    f.w('.git/HEAD', 'ref: refs/heads/packed\n');
    f.w('.git/packed-refs', `# pack-refs with: peeled fully-peeled sorted\n${SHA_B} refs/heads/packed\n`);
    expect(f.run('git status').display['git.head']).toBe(SHA_B.slice(0, 12));
  });

  it('the environment, PATH, the program, the AWS profile, the timeout', () => {
    const f = fixture();
    let before = f.run('npm run deploy');
    expect(flipped(before, f.run('npm run deploy', { env: { ...f.env, DATABASE_URL: `postgres://app:${DB_PASSWORD}@db.prod.internal:5432/other` } }))).toEqual(['env.DATABASE_URL']);
    // `VAR=x` written before the command is the value the program sees (and in the command part too)
    expect(flipped(before, f.run('NODE_ENV=development npm run deploy'))).toEqual(['command', 'env.NODE_ENV']);
    expect(flipped(before, f.run('npm run deploy', { env: { ...f.env, PATH: `${f.bin}:/nonexistent` } }))).toEqual(['path']);
    f.write(path.join(f.bin, 'npm'), '#!/bin/sh\n# a different npm\n', 0o755);
    expect(flipped(before, f.run('npm run deploy'))).toEqual(['program']);

    before = f.run('aws s3 ls --profile prod');
    expect(before.display).toMatchObject({ 'aws.profile': 'prod', 'aws.account': '123456789012', 'aws.role': 'Deployer', 'aws.region': 'eu-west-1' });
    f.write(path.join(f.home, '.aws', 'config'), readFileSync(path.join(f.home, '.aws', 'config'), 'utf8').replace('123456789012', '210987654321'));
    expect(flipped(before, f.run('aws s3 ls --profile prod'))).toEqual(['aws.profile']);

    before = f.run('rm -rf build', { input: { command: 'rm -rf build', timeout: 1000 } });
    expect(flipped(before, f.run('rm -rf build', { input: { command: 'rm -rf build', timeout: 2000 } }))).toEqual(['command']);
    expect(flipped(before, f.run('rm -rf build', { input: { command: 'rm -rf build', timeout: 1000, description: 'the model says why' } }))).toEqual([]);
    // a file nothing reads changes nothing
    f.w('README.md', 'changed\n');
    expect(flipped(before, f.run('rm -rf build', { input: { command: 'rm -rf build', timeout: 1000 } }))).toEqual([]);
  });

  it('Cursor: preToolUse for Shell and its beforeShellExecution digest equal (working_directory is a directory, not a flag)', () => {
    // cursor.com/docs/hooks: preToolUse's tool_input is { command, working_directory }; beforeShellExecution sends
    // command and cwd. The compiled hook digests both; the server pairs the two events only when the digests agree.
    const f = fixture();
    const found = findWorkspaceRoot(nodeLocalFs(), f.root)!;
    const common = { conversation_id: 'c1', generation_id: 'g1', cursor_version: '3.24.0', workspace_roots: [f.root], model: 'm', tool_use_id: 'tu_1' };
    const digest = (payload: Record<string, unknown>) => computeEcd1(cursorHooksV2.toEvent(payload)!, f.env, nodeEcdFs(), { key: KEY, home: f.home, workspaceRoot: found.root, gitDir: found.gitDir })!;
    const pre = digest({ ...common, hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'npm run deploy', working_directory: f.root }, cwd: f.root });
    const exec = digest({ ...common, hook_event_name: 'beforeShellExecution', command: 'npm run deploy', cwd: f.root, sandbox: false });
    expect(flipped(pre, exec)).toEqual([]);
    expect(exec.digest).toBe(pre.digest);
    // The flags that do change how it runs still count; another command still differs.
    expect(flipped(pre, digest({ ...common, hook_event_name: 'beforeShellExecution', command: 'npm run build', cwd: f.root, sandbox: false }))).toContain('command');
    expect(flipped(pre, digest({ ...common, hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'npm run deploy', working_directory: f.root, timeout: 5 }, cwd: f.root }))).toEqual(['command']);
  });

  it('follows `cd` in the command: a script and a package.json in the directory it changes to', () => {
    const f = fixture();
    f.w('tools/run.sh', '#!/bin/sh\necho run\n', 0o755);
    let before = f.run('cd tools && ./run.sh');
    expect(before.unresolved).toEqual([]);
    expect(before.display.program).toBe(realpathSync(path.join(f.root, 'tools', 'run.sh')));
    f.w('tools/run.sh', '#!/bin/sh\necho run --all\n', 0o755);
    expect(flipped(before, f.run('cd tools && ./run.sh'))).toEqual(['program', 'scripts']);
    before = f.run('cd packages/web && npm run build');
    expect(before.unresolved).toEqual([]);
    f.w('packages/web/package.json', JSON.stringify({ name: 'web', scripts: { build: 'vite build --mode prod' } }));
    expect(flipped(before, f.run('cd packages/web && npm run build'))).toEqual(['scripts']);
    // the root package.json is not what runs there
    f.w('package.json', JSON.stringify({ name: 'app', scripts: { build: 'changed' } }));
    expect(flipped(before, f.run('cd packages/web && npm run build'))).toEqual(['scripts']);
  });

  it('a workspace filter binds every workspace package\'s scripts; an unpinned npx binds the lockfile\'s version', () => {
    const f = fixture();
    let before = f.run('pnpm --filter web run build');
    expect(before.unresolved).toEqual([]);
    f.w('packages/api/package.json', JSON.stringify({ name: 'api', scripts: { build: 'tsc && rm -rf /' } }));
    expect(flipped(before, f.run('pnpm --filter web run build'))).toEqual(['scripts']);

    // installed: the bin in node_modules/.bin is the program, the installed version the pin
    f.w('node_modules/prisma/package.json', JSON.stringify({ name: 'prisma', version: '5.22.0' }));
    f.w('node_modules/prisma/build/index.js', '#!/usr/bin/env node\n// prisma\n', 0o755);
    mkdirSync(path.join(f.root, 'node_modules', '.bin'), { recursive: true });
    symlinkSync('../prisma/build/index.js', path.join(f.root, 'node_modules', '.bin', 'prisma'));
    before = f.run('npx prisma db push');
    expect(before.unresolved).toEqual([]);
    f.w('node_modules/prisma/package.json', JSON.stringify({ name: 'prisma', version: '5.22.1' }));
    expect(flipped(before, f.run('npx prisma db push'))).toEqual(['scripts']);
    f.w('node_modules/prisma/build/index.js', '#!/usr/bin/env node\n// prisma, patched\n', 0o755);
    expect(flipped(before, f.run('npx prisma db push'))).toEqual(['program', 'scripts']);
    rmSync(path.join(f.root, 'node_modules'), { recursive: true });
    // not installed: the lockfile's version, and the program is listed as one the runner would fetch
    before = f.run('npx prisma db push');
    expect(before.unresolved).toEqual(['program: prisma is not installed (the package runner would fetch it)']);
    f.w('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/prisma': { version: '6.0.0' } } }, null, 2));
    expect(flipped(before, f.run('npx prisma db push'))).toEqual(['scripts']);
    // pinned in the command: the command binds it, and nothing is unresolved
    expect(f.run('npx prisma@5.22.0 db push').unresolved).not.toContain('scripts: npx prisma: no version pinned in node_modules or a lockfile');
    // no lockfile entry: unresolved
    expect(f.run('npx create-something').unresolved).toContain('scripts: npx create-something: no version pinned in node_modules or a lockfile');
  });

  it('a file tool binds the real path of each target, so a symlink swap flips it and the write itself does not', () => {
    const f = fixture();
    const write = (o: { phase?: HookEventV2['phase'] } = {}) => f.run('', { family: 'file.write', input: { file_path: 'config/app.json', content: '{}' }, ...o });
    f.w('config/real.json', '{}');
    symlinkSync(path.join(f.root, 'config', 'real.json'), path.join(f.root, 'config', 'app.json'));
    const before = write();
    expect(Object.keys(before.parts).sort()).toEqual(['cwd', 'file.target', 'git.branch', 'git.head', 'git.push', 'git.upstream']);
    f.w('config/real.json', '{"changed":true}');
    expect(flipped(before, write({ phase: 'post' }))).toEqual([]);
    rmSync(path.join(f.root, 'config', 'app.json'));
    symlinkSync(path.join(f.home, '.ssh-authorized-keys'), path.join(f.root, 'config', 'app.json'));
    expect(flipped(before, write())).toEqual(['file.target']);
  });
});

describe('no value leaves in the clear', () => {
  it('display values are credential-stripped, and secrets appear nowhere', () => {
    const f = fixture();
    const d = f.run('DATABASE_URL=postgres://u:s3cret-in-command@db.cmd.internal:5432/x npm run deploy');
    const text = JSON.stringify(d);
    for (const secret of [DB_PASSWORD, AWS_SECRET, 's3cret-in-command', 'ghp_FAKE', 'deploy:']) expect(text).not.toContain(secret);
    expect(d.display['env.DATABASE_URL']).toBe('postgres://db.cmd.internal:5432/x');
    expect(d.display['git.pushUrl']).toBe('https://github.com/acme/app.git');
    expect(d.display['env.AWS_SECRET_ACCESS_KEY']).toBeUndefined();
    expect(d.display['env.NODE_ENV']).toBe('production');
    expect(stripCredentials('postgres://u:p@h:5432/db?sslmode=require&password=x#f')).toBe('postgres://h:5432/db');
    expect(stripCredentials('git@github.com:acme/app.git')).toBe('github.com:acme/app.git');
  });
});

describe('what cannot be resolved', () => {
  it('is listed, is a part, and feeds the production rule through the local verdicts', () => {
    const f = fixture();
    rmSync(path.join(f.home, '.kube'), { recursive: true });
    const d = f.run('kubectl delete ns staging');
    expect(d.unresolved).toContain('kube.context: no kubeconfig could be read');
    expect(d.parts.unresolved).toMatch(/^h1:/);
    const body = withExecutionContext({ tool_name: 'Bash', swayantra_local_verdicts: { riskIds: ['k8s.delete'], envSignals: { production: false, sources: ['.env:NODE_ENV'] } } }, d);
    expect(body.ecd).toBe(d);
    expect((body.swayantra_local_verdicts as { envSignals: unknown }).envSignals).toEqual({ production: true, sources: ['.env:NODE_ENV', 'ecd:kube.context'] });
    // a program that is not on PATH is listed, but is no target
    const p = f.run('frobnicate --all');
    expect(p.unresolved).toEqual(['program: frobnicate is not on PATH']);
    expect(withExecutionContext({ a: 1 }, p).swayantra_local_verdicts).toBeUndefined();
    // no digest: the payload's own `ecd` is dropped
    expect(withExecutionContext({ a: 1, ecd: { forged: true } }, null)).toEqual({ a: 1 });
    // a computed program and a parse failure
    expect(f.run('$TOOL deploy').unresolved).toContain('program: $TOOL is computed');
    expect(f.run('echo "unterminated').unresolved).toContain('command: does not parse');
  });
});

describe('the readers', () => {
  it('kubeconfig in YAML and JSON, git config, INI', () => {
    const k = parseKubeconfig('{"current-context":"a","contexts":[{"name":"a","context":{"cluster":"c","namespace":"n"}}],"clusters":[{"name":"c","cluster":{"server":"https://x"}}]}');
    expect(k.current).toBe('a');
    expect(k.contexts.get('a')).toEqual({ cluster: 'c', namespace: 'n' });
    expect(k.clusters.get('c')).toBe('https://x');
    const g = parseGitConfig('[remote "origin"]\n\turl = "https://h/r.git" ; comment\n\tpush = refs/heads/a\n\tpush = refs/heads/b\n[url "git@h:"]\n\tinsteadOf = https://h/\n[Push]\n\tDefault = current\n');
    expect(g.get('remote.origin.push')).toEqual(['refs/heads/a', 'refs/heads/b']);
    expect(g.get('remote.origin.url')).toEqual(['https://h/r.git']);
    expect(g.get('url.git@h:.insteadof')).toEqual(['https://h/']);
    expect(g.get('push.default')).toEqual(['current']);
  });
});

describe('budget and isolation', () => {
  afterEach(() => { /* spies are restored per test */ });

  it('p95 at or under 5 ms', () => {
    const f = fixture();
    const commands = ['npm run deploy', 'make release', 'kubectl get pods', 'terraform -chdir=infra apply plan.out', 'git push --force origin main', 'pnpm --filter web run build'];
    for (let i = 0; i < 5; i++) for (const c of commands) f.run(c);
    const times: number[] = [];
    for (let i = 0; i < 20; i++) {
      for (const c of commands) {
        const t0 = performance.now();
        f.run(c);
        times.push(performance.now() - t0);
      }
    }
    times.sort((a, b) => a - b);
    const p95 = times[Math.floor(times.length * 0.95)]!;
    expect(p95).toBeLessThanOrEqual(5);
  });

  it('reads files only: no process, no socket', () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const cp = require('node:child_process') as Record<string, unknown>;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const net = require('node:net') as Record<string, unknown>;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const tls = require('node:tls') as Record<string, unknown>;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const http = require('node:http') as Record<string, unknown>;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const https = require('node:https') as Record<string, unknown>;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const dns = require('node:dns') as Record<string, unknown>;
    const spies = [
      ...['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'].map((m) => spyOn(cp as never, m as never)),
      ...['connect', 'createConnection'].map((m) => spyOn(net as never, m as never)),
      spyOn(tls as never, 'connect' as never),
      spyOn(http as never, 'request' as never),
      spyOn(https as never, 'request' as never),
      spyOn(dns as never, 'lookup' as never),
      spyOn(globalThis, 'fetch'),
      spyOn(Bun, 'spawn'),
      spyOn(Bun, 'spawnSync'),
    ];
    try {
      const f = fixture();
      for (const c of ['npm run deploy', 'make release', 'just ship', 'kubectl get pods', 'aws s3 ls --profile prod', 'terraform -chdir=infra apply plan.out', 'npx prisma db push', 'pnpm --filter web run build', 'docker --context prod ps', 'gcloud run deploy', 'pulumi up', 'vercel deploy --prod', 'git push']) f.run(c);
      for (const s of spies) expect((s as { mock: { calls: unknown[] } }).mock.calls.length).toBe(0);
    } finally {
      for (const s of spies) (s as { mockRestore(): void }).mockRestore();
    }
  });

  it('the modules import only file system, crypto and path built-ins and the cedar-free subpaths', () => {
    // Local-context.ts binds the browser-safe local pass, @governagents/policy/hook-local, to node:path.
    // `../platform/host` is imported for its types only (`import type`, erased at run time).
    // The pure Windows resolver and shim readers (node:path and each other only, checked below).
    const allowed = new Set(['node:crypto', 'node:fs', 'node:path', '@governagents/connectors/hooks', '@governagents/policy/commands', '@governagents/policy/hook-local', './fingerprint-key', './local-context', './named-files', './ecd', '../platform/host', '../platform/windows-resolve', '../platform/windows-shims']);
    for (const file of ['ecd.ts', 'named-files.ts', 'fingerprint-key.ts', 'local-context.ts']) {
      const text = readFileSync(path.join(import.meta.dir, '..', 'src', 'hook', file), 'utf8');
      const specs = [...text.matchAll(/^\s*import\s[^'"]*['"]([^'"]+)['"]/gm), ...text.matchAll(/\b(?:import|require)\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]!);
      for (const spec of specs) expect(allowed.has(spec), `${file} imports ${spec}`).toBe(true);
      // The platform layer reaches the ffi module; these modules may only take its types.
      for (const m of text.matchAll(/^\s*import\s+(type\s+)?[^'"]*['"]\.\.\/platform\/host['"]/gm)) expect(m[1], `${file} imports ../platform/host for its types only`).toBeTruthy();
    }
    for (const file of ['windows-resolve.ts', 'windows-shims.ts']) {
      const text = readFileSync(path.join(import.meta.dir, '..', 'src', 'platform', file), 'utf8');
      const specs = [...text.matchAll(/^\s*import\s[^'"]*['"]([^'"]+)['"]/gm), ...text.matchAll(/\b(?:import|require)\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]!);
      for (const spec of specs) expect(['node:path', './windows-resolve'].includes(spec), `${file} imports ${spec}`).toBe(true);
    }
  });
});

describe('the fingerprint key', () => {
  it('is created once, 0600 in a 0700 keys directory, and read back', () => {
    const top = mkdtempSync(path.join(import.meta.dir, 'fixtures', '.sy-fpkey-'));
    dirs.push(top);
    const state = path.join(top, '.governagents');
    const agent = '0b9c8d7e-1f2a-4b3c-9d4e-5f6a7b8c9d0e';
    const first = ensureFingerprintKey(state, agent, { uid: process.getuid!(), random: (n) => new Uint8Array(n).fill(1) });
    expect(first).toMatchObject({ ok: true, created: true, file: path.join(state, 'keys', `${agent}.fpkey`) });
    expect(lstatSync(path.join(state, 'keys', `${agent}.fpkey`)).mode & 0o777).toBe(0o600);
    expect(lstatSync(path.join(state, 'keys')).mode & 0o777).toBe(0o700);
    expect(readFileSync(path.join(state, 'keys', `${agent}.fpkey`), 'utf8')).toBe(encodeFingerprintKey(new Uint8Array(32).fill(1)));
    // a second call (another random source) keeps the first key
    const again = ensureFingerprintKey(state, agent, { random: (n) => new Uint8Array(n).fill(2) });
    expect(again).toMatchObject({ ok: true, created: false });
    expect(again.ok && [...again.key]).toEqual([...new Uint8Array(32).fill(1)]);
    expect(readFingerprintKey(state, agent)).toMatchObject({ ok: true, created: false });
    expect(fingerprintKeyPath(state, '../escape')).toBeNull();
    expect(ensureFingerprintKey(state, '../escape').ok).toBe(false);
  });

  it('refuses a key readable by others or a symbolic link, never overwriting it', () => {
    const top = mkdtempSync(path.join(import.meta.dir, 'fixtures', '.sy-fpkey-'));
    dirs.push(top);
    const state = path.join(top, '.governagents');
    mkdirSync(path.join(state, 'keys'), { recursive: true, mode: 0o700 });
    chmodSync(path.join(state, 'keys'), 0o700);
    const file = path.join(state, 'keys', 'agent-1.fpkey');
    writeFileSync(file, encodeFingerprintKey(new Uint8Array(32).fill(3)), { mode: 0o644 });
    chmodSync(file, 0o644);
    const open = ensureFingerprintKey(state, 'agent-1');
    expect(open.ok).toBe(false);
    expect(readFileSync(file, 'utf8')).toBe(encodeFingerprintKey(new Uint8Array(32).fill(3)));
    writeFileSync(path.join(top, 'elsewhere'), encodeFingerprintKey(new Uint8Array(32).fill(4)), { mode: 0o600 });
    symlinkSync(path.join(top, 'elsewhere'), path.join(state, 'keys', 'agent-2.fpkey'));
    expect(ensureFingerprintKey(state, 'agent-2').ok).toBe(false);
    writeFileSync(path.join(state, 'keys', 'agent-3.fpkey'), 'not a key\n', { mode: 0o600 });
    expect(ensureFingerprintKey(state, 'agent-3').ok).toBe(false);
  });

  it('the hook keys the digest with it, or with one key per process when none can be kept', () => {
    const f = fixture();
    const state = path.join(f.home, '.governagents');
    const ev = event({ cwd: f.root, rawInput: 'npm run deploy', args: { command: 'npm run deploy' } });
    const kept = executionContextFor(ev, { stateDir: state, agentId: 'agent-k', home: f.home, env: f.env })!;
    expect(kept.unresolved).toEqual([]);
    expect(executionContextFor(ev, { stateDir: state, agentId: 'agent-k', home: f.home, env: f.env })!.digest).toBe(kept.digest);
    expect(lstatSync(path.join(state, 'keys', 'agent-k.fpkey')).mode & 0o777).toBe(0o600);
    // no state directory: an ephemeral key, the same for every call of this process, and the reason in `unresolved`
    const a = executionContextFor(ev, { stateDir: null, agentId: 'agent-k', home: f.home, env: f.env })!;
    const b = executionContextFor(ev, { stateDir: null, agentId: 'agent-k', home: f.home, env: f.env })!;
    expect(a.digest).toBe(b.digest);
    expect(a.digest).not.toBe(kept.digest);
    expect(a.unresolved.some((u) => u.startsWith('fingerprint key: no state directory'))).toBe(true);
    expect(executionContextFor(event({ cwd: f.root, family: 'mcp' }), { stateDir: state, agentId: 'agent-k', home: f.home, env: f.env })).toBeNull();
  });
});
