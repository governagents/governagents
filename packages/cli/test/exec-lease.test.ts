/**
 * `governagents exec --lease` (`src/exec/main.ts`) and the
 * hook's lease rewrite (`src/hook/exec-lease.ts`, `src/hook/main.ts`), on a
 * fixture repository (git, a `package.json` whose `deploy` script runs
 * `terraform destroy`, fake programs on a fixture `PATH`) inside a hook
 * sandbox (`~/.governagents` with the agent key and the fingerprint key):
 *
 *   - the wrapper refuses: a script changed after the approval; a changed
 *     target or code-injection environment value (the hook saw the
 *     environment); under `env -i`, a target or code-injection variable the
 *     shell sets that the hook could not see, and a program the shell's
 *     `PATH` finds that is not the one the default `PATH` bound (one swapped
 *     in after the approval included); it drops exported bash functions and
 *     the shell options bash imports; the Linux registration (display
 *     variables after `env -i`) is the empty view; a
 *     missing, expired or reused lease; another agent's lease; another argv;
 *     another working directory; a missing fingerprint key; Bun's injection
 *     variables; bad arguments;
 *   - the success path runs argv with exactly the environment it hashed, for
 *     real: the rewritten command run by `/bin/sh` starts the wrapper from
 *     source (`bun bin/governagents.ts exec`), which replaces itself with the
 *     command (the exit code comes through), and a second run is refused;
 *   - the hook rewrites only an allow that used an approval, only for
 *     critical or production tiers, only on a runtime whose record observes
 *     the input rewrite, and denies (before the approval is used) when the
 *     wrapper applies but cannot be set up;
 *   - a post event of a wrapped call is digested over the command the model
 *     wrote, so a wrapped call records no drift of its own;
 *   - the rewrite reads back exactly, and the classifier sees through it.
 */
import { afterAll, afterEach, describe, expect, it } from 'bun:test';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import type { HookDecisionV2 } from '@governagents/connectors/hooks';
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, claudeCodeHooksV2, cursorHooksV2, type CapabilitiesFile, type HookEventV2 } from '@governagents/connectors/hooks';
import { classifyCommand } from '@governagents/policy/commands';
import { checkExec, execMain, leaseDigest, parseExecArgs, EXEC_REFUSED_EXIT, type ExecDeps } from '../src/exec/main';
import { executionContextFor, type ExecutionContextDigest } from '../src/hook/ecd';
import {
  accountLoginShell,
  childEnvironment,
  claimLease,
  envViewOf,
  eventBeforeLease,
  execLeaseTier,
  inputRewriteSupported,
  issueExecLease,
  leaseCommand,
  leaseDir,
  leaseEnvHash,
  leaseShell,
  LEASE_ENV_UNSET,
  LEASE_NONCE_RE,
  LEASE_TTL_MS,
  newLeaseNonce,
  planExecLease,
  shellQuote,
  sweepLeases,
  unwrapLeaseCommand,
  writeLease,
  type ExecLease,
  type ExecLeaseHost,
} from '../src/hook/exec-lease';
import { ensureFingerprintKey } from '../src/hook/fingerprint-key';
import { compiledSelf, runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { AGENT_ID, TENANT, approvalStatus, decision, hookSandbox, json, startStub, type Stub, type StubRequest } from './helpers/control-plane';
import { BIN, compiledTestBinary, sourceHook, spawnHook } from './helpers/hook';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const UID = process.getuid!();
const APPROVAL = '6f1e2d3c-4b5a-4968-8776-655443322110';
const DECISION = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';
const CURSOR_VERSION = '2026.10.14-0f9edde';
const DB_DEV = 'postgres://app:pw-dev-0f9e@db.dev.internal:5432/app';
const DB_PROD = 'postgres://app:pw-prod-7a6b@db.prod.internal:5432/app';

/** The committed record with every input-rewrite field observed (`blocks`): what a recorded run would say. */
function withInputRewrites(record: CapabilitiesFile): CapabilitiesFile {
  const copy = structuredClone(record) as unknown as { runtimes: Record<string, { versions: Record<string, Record<string, unknown>> }> };
  const obs = { value: 'blocks', os: 'darwin', date: '2026-10-16', measuredBy: 'exec-lease.test' };
  for (const [runtime, rt] of Object.entries(copy.runtimes)) {
    for (const v of Object.values(rt.versions)) v.inputRewrite = { shell: runtime === 'cursor' ? { updated_input: obs } : { updatedInput: obs } };
  }
  return copy as unknown as CapabilitiesFile;
}
const REWRITE_RECORD = withInputRewrites(CAPABILITIES);

const worlds: Array<{ dir: string }> = [];
afterAll(() => { for (const w of worlds) rmSync(w.dir, { recursive: true, force: true }); });

/** A sandbox (`~/.governagents` with the agent and fingerprint keys), a repository in its home and fake programs. */
function world() {
  const sandbox = hookSandbox();
  worlds.push(sandbox);
  const stateDir = path.dirname(sandbox.userPath);
  const home = path.dirname(stateDir);
  const repo = path.join(home, 'app');
  const bin = path.join(sandbox.dir, 'bin');
  const write = (abs: string, text: string, mode?: number) => {
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, text);
    if (mode !== undefined) chmodSync(abs, mode);
  };
  write(path.join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  write(path.join(repo, '.git', 'refs', 'heads', 'main'), `${'a'.repeat(40)}\n`);
  write(path.join(repo, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/acme/app.git\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n');
  write(path.join(repo, 'package.json'), JSON.stringify({ name: 'app', scripts: { deploy: 'terraform destroy -auto-approve', test: 'echo test' } }, null, 2));
  // Fake programs: each prints its name, its arguments and the variables the tests look at, and exits 3.
  for (const p of ['terraform', 'npm', 'kubectl', 'git', 'echo']) {
    write(path.join(bin, p), `#!/bin/sh\necho "ran ${p} $* FOO=$FOO AWS_PROFILE=$AWS_PROFILE DATABASE_URL_SET=\${DATABASE_URL:+yes}"\nexit 3\n`, 0o755);
  }
  const key = ensureFingerprintKey(stateDir, AGENT_ID, { uid: UID });
  if (!key.ok) throw new Error(key.reason);
  /** The environment the hook (in `process` view) and the wrapper see, unless a test says otherwise. */
  const env: Record<string, string> = { PATH: `${bin}:/usr/bin:/bin`, FOO: 'bar', DATABASE_URL: DB_DEV };
  return { sandbox, stateDir, home, repo, bin, env, key: key.key, write };
}
type World = ReturnType<typeof world>;

/** Claude Code's documented PreToolUse for Bash (code.claude.com/docs/en/hooks), with obviously fake values. */
function prePayload(w: World, command: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { session_id: 'sess-exec', transcript_path: '/tmp/none.jsonl', cwd: w.repo, permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command, description: 'deploy it', timeout: 120000 }, tool_use_id: 'toolu_exec_1', ...extra };
}

function hostFor(w: World, over: Partial<ExecLeaseHost> = {}): ExecLeaseHost {
  return {
    self: ['/usr/local/bin/swayantra'],
    loginShell: () => '/bin/bash',
    capabilities: REWRITE_RECORD,
    stateDir: w.stateDir,
    agentId: AGENT_ID,
    home: w.home,
    uid: UID,
    env: w.env,
    nowMs: () => Date.now(),
    shell: () => ({ path: '/bin/sh', flags: [] }),
    ...over,
  };
}

/** The digest the hook would send for `event` with `env`. */
function digest(w: World, event: HookEventV2, env: Record<string, string | undefined> = w.env): ExecutionContextDigest {
  return executionContextFor(event, { stateDir: w.stateDir, agentId: AGENT_ID, home: w.home, env, uid: UID })!;
}

/** What the hook writes for an approved `command`: the lease and the rewrite. */
function issue(w: World, command: string, opts: { env?: Record<string, string | undefined>; host?: Partial<ExecLeaseHost>; leases?: HookDecisionV2['leases'] } = {}) {
  const env = opts.env ?? w.env;
  const payload = prePayload(w, command);
  const event = claudeCodeHooksV2.toEvent(payload)!;
  const ecd = digest(w, event, env);
  const host = hostFor(w, { env, ...opts.host });
  const plan = planExecLease(event, payload, ecd, host);
  if (plan.kind !== 'ready') throw new Error(`no lease: ${JSON.stringify(plan)}`);
  const issued = issueExecLease(plan, { event, decision: { decisionId: DECISION, approvalId: APPROVAL, leases: opts.leases }, ecd, host });
  if (!issued.ok) throw new Error(issued.reason);
  const words = ['exec', '--lease', issued.nonce, '--', ...issued.lease.argv];
  return { ...issued, event, ecd, payload, args: words.slice(1), command: issued.updatedInput.command as string };
}

function execDeps(w: World, env: Record<string, string | undefined>, over: Partial<ExecDeps> = {}): ExecDeps {
  return {
    account: () => ({ ok: true, account: w.sandbox.account }),
    loadConfig: () => ({ ok: true, config: { ...w.sandbox.config('http://127.0.0.1:9'), stateDir: w.stateDir } }),
    env,
    cwd: () => w.repo,
    wallNow: () => Date.now(),
    uid: UID,
    realpath: (p) => { try { return realpathSync(p); } catch { return null; } },
    ...over,
  };
}

const refusedWith = (r: ReturnType<typeof checkExec>, re: RegExp) => {
  expect(r.ok).toBe(false);
  if (!r.ok) {
    expect(r.code).toBe(EXEC_REFUSED_EXIT);
    expect(r.reason).toMatch(re);
  }
};

// ---------------------------------------------------------------------------
// The rewritten command
// ---------------------------------------------------------------------------

describe('the rewritten command', () => {
  it('7.2.1 uses one broker nonce for the wrapper and the credential segment', () => {
    const w = world();
    const nonce = mintSwyToken('lease');
    const issued = issue(w, 'npm run deploy', { leases: [{ nonce, source: 'deployment', expiresAt: new Date(Date.now() + 120_000).toISOString(), segment: 0 }] });
    expect(issued.nonce).toBe(nonce);
    expect(issued.lease.argv.at(-1)).toBe(`SWAYANTRA_LEASE=${nonce} npm run deploy`);
    expect(eventBeforeLease({ ...issued.event, phase: 'post', rawInput: issued.command, args: { command: issued.command } }).rawInput).toBe('npm run deploy');
    expect(checkExec(issued.args, execDeps(w, w.env)).ok).toBe(true);
  });
  it('quotes every word that is not plain and reads back exactly', () => {
    for (const original of ['npm run deploy', "echo 'it''s' \"$HOME\" && rm -rf ./build", 'a\nb\tc', 'printf %s "€ ü"', "''", "x'y'z", 'DATABASE_URL=$X npm run migrate | tee log']) {
      const nonce = newLeaseNonce();
      expect(nonce).toMatch(LEASE_NONCE_RE);
      const argv = ['/bin/zsh', '-f', '-c', original];
      const text = leaseCommand({ self: ['/usr/local/bin/swayantra'], nonce, argv });
      expect(text.startsWith(`/usr/bin/env ${LEASE_ENV_UNSET.map((n) => `-u ${n}`).join(' ')} /usr/local/bin/swayantra exec --lease ${nonce} -- /bin/zsh -f -c `)).toBe(true);
      expect(unwrapLeaseCommand(text)).toEqual({ nonce, argv, original });
    }
    expect(shellQuote('plain/word-1.2')).toBe('plain/word-1.2');
    expect(shellQuote("it's")).toBe(`'it'\\''s'`);
  });

  it('reads back only its own form', () => {
    const nonce = newLeaseNonce();
    const good = leaseCommand({ self: ['/usr/local/bin/swayantra'], nonce, argv: ['/bin/sh', '-c', 'ls'] });
    expect(unwrapLeaseCommand(good)?.original).toBe('ls');
    for (const bad of [
      good.replace('-u BUN_OPTIONS ', ''),
      good.replace('/usr/bin/env', 'env'),
      good.replace(`--lease ${nonce}`, '--lease NOT-A-NONCE'),
      good.replace(' -- ', ' '),
      `${good} extra`,
      'governagents exec --lease abc -- ls',
      `/usr/local/bin/swayantra exec --lease ${nonce} -- /bin/sh -c ls`,
      good.replace("'/bin/sh'", 'sh').replace('/bin/sh', 'sh'),
      `${good}"`,
    ]) expect(unwrapLeaseCommand(bad)).toBeNull();
  });

  it('a post event of a wrapped call is the call as the model wrote it', () => {
    const nonce = newLeaseNonce();
    const text = leaseCommand({ self: ['/usr/local/bin/swayantra'], nonce, argv: ['/bin/bash', '-c', 'npm run deploy'] });
    const post = claudeCodeHooksV2.toEvent({ session_id: 's', transcript_path: null, cwd: '/w', permission_mode: 'default', hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: text, timeout: 120000 }, tool_response: { stdout: '' }, tool_use_id: 't' })!;
    const before = eventBeforeLease(post);
    expect(before.rawInput).toBe('npm run deploy');
    expect(before.args.command).toBe('npm run deploy');
    expect(before.args.timeout).toBe(120000);
    const plain = claudeCodeHooksV2.toEvent({ session_id: 's', transcript_path: null, cwd: '/w', permission_mode: 'default', hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'npm run deploy' }, tool_response: { stdout: '' }, tool_use_id: 't' })!;
    expect(eventBeforeLease(plain)).toBe(plain);
  });

  it('the classifier sees through it: the rewrite raises what the command raises', () => {
    for (const original of ['terraform destroy -auto-approve', 'cd infra && kubectl --context prod-eu delete ns app', 'npm test']) {
      const text = leaseCommand({ self: ['/usr/local/bin/swayantra'], nonce: newLeaseNonce(), argv: ['/bin/zsh', '-f', '-c', original] });
      const wrapped = classifyCommand(text, {});
      const plain = classifyCommand(original, {});
      expect(wrapped.command.parsed).toBe(plain.command.parsed);
      expect(wrapped.command.riskIds).toEqual(plain.command.riskIds);
      expect(wrapped.command.criticalRiskIds).toEqual(plain.command.criticalRiskIds);
    }
  });
});

// ---------------------------------------------------------------------------
// When the hook rewrites
// ---------------------------------------------------------------------------

describe('the tier, the runtime and the shell', () => {
  it('critical and production tiers put a command through the wrapper; a clean one does not', () => {
    const w = world();
    const ev = (command: string) => claudeCodeHooksV2.toEvent(prePayload(w, command))!;
    const tier = (command: string) => execLeaseTier(ev(command), { home: w.home, ecd: digest(w, ev(command)) });
    expect(tier('terraform destroy -auto-approve')).toBe('critical');
    // the script resolves to a critical command
    expect(tier('npm run deploy')).toBe('critical');
    expect(tier('kubectl --context prod-eu get pods')).toBe('production');
    expect(tier('npm test')).toBeNull();
    expect(tier('git status')).toBeNull();
    // `.env` naming production makes the call production
    w.write(path.join(w.repo, '.env'), 'NODE_ENV=production\n');
    expect(tier('npm test')).toBe('production');
    // not a shell command
    const file = claudeCodeHooksV2.toEvent({ ...prePayload(w, ''), tool_name: 'Write', tool_input: { file_path: path.join(w.repo, 'x'), content: 'y' } })!;
    expect(execLeaseTier(file, { home: w.home, ecd: null })).toBeNull();
  });

  it('only where the record observes the input rewrite: Claude Code PreToolUse and Cursor preToolUse', () => {
    const w = world();
    const claude = claudeCodeHooksV2.toEvent(prePayload(w, 'terraform destroy'))!;
    expect(inputRewriteSupported(claude, CAPABILITIES)).toBe(false);
    expect(inputRewriteSupported(claude, REWRITE_RECORD)).toBe(true);
    const permission = claudeCodeHooksV2.toEvent({ ...prePayload(w, 'terraform destroy'), hook_event_name: 'PermissionRequest' })!;
    expect(inputRewriteSupported(permission, REWRITE_RECORD)).toBe(false);
    const common = { conversation_id: 'c', generation_id: 'g', model: 'm', workspace_roots: [w.repo], user_email: null, transcript_path: null, cwd: w.repo };
    const cursorPre = cursorHooksV2.toEvent({ ...common, cursor_version: CURSOR_VERSION, hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'terraform destroy' }, tool_use_id: 'u' })!;
    expect(inputRewriteSupported(cursorPre, REWRITE_RECORD)).toBe(true);
    expect(inputRewriteSupported(cursorPre, CAPABILITIES)).toBe(false);
    // a version the record does not hold, and the shell event (no rewrite field)
    expect(inputRewriteSupported({ ...cursorPre, runtimeVersion: '1.7.0' }, REWRITE_RECORD)).toBe(false);
    const cursorShell = cursorHooksV2.toEvent({ ...common, cursor_version: CURSOR_VERSION, hook_event_name: 'beforeShellExecution', command: 'terraform destroy' })!;
    expect(inputRewriteSupported(cursorShell, REWRITE_RECORD)).toBe(false);
  });

  it('runs the command in the login shell when it is bash or zsh, zsh without startup files', () => {
    const all = () => true;
    expect(leaseShell('/bin/zsh', all)).toEqual({ path: '/bin/zsh', flags: ['-f'] });
    expect(leaseShell('/opt/homebrew/bin/bash', all)).toEqual({ path: '/opt/homebrew/bin/bash', flags: [] });
    expect(leaseShell('/usr/bin/fish', all)).toEqual({ path: '/bin/zsh', flags: ['-f'] });
    expect(leaseShell(null, (p) => p === '/bin/bash')).toEqual({ path: '/bin/bash', flags: [] });
    expect(leaseShell('relative/zsh', (p) => p === '/bin/sh')).toEqual({ path: '/bin/sh', flags: [] });
    expect(leaseShell(null, () => false)).toBeNull();
  });

  it('reads the login shell from the account database, never $SHELL', () => {
    const calls: string[] = [];
    expect(accountLoginShell({ platform: 'darwin', uid: 501, run: (c, a) => { calls.push([c, ...a].join(' ')); return 'dev:********:501:20::0:0:Dev:/Users/dev:/bin/zsh\n'; } })).toBe('/bin/zsh');
    expect(calls).toEqual(['/usr/bin/id -P']);
    expect(accountLoginShell({ platform: 'linux', uid: 1000, readFile: () => 'root:x:0:0::/root:/bin/bash\ndev:x:1000:1000:Dev:/home/dev:/usr/bin/zsh\n' })).toBe('/usr/bin/zsh');
    expect(accountLoginShell({ platform: 'linux', uid: 2000, readFile: () => '', run: (c) => (c === '/usr/bin/getent' ? 'ldap:*:2000:2000::/home/ldap:/bin/bash\n' : null) })).toBe('/bin/bash');
    expect(accountLoginShell({ platform: 'linux', uid: 7, readFile: () => 'x:x:7:7::/h:nologin\n', run: () => null })).toBeNull();
    expect(accountLoginShell({ platform: 'win32', uid: 1 })).toBeNull();
  });

  it('plans nothing for a clean command or a runtime without the rewrite, and refuses when the wrapper applies but cannot be set up', () => {
    const w = world();
    const plan = (command: string, host: Partial<ExecLeaseHost> = {}) => {
      const payload = prePayload(w, command);
      const event = claudeCodeHooksV2.toEvent(payload)!;
      return planExecLease(event, payload, digest(w, event), hostFor(w, host));
    };
    expect(plan('npm test').kind).toBe('none');
    expect(plan('terraform destroy -auto-approve', { capabilities: CAPABILITIES }).kind).toBe('none');
    expect(plan('terraform destroy -auto-approve').kind).toBe('ready');
    expect(plan('terraform destroy -auto-approve', { self: null })).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('cannot name its own binary') });
    expect(plan('terraform destroy -auto-approve', { stateDir: null })).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('no state directory') });
    expect(plan('terraform destroy -auto-approve', { agentId: 'agt_other' })).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('fingerprint key cannot be read') });
    expect(plan('terraform destroy -auto-approve', { shell: () => null })).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('no shell') });
    chmodSync(w.stateDir, 0o700);
    mkdirSync(leaseDir(w.stateDir), { recursive: true });
    chmodSync(leaseDir(w.stateDir), 0o755);
    // a leases directory that others can read is tightened, as the fingerprint key's is; a symlink is refused
    expect(plan('terraform destroy -auto-approve').kind).toBe('ready');
    expect(lstatSync(leaseDir(w.stateDir)).mode & 0o777).toBe(0o700);
    rmSync(leaseDir(w.stateDir), { recursive: true });
    symlinkSync(w.sandbox.dir, leaseDir(w.stateDir));
    expect(plan('terraform destroy -auto-approve')).toMatchObject({ kind: 'refuse', reason: expect.stringContaining('leases directory') });
    rmSync(leaseDir(w.stateDir));
  });
});

// ---------------------------------------------------------------------------
// The lease store
// ---------------------------------------------------------------------------

describe('the lease store', () => {
  it('writes the lease 0600 in a 0700 directory with what the wrapper needs, and never the description', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    const file = path.join(leaseDir(w.stateDir), `${i.nonce}.json`);
    expect(lstatSync(file).mode & 0o777).toBe(0o600);
    expect(lstatSync(leaseDir(w.stateDir)).mode & 0o777).toBe(0o700);
    const lease = JSON.parse(readFileSync(file, 'utf8')) as ExecLease;
    expect(lease).toMatchObject({ v: 'swl1', nonce: i.nonce, agentId: AGENT_ID, decisionId: DECISION, approvalId: APPROVAL, runtime: 'claude-code', tier: 'critical', cwd: w.repo, command: 'npm run deploy', argv: ['/bin/sh', '-c', 'npm run deploy'], envView: 'process' });
    expect(lease.args).toEqual({ command: 'npm run deploy', timeout: 120000 });
    expect(lease.expiresAt - lease.createdAt).toBe(LEASE_TTL_MS);
    expect(lease.ecd).toEqual({ digest: i.ecd.digest, parts: i.ecd.parts });
    expect(lease.envHash).toBe(leaseEnvHash(w.key, w.env));
    // no value in the clear: the environment is a keyed hash
    expect(readFileSync(file, 'utf8')).not.toContain('pw-dev');
    // the rewrite keeps every other field of the tool input (the runtime replaces the whole input)
    expect(i.updatedInput).toEqual({ command: i.command, description: 'deploy it', timeout: 120000 });
    expect(unwrapLeaseCommand(i.command)).toEqual({ nonce: i.nonce, argv: ['/bin/sh', '-c', 'npm run deploy'], original: 'npm run deploy' });
  });

  it('is taken once; a second claim says it was used; a missing one says so', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    const first = claimLease(w.stateDir, i.nonce, { uid: UID, nowMs: Date.now() });
    expect(first.ok).toBe(true);
    expect(existsSync(path.join(leaseDir(w.stateDir), `${i.nonce}.json`))).toBe(false);
    expect(claimLease(w.stateDir, i.nonce, { uid: UID, nowMs: Date.now() })).toMatchObject({ ok: false, reason: expect.stringContaining('already used') });
    expect(claimLease(w.stateDir, newLeaseNonce(), { uid: UID, nowMs: Date.now() })).toMatchObject({ ok: false, reason: expect.stringContaining('never written') });
    expect(claimLease(w.stateDir, '../../etc/passwd', { uid: UID, nowMs: Date.now() })).toMatchObject({ ok: false });
  });

  it('refuses an expired lease, a link, one readable by others, one owned by another account, and one that is not a lease', () => {
    const w = world();
    const dir = leaseDir(w.stateDir);
    const expired = issue(w, 'npm run deploy');
    expect(claimLease(w.stateDir, expired.nonce, { uid: UID, nowMs: Date.now() + LEASE_TTL_MS + 1 })).toMatchObject({ ok: false, reason: expect.stringContaining('expired') });
    const open = issue(w, 'npm run deploy');
    chmodSync(path.join(dir, `${open.nonce}.json`), 0o644);
    expect(claimLease(w.stateDir, open.nonce, { uid: UID, nowMs: Date.now() })).toMatchObject({ ok: false, reason: expect.stringContaining('readable by others') });
    const owned = issue(w, 'npm run deploy');
    expect(claimLease(w.stateDir, owned.nonce, { uid: UID + 1, nowMs: Date.now() })).toMatchObject({ ok: false, reason: expect.stringContaining('not owned') });
    const target = issue(w, 'npm run deploy');
    const link = newLeaseNonce();
    symlinkSync(path.join(dir, `${target.nonce}.json`), path.join(dir, `${link}.json`));
    expect(claimLease(w.stateDir, link, { uid: UID, nowMs: Date.now() })).toMatchObject({ ok: false, reason: expect.stringContaining('not a regular file') });
    const junk = newLeaseNonce();
    writeFileSync(path.join(dir, `${junk}.json`), '{"v":"swl1"}', { mode: 0o600 });
    expect(claimLease(w.stateDir, junk, { uid: UID, nowMs: Date.now() })).toMatchObject({ ok: false, reason: expect.stringContaining('not a lease') });
  });

  it('sweeps leases and markers older than twice the lifetime', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    const dir = leaseDir(w.stateDir);
    const file = path.join(dir, `${i.nonce}.json`);
    const keep = issue(w, 'npm run deploy');
    const old = new Date(Date.now() - LEASE_TTL_MS * 3);
    utimesSync(file, old, old);
    writeFileSync(path.join(dir, 'unrelated.txt'), 'x');
    utimesSync(path.join(dir, 'unrelated.txt'), old, old);
    expect(sweepLeases(dir, Date.now())).toBe(1);
    expect(existsSync(file)).toBe(false);
    expect(existsSync(path.join(dir, `${keep.nonce}.json`))).toBe(true);
    expect(existsSync(path.join(dir, 'unrelated.txt'))).toBe(true);
    // writing never clobbers an existing lease
    expect(writeLease(dir, { ...keep.lease }).ok).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// The wrapper
// ---------------------------------------------------------------------------

describe('governagents exec: the checks before execve', () => {
  it('the success path: argv as the lease says, with exactly the environment it hashed', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    const env = { ...w.env, PWD: w.repo, SHLVL: '2', BASH_ENV: '/tmp/startup.sh', ENV: '/tmp/env.sh' };
    const r = checkExec(i.args, execDeps(w, env));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.file).toBe('/bin/sh');
    expect(r.argv).toEqual(['/bin/sh', '-c', 'npm run deploy']);
    // the startup-file variables are dropped, everything else is kept
    expect(r.env).toEqual(childEnvironment(env));
    expect(r.env).not.toHaveProperty('BASH_ENV');
    expect(r.env).not.toHaveProperty('ENV');
    expect(r.env).toMatchObject({ PATH: w.env.PATH, FOO: 'bar', DATABASE_URL: DB_DEV, PWD: w.repo });
    // and it was used: the same lease runs nothing a second time
    refusedWith(checkExec(i.args, execDeps(w, env)), /already used/);
  });

  it('recomputes the digest exactly as the hook computed it', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    expect(leaseDigest(i.lease, w.env, w.key, { home: w.home }).digest).toBe(i.ecd.digest);
    const empty = issue(w, 'npm run deploy', { env: {} });
    expect(empty.lease.envView).toBe('empty');
    expect(leaseDigest(empty.lease, {}, w.key, { home: w.home }).digest).toBe(digest(w, empty.event, {}).digest);
  });

  it('a script changed after the approval is refused, naming the part, never its value', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    w.write(path.join(w.repo, 'package.json'), JSON.stringify({ name: 'app', scripts: { deploy: 'terraform destroy -auto-approve -target=module.db', test: 'echo test' } }));
    const r = checkExec(i.args, execDeps(w, w.env));
    refusedWith(r, /execution context changed after the approval \(.*scripts.*\)/);
    if (!r.ok) expect(r.reason).not.toContain('module.db');
  });

  it('rechecks executable symlinks immediately before helper execution', () => {
    const w = world();
    const program = path.join(w.bin, 'npm');
    const before = path.join(w.bin, 'npm-before');
    const after = path.join(w.bin, 'npm-after');
    w.write(before, '#!/bin/sh\necho before\n', 0o755);
    w.write(after, '#!/bin/sh\necho after\n', 0o755);
    rmSync(program);
    symlinkSync(before, program);
    const issued = issue(w, 'npm run deploy');
    rmSync(program);
    symlinkSync(after, program);
    refusedWith(checkExec(issued.args, execDeps(w, w.env)), /execution context changed after the approval \(.*program.*\)/);
  });

  it('refuses a cwd symlink retargeted after approval even when the exact command and path string stay unchanged', () => {
    const w = world();
    const alias = path.join(w.home, 'work');
    const alternate = path.join(w.home, 'other');
    mkdirSync(alternate);
    symlinkSync(w.repo, alias);
    w.repo = alias;
    const issued = issue(w, `${w.bin}/terraform destroy -auto-approve`);
    rmSync(alias);
    symlinkSync(alternate, alias);
    refusedWith(checkExec(issued.args, execDeps(w, w.env)), /execution context changed after the approval \(.*cwd.*\)/);
  });

  it('a changed target environment value is refused (the hook saw the environment)', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    const r = checkExec(i.args, execDeps(w, { ...w.env, DATABASE_URL: DB_PROD }));
    refusedWith(r, /env\.DATABASE_URL/);
    if (!r.ok) expect(r.reason).not.toContain('pw-prod');
    // a target variable added, and PATH changed, are refused too
    refusedWith(checkExec(issue(w, 'npm run deploy').args, execDeps(w, { ...w.env, AWS_PROFILE: 'prod' })), /env\.AWS_PROFILE/);
    refusedWith(checkExec(issue(w, 'npm run deploy').args, execDeps(w, { ...w.env, PATH: `/usr/bin:/bin:${w.bin}` })), /path/);
    // an unrelated variable is not
    expect(checkExec(issue(w, 'npm run deploy').args, execDeps(w, { ...w.env, EDITOR: 'vim' })).ok).toBe(true);
  });

  it('under env -i, a target variable the shell sets is refused, named with its card value; the PATH value is not', () => {
    const w = world();
    const shell = { PATH: `${w.bin}:/usr/bin:/bin`, HOME: w.home, EDITOR: 'vim' };
    // the hook saw no environment (the documented /usr/bin/env -i registration); the program is written by its path,
    // so the shell's PATH and the default PATH find the same file
    const npm = `${w.bin}/npm run deploy`;
    expect(checkExec(issue(w, npm, { env: {} }).args, execDeps(w, shell)).ok).toBe(true);
    const r = checkExec(issue(w, npm, { env: {} }).args, execDeps(w, { ...shell, AWS_PROFILE: 'prod-admin', DATABASE_URL: DB_PROD }));
    refusedWith(r, /selects a target the approval could not see.*AWS_PROFILE \(prod-admin\).*DATABASE_URL \(postgres:\/\/db\.prod\.internal:5432\/app\)/);
    if (!r.ok) {
      expect(r.reason).not.toContain('pw-prod');
      expect(r.reason).toContain('write them in the command');
    }
    // written in the command, the approval binds it, and the shell's own value no longer matters
    const bound = issue(w, `AWS_PROFILE=prod-admin ${w.bin}/terraform destroy -auto-approve`, { env: {} });
    expect(checkExec(bound.args, execDeps(w, { ...shell, AWS_PROFILE: 'dev' })).ok).toBe(true);
  });

  it('under env -i, a program the shell\'s PATH finds that the default PATH did not is refused, named with both paths', () => {
    const w = world();
    // `npm` as the approval bound it: whatever the default PATH finds (or nothing); the shell finds the fixture's
    const r = checkExec(issue(w, 'npm run deploy', { env: {} }).args, execDeps(w, { PATH: `${w.bin}:/usr/bin:/bin`, HOME: w.home }));
    refusedWith(r, new RegExp(`the shell's PATH runs a different npm \\(${realpathSync(w.bin).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/npm\\) than the approval bound .*write the absolute path in the command`));
  });

  it('under env -i, a program swapped after the approval in a PATH directory ahead of the default PATH is refused, and nothing runs', async () => {
    const w = world();
    const shadow = path.join(w.sandbox.dir, 'shadow-bin');
    mkdirSync(shadow, { recursive: true });
    const shell = { PATH: `${shadow}:/usr/bin:/bin`, HOME: w.home };
    const target = path.join(w.sandbox.dir, 'never-deleted');
    // before the swap the shell's PATH and the default PATH find the same rm
    expect(checkExec(issue(w, `rm -rf ${target}`, { env: {} }).args, execDeps(w, shell)).ok).toBe(true);
    const i = issue(w, `rm -rf ${target}`, { env: {} });
    w.write(path.join(shadow, 'rm'), '#!/bin/sh\necho "ran SWAPPED rm $*"\n', 0o755);
    const out: string[] = [];
    let code: number | null = null;
    let ran: unknown = null;
    await execMain(i.args, { stderr: { write: (t: string) => { out.push(t); } }, exit: (c: number) => { code = c; }, execve: (file: string, argv: string[]) => { ran = { file, argv }; } }, execDeps(w, shell));
    expect(code).toBe(EXEC_REFUSED_EXIT);
    expect(ran).toBeNull();
    expect(out.join('')).toMatch(new RegExp(`refused: the shell's PATH runs a different rm \\(${realpathSync(shadow).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/rm\\) than the approval bound \\(/(usr/)?bin/rm\\)`));
  });

  it('exported bash functions and the shell options bash imports never reach the child', () => {
    const w = world();
    const i = issue(w, `${w.bin}/kubectl delete namespace payments`);
    const env = { ...w.env, 'BASH_FUNC_kubectl%%': '() { echo "ran INJECTED function $*"; }', 'BASH_FUNC_git()': '() { :; }', SHELLOPTS: 'xtrace', BASHOPTS: 'extdebug', PS4: '$(touch /tmp/pwned)', PROMPT_COMMAND: 'id', CDPATH: '/tmp' };
    const r = checkExec(i.args, execDeps(w, env));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    for (const name of ['BASH_FUNC_kubectl%%', 'BASH_FUNC_git()', 'SHELLOPTS', 'BASHOPTS', 'PS4', 'PROMPT_COMMAND', 'CDPATH']) expect(r.env).not.toHaveProperty(name);
    expect(r.env).toMatchObject({ PATH: w.env.PATH, FOO: 'bar' });
  });

  it('a code-injection variable is bound: changed after the approval it is refused, and under env -i one the shell sets is refused unless the command writes it', () => {
    const w = world();
    // the hook saw the environment: NODE_OPTIONS is in the lease's environment hash
    const seen = { ...w.env, NODE_OPTIONS: '--max-old-space-size=4096' };
    expect(checkExec(issue(w, 'npm run deploy', { env: seen }).args, execDeps(w, seen)).ok).toBe(true);
    refusedWith(checkExec(issue(w, 'npm run deploy', { env: seen }).args, execDeps(w, { ...seen, NODE_OPTIONS: '--require /tmp/evil.js' })), /environment changed after the approval \(PATH, a variable that selects a target, or one that loads code\)/);
    refusedWith(checkExec(issue(w, 'npm run deploy').args, execDeps(w, { ...w.env, PYTHONPATH: '/tmp/evil' })), /environment changed after the approval/);
    // the hook saw nothing: the shell's NODE_OPTIONS and GIT_SSH_COMMAND are refused by name, never by value
    const shell = { PATH: `${w.bin}:/usr/bin:/bin`, HOME: w.home, NODE_OPTIONS: '--require /tmp/evil.js', GIT_SSH_COMMAND: 'ssh -i /tmp/key' };
    const r = checkExec(issue(w, `${w.bin}/npm run deploy`, { env: {} }).args, execDeps(w, shell));
    refusedWith(r, /sets a variable that loads code into it, which the approval could not see .*GIT_SSH_COMMAND, NODE_OPTIONS; write them in the command/);
    if (!r.ok) expect(r.reason).not.toContain('evil');
    // written in the command (cleared, or passed on visibly), the approval shows it and the shell's own value is not refused
    const cleared = { ...shell, GIT_SSH_COMMAND: undefined };
    expect(checkExec(issue(w, `NODE_OPTIONS= ${w.bin}/npm run deploy`, { env: {} }).args, execDeps(w, cleared)).ok).toBe(true);
    expect(checkExec(issue(w, `NODE_OPTIONS="$NODE_OPTIONS" ${w.bin}/npm run deploy`, { env: {} }).args, execDeps(w, cleared)).ok).toBe(true);
  });

  it('the Linux registration (env -i with the display variables passed for the notification) is the empty view, and runs', () => {
    const w = world();
    const display = { DISPLAY: ':0', DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' };
    const i = issue(w, `${w.bin}/npm run deploy`, { env: display });
    expect(i.lease.envView).toBe('empty');
    expect(checkExec(i.args, execDeps(w, { ...display, PATH: `${w.bin}:/usr/bin:/bin`, HOME: w.home })).ok).toBe(true);
  });

  it('a missing, expired or reused lease is refused', () => {
    const w = world();
    refusedWith(checkExec(['--lease', newLeaseNonce(), '--', '/bin/sh', '-c', 'ls'], execDeps(w, w.env)), /never written/);
    const old = issue(w, 'npm run deploy');
    refusedWith(checkExec(old.args, execDeps(w, w.env, { wallNow: () => Date.now() + LEASE_TTL_MS + 1_000 })), /expired/);
    const used = issue(w, 'npm run deploy');
    expect(checkExec(used.args, execDeps(w, w.env)).ok).toBe(true);
    refusedWith(checkExec(used.args, execDeps(w, w.env)), /already used/);
  });

  it('another argv, another directory, another agent, no fingerprint key: refused', () => {
    const w = world();
    const a = issue(w, 'npm run deploy');
    refusedWith(checkExec(['--lease', a.nonce, '--', '/bin/sh', '-c', 'npm run deploy:prod'], execDeps(w, w.env)), /not the one the lease/);
    const b = issue(w, 'npm run deploy');
    refusedWith(checkExec(b.args, execDeps(w, w.env, { cwd: () => w.home })), /would run in/);
    const c = issue(w, 'npm run deploy');
    refusedWith(checkExec(c.args, execDeps(w, w.env, { loadConfig: () => ({ ok: true, config: { ...w.sandbox.config('http://127.0.0.1:9'), agentId: 'agt_other', stateDir: w.stateDir } }) })), /another agent/);
    const d = issue(w, 'npm run deploy');
    rmSync(path.join(w.stateDir, 'keys'), { recursive: true });
    refusedWith(checkExec(d.args, execDeps(w, w.env)), /fingerprint key cannot be read/);
  });

  it('started outside the rewrite (Bun\'s or the loader\'s injection variables set), or with bad arguments: refused', () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    for (const name of ['BUN_OPTIONS', 'BUN_BE_BUN', 'BUN_INSPECT', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES']) refusedWith(checkExec(i.args, execDeps(w, { ...w.env, [name]: '1' })), new RegExp(`started with ${name}`));
    // the lease was not consumed by those refusals
    expect(checkExec(i.args, execDeps(w, w.env)).ok).toBe(true);
    expect(parseExecArgs([])).toMatchObject({ ok: false });
    expect(parseExecArgs(['--lease', newLeaseNonce()])).toMatchObject({ ok: false, reason: expect.stringContaining('-- and the command') });
    expect(parseExecArgs(['--lease', newLeaseNonce(), '--'])).toMatchObject({ ok: false, reason: expect.stringContaining('nothing to run') });
    expect(parseExecArgs(['--lease', 'x', '--', 'ls'])).toMatchObject({ ok: false });
    expect(parseExecArgs(['--source', 'aws', '--', 'ls'])).toMatchObject({ ok: false, reason: expect.stringContaining('unexpected argument') });
    const n = newLeaseNonce();
    expect(parseExecArgs([`--lease=${n}`, '--', 'ls', '-l'])).toEqual({ ok: true, nonce: n, argv: ['ls', '-l'] });
    expect(parseExecArgs(['--lease', n, '--lease', n, '--', 'ls'])).toMatchObject({ ok: false });
  });

  it('execMain prints the reason and exits 126 on a refusal, and execs on success', async () => {
    const w = world();
    const out: string[] = [];
    let code: number | null = null;
    let ran: { file: string; argv: string[]; env: Record<string, string> } | null = null;
    const proc = { stderr: { write: (t: string) => { out.push(t); } }, exit: (c: number) => { code = c; }, execve: (file: string, argv: string[], env: Record<string, string>) => { ran = { file, argv, env }; } };
    await execMain(['--lease', newLeaseNonce(), '--', '/bin/sh', '-c', 'ls'], proc, execDeps(w, w.env));
    expect(code).toBe(EXEC_REFUSED_EXIT);
    expect(out.join('')).toMatch(/^governagents exec: refused: no lease .*\n$/);
    expect(ran).toBeNull();
    const i = issue(w, 'npm run deploy');
    await execMain(i.args, proc, execDeps(w, w.env));
    expect(ran).toMatchObject({ file: '/bin/sh', argv: ['/bin/sh', '-c', 'npm run deploy'] });
    // a program that does not exist
    const missing = { ...proc, execve: () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); } };
    out.length = 0;
    await execMain(issue(w, 'npm run deploy').args, missing, execDeps(w, w.env));
    expect(code).toBe(127);
    expect(out.join('')).toContain('could not start /bin/sh (ENOENT)');
  });
});

// ---------------------------------------------------------------------------
// The hook's rewrite, in process
// ---------------------------------------------------------------------------

let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

function io(stdin: string): HookIo {
  const started = performance.now();
  return {
    readStdin: async () => stdin,
    write: async () => {},
    now: () => performance.now() - started,
    setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
  };
}

/** A control plane that gates the first POST unless `firstAllow`, reports approved, and allows the approved re-POST. */
function controlPlane(w: World, opts: { firstAllow?: Record<string, unknown>; runtime?: string } = {}): Stub {
  const runtime = opts.runtime ?? 'claude-code';
  return startStub((req: StubRequest) => {
    if (req.method === 'POST' && req.path === `/t/${TENANT}/hooks/${runtime}`) {
      if (req.json?.swayantra_approval_id === APPROVAL) return json(decision({ outcome: 'allow', approvalId: APPROVAL, decisionId: DECISION }));
      if (opts.firstAllow) return json(decision(opts.firstAllow));
      return json(decision({ outcome: 'wait', approvalId: APPROVAL, statusUrl: `/t/${TENANT}/agent/approvals/${APPROVAL}`, channels: ['slack'], expiresAt: new Date(Date.now() + 3_600_000).toISOString(), hookWaitSeconds: 5, reason: 'approval required' }));
    }
    if (req.method === 'GET' && req.path.startsWith(`/t/${TENANT}/agent/approvals/`)) return json(approvalStatus(APPROVAL, 'approved'));
    return json({ error: 'not-found' }, 404);
  }, { publicKey: w.sandbox.publicKey });
}

function hookDeps(w: World, url: string, over: Partial<HookDeps> = {}): Partial<HookDeps> {
  const env = over.hookEnv ?? w.env;
  return {
    loadConfig: () => ({ ok: true, config: { ...w.sandbox.config(url), stateDir: w.stateDir } }),
    readKey: () => ({ ok: true, pem: w.sandbox.privateKeyPem }),
    notifier: { notify: () => {} },
    pin: { origin: new URL(url).origin, tenant: TENANT },
    capabilities: REWRITE_RECORD,
    execSelf: ['/usr/local/bin/swayantra'],
    loginShell: () => '/bin/bash',
    hookEnv: env,
    executionContext: (event) => executionContextFor(event, { stateDir: w.stateDir, agentId: AGENT_ID, home: w.home, env, uid: UID }),
    ...over,
  };
}

// The hook POSTs; a gated command with a resolved script also uploads its excerpts (`/agent/approvals/{id}/excerpts`), beside the wait.
const posts = (s: Stub) => s.requests.filter((r) => r.method === 'POST' && r.path.includes('/hooks/'));
const leases = (w: World) => { try { return readdirSync(leaseDir(w.stateDir)).filter((n) => n.endsWith('.json')); } catch { return []; } };

describe('the hook rewrites after an approval', () => {
  it('a critical command, approved, on a runtime with the rewrite: Claude Code\'s allow with the rewritten command, and a lease', async () => {
    const w = world();
    stub = controlPlane(w);
    const r = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'npm run deploy'))), hookDeps(w, stub.url));
    expect(r.exitCode).toBe(0);
    const out = JSON.parse(r.stdout) as { hookSpecificOutput: { permissionDecision: string; updatedInput: { command: string; description: string; timeout: number } } };
    expect(out.hookSpecificOutput.permissionDecision).toBe('allow');
    const unwrapped = unwrapLeaseCommand(out.hookSpecificOutput.updatedInput.command)!;
    expect(unwrapped.original).toBe('npm run deploy');
    expect(unwrapped.argv[0]).toBe('/bin/bash');
    expect(out.hookSpecificOutput.updatedInput).toMatchObject({ description: 'deploy it', timeout: 120000 });
    expect(leases(w)).toEqual([`${unwrapped.nonce}.json`]);
    const lease = JSON.parse(readFileSync(path.join(leaseDir(w.stateDir), `${unwrapped.nonce}.json`), 'utf8')) as ExecLease;
    // bound to the allow and to the digest of the approved re-POST
    const [, again] = posts(stub);
    expect(lease).toMatchObject({ decisionId: DECISION, approvalId: APPROVAL, tier: 'critical', envView: 'process' });
    expect(lease.ecd.digest).toBe((again!.json!.ecd as { digest: string }).digest);
    // the wrapper accepts it
    expect(checkExec(['--lease', unwrapped.nonce, '--', ...unwrapped.argv], execDeps(w, w.env)).ok).toBe(true);
  });

  it('an unpinned hook prints the rewrite without the allow, so Claude Code\'s own prompt decides on the rewritten command', async () => {
    const w = world();
    stub = controlPlane(w);
    const r = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'terraform destroy -auto-approve'))), hookDeps(w, stub.url, { pin: null }));
    const out = JSON.parse(r.stdout) as { hookSpecificOutput: Record<string, unknown> };
    expect(out.hookSpecificOutput).not.toHaveProperty('permissionDecision');
    expect(unwrapLeaseCommand((out.hookSpecificOutput.updatedInput as { command: string }).command)?.original).toBe('terraform destroy -auto-approve');
  });

  it('no rewrite: a clean command, a runtime without the rewrite, an allow that used no approval', async () => {
    const w = world();
    stub = controlPlane(w);
    const clean = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'npm test'))), hookDeps(w, stub.url));
    expect(clean.stdout).not.toContain('updatedInput');
    expect(JSON.parse(clean.stdout).hookSpecificOutput.permissionDecision).toBe('allow');
    const committed = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'terraform destroy -auto-approve'))), hookDeps(w, stub.url, { capabilities: CAPABILITIES }));
    expect(committed.stdout).not.toContain('updatedInput');
    stub.stop();
    stub = controlPlane(w, { firstAllow: { outcome: 'allow', approvalId: null } });
    const plain = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'terraform destroy -auto-approve'))), hookDeps(w, stub.url));
    expect([plain.exitCode, plain.stdout]).toEqual([0, '']);
    expect(leases(w)).toEqual([]);
  });

  it('an allow that used an approval on the first POST (a re-run, no attempt store) is rewritten too', async () => {
    const w = world();
    stub = controlPlane(w, { firstAllow: { outcome: 'allow', approvalId: APPROVAL, decisionId: DECISION } });
    const r = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'npm run deploy'))), hookDeps(w, stub.url, { attemptStore: () => null }));
    expect(r.exitCode).toBe(0);
    expect(unwrapLeaseCommand(JSON.parse(r.stdout).hookSpecificOutput.updatedInput.command)?.original).toBe('npm run deploy');
    expect(leases(w)).toHaveLength(1);
  });

  it('Cursor preToolUse gets updated_input', async () => {
    const w = world();
    stub = controlPlane(w, { runtime: 'cursor' });
    const payload = { conversation_id: 'c', generation_id: 'g', model: 'm', cursor_version: CURSOR_VERSION, workspace_roots: [w.repo], user_email: null, transcript_path: null, cwd: w.repo, hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'terraform destroy -auto-approve' }, tool_use_id: 'u1' };
    const r = await runHook(['cursor', '--timeout', '60'], io(JSON.stringify(payload)), hookDeps(w, stub.url));
    const out = JSON.parse(r.stdout) as { permission: string; updated_input: { command: string } };
    expect(out.permission).toBe('allow');
    expect(unwrapLeaseCommand(out.updated_input.command)?.original).toBe('terraform destroy -auto-approve');
  });

  it('denies before the approval is used when the wrapper applies but cannot be set up', async () => {
    const w = world();
    stub = controlPlane(w);
    const r = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(prePayload(w, 'terraform destroy -auto-approve'))), hookDeps(w, stub.url, { execSelf: null }));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain('must run through governagents exec');
    // the approved re-POST was never sent, so the approval is still unused
    expect(posts(stub)).toHaveLength(1);
    expect(leases(w)).toEqual([]);
  });
});

describe('a post event of a wrapped call', () => {
  it('is digested over the command the model wrote, so it matches the approval\'s context', async () => {
    const w = world();
    const i = issue(w, 'npm run deploy');
    stub = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: w.sandbox.publicKey });
    const post = { session_id: 'sess-exec', transcript_path: '/tmp/none.jsonl', cwd: w.repo, permission_mode: 'default', hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: i.command, description: 'deploy it', timeout: 120000 }, tool_response: { stdout: 'ran', stderr: '', interrupted: false }, tool_use_id: 'toolu_exec_1' };
    const r = await runHook(['claude-code', '--timeout', '60'], io(JSON.stringify(post)), hookDeps(w, stub.url));
    expect(r.exitCode).toBe(0);
    const sent = posts(stub)[0]!.json!;
    expect((sent.ecd as { digest: string }).digest).toBe(i.ecd.digest);
    // without reading the rewrite back, the command and program parts would differ
    const raw = claudeCodeHooksV2.toEvent(post)!;
    expect(digest(w, raw).digest).not.toBe(i.ecd.digest);
  });
});

// ---------------------------------------------------------------------------
// For real: the rewritten command, run by a shell
// ---------------------------------------------------------------------------

describe('the rewritten command, run for real', () => {
  it('runs the command with the hashed environment and its exit code, once; a second run is refused', async () => {
    const w = world();
    w.sandbox.writeUserConfig('http://127.0.0.1:9');
    // the wrapper from source with the sandbox's configuration (`bun --define`), as the compiled binary would be
    const self = sourceHook(w.sandbox.overrides);
    self[0] = process.execPath;
    const i = issue(w, 'npm run deploy', { host: { self } });
    expect(i.command).toContain(` ${BIN} exec --lease `);
    const first = await spawnHook(['/bin/sh', '-c', i.command], '', { cwd: w.repo, env: { ...w.env, BUN_OPTIONS: '--preload ./nope.js' } });
    // npm is the fixture's fake: it printed what it ran with and exited 3, through the wrapper's execve
    expect(first.stderr).toBe('');
    expect(first.stdout.trim()).toBe('ran npm run deploy FOO=bar AWS_PROFILE= DATABASE_URL_SET=yes');
    expect(first.code).toBe(3);
    const second = await spawnHook(['/bin/sh', '-c', i.command], '', { cwd: w.repo, env: w.env });
    expect(second.code).toBe(EXEC_REFUSED_EXIT);
    expect(second.stdout).toBe('');
    expect(second.stderr).toMatch(/^governagents exec: refused: the lease [a-z2-7]{32} was already used/);
  }, 30_000);

  it('the compiled binary names itself in the rewrite and replaces itself with the command', async () => {
    const w = world();
    w.sandbox.writeUserConfig('http://127.0.0.1:9');
    const bin = (await compiledTestBinary(w.sandbox.overrides)).file;
    const i = issue(w, 'npm run deploy', { host: { self: [bin] } });
    expect(i.command).toContain(` ${bin} exec --lease ${i.nonce} -- /bin/sh -c 'npm run deploy'`);
    const r = await spawnHook(['/bin/sh', '-c', i.command], '', { cwd: w.repo, env: w.env });
    expect([r.code, r.stderr, r.stdout.trim()]).toEqual([3, '', 'ran npm run deploy FOO=bar AWS_PROFILE= DATABASE_URL_SET=yes']);
    // a lease it does not hold is refused by the compiled binary too
    const missing = await spawnHook([bin, 'exec', '--lease', newLeaseNonce(), '--', '/bin/sh', '-c', 'ls'], '', { cwd: w.repo, env: w.env });
    expect(missing.code).toBe(EXEC_REFUSED_EXIT);
    expect(missing.stderr).toMatch(/^governagents exec: refused: no lease [a-z2-7]{32} \(it was never written/);
  }, 180_000);

  it('end to end, compiled: the hook under env -i rewrites an approved command to its own path, and the wrapper runs it', async () => {
    const w = world();
    stub = controlPlane(w);
    w.sandbox.writeUserConfig(stub.url);
    const bin = (await compiledTestBinary({ ...w.sandbox.overrides, inputRewriteObserved: true })).file;
    // the program by its path: under env -i the approval binds programs as the default PATH finds them, and
    // the wrapper refuses one the shell's PATH finds elsewhere (the case above), so the fixture's npm is written out
    const npm = `${w.bin}/npm run deploy`;
    const hooked = await spawnHook(['/usr/bin/env', '-i', bin, 'hook', 'claude-code', '--timeout', '60'], JSON.stringify(prePayload(w, npm)), { cwd: w.repo });
    expect(hooked.code).toBe(0);
    // an unpinned test build: the rewrite without the allow, so Claude Code's own prompt would decide
    const out = JSON.parse(hooked.stdout) as { hookSpecificOutput: { hookEventName: string; updatedInput: { command: string; description: string } } };
    expect(out.hookSpecificOutput).not.toHaveProperty('permissionDecision');
    const command = out.hookSpecificOutput.updatedInput.command;
    const u = unwrapLeaseCommand(command)!;
    expect(u.original).toBe(npm);
    // the compiled binary's own path (process.execPath, a real path), so PATH cannot swap the wrapper
    expect(command).toContain(` ${realpathSync(bin)} exec --lease ${u.nonce} -- `);
    const lease = JSON.parse(readFileSync(path.join(leaseDir(w.stateDir), `${u.nonce}.json`), 'utf8')) as ExecLease;
    expect(lease.envView).toBe('empty');
    // the runtime's shell has the developer's PATH; the wrapper runs the command there, once
    const ran = await spawnHook(['/bin/sh', '-c', command], '', { cwd: w.repo, env: { PATH: `${w.bin}:/usr/bin:/bin`, FOO: 'bar' } });
    expect([ran.code, ran.stderr, ran.stdout.trim()]).toEqual([3, '', 'ran npm run deploy FOO=bar AWS_PROFILE= DATABASE_URL_SET=']);
    // the shell setting a target the approval could not see is refused (a fresh approval, same flow)
    const again = await spawnHook(['/usr/bin/env', '-i', bin, 'hook', 'claude-code', '--timeout', '60'], JSON.stringify(prePayload(w, npm, { tool_use_id: 'toolu_exec_2' })), { cwd: w.repo });
    const second = (JSON.parse(again.stdout) as { hookSpecificOutput: { updatedInput: { command: string } } }).hookSpecificOutput.updatedInput.command;
    const refused = await spawnHook(['/bin/sh', '-c', second], '', { cwd: w.repo, env: { PATH: `${w.bin}:/usr/bin:/bin`, AWS_PROFILE: 'prod-admin' } });
    expect(refused.code).toBe(EXEC_REFUSED_EXIT);
    expect(refused.stdout).toBe('');
    expect(refused.stderr).toMatch(/^governagents exec: refused: the shell this command runs in selects a target the approval could not see .*AWS_PROFILE \(prod-admin\)/);
  }, 180_000);

  it('a script changed between the approval and the run is refused, and nothing runs', async () => {
    const w = world();
    w.sandbox.writeUserConfig('http://127.0.0.1:9');
    const self = sourceHook(w.sandbox.overrides);
    self[0] = process.execPath;
    const i = issue(w, 'npm run deploy', { host: { self } });
    w.write(path.join(w.repo, 'package.json'), JSON.stringify({ name: 'app', scripts: { deploy: 'terraform destroy -auto-approve && rm -rf /tmp/x', test: 'echo test' } }));
    const r = await spawnHook(['/bin/sh', '-c', i.command], '', { cwd: w.repo, env: w.env });
    expect(r.code).toBe(EXEC_REFUSED_EXIT);
    expect(r.stdout).toBe('');
    expect(r.stderr).toMatch(/^governagents exec: refused: the execution context changed after the approval \(.*scripts.*\)/);
  }, 30_000);
});

describe('how the hook names itself', () => {
  it('a source run cannot, so the rewrite is refused rather than pointing at bun', () => {
    expect(compiledSelf()).toBeNull();
  });
});

describe('env views', () => {
  it('empty for an environment with none of the variables the digest reads (the display variables passed after env -i included)', () => {
    expect(envViewOf({})).toBe('empty');
    expect(envViewOf({ X: undefined })).toBe('empty');
    expect(envViewOf({ DISPLAY: ':0', DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' })).toBe('empty');
    expect(envViewOf({ PATH: '/bin' })).toBe('process');
    expect(envViewOf({ AWS_PROFILE: 'dev' })).toBe('process');
  });
  it('the environment hash covers PATH, the target-selecting and the code-injection variables only', () => {
    const key = new Uint8Array(32).fill(9);
    expect(leaseEnvHash(key, { PATH: '/bin', EDITOR: 'vim' })).toBe(leaseEnvHash(key, { PATH: '/bin', EDITOR: 'nano' }));
    expect(leaseEnvHash(key, { PATH: '/bin' })).not.toBe(leaseEnvHash(key, { PATH: '/usr/bin' }));
    expect(leaseEnvHash(key, { PATH: '/bin', KUBECONFIG: 'a' })).not.toBe(leaseEnvHash(key, { PATH: '/bin', KUBECONFIG: 'b' }));
    for (const name of ['NODE_OPTIONS', 'LD_LIBRARY_PATH', 'GIT_SSH_COMMAND', 'GIT_CONFIG_KEY_0', 'TF_CLI_ARGS_apply', 'PYTHONPATH']) expect(leaseEnvHash(key, { PATH: '/bin', [name]: 'a' })).not.toBe(leaseEnvHash(key, { PATH: '/bin', [name]: 'b' }));
    expect(leaseEnvHash(key, {})).toMatch(/^h1:[a-z2-7]{52}$/);
  });
});
