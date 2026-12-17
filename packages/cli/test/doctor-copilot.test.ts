/**
 * `governagents doctor`'s Copilot CLI checks: `copilot-repo-disable-all-hooks`
 * and `copilot-policy-d-owner`, the framework's seeded Copilot faults.
 *
 * A machine is a temporary home and project (`testMachine`), with the Copilot CLI user install written
 * the way the writer will write it (the entries of `copilotCli.hookInstall.user`, rendered with
 * `renderHookCommand`), and the `policy.d` install under a temporary system root. Root ownership is
 * the injected `DoctorFs`: it reports uid 0 (or a test's uid) for paths under the system root, and the
 * real mode of each file, so every rule runs without root.
 *
 * Kept beside `doctor.test.ts` rather than in it, so the file's shared fixture is not edited by
 * every runtime step; `doctor.test.ts` still runs the whole check list.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { connector, hookSwitchesFor, MANAGED_BINARY, renderHookCommand, type HookInstallModeSpec } from '@governagents/connectors';
import { doctorMain } from '../src/commands/doctor';
import { copilotPolicyDOwner } from '../src/doctor/checks/copilot-policy-d-owner';
import { copilotRepoDisableAllHooks } from '../src/doctor/checks/copilot-repo-disable-all-hooks';
import { copilotRepoHookFile } from '../src/doctor/checks/copilot-repo-hook-file';
import { DOCTOR_CHECKS } from '../src/doctor/checks/index';
import { createDoctorContext, realDoctorFs, type DoctorFs, type DoctorOptions } from '../src/doctor/context';
import { rootOwnedProblem } from '../src/doctor/copilot';
import { runDoctor } from '../src/doctor/run';
import type { DoctorResult } from '../src/doctor/types';
import type { FileFacts } from '../src/hook/config';
import { PLATFORM_TABLES } from '../src/platform/index';
import { testMachine, type TestMachine } from './writers/helpers';

const UID = process.getuid!();
const NOW = Date.parse('2026-10-16T10:00:00Z');
const POLICY_FILE = '/etc/github-copilot/policy.d/governagents.json';
const POLICY_BINARY = '/usr/local/bin/swayantra';
const CHECKS = [copilotRepoDisableAllHooks, copilotPolicyDOwner];

const spec = (mode: 'user' | 'managed'): HookInstallModeSpec => connector('copilot-cli')!.hookInstall![mode]!;
const repoSpec = (): HookInstallModeSpec => connector('copilot-cloud-agent')!.hookInstall!.repo!;

/** A Copilot hook file as the writers write it: `{ version: 1, hooks: { <Event>: [{ type, bash, timeoutSec }] } }`. */
function hookFile(s: HookInstallModeSpec, binary: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const hooks: Record<string, unknown[]> = {};
  for (const e of s.events) hooks[e.event] = [{ type: s.shape.entryType, [s.shape.commandKey]: renderHookCommand(s.command, e.timeoutSeconds, binary), [s.shape.timeoutKey]: e.timeoutSeconds }];
  return { version: s.shape.version, hooks, ...extra };
}

interface Fx {
  m: TestMachine;
  system: string;
  /** uid overrides per machine-wide path (as Copilot reads it); every other system path is root's. */
  owners: Record<string, number>;
  env: Record<string, string>;
  write(rel: string, doc: unknown): string;
  writeSystem(abs: string, doc: unknown, mode?: number): string;
  options(over?: Partial<DoctorOptions>): DoctorOptions;
  run(over?: Partial<DoctorOptions>): Promise<DoctorResult[]>;
}

let fx: Fx | undefined;
afterEach(() => { fx?.m.cleanup(); fx = undefined; });

function machine(opts: { user?: boolean; policy?: boolean } = {}): Fx {
  const m = testMachine();
  const system = path.join(m.root, 'system');
  mkdirSync(system, { recursive: true });
  chmodSync(system, 0o755);
  const owners: Record<string, number> = {};
  const env: Record<string, string> = { PATH: '/usr/bin:/bin' };
  const abs = (rel: string) => (rel.startsWith('~/') ? path.join(m.home, rel.slice(2)) : path.isAbsolute(rel) ? rel : path.join(m.project, rel));
  const fs: DoctorFs = {
    ...realDoctorFs,
    lstat: (p) => {
      const facts: FileFacts = realDoctorFs.lstat(p);
      if (!p.startsWith(`${system}/`)) return facts;
      const real = p.slice(system.length);
      return { ...facts, uid: owners[real] ?? 0 };
    },
  };
  const f: Fx = {
    m, system, owners, env,
    write: (rel, doc) => { const p = abs(rel); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, typeof doc === 'string' ? doc : `${JSON.stringify(doc, null, 2)}\n`); return p; },
    writeSystem: (p, doc, mode = 0o644) => {
      const at = path.join(system, p);
      mkdirSync(path.dirname(at), { recursive: true, mode: 0o755 });
      chmodSync(path.dirname(at), 0o755);
      writeFileSync(at, typeof doc === 'string' ? doc : `${JSON.stringify(doc, null, 2)}\n`);
      chmodSync(at, mode);
      return at;
    },
    options: (over = {}) => ({
      home: m.home, env, projectDir: m.project, platform: PLATFORM_TABLES.linux, uid: UID,
      account: { name: 'dev', uid: UID, home: m.home }, now: () => NOW, systemRoot: system, fs,
      exec: () => ({ status: 127, stdout: '', stderr: 'not found' }),
      fetch: async () => { throw new Error('no network in these checks'); },
      ...over,
    }),
    run: (over) => runDoctor(CHECKS, createDoctorContext(f.options(over))),
  };
  if (opts.user) f.write('~/.copilot/hooks/governagents.json', hookFile(spec('user'), m.binary));
  if (opts.policy) {
    f.writeSystem(POLICY_FILE, hookFile(spec('managed'), POLICY_BINARY));
    // The binary the entries run, root-owned 0755 in root-owned 0755 directories (the fixture's lstat says root under the system root).
    f.writeSystem(POLICY_BINARY, '#!/bin/sh\nexit 0\n', 0o755);
  }
  fx = f;
  return f;
}

const of = (r: DoctorResult[], check: string) => r.filter((x) => x.check === check);
const statuses = (r: DoctorResult[], check: string) => of(r, check).map((x) => x.status);
const DISABLE = 'copilot-repo-disable-all-hooks';
const OWNER = 'copilot-policy-d-owner';

describe('no Copilot install', () => {
  it('neither check reports anything, even with a repository disableAllHooks', async () => {
    const f = machine();
    f.write('.github/copilot/settings.json', { disableAllHooks: true });
    const r = await f.run();
    expect(r).toEqual([]);
    // the same in the whole list doctor runs
    const all = await runDoctor(DOCTOR_CHECKS, createDoctorContext(f.options()));
    expect(of(all, DISABLE)).toEqual([]);
    expect(of(all, OWNER)).toEqual([]);
  });

  it('a stranger\'s .github/hooks file with the key, and a Copilot CLI without our hook, report nothing', async () => {
    const f = machine();
    f.write('.github/hooks/lint.json', { version: 1, disableAllHooks: true, hooks: { preToolUse: [{ type: 'command', bash: './lint.sh' }] } });
    f.write('~/.copilot/hooks/other.json', { version: 1, hooks: { preToolUse: [{ type: 'command', bash: './other.sh' }] } });
    expect(await f.run()).toEqual([]);
  });
});

describe('copilot-repo-disable-all-hooks (the seeded fault)', () => {
  it('a repository .github/copilot/settings.json with disableAllHooks: true fails a user install', async () => {
    const f = machine({ user: true });
    expect(statuses(await f.run(), DISABLE)).toEqual(['ok']);
    const p = f.write('.github/copilot/settings.json', { disableAllHooks: true });
    const r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['fail']);
    const x = of(r, DISABLE)[0]!;
    expect(x).toMatchObject({ runtime: 'copilot-cli', path: p });
    expect(x.message).toContain(`${p} sets "disableAllHooks": true, so Copilot CLI runs no hook from any source but policy.d in ${f.m.project}`);
    expect(x.fix).toContain('it is committed');
    expect(x.fix).toContain('only the policy.d install');
  });

  it('is ok, with the note that policy.d hooks ignore disableAllHooks, when the policy.d install is present', async () => {
    const f = machine({ user: true, policy: true });
    f.write('.github/copilot/settings.json', { disableAllHooks: true });
    const r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['ok']);
    expect(of(r, DISABLE)[0]!.message).toContain(`the policy.d hooks (${POLICY_FILE}) ignore disableAllHooks`);
    expect(statuses(r, OWNER)).toEqual(['ok']);
    // with nothing disabled, the ok still carries the note
    rmSync(path.join(f.m.project, '.github', 'copilot', 'settings.json'));
    expect(of(await f.run(), DISABLE)[0]!.message).toContain('ignore disableAllHooks anyway');
  });

  it('a policy.d file Copilot CLI may refuse does not protect: the switch fails', async () => {
    const f = machine({ policy: true });
    f.owners[POLICY_FILE] = 1234;
    f.write('.github/copilot/settings.json', { disableAllHooks: true });
    const r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['fail']);
    expect(of(r, DISABLE)[0]!.message).toContain('see copilot-policy-d-owner');
    expect(statuses(r, OWNER)).toEqual(['fail']);
  });

  it('follows the documented precedence: local over repository over user', async () => {
    const f = machine({ user: true });
    f.write('.github/copilot/settings.json', { disableAllHooks: true });
    f.write('.github/copilot/settings.local.json', { disableAllHooks: false });
    expect(statuses(await f.run(), DISABLE)).toEqual(['ok']);
    rmSync(path.join(f.m.project, '.github', 'copilot', 'settings.json'));
    f.write('.github/copilot/settings.local.json', { disableAllHooks: true });
    let r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['fail']);
    expect(of(r, DISABLE)[0]!.fix).toContain('a personal, usually ignored file');
    rmSync(path.join(f.m.project, '.github', 'copilot', 'settings.local.json'));
    const user = f.write('~/.copilot/settings.json', { disableAllHooks: true });
    r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['fail']);
    expect(of(r, DISABLE)[0]!.message).toContain(`${user} sets "disableAllHooks": true, so Copilot CLI runs no user or repository hook`);
    // "Repository takes precedence": a repository false turns them back on here
    f.write('.github/copilot/settings.json', { disableAllHooks: false });
    expect(statuses(await f.run(), DISABLE)).toEqual(['ok']);
  });

  it('reads the user settings under COPILOT_HOME, and outside a repository checks only those', async () => {
    const f = machine();
    const copilotHome = path.join(f.m.root, 'copilot-home');
    f.env.COPILOT_HOME = copilotHome;
    f.write(path.join(copilotHome, 'hooks', 'governagents.json'), hookFile(spec('user'), f.m.binary));
    f.write('~/.copilot/settings.json', { disableAllHooks: true }); // not read: COPILOT_HOME moves it
    let r = await f.run({ projectDir: null });
    expect(statuses(r, DISABLE)).toEqual(['ok']);
    expect(of(r, DISABLE)[0]!.message).toContain(`not run in a repository: only ${path.join(copilotHome, 'settings.json')} was checked`);
    f.write(path.join(copilotHome, 'settings.json'), { disableAllHooks: true });
    r = await f.run({ projectDir: null });
    expect(statuses(r, DISABLE)).toEqual(['fail']);
  });

  it('the cross-tool .claude files: a true fails; against a .github/copilot false it is a warning', async () => {
    const f = machine({ user: true });
    const claude = f.write('.claude/settings.json', { disableAllHooks: true });
    let r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['fail']);
    expect(of(r, DISABLE)[0]!.message).toContain('Copilot CLI reads it from the cross-tool .claude/settings.json');
    f.write('.github/copilot/settings.json', { disableAllHooks: false });
    r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['warn']);
    expect(of(r, DISABLE)[0]).toMatchObject({ path: claude });
    expect(of(r, DISABLE)[0]!.message).toContain('GitHub does not document which wins');
  });

  it('a settings file that is not JSON is a warning', async () => {
    const f = machine({ user: true });
    const p = f.write('.github/copilot/settings.json', '{ not json');
    const r = await f.run();
    expect(statuses(r, DISABLE)).toEqual(['warn']);
    expect(of(r, DISABLE)[0]).toMatchObject({ path: p, fix: `fix the JSON in ${p}` });
  });

  it('a hook file of ours that sets the key itself fails: the user file, and a repository .github/hooks file', async () => {
    const f = machine({ user: true });
    const user = f.write('~/.copilot/hooks/governagents.json', hookFile(spec('user'), f.m.binary, { disableAllHooks: true }));
    let r = await f.run();
    expect(of(r, DISABLE).map((x) => [x.status, x.path])).toEqual([['fail', user]]);
    f.write('~/.copilot/hooks/governagents.json', hookFile(spec('user'), f.m.binary));
    const repo = f.write('.github/hooks/governagents.json', hookFile(repoSpec(), '$HOME/.governagents/bin/governagents', { disableAllHooks: true }));
    r = await f.run();
    expect(of(r, DISABLE).map((x) => [x.status, x.runtime, x.path])).toEqual([['fail', 'copilot-cloud-agent', repo]]);
    expect(of(r, DISABLE)[0]!.message).toContain('Copilot CLI and the cloud agent skip the Govern Agents hooks declared in it');
    // a repo install alone (no Copilot CLI install) is still checked for its own file
    rmSync(user);
    r = await f.run();
    expect(of(r, DISABLE).map((x) => [x.status, x.runtime])).toEqual([['fail', 'copilot-cloud-agent']]);
    f.write('.github/hooks/governagents.json', hookFile(repoSpec(), '$HOME/.governagents/bin/governagents'));
    expect(of(await f.run(), DISABLE).map((x) => [x.status, x.runtime])).toEqual([['ok', 'copilot-cloud-agent']]);
  });

  it('exits 1 from governagents doctor with the seeded fault', async () => {
    const f = machine({ user: true });
    f.write('.github/copilot/settings.json', { disableAllHooks: true });
    let out = '';
    await doctorMain(['--json'], { out: (t) => { out += t; }, err: () => {}, options: f.options() });
    const doc = JSON.parse(out) as { ok: boolean; results: DoctorResult[] };
    expect(doc.ok).toBe(false);
    expect(doc.results.filter((x) => x.check === DISABLE).map((x) => x.status)).toEqual(['fail']);
  });
});

describe('copilot-policy-d-owner', () => {
  it('a root-owned 0644 file in a root-owned 0755 directory is ok', async () => {
    const f = machine({ policy: true });
    const r = await f.run();
    expect(statuses(r, OWNER)).toEqual(['ok']);
    expect(of(r, OWNER)[0]!.message).toContain(`${POLICY_FILE} and /etc/github-copilot/policy.d are owned by root and not writable by group or others`);
  });

  it('a policy.d file not owned by root fails', async () => {
    const f = machine({ policy: true });
    f.owners[POLICY_FILE] = UID === 0 ? 1234 : UID;
    const r = await f.run();
    expect(of(r, OWNER).map((x) => [x.status, x.path])).toEqual([['fail', POLICY_FILE]]);
    expect(of(r, OWNER)[0]!.message).toContain('not root');
    expect(of(r, OWNER)[0]!.fix).toBe(`sudo chown root ${POLICY_FILE}`);
  });

  it('the policy.d directory not owned by root fails', async () => {
    const f = machine({ policy: true });
    f.owners[path.dirname(POLICY_FILE)] = 1234;
    expect(of(await f.run(), OWNER).map((x) => [x.status, x.path])).toEqual([['fail', path.dirname(POLICY_FILE)]]);
  });

  for (const [what, file, dir] of [
    ['the file writable by the group', 0o664, 0o755],
    ['the file writable by others', 0o646, 0o755],
    ['the directory writable by the group', 0o644, 0o775],
    ['the directory writable by others', 0o644, 0o757],
  ] as const) {
    it(`${what} fails`, async () => {
      const f = machine({ policy: true });
      const at = path.join(f.system, POLICY_FILE);
      chmodSync(at, file);
      chmodSync(path.dirname(at), dir);
      const r = await f.run();
      expect(statuses(r, OWNER)).toEqual(['fail']);
      expect(of(r, OWNER)[0]!.message).toContain(what.includes('group') ? 'writable by the group' : 'writable by others');
      expect(of(r, OWNER)[0]!.path).toBe(what.startsWith('the file') ? POLICY_FILE : path.dirname(POLICY_FILE));
      chmodSync(path.dirname(at), 0o755);
    });
  }

  it('a symbolic link, a file Copilot cannot read and a file with no Govern Agents entry', async () => {
    const f = machine({ policy: true });
    const at = path.join(f.system, POLICY_FILE);
    const target = path.join(f.system, 'elsewhere.json');
    writeFileSync(target, JSON.stringify(hookFile(spec('managed'), '/usr/local/bin/swayantra')));
    rmSync(at);
    symlinkSync(target, at);
    let r = await f.run();
    expect(statuses(r, OWNER)).toEqual(['fail']);
    expect(of(r, OWNER)[0]!.message).toContain('is a symbolic link');
    rmSync(at);
    f.writeSystem(POLICY_FILE, '{ broken');
    r = await f.run();
    expect(statuses(r, OWNER)).toEqual(['fail']);
    expect(of(r, OWNER)[0]!.message).toContain('is not valid JSON');
    expect(of(r, OWNER)[0]!.message).not.toContain(f.system);
    f.writeSystem(POLICY_FILE, { version: 1, hooks: {} });
    r = await f.run();
    expect(statuses(r, OWNER)).toEqual(['warn']);
    expect(of(r, OWNER)[0]!.message).toContain('holds no Govern Agents hook entry');
  });

  it('The binary the entries run, and each directory above it, must be root-owned and not writable by group or others', async () => {
    // Not owned by root.
    let f = machine({ policy: true });
    f.owners[POLICY_BINARY] = UID === 0 ? 1234 : UID;
    let r = await f.run();
    expect(of(r, OWNER).map((x) => [x.status, x.path])).toEqual([['fail', POLICY_BINARY]]);
    expect(of(r, OWNER)[0]!.message).toContain('not root (the binary the policy.d entries run)');
    expect(of(r, OWNER)[0]!.fix).toBe(`sudo chown root ${POLICY_BINARY}`);
    // A directory above it writable by the group (an Intel Mac's Homebrew-owned /usr/local/lib, say).
    f.m.cleanup();
    f = machine({ policy: true });
    chmodSync(path.join(f.system, '/usr/local'), 0o775);
    r = await f.run();
    expect(of(r, OWNER).map((x) => [x.status, x.path])).toEqual([['fail', '/usr/local']]);
    expect(of(r, OWNER)[0]!.message).toContain(`writable by the group (a directory above ${POLICY_BINARY}`);
    expect(of(r, OWNER)[0]!.fix).toBe('sudo chmod go-w /usr/local');
    chmodSync(path.join(f.system, '/usr/local'), 0o755);
    // A directory above it owned by the user.
    f.owners['/usr/local/bin'] = 1234;
    expect(of(await f.run(), OWNER).map((x) => [x.status, x.path])).toEqual([['fail', '/usr/local/bin']]);
    delete f.owners['/usr/local/bin'];
    // A symbolic link in its place.
    const at = path.join(f.system, POLICY_BINARY);
    rmSync(at);
    symlinkSync('/bin/true', at);
    r = await f.run();
    expect(of(r, OWNER).map((x) => [x.status, x.path])).toEqual([['fail', POLICY_BINARY]]);
    expect(of(r, OWNER)[0]!.message).toContain('is a symbolic link (the binary the policy.d entries run)');
    // Missing: Copilot CLI would deny every call.
    rmSync(at);
    r = await f.run();
    expect(of(r, OWNER).map((x) => [x.status, x.path])).toEqual([['fail', POLICY_BINARY]]);
    expect(of(r, OWNER)[0]!.message).toContain('is missing (the binary the policy.d entries run)');
    // An install whose binary does not hold does not protect against a repository disableAllHooks either.
    f.write('.github/copilot/settings.json', { disableAllHooks: true });
    expect(statuses(await f.run(), DISABLE)).toEqual(['fail']);
  });

  it('no policy.d file: nothing; the rule itself, on its own', async () => {
    const f = machine({ user: true });
    expect(of(await f.run(), OWNER)).toEqual([]);
    const facts = (over: Partial<FileFacts>): FileFacts => ({ isFile: true, isDirectory: false, isSymlink: false, uid: 0, mode: 0o100644, size: 1, ...over });
    expect(rootOwnedProblem(facts({}), 'file')).toBeNull();
    expect(rootOwnedProblem(facts({ mode: 0o100666 }), 'file')).toBe('mode 0666, writable by the group and others');
    expect(rootOwnedProblem(facts({ isFile: false, isDirectory: true }), 'file')).toBe('not a regular file');
    expect(rootOwnedProblem(facts({ isFile: false, isDirectory: false }), 'directory')).toBe('not a directory');
  });
});

describe('the data the checks read', () => {
  it('every switch file capabilities.json records resolves through both path tables to the recorded path', () => {
    const rec = hookSwitchesFor('copilot-cli')!;
    expect(rec.key).toBe('disableAllHooks');
    expect(rec.immune?.installMode).toBe('managed');
    for (const table of Object.values(PLATFORM_TABLES)) {
      for (const f of rec.files) {
        const loc = table.configFiles[f.id];
        expect(`${table.os} ${f.id}: ${loc ? 'present' : 'missing'}`).toBe(`${table.os} ${f.id}: present`);
        expect(loc!.scope).toBe(f.scope === 'user' ? 'home' : 'project');
        expect(loc!.path).toBe(f.scope === 'user' ? f.path.slice(2) : f.path);
      }
      // the repository hook files are the directory of the repo install's file
      expect(path.dirname(table.configFiles[repoSpec().file.id]!.path)).toBe(rec.hookFiles!.dir);
      expect(table.configFiles[spec('managed').file.id]!.path).toBe(POLICY_FILE);
    }
  });
});

describe('copilot-repo-hook-file: the cloud agent\'s repository file, which Copilot CLI runs too', () => {
  const REPO_FILE = 'copilot-repo-hook-file';
  const runRepo = (f: Fx) => runDoctor([copilotRepoHookFile], createDoctorContext(f.options()));
  /** The committed cloud-agent file, as the template writes it: the managed binary's fixed path. */
  const writeRepoFile = (f: Fx) => f.write('.github/hooks/governagents.json', hookFile(repoSpec(), MANAGED_BINARY));
  const installManagedBinary = (f: Fx, mode = 0o755) => f.writeSystem(MANAGED_BINARY, '#!/bin/sh\nexit 0\n', mode);

  it('is in the check list doctor runs, and reports nothing without a repository hook file of ours', async () => {
    expect(DOCTOR_CHECKS.map((c) => c.id)).toContain(REPO_FILE);
    const f = machine({ user: true });
    f.write('.github/hooks/lint.json', { version: 1, hooks: { preToolUse: [{ type: 'command', bash: './lint.sh' }] } });
    expect(await runRepo(f)).toEqual([]);
  });

  it('a missing managed binary with a Copilot CLI user install fails: Copilot CLI denies every tool call in the repository', async () => {
    const f = machine({ user: true });
    const p = writeRepoFile(f);
    const r = await runRepo(f);
    expect(statuses(r, REPO_FILE)).toEqual(['fail']);
    expect(of(r, REPO_FILE)[0]).toMatchObject({ runtime: 'copilot-cli', path: p });
    expect(of(r, REPO_FILE)[0]!.message).toContain(`runs ${MANAGED_BINARY}, which is missing on this machine`);
    expect(of(r, REPO_FILE)[0]!.message).toContain('every Copilot CLI tool call in this repository is denied');
    expect(of(r, REPO_FILE)[0]!.fix).toContain('governagents install --managed');
  });

  it('the same with a policy.d install fails; with no Copilot CLI install of ours it is a warn', async () => {
    const withPolicy = machine({ policy: true });
    writeRepoFile(withPolicy);
    expect(statuses(await runRepo(withPolicy), REPO_FILE)).toEqual(['fail']);
    withPolicy.m.cleanup();
    const bare = machine();
    writeRepoFile(bare);
    const r = await runRepo(bare);
    expect(statuses(r, REPO_FILE)).toEqual(['warn']);
    expect(of(r, REPO_FILE)[0]!.message).toContain('Copilot CLI, if it is used here, denies every tool call');
  });

  it('a binary that is not executable fails like a missing one', async () => {
    const f = machine({ user: true });
    writeRepoFile(f);
    installManagedBinary(f, 0o644);
    const r = await runRepo(f);
    expect(statuses(r, REPO_FILE)).toEqual(['fail']);
    expect(of(r, REPO_FILE)[0]!.message).toContain('which is not executable on this machine');
  });

  it('with the binary and a user or policy.d install: a warn that each Copilot CLI call is decided twice, the second as copilot-cloud-agent', async () => {
    const f = machine({ user: true, policy: true });
    const p = writeRepoFile(f);
    installManagedBinary(f);
    const r = await runRepo(f);
    expect(statuses(r, REPO_FILE)).toEqual(['warn']);
    const x = of(r, REPO_FILE)[0]!;
    expect(x.path).toBe(p);
    expect(x.message).toContain('each Copilot CLI call here is decided twice');
    expect(x.message).toContain('/hooks/copilot-cloud-agent');
    expect(x.message).toContain(path.join(f.m.home, '.copilot', 'hooks', 'governagents.json'));
    expect(x.message).toContain(POLICY_FILE);
  });

  it('with the binary and no other Copilot CLI install: ok, noting the copilot-cloud-agent label', async () => {
    const f = machine();
    writeRepoFile(f);
    installManagedBinary(f);
    const r = await runRepo(f);
    expect(statuses(r, REPO_FILE)).toEqual(['ok']);
    expect(of(r, REPO_FILE)[0]!.message).toContain('recorded as a copilot-cloud-agent call');
  });
});
