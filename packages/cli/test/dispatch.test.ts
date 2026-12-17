/**
 * The dispatcher's command table: an unknown
 * command exits 1 with the usage, a reserved command says which step lands it, `argv0`
 * `swayantra-hook` is `governagents hook` (from source and as a hard link to the compiled binary, with
 * 1.4's rules: no environment variable changes it), `--version` prints the version and the build
 * target, and every command module loads lazily: `bin/governagents.ts` statically imports only the hook
 * entry, and every module under `src/commands/` is registered in the table through `import()`.
 */
import { describe, expect, it } from 'bun:test';
import { linkSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { ALIASES, COMMANDS, resolveInvocation, runCommand, usageText, type Command } from '../bin/governagents';
// @ts-expect-error: a plain .mjs script with no type declarations
import { collectImports, lintHookImports } from '../../../scripts/lint-hook-imports.mjs';
import { NOT_CONFIGURED_REASON } from '../src/hook/config';
import { buildInfo, versionLine } from '../src/version';
import { BIN, HOSTILE_ENV, PKG, PRE_TOOL_USE, UNCONFIGURED, compiledTestBinary, expectDeny, sourceHook, spawnHook, type Spawned } from './helpers/hook';

type Import = { spec: string | null; kind: 'static' | 'type' | 'dynamic' | 'require'; line: number };
const imports = (file: string): Import[] => (collectImports as (f: string, t: string) => Import[])(file, readFileSync(file, 'utf8'));
const pkgVersion = (JSON.parse(readFileSync(path.join(PKG, 'package.json'), 'utf8')) as { version: string }).version;
const os = process.platform === 'win32' ? 'windows' : process.platform;

/** Run `runCommand` in process and capture what it prints. */
async function run(name: string | undefined, args: string[] = []): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await runCommand(name, args, { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; } });
  return { code, out, err };
}

/** Spawn `cmd` with `argv0` set (Bun.spawn's own option), the event on stdin, a minimal environment plus `env`. */
async function spawnAs(argv0: string, cmd: string[], stdin: string, env: Record<string, string> = {}): Promise<Spawned> {
  const started = performance.now();
  const proc = Bun.spawn(cmd, { argv0, stdin: new Blob([stdin]), stdout: 'pipe', stderr: 'pipe', cwd: PKG, env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', ...env } });
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { code, stdout, stderr, ms: performance.now() - started };
}

describe('the command table', () => {
  it('an unknown command exits 1 with the usage on stderr', async () => {
    for (const name of ['frobnicate', 'constructor', '__proto__', 'toString', '--json', 'Hook']) {
      const r = await run(name);
      expect(r.code).toBe(1);
      expect(r.out).toBe('');
      expect(r.err).toStartWith(`governagents: unknown command ${JSON.stringify(name)}\n\n`);
      expect(r.err).toContain('hook <runtime> --timeout <s>');
    }
    const spawned = await spawnHook(['bun', BIN, 'frobnicate', '--x'], '');
    expect(spawned.code).toBe(1);
    expect(spawned.stdout).toBe('');
    expect(spawned.stderr).toContain('governagents: unknown command "frobnicate"');
    expect(spawned.stderr).toContain(usageText());
  });

  it('no command, --help, -h and help print the usage on stdout and exit 0', async () => {
    for (const name of [undefined, '--help', '-h', 'help']) expect(await run(name)).toEqual({ code: 0, out: `${usageText()}\n`, err: '' });
    const spawned = await spawnHook(['bun', BIN], '');
    expect(spawned.code).toBe(0);
    expect(spawned.stdout).toBe(`${usageText()}\n`);
  });

  it('lists the commands in this build, and no reserved one', () => {
    const text = usageText();
    for (const [name, c] of Object.entries(COMMANDS)) {
      if (c.run) { expect(c.usage.length).toBeGreaterThan(0); for (const l of c.usage) expect(text).toContain(l); }
      else { expect(c.usage).toEqual([]); expect(text).not.toMatch(new RegExp(`^  ${name} `, 'm')); }
    }
    expect(text).toContain('--version');
  });

  it('reserves the commands (and the later phases\') with the step that lands each', async () => {
    // Each is reserved until its step gives it a `run`;
    // none is ever dropped, and nothing else is reserved.
    const planned: Record<string, string> = {
      init: '5.5b', invite: '5.5b', doctor: '5.6a', uninstall: '5.6b', update: '5.6b', install: '5.7.2', scan: '5.9a',
      mcp: '3.1c (phase-3-codex-and-copilot.md)', 'oidc-exchange': '3.5a (phase-3-codex-and-copilot.md)',
      daemon: '7.2.2 (phase-7-credentials-and-proxies.md)', http: '7.3.4 (phase-7-credentials-and-proxies.md)', replay: '8.3a2 (phase-8-incident-replays.md)',
    };
    for (const [name, lands] of Object.entries(planned)) {
      expect(Object.prototype.hasOwnProperty.call(COMMANDS, name)).toBe(true);
      if (!COMMANDS[name]!.run) expect(COMMANDS[name]!.lands).toBe(lands);
    }
    const reserved = Object.entries(COMMANDS).filter(([, c]) => !c.run).map(([n, c]) => [n, c.lands] as const);
    for (const [name, lands] of reserved) expect(planned[name]).toBe(lands!);
    // Integration-2: with the `install` (5.7.2) and the VS Code track's `daemon` (7.2.2) and `http` (7.3.4)
    // merged, every planned command has landed and nothing is reserved.
    expect(reserved).toEqual([]);
    // The reserved branch itself, through a temporary entry (in process; the table is the dispatcher's own).
    const table = COMMANDS as Record<string, Command>;
    table['reserved-probe'] = { usage: [], lands: '9.9z (a test entry)' };
    try {
      expect(await run('reserved-probe', ['--help'])).toEqual({ code: 1, out: '', err: 'governagents reserved-probe: not in this build yet (step 9.9z (a test entry))\n' });
      expect(usageText()).not.toContain('reserved-probe');
    } finally {
      delete table['reserved-probe'];
    }
  });

  it('a command that does not know its words prints the usage and exits 1; --help on a table command prints it and exits 0', async () => {
    for (const [name, args] of [['policy', ['nope']], ['policy', []], ['evidence', ['verify']], ['evidence', ['other', 'x.json']], ['decisions', ['head']], ['docs', ['other']]] as const) {
      const r = await run(name, [...args]);
      expect(r.code).toBe(1);
      expect(r.err).toBe(`${usageText()}\n`);
    }
    for (const name of ['policy', 'evidence', 'decisions', 'logout']) expect(await run(name, ['check', '--help'])).toEqual({ code: 0, out: `${usageText()}\n`, err: '' });
    // docs agents reads its own --help
    const docs = await spawnHook(['bun', BIN, 'docs', 'agents', '--help'], '');
    expect(docs.code).toBe(0);
    expect(docs.stdout).not.toContain('governagents — the Govern Agents CLI');
    expect(docs.stdout).toContain('docs agents');
  });

  it('the table commands still run through it (policy packs, exec refusing without a lease)', async () => {
    const packs = await spawnHook(['bun', BIN, 'policy', 'packs'], '');
    expect(packs.code).toBe(0);
    expect(packs.stdout).toContain('coding-agent-critical');
    const exec = await spawnHook(['bun', BIN, 'exec'], '');
    expect(exec.code).toBe(126);
    expect(exec.stderr).toStartWith('governagents exec: refused: ');
    expect(exec.stdout).toBe('');
  });
});

describe('argv0 swayantra-hook is governagents hook', () => {
  it('resolves the alias from the file name only, exactly', () => {
    expect(ALIASES).toEqual({
      'governagents-hook': 'hook', governagentsd: 'daemon', 'docker-credential-governagents': 'docker-credential',
      'swayantra-hook': 'hook', swayantrad: 'daemon', 'docker-credential-swayantra': 'docker-credential',
    });
    expect(resolveInvocation('/usr/local/bin/governagentsd', [])).toEqual({ name: 'daemon', args: [] });
    expect(resolveInvocation('/usr/local/bin/swayantrad', [])).toEqual({ name: 'daemon', args: [] });
    expect(resolveInvocation('/usr/local/bin/docker-credential-governagents', ['get'])).toEqual({ name: 'docker-credential', args: ['get'] });
    expect(resolveInvocation('/usr/local/bin/docker-credential-swayantra', ['get'])).toEqual({ name: 'docker-credential', args: ['get'] });
    const args = ['claude-code', '--timeout', '5'];
    for (const argv0 of ['governagents-hook', '/usr/local/bin/governagents-hook', '/Users/me/.governagents/bin/governagents-hook', 'swayantra-hook', '/usr/local/bin/swayantra-hook', './swayantra-hook', '/Users/me/.governagents/bin/swayantra-hook', 'C:\\tools\\swayantra-hook']) {
      expect(resolveInvocation(argv0, args)).toEqual({ name: 'hook', args });
    }
    for (const argv0 of ['governagents', '/usr/local/bin/governagents', 'swayantra', '/usr/local/bin/swayantra', 'bun', '/usr/local/bin/swayantra-hook.exe', '/usr/local/bin/governagents-hook.exe', 'my-swayantra-hook', 'swayantra-hook2', 'SWAYANTRA-HOOK', 'GOVERNAGENTS-HOOK', 'swayantra-hook/']) {
      expect(resolveInvocation(argv0, args)).toEqual({ name: 'claude-code', args: ['--timeout', '5'] });
    }
    expect(resolveInvocation('governagents', [])).toEqual({ name: undefined, args: [] });
    expect(resolveInvocation('swayantra', [])).toEqual({ name: undefined, args: [] });
    expect(resolveInvocation('governagents-hook', [])).toEqual({ name: 'hook', args: [] });
    expect(resolveInvocation('swayantra-hook', [])).toEqual({ name: 'hook', args: [] });
  });

  it('from source: swayantra-hook <runtime> --timeout <s> answers as the hook, and the old SWAYANTRA_* environment changes nothing', async () => {
    const [bun, ...rest] = sourceHook();
    const r = await spawnAs('/usr/local/bin/swayantra-hook', [bun!, ...rest, 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE));
    expectDeny(r, 'claude-code', NOT_CONFIGURED_REASON);
    const hostile = await spawnAs('swayantra-hook', [bun!, ...rest, 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE), HOSTILE_ENV);
    expectDeny(hostile, 'claude-code', NOT_CONFIGURED_REASON);
    
    const bare = await spawnAs('swayantra-hook', [bun!, ...rest], JSON.stringify(PRE_TOOL_USE), HOSTILE_ENV);
    expectDeny(bare, null, /^governagents hook: missing <runtime>/);
  });

  it('compiled: a hard link named swayantra-hook answers exactly as `governagents hook`', async () => {
    const { file } = await compiledTestBinary(UNCONFIGURED);
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-alias-'));
    const alias = path.join(dir, 'swayantra-hook');
    linkSync(file, alias);
    const viaHook = await spawnHook([file, 'hook', 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE));
    const viaAlias = await spawnHook([alias, 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE), { env: HOSTILE_ENV });
    expectDeny(viaHook, 'claude-code', NOT_CONFIGURED_REASON);
    expectDeny(viaAlias, 'claude-code', NOT_CONFIGURED_REASON);
    expect({ stdout: viaAlias.stdout, stderr: viaAlias.stderr, code: viaAlias.code }).toEqual({ stdout: viaHook.stdout, stderr: viaHook.stderr, code: viaHook.code });
    // through PATH (argv0 is then the bare name), and the documented `/usr/bin/env -i` form
    expectDeny(await spawnHook(['/bin/sh', '-c', 'swayantra-hook cursor --timeout 5'], JSON.stringify({ hook_event_name: 'beforeShellExecution', conversation_id: 'c', generation_id: 'g', model: 'm', cursor_version: '1.7.0', workspace_roots: ['/w'], user_email: null, transcript_path: null, command: 'rm -rf ~', cwd: '/w' }), { env: { PATH: `${dir}:/usr/bin:/bin` } }), 'cursor', NOT_CONFIGURED_REASON);
    expectDeny(await spawnHook(['/usr/bin/env', '-i', alias, 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE)), 'claude-code', NOT_CONFIGURED_REASON);
    // the binary under its own name is not the hook
    const own = await spawnHook([file, 'claude-code', '--timeout', '5'], '');
    expect(own.code).toBe(1);
    expect(own.stderr).toContain('unknown command "claude-code"');
  }, 120_000);
});

describe('--version', () => {
  it('from source: the package version, "source" and this machine\'s platform', async () => {
    expect(buildInfo()).toEqual({ version: pkgVersion, target: `${os}-${process.arch}`, compiled: false });
    expect(versionLine()).toBe(`governagents ${pkgVersion} (source, ${os}-${process.arch})`);
    expect(versionLine({ version: '0.2.0', target: 'linux-arm64', compiled: true })).toBe('governagents 0.2.0 (linux-arm64)');
    expect(await run('--version')).toEqual({ code: 0, out: `governagents ${pkgVersion} (source, ${os}-${process.arch})\n`, err: '' });
  });

  it('compiled: the target baked at build time (scripts/build-bin.ts)', async () => {
    const { file, target } = await compiledTestBinary(UNCONFIGURED);
    const r = await spawnHook([file, '--version'], '');
    expect(r).toMatchObject({ code: 0, stdout: `governagents ${pkgVersion} (${target.replace(/^bun-/, '')})\n`, stderr: '' });
  }, 120_000);
});

describe('every command module loads lazily', () => {
  const dispatcher = path.join(PKG, 'bin', 'governagents.ts');
  const all = imports(dispatcher);

  it('bin/governagents.ts statically imports only the hook entry', () => {
    expect(all.filter((i) => i.kind !== 'dynamic').map((i) => i.spec)).toEqual(['../src/hook/main']);
    expect(all.every((i) => i.spec !== null)).toBe(true);
    expect((lintHookImports as () => { problems: string[] })().problems).toEqual([]);
  });

  it('every module under src/commands/ is registered in the table through import()', () => {
    const dynamic = new Set(all.filter((i) => i.kind === 'dynamic').map((i) => i.spec));
    const modules = readdirSync(path.join(PKG, 'src', 'commands')).filter((f) => f.endsWith('.ts')).map((f) => `../src/commands/${f.replace(/\.ts$/, '')}`);
    expect(modules.length).toBeGreaterThanOrEqual(4);
    for (const m of modules) expect(dynamic.has(m)).toBe(true);
    // and the modules earlier steps gave their own paths, plus --version
    for (const m of ['../src/exec/main', '../src/docs/agents', '../src/version']) expect(dynamic.has(m)).toBe(true);
    // no module reaches the library (and so Cedar) except through a command's own import()
    expect(dynamic.has('../src/index')).toBe(false);
  });

  it('the hook path evaluates no command module: importing the dispatcher loads none of them', async () => {
    // A fresh process imports bin/governagents.ts as a module (import.meta.main is false there, so nothing runs) and
    // lists what Bun loaded: the hook graph, never src/commands/*, src/index or Cedar.
    const probe = `const before = new Set(Object.keys(require.cache)); await import(${JSON.stringify(dispatcher)}); const loaded = Object.keys(require.cache).filter((k) => !before.has(k)); console.log(JSON.stringify(loaded));`;
    const r = await spawnHook(['bun', '-e', probe], '');
    expect(r.code).toBe(0);
    const loaded = JSON.parse(r.stdout) as string[];
    expect(loaded.some((f) => f.endsWith(path.join('src', 'hook', 'main.ts')))).toBe(true);
    for (const f of loaded) {
      expect(f).not.toContain(`${path.join('packages', 'cli', 'src', 'commands')}${path.sep}`);
      expect(f).not.toEndWith(path.join('packages', 'cli', 'src', 'index.ts'));
      expect(f).not.toEndWith(path.join('packages', 'cli', 'src', 'version.ts'));
      expect(f).not.toMatch(/cedar[-_]wasm|cedar\.ts$/);
    }
    // The control: importing a command module itself does load it and the library, so the check above is not vacuous.
    const control = await spawnHook(['bun', '-e', probe.replace(JSON.stringify(dispatcher), JSON.stringify(path.join(PKG, 'src', 'commands', 'decisions.ts')))], '');
    const controlLoaded = JSON.parse(control.stdout) as string[];
    expect(controlLoaded.some((f) => f.endsWith(path.join('packages', 'cli', 'src', 'commands', 'decisions.ts')))).toBe(true);
    expect(controlLoaded.some((f) => f.endsWith(path.join('packages', 'cli', 'src', 'index.ts')))).toBe(true);
  });

  it('the compiled hook\'s start-up: the built-in modules its bundle evaluates before the first line are pinned', async () => {
    // scripts/build-bin.ts bundles bin/governagents.ts into one file, where a static import of a built-in anywhere in it
    // (any command's, not only the hook's) is hoisted and evaluated by every hook process before the hook runs. The hook
    // graph needs the first list (bun:ffi for the Windows platform modules it loads with import() or require(), net for
    // the daemon client); the other commands add the second. A new built-in for any command other than the hook is
    // loaded with require() at its call, as src/hook/transport.ts loads node:tls, rather than added here;
    // scripts/bench-hook-startup.mjs is the measurement to run if one has to be.
    const builtins = async (entry: string): Promise<string[]> => {
      const r = await Bun.build({ entrypoints: [entry], target: 'bun', format: 'esm' });
      expect(r.success).toBe(true);
      const code = await r.outputs.find((o) => o.kind === 'entry-point')!.text();
      const scanned = new Bun.Transpiler({ loader: 'js' }).scanImports(code.replace(/^#!.*\n/, ''));
      return [...new Set(scanned.filter((i) => i.kind === 'import-statement' && !i.path.startsWith('.')).map((i) => i.path))].sort();
    };
    const HOOK = ['bun:ffi', 'child_process', 'crypto', 'fs', 'http', 'net', 'path'];
    expect(await builtins(path.join(PKG, 'src', 'hook', 'main.ts'))).toEqual(HOOK);
    expect(await builtins(dispatcher)).toEqual([...HOOK, 'os', 'readline', 'tls', 'url'].sort());
  }, 60_000);
});
