/**
 * A compiled program must know that it is compiled: `init` names it in the hook entries (`installedBinary`) and the hook
 * starts itself again (`compiledSelf`). On Windows Bun gives module paths as `B:\~BUN\root\…`, with backslashes, and
 * npm 0.5.1 looked for forward slashes only, so `npx governagents init` stopped on every Windows PC.
 *
 * The probe is really compiled and started here, on whatever computer runs the test; the `windows` CI job runs it too.
 */
import { afterAll, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { isCompiledModulePath } from '../src/platform/compiled';

const dir = mkdtempSync(path.join(os.tmpdir(), 'governagents-compiled-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

it('module paths of a compiled program are told from source files', () => {
  for (const p of ['/$bunfs/root/governagents', 'B:\\~BUN\\root\\governagents.exe', 'B:/~BUN/root/governagents.exe']) expect(isCompiledModulePath(p), p).toBe(true);
  for (const p of ['/home/ada/platform/packages/cli/src/hook/main.ts', 'C:\\Users\\ada\\platform\\main.ts', 'B:\\work\\main.ts']) expect(isCompiledModulePath(p), p).toBe(false);
});

it('a compiled program finds its own path, for init and for the hook', () => {
  const exe = path.join(dir, process.platform === 'win32' ? 'probe.exe' : 'probe');
  const built = spawnSync(process.execPath, ['build', '--compile', '--bytecode', '--format', 'esm', path.join(import.meta.dir, 'helpers', 'compiled-self-probe.ts'), '--outfile', exe], { encoding: 'utf8' });
  expect(built.status, built.stderr).toBe(0);
  const ran = spawnSync(exe, [], { encoding: 'utf8' });
  expect(ran.status, ran.stderr).toBe(0);
  const out = JSON.parse(ran.stdout) as { modulePath: string; installed: string | null; self: string[] | null };
  // `.native`: Windows may name the temporary folder by its short name (`RUNNER~1`) here and its long one there.
  const real = realpathSync.native(exe);
  expect(out.installed === null ? null : realpathSync.native(out.installed), out.modulePath).toBe(real);
  expect(out.self?.map((p) => realpathSync.native(p)) ?? null, out.modulePath).toEqual([real]);
}, 120_000);
