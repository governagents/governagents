import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { parseWindowsPinnedLaunch, pinWindowsLaunch } from '../src/hook/windows-pinned-launch';
import { FakeWindowsFs } from './helpers/fake-windows-fs';

const cwd = 'C:\\repo';
const env = { Path: 'C:\\repo\\empty;C:\\tools', PATHEXT: '.COM;.EXE;.BAT;.CMD' };
function setup(shell: 'bash' | 'powershell' = 'bash') {
  const fs = new FakeWindowsFs().file('C:\\tools\\terraform.exe', 'MZ');
  return { fs, shell, env, cwd, home: 'C:\\Users\\Ada' };
}

describe('Windows lease-bound native launch', () => {
  it('pins a PATH command to its absolute identity and preserves literal arguments', () => {
    expect(pinWindowsLaunch(`terraform plan 'a b' '' '*.txt'`, setup())).toEqual({
      ok: true, launch: { v: 'swp1', argv: ['C:\\tools\\terraform.exe', 'plan', 'a b', '', '*.txt'], files: ['C:\\tools\\terraform.exe'] },
    });
    const o = setup();
    o.fs.file('C:\\repo\\terraform.exe', 'MZ planted in cwd');
    expect(pinWindowsLaunch('terraform plan', o)).toMatchObject({ ok: true, launch: { argv: ['C:\\tools\\terraform.exe', 'plan'] } });
    o.fs.remove('C:\\tools\\terraform.exe');
    expect(pinWindowsLaunch('terraform plan', o)).toMatchObject({ ok: false, reason: expect.stringContaining('without current-directory search') });
  });

  it('supports explicit relative and quoted absolute programs, not drive-relative lookup', () => {
    const o = setup();
    o.fs.file('C:\\repo\\bin\\tool.exe', 'MZ');
    expect(pinWindowsLaunch(`'./bin/tool.exe' 'a"b'`, o)).toMatchObject({ ok: true, launch: { argv: ['C:\\repo\\bin\\tool.exe', 'a"b'] } });
    expect(pinWindowsLaunch(`'C:\\tools\\terraform.exe' plan`, o)).toMatchObject({ ok: true });
    expect(pinWindowsLaunch('C:terraform plan', o)).toMatchObject({ ok: false });
    expect(pinWindowsLaunch(`'C:\\tools\\terraform.exe' plan`, { ...o, env: {} })).toMatchObject({ ok: true, launch: { argv: ['C:\\tools\\terraform.exe', 'plan'] } });
    expect(pinWindowsLaunch('terraform plan', { ...o, env: {} })).toMatchObject({ ok: false, reason: expect.stringContaining('without current-directory search') });
  });

  it('pins a literal PowerShell native command without running its parser, profiles or aliases', () => {
    expect(pinWindowsLaunch(`& 'C:\\tools\\terraform.exe' plan 'it''s data' "a b" ''`, setup('powershell'))).toMatchObject({
      ok: true, launch: { argv: ['C:\\tools\\terraform.exe', 'plan', "it's data", 'a b', ''] },
    });
    expect(pinWindowsLaunch('terraform plan C:\\prod', setup('powershell'))).toMatchObject({
      ok: true, launch: { argv: ['C:\\tools\\terraform.exe', 'plan', 'C:\\prod'] },
    });
  });

  it('refuses shell forms that cannot have a literal pinned argv, rather than falling back to PATH', () => {
    for (const command of ['terraform plan; terraform apply', 'terraform plan | other', 'terraform >out', 'FOO=x terraform plan', 'terraform "$TARGET"', 'terraform $(other)', 'terraform *.tf', '(terraform plan)', 'terraform plan &', 'terraform plan\nother']) {
      expect(pinWindowsLaunch(command, setup())).toMatchObject({ ok: false, reason: expect.stringContaining('cannot be pinned') });
    }
    for (const command of ['terraform $env:TARGET', 'terraform `n', 'terraform; other', 'terraform @args', 'terraform --% $x', "'terraform' plan", 'terraform >out', 'Remove-Item C:\\prod']) {
      expect(pinWindowsLaunch(command, setup('powershell'))).toMatchObject({ ok: false, reason: expect.stringContaining('cannot be pinned') });
    }
    const o = setup();
    o.fs.file('C:\\tools\\bash.exe', 'MZ').file('C:\\tools\\pwsh.exe', 'MZ');
    expect(pinWindowsLaunch(`bash.exe -c 'terraform plan'`, o)).toMatchObject({ ok: false, reason: expect.stringContaining('command interpreter') });
  });

  it('uses the existing npm/pnpm shim table to pin the interpreter and single script target', () => {
    for (const manager of ['npm', 'pnpm']) for (const suffix of ['cmd', 'ps1', '']) {
      const name = `tsc${suffix ? `.${suffix}` : ''}`;
      const text = readFileSync(new URL(`./fixtures/windows-shims/${manager}/node_modules/.bin/${name}`, import.meta.url), 'utf8');
      const o = setup(suffix ? 'powershell' : 'bash');
      o.fs.file(`C:\\tools\\${name}`, text).file('C:\\tools\\node.exe', 'MZ').file('C:\\typescript\\bin\\tsc', '#!/usr/bin/env node\n');
      // pnpm's fixture has the same relative target as the npm fixture.
      const r = pinWindowsLaunch(`${name} --build`, o);
      expect(r).toMatchObject({ ok: true, launch: { argv: ['C:\\tools\\node.exe', 'C:\\typescript\\bin\\tsc', '--build'] } });
      if (r.ok) expect(r.launch.files).toContain(`C:\\tools\\${name}`);
    }
  });

  it('pins a shim fallback interpreter on PATH, never in cwd, and refuses unknown scripts or Bun launchers', () => {
    const o = setup('powershell');
    const text = readFileSync(new URL('./fixtures/windows-shims/npm/node_modules/.bin/tsc.cmd', import.meta.url), 'utf8');
    o.fs.file('C:\\tools\\tsc.cmd', text).file('C:\\typescript\\bin\\tsc', 'target').file('C:\\runtime\\node.exe', 'MZ').file('C:\\repo\\node.exe', 'MZ malicious');
    o.env = { ...env, Path: `${env.Path};C:\\runtime` };
    expect(pinWindowsLaunch('tsc.cmd --build', o)).toMatchObject({ ok: true, launch: { argv: ['C:\\runtime\\node.exe', 'C:\\typescript\\bin\\tsc', '--build'] } });
    o.fs.file('C:\\typescript\\bin\\tsc', 'x'.repeat(1048577));
    expect(pinWindowsLaunch('tsc.cmd --build', o)).toMatchObject({ ok: false, reason: expect.stringContaining('content-hash limit') });
    o.fs.file('C:\\tools\\custom.cmd', '@echo off\r\nterraform apply').file('C:\\tools\\tool.exe', 'MZ').file('C:\\tools\\tool.bunx', 'bunx');
    expect(pinWindowsLaunch('custom.cmd', o)).toMatchObject({ ok: false, reason: expect.stringContaining('supported single-target') });
    expect(pinWindowsLaunch('tool.exe', o)).toMatchObject({ ok: false, reason: expect.stringContaining('direct pinned') });
  });

  it('validates the stored plan and refuses legacy or malformed Windows plans', () => {
    for (const v of [undefined, null, {}, { v: 'swp1', argv: ['terraform'], files: ['C:\\tools\\terraform.exe'] }, { v: 'swp1', argv: ['C:\\tools\\terraform.exe'], files: [] }]) {
      expect(parseWindowsPinnedLaunch(v)).toBeNull();
    }
    expect(parseWindowsPinnedLaunch({ v: 'swp1', argv: ['C:\\tools\\terraform.exe', ''], files: ['C:\\tools\\terraform.exe'] })).toEqual({
      v: 'swp1', argv: ['C:\\tools\\terraform.exe', ''], files: ['C:\\tools\\terraform.exe'],
    });
  });
});
