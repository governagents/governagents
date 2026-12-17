/**
 * Package-manager shims on Windows (,
 * "Package-manager shims"). On POSIX the real path of an npm bin symlink is
 * the JS file itself; on Windows, npm, pnpm, yarn and bun install wrappers,
 * and hashing a wrapper binds only its text. For a recognised shim the digest
 * binds the file the shim launches as the program as well as the shim; a
 * recognised shim whose target cannot be read is unresolved (2.1 treats it as
 * production). A file that is not a recognised shim is an ordinary script or
 * program, hashed as such.
 *
 * The formats, from the generators' own sources (read 2026-10-20):
 *
 *   - **npm** (`cmd-shim` 8.0.0, as npm 11.16.0 bundles it): `<bin>.cmd` starts
 *     `@ECHO off`, `GOTO start`, `:find_dp0`, `SET dp0=%~dp0`, …, and runs
 *     `"%_prog%" <args> "%dp0%\<target>" %*` (or `<prog> "%dp0%\<target>" %*`
 *     for a target with no shebang); `<bin>.ps1` starts `#!/usr/bin/env pwsh`
 *     and `$basedir=Split-Path $MyInvocation.MyCommand.Definition -Parent`, and
 *     runs `& "$basedir/node$exe" "$basedir/<target>" $args`; `<bin>` (for Git
 *     Bash) starts `#!/bin/sh` and `basedir=$(dirname "$(echo "$0" | sed -e
 *     's,\\,/,g')")`, and runs `exec "$basedir/node" "$basedir/<target>" "$@"`.
 *     npm's own reader (`read-cmd-shim` 6.0.0) finds the target with the same
 *     three patterns this file starts from.
 *   - **pnpm** and **yarn 1** (`@zkochan/cmd-shim`, as pnpm 9.12.0 bundles
 *     it): `<bin>.cmd` starts `@SETLOCAL` and runs `"%~dp0\<prog>.exe" <args>
 *     "%~dp0\<target>" %*` (an absolute target is written as it is); the
 *     `.ps1` and sh forms match npm's. That yarn 1 writes this format is to
 *     be confirmed on the Windows job (live).
 *   - **bun** (`src/install/windows-shim/BinLinkingShim.rs`, oven-sh/bun at
 *     c1df64b): `<bin>.exe` is a copy of Bun's shim launcher and
 *     `<bin>.bunx` beside it holds `[WSTR bin_path][u16 '"'][u16 0]
 *     (shebang)[u16 flags]`, the path UTF-16LE and relative to the parent of
 *     the shim's directory unless the flags' `is_absolute_target` bit is set;
 *     the version tag in the flags' top 12 bits is V5 (2739). Another tag is
 *     not read (unparseable).
 *
 * Paths are in the Git Bash form (`./windows-resolve.ts`). Pure and total.
 */
import * as nodePath from 'node:path';
import { toGitBashPath } from './windows-resolve';

const P = nodePath.posix;

export type ShimFormat = 'npm-cmd' | 'zkochan-cmd' | 'cmd-shim-ps1' | 'cmd-shim-sh' | 'bun';

export type ShimParse =
  | { kind: 'not-a-shim' }
  /** `targets`: what the shim launches, absolute (Git Bash form); `interpreter`: the program it launches them with (`node`), when it names one. */
  | { kind: 'shim'; format: ShimFormat; targets: string[]; interpreter: string | null; localInterpreter: string | null }
  | { kind: 'unparseable'; format: ShimFormat; reason: string };

/** The largest shim read. */
export const MAX_SHIM_BYTES = 65_536;
/** Bun's `.bunx` version tag (`VersionFlag::V5`). */
export const BUNX_VERSION_V5 = 2739;
const MAX_TARGETS = 4;

/** Which reader a program file needs, by its name (`.cmd`/`.bat`, `.ps1`, an extensionless sh shim, a Bun `.exe`). */
export function shimReaderFor(file: string): 'cmd' | 'ps1' | 'sh' | 'bun-exe' | null {
  const base = P.basename(file).toLowerCase();
  if (/\.(?:cmd|bat)$/.test(base)) return 'cmd';
  if (base.endsWith('.ps1')) return 'ps1';
  if (base.endsWith('.exe')) return 'bun-exe';
  if (!base.includes('.')) return 'sh';
  return null;
}

/** The `.bunx` file beside a Bun shim launcher (`<bin>.exe` gives `<bin>.bunx`). */
export function bunxPathFor(exe: string): string {
  return exe.replace(/\.exe$/i, '.bunx');
}

const lines = (text: string): string[] => text.replace(/^﻿/, '').split(/\r?\n/);

/** A path a shim writes relative to its own directory (`%dp0%\..\x`, `$basedir/../x`), or absolute, in the Git Bash form. */
function shimPath(raw: string, dir: string, prefix: RegExp): string | null {
  const m = prefix.exec(raw);
  if (m) {
    const rest = raw.slice(m[0].length).replace(/\\/g, '/');
    if (/[%$`"]/.test(rest)) return null;
    return toGitBashPath(P.join(dir, rest)) ?? null;
  }
  return /[%$`]/.test(raw) ? null : toGitBashPath(raw);
}

const NPM_HEAD = ['@ECHO off', 'GOTO start', ':find_dp0', 'SET dp0=%~dp0', 'EXIT /b', ':start', 'SETLOCAL', 'CALL :find_dp0'];
const DP0 = /^%(?:~dp0|dp0%)[\\/]+/i;

/** A `.cmd` shim npm's `cmd-shim` or `@zkochan/cmd-shim` wrote. */
export function parseCmdShim(text: string, dir: string): ShimParse {
  const ls = lines(text);
  const npm = NPM_HEAD.every((h, i) => (ls[i] ?? '').trim() === h);
  const zkochan = !npm && (ls[0] ?? '').trim().toUpperCase() === '@SETLOCAL' && ls.some((l) => /"%~dp0\\[^"]*"/i.test(l) && /%\*\s*$/.test(l));
  if (!npm && !zkochan) return { kind: 'not-a-shim' };
  const format: ShimFormat = npm ? 'npm-cmd' : 'zkochan-cmd';
  // The interpreter next to the shim (`IF EXIST "%dp0%\node.exe"`), and its name.
  const local = new Set<string>();
  let interpreter: string | null = null;
  for (const l of ls) {
    const ex = /^\s*@?IF\s+EXIST\s+"([^"]+)"/i.exec(l);
    if (ex) {
      const p = shimPath(ex[1]!, dir, DP0);
      if (p) local.add(p);
      interpreter ??= P.basename(ex[1]!.replace(/\\/g, '/')).replace(/\.exe$/i, '');
    }
    const prog = /^\s*SET\s+"_prog=([^"]+)"/i.exec(l);
    if (prog && !DP0.test(prog[1]!)) interpreter ??= prog[1]!;
  }
  const targets = new Set<string>();
  for (const l of ls) {
    if (!/%\*\s*$/.test(l)) continue;
    const quoted = [...l.matchAll(/"([^"]*)"/g)].map((m) => m[1]!).filter((q) => q !== '%_prog%');
    const paths = quoted.map((q) => shimPath(q, dir, DP0)).filter((p): p is string => Boolean(p) && !local.has(p!));
    // The target is the last path before `%*`; an absolute interpreter (`nodeExecPath`) may come before it.
    if (paths.length) targets.add(paths[paths.length - 1]!);
    if (paths.length > 1 && !interpreter) interpreter = P.basename(paths[0]!).replace(/\.exe$/i, '');
  }
  return finish(format, targets, interpreter, [...local][0] ?? null);
}

const PS1_HEAD = ['#!/usr/bin/env pwsh', '$basedir=Split-Path $MyInvocation.MyCommand.Definition -Parent'];
const BASEDIR = /^\$basedir[\\/]+/;

/** A `.ps1` shim either `cmd-shim` wrote. */
export function parsePs1Shim(text: string, dir: string): ShimParse {
  const ls = lines(text);
  if (!PS1_HEAD.every((h, i) => (ls[i] ?? '').trim() === h)) return { kind: 'not-a-shim' };
  const local = new Set<string>();
  let interpreter: string | null = null;
  const targets = new Set<string>();
  for (const l of ls) {
    const tp = /^\s*if\s+\(Test-Path\s+"([^"]+)"\)/i.exec(l);
    if (tp) {
      const p = shimPath(tp[1]!.replace(/\$exe$/, '.exe'), dir, BASEDIR);
      if (p) local.add(p);
      interpreter ??= P.basename(tp[1]!).replace(/\$exe$/, '');
    }
    if (!/&\s/.test(l) || !/\$args\s*$/.test(l)) continue;
    const quoted = [...l.matchAll(/"([^"]*)"/g)].map((m) => m[1]!);
    const notInterpreter = quoted.filter((q) => !/\$exe$/.test(q));
    for (const q of quoted) if (/\$exe$/.test(q) && !BASEDIR.test(q)) interpreter ??= q.replace(/\$exe$/, '');
    const paths = notInterpreter.map((q) => shimPath(q, dir, BASEDIR)).filter((p): p is string => Boolean(p));
    if (paths.length) targets.add(paths[paths.length - 1]!);
  }
  return finish('cmd-shim-ps1', targets, interpreter, [...local][0] ?? null);
}

const SH_HEAD = ['#!/bin/sh', `basedir=$(dirname "$(echo "$0" | sed -e 's,\\\\,/,g')")`];

/** The extensionless sh shim either `cmd-shim` wrote (what Git Bash runs). */
export function parseShShim(text: string, dir: string): ShimParse {
  const ls = lines(text);
  if (!SH_HEAD.every((h, i) => (ls[i] ?? '').trim() === h)) return { kind: 'not-a-shim' };
  const local = new Set<string>();
  let interpreter: string | null = null;
  const targets = new Set<string>();
  for (const l of ls) {
    const x = /^\s*if\s+\[\s+-x\s+"([^"]+)"\s+\]/.exec(l);
    if (x) {
      const p = shimPath(x[1]!, dir, BASEDIR);
      if (p) local.add(p);
      interpreter ??= P.basename(x[1]!);
    }
    if (!/"\$@"\s*$/.test(l)) continue;
    const bare = /^\s*exec\s+([A-Za-z0-9_.-]+)\s/.exec(l);
    if (bare) interpreter ??= bare[1]!;
    const paths = [...l.matchAll(/"([^"]*)"/g)].map((m) => m[1]!).filter((q) => q !== '$@').map((q) => shimPath(q, dir, BASEDIR)).filter((p): p is string => Boolean(p) && !local.has(p!));
    if (paths.length) targets.add(paths[paths.length - 1]!);
  }
  return finish('cmd-shim-sh', targets, interpreter, [...local][0] ?? null);
}

function finish(format: ShimFormat, targets: Set<string>, interpreter: string | null, localInterpreter: string | null): ShimParse {
  if (!targets.size) return { kind: 'unparseable', format, reason: 'no target path could be read from it' };
  if (targets.size > MAX_TARGETS) return { kind: 'unparseable', format, reason: `it names more than ${MAX_TARGETS} targets` };
  return { kind: 'shim', format, targets: [...targets], interpreter: interpreter && /^[A-Za-z0-9_.+-]{1,64}$/.test(interpreter) ? interpreter : null, localInterpreter };
}

/**
 * Bun's `.bunx` beside a shim launcher in `binDir` (`node_modules\.bin`): the target it runs, relative to the parent of
 * `binDir` unless the absolute flag is set, and the launcher of its shebang (`bun run`, `node`).
 */
export function parseBunx(bytes: Uint8Array, binDir: string): ShimParse {
  const fail = (reason: string): ShimParse => ({ kind: 'unparseable', format: 'bun', reason });
  if (bytes.length < 6 || bytes.length % 2 !== 0 || bytes.length > MAX_SHIM_BYTES) return fail('it is not a .bunx file of a size Bun writes');
  const u16 = (i: number) => bytes[i]! | (bytes[i + 1]! << 8);
  const u32 = (i: number) => (bytes[i]! | (bytes[i + 1]! << 8) | (bytes[i + 2]! << 16) | (bytes[i + 3]! << 24)) >>> 0;
  const flags = u16(bytes.length - 2);
  if (flags >> 4 !== BUNX_VERSION_V5) return fail(`its version tag ${flags >> 4} is not one this build reads`);
  const hasShebang = (flags & 0b100) !== 0;
  const absolute = (flags & 0b1000) !== 0;
  let pathBytes: number;
  let interpreter: string | null = null;
  if (hasShebang) {
    if (bytes.length < 2 + 8 + 4) return fail('its shebang section is cut short');
    pathBytes = u32(bytes.length - 10);
    const argBytes = u32(bytes.length - 6);
    const argStart = pathBytes + 4;
    if (pathBytes % 2 || argBytes % 2 || argStart + argBytes !== bytes.length - 10) return fail('its lengths do not add up');
    const launcher = Buffer.from(bytes.subarray(argStart, argStart + argBytes)).toString('utf16le').trim();
    interpreter = launcher.split(/\s+/)[0] ?? null;
  } else {
    pathBytes = -1;
    for (let i = 0; i + 3 < bytes.length; i += 2) if (u16(i) === 0x22 && u16(i + 2) === 0) { pathBytes = i; break; }
    if (pathBytes < 0 || pathBytes + 6 !== bytes.length) return fail('its target path is not terminated as Bun writes it');
  }
  if (pathBytes <= 0 || u16(pathBytes) !== 0x22 || u16(pathBytes + 2) !== 0) return fail('its target path is not terminated as Bun writes it');
  const raw = Buffer.from(bytes.subarray(0, pathBytes)).toString('utf16le');
  if (!raw || /[\0"%$`]/.test(raw)) return fail('its target path holds characters Bun does not write');
  const target = absolute ? toGitBashPath(raw) : raw.startsWith('/') || raw.startsWith('\\') ? null : toGitBashPath(P.join(P.dirname(binDir), raw.replace(/\\/g, '/')));
  if (!target) return fail('its target path cannot be read');
  return { kind: 'shim', format: 'bun', targets: [target], interpreter: interpreter && /^[A-Za-z0-9_.+-]{1,64}$/.test(interpreter) ? interpreter : null, localInterpreter: null };
}
