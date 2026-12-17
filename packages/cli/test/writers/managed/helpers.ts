/**
 * Test helpers for the managed writers: a throwaway machine root under which every machine-wide
 * path lives (`ManagedWriterEnv.root`), the managed binary as a stub, and file facts that read this test's own uid as
 * root's, so the root-ownership rules run without root.
 */
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { MANAGED_BINARY } from '@governagents/connectors';
import { realDoctorFs, type DoctorFs } from '../../../src/doctor/context';
import type { FileFacts } from '../../../src/hook/config';
import { PLATFORM_TABLES, type PlatformOs } from '../../../src/platform/index';
import type { ExecFn } from '../../../src/writers/types';
import type { ManagedWriterEnv } from '../../../src/writers/managed/index';

export const UID = process.getuid!();
export const GID = process.getgid!();

/** File facts with this test's uid read as root's (0). */
export function rootFs(base: DoctorFs = realDoctorFs): DoctorFs {
  const map = (f: FileFacts): FileFacts => ({ ...f, uid: f.uid === UID ? 0 : f.uid });
  return { ...base, lstat: (p) => map(base.lstat(p)), stat: (p) => map(base.stat(p)) };
}

/** An exec that runs nothing (`plutil` and `--version` fail). */
export const noExec: ExecFn = () => ({ status: 127, stdout: '', stderr: 'not found' });

export interface ManagedMachine {
  root: string;
  sys(p: string): string;
  read(p: string): string;
  /** Writes a machine-wide file (its directories 0755), mode 0644 unless given. */
  write(p: string, text: string, mode?: number): void;
  exists(p: string): boolean;
  mode(p: string): number;
  env(over?: Partial<ManagedWriterEnv> & { os?: PlatformOs }): ManagedWriterEnv;
  cleanup(): void;
}

export function managedMachine(): ManagedMachine {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-managed-')));
  chmodSync(root, 0o755);
  const sys = (p: string) => path.join(root, p);
  const mkdirs = (dir: string) => {
    const parts = path.relative(root, dir).split(path.sep).filter(Boolean);
    let at = root;
    for (const p of parts) {
      at = path.join(at, p);
      if (!existsSync(at)) { mkdirSync(at); chmodSync(at, 0o755); }
    }
  };
  const write = (p: string, text: string, mode = 0o644) => {
    mkdirs(path.dirname(sys(p)));
    writeFileSync(sys(p), text);
    chmodSync(sys(p), mode);
  };
  write(MANAGED_BINARY, '#!/bin/sh\nexit 0\n', 0o755);
  return {
    root,
    sys,
    read: (p) => readFileSync(sys(p), 'utf8'),
    write,
    exists: (p) => existsSync(sys(p)),
    mode: (p) => statSync(sys(p)).mode & 0o7777,
    env(over = {}) {
      const { os, ...rest } = over;
      return { root, platform: PLATFORM_TABLES[os ?? 'linux'], binary: MANAGED_BINARY, fs: rootFs(), exec: noExec, accounts: [{ name: 'dev', home: '/home/dev' }], now: () => new Date('2026-10-19T10:00:00.000Z'), ...rest };
    },
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}
