import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { atomicWriteFile, defaultExec, installedBinary, refuseRootIntoUserHome, unifiedDiff, withFileLock, WriterError } from './common';
import type { RuntimeWriter, WriterEnv, WriterPlan } from './types';
import { stateFile } from '../platform/state-dir';

const hash = (text: string) => createHash('sha256').update(text).digest('hex');
const xml = (s: string) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&apos;');
const systemd = (s: string) => `"${s.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('%', '%%').replaceAll('$', '$$')}"`;

function read(file: string): string | null {
  try {
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new WriterError('unsupported', `${file}: not a regular file`);
    return readFileSync(file, 'utf8');
  } catch (e) {
    if (e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT') return null;
    throw e;
  }
}

export function daemonWriter(env: WriterEnv): RuntimeWriter<'governagentsd'> {
  const os = env.platform.os;
  const file = os === 'darwin' ? join(env.paths.home, 'Library/LaunchAgents/dev.governagents.governagentsd.plist') : join(env.paths.home, '.config/systemd/user/governagentsd.service');
  const state = stateFile(env.paths.home), locks = join(state, 'locks'), manifest = join(state, 'daemon-service.json');
  const exec = env.exec ?? defaultExec;
  const enabled = () => env.mode === 'user' && (os === 'darwin' || os === 'linux');
  const owned = (text: string | null) => text !== null && read(manifest) === hash(text);
  const control = (remove: boolean, changed = false) => {
    const uid = env.euid ?? process.geteuid?.();
    if (uid === undefined || uid === null) throw new WriterError('unsupported', 'cannot resolve service uid');
    const loaded = os === 'darwin' && exec('/bin/launchctl', ['print', `gui/${uid}/dev.governagents.governagentsd`], { timeoutMs: 10_000, env: env.paths.env }).status === 0;
    const commands = os === 'darwin'
      ? remove ? (loaded ? [['bootout', `gui/${uid}`, file]] : [])
        : loaded ? (changed ? [['bootout', `gui/${uid}`, file], ['bootstrap', `gui/${uid}`, file]] : []) : [['bootstrap', `gui/${uid}`, file]]
      : remove ? [['disable', '--now', 'governagentsd.service']] : [['daemon-reload'], ['enable', '--now', 'governagentsd.service'], ...(changed ? [['restart', 'governagentsd.service']] : [])];
    for (const args of commands) {
      const out = exec(os === 'darwin' ? '/bin/launchctl' : '/usr/bin/systemctl', os === 'darwin' ? args : ['--user', ...args], { timeoutMs: 10_000, env: env.paths.env });
      if (out.status !== 0) throw new WriterError('unsupported', `daemon service ${args[0]} failed; run governagents doctor (no provider credential was written)`);
    }
  };
  const plan = async (ctx?: { binary?: string }): Promise<WriterPlan<'governagentsd'>> => {
    if (!enabled()) throw new WriterError('unsupported', 'a user daemon unit is macOS and Linux only: on Windows governagentsd starts on demand on a user install and runs as a per-user service on a managed install');
    const binary = ctx?.binary ?? env.binary ?? installedBinary();
    if (!binary || !isAbsolute(binary) || /[\r\n\0]/.test(binary)) throw new WriterError('no-binary', 'daemon needs an absolute installed binary path');
    const before = read(file);
    if (before !== null && !owned(before)) throw new WriterError('unsupported', `${file}: unowned or edited service; left unchanged`);
    const after = os === 'darwin'
      ? `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>dev.governagents.governagentsd</string><key>ProgramArguments</key><array><string>/usr/bin/env</string><string>-i</string><string>${xml(binary)}</string><string>daemon</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>Umask</key><integer>63</integer></dict></plist>\n`
      : `[Unit]\nDescription=Govern Agents lease daemon\n[Service]\nType=exec\nExecStart=/usr/bin/env -i ${systemd(binary)} daemon\nRestart=on-failure\nUMask=0077\n[Install]\nWantedBy=default.target\n`;
    return { runtime: 'governagentsd', mode: 'user', binary, floor: null, changed: before !== after, notes: ['Same-uid socket permissions are hygiene, not isolation from the agent.'],
      files: [{ id: 'daemon-service', path: file, roles: ['settings'], before, after, changed: before !== after, diff: unifiedDiff(file, before ?? '', after), commands: [binary + ' daemon'], replaced: [], denyRules: { owned: [], added: [], dropped: [] } }],
    };
  };
  return {
    runtime: 'governagentsd', mode: env.mode, plan,
    async detect() {
      return { runtime: 'governagentsd', installed: read(file) !== null, binaries: [], apps: [], configDirs: [], version: null, failClosedSupported: null, warnings: [] };
    },
    async apply(input) {
      refuseRootIntoUserHome(env);
      return withFileLock(locks, 'daemon-service', () => {
        const p = input.files[0];
        if (input.runtime !== 'governagentsd' || input.files.length !== 1 || !p || p.path !== file || read(file) !== p.before) throw new WriterError('unsupported', 'daemon service changed since its plan');
        const backups: string[] = [];
        if (p.changed) {
          if (p.before !== null) {
            const backup = join(state, 'backups/daemon', `${Date.now()}-${hash(p.before)}.service`);
            atomicWriteFile(backup, p.before, { mode: 0o600 });
            backups.push(backup);
          }
          atomicWriteFile(file, p.after, { mode: 0o600 });
          mkdirSync(state, { recursive: true, mode: 0o700 });
          atomicWriteFile(manifest, hash(p.after), { mode: 0o600 });
        }
        control(false, p.changed);
        return { runtime: 'governagentsd', mode: 'user', written: p.changed ? [file] : [], unchanged: p.changed ? [] : [file], backups };
      }, env.lock);
    },
    async remove() {
      refuseRootIntoUserHome(env);
      return withFileLock(locks, 'daemon-service', () => {
        const before = read(file);
        const result = { runtime: 'governagentsd' as const, mode: env.mode, restored: [], deleted: [] as string[], edited: [], untouched: [] as string[], skipped: [] as Array<{ path: string; reason: string }> };
        if (before === null) { result.untouched.push(file); return result; }
        if (!owned(before)) { result.skipped.push({ path: file, reason: 'unowned or edited daemon service; left unchanged' }); return result; }
        control(true);
        unlinkSync(file);
        unlinkSync(manifest);
        if (os === 'linux' && exec('/usr/bin/systemctl', ['--user', 'daemon-reload'], { timeoutMs: 10_000, env: env.paths.env }).status !== 0) throw new WriterError('unsupported', 'service removed but systemd daemon-reload failed');
        result.deleted.push(file);
        return result;
      }, env.lock);
    },
    async verify() {
      const before = read(file);
      const ok = before !== null && owned(before);
      return { runtime: 'governagentsd', mode: env.mode, ok, checks: [{ id: 'daemon-service', ok, detail: ok ? 'owned daemon service present' : 'daemon service missing or edited', path: file }] };
    },
  };
}
