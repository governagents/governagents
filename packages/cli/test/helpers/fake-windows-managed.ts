/**
 * A fake Windows machine for the managed installer: the fake `Win32` tree running as SYSTEM
 * (`C:\Program Files` as Windows ships it, `C:\ProgramData` where users may create folders, a package folder with the
 * signed binary and the fleet-token file, user profiles), the profile list, `LookupAccountSidW`, the fake service
 * control manager and a fake task scheduler that keeps each task's XML. Several FakeWin32 processes share the tree,
 * so a test can read what the installer wrote as a developer account would (`as(sid)`).
 */
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import type { EnrollTaskApi, WindowsManagedHost } from '../../src/managed/windows-install';
import { SID } from '../../src/platform/windows-acl';
import { windowsPlatform } from '../../src/platform/windows';
import { FakeScm } from './fake-daemon-windows';
import { FakeWin32 } from './fake-win32';
import { FakeRegistry } from './fake-registry';

export const PF = 'C:\\Program Files';
export const PD = 'C:\\ProgramData';
export const PKG = 'C:\\pkg';
export const SOURCE_EXE = `${PKG}\\governagents-windows-x64.exe`;
export const TOKEN_FILE = `${PKG}\\fleet-token`;
export const BINARY = `${PF}\\GovernAgents\\governagents.exe`;
export const STATE = `${PD}\\GovernAgents`;

/** A local account, an Active Directory account and an Entra ID account. */
export const LOCAL_SID = 'S-1-5-21-1111111111-2222222222-3333333333-1001';
export const AD_SID = 'S-1-5-21-4444444444-555555555-666666666-1105';
export const ENTRA_SID = 'S-1-12-1-3056374806-1308826370-2556052141-1683456530';
export const LATER_SID = 'S-1-5-21-1111111111-2222222222-3333333333-1002';
/** The well-known service and system profiles a machine has. */
export const SERVICE_SIDS = ['S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-5-90-0-1', 'S-1-5-96-0-1'];

const TI = SID.TRUSTED_INSTALLER;
/** `C:\Program Files` as Windows ships it: TrustedInstaller owns it; Users read and execute. */
export const PROGRAM_FILES_SDDL = `O:${TI}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${TI})(A;OICI;0x1200a9;;;BU)`;
export const ADMIN_DIR = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)';
export const ADMIN_FILE = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)';
const profileSddl = (sid: string) => `O:${sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${sid})`;

/** Task Scheduler: one XML per task, read from the file the installer handed over (UTF-16LE with a BOM). */
export class FakeTasks implements EnrollTaskApi {
  readonly tasks = new Map<string, string>();
  readonly calls: string[][] = [];
  failRegister: string | null = null;
  constructor(private readonly w: FakeWin32) {}
  register(name: string, xmlFile: string) {
    this.calls.push(['/Create', '/TN', name, '/XML', xmlFile, '/RU', 'SYSTEM', '/F']);
    if (this.failRegister) return { ok: false as const, detail: this.failRegister };
    const node = this.w.node(xmlFile);
    if (!node) return { ok: false as const, detail: 'no such file' };
    const b = Buffer.from(node.bytes);
    if (b[0] !== 0xff || b[1] !== 0xfe) return { ok: false as const, detail: 'not UTF-16LE with a byte-order mark' };
    this.tasks.set(name, b.subarray(2).toString('utf16le'));
    return { ok: true as const };
  }
  remove(name: string) {
    this.calls.push(['/Delete', '/TN', name, '/F']);
    return { ok: true as const, removed: this.tasks.delete(name) };
  }
  query(name: string) { return this.tasks.get(name) ?? null; }
}

export interface FakeManagedMachine {
  w: FakeWin32;
  host: WindowsManagedHost;
  scm: FakeScm;
  tasks: FakeTasks;
  /** The registry (VS Code's policies, Claude Code's policy value). */
  registry: FakeRegistry;
  profiles: Array<{ sid: string; profilePath: string | null }>;
  names: Record<string, { name: string; domain: string }>;
  token: { elevated: boolean; system: boolean; administrators: boolean };
  fleetToken: string;
  /** A FakeWin32 process for another account on the same tree (to read what the installer wrote as that account). */
  as(sid: string, name?: string): FakeWin32;
  /** Add a profile (an account that signs in later). */
  addProfile(sid: string, name: string, domain: string, opts?: { gitEmail?: string }): void;
  /** A new binary in the package folder (the next package version). */
  setSource(text: string): void;
}

export function fakeManagedMachine(opts: { accounts?: boolean } = {}): FakeManagedMachine {
  const w = new FakeWin32();
  w.sid = SID.SYSTEM;
  w.name = 'SYSTEM';
  w.folders = { ...w.folders, Profile: 'C:\\WINDOWS\\system32\\config\\systemprofile', ProgramFiles: PF, ProgramData: PD };
  w.mkdir(PF, PROGRAM_FILES_SDDL);
  w.mkdir(PKG, ADMIN_DIR);
  w.writeFile(SOURCE_EXE, 'MZ swayantra v1', ADMIN_FILE);
  w.writeFile(`${PKG}\\governagents-hook.exe`, 'MZ native hook launcher', ADMIN_FILE);
  const fleetToken = mintSwyToken('fleet');
  w.writeFile(TOKEN_FILE, `${fleetToken}\n`, ADMIN_FILE);
  const profiles: FakeManagedMachine['profiles'] = SERVICE_SIDS.map((sid) => ({ sid, profilePath: sid === 'S-1-5-18' ? 'C:\\WINDOWS\\system32\\config\\systemprofile' : `C:\\WINDOWS\\ServiceProfiles\\${sid}` }));
  const names: FakeManagedMachine['names'] = {};
  const token = { elevated: true, system: true, administrators: true };
  const scm = new FakeScm();
  const tasks = new FakeTasks(w);
  const registry = new FakeRegistry();
  let n = 0;
  const host: WindowsManagedHost = {
    win32: w,
    platform: windowsPlatform({ win32: w }),
    api: {
      removeDirectory: (p) => w.removeDirectory(p),
      finalPath: (h) => w.finalPathOf(h),
      deleteAtReboot: (p) => w.deleteAtReboot(p),
      list: (d) => (w.exists(d) ? w.list(d) : null),
      takeOwnership: (p) => w.setOwner(p, SID.ADMINISTRATORS),
    },
    token: () => ({ ...token }),
    profiles: () => profiles.map((p) => ({ ...p })),
    lookupSid: (sid) => names[sid] ?? null,
    scm,
    tasks,
    registry,
    random: () => (n += 1).toString(16).padStart(12, '0'),
    authenticateReleaseFile: (file) => w.exists(file) ? null : 'no Valid signature by the pinned publisher',
  };
  const m: FakeManagedMachine = {
    w, host, scm, tasks, registry, profiles, names, token, fleetToken,
    as(sid, name = 'dev') {
      const p = new FakeWin32(w);
      p.sid = sid;
      p.name = name;
      p.folders = { ...w.folders, Profile: `C:\\Users\\${name}` };
      return p;
    },
    addProfile(sid, name, domain, o = {}) {
      const home = `C:\\Users\\${name}`;
      if (!w.exists(home)) w.mkdir(home, profileSddl(sid));
      if (o.gitEmail) w.writeFile(`${home}\\.gitconfig`, `[user]\n\tname = ${name}\n\temail = ${o.gitEmail}\n`, `O:${sid}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;${sid})`);
      profiles.push({ sid, profilePath: home });
      names[sid] = { name, domain };
    },
    setSource(text) { w.writeFile(SOURCE_EXE, text, ADMIN_FILE); },
  };
  if (opts.accounts !== false) {
    m.addProfile(LOCAL_SID, 'jane', 'WINBOX', { gitEmail: 'jane@example.test' });
    m.addProfile(AD_SID, 'raj', 'CORP');
    m.addProfile(ENTRA_SID, 'sam', 'AzureAD');
  }
  return m;
}
