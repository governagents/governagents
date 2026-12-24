/**
 * The Windows platform layer, on any host, against the fake `Win32` (`./helpers/fake-win32.ts`):
 *
 *   - the home directory comes from the account even when `USERPROFILE`,
 *     `HOMEDRIVE`, `HOMEPATH` and `HOME` point at a decoy;
 *   - an admin-owned machine config under a protected `<ProgramData>\GovernAgents`
 *     wins, and its `agents` map is keyed by the account's SID;
 *   - the machine config is ignored for each of: a user-created folder under
 *     `ProgramData`; ownership by the current user; a write right for Users; an
 *     ACE for a custom group; a `CREATOR OWNER` ACE; an inherited Users
 *     write-data ACE; an unprotected DACL on `<ProgramData>\GovernAgents`; a
 *     `<ProgramData>\GovernAgents` that is a junction or a symlink, even to an
 *     admin-only folder; a config file that is a symlink;
 *   - a missing machine config falls back to the user config;
 *   - the state DACL is protected and holds only the current user and SYSTEM,
 *     and `<profile>\.governagents\` gets it too;
 *   - `atomicReplace` creates the temp file with the protected DACL before any
 *     bytes are written, retries on a sharing violation, and leaves the old
 *     file on failure;
 *   - two concurrent `appendLocked` calls on `hook.ndjson` keep every line and
 *     an intact hash chain;
 *   - environment lookup ignores case;
 *   - `~` replacement ignores case, normalises the drive letter and covers the
 *     `/c/Users/<name>` form.
 * Plus the SDDL reader, the stores over the platform, and the guard.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { claudeCodeHooksV2 } from '@governagents/connectors/hooks';
import { checkChain } from '../src/hook/offline-log';
import { loadHookConfigWindows, NOT_CONFIGURED_REASON, parseHookConfig } from '../src/hook/config';
import { fileAttemptStore } from '../src/hook/attempts';
import { fileBundleStore } from '../src/hook/offline';
import { fileOfflineLog } from '../src/hook/offline-log';
import { fileLocalProfileStore, parseLocalProfile } from '../src/hook/local-profile';
import { ensureFingerprintKey, readFingerprintKey } from '../src/hook/fingerprint-key';
import { homeRelative, mentionsHome, minimiseLocation, tildeAll, tildeValue } from '../src/hook/wire-payload';
import { loadHostPlatform, LockTimeoutError } from '../src/platform/host';
import { ADMIN_ONLY_DIR_SDDL, adminOnlyProblem, canonicalizeOwnerAlias, isPrivateDacl, parseSddl, principalName, privateDaclSddl, privateProblem, RIGHT, SID, WRITE_RIGHTS } from '../src/platform/windows-acl';
import { fromGitBashPath, isUnderWindowsPath, isWindowsPath, mentionsWindowsHome, sameWindowsPath, tildeAllWindows, windowsHomePattern, windowsHomeRelative, windowsPathKey } from '../src/platform/windows-paths';
import { KNOWN_FOLDER_GUIDS, REPLACE_RETRY_MS, Win32Error, WIN32_ERROR, windowsEnvGet, windowsPlatform, type WindowsPlatform } from '../src/platform/windows';
import { ADMIN_DIR_SDDL, ADMIN_FILE_SDDL, FakeWin32, GROUP_SID, OTHER_SID, PROFILE_SDDL, USER_SID } from './helpers/fake-win32';
import { markerName, windowsMarkerDir, windowsTestsEnabled, writeSuiteMarker } from './windows-guard';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { testLocalProfile } from './helpers/control-plane';

const PROFILE = 'C:\\Users\\Ada';
const STATE = `${PROFILE}\\.governagents`;
const MACHINE_DIR = 'C:\\ProgramData\\GovernAgents';
const MACHINE = `${MACHINE_DIR}\\config.json`;
const USER_CONFIG = `${STATE}\\config.json`;
const PRIVATE_DIR = `O:${USER_SID}D:P(A;OICI;FA;;;${USER_SID})(A;OICI;FA;;;SY)`;
const PRIVATE_FILE = `O:${USER_SID}D:P(A;;FA;;;${USER_SID})(A;;FA;;;SY)`;

const URL_ = 'https://app.example.test';
const USER_JSON = JSON.stringify({ version: 1, url: URL_, tenant: 'acme', agentId: 'agt_user', keyPath: '~/.governagents/agent.pem', pinnedHost: 'app.example.test' });
const MANAGED_JSON = (key: string = USER_SID) => JSON.stringify({ version: 1, url: URL_, tenant: 'acme', pinnedHost: 'app.example.test', agents: { [key]: { agentId: 'agt_managed', keyPath: `${PROFILE}\\.governagents\\managed.pem` } } });

interface World { fake: FakeWin32; win: WindowsPlatform }
function world(): World {
  const fake = new FakeWin32();
  const win = windowsPlatform({ win32: fake, now: () => fake.now, pid: 4242, random: () => 'r4nd' });
  return { fake, win };
}
const load = (w: World) => loadHookConfigWindows(w.win, { overrides: null, readFile: (f) => { const t = w.fake.text(f); if (t === null) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); return t; } });

/** A user config in a profile-inherited `.governagents` (what `init` leaves before the hook re-secures it). */
function withUserConfig(w: World): void {
  w.fake.mkdir(STATE, `O:${USER_SID}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;${USER_SID})`);
  w.fake.writeFile(USER_CONFIG, USER_JSON, `O:${USER_SID}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;${USER_SID})`);
}
function withMachineConfig(w: World, dirSddl = ADMIN_DIR_SDDL, fileSddl = ADMIN_FILE_SDDL, opts: { dirReparse?: boolean; fileReparse?: boolean; json?: string } = {}): void {
  w.fake.mkdir(MACHINE_DIR, dirSddl, { reparse: opts.dirReparse === true });
  w.fake.writeFile(MACHINE, opts.json ?? MANAGED_JSON(), fileSddl, { reparse: opts.fileReparse === true });
}

// ---------------------------------------------------------------------------
// The account and the home directory
// ---------------------------------------------------------------------------

describe('the account comes from the process token and the known folders, never the environment', () => {
  const saved: Record<string, string | undefined> = {};
  const DECOYS = { USERPROFILE: 'C:\\Users\\Mallory', HOMEDRIVE: 'D:', HOMEPATH: '\\decoy', HOME: '/tmp/decoy', ProgramData: 'D:\\decoy-programdata', APPDATA: 'D:\\decoy', LOCALAPPDATA: 'D:\\decoy' };
  afterEach(() => { for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });

  it('the home directory comes from FOLDERID_Profile even when USERPROFILE, HOMEDRIVE, HOMEPATH and HOME point at a decoy', () => {
    for (const [k, v] of Object.entries(DECOYS)) { saved[k] = process.env[k]; process.env[k] = v; }
    const w = world();
    withUserConfig(w);
    expect(w.win.homeDir()).toBe(PROFILE);
    expect(w.win.stateDir()).toBe(STATE);
    expect(w.win.machineConfigPath()).toBe(MACHINE);
    expect(w.win.currentAccount()).toEqual({ ok: true, account: { name: 'ada', uid: -1, home: PROFILE, sid: USER_SID } });
    const r = load(w);
    expect(r).toMatchObject({ ok: true, config: { source: 'user', path: USER_CONFIG, stateDir: STATE, keyPath: `${PROFILE}\\.governagents\\agent.pem` } });
    expect(w.fake.calls.filter((c) => c.op === 'knownFolder').map((c) => c.path)).toEqual(expect.arrayContaining(['Profile', 'ProgramData']));
    expect(JSON.stringify(r)).not.toMatch(/Mallory|decoy/);
  });

  it('the known folder GUIDs are the KNOWNFOLDERID values', () => {
    expect(KNOWN_FOLDER_GUIDS).toEqual({ Profile: '5E6C858F-0E22-4760-9AFE-EA3317B67173', ProgramData: '62AB5D82-FDC1-4DC3-A9DD-070D1D495D97', RoamingAppData: '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D', LocalAppData: 'F1B32785-6FBA-4FCF-9D55-7B8E7F157091', System: '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7', ProgramFiles: '905E63B6-C1BF-494E-B29C-65B732D3D21A' });
  });

  it('The system folder is FOLDERID_System through the known folder, never %SystemRoot%', () => {
    const w = world();
    const saved = process.env.SystemRoot;
    try {
      process.env.SystemRoot = 'D:\\decoy';
      expect(w.win.systemDir()).toBe('C:\\WINDOWS\\system32');
    } finally {
      if (saved === undefined) delete process.env.SystemRoot; else process.env.SystemRoot = saved;
    }
    expect(w.fake.calls.filter((c) => c.op === 'knownFolder').map((c) => c.path)).toEqual(['System']);
    w.fake.folders.System = 'system32';
    expect(() => w.win.systemDir()).toThrow(/not an absolute Windows path/);
  });

  it('refuses a profile that is not an absolute Windows path, a token SID that is not a SID, and falls back to the SID for a missing name', () => {
    const w = world();
    w.fake.folders.Profile = 'relative\\ada';
    expect(w.win.currentAccount()).toMatchObject({ ok: false, reason: expect.stringContaining('not an absolute Windows path') });
    const v = world();
    v.fake.sid = 'not-a-sid';
    expect(v.win.currentAccount()).toMatchObject({ ok: false, reason: expect.stringContaining('not a SID') });
    const u = world();
    u.fake.currentUserName = () => { throw new Error('LookupAccountSidW'); };
    expect(u.win.currentAccount()).toMatchObject({ ok: true, account: { name: USER_SID, sid: USER_SID } });
    expect(load(v)).toMatchObject({ ok: false, reason: expect.stringContaining('cannot tell which Windows account') });
  });

  it('a known folder with a trailing separator is normalised', () => {
    const w = world();
    w.fake.folders.Profile = 'C:\\Users\\Ada\\';
    expect(w.win.homeDir()).toBe(PROFILE);
  });
});

// ---------------------------------------------------------------------------
// The machine config
// ---------------------------------------------------------------------------

describe('the machine config: trusted only when administrator-only, otherwise ignored for the user config', () => {
  it('an admin-owned machine config under a protected <ProgramData>\\GovernAgents wins, its agents keyed by the account SID', () => {
    const w = world();
    withUserConfig(w);
    withMachineConfig(w);
    const r = load(w);
    expect(r).toMatchObject({ ok: true, config: { source: 'managed', path: MACHINE, agentId: 'agt_managed', osUser: 'ada', stateDir: STATE } });
    expect(r.ok && r.notes).toBeFalsy();
    expect(w.win.isAdminOnly(MACHINE)).toEqual({ ok: true });
  });

  it('a managed map keyed by the account name, not its SID, has no agent for it (a deny that names the account, not the SID)', () => {
    const w = world();
    withMachineConfig(w, ADMIN_DIR_SDDL, ADMIN_FILE_SDDL, { json: MANAGED_JSON('ada') });
    const r = load(w);
    expect(r).toEqual({ ok: false, reason: `governagents hook: ${MACHINE} has no agent for the OS account ada` });
    expect(JSON.stringify(r)).not.toContain(USER_SID);
  });

  it('a trusted machine config that does not parse is a deny, never a fall back', () => {
    const w = world();
    withUserConfig(w);
    withMachineConfig(w, ADMIN_DIR_SDDL, ADMIN_FILE_SDDL, { json: '{not json' });
    expect(load(w)).toEqual({ ok: false, reason: `governagents hook: ${MACHINE}: not valid JSON` });
    const big = world();
    withMachineConfig(big, ADMIN_DIR_SDDL, ADMIN_FILE_SDDL, { json: `${MANAGED_JSON().slice(0, -1)},"pad":"${'x'.repeat(70_000)}"}` });
    expect(load(big)).toMatchObject({ ok: false, reason: expect.stringContaining('is larger than') });
  });

  const inheritedFromProgramData = `(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)(A;OICIIOID;GA;;;CO)`;
  const untrusted: Array<[string, () => World, RegExp]> = [
    ['a user-created folder under ProgramData', () => { const w = world(); withMachineConfig(w, `O:${USER_SID}D:AI${inheritedFromProgramData}(A;OICI;FA;;;${USER_SID})`, `O:${USER_SID}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;FA;;;${USER_SID})`); return w; }, /owned by S-1-5-21-.*-1001/],
    ['ownership by the current user', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, `O:${USER_SID}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)`); return w; }, /config\.json is owned by S-1-5-21/],
    ['a write right for Users', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, 'O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120116;;;BU)'); return w; }, /grants a write right to BUILTIN\\Users/],
    ['an ACE for a custom group', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, `O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;${GROUP_SID})`); return w; }, /grants a write right to S-1-5-21-.*-2001/],
    ['a CREATOR OWNER ACE', () => { const w = world(); withMachineConfig(w, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)', ADMIN_FILE_SDDL); return w; }, /grants a write right to CREATOR OWNER/],
    ['an inherited Users write-data ACE', () => { const w = world(); withMachineConfig(w, `O:BAD:AI${inheritedFromProgramData}`, ADMIN_FILE_SDDL); return w; }, /grants a write right to BUILTIN\\Users \(inherited\)/],
    ['an unprotected DACL on <ProgramData>\\GovernAgents', () => { const w = world(); withMachineConfig(w, 'O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)', ADMIN_FILE_SDDL); return w; }, /inherits its permissions/],
    ['<ProgramData>\\GovernAgents is a junction to an admin-only folder', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, ADMIN_FILE_SDDL, { dirReparse: true }); return w; }, /GovernAgents is a link/],
    ['<ProgramData>\\GovernAgents is a symlink to an admin-only folder', () => { const w = world(); withMachineConfig(w, ADMIN_ONLY_DIR_SDDL, ADMIN_FILE_SDDL, { dirReparse: true }); return w; }, /a junction, symlink or mount point/],
    ['the config file is a symlink', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, ADMIN_FILE_SDDL, { fileReparse: true }); return w; }, /config\.json is a link/],
    ['Everyone may write the file', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, 'O:BAD:(A;;FA;;;SY)(A;;GW;;;WD)'); return w; }, /write right to Everyone/],
    ['the file has no DACL', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, 'O:BAD:NO_ACCESS_CONTROL'); return w; }, /no DACL/],
    ['the descriptor cannot be read', () => { const w = world(); withMachineConfig(w, ADMIN_DIR_SDDL, 'O:BAD:(A;;ZZ;;;SY)'); return w; }, /could not be read/],
    ['the folder is a file', () => { const w = world(); w.fake.writeFile(MACHINE_DIR, 'x', ADMIN_FILE_SDDL); return w; }, /does not exist|not a folder/],
  ];
  for (const [what, make, why] of untrusted) {
    it(`is ignored for ${what}: the user config is used, and the hook says so`, () => {
      const w = make();
      withUserConfig(w);
      const trust = w.win.isAdminOnly(MACHINE);
      if (!trust.ok && trust.missing) {
        // The folder is a file here, so there is no config.json: a missing machine config is not "ignored".
        const r = load(w);
        expect(r).toMatchObject({ ok: true, config: { source: 'user' } });
        return;
      }
      expect(trust).toMatchObject({ ok: false, missing: false, reason: expect.stringMatching(why) });
      const r = load(w);
      expect(r).toMatchObject({ ok: true, config: { source: 'user', path: USER_CONFIG, agentId: 'agt_user' } });
      expect(r.ok && r.notes).toEqual([expect.stringMatching(/^governagents hook: ignored the machine configuration .*config\.json \(.*\); only an administrator-only file in a protected folder is trusted/)]);
    });
  }

  it('an ignored machine config and no user config: the not-configured deny, which says what was ignored', () => {
    const w = world();
    withMachineConfig(w, ADMIN_DIR_SDDL, `O:${USER_SID}D:(A;;FA;;;${USER_SID})`);
    const r = load(w);
    expect(r).toMatchObject({ ok: false, reason: expect.stringMatching(new RegExp(`^${NOT_CONFIGURED_REASON.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} \\(the machine configuration .* was ignored: `)) });
  });

  it('a missing machine config falls back to the user config, with no note', () => {
    const w = world();
    withUserConfig(w);
    const r = load(w);
    expect(r).toMatchObject({ ok: true, config: { source: 'user' } });
    expect(r.ok && r.notes).toBeFalsy();
    expect(w.win.isAdminOnly(MACHINE)).toMatchObject({ ok: false, missing: true });
  });

  it('no config at all is not configured', () => {
    expect(load(world())).toEqual({ ok: false, reason: NOT_CONFIGURED_REASON });
  });

  it('a user config another principal can change, or that is a link, is a deny', () => {
    const w = world();
    withUserConfig(w);
    w.fake.writeFile(USER_CONFIG, USER_JSON, `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FW;;;BU)`);
    expect(load(w)).toMatchObject({ ok: false, reason: expect.stringContaining('can be changed by BUILTIN\\Users') });
    const v = world();
    withUserConfig(v);
    v.fake.writeFile(USER_CONFIG, USER_JSON, PRIVATE_FILE, { reparse: true });
    expect(load(v)).toMatchObject({ ok: false, reason: expect.stringContaining('is a link') });
    const u = world();
    withUserConfig(u);
    u.fake.writeFile(USER_CONFIG, USER_JSON, `O:${OTHER_SID}D:(A;;FA;;;${OTHER_SID})`);
    expect(load(u)).toMatchObject({ ok: false, reason: expect.stringContaining('not by the account the hook runs as') });
  });

  it('a user config with a byte-order mark still parses (Windows editors write one)', () => {
    const w = world();
    withUserConfig(w);
    w.fake.writeFile(USER_CONFIG, `\uFEFF${USER_JSON}`, PRIVATE_FILE);
    expect(load(w)).toMatchObject({ ok: true, config: { source: 'user' } });
  });

  it('the test build overrides move the two files; ProgramData that cannot be found is a deny', () => {
    const w = world();
    w.fake.mkdir('C:\\sandbox', PROFILE_SDDL);
    w.fake.mkdir('C:\\sandbox\\home', PROFILE_SDDL);
    w.fake.writeFile('C:\\sandbox\\home\\config.json', USER_JSON, PRIVATE_FILE);
    const r = loadHookConfigWindows(w.win, { overrides: { managedConfigPath: 'C:\\sandbox\\etc\\config.json', userConfigPath: 'C:\\sandbox\\home\\config.json' }, readFile: (f) => w.fake.text(f)! });
    expect(r).toMatchObject({ ok: true, config: { source: 'user', stateDir: 'C:\\sandbox\\home' } });
    const v = world();
    v.fake.folders.ProgramData = 'nowhere';
    expect(loadHookConfigWindows(v.win, { overrides: null })).toMatchObject({ ok: false, reason: expect.stringContaining('cannot find the ProgramData folder') });
  });

  it('a key path under the profile takes ~\\ as well as ~/, and an absolute POSIX path is refused for a Windows home', () => {
    const account = { name: 'ada', uid: -1, home: PROFILE, sid: USER_SID };
    const base = { version: 1, url: URL_, tenant: 'acme', agentId: 'agt_user', pinnedHost: 'app.example.test' };
    expect(parseHookConfig(JSON.stringify({ ...base, keyPath: '~\\.governagents\\agent.pem' }), { source: 'user', account, path: USER_CONFIG })).toMatchObject({ ok: true, config: { keyPath: `${PROFILE}\\.governagents\\agent.pem` } });
    expect(parseHookConfig(JSON.stringify({ ...base, keyPath: 'D:/keys/agent.pem' }), { source: 'user', account, path: USER_CONFIG })).toMatchObject({ ok: true, config: { keyPath: 'D:\\keys\\agent.pem' } });
    expect(parseHookConfig(JSON.stringify({ ...base, keyPath: '/etc/agent.pem' }), { source: 'user', account, path: USER_CONFIG })).toMatchObject({ ok: false, reason: expect.stringContaining('keyPath must be an absolute path') });
  });
});

// ---------------------------------------------------------------------------
// The 0600 rule
// ---------------------------------------------------------------------------

describe('state files keep the 0600 rule: a protected DACL for the current user and SYSTEM only', () => {
  it('the state DACL is protected and holds only the current user and SYSTEM, and <profile>\\.governagents\\ gets it too', () => {
    const w = world();
    withUserConfig(w);
    const files = w.win.privateFiles(STATE);
    expect(files.atomicReplace(`${STATE}\\attempts.json`, '{"v":1,"attempts":[]}\n')).toBe(true);
    // the profile-inherited folder (SYSTEM, Administrators, the user) was re-secured
    expect(w.fake.sddlOf(STATE)).toBe(PRIVATE_DIR);
    expect(w.fake.sddlOf(`${STATE}\\attempts.json`)).toBe(PRIVATE_FILE);
    const sd = parseSddl(w.fake.sddlOf(STATE)!)!;
    expect(sd.dacl!.protected).toBe(true);
    expect(sd.dacl!.aces.map((a) => a.sid).sort()).toEqual([USER_SID, SID.SYSTEM].sort());
    expect(isPrivateDacl(sd, USER_SID)).toBe(true);
    expect(w.fake.calls.filter((c) => c.op === 'setDacl').map((c) => [c.path, c.sddl])).toEqual([[STATE.toLowerCase(), `D:P(A;OICI;FA;;;${USER_SID})(A;OICI;FA;;;SY)`]]);
    // nested state folders (logs, keys, backups) are created with it
    expect(files.ensureDir(`${STATE}\\logs`)).toBeNull();
    expect(w.fake.sddlOf(`${STATE}\\logs`)).toBe(PRIVATE_DIR);
    expect(files.checkDir(`${STATE}\\logs`, { secret: true })).toBeNull();
    // a second run changes nothing
    const before = w.fake.calls.length;
    expect(files.ensureDir(`${STATE}\\logs`)).toBeNull();
    expect(w.fake.calls.slice(before).some((c) => c.op === 'setDacl' || c.op === 'createDirectory')).toBe(false);
  });

  it('a missing state folder is created with the DACL, parents included', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    expect(files.ensureDir(`${STATE}\\keys`)).toBeNull();
    expect(w.fake.sddlOf(STATE)).toBe(PRIVATE_DIR);
    expect(w.fake.sddlOf(`${STATE}\\keys`)).toBe(PRIVATE_DIR);
    expect(w.fake.calls.filter((c) => c.op === 'createDirectory').map((c) => c.sddl)).toEqual([`D:P(A;OICI;FA;;;${USER_SID})(A;OICI;FA;;;SY)`, `D:P(A;OICI;FA;;;${USER_SID})(A;OICI;FA;;;SY)`]);
    // outside the state root, only the folders it creates and the target are made private
    const elsewhere = w.win.privateFiles(null);
    expect(elsewhere.ensureDir('C:\\work\\cache')).toBeNull();
    expect(w.fake.sddlOf('C:\\work')).toBe(PRIVATE_DIR);
  });

  it('a state folder that is a junction, a file, or another account\'s is refused and never re-secured', () => {
    const w = world();
    w.fake.mkdir(STATE, PRIVATE_DIR, { reparse: true });
    expect(w.win.privateFiles(STATE).ensureDir(STATE)).toContain('is a link');
    expect(w.fake.calls.some((c) => c.op === 'setDacl')).toBe(false);
    const v = world();
    v.fake.mkdir(STATE, `O:${OTHER_SID}D:P(A;OICI;FA;;;${OTHER_SID})`);
    expect(v.win.privateFiles(STATE).ensureDir(STATE)).toContain('owned by another account');
    expect(v.win.privateFiles(STATE).atomicReplace(`${STATE}\\attempts.json`, 'x')).toBe(false);
    const u = world();
    u.fake.writeFile(STATE, 'not a folder', PRIVATE_FILE);
    expect(u.win.privateFiles(STATE).ensureDir(`${STATE}\\logs`)).toContain('is not a folder');
    const t = world();
    t.fake.mkdir(`${PROFILE}\\link`, PRIVATE_DIR, { reparse: true });
    expect(t.win.privateFiles(null).ensureDir(`${PROFILE}\\link\\x\\y`)).toContain('is a link');
  });

  it('restrictToCurrentUser sets the private DACL on a file and a folder, and refuses a link', () => {
    const w = world();
    w.fake.writeFile(`${PROFILE}\\agent.pem`, 'k', PROFILE_SDDL);
    w.win.restrictToCurrentUser(`${PROFILE}\\agent.pem`);
    expect(w.fake.sddlOf(`${PROFILE}\\agent.pem`)).toBe(PRIVATE_FILE);
    w.fake.mkdir(`${PROFILE}\\d`, PROFILE_SDDL);
    w.win.restrictToCurrentUser(`${PROFILE}\\d`);
    expect(w.fake.sddlOf(`${PROFILE}\\d`)).toBe(PRIVATE_DIR);
    w.fake.writeFile(`${PROFILE}\\l`, 'k', PROFILE_SDDL, { reparse: true });
    expect(() => w.win.restrictToCurrentUser(`${PROFILE}\\l`)).toThrow('is a link');
    expect(() => w.win.restrictToCurrentUser(`${PROFILE}\\missing`)).toThrow('does not exist');
  });

  it('the read side: a private file passes; a file others can write, a key others can read, a link, a folder are refused', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    w.fake.writeFile(`${PROFILE}\\ok`, 'x', PRIVATE_FILE);
    w.fake.writeFile(`${PROFILE}\\admin-owned`, 'x', `O:BAD:(A;;FA;;;${USER_SID})(A;;FA;;;BA)`);
    w.fake.writeFile(`${PROFILE}\\users-write`, 'x', `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FW;;;BU)`);
    w.fake.writeFile(`${PROFILE}\\users-read`, 'x', `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FR;;;BU)`);
    w.fake.writeFile(`${PROFILE}\\denied-write`, 'x', `O:${USER_SID}D:(D;;FW;;;BU)(A;;FA;;;${USER_SID})`);
    expect(files.checkFile(`${PROFILE}\\ok`)).toEqual({ ok: true, size: 1 });
    expect(files.checkFile(`${PROFILE}\\admin-owned`)).toEqual({ ok: true, size: 1 });
    expect(files.checkFile(`${PROFILE}\\users-write`)).toMatchObject({ ok: false, reason: expect.stringContaining('can be changed by BUILTIN\\Users') });
    expect(files.checkFile(`${PROFILE}\\users-read`)).toEqual({ ok: true, size: 1 });
    expect(files.checkFile(`${PROFILE}\\users-read`, { secret: true })).toMatchObject({ ok: false, reason: expect.stringContaining('can be read by BUILTIN\\Users') });
    expect(files.checkFile(`${PROFILE}\\denied-write`)).toEqual({ ok: true, size: 1 });
    expect(files.readText(`${PROFILE}\\users-read`, { secret: true })).toBeNull();
    expect(files.readText(`${PROFILE}\\ok`)).toBe('x');
    expect(files.checkFile(`${PROFILE}\\nope`)).toMatchObject({ ok: false, missing: true });
    w.fake.writeFile(`${PROFILE}\\link`, 'x', PRIVATE_FILE, { reparse: true });
    expect(files.checkFile(`${PROFILE}\\link`)).toMatchObject({ ok: false, missing: false, reason: expect.stringContaining('is a link') });
    w.fake.mkdir(`${PROFILE}\\dir`, PRIVATE_DIR);
    expect(files.checkFile(`${PROFILE}\\dir`)).toMatchObject({ ok: false, reason: expect.stringContaining('not a regular file') });
    expect(files.checkDir(`${PROFILE}\\ok`)).toContain('not a folder');
    expect(files.checkDir(`${PROFILE}\\nope`)).toContain('does not exist');
    w.fake.mkdir(`${PROFILE}\\ldir`, PRIVATE_DIR, { reparse: true });
    expect(files.checkDir(`${PROFILE}\\ldir`)).toContain('is a link');
    expect(w.win.isPrivateToCurrentUser(`${PROFILE}\\ok`)).toEqual({ ok: true });
    expect(w.win.isPrivateToCurrentUser(`${PROFILE}\\link`)).toMatchObject({ ok: false, reason: expect.stringContaining('is a link') });
    expect(w.win.isPrivateToCurrentUser(`${PROFILE}\\nope`)).toMatchObject({ ok: false, missing: true });
  });
});

// ---------------------------------------------------------------------------
// How state is written
// ---------------------------------------------------------------------------

describe('how state is written: atomicReplace, withFileLock, appendLocked', () => {
  it('atomicReplace creates the temp file with the protected DACL before any bytes are written, then renames it in the same folder', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    const target = `${STATE}\\bundle`;
    expect(files.atomicReplace(target, 'syb1.a.b\n')).toBe(true);
    const ops = w.fake.calls.filter((c) => (c.op === 'open' && c.mode === 'create-new') || c.op === 'write' || c.op === 'flush' || c.op === 'moveReplace');
    expect(ops.map((c) => c.op)).toEqual(['open', 'write', 'flush', 'moveReplace']);
    expect(ops[0]).toMatchObject({ path: `${STATE}\\.bundle.4242.r4nd.tmp`, sddl: `D:P(A;;FA;;;${USER_SID})(A;;FA;;;SY)` });
    expect(w.fake.text(target)).toBe('syb1.a.b\n');
    expect(w.fake.sddlOf(target)).toBe(PRIVATE_FILE);
    expect(w.fake.list(STATE)).toEqual(['bundle']);
  });

  it('retries a sharing violation for a short bounded time', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    const target = `${STATE}\\attempts.json`;
    expect(files.atomicReplace(target, 'old')).toBe(true);
    w.fake.sharingViolations = 3;
    expect(files.atomicReplace(target, 'new')).toBe(true);
    expect(w.fake.text(target)).toBe('new');
    expect(w.fake.calls.filter((c) => c.op === 'moveReplace')).toHaveLength(5);
  });

  it('leaves the old file intact on failure, and removes the temporary file', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    const target = `${STATE}\\attempts.json`;
    expect(files.atomicReplace(target, 'old')).toBe(true);
    // a sharing violation that never clears: given up after REPLACE_RETRY_MS
    w.fake.moveError = WIN32_ERROR.SHARING_VIOLATION;
    const started = w.fake.now;
    expect(files.atomicReplace(target, 'new')).toBe(false);
    expect(w.fake.now - started).toBeGreaterThanOrEqual(REPLACE_RETRY_MS);
    expect(w.fake.text(target)).toBe('old');
    expect(w.fake.list(STATE)).toEqual(['attempts.json']);
    // an error that is not retried
    w.fake.moveError = 87;
    expect(files.atomicReplace(target, 'new')).toBe(false);
    // a write that fails after the temporary file was created
    w.fake.moveError = null;
    w.fake.failWrites = true;
    expect(files.atomicReplace(target, 'new')).toBe(false);
    expect(w.fake.text(target)).toBe('old');
    expect(w.fake.list(STATE)).toEqual(['attempts.json']);
    // and the platform form throws
    expect(() => w.win.atomicReplace(target, 'new')).toThrow(Win32Error);
  });

  it('the platform forms create a missing folder private but never re-secure an existing one', () => {
    const w = world();
    w.fake.mkdir(`${PROFILE}\\.claude`, PROFILE_SDDL);
    w.win.atomicReplace(`${PROFILE}\\.claude\\settings.json`, '{}');
    expect(w.fake.sddlOf(`${PROFILE}\\.claude`)).toBe(PROFILE_SDDL);
    expect(w.fake.text(`${PROFILE}\\.claude\\settings.json`)).toBe('{}');
    w.win.atomicReplace(`${PROFILE}\\new-dir\\x.json`, '1');
    expect(w.fake.sddlOf(`${PROFILE}\\new-dir`)).toBe(PRIVATE_DIR);
    expect(w.win.withFileLock(`${PROFILE}\\.claude\\settings.json`, () => 7)).toBe(7);
    w.win.appendLocked(`${PROFILE}\\new-dir\\log.ndjson`, 'a\n');
    w.win.appendLocked(`${PROFILE}\\new-dir\\log.ndjson`, 'b\n');
    expect(w.fake.text(`${PROFILE}\\new-dir\\log.ndjson`)).toBe('a\nb\n');
    w.fake.writeFile(`${PROFILE}\\afile`, 'x', PRIVATE_FILE);
    expect(() => w.win.atomicReplace(`${PROFILE}\\afile\\x`, '1')).toThrow('is not a folder');
    expect(() => w.win.withFileLock(`${PROFILE}\\afile\\x`, () => 1)).toThrow('is not a folder');
    expect(() => w.win.appendLocked(`${PROFILE}\\afile\\x`, '1')).toThrow('is not a folder');
  });

  it('a lock is exclusive between processes, released when its holder dies (TerminateProcess), and never deleted', () => {
    const a = world();
    const b = new FakeWin32(a.fake);
    const winB = windowsPlatform({ win32: b, now: () => b.now });
    const filesA = a.win.privateFiles(STATE);
    const filesB = winB.privateFiles(STATE);
    const file = `${STATE}\\logs\\hook.ndjson`;
    expect(filesA.ensureDir(`${STATE}\\logs`)).toBeNull();
    // while A holds it, B waits out its bound and gets nothing (a store then gives no answer it could not record)
    expect(filesA.withLock(file, () => filesB.withLock(file, () => 'b', 50))).toBeNull();
    expect(() => a.win.withFileLock(file, () => winB.withFileLock(file, () => 1, { waitMs: 20 }))).toThrow(LockTimeoutError);
    // a lock that frees while B waits is taken (B polls with short sleeps)
    const held = a.fake.open(`${file}.lock`, 'lock', 'D:P');
    expect(a.fake.tryLock(held!)).toBe(true);
    let polls = 0;
    b.onSleep = () => { polls += 1; if (polls === 3) a.fake.unlock(held!); };
    expect(filesB.withLock(file, () => 'b', 500)).toBe('b');
    expect(polls).toBe(3);
    b.onSleep = null;
    // A takes the lock and dies holding it (TerminateProcess): the OS releases it, and the next hook runs normally
    expect(a.fake.tryLock(held!)).toBe(true);
    expect(filesB.withLock(file, () => 'b', 20)).toBeNull();
    a.fake.die();
    expect(filesB.withLock(file, () => 'b', 20)).toBe('b');
    // the lock file stays (deleting it would race with a waiting hook)
    expect(a.fake.exists(`${file}.lock`)).toBe(true);
  });

  it('a lock path that is a link or a folder is refused; an error inside the locked body propagates', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    expect(files.ensureDir(STATE)).toBeNull();
    w.fake.writeFile(`${STATE}\\x.lock`, '', PRIVATE_FILE, { reparse: true });
    // the stores get a null (they fail safe); the platform form throws
    expect(files.withLock(`${STATE}\\x`, () => 1)).toBeNull();
    expect(() => w.win.withFileLock(`${STATE}\\x`, () => 1)).toThrow('is not a regular file');
    expect(() => files.withLock(`${STATE}\\ok`, () => { throw new Error('inside'); })).toThrow('inside');
    expect(w.fake.tree.locks.size).toBe(0);
    w.fake.mkdir(`${STATE}\\y.lock`, PRIVATE_DIR);
    expect(() => w.win.withFileLock(`${STATE}\\y`, () => 1)).toThrow('is not a regular file');
  });

  it('two concurrent appendLocked writers on hook.ndjson keep every line and an intact hash chain', async () => {
    const a = world();
    const b = new FakeWin32(a.fake);
    const winB = windowsPlatform({ win32: b, now: () => b.now });
    const file = `${STATE}\\logs\\hook.ndjson`;
    const logA = fileOfflineLog({ file, tenant: 'acme', agentId: 'agt_1', now: () => 1_760_000_000_000, files: a.win.privateFiles(STATE) });
    const logB = fileOfflineLog({ file, tenant: 'acme', agentId: 'agt_1', now: () => 1_760_000_000_000, files: winB.privateFiles(STATE) });
    const record = (n: number) => ({ event: claudeCodeHooksV2.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', cwd: '~', permission_mode: 'default', tool_name: 'Read', tool_input: { file_path: `f${n}` }, tool_use_id: `toolu_${n}` })!, verdict: { allow: true, reason: 'offline read' }, held: { state: 'missing' } as const, transportReason: 'unreachable' });
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => (i % 2 ? logA : logB).append(record(i))));
    expect(results.filter((r) => !r.ok)).toEqual([]);
    const entries = logA.entries()!;
    expect(entries).toHaveLength(20);
    expect(entries.map((e) => e.seq)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    expect(checkChain(entries, entries[0]!.prev_hash)).toEqual({ ok: true });
    // appended, never replaced: every append opened the file with FILE_APPEND_DATA, no rename onto it
    const calls = [...a.fake.calls, ...b.calls];
    expect(calls.filter((c) => c.op === 'open' && c.mode === 'append' && c.path === file)).toHaveLength(20);
    expect(calls.filter((c) => c.op === 'moveReplace' && c.path === file.toLowerCase())).toHaveLength(0);
    expect(a.fake.sddlOf(file)).toBe(PRIVATE_FILE);
    // a log that someone else can write is refused, and an append that cannot be recorded says so
    a.fake.writeFile(file, '', `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FW;;;BU)`);
    expect(await logA.append(record(99))).toMatchObject({ ok: false });
  });

  it('appendLine refuses a link or a file others can write', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    expect(files.ensureDir(STATE)).toBeNull();
    w.fake.writeFile(`${STATE}\\l.ndjson`, '', PRIVATE_FILE, { reparse: true });
    expect(files.appendLine(`${STATE}\\l.ndjson`, 'x\n')).toBe(false);
    w.fake.writeFile(`${STATE}\\w.ndjson`, '', `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FA;;;WD)`);
    expect(files.appendLine(`${STATE}\\w.ndjson`, 'x\n')).toBe(false);
    expect(files.appendLine(`${STATE}\\ok.ndjson`, 'x\n')).toBe(true);
    expect(files.readText(`${STATE}\\ok.ndjson`, { fromEnd: true, maxBytes: 1 })).toBe('\n');
  });
});

// ---------------------------------------------------------------------------
// The stores over the platform
// ---------------------------------------------------------------------------

describe('the hook stores on Windows', () => {
  it('skips the reuse lock for a missing attempt and rechecks a candidate after locking', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    const writer = fileAttemptStore(STATE, { files });
    const key = 'a'.repeat(64);
    const now = 1_760_000_000_000;
    const approval = '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a';
    const claim = { by: 'inv-1', pid: 1, until: now + 10_000 };
    let locks = 0;
    let beforeLock: (() => void) | undefined;
    const reader = fileAttemptStore(STATE, {
      files: {
        ...files,
        withLock(file, fn, waitMs) {
          locks++;
          beforeLock?.();
          return files.withLock(file, fn, waitMs);
        },
      },
    });
    expect(reader.reuse(key, claim, now)).toBeNull();
    expect(locks).toBe(0);
    const a = writer.forApproval(key, approval, claim, now, null)!;
    beforeLock = () => { expect(writer.markUsed(a.id, now, 'toolu_1')).toBe(true); };
    expect(reader.reuse(key, claim, now)).toBeNull();
    expect(locks).toBe(1);
    expect(reader.usedFor('toolu_1', now)?.id).toBe(a.id);
  });

  it('the attempt store reads, writes and locks through the platform', () => {
    const w = world();
    const store = fileAttemptStore(STATE, { files: w.win.privateFiles(STATE), alive: () => true });
    const now = 1_760_000_000_000;
    const claim = { by: 'inv-1', pid: 1, until: now + 10_000 };
    const a = store.forApproval('a'.repeat(64), '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a', claim, now, now + 60_000)!;
    expect(a).toMatchObject({ key: 'a'.repeat(64), approvalId: '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a' });
    expect(store.markUsed(a.id, now + 1, 'toolu_1')).toBe(true);
    expect(store.usedFor('toolu_1', now + 2)?.id).toBe(a.id);
    expect(w.fake.sddlOf(`${STATE}\\attempts.json`)).toBe(PRIVATE_FILE);
    // a file others can write is not read
    w.fake.writeFile(`${STATE}\\attempts.json`, readOrEmpty(w, `${STATE}\\attempts.json`), `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FW;;;BU)`);
    expect(store.usedFor('toolu_1', now + 3)).toBeNull();
  });

  it('the bundle store keeps the bundle, its high-water mark and its refusal note private', () => {
    const w = world();
    const store = fileBundleStore(`${STATE}\\bundle`, { files: w.win.privateFiles(STATE) });
    expect(store.read()).toBeNull();
    expect(store.write('syb1.a.b', 7, { mode: 'bounded', stale: 'reads' })).toBe(true);
    expect([store.read(), store.highWater(), store.recorded()]).toEqual(['syb1.a.b', 7, { mode: 'bounded', stale: 'reads' }]);
    expect(store.write('syb1.c.d', 3)).toBe(true);
    expect(store.highWater()).toBe(7);
    expect(store.markRefused(9, 100)).toBe(true);
    expect(store.refused()).toEqual({ seq: 9, at: 100 });
    for (const f of ['bundle', 'bundle.seq', 'bundle.refused']) expect(w.fake.sddlOf(`${STATE}\\${f}`)).toBe(PRIVATE_FILE);
    w.fake.writeFile(`${STATE}\\bundle`, 'syb1.x.y', PRIVATE_FILE, { reparse: true });
    expect(store.read()).toBeNull();
    w.fake.writeFile(`${STATE}\\bundle`, 'x'.repeat(70_000), PRIVATE_FILE);
    expect(store.read()).toBeNull();
  });

  it('the local profile is a secret: written private, refused when anyone else may read it', () => {
    const w = world();
    const store = fileLocalProfileStore(STATE, { files: w.win.privateFiles(STATE) });
    const parsed = parseLocalProfile(testLocalProfile('acme'), { tenant: 'acme', agentId: 'agt_hook_test' });
    if (!parsed.ok) throw new Error(parsed.reason);
    expect(store.write(parsed.profile, 123)).toBe(true);
    expect(store.read({ tenant: 'acme', agentId: 'agt_hook_test' })).toMatchObject({ fetchedAt: 123 });
    expect(w.fake.sddlOf(`${STATE}\\keys`)).toBe(PRIVATE_DIR);
    w.fake.writeFile(store.file, readOrEmpty(w, store.file), `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FR;;;BU)`);
    expect(store.read({ tenant: 'acme', agentId: 'agt_hook_test' })).toBeNull();
    w.fake.writeFile(store.file, '{"fetchedAt":-1}', PRIVATE_FILE);
    expect(store.read({ tenant: 'acme', agentId: 'agt_hook_test' })).toBeNull();
    w.fake.writeFile(store.file, 'not json', PRIVATE_FILE);
    expect(store.read({ tenant: 'acme', agentId: 'agt_hook_test' })).toBeNull();
    w.fake.mkdir(`${STATE}\\keys`, `O:${USER_SID}D:(A;OICI;FA;;;${USER_SID})(A;OICI;FR;;;BU)`);
    expect(store.read({ tenant: 'acme', agentId: 'agt_hook_test' })).toBeNull();
    const other = world();
    other.fake.mkdir(STATE, `O:${OTHER_SID}D:P(A;OICI;FA;;;${OTHER_SID})`);
    expect(fileLocalProfileStore(STATE, { files: other.win.privateFiles(STATE) }).write(parsed.profile, 1)).toBe(false);
  });

  it('the fingerprint key is created once, private, and refused when others may read it', () => {
    const w = world();
    const files = w.win.privateFiles(STATE);
    const first = ensureFingerprintKey(STATE, 'agt_1', { files, random: (n) => new Uint8Array(n).fill(7) });
    expect(first).toMatchObject({ ok: true, created: true, file: `${STATE}\\keys\\agt_1.fpkey` });
    const again = ensureFingerprintKey(STATE, 'agt_1', { files, random: (n) => new Uint8Array(n).fill(9) });
    expect(again).toMatchObject({ ok: true, created: false });
    expect(again.ok && Buffer.from(again.key).equals(Buffer.alloc(32, 7))).toBe(true);
    expect(readFingerprintKey(STATE, 'agt_1', { files })).toMatchObject({ ok: true });
    expect(w.fake.sddlOf(`${STATE}\\keys\\agt_1.fpkey`)).toBe(PRIVATE_FILE);
    w.fake.writeFile(`${STATE}\\keys\\agt_1.fpkey`, readOrEmpty(w, `${STATE}\\keys\\agt_1.fpkey`), `O:${USER_SID}D:(A;;FA;;;${USER_SID})(A;;FR;;;WD)`);
    expect(ensureFingerprintKey(STATE, 'agt_1', { files })).toMatchObject({ ok: false, reason: expect.stringContaining('can be read by Everyone') });
    expect(readFingerprintKey(STATE, 'agt_1', { files })).toMatchObject({ ok: false });
    w.fake.writeFile(`${STATE}\\keys\\agt_1.fpkey`, 'garbage', PRIVATE_FILE);
    expect(ensureFingerprintKey(STATE, 'agt_1', { files })).toMatchObject({ ok: false, reason: expect.stringContaining('is not a fingerprint key') });
    expect(readFingerprintKey(STATE, 'agt_2', { files })).toMatchObject({ ok: false, reason: expect.stringContaining('does not exist') });
    expect(ensureFingerprintKey(STATE, 'agt_3', { files, random: () => new Uint8Array(3) })).toMatchObject({ ok: false, reason: expect.stringContaining('wrong number of bytes') });
    w.fake.mkdir(`${STATE}\\keys`, `O:${USER_SID}D:(A;OICI;FA;;;${USER_SID})(A;OICI;FR;;;BU)`);
    expect(readFingerprintKey(STATE, 'agt_1', { files })).toMatchObject({ ok: false, reason: expect.stringContaining('not private') });
    const other = world();
    other.fake.mkdir(STATE, `O:${OTHER_SID}D:P(A;OICI;FA;;;${OTHER_SID})`);
    expect(ensureFingerprintKey(STATE, 'agt_1', { files: other.win.privateFiles(STATE) })).toMatchObject({ ok: false, reason: expect.stringContaining('could not be created private') });
  });

  it('file identity is the volume serial number and the file index', () => {
    const w = world();
    w.fake.writeFile(`${PROFILE}\\a`, 'x', PRIVATE_FILE);
    const id = w.win.fileIdentity(`${PROFILE}\\A`);
    expect(id).toEqual({ dev: 0x1234abcdn, ino: w.fake.node(`${PROFILE}\\a`)!.index });
    expect(w.win.fileIdentity(`${PROFILE}\\missing`)).toBeNull();
    // A program that is not there does not resolve (2.1 treats that as production).
    expect(w.win.resolveProgram('git', { Path: 'C:\\Git\\cmd' }, PROFILE, 'cmd')).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Program resolution
// ---------------------------------------------------------------------------

describe('program resolution: PATH, PATHEXT and the shell\'s own rule', () => {
  const FILE = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)';
  const DIR = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)';
  const REPO_DIR = `${PROFILE}\\repo`;
  function programs(): World {
    const w = world();
    for (const d of ['C:\\Tools', 'C:\\Git', 'C:\\Git\\cmd', 'C:\\Git\\usr', 'C:\\Git\\usr\\bin']) w.fake.mkdir(d, DIR);
    w.fake.mkdir(REPO_DIR, PROFILE_SDDL);
    w.fake.writeFile('C:\\Tools\\deploy.cmd', '@echo off', FILE);
    w.fake.writeFile('C:\\Tools\\release.ps1', 'Write-Output 1', FILE);
    w.fake.writeFile('C:\\Git\\cmd\\git.exe', 'MZ', FILE);
    w.fake.writeFile('C:\\Git\\usr\\bin\\ls.exe', 'MZ', FILE);
    return w;
  }
  const env = { Path: 'C:\\Tools;"C:\\Git\\cmd";C:\\Git\\usr\\bin;relative\\dir', PATHEXT: '.COM;.EXE;.BAT;.CMD' };

  it('PATHEXT resolution: a word without an extension finds deploy.cmd and git.exe', () => {
    const w = programs();
    expect(w.win.resolveProgram('deploy', env, REPO_DIR, 'cmd')).toBe('C:\\Tools\\deploy.cmd');
    expect(w.win.resolveProgram('git', env, REPO_DIR, 'powershell')).toBe('C:\\Git\\cmd\\git.exe');
    // Names ignore case (the path comes back as the word was written; NTFS compares it case-insensitively).
    expect(sameWindowsPath(w.win.resolveProgram('GIT', { path: env.Path, pathext: env.PATHEXT }, REPO_DIR, 'cmd')!, 'C:\\Git\\cmd\\git.exe')).toBe(true);
    // An extension PATHEXT does not list is not added; a word written with an extension is tried as written.
    expect(w.win.resolveProgram('deploy', { ...env, PATHEXT: '.EXE' }, REPO_DIR, 'cmd')).toBeNull();
    expect(w.win.resolveProgram('deploy.cmd', { ...env, PATHEXT: '.EXE' }, REPO_DIR, 'cmd')).toBe('C:\\Tools\\deploy.cmd');
    expect(w.win.resolveProgram('deploy.cmd', env, REPO_DIR, 'cmd')).toBe('C:\\Tools\\deploy.cmd');
    // PATHEXT unset: the documented default precedence (.exe, .com, .bat, .cmd).
    expect(w.win.resolveProgram('deploy', { Path: env.Path }, REPO_DIR, 'cmd')).toBe('C:\\Tools\\deploy.cmd');
  });

  it('cmd searches the current directory first; PowerShell does not', () => {
    const w = programs();
    w.fake.writeFile(`${REPO_DIR}\\git.bat`, '@echo planted', FILE);
    expect(w.win.resolveProgram('git', env, REPO_DIR, 'cmd')).toBe(`${REPO_DIR}\\git.bat`);
    expect(w.win.resolveProgram('git', env, REPO_DIR, 'powershell')).toBe('C:\\Git\\cmd\\git.exe');
    // `.\\git` names the current directory in PowerShell too.
    expect(w.win.resolveProgram('.\\git', env, REPO_DIR, 'powershell')).toBe(`${REPO_DIR}\\git.bat`);
  });

  it('PowerShell runs .ps1 scripts on PATH; Git Bash adds .exe; an unknown shell resolves nothing', () => {
    const w = programs();
    expect(w.win.resolveProgram('release', env, REPO_DIR, 'powershell')).toBe('C:\\Tools\\release.ps1');
    expect(w.win.resolveProgram('release', env, REPO_DIR, 'cmd')).toBeNull();
    expect(w.win.resolveProgram('ls', env, REPO_DIR, 'bash')).toBe('C:\\Git\\usr\\bin\\ls.exe');
    expect(w.win.resolveProgram('ls', env, REPO_DIR, 'sh')).toBe('C:\\Git\\usr\\bin\\ls.exe');
    expect(w.win.resolveProgram('deploy', env, REPO_DIR, 'unknown')).toBeNull();
  });

  it('a cmd internal command is no program; an explicit path resolves against the cwd, ~ from the profile', () => {
    const w = programs();
    expect(w.win.resolveProgram('dir', env, REPO_DIR, 'cmd')).toBeNull();
    w.fake.mkdir(`${PROFILE}\\bin`, PROFILE_SDDL);
    w.fake.writeFile(`${PROFILE}\\bin\\tool.exe`, 'MZ', FILE);
    expect(w.win.resolveProgram('~\\bin\\tool', env, REPO_DIR, 'powershell')).toBe(`${PROFILE}\\bin\\tool.exe`);
    expect(w.win.resolveProgram('..\\bin\\tool.exe', env, REPO_DIR, 'cmd')).toBe(`${PROFILE}\\bin\\tool.exe`);
    expect(w.win.resolveProgram('C:/Tools/deploy', env, REPO_DIR, 'cmd')).toBe('C:\\Tools\\deploy.cmd');
  });
});

function readOrEmpty(w: World, p: string): string {
  return w.fake.text(p) ?? '';
}

// ---------------------------------------------------------------------------
// Environment and paths
// ---------------------------------------------------------------------------

describe('environment lookup and path spellings', () => {
  it('environment lookup ignores case', () => {
    expect(windowsEnvGet({ Path: 'C:\\bin' }, 'PATH')).toBe('C:\\bin');
    expect(windowsEnvGet({ PATH: 'C:\\bin' }, 'path')).toBe('C:\\bin');
    expect(windowsEnvGet({ kubeconfig: 'x' }, 'KUBECONFIG')).toBe('x');
    expect(windowsEnvGet({ PATH: 'a', Path: 'b' }, 'path')).toBe('a');
    expect(windowsEnvGet({}, 'PATH')).toBeUndefined();
    expect(world().win.envGet({ Database_Url: 'u' }, 'DATABASE_URL')).toBe('u');
  });

  it('~ replacement ignores case, normalises the drive letter and covers the /c/Users/<name> form', () => {
    const home = 'C:\\Users\\Ada';
    expect(tildeAll('C:\\USERS\\ada\\repo', home)).toBe('~\\repo');
    expect(tildeAll('c:/users/ADA/repo/x.ts', home)).toBe('~/repo/x.ts');
    expect(tildeAll('cd /c/Users/Ada/repo && ls', home)).toBe('cd ~/repo && ls');
    expect(tildeAll('"C:\\\\Users\\\\Ada\\\\x"', home)).toBe('"~\\\\x"');
    expect(tildeAll('C:\\Users\\Ada', home)).toBe('~');
    // not a longer name, not another drive, not a WSL path
    expect(tildeAll('C:\\Users\\Adam\\x', home)).toBe('C:\\Users\\Adam\\x');
    expect(tildeAll('D:\\Users\\Ada\\x', home)).toBe('D:\\Users\\Ada\\x');
    expect(tildeAll('/mnt/c/Users/Ada/x', home)).toBe('/mnt/c/Users/Ada/x');
    expect(homeRelative('c:\\users\\ada\\work', home)).toBe('~\\work');
    expect(homeRelative('/c/Users/Ada/work', home)).toBe('~/work');
    expect(homeRelative('C:\\Users\\Ada', home)).toBe('~');
    expect(homeRelative('E:\\x', home)).toBe('E:\\x');
    expect(homeRelative('', home)).toBe('');
    expect(mentionsHome('see C:\\users\\ada\\x', home)).toBe(true);
    expect(mentionsHome('see C:\\users\\adam\\x', home)).toBe(false);
    expect(tildeValue({ a: ['C:\\Users\\ADA\\x', { b: '/c/users/ada/y' }] }, [home])).toEqual({ a: ['~\\x', { b: '~/y' }] });
    // POSIX homes are matched as before (case-sensitively)
    expect(tildeAll('/Users/ada/x', '/Users/ada')).toBe('~/x');
    expect(tildeAll('/users/ada/x', '/Users/ada')).toBe('/users/ada/x');
    expect(homeRelative('/Users/ada/x', '/Users/ada')).toBe('~/x');
  });

  it('the workspace root and cwd go out with the profile as ~, and swayantra_home only when the runtime\'s fields name it', () => {
    const home = 'C:\\Users\\Ada';
    const out = minimiseLocation({ cwd: 'C:\\elsewhere\\x', workspace_root: 'c:\\users\\ada\\work\\app', tool_input: { command: 'ls' } }, home, [home]);
    expect(out).toMatchObject({ workspace_root: '~\\work\\app', cwd: 'C:\\elsewhere\\x' });
    expect(out).not.toHaveProperty('swayantra_home');
    const named = minimiseLocation({ workspace_root: 'C:\\Users\\Ada\\app', tool_input: { command: 'type C:\\USERS\\ADA\\.env' } }, home, [home]);
    expect(named).toMatchObject({ workspace_root: '~\\app', swayantra_home: 'C:\\Users\\Ada' });
    const gitBash = minimiseLocation({ cwd: '/c/Users/Ada/x', tool_input: { command: 'cat /c/Users/Ada/.npmrc' } }, home, [home]);
    expect(gitBash).toMatchObject({ cwd: '~/x', swayantra_home: 'C:\\Users\\Ada' });
  });

  it('Windows path keys ignore case, separators, the drive letter and the Git Bash form', () => {
    expect(isWindowsPath('C:\\x')).toBe(true);
    expect(isWindowsPath('c:/x')).toBe(true);
    expect(isWindowsPath('\\\\srv\\share\\x')).toBe(true);
    expect(isWindowsPath('/c/x')).toBe(false);
    expect(isWindowsPath('/Users/a')).toBe(false);
    expect(fromGitBashPath('/c/Users/Ada/x/')).toBe('C:\\Users\\Ada\\x');
    expect(fromGitBashPath('/d')).toBe('D:\\');
    expect(fromGitBashPath('/home/ada')).toBeNull();
    expect(windowsPathKey('C:/Users//Ada/./x/../y\\')).toBe('c:\\users\\ada\\y');
    expect(windowsPathKey('C:')).toBe('c:\\');
    expect(windowsPathKey('\\\\SRV\\Share\\A')).toBe('\\\\srv\\share\\a');
    expect(windowsPathKey('relative\\x')).toBeNull();
    expect(sameWindowsPath('C:\\Users\\Ada\\.CLAUDE\\Settings.json', 'c:/users/ada/.claude/settings.json')).toBe(true);
    expect(sameWindowsPath('/c/Users/Ada', 'C:\\USERS\\ADA\\')).toBe(true);
    expect(sameWindowsPath('x', 'x')).toBe(false);
    expect(isUnderWindowsPath('C:\\Users\\Ada\\.governagents\\logs', 'c:\\users\\ada\\.governagents')).toBe(true);
    expect(isUnderWindowsPath('C:\\Users\\Ada\\.governagents', 'C:\\Users\\Ada\\.governagents')).toBe(true);
    expect(isUnderWindowsPath('C:\\Users\\Ada\\.swayantra2', 'C:\\Users\\Ada\\.governagents')).toBe(false);
    expect(isUnderWindowsPath('C:\\x', 'C:\\')).toBe(true);
    expect(isUnderWindowsPath('x', 'C:\\')).toBe(false);
    expect(windowsHomePattern('C:\\')).toBeNull();
    expect(windowsHomePattern('/Users/ada')).toBeNull();
    expect(tildeAllWindows('x', 'not a path')).toBe('x');
    expect(windowsHomeRelative('C:\\x', 'nope')).toBe('C:\\x');
    expect(mentionsWindowsHome('\\\\srv\\share\\users\\ada\\x', '\\\\SRV\\share\\Users\\Ada')).toBe(true);
    expect(tildeAllWindows('\\\\srv\\share\\users\\ada\\x', '\\\\SRV\\share\\Users\\Ada')).toBe('~\\x');
  });
});

// ---------------------------------------------------------------------------
// SDDL
// ---------------------------------------------------------------------------

describe('the SDDL reader and the two rules', () => {
  it('reads owners, protected and inherited DACLs, aliases, hex and coded rights', () => {
    const sd = parseSddl(`O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICIID;0x1200a9;;;BU)(D;;WD;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;${USER_SID})`)!;
    expect(sd.owner).toBe(SID.ADMINISTRATORS);
    expect(sd.dacl).toMatchObject({ protected: true, autoInherited: true });
    expect(sd.dacl!.aces).toEqual([
      { type: 'A', flags: ['OI', 'CI'], mask: 0x1f01ff, sid: SID.SYSTEM },
      { type: 'A', flags: ['OI', 'CI', 'ID'], mask: 0x1200a9, sid: SID.USERS },
      { type: 'D', flags: [], mask: RIGHT.WRITE_DAC, sid: SID.EVERYONE },
      { type: 'A', flags: [], mask: 0xf01ff, sid: USER_SID },
    ]);
    expect(parseSddl('O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:P')!.owner).toBe(SID.TRUSTED_INSTALLER);
    expect(parseSddl('D:NO_ACCESS_CONTROL')).toEqual({ owner: null, dacl: null });
    expect(parseSddl('O:SY')).toEqual({ owner: SID.SYSTEM, dacl: null });
    expect(parseSddl('O:LAD:(A;;FA;;;LA)')!.owner).toBe('alias:LA');
    expect(parseSddl('O:BAD:(A;;GAGRGWGX;;;BA)(A;;KAKRKWKX;;;BA)(A;;FRFWFX;;;BA)(A;;4294967295;;;BA)')!.dacl!.aces.map((a) => a.mask >>> 0)).toEqual([0xf0000000, 0xf003f, 0x1201bf, 0xffffffff]);
    // a conditional (callback) ACE with nested parentheses and quotes, and a SACL after the DACL
    const cond = parseSddl(`O:BAD:(XA;;FX;;;WD;(@User.Title == "PM (x)"))S:(AU;SA;FA;;;WD)`)!;
    expect(cond.dacl!.aces).toEqual([{ type: 'XA', flags: [], mask: 0x1200a0, sid: SID.EVERYONE }]);
    expect(parseSddl('')).toEqual({ owner: null, dacl: null });
  });

  it('refuses what it does not understand', () => {
    for (const bad of ['garbage', 'O:XYZ', 'O:BAD:(A;;ZZ;;;SY)', 'O:BAD:(A;QQ;FA;;;SY)', 'O:BAD:(A;;FA;;;not-a-sid)', 'O:BAD:(A;;FA)', 'O:BAD:(A;;FA;;;SY', 'O:BAD:X(A;;FA;;;SY)', 'O:BAO:SY', 'O:BAD:(a;;FA;;;SY)', 'O:BAD:)(', 'O:BAD:(A;;0xZZ;;;SY)', 'O:BAD:(A;;FAF;;;SY)', 'O:BAD:(A;;99999999999;;;SY)', 'O:BAD:(A;C;FA;;;SY)', 'x:BA', 'O:BA:D:', 'O:BAD:"(']) {
      expect(parseSddl(bad)).toBeNull();
    }
  });

  it('adminOnlyProblem is an allowlist; privateProblem allows the user, SYSTEM and Administrators only', () => {
    expect(adminOnlyProblem(parseSddl(ADMIN_DIR_SDDL), 'd', { requireProtected: true })).toBeNull();
    expect(adminOnlyProblem(parseSddl('O:SYD:(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;FR;;;WD)'), 'f')).toBeNull();
    expect(adminOnlyProblem(null, 'f')).toContain('could not be read');
    expect(adminOnlyProblem(parseSddl('D:(A;;FA;;;SY)'), 'f')).toContain('owned by nobody');
    expect(adminOnlyProblem(parseSddl('O:BAD:(A;;0x40;;;BU)'), 'f')).toContain('write right to BUILTIN\\Users');
    expect(adminOnlyProblem(parseSddl('O:BAD:(A;;SD;;;AU)'), 'f')).toContain('Authenticated Users');
    expect(adminOnlyProblem(parseSddl('O:BAD:(A;;WO;;;IU)'), 'f')).toContain('INTERACTIVE');
    expect(adminOnlyProblem(parseSddl('O:BAD:(A;;GA;;;OW)'), 'f')).toContain('OWNER RIGHTS');
    expect(adminOnlyProblem(parseSddl('O:BAD:(XA;;FW;;;BU;(x))'), 'f')).toContain('BUILTIN\\Users');
    expect(adminOnlyProblem(parseSddl('O:BAD:(A;;FR;;;BU)(D;;FA;;;WD)'), 'f')).toBeNull();
    expect(privateProblem(parseSddl(PRIVATE_FILE), USER_SID, 'f')).toBeNull();
    expect(privateProblem(parseSddl(`O:${USER_SID}`), USER_SID, 'f')).toContain('no DACL');
    expect(privateProblem(null, USER_SID, 'f')).toContain('could not be read');
    expect(privateProblem(parseSddl(`D:(A;;FA;;;${USER_SID})`), USER_SID, 'f')).toContain('owned by nobody');
    expect(privateDaclSddl(USER_SID, { dir: true })).toBe(`D:P(A;OICI;FA;;;${USER_SID})(A;OICI;FA;;;SY)`);
    expect(() => privateDaclSddl('ada', { dir: false })).toThrow('not a SID');
    expect(isPrivateDacl(parseSddl(`O:${USER_SID}D:(A;;FA;;;${USER_SID})`), USER_SID)).toBe(false);
    expect(isPrivateDacl(parseSddl(`O:${USER_SID}D:P(A;;FA;;;${USER_SID})(A;;FA;;;BA)`), USER_SID)).toBe(false);
    expect(isPrivateDacl(null, USER_SID)).toBe(false);
    expect(principalName('S-1-5-21-9')).toBe('S-1-5-21-9');
    expect(WRITE_RIGHTS & RIGHT.FILE_READ_DATA).toBe(0);
    expect(WRITE_RIGHTS & RIGHT.FILE_DELETE_CHILD).toBe(RIGHT.FILE_DELETE_CHILD);
  });
});

// ---------------------------------------------------------------------------
// The loader and the guard
// ---------------------------------------------------------------------------

describe('the platform loader and the Windows-suite guard', () => {
  it('macOS and Linux load no Windows layer', async () => {
    expect(await loadHostPlatform('linux')).toEqual({ ok: true, platform: null });
    expect(await loadHostPlatform('darwin')).toEqual({ ok: true, platform: null });
  });

  it('windowsTestsEnabled: true on Windows, false elsewhere, and a throw when the suites were promised on another host', () => {
    expect(windowsTestsEnabled('win32', {})).toBe(true);
    expect(windowsTestsEnabled('linux', {})).toBe(false);
    expect(() => windowsTestsEnabled('linux', { EXPECT_WINDOWS_SUITES: '1' })).toThrow('EXPECT_WINDOWS_SUITES=1');
    expect(windowsTestsEnabled('linux', { EXPECT_WINDOWS_SUITES: '0' })).toBe(false);
  });

  it('a suite that runs writes its marker where the Windows job counts them', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-markers-'));
    try {
      expect(windowsMarkerDir({ WINDOWS_SUITE_MARKERS: dir })).toBe(dir);
      expect(windowsMarkerDir({})).toMatch(/windows-suite-markers$/);
      expect(markerName('spawn tests: the compiled exe')).toBe('spawn-tests-the-compiled-exe.ran');
      const f = writeSuiteMarker('spawn tests: the compiled exe', dir);
      expect(readFileSync(f, 'utf8')).toMatch(/^\d{4}-/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('the Win32 error carries the function and the code', () => {
    const e = new Win32Error('CreateFileW(query)', WIN32_ERROR.ACCESS_DENIED);
    expect([e.name, e.op, e.code, e.message]).toEqual(['Win32Error', 'CreateFileW(query)', 5, 'CreateFileW(query) failed (Win32 error 5)']);
    // an inspect that fails (access denied) is a reason, never a throw
    const w = world();
    w.fake.open = () => { throw new Win32Error('CreateFileW(query)', WIN32_ERROR.ACCESS_DENIED); };
    expect(w.win.isAdminOnly(MACHINE)).toMatchObject({ ok: false, missing: false, reason: expect.stringContaining('cannot be read') });
    expect(w.win.isPrivateToCurrentUser(USER_CONFIG)).toMatchObject({ ok: false, reason: expect.stringContaining('cannot be read') });
    expect(w.win.privateFiles(STATE).checkFile(USER_CONFIG)).toMatchObject({ ok: false, reason: expect.stringContaining('cannot be read') });
    expect(w.win.privateFiles(STATE).checkDir(STATE)).toContain('cannot be read');
    expect(w.win.privateFiles(STATE).ensureDir(STATE)).toContain('cannot be read');
    expect(w.win.fileIdentity(USER_CONFIG)).toBeNull();
    void generateKeyPairSync;
  });
});

it('canonicalizes only the actual OS owner abbreviation, preserving both trust rules', () => {
  const user = 'S-1-5-21-1-2-3-500';
  const raw = 'O:LAD:P(A;;FA;;;LA)(A;;FA;;;SY)';
  const sd = parseSddl(canonicalizeOwnerAlias(raw, user));
  expect(privateProblem(sd, user, 'key', { secret: true })).toBeNull();
  expect(adminOnlyProblem(sd, 'key')).toContain('not SYSTEM, Administrators or TrustedInstaller');
  const other = parseSddl(canonicalizeOwnerAlias('O:LAD:P(A;;FA;;;LG)', user));
  expect(privateProblem(other, user, 'key', { secret: true })).not.toBeNull();
  expect(() => canonicalizeOwnerAlias(raw, 'LA')).toThrow();
  expect(() => canonicalizeOwnerAlias(`O:${user}D:P`, 'S-1-5-21-9-9-9-500')).toThrow();
});

describe('the built-in Administrator account, whose SID Windows writes as LA', () => {
  const admin = 'S-1-5-21-1-2-3-500';
  // What Windows returned for the state folder after setup in PowerShell on Windows Server 2025.
  const folder = 'O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;LA)';

  it('its own folder is private when Administrators own it', () => {
    const sd = parseSddl(canonicalizeOwnerAlias(folder, SID.ADMINISTRATORS, () => admin));
    expect(isPrivateDacl(sd, admin)).toBe(true);
    expect(privateProblem(sd, admin, 'folder', { secret: true })).toBeNull();
  });

  it('for any other account LA is another person', () => {
    const sd = parseSddl(canonicalizeOwnerAlias(folder, SID.ADMINISTRATORS, () => admin));
    for (const user of ['S-1-5-21-1-2-3-1001', 'S-1-5-21-9-9-9-500']) {
      expect(isPrivateDacl(sd, user)).toBe(false);
      expect(privateProblem(sd, user, 'folder', { secret: true })).not.toBeNull();
    }
    expect(adminOnlyProblem(sd, 'folder')).toContain('grants a write right');
  });

  it('when Windows cannot say who LA is, the folder is not trusted', () => {
    for (const answer of [null, '', 'LA']) {
      const text = canonicalizeOwnerAlias(folder, SID.ADMINISTRATORS, () => answer);
      expect(isPrivateDacl(parseSddl(text), admin)).toBe(false);
    }
    expect(isPrivateDacl(parseSddl(canonicalizeOwnerAlias(folder, SID.ADMINISTRATORS)), admin)).toBe(false);
  });

  it('Windows is asked only when LA is there, and no other short name changes', () => {
    let asked = 0;
    const ask = () => { asked += 1; return admin; };
    expect(canonicalizeOwnerAlias('O:BAD:P(A;;FA;;;SY)(A;;FA;;;LG)', SID.ADMINISTRATORS, ask)).toBe(`O:${SID.ADMINISTRATORS}D:P(A;;FA;;;SY)(A;;FA;;;LG)`);
    canonicalizeOwnerAlias('O:LAD:P(A;;FA;;;LA)', admin, ask);
    expect(asked).toBe(0);
    canonicalizeOwnerAlias(`O:${admin}D:P(A;;FA;;;LA)`, admin, ask);
    expect(asked).toBe(1);
  });
});
