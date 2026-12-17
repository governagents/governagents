/**
 * Where a Windows managed install puts things, the DACLs it gives them, which accounts it enrolls and the sign-in task.
 *
 *   Both roots come from the known folders (`FOLDERID_ProgramFiles`, `FOLDERID_ProgramData`), never the environment.
 * Every DACL is protected (inheritance off) and every one passes the `isAdminOnly` (`adminOnlyProblem`): only
 * SYSTEM, Administrators and TrustedInstaller hold a write-type right, and the owner is Administrators.
 *
 * One key per account **and runtime** (the step text says `keys\<SID>.key`, one per account): the control plane keeps
 * one agent per OS account, machine and runtime (5.3, 5.7.2), and `agent_keys` refuses one public key on two agents
 * (its unique tenant and fingerprint index), so the POSIX layout `keys/<uid>/<runtime>.pem` is kept in its Windows form.
 *
 * Pure: no I/O. Open source (`packages/cli`).
 */
import * as nodePath from 'node:path';
import { ADMIN_ONLY_DIR_SDDL, SID } from '../platform/windows-acl';
import { OS_USER_RE } from './accounts';

const W = nodePath.win32;

/** The folder name under both known folders. */
export const MANAGED_FOLDER = 'GovernAgents';
/** The binary's file name in `<ProgramFiles>\GovernAgents\`. */
export const MANAGED_EXE = 'governagents.exe';
/** The sign-in task (Task Scheduler path), which enrolls accounts that sign in after the install. */
export const ENROLL_TASK_NAME = '\\GovernAgents\\EnrollNewAccounts';

export interface WindowsManagedLayout {
  programFiles: string;
  programData: string;
  binaryDir: string;
  binary: string;
  stateDir: string;
  config: string;
  fleetToken: string;
  machineId: string;
  /** The last enrollment run's outcome per account (for `doctor`); readable by Users, holds no secret. */
  enrollStatus: string;
  lock: string;
  keysDir: string;
  quarantine: string;
  /** What the managed install moved to the quarantine folder, and from where (readable by Users: `doctor` reports it). */
  quarantineRecord: string;
  /** The runtimes' managed files as they were before the first change (`backups\<runtime>\`), administrators only. */
  backupsDir: string;
  /** The managed writers' locks. */
  locksDir: string;
  /** The workspace's VS Code coverage options the last enrolling run received (the file, on Windows). */
  vscodeCoverage: string;
  /** The SHA-256 of the binary this install put in place (the one the deployment pinned), for `doctor`. */
  binaryRecord: string;
  /** The sign-in task's definition while it is registered (removed afterwards). */
  taskXml: string;
}

export function windowsManagedLayout(programFiles: string, programData: string): WindowsManagedLayout {
  const binaryDir = W.join(programFiles, MANAGED_FOLDER);
  const stateDir = W.join(programData, MANAGED_FOLDER);
  return {
    programFiles,
    programData,
    binaryDir,
    binary: W.join(binaryDir, MANAGED_EXE),
    stateDir,
    config: W.join(stateDir, 'config.json'),
    fleetToken: W.join(stateDir, 'fleet-token'),
    machineId: W.join(stateDir, 'machine-id'),
    enrollStatus: W.join(stateDir, 'enroll-status.json'),
    lock: W.join(stateDir, 'install.lock'),
    keysDir: W.join(stateDir, 'keys'),
    quarantine: W.join(stateDir, 'quarantine'),
    quarantineRecord: W.join(stateDir, 'quarantine.json'),
    backupsDir: W.join(stateDir, 'backups'),
    locksDir: W.join(stateDir, 'locks'),
    vscodeCoverage: W.join(stateDir, 'vscode-coverage.json'),
    binaryRecord: W.join(stateDir, 'binary.json'),
    taskXml: W.join(stateDir, 'enroll-task.xml'),
  };
}

export const accountKeyDir = (l: WindowsManagedLayout, sid: string): string => W.join(l.keysDir, sid);
export const accountKeyPath = (l: WindowsManagedLayout, sid: string, runtime: string): string => W.join(l.keysDir, sid, `${runtime}.key`);
export const pendingKeyPath = (l: WindowsManagedLayout, sid: string, runtime: string): string => W.join(l.keysDir, sid, `.pending-${runtime}.key`);

/* ------------------------------------------------------------------ DACLs */

const TI = SID.TRUSTED_INSTALLER;
/** `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`: read and execute (list and traverse on a folder). */
const READ_EXECUTE = '0x1200a9';
const SID_RE = /^S-1-\d+(?:-\d+)+$/;

/** `<ProgramFiles>\GovernAgents\`: full control for SYSTEM, Administrators and TrustedInstaller, read and execute for Users. */
export const BINARY_DIR_SDDL = `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${TI})(A;OICI;${READ_EXECUTE};;;BU)`;
/** `governagents.exe` (and a `.old-*` copy): the same principals, set on the file itself. */
export const BINARY_FILE_SDDL = `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;${TI})(A;;${READ_EXECUTE};;;BU)`;
/** `<ProgramData>\GovernAgents\`: the administrator-only folder (`ADMIN_ONLY_DIR_SDDL`). */
export const STATE_DIR_SDDL = ADMIN_ONLY_DIR_SDDL;
/** `config.json` and `enroll-status.json`: every account's hook reads the first; neither holds a secret. */
export const PUBLIC_FILE_SDDL = `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;${READ_EXECUTE};;;BU)`;
/** The fleet token, the machine id, the lock, a key before the control plane holds it: the Windows form of root-only 0600. */
export const SECRET_FILE_SDDL = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)';
/** `keys\`: listed by Users (the names are SIDs), its ACEs for Users not inherited by what is inside. */
export const KEYS_DIR_SDDL = `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;${READ_EXECUTE};;;BU)`;
/** `quarantine\`: only SYSTEM and Administrators can read it. */
export const QUARANTINE_DIR_SDDL = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';
/** `backups\` and `locks\`: SYSTEM and Administrators only (a backup can hold an organization's settings). */
export const PRIVATE_DIR_SDDL = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';
/**
 * A runtime's managed folder the installer creates or re-secures (`<ProgramData>\Cursor`, Copilot's `policy.d`,
 * `<ProgramFiles>\ClaudeCode\managed-settings.d`, the VS Code marketplace): the administrator-only folder, read and
 * execute for Users (the runtime runs as the developer), so it passes `isAdminOnly`.
 */
export const RUNTIME_DIR_SDDL = ADMIN_ONLY_DIR_SDDL;
/** A runtime's managed file: SYSTEM and Administrators full control, Users read and execute (PUBLIC_FILE_SDDL). */
export const RUNTIME_FILE_SDDL = `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;${READ_EXECUTE};;;BU)`;

function sidOrThrow(sid: string): string {
  if (!SID_RE.test(sid)) throw new Error(`not a SID: ${JSON.stringify(sid.slice(0, 80))}`);
  return sid;
}

/** `keys\<SID>\`: the account may list its own folder; nothing it holds inherits that. */
export const accountKeyDirSddl = (sid: string): string => `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;${READ_EXECUTE};;;${sidOrThrow(sid)})`;
/**
 * An account's key: full control for SYSTEM and Administrators, read (`FILE_GENERIC_READ`) for that account's SID only,
 * the Windows form of 5.7.2's "readable by that account and not writable by it". No other user or group gets any right.
 */
export const accountKeySddl = (sid: string): string => `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;${sidOrThrow(sid)})`;

/* --------------------------------------------------------------- accounts */

/** Local and Active Directory accounts (`S-1-5-21-<domain>-<rid>`). */
const LOCAL_OR_AD_RE = /^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$/;
/** Entra ID accounts on an Entra-joined device (`S-1-12-1-…`). */
const ENTRA_RE = /^S-1-12-1-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$/;
/** The well-known service and system SIDs a profile may exist for (SYSTEM, LocalService, NetworkService, services, Window Manager and font drivers). */
const SKIPPED = [/^S-1-5-18$/, /^S-1-5-19$/, /^S-1-5-20$/, /^S-1-5-80-/, /^S-1-5-90-/, /^S-1-5-96-/];

export type SidClass = 'local-or-ad' | 'entra' | 'well-known' | 'other';

/** What kind of account a profile's SID is. */
export function sidClass(sid: string): SidClass {
  if (SKIPPED.some((r) => r.test(sid))) return 'well-known';
  if (LOCAL_OR_AD_RE.test(sid)) return 'local-or-ad';
  if (ENTRA_RE.test(sid)) return 'entra';
  return 'other';
}

/** Whether a profile's account is enrolled: a local, Active Directory or Entra ID user, never a service or system SID. */
export const enrollableSid = (sid: string): boolean => {
  const c = sidClass(sid);
  return c === 'local-or-ad' || c === 'entra';
};

/**
 * The OS user name sent at enrollment (5.7.1): the down-level logon name `DOMAIN\name` (`LookupAccountSidW`'s
 * domain is the computer's name for a local account, `AzureAD` for an Entra ID one), so a local `jane` and
 * `CORP\jane` on one machine stay two agents. Never the SID. Null when it is not a name the control plane takes.
 */
export function osUserName(a: { name: string; domain: string }): string | null {
  const name = a.name.trim();
  const domain = a.domain.trim();
  const full = domain ? `${domain}\\${name}` : name;
  return name !== '' && OS_USER_RE.test(full) ? full : null;
}

/* ------------------------------------------------------------- sign-in task */

const xmlText = (s: string): string => {
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(s)) throw new Error('the task definition cannot hold control characters');
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
};

/**
 * The sign-in task in Task Scheduler's XML schema (learn.microsoft.com/windows/win32/taskschd/task-scheduler-schema,
 * read 2026-10-20): a `LogonTrigger` with no `UserId` (any user's sign-in), run as SYSTEM (`S-1-5-18`) with the
 * highest privileges, one instance at a time, a ten-minute limit, and the quoted machine-wide binary with
 * `install --managed --enroll-new`, which reads the stored fleet token: no token is on its command line.
 */
export function enrollTaskXml(binary: string): string {
  if (!W.isAbsolute(binary) || /["\0\r\n]/.test(binary)) throw new Error(`${binary} cannot be the task's program`);
  return [
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '  <RegistrationInfo>',
    '    <Author>Govern Agents managed install</Author>',
    '    <Description>Enrolls a Govern Agents agent for each account that signs in to this machine after the managed install (governagents install --managed --enroll-new). Uses the stored fleet token; a revoked or expired token stops new enrollments, and governagents doctor says why.</Description>',
    `    <URI>${xmlText(ENROLL_TASK_NAME)}</URI>`,
    '  </RegistrationInfo>',
    '  <Triggers>',
    '    <LogonTrigger>',
    '      <Enabled>true</Enabled>',
    '    </LogonTrigger>',
    '  </Triggers>',
    '  <Principals>',
    '    <Principal id="LocalSystem">',
    '      <UserId>S-1-5-18</UserId>',
    '      <RunLevel>HighestAvailable</RunLevel>',
    '    </Principal>',
    '  </Principals>',
    '  <Settings>',
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>',
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>',
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>',
    '    <AllowHardTerminate>true</AllowHardTerminate>',
    '    <StartWhenAvailable>false</StartWhenAvailable>',
    '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>',
    '    <AllowStartOnDemand>true</AllowStartOnDemand>',
    '    <Enabled>true</Enabled>',
    '    <Hidden>false</Hidden>',
    '    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>',
    '    <Priority>7</Priority>',
    '  </Settings>',
    '  <Actions Context="LocalSystem">',
    '    <Exec>',
    `      <Command>${xmlText(`"${binary}"`)}</Command>`,
    '      <Arguments>install --managed --enroll-new</Arguments>',
    '    </Exec>',
    '  </Actions>',
    '</Task>',
    '',
  ].join('\r\n');
}

/** The task file's bytes: UTF-16LE with a byte-order mark, as its declaration says. */
export const enrollTaskBytes = (xml: string): Uint8Array => new Uint8Array(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, 'utf16le')]));
