/**
 * The Windows registry, as the managed install and `doctor` use it: the VS Code policies the
 * installer writes under `HKLM\Software\Policies\Microsoft\VSCode` (the `windowsRegistry`), and the policy keys it
 * and `doctor` read (Claude Code's `HKLM` and `HKCU\SOFTWARE\Policies\ClaudeCode` value `Settings`, VS Code's `HKCU`
 * values). The calls are injected (`RegistryApi`): `./registry-ffi.ts` makes them with `bun:ffi` on a Windows host
 * (`RegGetValueW`, `RegEnumValueW`, `RegCreateKeyExW`, `RegSetValueExW`, `RegDeleteKeyValueW`, `RegDeleteKeyExW`,
 * `RegGetKeySecurity`, all with `KEY_WOW64_64KEY`), the tests with a fake (`test/helpers/fake-registry.ts`).
 *
 * The installer never writes `HKCU`: a standard user can change it. A value the installer writes is recorded with what
 * the value was before (its type and data, or absent), so `uninstall --managed` puts back exactly what it replaced.
 *
 * Pure. Open source (`packages/cli`).
 */
import { grants, parseSddl, principalName, RIGHT, SID, type SecurityDescriptor } from './windows-acl';

export type RegHive = 'HKLM' | 'HKCU';

/** A registry value as `RegGetValueW` gives it (`REG_EXPAND_SZ` is read without expansion). */
export type RegValue =
  | { type: 'REG_SZ'; data: string }
  | { type: 'REG_EXPAND_SZ'; data: string }
  | { type: 'REG_MULTI_SZ'; data: string[] }
  | { type: 'REG_DWORD'; data: number }
  | { type: 'REG_QWORD'; data: string }
  | { type: 'REG_BINARY'; data: string };

export interface RegistryApi {
  /** `RegGetValueW` with `RRF_NOEXPAND`: the value, or null when the key or the value does not exist. */
  get(hive: RegHive, key: string, name: string): RegValue | null;
  /** `RegEnumValueW`: the value names under the key, or null when the key does not exist. */
  names(hive: RegHive, key: string): string[] | null;
  /** `RegCreateKeyExW` (the key and any missing parent) and `RegSetValueExW`. `HKLM` only. */
  set(hive: 'HKLM', key: string, name: string, value: RegValue): void;
  /** `RegDeleteKeyValueW`: false when the value was not there. */
  delete(hive: 'HKLM', key: string, name: string): boolean;
  /** `RegDeleteKeyExW` of the key when it holds no value and no subkey; false otherwise (or when it is missing). */
  deleteKeyIfEmpty(hive: 'HKLM', key: string): boolean;
  /** `RegGetKeySecurity` (owner and DACL) as SDDL; null when the key does not exist. */
  keySddl(hive: RegHive, key: string): string | null;
}

/** The registry rights that change a key: set a value, create a subkey or a link, delete, and change its DACL or owner. */
export const KEY_WRITE_RIGHTS = 0x2 | 0x4 | 0x20 | RIGHT.DELETE | RIGHT.WRITE_DAC | RIGHT.WRITE_OWNER | RIGHT.GENERIC_WRITE | RIGHT.GENERIC_ALL;
const ADMINS: ReadonlySet<string> = new Set([SID.SYSTEM, SID.ADMINISTRATORS, SID.TRUSTED_INSTALLER]);

/**
 * Why a key is not one only administrators can change, or null: only SYSTEM, Administrators and TrustedInstaller may
 * hold a write-type registry right (`KEY_SET_VALUE`, `KEY_CREATE_SUB_KEY`, `KEY_CREATE_LINK`, `DELETE`, `WRITE_DAC`,
 * `WRITE_OWNER` or a generic write). Unlike a file, the owner is not checked: the `Policies` keys are owned by SYSTEM
 * or Administrators by default, and an owner other than those already shows up as `WRITE_DAC` only through its ACEs.
 */
export function keyWriteProblem(sd: SecurityDescriptor | null, where: string): string | null {
  if (!sd) return `${where}: its security descriptor could not be read`;
  if (!sd.dacl) return `${where} has no DACL, so everyone can change it`;
  for (const ace of sd.dacl.aces) {
    if (!grants(ace) || (ace.mask & KEY_WRITE_RIGHTS) === 0) continue;
    if (!ADMINS.has(ace.sid)) return `${where} grants a write right to ${principalName(ace.sid)}${ace.flags.includes('ID') ? ' (inherited)' : ''}`;
  }
  if (sd.owner && !ADMINS.has(sd.owner)) return `${where} is owned by ${principalName(sd.owner)}, who can change its permissions`;
  return null;
}

/** `keyWriteProblem` for a key by its SDDL. */
export const keySddlProblem = (sddl: string | null, where: string): string | null => (sddl === null ? `${where} does not exist` : keyWriteProblem(parseSddl(sddl), where));

/** Whether two registry values are the same type and data. */
export function regValueEqual(a: RegValue | null, b: RegValue | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.type !== b.type) return false;
  if (Array.isArray(a.data) || Array.isArray(b.data)) return Array.isArray(a.data) && Array.isArray(b.data) && a.data.length === b.data.length && a.data.every((x, i) => x === (b.data as string[])[i]);
  return a.data === b.data;
}

/** A value for a message (`REG_DWORD 1`, `REG_MULTI_SZ ["{…}"]`). */
export function regValueText(v: RegValue | null): string {
  if (v === null) return 'not set';
  return `${v.type} ${typeof v.data === 'number' ? String(v.data) : JSON.stringify(v.data)}`;
}

/** `HKLM\Software\…` as one line. */
export const regPath = (hive: RegHive, key: string, name?: string): string => `${hive}\\${key}${name ? ` (value ${name})` : ''}`;

/** The registry value as the string VS Code's policy watcher reads (REG_SZ, or REG_MULTI_SZ joined with newlines), else null. */
export function regString(v: RegValue | null): string | null {
  if (!v) return null;
  if (v.type === 'REG_SZ' || v.type === 'REG_EXPAND_SZ') return v.data;
  if (v.type === 'REG_MULTI_SZ') return v.data.join('\n');
  return null;
}
