/**
 * A fake Windows registry: `RegistryApi` over an in-memory map of hive, key (compared without
 * case, as the registry does) and value name, with a security descriptor per key, so the managed VS Code writer, the
 * Claude Code managed-source rule, `uninstall --managed` and `doctor` run on macOS and Linux. Every call is logged.
 */
import type { RegHive, RegistryApi, RegValue } from '../../src/platform/registry-windows';

/** A `Policies` key as Windows ships it: SYSTEM and Administrators full control, Users read. */
export const POLICIES_KEY_SDDL = 'O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)';
/** A key a standard user can write (what a user-made HKCU policy has, or a mis-set HKLM one). */
export const USER_WRITABLE_KEY_SDDL = 'O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KA;;;BU)';

const k = (hive: RegHive, key: string) => `${hive}\\${key.toLowerCase().replace(/\\+$/, '')}`;

export class FakeRegistry implements RegistryApi {
  readonly keys = new Map<string, { name: string; values: Map<string, { name: string; value: RegValue }>; sddl: string }>();
  readonly calls: string[] = [];
  /** A write that fails (an access-denied a standard user would get). */
  failWrites = false;

  /** Set a value as an administrator's tool would (no log). */
  seed(hive: RegHive, key: string, name: string, value: RegValue, sddl = POLICIES_KEY_SDDL): void {
    const e = this.ensure(hive, key, sddl);
    e.values.set(name.toLowerCase(), { name, value: structuredClone(value) });
  }

  private ensure(hive: RegHive, key: string, sddl = POLICIES_KEY_SDDL) {
    let e = this.keys.get(k(hive, key));
    if (!e) { e = { name: key, values: new Map(), sddl }; this.keys.set(k(hive, key), e); }
    return e;
  }

  value(hive: RegHive, key: string, name: string): RegValue | null {
    return structuredClone(this.keys.get(k(hive, key))?.values.get(name.toLowerCase())?.value ?? null);
  }

  get(hive: RegHive, key: string, name: string): RegValue | null {
    this.calls.push(`get ${hive}\\${key} ${name}`);
    return this.value(hive, key, name);
  }

  names(hive: RegHive, key: string): string[] | null {
    this.calls.push(`names ${hive}\\${key}`);
    const e = this.keys.get(k(hive, key));
    return e ? [...e.values.values()].map((v) => v.name) : null;
  }

  set(hive: 'HKLM', key: string, name: string, value: RegValue): void {
    this.calls.push(`set ${hive}\\${key} ${name}`);
    if (this.failWrites) throw Object.assign(new Error(`RegSetValueExW(${name}) failed (Win32 error 5)`), { code: 5 });
    if ((hive as string) !== 'HKLM') throw new Error('the managed install never writes HKCU');
    this.ensure(hive, key).values.set(name.toLowerCase(), { name, value: structuredClone(value) });
  }

  delete(hive: 'HKLM', key: string, name: string): boolean {
    this.calls.push(`delete ${hive}\\${key} ${name}`);
    return this.keys.get(k(hive, key))?.values.delete(name.toLowerCase()) ?? false;
  }

  deleteKeyIfEmpty(hive: 'HKLM', key: string): boolean {
    this.calls.push(`deleteKey ${hive}\\${key}`);
    const e = this.keys.get(k(hive, key));
    if (!e || e.values.size > 0) return false;
    const prefix = `${k(hive, key)}\\`;
    if ([...this.keys.keys()].some((x) => x.startsWith(prefix))) return false;
    return this.keys.delete(k(hive, key));
  }

  keySddl(hive: RegHive, key: string): string | null {
    return this.keys.get(k(hive, key))?.sddl ?? null;
  }

  setKeySddl(hive: RegHive, key: string, sddl: string): void {
    this.ensure(hive, key).sddl = sddl;
  }
}
