/**
 * The macOS keychain, read and deleted by this process itself.
 *
 * `store.ts` adds the login item with `security add-generic-password -T <this binary>`, so the
 * item's access list trusts only the signed `swayantra` binary (by its code signature) and no
 * other program, `/usr/bin/security` included. Reading it through `security
 * find-generic-password` would therefore make macOS ask the user every time ("security wants to
 * use your confidential information"). This module calls the Security framework from the binary's
 * own process instead (`bun:ffi`), so the trusted binary reads and deletes its item silently and
 * any other program that reads the item directly gets the system prompt. This is not isolation
 * from the same user: any process of that user can start the binary with `BUN_BE_BUN=1` or
 * `BUN_OPTIONS=--preload …` (read by the Bun runtime before this code runs) and run its own code,
 * these same calls included, inside the trusted binary with no prompt (`store.ts`,
 * `isolation: 'code-signature-bypassable'`).
 *
 * It uses the legacy keychain calls (`SecKeychainFindGenericPassword`, `SecKeychainItemDelete`),
 * which match items made by `security add-generic-password` by service and account. It is loaded
 * only on macOS and only when `bun:ffi` is available; `store.ts` falls back to the `security`
 * tool otherwise (which then prompts). Behaviour against a real keychain is checked on a signed
 * build (the runbook); the unit tests use a fake.
 */

export type NativeFindResult = { status: 'found'; data: Uint8Array } | { status: 'not-found' } | { status: 'error'; code: number };
export type NativeDeleteResult = { status: 'deleted' } | { status: 'not-found' } | { status: 'error'; code: number };

/** The two calls `store.ts` needs from the Security framework. */
export interface MacKeychainNative {
  find(service: string, account: string): NativeFindResult;
  delete(service: string, account: string): NativeDeleteResult;
}

/** `errSecItemNotFound`. */
export const ERR_SEC_ITEM_NOT_FOUND = -25300;

const SECURITY_FRAMEWORK = '/System/Library/Frameworks/Security.framework/Security';
const CORE_FOUNDATION = '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation';

/** The parts of `bun:ffi` this module uses; tests pass a fake. */
export type FfiModule = Pick<typeof import('bun:ffi'), 'dlopen' | 'ptr' | 'toArrayBuffer'>;

/**
 * The Security framework through `bun:ffi`, or null when this is not macOS or FFI cannot load.
 * `loadFfi` is a test seam (default: `import('bun:ffi')`).
 */
export async function loadMacKeychainNative(platform: NodeJS.Platform = process.platform, loadFfi: () => Promise<FfiModule> = () => import('bun:ffi')): Promise<MacKeychainNative | null> {
  if (platform !== 'darwin') return null;
  try {
    const ffi = await loadFfi();
    const sec = ffi.dlopen(SECURITY_FRAMEWORK, {
      SecKeychainFindGenericPassword: { args: ['ptr', 'u32', 'ptr', 'u32', 'ptr', 'ptr', 'ptr', 'ptr'], returns: 'i32' },
      SecKeychainItemFreeContent: { args: ['ptr', 'ptr'], returns: 'i32' },
      SecKeychainItemDelete: { args: ['ptr'], returns: 'i32' },
    });
    const cf = ffi.dlopen(CORE_FOUNDATION, { CFRelease: { args: ['ptr'], returns: 'void' } });

    /** One lookup. With `wantData`, the password bytes are copied out and freed; with `wantItem`, the item ref is returned (release it). */
    const lookup = (service: string, account: string, wantData: boolean, wantItem: boolean) => {
      const s = Buffer.from(service, 'utf8');
      const a = Buffer.from(account, 'utf8');
      const length = new Uint32Array(1);
      const data = new BigUint64Array(1);
      const item = new BigUint64Array(1);
      const status = sec.symbols.SecKeychainFindGenericPassword(null, s.length, ffi.ptr(s), a.length, ffi.ptr(a), wantData ? ffi.ptr(length) : null, wantData ? ffi.ptr(data) : null, wantItem ? ffi.ptr(item) : null) as number;
      let bytes: Uint8Array | null = null;
      if (status === 0 && wantData && data[0]) {
        const p = Number(data[0]) as unknown as Parameters<typeof ffi.toArrayBuffer>[0];
        bytes = new Uint8Array(length[0]!);
        if (length[0]) bytes.set(new Uint8Array(ffi.toArrayBuffer(p, 0, length[0])));
        sec.symbols.SecKeychainItemFreeContent(null, p);
      }
      return { status, bytes, item: status === 0 && wantItem && item[0] ? (Number(item[0]) as unknown as Parameters<typeof ffi.toArrayBuffer>[0]) : null };
    };

    return {
      find(service, account) {
        const r = lookup(service, account, true, false);
        if (r.status === ERR_SEC_ITEM_NOT_FOUND) return { status: 'not-found' };
        if (r.status !== 0) return { status: 'error', code: r.status };
        return { status: 'found', data: r.bytes ?? new Uint8Array() };
      },
      delete(service, account) {
        const r = lookup(service, account, false, true);
        if (r.status === ERR_SEC_ITEM_NOT_FOUND) return { status: 'not-found' };
        if (r.status !== 0 || !r.item) return { status: 'error', code: r.status };
        try {
          const deleted = sec.symbols.SecKeychainItemDelete(r.item) as number;
          return deleted === 0 ? { status: 'deleted' } : { status: 'error', code: deleted };
        } finally {
          cf.symbols.CFRelease(r.item);
        }
      },
    };
  } catch {
    return null;
  }
}
