/**
 * The CLI login in Windows Credential Manager ("CLI token on Windows", and
 * the file's `CredentialStore`): a generic credential written with `CredWriteW`, read with `CredReadW`,
 * found with `CredEnumerateW` and removed with `CredDeleteW` (`advapi32`; learn.microsoft.com/windows/win32/api/wincred,
 * read 2026-10-20).
 *
 *   - **One login per OS account**, as on macOS and Linux. The target name carries the API base and the user the
 *     login belongs to, `dev.swayantra.cli:<apiBase origin>:<email>` (the spec's "the target name includes the API base
 *     and the user"), so Credential Manager shows which login it is. A write first deletes every Govern Agents target
 *     (found with the documented `<prefix>*` filter), then writes the new one, so a read finds at most one.
 *   - **Type and persistence**: `CRED_TYPE_GENERIC`, persisted `CRED_PERSIST_LOCAL_MACHINE` ("for all subsequent logon
 *     sessions on this same computer"; not `CRED_PERSIST_ENTERPRISE`, which roams with the profile). The blob is the
 *     login's ASCII-only JSON (`asciiJson`), at most `CRED_MAX_CREDENTIAL_BLOB_SIZE` (5 × 512 bytes); a larger one is
 *     refused, never cut.
 *   - **Isolation: none from the same user.** Any process running as the developer, the coding agent included, can
 *     read the credential (`CredReadW` needs no prompt), exactly as with Secret Service on Linux. The Windows
 *     Credential Manager protects it from other accounts on the machine only. `docs/dev/cli-identity.md` and
 *     `docs/dev/windows.md` say so.
 *
 * Pure TypeScript over an injected `CredManApi`; `./credman-ffi.ts` implements it with `bun:ffi`, loaded by dynamic
 * import on `win32` only (`loadCredManApi`), so the coverage measured on Linux is not diluted and the tests run the
 * adapter against a fake (`packages/cli/test/credman-windows.test.ts`). Open source (`packages/cli`).
 */
import { asciiJson, CredentialStoreError, parseStoredLogin, type CredentialStore, type StoredCliLogin } from '../credentials/store';

/** The target-name prefix of every Govern Agents CLI login (`CredEnumerateW` filter: `<prefix>*`). */
export const CREDMAN_TARGET_PREFIX = 'dev.swayantra.cli:';
/** `CRED_MAX_CREDENTIAL_BLOB_SIZE` (wincred.h): 5 * 512 bytes. */
export const CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512;
/** `CRED_MAX_GENERIC_TARGET_NAME_LENGTH` (wincred.h), in characters. */
export const CRED_MAX_GENERIC_TARGET_NAME_LENGTH = 32767;
/** `CRED_MAX_USERNAME_LENGTH` (wincred.h): 513 characters. */
export const CRED_MAX_USERNAME_LENGTH = 513;
/** The comment Credential Manager shows. */
export const CREDMAN_COMMENT = 'Govern Agents CLI login (governagents init); governagents logout removes it';

/** One generic credential as the adapter writes and reads it. */
export interface CredManCredential {
  target: string;
  userName: string;
  comment: string;
  blob: Uint8Array;
}

/** The Credential Manager calls the store makes, `CRED_TYPE_GENERIC` only. */
export interface CredManApi {
  /** `CredWriteW` with `CRED_PERSIST_LOCAL_MACHINE`; replaces a credential with the same target. Throws on failure. */
  write(cred: CredManCredential): void;
  /** `CredReadW`: null when there is none (`ERROR_NOT_FOUND`); throws on any other failure. */
  read(target: string): CredManCredential | null;
  /** `CredEnumerateW` with a `<prefix>*` filter: the target names (an empty list on `ERROR_NOT_FOUND`). */
  list(prefix: string): string[];
  /** `CredDeleteW`: false when there was none (`ERROR_NOT_FOUND`); throws on any other failure. */
  delete(target: string): boolean;
}

/** The target name for a login: the prefix, the API base's origin and the account that approved it. */
export function credmanTarget(login: Pick<StoredCliLogin, 'apiBase' | 'user'>): string {
  let origin: string;
  try { origin = new URL(login.apiBase).origin; } catch { throw new Error(`the login's apiBase is not a URL (${JSON.stringify(login.apiBase.slice(0, 80))})`); }
  const user = login.user?.email ?? 'default';
  const target = `${CREDMAN_TARGET_PREFIX}${origin}:${user}`;
  if (/[\0\r\n]/.test(target) || target.length > CRED_MAX_GENERIC_TARGET_NAME_LENGTH) throw new Error('the login cannot be named as a Credential Manager target');
  return target;
}

export class WindowsCredentialManagerStore implements CredentialStore {
  readonly backend = 'windows-credential-manager' as const;
  /** Credential Manager gives no isolation from the same user (5.3). */
  readonly isolation = 'none' as const;
  constructor(private readonly api: CredManApi) {}

  private targets(): string[] {
    try {
      return this.api.list(CREDMAN_TARGET_PREFIX).filter((t) => t.startsWith(CREDMAN_TARGET_PREFIX)).sort();
    } catch (e) {
      throw new CredentialStoreError(`Windows Credential Manager could not list the Govern Agents login (${(e as Error).message})`, this.backend);
    }
  }

  async read(): Promise<StoredCliLogin | null> {
    const targets = this.targets();
    if (targets.length === 0) return null;
    if (targets.length > 1) throw new CredentialStoreError(`Windows Credential Manager holds ${targets.length} Govern Agents logins (${targets.join(', ')}); run governagents logout, then governagents init`, this.backend);
    let cred: CredManCredential | null;
    try { cred = this.api.read(targets[0]!); } catch (e) {
      throw new CredentialStoreError(`Windows Credential Manager refused to read the Govern Agents login (${(e as Error).message})`, this.backend);
    }
    if (!cred) return null;
    const login = parseStoredLogin(Buffer.from(cred.blob).toString('utf8'));
    // A credential whose name does not match what it holds was not written by this store: never used.
    if (login && credmanTarget(login) !== cred.target) throw new CredentialStoreError(`the Credential Manager item ${cred.target} does not hold the login its name says; run governagents logout, then governagents init`, this.backend);
    return login;
  }

  async write(login: StoredCliLogin): Promise<void> {
    const target = credmanTarget(login);
    const blob = Buffer.from(asciiJson(login), 'utf8');
    if (blob.length > CRED_MAX_CREDENTIAL_BLOB_SIZE) throw new CredentialStoreError(`the Govern Agents login is ${blob.length} bytes, more than Credential Manager keeps (${CRED_MAX_CREDENTIAL_BLOB_SIZE})`, this.backend);
    const userName = (login.user?.email ?? 'default').slice(0, CRED_MAX_USERNAME_LENGTH);
    // One login per account: every other Govern Agents target goes first.
    for (const t of this.targets()) if (t !== target) this.deleteTarget(t);
    try {
      this.api.write({ target, userName, comment: CREDMAN_COMMENT, blob });
    } catch (e) {
      throw new CredentialStoreError(`Windows Credential Manager refused to store the Govern Agents login (${(e as Error).message})`, this.backend);
    } finally {
      blob.fill(0);
    }
  }

  private deleteTarget(target: string): boolean {
    try { return this.api.delete(target); } catch (e) {
      throw new CredentialStoreError(`Windows Credential Manager refused to delete ${target} (${(e as Error).message})`, this.backend);
    }
  }

  async delete(): Promise<boolean> {
    let any = false;
    for (const t of this.targets()) if (this.deleteTarget(t)) any = true;
    return any;
  }
}

/** The Credential Manager calls through `bun:ffi` (`./credman-ffi.ts`), loaded on `win32` only; null when they do not load. */
export async function loadCredManApi(os: string = process.platform): Promise<CredManApi | null> {
  // Only on a Windows host: nothing on macOS or Linux evaluates the FFI module (the coverage floor rule).
  if (os !== 'win32' || process.platform !== 'win32') return null;
  try {
    const ffi = await import('./credman-ffi');
    return ffi.loadCredManFfi();
  } catch {
    return null;
  }
}
