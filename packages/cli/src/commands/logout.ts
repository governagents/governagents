/**
 * `governagents logout`: revoke this machine's CLI login on the
 * server (`POST /t/{slug}/api/v1/cli/session/revoke`) and delete it from the keychain (and from
 * `~/.swayantra/credentials.json`, if a `--allow-file-credentials` login is there).
 *
 *   - Signed out already: says so, exit 0.
 *   - Revoked on the server (or the server no longer knew the login): deleted locally, exit 0.
 *   - The server could not be reached or refused for another reason: deleted locally anyway, and
 *     exit 1 with how to revoke it from the console (Settings, Security, under Command line sign ins), because a copy of the
 *     token elsewhere would stay valid until it expires.
 *
 * Run from inside a governed agent session it is `agent.self-tamper`. It is loaded by
 * the dispatcher with `import()`, outside the hook's start-up.
 */
import * as path from 'node:path';
import { CliApiClient, fileRefreshLock, type CliApiClientOptions } from '../api/client';
import { existingCredentialStores, userStateDir, type CredentialStore, type OpenCredentialStoreOptions, type StoredCliLogin } from '../credentials/store';

export interface LogoutOptions {
  stores: CredentialStore[];
  /** Builds the API client for the store that holds the login. */
  client?: (store: CredentialStore) => Pick<CliApiClient, 'revokeSession'>;
  clientOptions?: Omit<CliApiClientOptions, 'store'>;
  write?: (line: string) => void;
  warn?: (line: string) => void;
}

export interface LogoutResult {
  code: 0 | 1;
  /** null: there was no login to revoke. */
  serverRevoked: boolean | null;
  deletedFrom: string[];
}

export async function logout(opts: LogoutOptions): Promise<LogoutResult> {
  const write = opts.write ?? ((l: string) => process.stdout.write(`${l}\n`));
  const warn = opts.warn ?? ((l: string) => process.stderr.write(`${l}\n`));
  let holder: { store: CredentialStore; login: StoredCliLogin } | null = null;
  for (const store of opts.stores) {
    try {
      const login = await store.read();
      if (login) { holder = { store, login }; break; }
    } catch (err) {
      warn(`Could not read the login from ${store.backend}: ${(err as Error).message}`);
    }
  }
  if (!holder) {
    write('Not signed in: no Govern Agents CLI login on this machine.');
    return { code: 0, serverRevoked: null, deletedFrom: [] };
  }

  let serverRevoked: boolean | null = null;
  let failure: string | null = null;
  try {
    const client = opts.client ? opts.client(holder.store) : new CliApiClient({ ...opts.clientOptions, store: holder.store });
    serverRevoked = (await client.revokeSession()).revoked;
  } catch (err) {
    failure = (err as Error).message;
  }

  const deletedFrom: string[] = [];
  for (const store of opts.stores) {
    try {
      if (await store.delete()) deletedFrom.push(store.backend);
    } catch (err) {
      warn(`Could not delete the login from ${store.backend}: ${(err as Error).message}`);
    }
  }
  const who = `${holder.login.user?.email ?? 'your account'} in ${holder.login.tenant.name ?? holder.login.tenant.slug}`;
  if (failure !== null) {
    warn(`Removed the CLI login for ${who} from this machine, but the server did not confirm the revocation: ${failure}`);
    warn(`Revoke it in the console: Settings, Security, under Command line sign ins (${holder.login.apiBase}/t/${holder.login.tenant.slug}/admin/security).`);
    return { code: 1, serverRevoked: null, deletedFrom };
  }
  write(serverRevoked ? `Signed out: the CLI login for ${who} is revoked and removed from this machine.` : `Signed out: the CLI login for ${who} was already revoked or expired; removed it from this machine.`);
  return { code: 0, serverRevoked, deletedFrom };
}

/** The dispatcher's entry: `governagents logout`. */
export async function logoutMain(_argv: string[], storeOptions: OpenCredentialStoreOptions = {}): Promise<number> {
  const stores = await existingCredentialStores(storeOptions);
  const lock = fileRefreshLock(path.join(userStateDir(storeOptions.home), 'refresh.lock'));
  return (await logout({ stores, clientOptions: { lock } })).code;
}
