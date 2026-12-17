/**
 * `governagents invite`. It opens the console's team page, `/t/{slug}/admin/team`, where a workspace admin invites
 * people. The CLI login has no invite scope, and this command sends nothing: it reads the workspace
 * and its address from this machine's CLI login (`governagents init`), or else from the hook's
 * configuration, and opens the page (or prints it when no browser can be opened).
 *
 * Exit 0 once the address is shown, 1 when this machine is not signed in and has no hook
 * configuration, `'usage'` for any argument. Loaded with `import()` from the dispatcher's table.
 */
import { existingCredentialStores, type CredentialStore } from '../credentials/store';
import { configuredAgents, readUserConfigFile, userConfigPath } from '../init/config-file';
import { openInBrowser } from '../init/prompt';
import { deviceBaseUrl } from '../login/device';
import * as os from 'node:os';

export interface InviteDeps {
  out: (line: string) => void;
  err: (line: string) => void;
  stores: () => Promise<CredentialStore[]>;
  home: string;
  openUrl: (url: string) => boolean;
}

/** The workspace's team page, from the CLI login, else the hook configuration; null when neither names one. */
export async function teamPageUrl(deps: Pick<InviteDeps, 'stores' | 'home'>): Promise<string | null> {
  for (const store of await deps.stores().catch(() => [] as CredentialStore[])) {
    const login = await store.read().catch(() => null);
    const origin = login ? deviceBaseUrl(login.apiBase) : null;
    if (login && origin) return `${origin}/t/${encodeURIComponent(login.tenant.slug)}/admin/team`;
  }
  const file = readUserConfigFile(userConfigPath(deps.home));
  if (file.state === 'ok' && typeof file.doc.tenant === 'string' && typeof file.doc.url === 'string' && configuredAgents(file.doc).own) {
    const origin = deviceBaseUrl(file.doc.url);
    if (origin) return `${origin}/t/${encodeURIComponent(file.doc.tenant)}/admin/team`;
  }
  return null;
}

export async function inviteMain(args: readonly string[], over: Partial<InviteDeps> = {}): Promise<number | 'usage'> {
  if (args.length > 0) return 'usage';
  const home = over.home ?? os.homedir();
  const d: InviteDeps = {
    out: (l) => process.stdout.write(`${l}\n`),
    err: (l) => process.stderr.write(`${l}\n`),
    stores: () => existingCredentialStores({ home }),
    home,
    openUrl: (u) => openInBrowser(u),
    ...over,
  };
  const url = await teamPageUrl(d);
  if (!url) {
    d.err('governagents invite: this machine is not signed in to a workspace. Run governagents init first, or invite people from the console (Settings, People).');
    return 1;
  }
  const opened = d.openUrl(url);
  d.out(`Invite people from the console (Settings, People): ${url}${opened ? ' (opened in your browser)' : ''}`);
  d.out('The CLI cannot send invitations: its login has no invite scope, so invites are made in the browser by a workspace admin.');
  return 0;
}
