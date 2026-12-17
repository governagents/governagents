/**
 * `governagents decisions tail [--limit 20] [--interval 2] [--once]`, moved out of the
 * dispatcher into the command table. Loaded with `import()`.
 *
 * When this machine has a CLI login (`governagents init`), it tails
 * `GET /t/{slug}/api/v1/cli/decisions` with that login: the decisions of the signed-in user's own
 * agents only (scope `cli.decisions.read-own`). Without one it keeps the path, the
 * tenant's decisions through a tenant API token (`SWAYANTRA_API_TOKEN`, `SWAYANTRA_URL`,
 * `SWAYANTRA_TENANT`), which CI uses.
 *
 * `args` are the words after `decisions`. Returns the exit code, or `'usage'`.
 */
import * as path from 'node:path';
import { CliApiClient, fileRefreshLock } from '../api/client';
import { cliArgs } from '../cli-args';
import { existingCredentialStores, userStateDir } from '../credentials/store';
import { clientFromEnv } from '../index';

/** One line of the tail. */
interface TailRow { id: string; createdAt: string; toolName: string; outcome: string; mode: string; agentId: string | null; agentSlug?: string | null }

/** Reads one page of decisions, newest first. */
type DecisionsSource = (limit: number) => Promise<TailRow[]>;

export interface DecisionsDeps {
  /** The source for this machine's CLI login, or null when there is none (default: the keychain, then the credentials file). */
  cliSource?: () => Promise<DecisionsSource | null>;
  /** The tenant API token source (default: `clientFromEnv()`). */
  envSource?: () => DecisionsSource;
  write?: (line: string) => void;
  sleep?: (ms: number) => Promise<void>;
}

/** The CLI login's source: the first store that holds a login. */
async function defaultCliSource(): Promise<DecisionsSource | null> {
  for (const store of await existingCredentialStores()) {
    try {
      if (!(await store.read())) continue;
    } catch {
      continue;
    }
    const client = new CliApiClient({ store, lock: fileRefreshLock(path.join(userStateDir(), 'refresh.lock')) });
    return async (limit) => (await client.request<{ decisions: TailRow[] }>('GET', `/cli/decisions?limit=${limit}`)).decisions;
  }
  return null;
}

function defaultEnvSource(): DecisionsSource {
  const client = clientFromEnv();
  // The line, unchanged: it names the agent by id.
  return async (limit) => (await client.get<{ decisions: TailRow[] }>(`/decisions?limit=${limit}`)).decisions.map((d) => ({ ...d, agentSlug: null }));
}

export async function decisionsMain(args: readonly string[], deps: DecisionsDeps = {}): Promise<number | 'usage'> {
  const { flag, opt, positional } = cliArgs(args);
  if (positional[0] !== 'tail') return 'usage';
  const write = deps.write ?? ((l: string) => console.log(l));
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const source = (await (deps.cliSource ?? defaultCliSource)()) ?? (deps.envSource ?? defaultEnvSource)();
  const limit = Number(opt('limit', '20'));
  const interval = Number(opt('interval', '2')) * 1000;
  let seen = new Set<string>();
  for (;;) {
    const decisions = await source(limit);
    for (const d of [...decisions].reverse()) if (!seen.has(d.id)) { seen.add(d.id); write(`${d.createdAt} ${d.outcome.padEnd(7)} ${d.mode.padEnd(7)} ${d.toolName} ${d.agentSlug ?? d.agentId ?? ''}`); }
    if (seen.size > 5_000) seen = new Set([...seen].slice(-1_000));
    if (flag('once')) return 0;
    await sleep(interval);
  }
}
