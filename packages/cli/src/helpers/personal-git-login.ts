/**
 * The developer's own GitHub login, for a Git command that is not an agent's leased one.
 *
 * The owned block in `~/.gitconfig` (`../writers/git-credential.ts`) resets every inherited `credential.helper`, so that
 * an agent's command never reads a personal key. Git has then no helper left to ask for the developer's own commands.
 * This module finds the helpers Git would have asked without that block, and asks them the way Git does: `get`, and
 * later `store` or `erase`. It reads Git's effective configuration and never writes it.
 */
import { spawn, spawnSync } from 'node:child_process';

export interface GitHelperChain {
  /** The helper values in the order Git asks them (`osxkeychain`, `!gh auth git-credential`, an absolute path). */
  helpers: string[];
  /** Whether the developer's own configuration sends the repository path to them. */
  useHttpPath: boolean;
}

/** Our own helper, under either name of the command. Never asked again from here. */
const OWN_HELPER = /(?:^|[ /\\'"!])(?:governagents|swayantra)(?:\.exe)?['"]? git-credential(?: |$)/i;

/** The first value of a field in Git's credential text. */
export function credentialField(text: string, name: string): string | undefined {
  for (const line of text.split(/\r?\n/)) {
    if (line === '') return undefined;
    if (line.startsWith(`${name}=`)) return line.slice(name.length + 1);
  }
  return undefined;
}

/** Whether `credential.<pattern>.…` applies to the asked URL, by Git's rules: scheme, host (`*` for one label), user, path by whole segments. */
function patternMatches(pattern: string, asked: { protocol: string; host: string; path: string; username?: string }): boolean {
  const m = /^([a-z][a-z0-9+.-]*):\/\/(?:([^/@]*)@)?([^/]*)(\/.*)?$/i.exec(pattern);
  if (!m || m[1]!.toLowerCase() !== asked.protocol) return false;
  if (m[2] !== undefined && m[2].split(':')[0] !== (asked.username ?? '')) return false;
  const labels = (h: string) => h.toLowerCase().replace(/:443$/, '').split('.');
  const want = labels(m[3]!), got = labels(asked.host);
  if (want.length !== got.length || !want.every((l, i) => l === '*' || l === got[i])) return false;
  const path = (m[4] ?? '').replace(/^\/+|\/+$/g, '');
  return path === '' || asked.path === path || asked.path.startsWith(`${path}/`);
}

/**
 * The developer's helpers from `git config --null --list --includes`, leaving out the Govern Agents block: the empty
 * value directly before our helper, the helper itself, and the `useHttpPath` directly after it. Every other reset stays.
 */
export function personalHelpers(listing: string, input: string): GitHelperChain {
  const asked = { protocol: credentialField(input, 'protocol') ?? '', host: credentialField(input, 'host') ?? '',
    path: credentialField(input, 'path') ?? '', username: credentialField(input, 'username') };
  const entries = listing.split('\0').filter(Boolean).flatMap((entry) => {
    const at = entry.indexOf('\n'), key = at < 0 ? entry : entry.slice(0, at), value = at < 0 ? 'true' : entry.slice(at + 1);
    const m = /^credential\.(?:(.*)\.)?(helper|usehttppath)$/is.exec(key);
    return m ? [{ scope: m[1], name: m[2]!.toLowerCase(), value }] : [];
  });
  const chain: GitHelperChain = { helpers: [], useHttpPath: false };
  entries.forEach((e, i) => {
    const next = entries[i + 1], before = entries[i - 1];
    if (e.scope !== undefined && !patternMatches(e.scope, asked)) return;
    if (e.name === 'helper') {
      if (OWN_HELPER.test(e.value)) return;
      if (e.value === '' && next?.name === 'helper' && next.scope === e.scope && OWN_HELPER.test(next.value)) return;
      if (e.value === '') chain.helpers = [];
      else chain.helpers.push(e.value);
    } else {
      if (before?.name === 'helper' && before.scope === e.scope && OWN_HELPER.test(before.value)) return;
      chain.useHttpPath = !/^(?:false|no|off|0|)$/i.test(e.value);
    }
  });
  return chain;
}

/** The text a helper gets: what Git sent, and the repository path only when the developer's configuration asks for it. */
function textFor(input: string, chain: GitHelperChain): string {
  const lines = input.split(/\r?\n/).filter((line) => line !== '' && (chain.useHttpPath || !line.startsWith('path=')));
  return `${lines.join('\n')}\n\n`;
}

export interface PersonalLoginDeps {
  listing(): string;
  /** Run one helper command line through `sh`, as Git does, with `input` on stdin; its stdout. */
  run(command: string, input: string): Promise<string>;
}

export function personalLoginDeps(): PersonalLoginDeps {
  return {
    listing() {
      const r = spawnSync('git', ['config', '--null', '--list', '--includes'], { encoding: 'utf8', timeout: 5000, maxBuffer: 8 * 1024 * 1024 });
      return r.status === 0 ? r.stdout : '';
    },
    run: (command, input) => new Promise((resolve) => {
      // The helper may open a window or ask on the terminal (Git Credential Manager), so it has no time limit and keeps stderr.
      const child = spawn('sh', ['-c', command], { stdio: ['pipe', 'pipe', 'inherit'] });
      const chunks: Buffer[] = [];
      child.stdout.on('data', (c: Buffer) => { chunks.push(c); });
      child.on('error', () => resolve(''));
      child.on('close', () => resolve(Buffer.concat(chunks).toString('utf8')));
      child.stdin.on('error', () => { /* a helper that does not read its input */ });
      child.stdin.end(input);
    }),
  };
}

/** How Git turns a `credential.helper` value into a command. */
export function helperCommand(value: string, operation: string): string {
  const command = value.startsWith('!') ? value.slice(1) : /^(?:\/|[A-Za-z]:[\\/])/.test(value) ? value : `git credential-${value}`;
  return `${command} ${operation}`;
}

/**
 * The login the developer's own helpers give, as Git's credential text, or an empty text when none of them knows one
 * (Git then asks on the terminal, or through `GIT_ASKPASS`, as it would have done).
 */
export async function personalLogin(input: string, deps: PersonalLoginDeps = personalLoginDeps()): Promise<string> {
  const chain = personalHelpers(deps.listing(), input);
  let text = textFor(input, chain), username = '';
  for (const helper of chain.helpers) {
    const out = await deps.run(helperCommand(helper, 'get'), text);
    const lines = out.split(/\r?\n/).filter((line) => /^[A-Za-z_]+(?:\[\])?=/.test(line));
    const has = (name: string) => lines.some((line) => line.startsWith(`${name}=`) && line.length > name.length + 1);
    if (has('password') || has('credential') || lines.some((line) => /^quit=(?:true|1)$/i.test(line))) {
      return `${[...(has('username') || !username ? [] : [username]), ...lines].join('\n')}\n\n`;
    }
    // Git passes a name one helper gave on to the next one.
    const name = lines.find((line) => line.startsWith('username='));
    if (name && credentialField(text, 'username') === undefined) { username = name; text = text.replace(/\n\n$/, `\n${name}\n\n`); }
  }
  return username ? `${username}\n\n` : '';
}

/** Tell the developer's own helpers that a login worked (`store`) or was refused (`erase`). */
export async function personalLoginResult(operation: 'store' | 'erase', input: string, deps: PersonalLoginDeps = personalLoginDeps()): Promise<void> {
  const chain = personalHelpers(deps.listing(), input);
  for (const helper of chain.helpers) await deps.run(helperCommand(helper, operation), textFor(input, chain));
}
