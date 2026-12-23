#!/usr/bin/env bun
/**
 * governagents — the one entry point.
 * Compiled with `bun build --compile` for five targets by
 * `scripts/build-bin.ts` (`pnpm --filter governagents run build:bin`); the
 * release build is `scripts/release/build.mjs` (`docs/dev/release.md`).
 *
 * Import rule: this file statically imports only `../src/hook/main`. Every
 * other command is an entry in `COMMANDS` whose `run` loads its module with a
 * dynamic `import()` (`../src/commands/<name>`, or the module an earlier step
 * gave it: `../src/exec/main`, `../src/docs/agents`), so `governagents hook`
 * never evaluates Cedar or anything else it does not need, and it starts
 * fast. `scripts/lint-hook-imports.mjs` enforces the static half (`pnpm
 * lint`), and `test/dispatch.test.ts` checks that every entry loads lazily
 * and every module under `src/commands/` is registered here.
 *
 * Adding a command: give its entry a `run` that loads
 * `../src/commands/<name>` with `import()` (a reserved entry below names the
 * step that lands it), and its usage lines. Never add a separate branch or a
 * static import.
 *
 * Aliases (`ALIASES`): the binary run under another name is that command.
 * `swayantra-hook` is `governagents hook`, so `swayantra-hook claude-code
 * --timeout 5` is `governagents hook claude-code --timeout 5`. The release ships
 * it as a hard link next to the binary on macOS and Linux (never on Windows).
 * The alias is the compiled hook with 1.4's rules: it reads no environment
 * variable, so a configuration that ran a bare `swayantra-hook` with
 * `SWAYANTRA_*` variables gets the deny recipe ("missing <runtime>") until
 * `init` rewrites it. Only the file name counts (`process.argv0`'s last path
 * part, exactly), and it changes nothing a caller could not already ask for.
 */
import { hookMain } from '../src/hook/main';

declare const __SWAYANTRA_COMPILED__: boolean;

/** What a command returns: its exit code, or `'usage'` for words it does not know (usage on stderr, exit 1). */
export type CommandOutcome = number | 'usage';

export interface Command {
  /** Usage lines for `governagents --help`. Empty for a reserved command. */
  readonly usage: readonly string[];
  /** Loads the command's module with `import()` and runs it on the words after the command name. Absent while the command is reserved. */
  readonly run?: (args: string[]) => Promise<CommandOutcome>;
  /** `hook` and `exec` answer and exit on their own (the runtime reads their exit code); the dispatcher never exits for them. */
  readonly exitsItself?: true;
  /** The command reads `--help` itself; otherwise `governagents <command> --help` prints the usage. */
  readonly ownFlags?: true;
  /** A reserved command: the step that lands it. */
  readonly lands?: string;
}

/** Never settles: what `run` returns for a command that exits the process itself. */
const NEVER = new Promise<never>(() => {});

export const COMMANDS: Readonly<Record<string, Command>> = {
  'docker-credential': {
    usage: ['docker-credential get|store|erase                    Docker lease-bound proxy credential helper (configured by init)'],
    ownFlags: true,
    run: (args) => import('../src/helpers/docker-credential').then((m) => m.dockerCredentialMain(args)),
  },
  'aws-credentials': {
    usage: ['aws-credentials --source <name>                     AWS credential_process (lease-bound; configured by init)'],
    run: (args) => import('../src/helpers/aws-credential-process').then((m) => m.awsCredentialsMain(args)),
  },
  'kube-credentials': {
    usage: ['kube-credentials --source <name>                    Kubernetes v1 exec credential (lease-bound; configured by init)'],
    run: (args) => import('../src/helpers/kube-credential').then((m) => m.kubeCredentialsMain(args)),
  },
  'git-credential': {
    usage: ['git-credential get|store|erase                       GitHub lease-bound credential helper (configured by init)'],
    ownFlags: true,
    run: (args) => import('../src/helpers/git-credential').then((m) => m.gitCredentialMain(args)),
  },
  hook: {
    usage: [
      'hook <runtime> --timeout <s> [--installed-by vscode-plugin|copilot-policy-d]',
      '                                                  the coding-agent hook (claude-code, cursor, codex, copilot-cli, copilot-vscode or',
      '                                                  copilot-cloud-agent); reads the event on stdin. --installed-by only labels the heartbeat',
    ],
    exitsItself: true,
    ownFlags: true,
    // The hook answers and exits on its own; it never falls through to the other commands.
    run: (args) => { void hookMain(args); return NEVER; },
  },
  exec: {
    usage: [
      'exec --lease <nonce> -- <argv>                    run a command the hook rewrote after an approval, if its context is unchanged (written by the hook, not by hand)',
      'exec --source <name> -- <argv>                    inject a command-bound lease credential into the child only',
    ],
    exitsItself: true,
    ownFlags: true,
    // The wrapper the hook's lease rewrite starts. It replaces this process with the command, or
    // refuses and exits 126; it never falls through.
    run: (args) => import('../src/exec/main').then((m) => m.execMain(args)).catch(() => { process.stderr.write('governagents exec: refused: internal error\n'); process.exit(126); }).then(() => NEVER),
  },
  policy: {
    usage: [
      'policy check <dir> [--format text|github|json]   compile the policies and run their test cases (offline)',
      'policy plan <dir> [--json] [--prune]              what apply would change on the tenant (exit 1 if the safety floor refuses a change)',
      'policy apply <dir> [--prune]                      apply the directory to the tenant (publishes as it goes; sends nothing if the safety floor refuses a change)',
      'policy add <pack> [dir]                           write a starter pack into the directory (governagents policy packs to list)',
      'policy packs                                      list starter packs',
    ],
    run: (args) => import('../src/commands/policy').then((m) => m.policyMain(args)),
  },
  evidence: {
    usage: [
      'evidence verify <bundle.json> [--json] [--tsa-ca <ca.pem>]   verify an exported evidence bundle offline',
      'evidence export --out <new-file.json> [--from-seq N] [--to-seq N] [--max-entries N]   download with evidence.read',
    ],
    run: (args) => import('../src/commands/evidence').then((m) => m.evidenceMain(args)),
  },
  decisions: {
    usage: ['decisions tail [--limit 20] [--interval 2]        follow your agents\' decisions (no CLI login: the tenant\'s, with SWAYANTRA_API_TOKEN)'],
    run: (args) => import('../src/commands/decisions').then((m) => m.decisionsMain(args)),
  },
  docs: {
    usage: [
      'docs agents [--runtime <list>] [--scope project|user] [--dir <repo>] [--dry-run] [--force]',
      '                                                  write the skill that tells coding agents what a deny and a pending approval mean',
    ],
    ownFlags: true,
    // Its own module; it parses its own flags.
    run: async (args) => (args[0] === 'agents' ? (await import('../src/docs/agents')).docsAgentsMain(args.slice(1)) : 'usage'),
  },
  rules: {
    usage: [
      'rules sync [--scope repo|user|managed] [--dir <repo>] [--runtime <list>] [--dry-run] [--force] [--json]',
      '                                                  write the workspace\'s managed CLAUDE.md / AGENTS.md / Grok Build (Cursor) rules / skills and report them',
      'rules status [--json]                             whether this machine has the current rules',
    ],
    // Its own module; it parses its own flags.
    run: (args) => import('../src/commands/rules').then((m) => m.rulesMain(args)),
  },
  logout: {
    usage: ['logout                                            revoke this machine\'s CLI login and remove it from the keychain'],
    
    run: (args) => import('../src/commands/logout').then((m) => m.logoutMain(args)),
  },
  release: {
    usage: ['release verify --manifest <file> --signature <file> [--binary <path>] [--json]   check a binary against the signed release manifest'],
    // Install.sh runs it on the downloaded binary before installing it.
    run: (args) => import('../src/commands/release').then((m) => m.releaseMain(args)),
  },
  // Reserved: each step below gives its entry a `run` that loads `../src/commands/<name>`.
  init: {
    usage: [
      'init [--url <origin>] [--non-interactive] [--allow-file-credentials] [--run-info] [--check-claims] [--repo [--dir <repo>] [--code-owner <owner,…>]] [--wait <s>]',
      '                                                  sign in (device login), check the workspace denies rm -rf ~, register this machine\'s agents and write their hooks',
      'init --local [--non-interactive]                  try it with no account: hooks that check calls on this machine only (no workspace, nothing is sent)',
      'init --rotate-key [--url <origin>]                give this machine\'s agents new keys (a fresh device login first; the old keys work until you confirm)',
      'init --token <enrollment token> --tenant <slug> --runtime <runtime> --url <origin> [--run-info] [--check-claims]',
      '                                                  CI: enroll a key for a console-created agent and write that runtime\'s hooks (no device login)',
    ],
    // The nine steps in order (src/commands/init.ts); there is no observe-only flag (5.8: a console action).
    run: (args) => import('../src/commands/init').then((m) => m.initMain(args)),
  },
  invite: {
    usage: ['invite                                            open the console (Settings, People) to invite people (the CLI login has no invite scope)'],
    
    run: (args) => import('../src/commands/invite').then((m) => m.inviteMain(args)),
  },
  doctor: {
    usage: ['doctor [--json] [--protection] [--upload-protection] [--dir <repo>] [--url <origin>]        check this machine; protection upload is explicit opt-in'],
    // The checks are src/doctor/checks/*.ts (docs/dev/doctor.md); the three login checks read GET /cli/me.
    run: (args) => import('../src/commands/doctor').then((m) => m.doctorMain(args)),
  },
  undo: {
    usage: [
      'undo [<copy>] [--only <path>] [--missing] [--dry-run] [--yes] [--json]   put this project back as it was before the last risky command',
      '                                                  (a copy named by undo list, only one file or folder, or only what is gone; it says first what it would do)',
      'undo list [--all] [--json]                        the copies of this project, or of every project on this computer',
      'undo settings [--on|--off] [--keep N] [--max-disk <GB>] [--max-seconds N] [--skip <name,…>|none] [--reset] [--json]',
      '                                                  this computer\'s own settings for the copies; alone, it shows them',
      'undo clear [--all] [--yes]                        remove the copies of this project, or all of them',
    ],
    run: (args) => import('../src/commands/undo').then((m) => m.undoMain(args)),
  },
  claims: {
    usage: ['claims <runtime>                                   reads an agent\'s last message for the claims check (started by the coding tool, never by hand)'],
    run: (args) => import('../src/claims/main').then((m) => m.claimsMain(args)),
  },
  sandbox: {
    usage: [
      'sandbox [--json]                                  whether each coding tool here runs its commands in its own sandbox',
      'sandbox on [--runtime <list>] [--allow-host <site,…>] [--certificate-checks] [--keep-logins] [--dry-run] [--yes] [--json]',
      '                                                  settings that keep installs and clones working and hide saved logins, in the tools\' own files',
      'sandbox off [--runtime <list>] [--dry-run] [--yes] [--json]   take them out again and put each file back',
    ],
    run: (args) => import('../src/commands/sandbox').then((m) => m.sandboxMain(args)),
  },
  uninstall: {
    usage: [
      'uninstall [--json] [--repo [--dir <repo>]]       remove the Govern Agents hook entries from each runtime\'s config, restoring files byte for byte (backups kept)',
      'uninstall --managed [--json]                      elevated, on Windows: remove the managed install (the service, the sign-in task, the machine config, keys, token and binary)',
    ],
    // Every writer's remove(); the binary, keys and login stay (docs/dev/doctor.md).
    run: (args) => import('../src/commands/uninstall').then((m) => m.uninstallMain(args)),
  },
  update: {
    usage: ['update [--check] [--json]                         install the newest release of this install\'s channel, checked against its signed manifest'],
    // Src/release/update.ts; refuses lower versions, expired manifests and a managed install.
    run: (args) => import('../src/commands/update').then((m) => m.updateMain(args)),
  },
  install: {
    usage: [
      'install --managed --fleet-token <swyf_…> --url <origin> --tenant <slug> [--user <name>…] [--runtime <list>] [--json]',
      '        [--claude-server-managed] [--no-git-email] [--proxy <http://host:port>] [--ca-file <pem>] [--offline-mode fail-closed|bounded] [--offline-stale deny-all|reads]',
      '        [--sandbox --egress-host <tenant egress host> | --no-sandbox]   Claude Code\'s managed sandbox: network only to the egress host',
      '        [--daemon-user <name> [--daemon-group <name>]]   run the lease daemon as that separate OS user, its socket limited to the group (macOS and Linux)',
      '                                                  as root, from MDM: install the binary root-owned, enroll each account\'s agents with the fleet token and write',
      '                                                  managed hooks for Claude Code, Grok Build (Cursor), ChatGPT (Codex) and Copilot CLI, and the VS Code plugin when VS Code is found',
      '                                                  (exit 3: Claude Code needs the admin step it prints)',
      '        [--fleet-token-file <path>]               read the fleet token from a file (never on a command line); Windows: run elevated as SYSTEM or an',
      '                                                  administrator, every account with a user profile is enrolled; --enroll-new is the sign-in task\'s run',
      'install --managed --print-mdm [<id>] [--tenant <slug>] [--os darwin|linux|windows] [--url <origin>] [--json]',
      '                                                  print the generated MDM payloads (the Claude Code plist, the base64 requirements.toml of ChatGPT (Codex) and,',
      '                                                  with a workspace, the VS Code policy payloads and the Windows deployment scripts); writes nothing',
      'install --managed --print-mdm --os windows --out <dir> --tenant <slug> --url <origin> [--binary <governagents-windows-x64.exe>] [--fleet-token-file <path>]',
      '                                                  write the Windows deployment folder (Install-, Detect- and Uninstall-SwaYantra.ps1, README, the pinned binary)',
    ],
    // Src/commands/install.ts and src/writers/managed/ (docs/dev/managed-install.md).
    run: (args) => import('../src/commands/install').then((m) => m.installMain(args)),
  },
  scan: {
    usage: ['scan [--json] [--dir <repo>] [--no-send]          list this machine\'s coding agents, their MCP servers and hooks, and plaintext credential files (no account needed; signed in, sends only the summary)', 'scan --report-keys                               opt in: also send this laptop\'s and this repository\'s long-lived keys as fingerprints (never values) for the standing-key inventory', 'scan --report-keys --max-files N --max-file-bytes N   read further than the workspace\'s plan values (past them the report is incomplete, never stopped)'],
    // Src/scan/*.ts (docs/dev/scan.md); a credential value is only fingerprinted, never printed or sent.
    // Signed in, only src/scan/summary.ts's summary is sent (no value, fingerprint or path); --no-send sends nothing.
    run: (args) => import('../src/commands/scan').then((m) => m.scanMain(args)),
  },
  mcp: {
    usage: [
      'mcp --runtime <runtime> [--tool-timeout <s>]      the stdio MCP bridge a coding agent registers: signs every MCP request as this',
      '                                                  machine\'s agent and waits for an approval before the runtime\'s MCP tool timeout',
    ],
    ownFlags: true,
    // It parses its own flags and reads the hook's config files only.
    run: (args) => import('../src/commands/mcp').then((m) => m.mcpMain(args)),
  },
  'oidc-exchange': {
    usage: [
      'oidc-exchange --provider github-actions --tenant <slug> --runtime <runtime> --url <https origin>',
      '                                                  in a GitHub Actions job: exchange its OIDC token for a short-lived agent key and write the hook\'s config',
    ],
    ownFlags: true,
    // It parses its own flags; the host comes only from --url.
    run: (args) => import('../src/commands/oidc-exchange').then((m) => m.oidcExchangeMain(args)),
  },
  daemon: {
    usage: [
      'daemon                                            run the per-user lease daemon (macOS and Linux; Windows: on its named pipe, started on demand on a user install)',
      'daemon --service                                  the Windows per-user service\'s entry point (managed install; the service control manager runs it)',
      'daemon --system                                   run the managed install\'s lease daemon as its separate daemon user (launchd or systemd starts it; macOS and Linux)',
    ],
    run: (args) => import('../src/commands/daemon').then((m) => m.daemonMain(args)),
  },
  http: {
    usage: ['http <METHOD> <URL> [-H name:value]… [--data @file|-]   send a lease-bound HTTP request through governed egress (no provider credential on this machine)'],
    run: (args) => import('../src/helpers/http').then((m) => m.httpMain(args)),
  },
  llm: {
    usage: [
      'llm key [--ttl-hours 8] [--models glob,glob]      print a short-lived LLM gateway model key (Claude Code apiKeyHelper)',
      'llm setup <claude-code|codex|gemini-cli|copilot-cli|copilot-vscode|cursor> [--write|--remove] [--ttl-hours 168]   point a runtime at the LLM gateway (prints, or writes your own Gemini CLI / Copilot CLI files)',
    ],
    run: (args) => import('../src/commands/llm').then((m) => m.llmMain(args)),
  },
  'push-check': {
    usage: ['push-check [--base origin/main] [--repo owner/name] [--max-diff-bytes N]   scan the outgoing change (a git pre-push hook); a large change is scanned in part, never skipped; exits 1 only when it is held for a person'],
    run: (args) => import('../src/commands/llm').then((m) => m.pushCheckMain(args)),
  },
  copy: {
    usage: [
      'copy terraform --approval <id> [--dir <path>] [--var-file <file>]… [-- <plan args>]   try a held change first: terraform plan here, send only addresses and actions',
      'copy postgres --approval <id> [--target <name>] [--host <db host>] -- <migration…>    run the migration on a disposable database copy and report its result',
      'copy kubernetes --approval <id> --source <name> -f <file>… [-n <namespace>]          server-side dry run of the manifests by the Govern Agents proxy (Secrets left out)',
      '        [--runtime <runtime>]                     sign as that runtime\'s agent; exit 0 only when the copy passed (governagents copy --help)',
    ],
    // Src/commands/copy.ts parses its own flags (a migration command after -- may use --help).
    ownFlags: true,
    run: (args) => import('../src/commands/copy').then((m) => m.copyMain(args)),
  },
  replay: {
    usage: [
      'replay <incident>... | --all [--runtime <r>]... [--fail-on-gap] [--json] [--format text|github]',
      '                                                  replay library incidents against the tenant\'s policies (decide() only; needs an API token with policies.read)',
      '        [--agent <id> | --workspace <id>]          ... in an agent\'s or a workspace\'s scope',
      '        --offline                                  ... against the default packs, in process (no account, no tenant state)',
      '        --policies <dir> [--baseline <dir>]        ... against a policy directory; --baseline exits 1 when an incident the baseline stops is no longer stopped',
    ],
    // Exit codes: 0 clean, 1 a gap or regression (--fail-on-gap, --baseline), 2 an error.
    run: (args) => import('../src/replay').then((m) => m.replayMain(args)),
  },
};

/**
 * File names that run one command (7.2.2 adds `governagentsd` → `daemon` the same way). The `swayantra*` names are
 * the product's earlier names: hook entries, services and Docker configs written before the rename still run them.
 */
export const ALIASES: Readonly<Record<string, string>> = {
  'governagents-hook': 'hook',
  governagentsd: 'daemon',
  'docker-credential-governagents': 'docker-credential',
  'swayantra-hook': 'hook',
  swayantrad: 'daemon',
  'docker-credential-swayantra': 'docker-credential',
};

const own = (table: object, key: string) => Object.prototype.hasOwnProperty.call(table, key);

/** The command a process runs: its alias when the binary's file name is one, else the first word. */
export function resolveInvocation(argv0: string, args: readonly string[]): { name: string | undefined; args: string[] } {
  const file = argv0.split(/[\\/]/).pop() ?? '';
  if (own(ALIASES, file)) return { name: ALIASES[file]!, args: [...args] };
  return { name: args[0], args: args.slice(1) };
}

/** The usage text: every command in the table that is in this build. */
export function usageText(): string {
  const lines = Object.values(COMMANDS).filter((c) => c.run).flatMap((c) => c.usage);
  return `governagents — the Govern Agents CLI (also installed as swayantra, its earlier name)

${lines.map((l) => `  ${l}`).join('\n')}
  --version                                         print the version and the build target

Environment for tenant commands: SWAYANTRA_URL, SWAYANTRA_TENANT, SWAYANTRA_API_TOKEN (scope policies.read / policies.write).`;
}

/** Every command except the ones that exit themselves: resolves to the exit code. */
export async function runCommand(name: string | undefined, args: string[], io: { out: (text: string) => void; err: (text: string) => void } = { out: (t) => console.log(t), err: (t) => console.error(t) }): Promise<number> {
  if (name === undefined || name === '--help' || name === '-h' || name === 'help') { io.out(usageText()); return 0; }
  if (name === '--version') { io.out((await import('../src/version')).versionLine()); return 0; }
  if (!own(COMMANDS, name)) { io.err(`governagents: unknown command ${JSON.stringify(name)}\n\n${usageText()}`); return 1; }
  const command = COMMANDS[name]!;
  if (!command.run) { io.err(`governagents ${name}: not in this build yet (step ${command.lands ?? 'not scheduled'})`); return 1; }
  if (!command.ownFlags && args.includes('--help')) { io.out(usageText()); return 0; }
  const outcome = await command.run(args);
  if (outcome === 'usage') { io.err(usageText()); return 1; }
  return outcome;
}

if ((typeof __SWAYANTRA_COMPILED__ !== 'undefined' && __SWAYANTRA_COMPILED__) || import.meta.main) {
  const { name, args } = resolveInvocation(process.argv0, process.argv.slice(2));
  const command = name !== undefined && own(COMMANDS, name) ? COMMANDS[name]! : null;
  if (command?.exitsItself && command.run) void command.run(args);
  else {
    // On Windows every command but `hook` and `exec` (whose start-up budget it would spend) first retries
    // deleting the `governagents.exe.old-*` (or `swayantra.exe.old-*`) files `update` renamed aside; one still in use is left for a later run.
    const sweep = process.platform === 'win32' && command?.run ? import('../src/release/update-windows-host').then((m) => { m.sweepUserInstallFolder(); }).catch(() => {}) : Promise.resolve();
    // Settings work under GOVERNAGENTS_* and the earlier SWAYANTRA_* names. Not for `hook` and `exec` above: the hook
    // reads no environment variable, and neither spends its start-up on this.
    const names = import('@governagents/agent-identity/env-names').then((m) => { m.applyEnvNameAliases(process.env, (line) => console.error(line)); }).catch(() => {});
    names.then(() => sweep).then(() => runCommand(name, args)).then((code) => process.exit(code)).catch((err) => { console.error(err instanceof Error ? err.message : String(err)); process.exit(2); });
  }
}
