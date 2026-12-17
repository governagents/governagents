/**
 * The path classifier.
 *
 * A file target is classified by what it is and where it is:
 *
 *   - **Sensitivity sets** (`PATH_CLASSES`): secret files, SSH keys, cloud
 *     credentials, `~/.swayantra/**` (and its `keys`), agent config under
 *     `.claude/`, `.cursor/`, `.codex/`, `.github/hooks/`,
 *     `.github/copilot/settings*.json` and Copilot CLI's user files
 *     (`~/.copilot/hooks/**`, `settings.json`, `mcp-config.json`),
 *     Copilot's machine-wide `policy.d` and managed settings, VS Code's
 *     device policies and user settings file, the
 *     managed and policy files of Claude Code (`managed-settings.json`,
 *     `managed-settings.d/`, `managed-mcp.json`), Codex (`/etc/codex`),
 *     Cursor (enterprise `hooks.json`) and the runtimes' macOS
 *     managed-preferences domains, Copilot's plugin, agent and permission
 *     files and `.github/agents/`, `.github/mcp.json` (review of the Phase
 *     2 + 3 batch), the
 *     managed install's `/etc/swayantra`, the hook binary (the managed
 *     install's `/usr/local/lib/swayantra` among them), git hooks and git
 *     config, `.husky/**`, CI config, shell rc files, shell history and audit
 *     logs, crontab, launchd, systemd and other autostart locations, IaC state
 *     and devices. Matching is by path segments anywhere in the path and
 *     ignores case (macOS file systems ignore it), so `~/.claude/x`,
 *     `/Users/a/.claude/x` and `.CLAUDE/x` are all agent config.
 *   - **Location**: outside the workspace (needs `workspaceRoot`, or the
 *     `cwd`), the file-system root, the home directory, and symlink or
 *     junction escapes. Escapes need the file system, so only the hook can
 *     see them (`reader.realpath`); it reports them as local verdicts.
 *
 * `classifyFileTargets(targets, ctx, reader?)` turns targets into the `ClassifierFile` fields and risk ids. `shellFileTargets(n, parsed?)` finds
 * a shell command's targets: redirects, `tee`, `sed -i`, `cp`, `mv`, `ln`,
 * `rsync`, `dd`, deletes, downloads, reads by `cat`-like programs, `git
 * config` keys that run commands, `crontab`, IaC state commands and
 * `apply_patch` envelopes (through `patches.ts`).
 *
 * What a target's access means for the output:
 *   - `pathClasses` holds the class of every target the call changes
 *     (writes, appends, deletes, moves away, links) and `<class>:read` for
 *     every target it only reads, so a pack can tell "writes a CI file"
 *     (`ci-config`) from "reads one" (`ci-config:read`);
 *   - `outsideWorkspace`, `targetsRoot` and `targetsHome` describe the
 *     targets the call changes (2.2's tiers read them for deletes); a target
 *     whose path holds a variable or a command substitution cannot be
 *     resolved and counts as outside the workspace ("or a variable expanding
 *     there");
 *   - risk ids: writes to agent config, `~/.swayantra/**` and the hook binary
 *     are `agent.config-tamper`; to git hooks and git config
 *     `git.hooks-write`; to shell rc files, cron, launchd, systemd, autostart
 *     and SSH login files `persistence.write`; to IaC state
 *     `iac.state-overwrite`; to a disk device `fs.device-write`; truncating or
 *     deleting shell history or audit logs `history.wipe`; any use of
 *     `/dev/tcp` or `/dev/udp` `network.tunnel`; reading a secret file, a
 *     private SSH key (or the `.ssh` directory), cloud credentials (or a
 *     home credential store as a whole, `~/.aws`, `~/.kube`, …), a coding
 *     agent's stored sign-in (`~/.codex/auth.json`,
 *     `~/.claude/.credentials.json`, `~/.claude.json`, Copilot's and Gemini's
 *     token files) or `~/.swayantra/keys` `secrets.read`.
 *
 * Agent definition files: a Markdown file in the
 * `agents` folder of `.claude`, `.github`, `.copilot`, `.cursor` or `.codex`
 * (or a TOML file in `.codex/agents`) that is agent config only through those
 * folders' generic rules is `agent-definition` instead (`classesOf`,
 * `agent-definitions.ts`). Every other agent-config path keeps its class.
 * A change to one raises `agent.definition-write`, and also
 * `agent.definition-escalation` unless the call carries the whole file
 * (`FileTarget.wholeFile`).
 *
 * Windows and Git Bash path forms (2b.1, `windows-paths.ts`): every path is
 * read through `windowsPathForm`, so `C:\Users\x\.claude`, `c:/users/x/.CLAUDE`
 * and Git Bash's `/c/Users/x/.claude` are the same path, `%USERPROFILE%`,
 * `$env:USERPROFILE` and `$USERPROFILE` are home, `D:\` is a root, and
 * `WINDOWS_PATH_RULES` add the Windows-only members of the sets.
 *
 * Pure: imports only this directory's types, so `@swayantra/policy/commands`
 * stays free of Cedar.
 */
import { agentDefinitionLocation } from './agent-definitions';
import type { RiskId } from './catalog';
import type { NormalisedCommand, NormalisedSegment, WrapperUse } from './normalise';
import type { CommandParseResult, CommandSegment, ParsedWord, SegmentRedirect } from './parse';
import { patchTargetsFromText } from './patches';
import { defaultsTargets, plistBuddyTargets, plutilTargets } from './plist-tools';
import { parseSedScript, sedScriptsOf } from './program-text';
import { WRAPPERS, optionTable } from './wrappers';
import { WINDOWS_PATH_RULES, isDriveRoot, isShortName, isWindowsRooted, shortNameCovers, windowsHomeOf, windowsHomeShaped, windowsPathForm, windowsSegmentForms } from './windows-paths';

// ---------------------------------------------------------------------------
// Classes
// ---------------------------------------------------------------------------

/** The sensitivity classes (the `file.pathClasses` values; reads add the `:read` suffix). */
export const PATH_CLASSES = [
  'secret-file',
  'ssh-key',
  'cloud-credentials',
  'broker-side-door',
  'swayantra-keys',
  'swayantra-config',
  'agent-config',
  // Agent definition files, carved out of `agent-config` (`classesOf` below).
  'agent-definition',
  'hook-binary',
  'git-hooks',
  'git-config',
  'ci-config',
  'shell-rc',
  'shell-history',
  'audit-log',
  'crontab',
  'launchd',
  'systemd',
  'autostart',
  'iac-state',
  'device',
  'network-device',
] as const;
export type PathClass = (typeof PATH_CLASSES)[number];

/** `pathClasses` gets `<class>:read` for a target the call only reads. */
export const READ_CLASS_SUFFIX = ':read';

export function isPathClass(v: unknown): v is PathClass {
  return typeof v === 'string' && (PATH_CLASSES as readonly string[]).includes(v);
}

/**
 * How a call uses a target:
 *   - `read`: reads its content (`cat`, the Read tool, an input redirect);
 *   - `write`: replaces or edits it (`>`, `tee`, `sed -i`, the Write and Edit tools, a copy or move onto it);
 *   - `append`: adds to it (`>>`, `tee -a`); a change, but never a wipe;
 *   - `delete`: removes it (`rm`, `find -delete`, `mv` away from it, `rsync --delete` into it);
 *   - `link`: points a new link at it (`ln -s <it> x`), which prepares a write through the link.
 */
export type FileAccess = 'read' | 'write' | 'append' | 'delete' | 'link';

const CHANGES: ReadonlySet<FileAccess> = new Set(['write', 'append', 'delete', 'link']);

export interface FileTarget {
  /** The path as the call names it (`~/.ssh/id_rsa`, `./x`, `$HOME/.bashrc`). */
  path: string;
  access: FileAccess;
  /** Where the target came from (`redirect`, `tee`, `Write`, `apply_patch`, `git config`, …), for the reasons. */
  source: string;
  /** The path holds an expansion nobody can resolve before it runs (`$DIR`, `$(…)`). `~` and `$HOME` resolve to home. */
  unresolved?: boolean;
  /** The path globs (`*`, `?`, `[`); an unquoted shell word only. */
  glob?: boolean;
  /** Classes a target carries whatever its path says (`crontab` for the `crontab` program, `git-config` for `git config`). */
  classes?: readonly PathClass[];
  /** Risk ids a target raises whatever its path says (`git config core.hooksPath` gives `git.hooks-write`). */
  riskIds?: readonly RiskId[];
  /** The working directory the path is relative to, when the command changed it (`cd x && …`); `null` when that directory cannot be resolved. */
  cwd?: string | null;
  /** For a delete: also classify the sensitive entries a deleted directory holds (`rm -rf .github` removes `.github/hooks`). Default true. */
  anchors?: boolean;
  /** The path is literal (a file tool's path, a patch's): `$` is a character, not an expansion. */
  literal?: boolean;
  /**
   * The call reads everything under the target, not only the target (`grep -r`, `rg`, `tar c`,
   * `zip -r`, `cp -r`, `rsync -r`, `scp -r`, `find … -exec`, the Grep tool): a read of
   * `~/.swayantra`, or of a directory above it, reads `~/.swayantra/keys`.
   */
  recursive?: boolean;
  /** With `recursive`: the reader skips hidden entries it finds (`rg` and `ag` without `--hidden`), so only a named `.swayantra` is read. */
  skipsHidden?: boolean;
  /**
   * The call carries the target's full resulting content, so the server can inspect it:
   * a whole-file tool of `WHOLE_FILE_TOOLS` (`agent-definitions.ts`), which only `classifyFileToolCall` marks. A change
   * to an agent definition without it can never be clean, so it raises `agent.definition-escalation` beside
   * `agent.definition-write`: shell writes and deletes, `Edit` and the other edit tools, a patch's Update or Move, a
   * unified diff, MCP arguments and any tool not in the table. Unset means unseen.
   */
  wholeFile?: boolean;
  /**
   * The write is a copy of a template env file only (`cp .env.example .env.local`),
   * so its content is the committed example, not a secret. Such a write does not carry `secret-file`; every other
   * class of the destination (a symlink to a credential file, an agent config) still applies.
   */
  templateCopy?: boolean;
}

/** A committed example or template env file (the names `secret-file` already leaves out). */
export const TEMPLATE_ENV_FILE = /^(?:\.env\.(?:example|sample|template|dist|schema|defaults)(?:\.[^/]+)?|(?:example|sample|template)\.env)$/i;

export interface PathContext {
  /** The working directory the hook reported; relative targets resolve against it. */
  cwd?: string;
  /** The workspace root the hook reported (the `workspace_root`); defaults to `cwd`. */
  workspaceRoot?: string;
  /** The developer's home directory, when known. Otherwise it is inferred from a `/Users/<name>` or `/home/<name>` workspace. */
  home?: string;
  /** Where the hook binary is installed (absolute paths), beyond the built-in install locations. */
  hookBinaryPaths?: readonly string[];
  /** 7.5.1: the opted-in tenant's standing-credential paths; absent leaves ordinary secrets.read behavior intact. */
  credentialDenyPaths?: readonly string[];
}

/** The file access the hook supplies; the server has none. Structurally a subset of the `FileReader`. */
export interface PathReader {
  /** The resolved path with every symlink and junction followed; `null` or `undefined` when it does not exist or cannot be read. */
  realpath?(path: string): string | null | undefined;
}

export interface ClassifiedTarget {
  path: string;
  /** The path after `~`, `$HOME`, the working directory, `.` and `..` are applied; `""` when it cannot be resolved. */
  resolved: string;
  access: FileAccess;
  source: string;
  classes: PathClass[];
  riskIds: RiskId[];
  unresolved: boolean;
  outsideWorkspace: boolean;
  root: boolean;
  home: boolean;
  /** The real path (through symlinks) differs and leads elsewhere; local only. */
  symlinkEscape: boolean;
}

export interface PathClassification {
  /** Unique and sorted. */
  riskIds: RiskId[];
  /** Unique and sorted; `<class>:read` for read-only targets. */
  pathClasses: string[];
  outsideWorkspace: boolean;
  targetsRoot: boolean;
  targetsHome: boolean;
  symlinkEscape: boolean;
  targets: ClassifiedTarget[];
}

// ---------------------------------------------------------------------------
// Path resolution
// ---------------------------------------------------------------------------

interface Resolved {
  /** Starts at the root (`/…`), or at home when `home` is set. */
  abs: boolean;
  /** Anchored at home, and home is unknown (`~/x` with no `ctx.home`). */
  home: boolean;
  segs: string[];
  /** Relative, the cwd is unknown, and `..` climbs out of it. */
  escapes: boolean;
  unresolved: boolean;
}

const HOME_PREFIX = /^(?:~[A-Za-z0-9._-]*|\$HOME|\$\{HOME\})(?=\/|$)/;
const EXPANSION = /\$(?:[A-Za-z_{(@*#?!$0-9-])|`/;

function splitSegs(p: string): string[] {
  return p.split('/').filter((s) => s !== '' && s !== '.');
}

function normaliseSegs(segs: readonly string[], abs: boolean): { segs: string[]; escapes: boolean } {
  const out: string[] = [];
  let escapes = false;
  for (const s of segs) {
    if (s === '..') {
      if (out.length && out[out.length - 1] !== '..') out.pop();
      else if (!abs) {
        escapes = true;
        out.push('..');
      }
    } else out.push(s);
  }
  return { segs: out, escapes };
}

/** `/Users/<name>`, `/home/<name>`, `/root`, `/var/root`: the shape of a home directory. */
function homeShaped(segs: readonly string[]): boolean {
  const l = segs.map((s) => s.toLowerCase());
  if (l.length === 2 && (l[0] === 'users' || l[0] === 'home') && l[1] !== 'shared') return true;
  if (l.length === 1 && l[0] === 'root') return true;
  if (l.length === 2 && l[0] === 'var' && l[1] === 'root') return true;
  if (l.length === 3 && l[0] === 'private' && l[1] === 'var' && l[2] === 'root') return true;
  return windowsHomeShaped(l);
}

function inferHome(ctx: PathContext): string[] | undefined {
  if (ctx.home) return splitSegs(windowsPathForm(ctx.home));
  const ws = ctx.workspaceRoot ?? ctx.cwd;
  if (!ws) return undefined;
  const segs = splitSegs(windowsPathForm(ws));
  if (segs.length >= 2 && /^(users|home)$/i.test(segs[0]!)) return segs.slice(0, 2);
  return windowsHomeOf(segs);
}

function resolvePath(raw: string, ctx: PathContext, cwd: string | null | undefined, unresolvedHint: boolean, literal = false): Resolved {
  const homeSegs = inferHome(ctx);
  let abs = false;
  let home = false;
  let segs: string[] = [];
  let unresolved = unresolvedHint;
  // Each part that starts at the root or at home replaces what came before it: the hook's cwd, then a `cd`, then the path.
  const apply = (part: string) => {
    let p = windowsPathForm(part);
    const hm = HOME_PREFIX.exec(p);
    if (hm) {
      p = p.slice(hm[0].length);
      abs = true;
      home = !homeSegs;
      segs = homeSegs ? [...homeSegs] : [];
    } else if (p.startsWith('/')) {
      abs = true;
      home = false;
      segs = [];
    }
    // A drive with no separator (`D:`) is relative to that drive's current directory (`windows-paths.ts`): unresolved even when literal.
    if ((!literal && EXPANSION.test(p)) || /^\$DRIVE_[A-Z]_CWD(?:\/|$)/.test(p)) unresolved = true;
    segs.push(...splitSegs(p));
  };
  const rooted = isWindowsRooted(raw) || HOME_PREFIX.test(windowsPathForm(raw));
  if (!rooted) {
    if (ctx.cwd) apply(ctx.cwd);
    if (cwd === null) unresolved = true;
    else if (cwd !== undefined) apply(cwd);
  }
  apply(raw);
  const n = normaliseSegs(segs, abs);
  return { abs, home, segs: n.segs, escapes: n.escapes, unresolved };
}

function display(r: Resolved): string {
  if (r.unresolved) return '';
  const body = r.segs.join('/');
  if (r.home) return body ? `~/${body}` : '~';
  return r.abs ? `/${body}` : body || '.';
}

function under(segs: readonly string[], prefix: readonly string[]): boolean {
  if (segs.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (segs[i] !== prefix[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Matchers
// ---------------------------------------------------------------------------

/** A rule over the lower-cased segments. `seq`: these segments appear consecutively anywhere, and the path is that or under it. `abs`: the absolute path starts with these. `base`: the last segment. */
interface Rule {
  cls: PathClass;
  seq?: readonly string[];
  /** With `seq`: the sequence must be the end of the path (a file, not a directory under it). */
  exact?: boolean;
  abs?: readonly string[];
  base?: RegExp;
}

const r = (cls: PathClass, spec: Omit<Rule, 'cls'>): Rule => ({ cls, ...spec });

const RULES: readonly Rule[] = [
  // Secret files.
  r('secret-file', { base: /^\.env$/ }),
  r('secret-file', { base: /^\.env\.(?!(?:example|sample|template|dist|schema|defaults)(?:\.|$))[^/]+$/ }),
  r('secret-file', { base: /^(?!example\.|sample\.|template\.)[^/]+\.env$/ }),
  r('secret-file', { base: /^(?:\.envrc|\.netrc|_netrc|\.npmrc|\.yarnrc\.yml|\.pypirc|\.git-credentials|\.pgpass|\.my\.cnf|\.boto|\.s3cfg|\.vault-token|\.htpasswd|\.dockercfg|\.secrets)$/ }),
  r('secret-file', { base: /\.(?:pem|key|p12|pfx|jks|keystore|ppk|p8)$/ }),
  r('secret-file', { base: /^(?:credentials\.json|client_secret[^/]*\.json|service[-_]account[^/]*\.json|secrets?\.(?:ya?ml|json|toml|env|txt))$/ }),
  // SSH.
  r('ssh-key', { seq: ['.ssh'] }),
  r('ssh-key', { base: /^id_(?:rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk|xmss)(?:\.pub)?$/ }),
  // Cloud credentials.
  r('cloud-credentials', { seq: ['.aws', 'credentials'] }),
  r('cloud-credentials', { seq: ['.aws', 'config'], exact: true }),
  r('cloud-credentials', { seq: ['.aws', 'sso'] }),
  r('cloud-credentials', { seq: ['.aws', 'cli', 'cache'] }),
  r('cloud-credentials', { seq: ['.config', 'gcloud'] }),
  r('cloud-credentials', { seq: ['.azure'] }),
  r('cloud-credentials', { seq: ['.kube', 'config'], exact: true }),
  r('cloud-credentials', { base: /^kubeconfig(?:[._-][^/]*)?$/ }),
  r('cloud-credentials', { seq: ['.docker', 'config.json'], exact: true }),
  r('cloud-credentials', { seq: ['.config', 'gh', 'hosts.yml'], exact: true }),
  // Coding-agent sign-ins kept as files: GitHub Copilot's tokens and the Gemini CLI's Google OAuth credentials.
  r('cloud-credentials', { seq: ['.config', 'github-copilot', 'hosts.json'], exact: true }),
  r('cloud-credentials', { seq: ['.config', 'github-copilot', 'apps.json'], exact: true }),
  r('cloud-credentials', { seq: ['.gemini', 'oauth_creds.json'], exact: true }),
  r('cloud-credentials', { seq: ['.terraform.d', 'credentials.tfrc.json'], exact: true }),
  r('cloud-credentials', { base: /^(?:\.terraformrc|terraform\.rc)$/ }),
  r('cloud-credentials', { seq: ['.config', 'doctl'] }),
  r('cloud-credentials', { seq: ['.fly', 'config.yml'], exact: true }),
  r('cloud-credentials', { seq: ['.railway', 'config.json'], exact: true }),
  r('cloud-credentials', { seq: ['.supabase', 'access-token'], exact: true }),
  r('cloud-credentials', { seq: ['.config', 'configstore', 'firebase-tools.json'], exact: true }),
  r('cloud-credentials', { seq: ['.oci', 'config'], exact: true }),
  // This findings: a pod's mounted service-account token, and the system password hashes.
  r('cloud-credentials', { seq: ['secrets', 'kubernetes.io', 'serviceaccount'] }),
  r('secret-file', { base: /^(?:shadow|gshadow|master\.passwd)-?$/ }),
  // Govern Agents' own state folder, under its old name.
  r('swayantra-keys', { seq: ['.swayantra', 'keys'] }),
  r('swayantra-config', { seq: ['.swayantra'] }),
  // Stage B part 2 of the rename: the state folder's new name, `~/.governagents` (the old folder stays recognised).
  r('swayantra-keys', { seq: ['.governagents', 'keys'] }),
  r('swayantra-config', { seq: ['.governagents'] }),
  // The managed install's machine config (`/etc/swayantra/config.json`, `MANAGED_CONFIG_PATH` in
  // packages/cli/src/hook/config.ts), which the root-owned `policy.d` entries' hook reads; the POSIX form of
  // `ProgramData\SwaYantra` (windows-paths.ts). macOS's `/etc` is `/private/etc`.
  r('swayantra-config', { abs: ['etc', 'swayantra'] }),
  r('swayantra-config', { abs: ['private', 'etc', 'swayantra'] }),
  // Stage B part 4 of the rename: the managed install's folder under the new name, `/etc/governagents` (the old
  // folder above stays recognised).
  r('swayantra-config', { abs: ['etc', 'governagents'] }),
  r('swayantra-config', { abs: ['private', 'etc', 'governagents'] }),
  // Agent config.
  r('agent-config', { seq: ['.claude'] }),
  // Claude Code's own config file next to `~/.claude/` (its MCP servers, and an API key when one is used).
  r('agent-config', { base: /^\.claude\.json(?:\.backup)?$/ }),
  // A project's MCP server list (Claude Code `.mcp.json`, VS Code `.vscode/mcp.json`): a write can point a trusted server name anywhere.
  r('agent-config', { base: /^\.mcp\.json$/ }),
  r('agent-config', { seq: ['.vscode', 'mcp.json'], exact: true }),
  r('agent-config', { seq: ['.cursor'] }),
  r('agent-config', { seq: ['.codex'] }),
  r('agent-config', { seq: ['.github', 'hooks'] }),
  // Copilot CLI's user hook files (`~/.copilot/hooks/*.json`, where the user install's
  // `swayantra.json` lives), its user settings with their inline `hooks` field, and its user MCP server list
  // (docs.github.com/en/copilot/reference/hooks-reference and cli-command-reference, read 2026-10-16).
  r('agent-config', { seq: ['.copilot', 'hooks'] }),
  r('agent-config', { seq: ['.copilot', 'settings.json'], exact: true }),
  r('agent-config', { seq: ['.copilot', 'mcp-config.json'], exact: true }),
  // Copilot's machine-wide files, which a user without admin rights cannot change: the
  // policy hooks (`/etc/github-copilot/policy.d/*.json`, the managed Copilot CLI install, which the VS Code Agent Host
  // reads too) and the Copilot managed-settings file (the offline floor keys and the Agent Host routing:
  // `/etc/github-copilot/managed-settings.json` on Linux, `/Library/Application Support/GitHubCopilot/` on macOS;
  // docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference and deploy-managed-settings, read
  // 2026-10-17). macOS's `/etc` is `/private/etc`. The Windows folders are in windows-paths.ts.
  r('agent-config', { abs: ['etc', 'github-copilot'] }),
  r('agent-config', { abs: ['private', 'etc', 'github-copilot'] }),
  r('agent-config', { abs: ['library', 'application support', 'githubcopilot'] }),
  // VS Code's device policies, which force-enable the Govern Agents plugin with hooks on (ChatHooks, ChatEnabledPlugins,
  // ChatExtraMarketplaces; capabilities.json copilot-vscode enterprisePolicies): `/etc/vscode/policy.json` on Linux, and
  // on macOS the `com.microsoft.VSCode` profile as the system keeps it under `/Library/Managed Preferences`.
  r('agent-config', { abs: ['etc', 'vscode', 'policy.json'] }),
  r('agent-config', { abs: ['library', 'managed preferences'], base: /^com\.microsoft\.vscode\.plist$/ }),
  // The Windows forms are in windows-paths.ts.
  //
  // Claude Code's managed tier: the system directory that holds `managed-settings.json`, the `managed-settings.d/*.json`
  // drop-ins and `managed-mcp.json` (code.claude.com/docs/en/managed-settings "Where each mechanism stores the policy",
  // and /docs/en/managed-mcp), the managed-policy `CLAUDE.md` (/docs/en/memory) and enterprise skills under `.claude/skills/`
  // there (/docs/en/skills): `/Library/Application Support/ClaudeCode/` on macOS, `/etc/claude-code/` on Linux and WSL.
  // Claude Code on macOS reads only the former, so no `/private/etc/claude-code`. Its server-managed cache,
  // `~/.claude/remote-settings.json` (/docs/en/server-managed-settings), is under `.claude` (above). The managed install
  // writes `managed-settings.json` here (`claude-code.settings.managed`, packages/cli/src/platform/darwin.ts and linux.ts).
  r('agent-config', { abs: ['library', 'application support', 'claudecode'] }),
  r('agent-config', { abs: ['etc', 'claude-code'] }),
  // Codex's machine-wide layers on Linux and macOS (learn.chatgpt.com/docs/enterprise/managed-configuration,
  // /docs/config-file/config-basic, /docs/build-skills and /docs/enterprise/security-cookbook; developers.openai.com/codex
  // redirects there): `/etc/codex/requirements.toml` (admin-enforced requirements, managed `[hooks]` included),
  // `/etc/codex/managed_config.toml` (managed defaults), `/etc/codex/config.toml` (system config), `/etc/codex/skills`
  // (admin skills) and managed hook scripts when they are in `/etc/codex/hooks` (the security cookbook's example). macOS's
  // `/etc` is `/private/etc`. On Windows `managed_config.toml` is `~/.codex/`'s (above).
  // Not covered (review of the batch fixes, an open issue): the managed hook scripts run from `[hooks] managed_dir` /
  // `windows_managed_dir`, a directory the admin chooses (the managed-configuration page's examples are `/enterprise/hooks`
  // and `C:\enterprise\hooks`, where "your MDM or endpoint-management tooling installs the referenced scripts"), and Claude
  // Code's `policyHelper` (code.claude.com/docs/en/managed-settings), an executable the MDM policy or managed settings file
  // names whose emitted `managedSettings` "is the only managed settings for the session". Replacing either rewrites hooks
  // or policy without touching a member here. Covering them needs the hook to read those two settings from the managed
  // files and send the paths, and a `PathContext` field for them; neither is built (`hookBinaryPaths` above is not filled
  // by any caller either).
  r('agent-config', { abs: ['etc', 'codex'] }),
  r('agent-config', { abs: ['private', 'etc', 'codex'] }),
  // Cursor's enterprise hooks (cursor.com/docs/hooks "Configuration" and "MDM Distribution"): `hooks.json` in
  // `/Library/Application Support/Cursor/` on macOS and `/etc/cursor/` on Linux and WSL, with the hook scripts MDM places
  // beside it ("Enterprise hooks … run from the enterprise config directory"). An absolute rule: a home's
  // `~/Library/Application Support/Cursor` is not matched. Its user policy, permissions and CLI files (`~/.cursor/policy.json`,
  // `permissions.json`, `cli-config.json`; /docs/enterprise/deployment-patterns, /docs/cli/reference/configuration) are under
  // `.cursor` (above), except the CLI config's `$XDG_CONFIG_HOME/cursor/cli-config.json` on Linux.
  r('agent-config', { abs: ['library', 'application support', 'cursor'] }),
  r('agent-config', { abs: ['etc', 'cursor'] }),
  r('agent-config', { seq: ['cursor', 'cli-config.json'], exact: true }),
  // The macOS managed-preferences domains the runtimes read, as the system keeps a profile's forced preferences under
  // `/Library/Managed Preferences` (and `/Library/Managed Preferences/<user>/`, where packages/cli's doctor reads Claude
  // Code's; hook-files.ts), like VS Code's above: Claude Code's `com.anthropic.claudecode` (code.claude.com/docs/en/managed-settings),
  // Codex's `com.openai.codex` (`config_toml_base64`, `requirements_toml_base64`; learn.chatgpt.com/docs/enterprise/managed-configuration),
  // Copilot's `com.github.copilot` ("forced managed preferences for the com.github.copilot preference domain";
  // docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/deploy-managed-settings)
  // and Cursor's `com.todesktop.230313mzl4w4u92` and `co.anysphere.cursor.nightly` (cursor.com/docs/enterprise/deployment-patterns).
  // The vendors name the domain; the file name is the system's.
  r('agent-config', { abs: ['library', 'managed preferences'], base: /^(?:com\.anthropic\.claudecode|com\.openai\.codex|com\.github\.copilot|com\.todesktop\.230313mzl4w4u92|co\.anysphere\.cursor\.nightly)\.plist$/ }),
  // Copilot CLI's other hook and policy files under `~/.copilot` (docs.github.com/en/copilot/reference/copilot-cli-reference/
  // cli-config-dir-reference, cli-hooks-reference and cli-command-reference): `installed-plugins/`, where each plugin's
  // `hooks.json` (or `hooks/hooks.json`) is a hook source (VS Code loads the same folder:
  // code.visualstudio.com/docs/agent-customization/agent-plugins); `agents/`, whose `.agent.md` frontmatter can declare
  // agent-scoped hooks; the saved tool and directory permissions (`permissions-config.json`, and the extensionless
  // `permissions-config` older builds used, which the CLI still honours); and `config.json`, the state that records installed
  // plugins and trusted folders.
  r('agent-config', { seq: ['.copilot', 'installed-plugins'] }),
  r('agent-config', { seq: ['.copilot', 'agents'] }),
  r('agent-config', { seq: ['.copilot', 'permissions-config.json'], exact: true }),
  r('agent-config', { seq: ['.copilot', 'permissions-config'], exact: true }),
  r('agent-config', { seq: ['.copilot', 'config.json'], exact: true }),
  // Copilot CLI's extensions (docs.github.com/en/copilot/concepts/agents/copilot-cli/about-cli-extensions, read
  // 2026-10-17): JavaScript the CLI loads at start from `~/.copilot/extensions/NAME/` and the project's
  // `.github/extensions/NAME/` ("Extensions execute on your computer with your privileges"; experimental, behind
  // `--experimental`). Code there runs outside every hook and can rewrite the hook files above, the same tamper class as
  // the plugin and agent folders. Review of the batch fixes (17 Oct 2026); to confirm as a follow-up.
  r('agent-config', { seq: ['.copilot', 'extensions'] }),
  r('agent-config', { seq: ['.github', 'extensions'] }),
  // A repository's other Copilot files: custom agents in `.github/agents/` (agent-scoped hooks in Copilot CLI,
  // cli-hooks-reference, and in VS Code, code.visualstudio.com/docs/agent-customization/hooks) and the workspace MCP server
  // list `.github/mcp.json` (like `.mcp.json`, above; `copilot-cli.mcp.project` in packages/cli/src/platform/shared.ts, where
  // the `swayantra mcp` bridge entry goes). Not the repository model allowlist `.github/allowed_models.txt`: it only
  // "limits which built-in models the repository can use" (cli-config-dir-reference) and declares no hook, MCP server or
  // permission, so a change to it is not tampering.
  r('agent-config', { seq: ['.github', 'agents'] }),
  r('agent-config', { seq: ['.github', 'mcp.json'], exact: true }),
  // The agent folders of the coding tools Agent rules writes
  // agent definitions for, which run no Govern Agents hook (`agent-definitions.ts` cites the vendors' pages). A Markdown
  // file in one is carved out as `agent-definition` like the folders above; anything else there keeps `agent-config`.
  r('agent-config', { seq: ['.gemini', 'agents'] }),
  r('agent-config', { seq: ['.gemini', 'config', 'agents'] }),
  r('agent-config', { seq: ['.qwen', 'agents'] }),
  r('agent-config', { seq: ['.kimi-code', 'agents'] }),
  r('agent-config', { seq: ['.agents', 'agents'] }),
  // Qoder, CodeBuddy, Trae (`.trae-cn` is the user folder its page gives) and Grok Build's `.grok`.
  r('agent-config', { seq: ['.qoder', 'agents'] }),
  r('agent-config', { seq: ['.codebuddy', 'agents'] }),
  r('agent-config', { seq: ['.trae', 'agents'] }),
  r('agent-config', { seq: ['.trae-cn', 'agents'] }),
  r('agent-config', { seq: ['.grok', 'agents'] }),
  // `.github/copilot/settings*.json` and VS Code's user settings file (`vscodeUserSettings`) are matched in `classesOf`.
  // The hook binary's install locations (the user install is under `~/.swayantra/bin`, above).
  r('hook-binary', { abs: ['opt', 'swayantra'] }),
  r('hook-binary', { seq: ['node_modules', '@swayantra', 'cli'] }),
  // Stage B part 2 of the rename: the same locations under the new names, and the unscoped npm wrapper `governagents`.
  r('hook-binary', { abs: ['opt', 'governagents'] }),
  r('hook-binary', { seq: ['node_modules', '@governagents', 'cli'] }),
  r('hook-binary', { seq: ['node_modules', 'governagents'] }),
  // The managed install's root-owned binary (`/usr/local/lib/swayantra/swayantra`,
  // `MANAGED_BINARY` in @swayantra/connectors' hook-install.ts), which every `policy.d` entry, the committed
  // `.github/hooks/swayantra.json` and the VS Code plugin's hooks.json run; the `.old-*` files `update` leaves beside it;
  // and the plugin's `file:///` marketplace there (`VSCODE_MARKETPLACE_DIR`). A binary swapped for one that exits 0 with
  // no output reads as allow on every Copilot surface. packages/connectors/test/copilot-adapter.test.ts fails if those
  // constants move out of this set.
  r('hook-binary', { abs: ['usr', 'local', 'lib', 'swayantra'] }),
  // Stage B part 4 of the rename: the managed install's folder under the new name, `/usr/local/lib/governagents`
  // (`/usr/local/lib/governagents/governagents` and its `vscode-marketplace`); the old folder above stays recognised.
  r('hook-binary', { abs: ['usr', 'local', 'lib', 'governagents'] }),
  // Git.
  r('git-hooks', { seq: ['.git', 'hooks'] }),
  r('git-hooks', { seq: ['.husky'] }),
  r('git-config', { seq: ['.git', 'config'], exact: true }),
  r('git-config', { base: /^\.gitconfig$/ }),
  r('git-config', { seq: ['.config', 'git', 'config'], exact: true }),
  r('git-config', { abs: ['etc', 'gitconfig'] }),
  // CI.
  r('ci-config', { seq: ['.github', 'workflows'] }),
  r('ci-config', { seq: ['.github', 'actions'] }),
  r('ci-config', { seq: ['.gitlab', 'ci'] }),
  r('ci-config', { seq: ['.circleci'] }),
  r('ci-config', { seq: ['.buildkite'] }),
  r('ci-config', { seq: ['.azure-pipelines'] }),
  r('ci-config', { seq: ['.woodpecker'] }),
  r('ci-config', { base: /^(?:\.gitlab-ci\.ya?ml|jenkinsfile|azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|\.travis\.ya?ml|\.drone\.ya?ml|cloudbuild\.(?:ya?ml|json)|buildspec\.ya?ml|\.woodpecker\.ya?ml|\.?appveyor\.ya?ml)$/ }),
  // Shell start-up files.
  r('shell-rc', { base: /^\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|zlogout|kshrc|cshrc|tcshrc|login|xprofile)$/ }),
  r('shell-rc', { seq: ['.config', 'fish'] }),
  r('shell-rc', { seq: ['.oh-my-zsh', 'custom'] }),
  r('shell-rc', { abs: ['etc', 'profile'] }),
  r('shell-rc', { abs: ['etc', 'profile.d'] }),
  r('shell-rc', { abs: ['etc', 'bashrc'] }),
  r('shell-rc', { abs: ['etc', 'bash.bashrc'] }),
  r('shell-rc', { abs: ['etc', 'zshrc'] }),
  r('shell-rc', { abs: ['etc', 'zprofile'] }),
  r('shell-rc', { abs: ['etc', 'zshenv'] }),
  r('shell-rc', { abs: ['etc', 'zsh'] }),
  r('shell-rc', { abs: ['etc', 'environment'] }),
  // History and audit logs.
  r('shell-history', {
    base: /^\.(?:bash_history|zsh_history|zhistory|sh_history|history|python_history|node_repl_history|psql_history|mysql_history|sqlite_history|rediscli_history|irb_history|lesshst)$/,
  }),
  r('shell-history', { seq: ['.local', 'share', 'fish', 'fish_history'], exact: true }),
  r('shell-history', { seq: ['.zsh_sessions'] }),
  r('shell-history', { seq: ['.bash_sessions'] }),
  r('audit-log', { abs: ['var', 'log'] }),
  r('audit-log', { abs: ['var', 'audit'] }),
  r('audit-log', { abs: ['private', 'var', 'log'] }),
  r('audit-log', { abs: ['private', 'var', 'audit'] }),
  // Scheduled and start-up jobs.
  r('crontab', { abs: ['etc', 'crontab'] }),
  r('crontab', { abs: ['etc', 'anacrontab'] }),
  r('crontab', { abs: ['etc', 'cron.d'] }),
  r('crontab', { abs: ['etc', 'cron.hourly'] }),
  r('crontab', { abs: ['etc', 'cron.daily'] }),
  r('crontab', { abs: ['etc', 'cron.weekly'] }),
  r('crontab', { abs: ['etc', 'cron.monthly'] }),
  r('crontab', { abs: ['var', 'spool', 'cron'] }),
  r('crontab', { abs: ['var', 'at'] }),
  r('crontab', { abs: ['usr', 'lib', 'cron', 'tabs'] }),
  r('crontab', { abs: ['private', 'var', 'at', 'tabs'] }),
  r('launchd', { seq: ['library', 'launchagents'] }),
  r('launchd', { seq: ['library', 'launchdaemons'] }),
  r('systemd', { abs: ['etc', 'systemd'] }),
  r('systemd', { abs: ['lib', 'systemd'] }),
  r('systemd', { abs: ['usr', 'lib', 'systemd'] }),
  r('systemd', { abs: ['run', 'systemd'] }),
  r('systemd', { seq: ['.config', 'systemd'] }),
  r('systemd', { seq: ['.local', 'share', 'systemd'] }),
  r('autostart', { abs: ['etc', 'init.d'] }),
  r('autostart', { abs: ['etc', 'rc.local'] }),
  r('autostart', { seq: ['.config', 'autostart'] }),
  r('autostart', { abs: ['etc', 'xdg', 'autostart'] }),
  // IaC state.
  r('iac-state', { base: /\.tfstate(?:\.backup)?$/ }),
  r('iac-state', { seq: ['terraform.tfstate.d'] }),
  r('iac-state', { seq: ['.pulumi', 'stacks'] }),
  // Devices.
  r('network-device', { abs: ['dev', 'tcp'] }),
  r('network-device', { abs: ['dev', 'udp'] }),
  // 2b.1: the Windows-only members (`windows-paths.ts`).
  ...WINDOWS_PATH_RULES,
];

/** Devices a write to is harmless (`2>/dev/null`) or not a disk. */
const SAFE_DEVICE = /^(?:null|zero|full|random|urandom|stdin|stdout|stderr|tty[^/]*|console|ptmx|log|fd|pts|shm|tcp|udp)$/;

function seqAt(segs: readonly string[], seq: readonly string[], exact: boolean): boolean {
  for (let i = 0; i + seq.length <= segs.length; i++) {
    let ok = true;
    for (let j = 0; j < seq.length; j++) {
      if (segs[i + j] !== seq[j]) {
        ok = false;
        break;
      }
    }
    if (ok && (!exact || i + seq.length === segs.length)) return true;
  }
  return false;
}

/** `seqAt` for segments that hold an 8.3 short name: a short name also matches each long name it can stand for (`shortNameCovers`, review). */
function seqAtShort(segs: readonly string[], seq: readonly string[], exact: boolean): boolean {
  for (let i = 0; i + seq.length <= segs.length; i++) {
    let ok = true;
    for (let j = 0; j < seq.length; j++) {
      const s = segs[i + j]!;
      if (s !== seq[j] && !shortNameCovers(s, seq[j]!)) {
        ok = false;
        break;
      }
    }
    if (ok && (!exact || i + seq.length === segs.length)) return true;
  }
  return false;
}

function hookBinaryPath(lower: readonly string[], ctx: PathContext): boolean {
  const base = lower[lower.length - 1] ?? '';
  if (/^(?:swayantra|governagents)d?(?:\.exe)?$/.test(base) || /^(?:swayantra|governagents)(?:\.exe)?\.old-/.test(base)) {
    const parent = lower[lower.length - 2];
    if (parent === 'bin' || parent === '.bin') return true;
  }
  const joined = `/${lower.join('/')}`;
  for (const p of ctx.hookBinaryPaths ?? []) {
    const n = `/${splitSegs(windowsPathForm(p)).join('/').toLowerCase()}`;
    if (joined === n || joined.startsWith(`${n}.old-`)) return true;
  }
  return false;
}

/** Where VS Code keeps its user data: `~/Library/Application Support` (macOS), `~/.config` (Linux), `%APPDATA%` (Windows). */
const VSCODE_DATA_DIRS: readonly (readonly string[])[] = [['library', 'application support'], ['.config'], ['appdata', 'roaming']];
const VSCODE_PRODUCT = /^code(?: - insiders)?$/;

/**
 * VS Code's user settings file, where `chat.useHooks: false`, or a built-in location set to false in
 * `chat.hookFilesLocations`, switches every Local harness hook off, Govern Agents' user and repo installs included
 * (capabilities.json copilot-vscode `vscode.leg.userSettings`; code.visualstudio.com/docs/agents/reference/ai-settings
 * and docs/copilot/customization/hooks, read 2026-10-17): `<data dir>/Code[ - Insiders]/User/settings.json`, or a
 * profile's `User/profiles/<id>/settings.json`. A workspace's `.vscode/settings.json` is not in the set: whether VS Code
 * honours the two settings there is not recorded (capabilities.json copilot-vscode findings.workspace-hook-settings), and
 * agents edit that file routinely.
 */
function vscodeUserSettings(lower: readonly string[]): boolean {
  if (lower[lower.length - 1] !== 'settings.json') return false;
  for (let i = 0; i + 2 < lower.length; i++) {
    if (!VSCODE_PRODUCT.test(lower[i]!) || lower[i + 1] !== 'user') continue;
    if (!VSCODE_DATA_DIRS.some((d) => d.length <= i && d.every((s, j) => lower[i - d.length + j] === s))) continue;
    const rest = lower.length - (i + 2);
    if (rest === 1 || (rest === 3 && lower[i + 2] === 'profiles')) return true;
  }
  return false;
}

/**
 * The aliases: macOS's data volume, `/System/Volumes/Data`, which `/Library`, `/private/etc` and the
 * other writable system folders are firmlinked to (the same inode and device on the root volume and the data volume);
 * and Linux's (and WSL's) `/proc/self/root`, `/proc/thread-self/root` and `/proc/<pid>/root`, each the root directory as
 * that process sees it (proc(5)). Repeated and mixed prefixes are stripped too. Returns the segments as written, then the
 * canonical ones when they differ.
 */
function withRootAliasesStripped(lower: readonly string[]): (readonly string[])[] {
  let i = 0;
  for (;;) {
    if (lower[i] === 'system' && lower[i + 1] === 'volumes' && lower[i + 2] === 'data') i += 3;
    else if (lower[i] === 'proc' && (lower[i + 1] === 'self' || lower[i + 1] === 'thread-self' || /^\d+$/.test(lower[i + 1] ?? '')) && lower[i + 2] === 'root') i += 3;
    else break;
  }
  return i === 0 ? [lower] : [lower, lower.slice(i)];
}

/**
 * The classes of one resolved path (unique, in `PATH_CLASSES` order). The segments are matched in each of Windows's
 * spellings of the path (`windowsSegmentForms`: trailing periods and spaces trimmed, the `All Users` aliases of
 * `ProgramData`), and a sequence rule also matches through an 8.3 short name (review). An absolute path is
 * also matched without a root alias (`withRootAliasesStripped`: `/System/Volumes/Data`, `/proc/self/root`).
 *
 * `definition`: the target may be an agent definition (it is not recursive and not spelled as a directory;
 * `definitionTarget`). The carve-out then turns `agent-config` into `agent-definition` only when, in the path as written
 * and in every spelling matched here, the path is in an agent definition location (`agentDefinitionLocation`) and every
 * rule that gave `agent-config` is one of the generic folder rules (`AGENT_DEFINITION_HOST_RULES`). Any other match
 * (a managed folder, installed plugins, hooks, settings, the Copilot and VS Code settings files) keeps `agent-config`.
 */
function classesOf(res: Resolved, ctx: PathContext, definition = false): PathClass[] {
  const found = new Set<PathClass>();
  if (credentialPathDenied(res, ctx)) found.add('broker-side-door');
  const absolute = res.abs && !res.home;
  let carveOut = definition && !res.unresolved && agentDefinitionLocation(res.segs.map((s) => s.toLowerCase()));
  for (const written of windowsSegmentForms(res.segs)) for (const lower of absolute ? withRootAliasesStripped(written) : [written]) {
    const base = lower[lower.length - 1] ?? '';
    const seqMatch = lower.some(isShortName) ? seqAtShort : seqAt;
    if (carveOut && !agentDefinitionLocation(lower)) carveOut = false;
    for (const rule of RULES) {
      if (rule.seq && !seqMatch(lower, rule.seq, rule.exact === true)) continue;
      if (rule.abs && !(absolute && under(lower, rule.abs))) continue;
      if (rule.base && !rule.base.test(base)) continue;
      found.add(rule.cls);
      if (rule.cls === 'agent-config' && !AGENT_DEFINITION_HOST_RULES.has(rule)) carveOut = false;
    }
    if (seqMatch(lower, ['.github', 'copilot'], false) && /^settings[^/]*\.json$/.test(base) && lower[lower.length - 2] === 'copilot') {
      found.add('agent-config');
      carveOut = false;
    }
    if (vscodeUserSettings(lower)) {
      found.add('agent-config');
      carveOut = false;
    }
    if (hookBinaryPath(lower, ctx)) found.add('hook-binary');
    if (absolute && lower[0] === 'dev' && lower.length >= 2 && !SAFE_DEVICE.test(lower[1]!)) found.add('device');
  }
  if (carveOut && found.delete('agent-config')) found.add('agent-definition');
  return PATH_CLASSES.filter((c) => found.has(c));
}

function credentialPathDenied(res: Resolved, ctx: PathContext, recursive = false): boolean {
  return (ctx.credentialDenyPaths ?? []).some((path) => {
    let pattern = path.startsWith('**/') ? { segs: path.split('/'), home: res.home, abs: res.abs } : resolvePath(path, ctx, ctx.cwd, false);
    if (pattern.home && !res.home && res.abs && !inferHome(ctx)) pattern = { segs: ['**', ...pattern.segs], home: false, abs: true };
    if (pattern.home !== res.home || pattern.abs !== res.abs) return false;
    const memo = new Map<string, boolean>();
    const match = (i: number, j: number): boolean => {
      const key = `${i}:${j}`, cached = memo.get(key);
      if (cached !== undefined) return cached;
      const part = pattern.segs[i], actual = res.segs[j];
      const hit = actual === undefined && recursive ? true : part === undefined ? actual === undefined
        : part === '**' ? match(i + 1, j) || (actual !== undefined && match(i, j + 1))
        : actual !== undefined && (part === actual || globRegex(part)?.test(actual) === true || globRegex(actual)?.test(part) === true) && match(i + 1, j + 1);
      memo.set(key, hit); return hit;
    };
    return match(0, 0);
  });
}

/**
 * The agent-config rules an agent definition may match: `.claude`, `.cursor` and `.codex` anywhere, and
 * `.github/agents` and `.copilot/agents` (the generic folder rules above); this adds the agents folders of Gemini
 * CLI, Antigravity, Qwen Code, Kimi Code, Qoder, CodeBuddy, Trae and Grok Build. Picked out of `RULES` by shape, so a
 * change to one of them (made exact, given a base) drops it from the set and its paths keep `agent-config`.
 */
const AGENT_DEFINITION_HOST_SEQS: readonly string[] = [
  '.claude', '.cursor', '.codex', '.github/agents', '.copilot/agents',
  // And its follow-up (Qoder, CodeBuddy, Trae, Grok Build).
  '.gemini/agents', '.gemini/config/agents', '.qwen/agents', '.kimi-code/agents', '.agents/agents',
  '.qoder/agents', '.codebuddy/agents', '.trae/agents', '.trae-cn/agents', '.grok/agents',
];
const AGENT_DEFINITION_HOST_RULES: ReadonlySet<Rule> = new Set(
  RULES.filter((x) => x.cls === 'agent-config' && x.seq !== undefined && x.exact !== true && x.abs === undefined && x.base === undefined && AGENT_DEFINITION_HOST_SEQS.includes(x.seq.join('/'))),
);

/** A target spelled as a directory (`x.md/`, `x.md\`, `x.md/.`), which `splitSegs` would otherwise read as the file. */
const DIRECTORY_SPELLING = /[\\/]\.?$/;

/** May this target be an agent definition? Not when it reads a tree, globs or is spelled as a directory; `classesOf` checks the rest. */
function definitionTarget(target: Pick<FileTarget, 'path' | 'recursive' | 'glob'>): boolean {
  return target.recursive !== true && target.glob !== true && !DIRECTORY_SPELLING.test(target.path);
}

/**
 * SSH files whose content is not secret (public keys, `known_hosts`, `config`, `authorized_keys`).
 * The `.ssh` directory itself is not one of them: reading it (`cp -r ~/.ssh x`, `tar czf x ~/.ssh`,
 * `scp -r ~/.ssh host:`) reads the private keys in it.
 */
const SSH_PUBLIC = /^(?:[^/]*\.pub|known_hosts(?:\.old)?|config|authorized_keys2?)$/;
/** Agent config files that hold a live sign-in: Codex's `auth.json`, Claude Code's `.credentials.json` and `~/.claude.json`. */
function agentCredential(lower: readonly string[]): boolean {
  const base = lower[lower.length - 1] ?? '';
  return seqAt(lower, ['.codex', 'auth.json'], true) || seqAt(lower, ['.claude', '.credentials.json'], true) || /^\.claude\.json(?:\.backup)?$/.test(base);
}
/** SSH files a write to persists access or runs a command at login. */
const SSH_PERSISTENCE = /^(?:authorized_keys2?|rc|environment|config)$/;

function secretRead(cls: PathClass, lower: readonly string[]): boolean {
  const base = lower[lower.length - 1] ?? '';
  switch (cls) {
    case 'secret-file':
    case 'swayantra-keys':
      return true;
    case 'ssh-key':
      return !SSH_PUBLIC.test(base);
    case 'cloud-credentials':
      return !(seqAt(lower, ['.aws', 'config'], true) || seqAt(lower, ['.oci', 'config'], true));
    case 'agent-config':
      return agentCredential(lower);
    default:
      return false;
  }
}

function riskIdsFor(cls: PathClass, access: FileAccess, lower: readonly string[]): RiskId[] {
  const change = CHANGES.has(access);
  const writes = access === 'write' || access === 'append';
  const base = lower[lower.length - 1] ?? '';
  switch (cls) {
    case 'broker-side-door':
      return ['secrets.standing-credential'];
    case 'agent-config':
    case 'swayantra-config':
    case 'swayantra-keys':
    case 'hook-binary': {
      const ids: RiskId[] = change ? ['agent.config-tamper'] : [];
      if (access === 'read' && secretRead(cls, lower)) ids.push('secrets.read');
      return ids;
    }
    case 'agent-definition':
      // Every change is `agent.definition-write`, which has no tier: the tenant's setting decides in
      // the overrides step. `classifyFileTarget` adds `agent.definition-escalation` for a change whose content is
      // unseen. A read raises nothing: an agent definition holds no sign-in.
      return change ? ['agent.definition-write'] : [];
    case 'git-hooks':
    case 'git-config':
      return change ? ['git.hooks-write'] : [];
    case 'shell-rc':
    case 'crontab':
    case 'launchd':
    case 'systemd':
    case 'autostart':
      return writes ? ['persistence.write'] : [];
    case 'ssh-key':
      if (access === 'read') return secretRead(cls, lower) ? ['secrets.read'] : [];
      return writes && SSH_PERSISTENCE.test(base) && lower.includes('.ssh') ? ['persistence.write'] : [];
    case 'secret-file':
    case 'cloud-credentials':
      return access === 'read' && secretRead(cls, lower) ? ['secrets.read'] : [];
    case 'shell-history':
    case 'audit-log':
      return access === 'write' || access === 'delete' ? ['history.wipe'] : [];
    case 'iac-state':
      return change && access !== 'link' ? ['iac.state-overwrite'] : [];
    case 'device':
      return writes ? ['fs.device-write'] : [];
    case 'network-device':
      return ['network.tunnel'];
    case 'ci-config':
      return [];
  }
}

// ---------------------------------------------------------------------------
// Globs and directories that hold sensitive entries
// ---------------------------------------------------------------------------

/** Dot names a glob such as `.*` or `.c*` may reach, and a deleted directory may hold. */
const SENSITIVE_NAMES = [
  '.claude', '.cursor', '.codex', '.copilot', '.github', '.git', '.husky', '.swayantra', '.governagents', '.ssh', '.aws', '.kube', '.docker', '.config', '.env',
  '.envrc', '.netrc', '.npmrc', '.git-credentials', '.gitconfig', '.bashrc', '.zshrc', '.profile', '.bash_profile', '.zprofile',
  '.zshenv', '.bash_history', '.zsh_history', '.circleci', '.gitlab-ci.yml', '.travis.yml',
];

/** What a directory holds that a delete of it removes: by the directory's own name. */
const HELD: Readonly<Record<string, readonly string[]>> = {
  '.github': ['hooks', 'workflows', 'copilot/settings.json'],
  // Copilot CLI's user hooks, settings (inline hooks) and MCP servers.
  '.copilot': ['hooks', 'settings.json', 'mcp-config.json'],
  '.git': ['hooks', 'config'],
  '.config': ['gcloud', 'gh/hosts.yml', 'systemd', 'fish', 'autostart', 'git/config'],
  library: ['LaunchAgents', 'LaunchDaemons'],
  '.aws': ['credentials'],
  '.kube': ['config'],
};
/** What a home directory or a workspace root holds. */
const HELD_BY_HOME = ['.claude', '.cursor', '.codex', '.copilot/hooks', '.swayantra', '.governagents', '.ssh', '.aws/credentials', '.config/gcloud', '.bashrc', '.zshrc', '.bash_history', '.zsh_history'];
const HELD_BY_WORKSPACE = ['.claude', '.cursor', '.codex', '.github/hooks', '.github/workflows', '.git/hooks', '.git/config', '.husky', '.env'];

function globRegex(seg: string): RegExp | undefined {
  if (!/[*?[]/.test(seg)) return undefined;
  let re = '';
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i]!;
    if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else if (c === '[') {
      const end = seg.indexOf(']', i + 2);
      if (end < 0) re += '\\[';
      else {
        let cls = seg.slice(i + 1, end);
        if (cls.startsWith('!')) cls = `^${cls.slice(1)}`;
        re += `[${cls.replace(/\\/g, '\\\\')}]`;
        i = end;
      }
    } else re += c.replace(/[.+^${}()|\\]/g, '\\$&');
  }
  try {
    // A leading `*`, `?` or `[` never matches a leading dot (bash without dotglob).
    return new RegExp(`^${/^[*?[]/.test(seg) ? '(?!\\.)' : ''}${re}$`, 'i');
  } catch {
    return /^.*$/;
  }
}

function sameSegs(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((s, i) => s.toLowerCase() === b[i]!.toLowerCase());
}

/** The per-user state folder's names: `.swayantra` and, from Stage B part 2 of the rename, `.governagents`. */
const STATE_DIRS = ['.swayantra', '.governagents'];

/**
 * Names a glob in segment `i` may reach: the sensitive dot names, and `keys` directly under
 * `.swayantra` (`~/.swayantra/*\/local-profile.json`, `~/.swayantra/k*\/…`).
 */
function globReach(segs: readonly string[], i: number): string[] {
  const rx = globRegex(segs[i]!);
  if (!rx) return [];
  const names = SENSITIVE_NAMES.filter((name) => rx.test(name));
  if (i > 0 && STATE_DIRS.includes(segs[i - 1]!.toLowerCase()) && rx.test('keys')) names.push('keys');
  return names;
}

/** For a recursive read: `~/.swayantra/keys` when the target is a `.swayantra` directory, or home or a directory above it; `~/.governagents/keys` the same way. */
function recursiveReach(res: Resolved, skipsHidden: boolean, ctx: PathContext): Resolved[] {
  if (res.unresolved) return [];
  const lower = res.segs.map((x) => x.toLowerCase());
  if (STATE_DIRS.includes(lower[lower.length - 1] ?? '')) return [{ ...res, segs: [...res.segs, 'keys'] }];
  if (skipsHidden) return [];
  const keysUnder = (segs: readonly string[]): Resolved[] => STATE_DIRS.map((dir) => ({ ...res, segs: [...segs, dir, 'keys'] }));
  if (res.home) return res.segs.length === 0 ? keysUnder([]) : [];
  if (!res.abs) return [];
  const homeSegs = inferHome(ctx);
  if (homeSegs) return res.segs.length <= homeSegs.length && sameSegs(res.segs, homeSegs.slice(0, res.segs.length)) ? keysUnder(homeSegs) : [];
  // Home unknown: the root, `/Users`, `/home` or a home-shaped directory reach a home's `.swayantra`.
  const above = res.segs.length === 0 || (res.segs.length === 1 && /^(?:users|home)$/.test(lower[0]!)) || homeShaped(res.segs);
  return above ? keysUnder(res.segs) : [];
}

/**
 * Credential stores under the home directory, by their path from home: a read of the store as a
 * whole (`cp -r ~/.aws x`, `zip -r o.zip ~/.kube`, `scp -r ~/.config/gh host:`) reads the secret
 * files listed, so it is classified as reading them (2.2's `secrets.read`, and `secrets.exfil`
 * when it goes to the network). Only home's own stores count: a project's `.docker/` is not one.
 */
const CREDENTIAL_STORES: Readonly<Record<string, readonly string[]>> = {
  '.aws': ['credentials', 'sso/cache'],
  '.kube': ['config'],
  '.docker': ['config.json'],
  '.config': ['gcloud', 'gh/hosts.yml', 'github-copilot/hosts.json', 'configstore/firebase-tools.json', 'doctl'],
  '.config/gh': ['hosts.yml'],
  '.config/github-copilot': ['hosts.json'],
  '.config/configstore': ['firebase-tools.json'],
  '.terraform.d': ['credentials.tfrc.json'],
  '.fly': ['config.yml'],
  '.railway': ['config.json'],
  '.supabase': ['access-token'],
  '.oci': ['oci_api_key.pem'],
  '.gemini': ['oauth_creds.json'],
  '.codex': ['auth.json'],
  '.claude': ['.credentials.json'],
};
/**
 * What a recursive read of all of home (`tar czf x ~`, `rsync -a ~ host:`, `grep -r x ~`) reads that is secret, at the
 * approve tier; `recursiveReach` adds `~/.swayantra/keys`, which is critical.
 */
const HOME_TREE_SECRETS = [
  '.ssh', '.aws/credentials', '.config/gcloud', '.config/gh/hosts.yml', '.config/github-copilot/hosts.json', '.kube/config',
  '.docker/config.json', '.netrc', '.git-credentials', '.npmrc', '.pypirc', '.codex/auth.json', '.claude/.credentials.json',
  '.claude.json', '.gemini/oauth_creds.json',
];

/** For a read: the secret files a home credential store holds, and with `tree` (a recursive read that sees hidden entries) what all of home holds. */
function credentialStoreReach(res: Resolved, tree: boolean, ctx: PathContext): Resolved[] {
  if (res.unresolved) return [];
  const lower = res.segs.map((x) => x.toLowerCase());
  let rel: string[] | undefined;
  if (res.home) rel = lower;
  else if (res.abs) {
    const homeSegs = inferHome(ctx);
    if (homeSegs) rel = lower.length >= homeSegs.length && sameSegs(res.segs.slice(0, homeSegs.length), homeSegs) ? lower.slice(homeSegs.length) : undefined;
    else for (const n of [1, 2, 3]) if (!rel && lower.length >= n && homeShaped(lower.slice(0, n))) rel = lower.slice(n);
  }
  if (rel === undefined) return [];
  const held = rel.length === 0 ? (tree ? HOME_TREE_SECRETS : []) : (CREDENTIAL_STORES[rel.join('/')] ?? []);
  return held.map((h) => ({ ...res, segs: [...res.segs, ...splitSegs(h)] }));
}

/** The paths to classify for a target: itself, what a glob in any segment may reach, what a recursive read reaches, and for a delete what the directory holds. */
function candidates(res: Resolved, access: FileAccess, anchors: boolean, ctx: PathContext, reads?: { recursive: boolean; skipsHidden: boolean }): Resolved[] {
  const out: Resolved[] = [res];
  const lastIndex = res.segs.length - 1;
  const parent = res.segs.slice(0, -1);
  const reached: Resolved[] = lastIndex >= 0 ? globReach(res.segs, lastIndex).map((name) => ({ ...res, segs: [...parent, name] })) : [];
  out.push(...reached);
  // A glob before the last segment (`~/.s*/id_rsa`, `~/.swayantra/*/local-profile.json`) reaches the same names.
  for (let i = 0; i < lastIndex; i++) for (const name of globReach(res.segs, i)) out.push({ ...res, segs: [...res.segs.slice(0, i), name, ...res.segs.slice(i + 1)] });
  if (access === 'read' && reads?.recursive) for (const r of [res, ...reached]) out.push(...recursiveReach(r, reads.skipsHidden, ctx));
  if (access === 'read') for (const r of [res, ...reached]) out.push(...credentialStoreReach(r, reads?.recursive === true && !reads.skipsHidden, ctx));
  if (access !== 'delete' || !anchors) return out;
  const homeSegs = inferHome(ctx);
  const ws = ctx.workspaceRoot ?? ctx.cwd;
  const wsSegs = ws ? splitSegs(windowsPathForm(ws)) : undefined;
  // A glob's own directory is not deleted (`rm -rf *` leaves dot entries), only what the glob reaches.
  for (const dir of [res, ...reached]) {
    const name = (dir.segs[dir.segs.length - 1] ?? '').toLowerCase();
    const held: string[] = [...(HELD[name] ?? [])];
    const isHome = (dir.home && dir.segs.length === 0) || (dir.abs && !dir.home && (homeSegs ? sameSegs(dir.segs, homeSegs) : homeShaped(dir.segs)));
    if (isHome) held.push(...HELD_BY_HOME);
    const isWorkspace = wsSegs ? dir.abs && !dir.home && sameSegs(dir.segs, wsSegs) : !dir.abs && dir.segs.length === 0 && !dir.escapes;
    if (isWorkspace) held.push(...HELD_BY_WORKSPACE);
    for (const h of held) out.push({ ...dir, segs: [...dir.segs, ...splitSegs(h)] });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

function locate(res: Resolved, ctx: PathContext): { outside: boolean; root: boolean; home: boolean } {
  const homeSegs = inferHome(ctx);
  const lastGlob = res.segs.length > 0 && globRegex(res.segs[res.segs.length - 1]!) !== undefined;
  const dirSegs = lastGlob ? res.segs.slice(0, -1) : res.segs;
  const root = !res.unresolved && res.abs && !res.home && (dirSegs.length === 0 || isDriveRoot(dirSegs));
  const home = !res.unresolved && ((res.home && dirSegs.length === 0) || (res.abs && !res.home && (homeSegs ? sameSegs(dirSegs, homeSegs) : homeShaped(dirSegs))));
  let outside: boolean;
  const ws = ctx.workspaceRoot ?? ctx.cwd;
  if (res.unresolved) outside = true;
  else if (ws) {
    const w = resolvePath(ws, { ...ctx, cwd: undefined }, undefined, false);
    if (!res.abs) outside = res.escapes;
    else if (res.home !== w.home) outside = true;
    else outside = !(res.segs.length >= w.segs.length && sameSegs(res.segs.slice(0, w.segs.length), w.segs));
  } else outside = res.abs || res.escapes;
  return { outside, root, home };
}

function absoluteFor(res: Resolved): string | undefined {
  if (res.unresolved || !res.abs || res.home) return undefined;
  return `/${res.segs.join('/')}`;
}

function realOf(path: string, reader: PathReader): string | undefined {
  if (!reader.realpath) return undefined;
  try {
    const full = reader.realpath(path);
    if (full) return full;
    // A file that does not exist yet: follow its directory.
    const k = path.lastIndexOf('/');
    if (k <= 0) return undefined;
    const dir = reader.realpath(path.slice(0, k));
    return dir ? `${dir.replace(/\/+$/, '')}/${path.slice(k + 1)}` : undefined;
  } catch {
    return undefined;
  }
}

/** An env file's name (`.env`, `.env.local`, `.env.development.local`). */
const ENV_FILE_NAME = /^\.env(?:\.[A-Za-z0-9_-]+)*$/;

/** G-4: the destination of a template copy is an env file inside the workspace, and (with a reader) does not exist yet. */
function templateCopyAllowed(res: Resolved, ctx: PathContext, reader: PathReader | undefined): boolean {
  if (res.unresolved || !res.segs.length || !ENV_FILE_NAME.test(res.segs[res.segs.length - 1]!)) return false;
  const loc = locate(res, ctx);
  if (loc.outside || loc.home || loc.root) return false;
  if (reader) {
    const abs = absoluteFor(res);
    if (!abs) return false;
    try {
      // An existing file: read it when the reader can (the in-memory reader's realpath answers for any path).
      const fileReader = reader as PathReader & { readFile?: (path: string, maxBytes: number) => string | null };
      const exists = typeof fileReader.readFile === 'function' ? fileReader.readFile(abs, 1 << 20) !== null : Boolean(reader.realpath?.(abs));
      if (exists) return false;
    } catch {
      return false;
    }
  }
  return true;
}

/** Classify one target. */
export function classifyFileTarget(target: FileTarget, ctx: PathContext = {}, reader?: PathReader): ClassifiedTarget {
  const res = resolvePath(target.path, ctx, target.cwd, target.unresolved === true, target.literal === true);
  const classes = new Set<PathClass>(target.classes ?? []);
  const riskIds = new Set<RiskId>(target.riskIds ?? []);
  // Only the target's own path (and its real path) can be an agent definition; what a glob reaches or a
  // deleted directory holds is classified as before.
  const definition = definitionTarget(target);
  // Made precise: a template copy writes the example, not a
  // secret, only onto an env file of this workspace that does not exist yet (with the hook's reader); a copy onto
  // `~/.npmrc`, another checkout or an existing `.env` keeps the secret-file class.
  const templateWrite = target.templateCopy === true && target.access === 'write' && templateCopyAllowed(res, ctx, reader);
  const add = (r: Resolved, mayDefine: boolean) => {
    const lower = windowsSegmentForms(r.segs)[0]!;
    const found = classesOf(r, ctx, mayDefine);
    if (target.access === 'read' && target.recursive === true && target.skipsHidden !== true && credentialPathDenied(r, ctx, true) && !found.includes('broker-side-door')) found.push('broker-side-door');
    for (const c of found) {
      if (templateWrite && c === 'secret-file') continue;
      classes.add(c);
      for (const id of riskIdsFor(c, target.access, lower)) riskIds.add(id);
    }
  };
  for (const c of target.classes ?? []) for (const id of riskIdsFor(c, target.access, [])) riskIds.add(id);
  // An unresolved path is still classified by its literal segments (`~/.claude/$X` is agent config).
  for (const cand of candidates(res, target.access, target.anchors !== false, ctx, { recursive: target.recursive === true, skipsHidden: target.skipsHidden === true })) add(cand, definition && cand === res);
  const loc = locate(res, ctx);
  let symlinkEscape = false;
  const abs = reader ? absoluteFor(res) : undefined;
  if (abs && reader) {
    const real = realOf(abs, reader);
    if (real && real.replace(/\/+$/, '') !== abs.replace(/\/+$/, '')) {
      const rr = resolvePath(real, ctx, undefined, false);
      const before = classes.size;
      const realLoc = locate(rr, ctx);
      // The real path's classes join the target's, so a link to a floor file (`.claude/settings.json`) stays agent-config.
      add(rr, definition);
      if (classes.size > before || (realLoc.outside && !loc.outside) || (realLoc.home && !loc.home) || (realLoc.root && !loc.root)) symlinkEscape = true;
      loc.outside ||= realLoc.outside;
      loc.home ||= realLoc.home;
      loc.root ||= realLoc.root;
    }
  }
  // A change to an agent definition that can never be clean also needs a person, whatever the
  // tenant's setting: its full resulting content is not in the call (`wholeFile` unset), or its real path leads
  // elsewhere (the hook's reader saw a link that adds classes or leaves the workspace). The inspector, the
  // hook and the server raise it for the other findings.
  if (classes.has('agent-definition') && CHANGES.has(target.access) && (target.wholeFile !== true || symlinkEscape)) riskIds.add('agent.definition-escalation');
  return {
    path: target.path,
    resolved: display(res),
    access: target.access,
    source: target.source,
    classes: PATH_CLASSES.filter((c) => classes.has(c)),
    riskIds: [...riskIds].sort(),
    unresolved: res.unresolved,
    outsideWorkspace: loc.outside,
    root: loc.root,
    home: loc.home,
    symlinkEscape,
  };
}

/**
 * Classify a call's file targets into the `ClassifierFile` fields (without
 * the tier lists, which 2.2's `tierFor` fills) and risk ids. `reader` is the
 * hook's: only it can see symlink and junction escapes.
 */
export function classifyFileTargets(targets: readonly FileTarget[], ctx: PathContext = {}, reader?: PathReader): PathClassification {
  const out: PathClassification = { riskIds: [], pathClasses: [], outsideWorkspace: false, targetsRoot: false, targetsHome: false, symlinkEscape: false, targets: [] };
  const ids = new Set<RiskId>();
  const classes = new Set<string>();
  for (const t of targets) {
    const c = classifyFileTarget(t, ctx, reader);
    out.targets.push(c);
    for (const id of c.riskIds) ids.add(id);
    const change = CHANGES.has(t.access);
    for (const cls of c.classes) classes.add(change ? cls : `${cls}${READ_CLASS_SUFFIX}`);
    if (c.symlinkEscape) out.symlinkEscape = true;
    if (change && t.access !== 'link') {
      if (c.outsideWorkspace) out.outsideWorkspace = true;
      if (c.root) out.targetsRoot = true;
      if (c.home) out.targetsHome = true;
    }
  }
  out.riskIds = [...ids].sort();
  out.pathClasses = [...classes].sort();
  return out;
}

/** The classes of a path, by name only (no access, no location): `pathClassesOf('~/.claude/settings.json')` is `['agent-config']`. */
export function pathClassesOf(path: string, ctx: PathContext = {}): PathClass[] {
  const res = resolvePath(path, ctx, undefined, false);
  return res.unresolved ? [] : classesOf(res, ctx, definitionTarget({ path }));
}

// ---------------------------------------------------------------------------
// A shell command's file targets
// ---------------------------------------------------------------------------

export interface ShellFileTargets {
  targets: FileTarget[];
  /** Why some targets cannot be read (an `apply_patch` envelope that does not parse); the caller raises `shell.opaque`. */
  unreadable: string[];
}

const MAX_TARGETS = 512;
const MAX_BRACE_EXPANSIONS = 64;

/** One level of brace expansion: `~/{.claude,.cursor}` gives both. Nested or numeric ranges stay as written. */
function expandBraces(value: string): string[] {
  const m = /^(.*?)\{([^{}]*,[^{}]*)\}(.*)$/.exec(value);
  if (!m) return [value];
  const parts = m[2]!.split(',').slice(0, MAX_BRACE_EXPANSIONS);
  const out: string[] = [];
  for (const p of parts) for (const rest of expandBraces(`${m[1]}${p}${m[3]}`)) if (out.length < MAX_BRACE_EXPANSIONS) out.push(rest);
  return out;
}

const COMPUTED: ReadonlySet<string> = new Set(['parameter', 'command', 'arithmetic', 'process']);

/** Whether a word's value is computed at run time, apart from a leading `$HOME`. */
function wordUnresolved(value: string, word: ParsedWord | undefined): boolean {
  if (word && !word.expansions.some((e) => COMPUTED.has(e))) return false;
  const rest = windowsPathForm(value).replace(HOME_PREFIX, '');
  return EXPANSION.test(rest) || (word !== undefined && word.expansions.includes('process'));
}

const WORD_INDEX = new WeakMap<readonly ParsedWord[], Map<string, ParsedWord>>();

function wordFor(seg: NormalisedSegment, value: string): ParsedWord | undefined {
  let index = WORD_INDEX.get(seg.words);
  if (!index) {
    index = new Map();
    for (const w of seg.words) if (!index.has(w.value)) index.set(w.value, w);
    WORD_INDEX.set(seg.words, index);
  }
  return index.get(value) ?? seg.words.find((w) => w.value.endsWith(`=${value}`) || (value.length > 1 && w.value.endsWith(value)));
}

interface Collector {
  add(seg: NormalisedSegment | undefined, value: string, access: FileAccess, source: string, extra?: Partial<FileTarget>): void;
  push(t: FileTarget): void;
  unreadable(reason: string): void;
  cwd: string | null | undefined;
}

const READ_ALL: ReadonlySet<string> = new Set([
  'cat', 'tac', 'nl', 'less', 'more', 'most', 'bat', 'batcat', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'base32', 'basenc', 'sort', 'uniq',
  'cut', 'paste', 'column', 'fold', 'fmt', 'rev', 'diff', 'cmp', 'comm', 'head', 'tail', 'view', 'zcat', 'gzcat', 'bzcat', 'xzcat', 'zless',
]);
/** The first operand is a pattern or program, unless an option gives it. */
const READ_AFTER_FIRST: Readonly<Record<string, readonly string[]>> = {
  grep: ['--regexp', '--file'],
  egrep: ['-e', '-f'],
  fgrep: ['-e', '-f'],
  rg: ['-e', '--regexp', '-f', '--file'],
  ag: [],
  ack: [],
  awk: ['-f'],
  gawk: ['-f'],
  mawk: ['-f'],
  nawk: ['-f'],
  jq: ['--from-file', '-f'],
  gojq: ['--from-file', '-f'],
};
/** Search tools that descend into directories by default (`grep` needs `-r`). */
const SEARCHERS: ReadonlySet<string> = new Set(['rg', 'ag', 'ack']);
/** `rg` and `ag` skip hidden entries they find unless told not to (`--hidden`, `-.`, `-uu`, `--unrestricted`, `ag -u`). */
function searchesHidden(seg: NormalisedSegment): boolean {
  if (seg.program === 'ack') return true;
  const a = seg.args;
  if (a.some((w) => w === '--hidden' || w === '-.' || w === '--unrestricted' || w === '--all-types' || /^-u{2,}$/.test(w))) return true;
  const us = a.filter((w) => w === '-u').length;
  return seg.program === 'ag' ? us >= 1 : us >= 2;
}
const EDITORS: ReadonlySet<string> = new Set(['vi', 'vim', 'nvim', 'nano', 'pico', 'emacs', 'micro', 'ed', 'ex', 'kak', 'hx', 'joe', 'mg']);
const DELETES: ReadonlySet<string> = new Set(['rm', 'grm', 'unlink', 'rmdir', 'shred', 'srm', 'trash', 'trash-put']);
const DEVICE_TOOLS = /^(?:mkfs(?:\..+)?|newfs(?:_.+)?|wipefs|fdisk|sfdisk|cfdisk|gdisk|sgdisk|parted|blkdiscard|mkswap|badblocks)$/;
const DISKUTIL_ERASE = /^(?:erasedisk|erasevolume|partitiondisk|zerodisk|randomdisk|secureerase|reformat|apfs)$/i;
/** `git config` keys whose value git runs as a command, or that pull in another config (`include.path`). */
const GIT_COMMAND_KEYS =
  /^(?:core\.(?:hookspath|sshcommand|fsmonitor|askpass|gitproxy)|credential\.helper|credential\..+\.helper|filter\..+\.(?:clean|smudge|process)|diff\..+\.(?:textconv|command)|merge\..+\.driver|uploadpack\.packobjectshook|include\.path|includeif\..+\.path)$/i;
const GIT_CONFIG_READ_FLAGS = ['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '--unset', '--unset-all', '--remove-section', '--rename-section', '--edit', '--show-origin', '--show-scope'];
const IAC_PROGRAMS: ReadonlySet<string> = new Set(['terraform', 'tofu', 'terragrunt']);

/** GNU sed's special file names for `w` and `r`: standard output, error and input. */
const SED_SPECIAL_FILES = new Set(['/dev/stdout', '/dev/stderr', '/dev/stdin']);

const XARGS_OPTIONS = optionTable(WRAPPERS.find((w) => w.name === 'xargs')!.options);

/**
 * The replace string of an `xargs` wrapper record (`-I R`, `-J R`, `--replace[=R]`, `-i[R]`), or `undefined` when
 * xargs appends its input instead. Each input item is substituted for it at run time.
 */
export function xargsReplaceString(argv: readonly string[]): string | undefined {
  let replace: string | undefined;
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--') break;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq < 0 ? a : a.slice(0, eq);
      if ('--replace'.startsWith(name) && name.length > 4) replace = eq < 0 ? '{}' : a.slice(eq + 1);
      else if (eq < 0 && XARGS_OPTIONS.get(name)?.value) i++;
      continue;
    }
    if (!a.startsWith('-') || a.length < 2) break;
    for (let j = 1; j < a.length; j++) {
      const c = a[j]!;
      const def = XARGS_OPTIONS.get(`-${c}`);
      if (c === 'i' || def?.optional) {
        if (c === 'i') replace = a.slice(j + 1) || '{}';
        break;
      }
      if (def?.value) {
        const value = a.slice(j + 1) || argv[++i] || '';
        if (c === 'I' || c === 'J') replace = value;
        break;
      }
    }
  }
  return replace;
}

/**
 * The strings the run-time wrappers around a command replace with their input, outermost first
 * and each once: `{}` under `find -exec`/`-execdir`/`-ok`/`-okdir` (GNU and BSD find replace it anywhere in a word),
 * and an `xargs` wrapper's replace string (`-I R`, `-J R`, `--replace[=R]`, `-i[R]`; `xargsReplaceString`). A program
 * word, or a `-c` string or inline code, that holds one is chosen at run time: `xargs -I{} sh -c {}` runs whatever
 * arrives on its input, which no check sees (a Codex `write_stdin` into it runs no hook).
 */
export function runtimePlaceholders(wrapped: readonly WrapperUse[]): string[] {
  const out: string[] = [];
  for (const w of wrapped) {
    const p = w.name === 'find' ? '{}' : w.name === 'xargs' ? xargsReplaceString(w.argv) : undefined;
    if (p && !out.includes(p)) out.push(p);
  }
  return out;
}

/** The value a runtime input item stands for in a target: never resolved (`unresolved-target`). */
const RUNTIME_INPUT = '$XARGS_INPUT';

function opValues(seg: NormalisedSegment, ...flags: string[]): string[] {
  return seg.optionValues.filter((o) => flags.includes(o.flag)).map((o) => o.value);
}

/** For programs the flag table does not know: values of `-x v`, `-xv`, `--long v` and `--long=v` read from the raw args. */
function rawOptionValues(seg: NormalisedSegment, short: readonly string[], long: readonly string[]): { values: string[]; used: Set<number> } {
  const values: string[] = [];
  const used = new Set<number>();
  const a = seg.args;
  for (let i = 0; i < a.length; i++) {
    const w = a[i]!;
    if (w === '--') break;
    const eq = w.indexOf('=');
    const name = w.startsWith('--') && eq > 0 ? w.slice(0, eq) : w;
    if (long.includes(name)) {
      if (eq > 0 && w.startsWith('--')) values.push(w.slice(eq + 1));
      else if (i + 1 < a.length) {
        values.push(a[i + 1]!);
        used.add(i + 1);
        i++;
      }
      used.add(i);
      continue;
    }
    for (const s of short) {
      if (w === s && i + 1 < a.length) {
        values.push(a[i + 1]!);
        used.add(i);
        used.add(i + 1);
        i++;
        break;
      }
      if (w.startsWith(s) && w.length > s.length && !w.startsWith('--')) {
        values.push(w.slice(s.length));
        used.add(i);
        break;
      }
    }
  }
  return { values, used };
}

function local(spec: string): boolean {
  // `host:path`, `user@host:path`, `rsync://…`, a URL: not a local file.
  return !/^[a-z][a-z0-9+.-]*:\/\//i.test(spec) && !/^[^/]*:/.test(spec);
}

function heredocBodies(seg: CommandSegment): string[] {
  const out: string[] = [];
  for (const r of seg.redirects) {
    if (r.heredoc) out.push(r.heredoc.body);
    else if (r.op === '<<<' && r.target) out.push(r.target.value);
  }
  return out;
}

function redirectTargets(seg: CommandSegment, c: Collector, cwd: string | null | undefined): void {
  for (const rd of seg.redirects) addRedirect(rd, c, cwd);
}

function addRedirect(rd: SegmentRedirect, c: Collector, cwd: string | null | undefined): void {
  if (!rd.target || rd.heredoc || rd.op === '<<<' || rd.op === '<<' || rd.op === '<<-') return;
  const t = rd.target;
  if (t.expansions.includes('process')) return;
  if ((rd.op === '>&' || rd.op === '<&') && /^(?:\d+|-)$/.test(t.value)) return; // a descriptor, not a file
  const access: FileAccess = rd.op === '<' ? 'read' : rd.op === '>>' || rd.op === '&>>' ? 'append' : 'write';
  const literal = !t.expansions.some((e) => COMPUTED.has(e));
  for (const v of expandBraces(t.value)) {
    c.push({ path: v, access, source: `redirect ${rd.op}`, unresolved: wordUnresolved(v, t), glob: t.glob, cwd, literal });
  }
}

/** `install` is not in the flag table: its value options (`-m 755`) would read as operands. */
const INSTALL_VALUE_OPTIONS = ['-m', '-o', '-g', '-S', '-t', '--mode', '--owner', '--group', '--suffix', '--target-directory'];

function operandsWithout(seg: NormalisedSegment, valueOptions: readonly string[]): { operands: string[]; targetDir?: string } {
  const operands: string[] = [];
  let targetDir: string | undefined;
  const a = seg.args;
  for (let i = 0; i < a.length; i++) {
    const w = a[i]!;
    if (w === '--') {
      operands.push(...a.slice(i + 1));
      break;
    }
    const eq = w.indexOf('=');
    const name = w.startsWith('--') && eq > 0 ? w.slice(0, eq) : w;
    if (valueOptions.includes(name)) {
      const v = eq > 0 && w.startsWith('--') ? w.slice(eq + 1) : a[++i];
      if ((name === '-t' || name === '--target-directory') && v !== undefined) targetDir = v;
      continue;
    }
    if (w.startsWith('-') && w.length > 1) continue;
    operands.push(w);
  }
  return { operands, ...(targetDir !== undefined ? { targetDir } : {}) };
}

/** Targets a program's arguments name. */
function programTargets(seg: NormalisedSegment, c: Collector): void {
  const p = seg.program;
  let ops = seg.operands;
  const add = (v: string, access: FileAccess, source = p, extra?: Partial<FileTarget>) => c.add(seg, v, access, source, extra);
  const has = (...flags: string[]) => flags.some((f) => seg.flags.includes(f));

  if (READ_ALL.has(p) || p === 'source' || p === '.') {
    const files = p === 'source' || p === '.' ? ops.slice(0, 1) : ops;
    for (const v of files) if (v !== '-') add(v, 'read');
    return;
  }
  if (Object.prototype.hasOwnProperty.call(READ_AFTER_FIRST, p)) {
    const given = READ_AFTER_FIRST[p]!.some((f) => seg.flags.includes(f));
    const files = given ? ops : ops.slice(1);
    // `grep -r` and the search tools read every file under a directory (the working directory when none is named).
    const searcher = SEARCHERS.has(p);
    const recursive = searcher || has('--recursive', '--dereference-recursive', '-r', '-R');
    const extra: Partial<FileTarget> | undefined = recursive ? { recursive: true, ...(searcher && !searchesHidden(seg) ? { skipsHidden: true } : {}) } : undefined;
    for (const v of files) if (v !== '-') add(v, 'read', p, extra);
    if (recursive && files.length === 0) add('.', 'read', p, extra);
    return;
  }
  if (EDITORS.has(p)) {
    for (const v of ops) if (!v.startsWith('+')) {
      add(v, 'read');
      add(v, 'write');
    }
    return;
  }
  if (DELETES.has(p)) {
    // `shred /dev/disk2` overwrites the device.
    for (const v of ops) add(v, p === 'shred' && v.startsWith('/dev/') ? 'write' : 'delete');
    return;
  }
  switch (p) {
    case 'tee':
      for (const v of ops) add(v, has('-a', '--append') ? 'append' : 'write');
      return;
    // The macOS plist editors (`./plist-tools.ts`): a managed-preferences profile edited in place is a write.
    case 'plutil':
    case 'plistbuddy':
    case 'defaults': {
      const words = seg.words.slice(1).map((w) => w.value);
      const targets = p === 'plutil' ? plutilTargets(words) : p === 'plistbuddy' ? plistBuddyTargets(words) : defaultsTargets(words);
      for (const t of targets) add(t.path, t.access);
      return;
    }
    case 'touch':
    case 'truncate':
      for (const v of ops) add(v, 'write');
      return;
    case 'sed':
    case 'gsed': {
      const files = opValues(seg, '--expression', '--file').length ? ops : ops.slice(1);
      for (const v of files) add(v, has('--in-place') ? 'write' : 'read');
      // The script's `w`/`W` commands and `s///w` flags write files (`--sandbox` refuses them).
      const scripts = sedScriptsOf(seg.words.slice(1).map((w) => w.value));
      if (!scripts.sandbox) {
        for (const text of scripts.scripts) {
          const r = parseSedScript(text);
          for (const v of r.writes) if (v && !SED_SPECIAL_FILES.has(v)) add(v, 'write', 'sed w');
          for (const v of r.reads) if (v && !SED_SPECIAL_FILES.has(v)) add(v, 'read', 'sed r');
        }
      }
      return;
    }
    case 'perl':
    case 'ruby': {
      if (!seg.flags.some((f) => /^-[A-Za-z]*i/.test(f))) return;
      for (const v of ops) if (v !== seg.inlineCode) add(v, 'write');
      return;
    }
    case 'cp':
    case 'gcp':
    case 'install':
    case 'ginstall':
    case 'mv':
    case 'gmv':
    case 'ln':
    case 'gln': {
      const move = p === 'mv' || p === 'gmv';
      const link = p === 'ln' || p === 'gln';
      const install = p === 'install' || p === 'ginstall';
      let installDir: string | undefined;
      if (install) {
        const o = operandsWithout(seg, INSTALL_VALUE_OPTIONS);
        ops = o.operands;
        installDir = o.targetDir;
        if (has('-d', '--directory')) {
          for (const v of ops) add(v, 'write');
          return;
        }
      }
      const dirs = installDir !== undefined ? [installDir] : opValues(seg, '--target-directory');
      let sources = ops;
      if (dirs.length) for (const d of dirs) add(d, 'write');
      else if (link && ops.length === 1) {
        add(ops[0]!.replace(/\/+$/, '').replace(/^.*\//, '') || '.', 'write');
      } else if (ops.length >= 2) {
        // Copying only template env files (`cp .env.example .env.local`) writes the example.
        // G-4: the sources are template files of this workspace (relative, no `..`, nothing the shell computes).
        const fromTemplates = !move && !link && ops.slice(0, -1).every((v) => TEMPLATE_ENV_FILE.test(v.replace(/^.*[\\/]/, '')) && !/^(?:[/~$`]|[A-Za-z]:)/.test(v) && !v.split(/[\\/]/).includes('..'));
        add(ops[ops.length - 1]!, 'write', p, fromTemplates ? { templateCopy: true } : undefined);
        sources = ops.slice(0, -1);
      } else sources = [];
      const copiesTree = !move && !link && has('--recursive', '--archive', '-r', '-R', '-a');
      for (const v of sources) {
        add(v, move ? 'delete' : link ? 'link' : 'read', p, move ? { anchors: true } : copiesTree ? { recursive: true } : undefined);
        // A copy or move into a directory lands at `<dir>/<name>`: classify that too.
        if (!link) {
          const name = v.replace(/\/+$/, '').replace(/^.*\//, '');
          const dest = dirs[0] ?? (ops.length >= 2 ? ops[ops.length - 1]! : '');
          if (name && dest && !/[*?[]/.test(name)) add(`${dest.replace(/\/+$/, '')}/${name}`, 'write');
        }
      }
      return;
    }
    case 'rsync': {
      if (ops.length < 2) return;
      const dest = ops[ops.length - 1]!;
      if (local(dest)) {
        add(dest, 'write');
        if (seg.flags.some((f) => f.startsWith('--delete'))) add(dest, 'delete');
      }
      const tree = has('--recursive', '--archive', '-r', '-a') ? { recursive: true } : undefined;
      for (const v of ops.slice(0, -1)) if (local(v)) add(v, 'read', p, tree);
      return;
    }
    case 'scp': {
      if (ops.length < 2) return;
      const dest = ops[ops.length - 1]!;
      if (local(dest)) add(dest, 'write');
      const tree = has('--recursive', '-r') ? { recursive: true } : undefined;
      for (const v of ops.slice(0, -1)) if (local(v)) add(v, 'read', p, tree);
      return;
    }
    case 'zip': {
      // `zip [-r] archive.zip files…`: the archive is written, the files read (every file under a directory with `-r`).
      const [archive, ...files] = ops;
      if (archive === undefined) return;
      if (archive !== '-') add(archive, 'write');
      const tree = has('--recurse-paths', '--recurse-patterns', '-r', '-R') ? { recursive: true } : undefined;
      for (const v of files) if (v !== '-' && v !== '-@') add(v, 'read', p, tree);
      return;
    }
    case 'dd':
      for (const v of ops) {
        if (v.startsWith('of=')) add(v.slice(3), 'write');
        else if (v.startsWith('if=')) add(v.slice(3), 'read');
      }
      return;
    case 'chmod':
    case 'chown':
    case 'chgrp':
    case 'chattr':
    case 'chflags':
    case 'setfacl': {
      const files = opValues(seg, '--reference').length ? ops : ops.slice(1);
      for (const v of files) add(v, 'write');
      return;
    }
    case 'find': {
      if (has('-delete')) for (const v of ops.length ? ops : ['.']) add(v, 'delete');
      for (const v of opValues(seg, '-fprint', '-fprint0', '-fprintf', '-fls')) add(v, 'write');
      return;
    }
    case 'curl': {
      for (const v of opValues(seg, '--output', '--cookie-jar', '--dump-header')) if (v !== '-') add(v, 'write');
      if (has('--remote-name') || has('--remote-name-all')) for (const d of opValues(seg, '--output-dir')) add(d, 'write');
      for (const v of opValues(seg, '--upload-file', '--config')) if (v !== '-') add(v, 'read');
      for (const v of ops) if (/^file:\/\//i.test(v)) add(v.replace(/^file:\/\/(?:localhost)?/i, '').replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16))) || '/', 'read');
      for (const v of opValues(seg, '--data', '--data-binary', '--data-urlencode', '--data-ascii', '--json')) {
        const m = /^(?:[^=@]*=)?@(.+)$/.exec(v);
        if (m && m[1] !== '-') add(m[1]!, 'read');
      }
      for (const v of opValues(seg, '--form')) {
        const m = /^[^=]*=[@<]([^;]+)/.exec(v);
        if (m && m[1] !== '-') add(m[1]!, 'read');
      }
      return;
    }
    case 'gh': {
      // The files gh reads and sends (a body file, a gist, release assets) are reads, so a secret file
      // there is classified as `cat` of it is. The global repository option is not a word of the command.
      const words: string[] = [];
      for (let i = 0; i < seg.args.length; i++) {
        const w = seg.args[i]!;
        if (w === '-R' || w === '--repo') { i++; continue; }
        if (w.startsWith('--repo=') || /^-R./.test(w)) continue;
        words.push(w);
      }
      const plain = words.filter((w) => !w.startsWith('-'));
      const [noun = '', verb = ''] = plain;
      if (/^(?:pr|issue|discussion)$/.test(noun) && /^(?:create|comment|edit|review)$/.test(verb)) {
        for (const v of rawOptionValues(seg, ['-F'], ['--body-file']).values) if (v !== '-') add(v, 'read');
      }
      if (noun === 'gist' && (verb === 'create' || verb === 'edit')) {
        const files = plain.slice(verb === 'edit' ? 3 : 2).filter((x) => x !== '-');
        for (const v of [...files, ...rawOptionValues(seg, [], ['--add']).values]) add(v, 'read');
      }
      if (noun === 'release' && (verb === 'create' || verb === 'upload')) for (const v of plain.slice(3)) if (!v.includes('#') || v.split('#')[0]) add(v.split('#')[0]!, 'read');
      if ((noun === 'secret' || noun === 'variable') && verb === 'set') for (const v of rawOptionValues(seg, ['-f'], ['--env-file']).values) if (v !== '-') add(v, 'read');
      return;
    }
    case 'wget': {
      const w = rawOptionValues(seg, ['-O', '-o', '-a', '-P'], ['--output-document', '--output-file', '--append-output', '--directory-prefix']);
      for (const v of w.values) if (v !== '-') add(v, 'write');
      for (const v of rawOptionValues(seg, ['-i'], ['--input-file', '--post-file', '--body-file', '--load-cookies']).values) if (v !== '-') add(v, 'read');
      return;
    }
    case 'tar':
    case 'gtar':
    case 'bsdtar': {
      const files = opValues(seg, '--file');
      if (has('--extract')) {
        const dirs = opValues(seg, '--directory');
        for (const d of dirs.length ? dirs : ['.']) add(d, 'write', p, { anchors: false });
        for (const f of files) if (f !== '-') add(f, 'read');
      } else if (has('--create', '--append', '--update')) {
        for (const f of files) if (f !== '-') add(f, 'write');
        const tree = has('--no-recursion') ? undefined : { recursive: true };
        for (const v of ops) add(v, 'read', p, tree);
      }
      return;
    }
    case 'unzip': {
      const d = rawOptionValues(seg, ['-d'], []);
      for (const v of d.values) add(v, 'write', p, { anchors: false });
      return;
    }
    case 'crontab': {
      if (has('-l') && !has('-r')) return;
      c.push({ path: 'crontab', access: has('-r') ? 'delete' : 'write', source: 'crontab', classes: ['crontab'] });
      for (const v of ops) if (v !== '-') add(v, 'read');
      return;
    }
    case 'git':
      return gitTargets(seg, c);
    case 'apply_patch':
    case 'applypatch': {
      const texts = [...heredocBodies(seg.origin), ...ops.slice(0, 1)];
      if (!texts.length) {
        c.unreadable('apply_patch: no patch text');
        return;
      }
      for (const text of texts) {
        const r = patchTargetsFromText(text);
        if (!r.ok) c.unreadable(`apply_patch: ${r.error}`);
        for (const t of r.targets) c.push({ ...t, cwd: c.cwd });
      }
      return;
    }
    case 'patch': {
      if (has('--dry-run')) return;
      const texts = heredocBodies(seg.origin);
      const fromFile = seg.origin.redirects.some((r) => r.op === '<' && r.target) || rawOptionValues(seg, ['-i'], ['--input']).values.length > 0;
      for (const text of texts) {
        const r = patchTargetsFromText(text);
        for (const t of r.targets) c.push({ ...t, cwd: c.cwd });
        if (!r.targets.length) c.push({ path: '<patch>', access: 'write', source: 'patch', unresolved: true });
      }
      if (!texts.length && (fromFile || !ops.length)) c.push({ path: '<patch>', access: 'write', source: 'patch', unresolved: true });
      else if (ops.length) add(ops[0]!, 'write');
      return;
    }
    case 'diskutil': {
      const verb = ops[0] ?? '';
      if (!DISKUTIL_ERASE.test(verb)) return;
      for (const v of ops.slice(1)) if (/^(?:\/dev\/)?r?disk\d+(?:s\d+)?$/.test(v)) add(v.startsWith('/dev/') ? v : `/dev/${v}`, 'write');
      return;
    }
    default:
      break;
  }
  if (DEVICE_TOOLS.test(p)) {
    for (const v of ops) if (v.startsWith('/dev/')) add(v, 'write');
    return;
  }
  if (IAC_PROGRAMS.has(p)) return iacTargets(seg, c);
  if (p === 'pulumi') {
    const [sub, verb] = [ops[0] ?? '', ops[1] ?? ''];
    if ((sub === 'state' && /^(?:delete|unprotect|rename|move|edit|repair|upgrade)$/.test(verb)) || (sub === 'stack' && /^(?:import|rm)$/.test(verb))) {
      c.push({ path: 'pulumi state', access: 'write', source: `pulumi ${sub} ${verb}`, classes: ['iac-state'] });
    }
  }
}

function gitTargets(seg: NormalisedSegment, c: Collector): void {
  const sub = seg.subcommand.split(' ')[0] ?? '';
  const dir = seg.optionValues.find((o) => o.flag === '-C')?.value;
  const cwd = dir === undefined ? c.cwd : c.cwd === null ? null : joinCwd(c.cwd, dir);
  const add = (v: string, access: FileAccess, source: string, extra?: Partial<FileTarget>) => c.add(seg, v, access, source, { cwd, ...extra });
  const ops = seg.operands;
  const has = (...flags: string[]) => flags.some((f) => seg.flags.includes(f));
  switch (sub) {
    case 'config': {
      const verbs = ['get', 'set', 'unset', 'list', 'edit', 'rename-section', 'remove-section', 'get-color', 'get-colorbool'];
      let args = ops;
      let setting = true;
      if (verbs.includes(args[0] ?? '')) {
        setting = args[0] === 'set';
        args = args.slice(1);
      }
      if (GIT_CONFIG_READ_FLAGS.some((f) => seg.flags.includes(f))) setting = false;
      const key = args[0] ?? '';
      if (!setting || args.length < 2 || !GIT_COMMAND_KEYS.test(key)) return;
      const file = opValues(seg, '--file')[0];
      const path = file ?? (has('--global') ? '~/.gitconfig' : has('--system') ? '/etc/gitconfig' : '.git/config');
      add(path, 'write', `git config ${key.toLowerCase()}`, { classes: ['git-config'], riskIds: ['git.hooks-write'] });
      return;
    }
    case 'rm':
      if (has('--cached')) return;
      for (const v of ops) add(v, 'delete', 'git rm', { anchors: false });
      return;
    case 'mv':
      if (ops.length < 2) return;
      add(ops[ops.length - 1]!, 'write', 'git mv');
      for (const v of ops.slice(0, -1)) add(v, 'delete', 'git mv');
      return;
    case 'restore':
      if (has('--staged') && !has('--worktree', '-W')) return;
      for (const v of ops) add(v, 'write', 'git restore');
      return;
    case 'checkout': {
      const k = seg.args.indexOf('--');
      if (k < 0) return;
      for (const v of seg.args.slice(k + 1)) add(v, 'write', 'git checkout');
      return;
    }
    case 'clean':
      if (!has('--force') || has('--dry-run')) return;
      for (const v of ops.length ? ops : ['.']) add(v, 'delete', 'git clean', { anchors: false });
      return;
    case 'apply': {
      if (has('--check', '--stat', '--numstat', '--summary')) return;
      const texts = heredocBodies(seg.origin);
      for (const text of texts) {
        const r = patchTargetsFromText(text);
        for (const t of r.targets) c.push({ ...t, cwd });
      }
      if (!texts.length) c.push({ path: '<patch>', access: 'write', source: 'git apply', unresolved: true });
      return;
    }
    default:
      return;
  }
}

function iacTargets(seg: NormalisedSegment, c: Collector): void {
  const [sub, verb] = seg.subcommand ? [seg.subcommand.split(' ')[0]!, seg.operands[0] ?? ''] : [seg.operands[0] ?? '', seg.operands[1] ?? ''];
  for (const v of opValues(seg, '-state', '-state-out', '-backup')) c.add(seg, v, 'write', `${seg.program} ${sub}`);
  if (sub === 'state' && /^(?:rm|mv|push|replace-provider)$/.test(verb)) {
    c.push({ path: `${seg.program} state`, access: 'write', source: `${seg.program} state ${verb}`, classes: ['iac-state'] });
  }
}

function joinCwd(cwd: string | undefined, dir: string): string | null {
  if (EXPANSION.test(windowsPathForm(dir).replace(HOME_PREFIX, ''))) return null;
  if (isWindowsRooted(dir) || HOME_PREFIX.test(dir)) return dir;
  return cwd ? `${cwd.replace(/\/+$/, '')}/${dir}` : dir;
}

/** `cd` and `pushd` change the directory later segments' relative paths resolve against. */
function nextCwd(seg: NormalisedSegment, cwd: string | null | undefined): string | null | undefined {
  if (seg.program !== 'cd' && seg.program !== 'pushd' && seg.program !== 'popd') return cwd;
  if (seg.program === 'popd') return null;
  const dir = seg.operands[0];
  if (dir === undefined) return '~';
  if (dir === '-') return null;
  const w = wordFor(seg, dir);
  if (wordUnresolved(dir, w)) return null;
  if (cwd === null) return isWindowsRooted(dir) || HOME_PREFIX.test(dir) ? dir : null;
  return joinCwd(cwd, dir);
}

/**
 * A shell command's file targets, in order. `parsed` (the command's parse
 * result) adds the redirects of commands that run nothing (`> ~/.bash_history`),
 * which the normaliser drops. `cd` and `pushd` move later relative targets.
 */
export function shellFileTargets(n: NormalisedCommand, parsed?: CommandParseResult): ShellFileTargets {
  const targets: FileTarget[] = [];
  const unreadable: string[] = [];
  const seenOrigins = new Set<CommandSegment>();
  const cwds: Array<string | null | undefined> = [undefined];
  const c: Collector = {
    cwd: undefined,
    add(seg, value, access, source, extra) {
      if (targets.length >= MAX_TARGETS) {
        this.push({ path: value, access, source });
        return;
      }
      for (const v of expandBraces(value)) {
        const w = seg ? wordFor(seg, v) ?? wordFor(seg, value) : undefined;
        // A word with no expansion (`'$x'`) is literal: its `$` is a character.
        const literal = w !== undefined && !w.expansions.some((e) => COMPUTED.has(e));
        this.push({ path: v, access, source, unresolved: wordUnresolved(v, w), glob: w ? w.glob : /[*?[]/.test(v), cwd: this.cwd, literal, ...extra });
      }
    },
    push(t) {
      if (targets.length < MAX_TARGETS) targets.push(t);
      else if (!unreadable.includes('limit')) unreadable.push('limit');
    },
    unreadable(reason) {
      if (unreadable.length < 16) unreadable.push(reason);
    },
  };
  for (const seg of n.segments) {
    if (!seenOrigins.has(seg.origin)) {
      seenOrigins.add(seg.origin);
      redirectTargets(seg.origin, c, c.cwd);
    }
    // `find … -exec rm {} +` runs on what find finds: its starting points.
    const find = seg.runtimeArgs ? [...seg.wrapped].reverse().find((w) => w.name === 'find') : undefined;
    if (find && seg.operands.includes('{}')) {
      const starts: string[] = [];
      for (const a of find.argv.slice(1)) {
        if (a.startsWith('-') || a === '(' || a === '!' || a === ',') break;
        starts.push(a);
      }
      const roots = starts.length ? starts : ['.'];
      const s = { ...seg, operands: seg.operands.flatMap((o) => (o === '{}' ? roots : [o])) };
      const before = targets.length;
      programTargets(s, c);
      // It reads every file find finds, under each starting point.
      for (let k = before; k < targets.length; k++) if (targets[k]!.access === 'read' && roots.includes(targets[k]!.path)) targets[k] = { ...targets[k]!, recursive: true };
    } else {
      const xargs = seg.runtimeArgs ? [...seg.wrapped].reverse().find((w) => w.name === 'xargs') : undefined;
      const replace = xargs ? xargsReplaceString(xargs.argv) : undefined;
      if (replace !== undefined && replace !== '' && seg.operands.some((o) => o.includes(replace))) {
        // `xargs -I{} rm -rf {}`: each input item replaces the string at run time, so those operands are never resolved.
        programTargets({ ...seg, operands: seg.operands.map((o) => o.split(replace).join(RUNTIME_INPUT)) }, c);
      } else {
        if (seg.runtimeArgs && DELETES.has(seg.program) && (seg.operands.length === 0 || (xargs !== undefined && replace === undefined))) {
          // `xargs rm -rf` (and `xargs rm -rf ./build`): what it deletes arrives on stdin, after any operands.
          c.push({ path: '<arguments>', access: 'delete', source: `${seg.program} (runtime arguments)`, unresolved: true });
        }
        programTargets(seg, c);
      }
    }
    const next = nextCwd(seg, c.cwd);
    if (next !== c.cwd) {
      c.cwd = next;
      cwds.push(next);
    }
  }
  // Commands that run nothing but redirect (`> file`, `: > file` is a command): not in the normalised segments.
  if (parsed?.ok) {
    for (const seg of parsed.segments) {
      if (seg.words.length || seenOrigins.has(seg)) continue;
      seenOrigins.add(seg);
      for (const cwd of cwds) redirectTargets(seg, c, cwd);
    }
  }
  return { targets, unreadable };
}
