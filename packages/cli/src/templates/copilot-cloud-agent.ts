/**
 * The repository files that put the Copilot cloud agent behind Govern Agents, as pure functions. The file's writer
 * (`packages/cli/src/writers/copilot-cloud.ts`, `governagents init --repo`) puts their output in a pull
 * request; until it lands they are committed by hand on the sandbox repository (the live run,
 * `packages/agent-harness/checklists/copilot-cloud-agent-sandbox.md`). They are a `.ts` module, not
 * template files, because every file carries the tenant slug, the host, the pinned version, the
 * manifest URL or the binary path, and a module is compiled into the `bun build --compile` binary
 * with no file embedding.
 *
 *   copilotCloudHooksJson          `.github/hooks/governagents.json`: PreToolUse and PostToolUse, each
 *                                  `/usr/bin/env -i <binary> hook copilot-cloud-agent --timeout <s>`,
 *                                  from `copilotCloudAgent.hookInstall.repo` (the events, the file shape
 *                                  and the command form are data; nothing is hard-coded here).
 *   copilotSetupStepsYaml          `.github/workflows/copilot-setup-steps.yml`: the job Copilot runs
 *                                  before it starts work. It installs the pinned release at the binary
 *                                  path the hook file names, checks it (the pinned sha256, then the
 *                                  release's signed manifest), and runs the exchange.
 *   copilotCodeownersLines         CODEOWNERS lines for `.github/hooks/`, the setup steps and the
 *                                  CODEOWNERS file itself.
 *   copilotRulesetJson             a repository ruleset on the default branch that requires a pull
 *                                  request with a code owner's review (so the CODEOWNERS lines bind),
 *                                  and blocks force pushes and deletion.
 *   copilotRepoGuidance            the steps no file can do: merge, apply the ruleset, the firewall
 *                                  allowlist, the trust in the console, and
 *                                  what the tier means.
 *
 * Vendor behaviour, all from docs.github.com (read 2026-10-16): hooks load from `.github/hooks/*.json`
 * on the default branch, and the cloud agent honours only `bash` (and `command` as a fallback) with
 * `timeoutSec`; a preToolUse command that exits non-zero denies the call, a timeout lets it run;
 * `ask` is treated as deny ("no user is available to answer"). The setup steps must be the one job
 * `copilot-setup-steps` in `.github/workflows/copilot-setup-steps.yml` on the default branch, which may
 * customise `steps`, `permissions`, `runs-on`, `services`, `snapshot` and `timeout-minutes`; if a setup
 * step fails, Copilot skips the rest and starts anyway, so every failure here fails closed later (no
 * binary: the hook command exits 127 and preToolUse denies; no key: the hook denies as not configured).
 *
 * Never `pull_request_target`, and no `pull_request` trigger either: the exchange refuses a run on
 * `refs/pull/` (`fork-context`), so the file triggers on `workflow_dispatch` only, for a manual check
 * from the default branch; Copilot starts the job itself. The host is written into the file and never
 * read from a variable. Open source (`packages/cli`): no tenant or database code.
 */
import { connector, MANAGED_BINARY, renderHookCommand, type HookInstallModeSpec } from '@governagents/connectors';
import { SEMVER_RE } from '../release/manifest';

/** The runtime the repository file names (`hook copilot-cloud-agent`). */
export const COPILOT_CLOUD_RUNTIME = 'copilot-cloud-agent' as const;
export const COPILOT_HOOKS_FILE = '.github/hooks/governagents.json';
export const COPILOT_SETUP_STEPS_FILE = '.github/workflows/copilot-setup-steps.yml';
/** The job name Copilot looks for ("The job MUST be called copilot-setup-steps or it will not be picked up"). */
export const COPILOT_SETUP_STEPS_JOB = 'copilot-setup-steps';
/** The one release target the cloud agent's hooks run on: they honour only `bash`, on a Linux x64 runner. */
export const COPILOT_CLOUD_TARGET = 'linux-x64' as const;
/** The default CODEOWNERS location. */
export const DEFAULT_CODEOWNERS_PATH = '.github/CODEOWNERS';

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
/** A DNS host name, lower case, with an optional port: what `URL.host` prints for an https origin. */
const HOST_RE = /^(?=.{1,253}(?::\d{1,5})?$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
/** An absolute path a shell reads as one word, unquoted: what goes in a hook command and an `install` line. */
const SAFE_PATH_RE = /^\/[A-Za-z0-9_@%+=:,./-]+$/;
/** A CODEOWNERS owner: `@user`, `@org/team` or an email address. */
const OWNER_RE = /^(?:@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\/[A-Za-z0-9._-]{1,100})?|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$/;
const REPO_PATH_RE = /^(?!\/)(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$/;

export class CopilotTemplateError extends Error {}

function check(ok: boolean, message: string): void {
  if (!ok) throw new CopilotTemplateError(`copilot cloud agent template: ${message}`);
}

/** The repo install mode the templates read: `copilotCloudAgent.hookInstall.repo` (confirmed). */
export function copilotCloudRepoSpec(): HookInstallModeSpec {
  const spec = connector(COPILOT_CLOUD_RUNTIME)?.hookInstall?.repo;
  if (!spec) throw new CopilotTemplateError('copilot cloud agent template: copilotCloudAgent has no repo hookInstall data');
  return spec;
}

/** The binary path the repository file names by default: the repo mode's fixed path (the managed install's). */
export function defaultCopilotCloudBinary(spec: HookInstallModeSpec = copilotCloudRepoSpec()): string {
  return spec.command.binary.kind === 'fixed' ? spec.command.binary.path : MANAGED_BINARY;
}

function checkBinaryPath(binaryPath: string): string {
  check(typeof binaryPath === 'string' && SAFE_PATH_RE.test(binaryPath) && !binaryPath.split('/').includes('..'), `the binary path must be an absolute path of plain characters, not ${JSON.stringify(binaryPath)}`);
  return binaryPath;
}

export interface CopilotCloudHooksInput {
  /** The absolute path the setup steps install the binary at; the repo mode's fixed path by default. */
  binaryPath?: string;
  /** Every entry's `timeoutSec`, and the `--timeout` its command passes; the repo mode's (600 s) by default. */
  timeoutSec?: number;
}

/**
 * `.github/hooks/governagents.json`, as text (two-space JSON and a final newline): `version` and one entry
 * per event of the repo mode, each `{ type, bash, timeoutSec }` in that key order (the writers'
 * `desiredEntries` order), the command `/usr/bin/env -i <binaryPath> hook copilot-cloud-agent --timeout
 * <timeoutSec>`. No matcher: every tool.
 */
export function copilotCloudHooksJson(input: CopilotCloudHooksInput = {}): string {
  const spec = copilotCloudRepoSpec();
  const binaryPath = checkBinaryPath(input.binaryPath ?? defaultCopilotCloudBinary(spec));
  const timeout = input.timeoutSec;
  check(timeout === undefined || (Number.isInteger(timeout) && timeout >= 1 && timeout <= 86_400), `timeoutSec must be a whole number of seconds from 1 to 86400, not ${String(timeout)}`);
  const form = { ...spec.command, binary: { kind: 'absolute' as const } };
  const hooks: Record<string, Array<Record<string, unknown>>> = {};
  for (const e of spec.events) {
    const seconds = timeout ?? e.timeoutSeconds;
    const entry: Record<string, unknown> = {};
    if (spec.shape.entryType) entry.type = spec.shape.entryType;
    entry[spec.shape.commandKey] = renderHookCommand(form, seconds, binaryPath);
    entry[spec.shape.timeoutKey] = seconds;
    if (spec.shape.grouping === 'flat' && e.matcher !== undefined) entry.matcher = e.matcher;
    for (const [k, v] of Object.entries(e.fields ?? {})) entry[k] = v;
    (hooks[e.event] ??= []).push(entry);
  }
  const doc = { ...(spec.shape.version !== undefined ? { version: spec.shape.version } : {}), hooks };
  return `${JSON.stringify(doc, null, 2)}\n`;
}

export interface CopilotSetupStepsInput {
  /** The tenant slug the exchange enrols into. */
  tenantSlug: string;
  /** The control plane's host (`URL.host` of its https origin), written into the file: `https://<host>`. */
  host: string;
  /** The pinned release (semver), as `governagents --version` prints it. */
  version: string;
  /** The release's signed manifest, `https://<install domain>/v<version>/manifest.json`; its `.sig` and the binary sit beside it. */
  manifestUrl: string;
  /**
   * The linux-x64 binary's sha256 from that manifest, which the writer reads from its own verified
   * install (`~/.swayantra/release/manifest.json`). It is the trust anchor written into the
   * file, as `install.sh` embeds its sha256 values: the downloaded binary then checks the manifest's
   * Ed25519 signature itself (`governagents release verify`).
   */
  binarySha256: string;
  /** Where the binary is installed; the repository file's path by default. */
  binaryPath?: string;
  /**
   * The linux-x64 binary's file name beside the manifest: `governagents-linux-x64`, the default, or
   * `swayantra-linux-x64` for a release from before the rename (its manifest's artifact URL names it).
   */
  binaryFile?: string;
  /** The runner; `ubuntu-latest` by default (Copilot supports Ubuntu x64; the hooks honour only bash). */
  runsOn?: string;
}

/** The linux-x64 binary's file names a release can use: the current one first, then the one from before the rename. */
export const COPILOT_CLOUD_BINARY_FILES: readonly string[] = Object.freeze([`governagents-${COPILOT_CLOUD_TARGET}`, `swayantra-${COPILOT_CLOUD_TARGET}`]);

function checkSetupInput(i: CopilotSetupStepsInput): { origin: string; base: string; binaryPath: string; runsOn: string; binaryFile: string } {
  check(typeof i.tenantSlug === 'string' && SLUG_RE.test(i.tenantSlug), `tenantSlug must be a tenant slug, not ${JSON.stringify(i.tenantSlug)}`);
  check(typeof i.host === 'string' && HOST_RE.test(i.host), `host must be the control plane's host name (lower case, optional :port, no scheme or path), not ${JSON.stringify(i.host)}`);
  check(typeof i.version === 'string' && SEMVER_RE.test(i.version), `version must be the pinned release's semver, not ${JSON.stringify(i.version)}`);
  check(typeof i.binarySha256 === 'string' && SHA256_RE.test(i.binarySha256), 'binarySha256 must be the linux-x64 binary\'s lower-case hex sha256 from the verified manifest');
  let url: URL;
  try { url = new URL(i.manifestUrl); } catch { throw new CopilotTemplateError(`copilot cloud agent template: manifestUrl is not a URL: ${JSON.stringify(i.manifestUrl)}`); }
  check(url.protocol === 'https:', 'manifestUrl must be https');
  check(!url.username && !url.password && !url.search && !url.hash, 'manifestUrl must carry no credentials, query or fragment');
  check(HOST_RE.test(url.host), `manifestUrl's host must be a DNS name, not ${url.host}`);
  check(url.pathname.endsWith(`/v${i.version}/manifest.json`), `manifestUrl must be the pinned release's manifest, …/v${i.version}/manifest.json`);
  check(/^[A-Za-z0-9._/-]+$/.test(url.pathname), 'manifestUrl\'s path must be plain characters');
  const runsOn = i.runsOn ?? 'ubuntu-latest';
  check(/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(runsOn), `runsOn must be one runner label, not ${JSON.stringify(runsOn)}`);
  const binaryFile = i.binaryFile ?? COPILOT_CLOUD_BINARY_FILES[0]!;
  check(COPILOT_CLOUD_BINARY_FILES.includes(binaryFile), `binaryFile must be one of ${COPILOT_CLOUD_BINARY_FILES.join(', ')}, not ${JSON.stringify(binaryFile)}`);
  return { origin: `https://${i.host}`, base: `${url.origin}${url.pathname.slice(0, -'manifest.json'.length)}`, binaryPath: checkBinaryPath(i.binaryPath ?? defaultCopilotCloudBinary()), runsOn, binaryFile };
}

/**
 * `.github/workflows/copilot-setup-steps.yml`, as text. One job, `copilot-setup-steps`, with
 * `permissions: { id-token: write, contents: read }` (the exchange needs the job's OIDC token), on
 * `workflow_dispatch` only. Its steps:
 *
 *   1. Download the pinned release's manifest, signature and linux-x64 binary over https, check the
 *      binary against the sha256 written here, let it check the manifest's signature, version and
 *      its own hash (`governagents release verify`), and install it root-owned at `binaryPath`.
 *   2. `governagents oidc-exchange --provider github-actions --tenant <slug> --runtime
 *      copilot-cloud-agent --url https://<host>`: the short-lived key and the config the hook
 *      reads, for this run only.
 *   3. Install the GitHub lease helper and start the per-job daemon, waiting for its versioned
 *      handshake; it signs with that exchanged config/key, without launchd/systemd on the runner.
 */
export function copilotSetupStepsYaml(input: CopilotSetupStepsInput): string {
  const { origin, base, binaryPath, runsOn, binaryFile } = checkSetupInput(input);
  const bin = `${base}${binaryFile}`;
  return [
    '# Written by governagents init --repo (Govern Agents: packages/cli/src/templates/copilot-cloud-agent.ts).',
    '# The Copilot cloud agent runs this job before it starts work, from the default branch only. It installs the pinned',
    `# governagents ${input.version}, checks it against the release's signed manifest, and exchanges the job's GitHub Actions OIDC token`,
    `# for a short-lived Govern Agents agent key that ${COPILOT_HOOKS_FILE} signs every tool call with. The key is readable by the`,
    '# agent on this runner, for this run only. If a step fails, Copilot still starts, and every call is then denied.',
    '# Never add a pull_request_target trigger; a pull_request run is refused by the exchange (fork-context).',
    'name: Copilot Setup Steps',
    'on:',
    '  workflow_dispatch:',
    'jobs:',
    `  ${COPILOT_SETUP_STEPS_JOB}:`,
    `    runs-on: ${runsOn}`,
    '    permissions:',
    '      id-token: write',
    '      contents: read',
    '    steps:',
    `      - name: Install governagents ${input.version} and check it against the signed release manifest`,
    '        shell: bash',
    '        run: |',
    '          set -euo pipefail',
    '          case "$(uname -s)-$(uname -m)" in',
    '            Linux-x86_64) ;;',
    '            *) echo "governagents: the Copilot cloud agent\'s hooks need a Linux x64 runner, not $(uname -s)-$(uname -m)" >&2; exit 1 ;;',
    '          esac',
    '          work="$(mktemp -d)"',
    '          fetch() { curl --fail --silent --show-error --location --proto \'=https\' --proto-redir \'=https\' --tlsv1.2 --retry 3 --output "$2" "$1"; }',
    `          fetch '${base}manifest.json' "$work/manifest.json"`,
    `          fetch '${base}manifest.json.sig' "$work/manifest.json.sig"`,
    `          fetch '${bin}' "$work/governagents"`,
    `          echo '${input.binarySha256}  '"$work/governagents" | sha256sum --check --strict -`,
    '          chmod 0755 "$work/governagents"',
    '          "$work/governagents" release verify --manifest "$work/manifest.json" --signature "$work/manifest.json.sig" --binary "$work/governagents"',
    `          sudo install -D -o root -g root -m 0755 "$work/governagents" '${binaryPath}'`,
    '          rm -rf "$work"',
    '      - name: Exchange the job\'s OIDC token for a short-lived Govern Agents agent key',
    '        shell: bash',
    '        run: |',
    `          '${binaryPath}' oidc-exchange --provider github-actions --tenant '${input.tenantSlug}' --runtime ${COPILOT_CLOUD_RUNTIME} --url '${origin}'`,
    '      - name: Install the GitHub lease helper and start the per-job daemon',
    '        shell: bash',
    '        run: |',
    '          set -euo pipefail',
    '          umask 077',
    `          '${binaryPath}' git-credential --install`,
    `          '${binaryPath}' daemon > "$RUNNER_TEMP/governagentsd.log" 2>&1 < /dev/null &`,
    '          daemon_pid=$!',
    '          for _ in {1..30}; do',
    `            if '${binaryPath}' daemon --check 2>/dev/null; then exit 0; fi`,
    '            if ! kill -0 "$daemon_pid" 2>/dev/null; then echo "governagents: daemon failed to start; check the private runner log" >&2; exit 1; fi',
    '            sleep 0.1',
    '          done',
    '          kill "$daemon_pid"',
    '          echo "governagents: daemon did not become ready" >&2',
    '          exit 1',
    '',
  ].join('\n');
}

export interface CopilotCodeownersInput {
  /** Who must review a change to these files: `@user`, `@org/team` or an email address; at least one. */
  owners: readonly string[];
  /** Where the CODEOWNERS file is, so it covers itself; `.github/CODEOWNERS` by default. */
  codeownersPath?: string;
}

/**
 * The CODEOWNERS lines (without a trailing newline each): `.github/hooks/` (the whole directory, since
 * any file there can carry `disableAllHooks`), the setup steps and the CODEOWNERS file. A line with no
 * valid owner would be ignored by GitHub and protect nothing, so the owners are required.
 */
export function copilotCodeownersLines(input: CopilotCodeownersInput): string[] {
  check(Array.isArray(input.owners) && input.owners.length > 0, 'name at least one code owner (@user, @org/team or an email address): a CODEOWNERS line without one protects nothing');
  for (const o of input.owners) check(typeof o === 'string' && OWNER_RE.test(o), `${JSON.stringify(o)} is not a code owner (@user, @org/team or an email address)`);
  const codeowners = input.codeownersPath ?? DEFAULT_CODEOWNERS_PATH;
  check(REPO_PATH_RE.test(codeowners), `codeownersPath must be a path in the repository, not ${JSON.stringify(codeowners)}`);
  const owners = input.owners.join(' ');
  return [
    '# Govern Agents: the Copilot cloud agent\'s hooks and setup steps. A change needs a code owner\'s review.',
    `/${COPILOT_HOOKS_FILE.slice(0, COPILOT_HOOKS_FILE.lastIndexOf('/') + 1)} ${owners}`,
    `/${COPILOT_SETUP_STEPS_FILE} ${owners}`,
    `/${codeowners} ${owners}`,
  ];
}

/** The ruleset's name, as the repository's Rulesets page shows it. */
export const COPILOT_RULESET_NAME = 'Govern Agents: Copilot cloud agent hooks';

/**
 * A repository ruleset (the body of `POST /repos/{owner}/{repo}/rulesets`, docs.github.com REST
 * "Repository rules", read 2026-10-16), as two-space JSON with a final newline: on the default branch
 * (`~DEFAULT_BRANCH`), a pull request with one approving review from a code owner
 * (`require_code_owner_review`), dismissed when new commits are pushed and given after the last push,
 * plus no force push (`non_fast_forward`) and no deletion. Branch rules name no paths: the paths are
 * the CODEOWNERS lines', which this rule makes binding. No bypass actor (their ids are the
 * organization's own); the admin adds one when needed.
 */
export function copilotRulesetJson(): string {
  const ruleset = {
    name: COPILOT_RULESET_NAME,
    target: 'branch',
    enforcement: 'active',
    bypass_actors: [],
    conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } },
    rules: [
      { type: 'deletion' },
      { type: 'non_fast_forward' },
      {
        type: 'pull_request',
        parameters: {
          required_approving_review_count: 1,
          dismiss_stale_reviews_on_push: true,
          require_code_owner_review: true,
          require_last_push_approval: true,
          required_review_thread_resolution: false,
        },
      },
    ],
  };
  return `${JSON.stringify(ruleset, null, 2)}\n`;
}

export interface CopilotRepoGuidanceInput {
  /** The control plane's host, as in the setup steps. */
  host: string;
  tenantSlug: string;
  /** The console's https origin when it is not `https://<host>`. */
  consoleOrigin?: string;
  /** The hook timeout the repository file sets (600 s by default), for the wait it allows. */
  timeoutSec?: number;
}

/** The text `governagents init --repo` prints (and puts in the pull request): the steps no file can do. */
export function copilotRepoGuidance(input: CopilotRepoGuidanceInput): string {
  check(typeof input.host === 'string' && HOST_RE.test(input.host), `host must be the control plane's host name, not ${JSON.stringify(input.host)}`);
  check(typeof input.tenantSlug === 'string' && SLUG_RE.test(input.tenantSlug), `tenantSlug must be a tenant slug, not ${JSON.stringify(input.tenantSlug)}`);
  let consoleOrigin = `https://${input.host}`;
  if (input.consoleOrigin !== undefined) {
    let u: URL;
    try { u = new URL(input.consoleOrigin); } catch { throw new CopilotTemplateError('copilot cloud agent template: consoleOrigin is not a URL'); }
    check(u.protocol === 'https:' && (u.pathname === '/' || u.pathname === '') && !u.search && !u.hash && !u.username, 'consoleOrigin must be an https origin');
    consoleOrigin = u.origin;
  }
  const timeout = input.timeoutSec ?? copilotCloudRepoSpec().events[0]!.timeoutSeconds;
  return [
    'Govern Agents for the Copilot cloud agent: what no file can do.',
    `1. Merge this pull request into the default branch. The cloud agent reads ${COPILOT_HOOKS_FILE} and runs ${COPILOT_SETUP_STEPS_FILE} only from there.`,
    `2. Apply the ruleset in the pull request description (Settings > Rules > Rulesets, or: gh api --method POST repos/<owner>/<repo>/rulesets --input ruleset.json). On the default branch it requires a code owner's review, which the CODEOWNERS lines require for .github/hooks/, the setup steps and CODEOWNERS, and it blocks force pushes and deletion. In a private or internal repository a push ruleset can also restrict these file paths.`,
    `3. Add ${input.host} to the Copilot cloud agent's firewall allowlist (the repository's Copilot cloud agent settings, Custom allowlist, or the organization's Internet access settings for the cloud agent), so the hook can reach Govern Agents.`,
    `4. Create the GitHub Actions trust in the console: ${consoleOrigin}/t/${input.tenantSlug}/admin/runtimes (Agents, Tools, Sign in from GitHub Actions), with the repository's numeric id and its owner's, the default branch, the setup-steps workflow on it and the events it runs on. Until it exists, every call the cloud agent makes is denied.`,
    `5. What it does: a call that needs an approval waits in the hook for up to ${Math.max(0, timeout - 10)} s, and the wait counts against the job's time limit (ask is always a deny here); the agent can read its short-lived key, for this run only; the tier is T3 except timeout, protected by repo rules only: a hook that crashes blocks the call, a hook that times out lets it run.`,
    `   Warning: the setup-steps job has id-token: write, and while it runs the agent may be able to request GitHub OIDC tokens for any audience. No cloud-provider or Vault trust (AWS, Azure, GCP, Vault) may accept tokens whose sub or job_workflow_ref matches this repository's ${COPILOT_SETUP_STEPS_JOB} job; scope those trusts to other workflows or environments.`,
  ].join('\n');
}
