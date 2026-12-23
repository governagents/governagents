/**
 * The sandbox settings we suggest for a person's own coding tools (`governagents sandbox on`), and the saved logins a
 * sandbox hides. Pure data and pure functions, shared by the command that writes them
 * (`packages/cli/src/sandbox/`), the managed install's block (`./managed-sandbox.ts`) and the harness that measures them
 * (`packages/agent-harness/src/matrix/sandbox-work.ts`), so what was measured is what is written.
 *
 * Every key is the tool's own, from the pages in `AGENT_SANDBOX_SOURCES`. The measurements, and what no sandbox setting
 * stops, are in `docs/dev/sandbox-measurements.md`.
 */
import type { ManagedJsonValue } from './managed-sandbox';

export type SandboxJson = { [key: string]: ManagedJsonValue };

/** The tools with suggested settings, and whether we ran a real one with them (`measured`) or follow its documentation. */
export const AGENT_SANDBOX_RUNTIMES = ['claude-code', 'codex', 'cursor', 'copilot-cli'] as const;
export type AgentSandboxRuntime = (typeof AGENT_SANDBOX_RUNTIMES)[number];
export const AGENT_SANDBOX_MEASURED: Readonly<Record<AgentSandboxRuntime, boolean>> = Object.freeze({ 'claude-code': true, codex: true, cursor: false, 'copilot-cli': false });

/** The documentation the keys come from (read 2026-12-20). */
export const AGENT_SANDBOX_SOURCES: Readonly<Record<AgentSandboxRuntime, readonly string[]>> = Object.freeze({
  'claude-code': Object.freeze(['https://code.claude.com/docs/en/settings-reference', 'https://code.claude.com/docs/en/sandboxing']),
  codex: Object.freeze(['https://learn.chatgpt.com/docs/permissions', 'https://learn.chatgpt.com/docs/config-file/config-reference']),
  cursor: Object.freeze(['https://docs.grok.com/build/agents-window/reference/sandbox']),
  'copilot-cli': Object.freeze(['https://docs.github.com/en/copilot/how-tos/cloud-and-local-sandboxes/configuring-local-sandbox-settings', 'https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference']),
});

/** How a tool's sandbox stands on a computer: `cannot-start` is turned on, with something it needs missing; `openshell`
 * is the whole tool running inside OpenShell, whatever its own sandbox says (`docs/dev/openshell.md`). */
export const AGENT_SANDBOX_STATES = ['on', 'off', 'cannot-start', 'unknown', 'openshell'] as const;
export type AgentSandboxState = (typeof AGENT_SANDBOX_STATES)[number];

/** What OpenShell leaves where a program inside can see it (looked at in 0.1.12; its documentation promises none of it). */
export const OPENSHELL_SIGNS = Object.freeze({ folder: '/.openshell', firstProgram: '/.openshell/' });

/** Where ordinary development work goes: the public package registries and GitHub. */
export const SANDBOX_HOSTS: readonly string[] = Object.freeze(['registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org', 'proxy.golang.org', 'sum.golang.org', 'index.crates.io', 'static.crates.io', 'github.com', 'api.github.com', 'codeload.github.com', 'objects.githubusercontent.com']);

/** The package tools' own caches, which installs write to. */
export const SANDBOX_CACHE_DIRS: readonly string[] = Object.freeze(['~/.npm', '~/.cache', '~/Library/Caches', '~/Library/pnpm', '~/.local/share/pnpm', '~/.bun/install', '~/go', '~/.cargo']);

/** Files that hold a saved login and that Claude Code's sandbox leaves readable unless told otherwise. */
export const SAVED_LOGIN_PATHS: readonly string[] = Object.freeze(['~/.npmrc', '~/.netrc', '~/.git-credentials', '~/.pypirc', '~/.config/gh', '~/.docker/config.json', '~/.kube']);
/** The two Claude Code hides by itself and the other tools do not. */
export const SAVED_KEY_PATHS: readonly string[] = Object.freeze(['~/.ssh', '~/.aws']);

/**
 * On Linux Claude Code's sandbox protects settings files that do not exist yet by putting an empty device file in their
 * place, in the project folder. Git lists them as new files and `git add -A` stops at the first one. A sandboxed command
 * cannot write these files anyway, so git can skip them; files already in the repository are not affected.
 */
export const SANDBOX_GIT_STAND_INS: readonly string[] = Object.freeze([
  '/.bash_profile', '/.bashrc', '/.profile', '/.zprofile', '/.zshrc', '/.gitconfig', '/.gitmodules', '/.ripgreprc', '/.mcp.json', '/.idea', '/.vscode',
  '/.claude/agents', '/.claude/commands', '/.claude/hooks', '/.claude/launch.json', '/.claude/loop.md', '/.claude/output-styles', '/.claude/routines',
  '/.claude/scheduled_tasks.json', '/.claude/settings.json', '/.claude/settings.local.json', '/.claude/skills', '/.claude/workflows',
]);

/** Environment variables that add one git setting for the session only, so the person's own git settings stay as they are. */
export const sandboxGitEnv = (ignoreFile: string): Record<string, string> => ({ GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.excludesFile', GIT_CONFIG_VALUE_0: ignoreFile });

export interface AgentSandboxOptions {
  /** macOS's own folder for temporary files, when there is one: `mktemp` writes there. */
  tempDir?: string;
  /** More websites the person's work needs, a company registry for example. */
  hosts?: readonly string[];
  /** Leave the saved logins readable, for work that needs them inside the sandbox. */
  keepLogins?: boolean;
  /** macOS: let tools ask the system to check a certificate (Go, recent pip). Claude Code's documentation calls it weaker. */
  certificateChecks?: boolean;
}

const hostsOf = (o: AgentSandboxOptions): string[] => [...new Set([...SANDBOX_HOSTS, ...(o.hosts ?? [])])];

/** Claude Code's `sandbox` settings. It asks the person about any other website, and still asks before it runs a command. */
export function claudeCodeSandbox(o: AgentSandboxOptions = {}): SandboxJson {
  return {
    enabled: true,
    // The default since 2.1.324; before it, turning the sandbox on also stopped the questions.
    autoAllowBashIfSandboxed: false,
    allowNewRepositories: true,
    ...(o.certificateChecks ? { enableWeakerNetworkIsolation: true } : {}),
    filesystem: {
      allowWrite: [...SANDBOX_CACHE_DIRS, ...(o.tempDir ? [o.tempDir] : [])],
      ...(o.keepLogins ? {} : { denyRead: [...SAVED_LOGIN_PATHS] }),
    },
    network: { allowedDomains: hostsOf(o), allowLocalBinding: true },
  };
}

/** The name of our permission profile in Codex's `config.toml`. */
export const CODEX_SANDBOX_PROFILE = 'governagents';

export interface CodexSandbox {
  filesystem: Record<string, 'write' | 'deny'>;
  domains: Record<string, 'allow'>;
}

/** Codex's permission profile on top of its own `:workspace`: the caches writable, saved logins and keys hidden, the registries reachable. */
export function codexSandbox(o: AgentSandboxOptions = {}): CodexSandbox {
  return {
    filesystem: {
      ...Object.fromEntries([...SANDBOX_CACHE_DIRS, ...(o.tempDir ? [o.tempDir] : [])].map((p) => [p, 'write' as const])),
      ...(o.keepLogins ? {} : Object.fromEntries([...SAVED_KEY_PATHS, ...SAVED_LOGIN_PATHS].map((p) => [p, 'deny' as const]))),
    },
    domains: Object.fromEntries([...hostsOf(o), 'localhost', '127.0.0.1'].map((h) => [h, 'allow' as const])),
  };
}

/** The profile's tables as TOML lines. Keys are quoted: each is a path or a host. */
export function codexSandboxToml(s: CodexSandbox): string[] {
  const t = `permissions.${CODEX_SANDBOX_PROFILE}`;
  const rows = (map: Record<string, string>) => Object.entries(map).map(([k, v]) => `${JSON.stringify(k)} = ${JSON.stringify(v)}`);
  return [`[${t}]`, 'description = "Work in the project, with package registries reachable and saved logins hidden"', 'extends = ":workspace"', '', `[${t}.filesystem]`, ...rows(s.filesystem), '', `[${t}.network]`, 'enabled = true', '', `[${t}.network.domains]`, ...rows(s.domains)];
}

/** `~/.cursor/sandbox.json`. Full paths only, and no key of it hides a file, so saved logins stay readable. */
export function cursorSandbox(o: AgentSandboxOptions & { writable: readonly string[] }): SandboxJson {
  return { networkPolicy: { default: 'deny', allow: hostsOf(o) }, additionalReadwritePaths: [...o.writable] };
}

/** Copilot CLI's `sandbox` settings. Full paths only; it makes a folder for a hidden path that does not exist, so pass only paths that do. */
export function copilotSandbox(o: AgentSandboxOptions & { writable: readonly string[]; hidden: readonly string[] }): SandboxJson {
  return {
    enabled: true,
    userPolicy: {
      network: { allowedHosts: hostsOf(o), allowLocalNetwork: true },
      filesystem: { readwritePaths: [...o.writable], ...(o.keepLogins ? {} : { deniedPaths: [...o.hidden] }) },
    },
  };
}
