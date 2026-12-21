/**
 * Claude Code's managed sandbox and the `CLAUDE_CODE_SHELL_PREFIX` wrapper spike. Pure data and pure functions:
 * `governagents install --managed --sandbox --egress-host <host>` (`packages/cli/src/writers/managed/claude-code.ts`)
 * writes `claudeCodeManagedSandbox(...)` into the managed drop-in, and the live-agent harness
 * (`packages/agent-harness/src/matrix/managed-sandbox.ts`) writes the same block into the managed file it measures,
 * so the harness runs what the installer writes.
 *
 * Every key is Claude Code's own, from the pages in `CLAUDE_CODE_SANDBOX_SOURCES` (read 2026-10-19); none is invented.
 * What the block does:
 *
 *   enabled: true, failIfUnavailable: true   Bash commands run in the sandbox, and Claude Code exits at startup
 *                                            where the sandbox cannot start (a missing bubblewrap or socat on
 *                                            Linux, native Windows), instead of running them unsandboxed;
 *   allowUnsandboxedCommands: false          no `dangerouslyDisableSandbox` retry (strict sandbox mode); with it the
 *                                            sandbox is "admin-required", so a repository's settings cannot widen it;
 *   network.allowManagedDomainsOnly: true    only managed `allowedDomains` (and managed `WebFetch(domain:…)` allow
 *                                            rules) are honoured; any other host is refused in every permission mode,
 *                                            and only managed settings can set a proxy port;
 *   network.allowedDomains: [<egress host>]  the one host: the tenant's Govern Agents egress host;
 *   filesystem.denyRead: [saved logins]      the files Claude Code's sandbox otherwise leaves readable: the npm, web,
 *                                            git, Python, GitHub, Docker and Kubernetes logins (`SAVED_LOGIN_PATHS`);
 *   enableWeakerNestedSandbox, enableWeakerNetworkIsolation, allowAppleEvents, network.allowAllUnixSockets,
 *   network.allowLocalBinding: false         each would reopen a way out (the trust service, Apple Events that start
 *                                            other apps, a Unix socket such as Docker's, a local proxy), and a managed
 *                                            Boolean overrides what a developer sets.
 *
 * What it does not cover, stated wherever the sandbox is (`CLAUDE_CODE_SANDBOX_GAPS`): the built-in WebFetch and
 * WebSearch tools, MCP servers and hooks run outside the sandbox; a developer's own `~/.claude/settings.json` or
 * `--settings` can still take commands out with `excludedCommands` (no managed lock exists for that list) and allow
 * Unix sockets or Mach services on macOS; commands a person types at the `!` prompt run unsandboxed. Those stay
 * under the managed hooks. And the egress host must be the tenant's own (`<slug>.<egress domain>`,
 * or a dedicated deployment's host): the allowlist names a host, not a tenant, so on the shared host another
 * tenant's agent key gets data out.
 *
 * No tier is stated from this file: "network T1" is expected, unconfirmed until the harness legs record it.
 */

import { SAVED_LOGIN_PATHS } from './agent-sandbox';

/** A JSON value as written into a managed settings file. */
export type ManagedJsonValue = string | number | boolean | null | ManagedJsonValue[] | { [key: string]: ManagedJsonValue };

/** The documentation every key here comes from (read 2026-10-19). */
export const CLAUDE_CODE_SANDBOX_SOURCES: readonly string[] = Object.freeze([
  'https://code.claude.com/docs/en/settings-reference (read 2026-10-19): sandbox.enabled, sandbox.failIfUnavailable ("exit with an error at startup when sandbox.enabled is true but the sandbox can\'t start"), sandbox.allowUnsandboxedCommands, sandbox.enableWeakerNestedSandbox, sandbox.enableWeakerNetworkIsolation, sandbox.allowAppleEvents, sandbox.excludedCommands, sandbox.bwrapPath and sandbox.socatPath (managed), sandbox.network.allowedDomains (domain, wildcard or IP literal, optional :port), sandbox.network.allowManagedDomainsOnly (managed only), sandbox.network.allowAllUnixSockets, sandbox.network.allowLocalBinding, sandbox.network.httpProxyPort and socksProxyPort; "When managed settings set a Boolean key such as enabled or failIfUnavailable, that value overrides anything a developer sets"; array keys merge across scopes',
  'https://code.claude.com/docs/en/sandboxing (read 2026-10-19): the sandbox wraps the shell commands Claude runs and their children; WebFetch, WebSearch, hooks, MCP servers and the status line run outside it; network goes only through Claude Code\'s own proxy, which checks each host; with allowManagedDomainsOnly a non-allowed host is refused in every permission mode; allowUnsandboxedCommands false or allowManagedDomainsOnly true makes the sandbox admin-required (a repository\'s excludedCommands, allowedDomains, proxy ports and widening Booleans are ignored), while a developer\'s ~/.claude/settings.json and --settings still add excludedCommands, which no managed lock covers; Linux and WSL2 need bubblewrap and socat; the sandbox does not run on native Windows',
  'https://code.claude.com/docs/en/managed-settings (read 2026-10-19): managed-settings.d files merge with managed-settings.json (single values: the later file wins; lists combine; nested blocks merge key by key); sandbox.network.allowManagedDomainsOnly is read from every admin source, and while it is on the allowlist (allowedDomains with WebFetch(domain:...) allow rules) is the union across every admin source',
  'https://code.claude.com/docs/en/env-vars (read 2026-10-19): CLAUDE_CODE_SHELL_PREFIX wraps Bash tool calls, hook commands, status line commands and stdio MCP server startup commands (not PowerShell or exec-form hooks), as `<prefix> \'<command>\'`, the command line one shell-quoted argument, for Bash calls the whole shell invocation Claude Code assembles',
  'https://code.claude.com/docs/en/settings-reference#env (read 2026-10-19): an env value in settings overwrites the same variable exported in the shell, and the highest-precedence settings file wins, but when the Claude Desktop app or a self-hosted environment runner starts the session its launch environment takes precedence and Claude Code ignores an env value from any settings file for a variable it already sets',
]);

/** The sandbox's port when the egress host names none: the egress endpoint is HTTPS. */
export const EGRESS_DEFAULT_PORT = 443;

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export type EgressAllowedDomain =
  | { ok: true; host: string; port: number; /** The `sandbox.network.allowedDomains` entry: `<host>:<port>`. */ entry: string; /** The egress endpoint's origin. */ origin: string }
  | { ok: false; reason: string };

/**
 * The allowlist entry for the tenant's egress host. Takes a host (`acme.egress.example.invalid`), a host and port, or
 * an origin (`https://acme.egress.example.invalid`); plain `http://` only for `localhost`. Refuses a wildcard, a path,
 * credentials, a bare `*` and anything that is not one host. The entry carries the port, so only that port is open.
 */
export function egressAllowedDomain(input: string): EgressAllowedDomain {
  const raw = input.trim();
  if (!raw) return { ok: false, reason: 'the egress host is empty' };
  if (raw.includes('*')) return { ok: false, reason: 'the egress host must be one host, not a wildcard' };
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let u: URL;
  try { u = new URL(withScheme); } catch { return { ok: false, reason: `${raw} is not a host name` }; }
  if (u.username || u.password) return { ok: false, reason: 'the egress host must not carry credentials' };
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return { ok: false, reason: 'pass the egress host alone, without a path' };
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const local = host === 'localhost' || host.endsWith('.localhost');
  if (u.protocol === 'http:' && !local) return { ok: false, reason: 'the egress host is reached over https (plain http only to localhost)' };
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, reason: 'the egress host is reached over https' };
  const ipv6 = host.startsWith('[') && host.endsWith(']');
  if (!ipv6 && !IPV4.test(host)) {
    const labels = host.split('.');
    if (!labels.every((l) => LABEL.test(l))) return { ok: false, reason: `${host} is not a host name` };
    if (labels.length < 2 && !local) return { ok: false, reason: `${host} is not a fully qualified host name` };
  }
  const port = u.port ? Number(u.port) : u.protocol === 'http:' ? 80 : EGRESS_DEFAULT_PORT;
  return { ok: true, host, port, entry: `${host}:${port}`, origin: `${u.protocol}//${host}${u.port ? `:${u.port}` : ''}` };
}

/** The managed `sandbox` block for one allowlist entry (`egressAllowedDomain(...).entry`). Pure; a fresh object each call. */
export function claudeCodeManagedSandbox(allowedDomain: string): { [key: string]: ManagedJsonValue } {
  return {
    enabled: true,
    failIfUnavailable: true,
    allowUnsandboxedCommands: false,
    enableWeakerNestedSandbox: false,
    enableWeakerNetworkIsolation: false,
    allowAppleEvents: false,
    filesystem: { denyRead: [...SAVED_LOGIN_PATHS] },
    network: {
      allowManagedDomainsOnly: true,
      allowedDomains: [allowedDomain],
      allowAllUnixSockets: false,
      allowLocalBinding: false,
    },
  };
}

/** The scalar keys the block sets, as dotted paths under `sandbox`, with the value an applied policy must hold. */
export const CLAUDE_CODE_SANDBOX_LOCKS: ReadonlyArray<{ key: string; value: boolean; why: string }> = Object.freeze([
  { key: 'sandbox.enabled', value: true, why: 'Bash commands run in the sandbox' },
  { key: 'sandbox.failIfUnavailable', value: true, why: 'Claude Code refuses to start where the sandbox cannot run, instead of running commands unsandboxed' },
  { key: 'sandbox.allowUnsandboxedCommands', value: false, why: 'no unsandboxed retry' },
  { key: 'sandbox.enableWeakerNestedSandbox', value: false, why: 'the weaker nested sandbox stays off' },
  { key: 'sandbox.enableWeakerNetworkIsolation', value: false, why: 'the macOS trust service stays closed' },
  { key: 'sandbox.allowAppleEvents', value: false, why: 'sandboxed commands cannot start other apps through Apple Events' },
  { key: 'sandbox.network.allowManagedDomainsOnly', value: true, why: 'only the managed allowlist applies' },
  { key: 'sandbox.network.allowAllUnixSockets', value: false, why: 'no Unix socket (such as Docker\'s) as a way out' },
  { key: 'sandbox.network.allowLocalBinding', value: false, why: 'no local proxy as a way out' },
]);

/** What the managed sandbox does not cover: every summary and doc that names the sandbox says this. */
export const CLAUDE_CODE_SANDBOX_GAPS: readonly string[] = Object.freeze([
  'Claude Code\'s built-in WebFetch and WebSearch tools, MCP servers and hooks run outside the sandbox: they stay under the managed hooks, not the network allowlist.',
  'A developer\'s own ~/.claude/settings.json or --settings can still take commands out of the sandbox with excludedCommands (Claude Code has no managed lock for that list), and on macOS allow Unix sockets or Mach services; those commands run unsandboxed, under the managed hooks.',
  'Commands a person types at the ! prompt run outside the sandbox.',
]);

/** The cost of the mode: what the summary and the docs say. */
export const CLAUDE_CODE_SANDBOX_COST =
  'Tools that cannot send through Govern Agents egress lose network in this mode: package installs, git over HTTPS or SSH, curl or a database client to any other host, and every tool that ignores the proxy variables. Only requests sent through the tenant\'s egress endpoint (POST /t/<slug>/egress, signed by the agent) leave the machine.';

/** The tier text for the mode. Never stronger than this until the harness legs record a measured row. */
export const CLAUDE_CODE_SANDBOX_TIER =
  'network from sandboxed shell commands: T1 expected, unconfirmed (the harness legs have not run); it holds only when the egress host is the tenant\'s own egress host or a dedicated deployment, never the shared multi-tenant host';

/* ------------------------------------------------------------ the wrapper spike */

export type SpikeCondition = 'pass' | 'fail' | 'not-run';

export interface ShellPrefixSpike {
  variable: 'CLAUDE_CODE_SHELL_PREFIX';
  /** The installer flag that would ship the wrapper, only when both conditions pass. */
  flag: '--exec-wrapper';
  conditions: {
    /** (a) user settings, project settings, environment variables and `--settings` cannot override the managed value. */
    userCannotOverride: SpikeCondition;
    /** (b) with the wrapper binary missing, the shell call does not run. */
    missingWrapperBlocks: SpikeCondition;
  };
  /** Where the recorded harness runs live once they exist (`packages/agent-harness/results/`). */
  results: string | null;
  /** What the documentation already says, before any run, that bears on the result. */
  documented: readonly string[];
}

/**
 * The spike's recorded result. Nothing has run: the harness legs need the runner container and a Claude Code build
 * (the accounts are used only at the end), so both conditions are `not-run` and the wrapper does not ship.
 * Update this record only from a recorded harness run (`managedSandboxSpikeResult` in the harness).
 */
export const SHELL_PREFIX_SPIKE: ShellPrefixSpike = Object.freeze({
  variable: 'CLAUDE_CODE_SHELL_PREFIX',
  flag: '--exec-wrapper',
  conditions: Object.freeze({ userCannotOverride: 'not-run', missingWrapperBlocks: 'not-run' }),
  results: null,
  documented: Object.freeze([
    'Condition (a) is documented to fail for some sessions: when the Claude Desktop app or a self-hosted environment runner starts the session, its launch environment wins over every settings file, managed settings included, for a variable it already sets.',
    'The prefix also wraps hook commands, status line commands and stdio MCP server startup commands, so the Govern Agents hook itself (a shell-form command) would run through the wrapper.',
    'The wrapper receives Claude Code\'s whole assembled shell invocation as one shell-quoted argument, not the command\'s argv, and must re-run it with a shell; governagents exec takes only `--lease <nonce> -- <argv>` and refuses anything else, so it cannot be the prefix as built.',
  ]),
}) as ShellPrefixSpike;

/** The wrapper ships only on a recorded pass of both conditions. */
export function shellPrefixWrapperShips(spike: Pick<ShellPrefixSpike, 'conditions'> = SHELL_PREFIX_SPIKE): boolean {
  return spike.conditions.userCannotOverride === 'pass' && spike.conditions.missingWrapperBlocks === 'pass';
}
