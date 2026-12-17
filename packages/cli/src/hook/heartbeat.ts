/**
 * The SessionStart heartbeat.
 *
 * When a runtime starts a session, `governagents hook` answers with the 1.4 `additionalContext` note and
 * also tells the control plane the hook is live: `POST /t/{tenant}/agent/heartbeat`, signed with the
 * runtime's agent key (`./transport.ts`). The server stores it on the agent (`last_heartbeat_at`,
 * `last_heartbeat_meta`); `governagents init` waits for it after writing the configs, `doctor`'s
 * `hooks-live` check and the console's "not checked" badges read it.
 *
 * The body is four fields (`heartbeatBody`): the runtime, the event (`SessionStart`), this build's
 * version and the install mode, plus two labels: `installedBy`, only when the hook command
 * carries `--installed-by` (the VS Code plugin's entries, `vscode-plugin`; the `policy.d` entries,
 * `copilot-policy-d`), and `payloadRuntime`, the runtime the payload detection (`hookRuntimeFor`)
 * resolved from the SessionStart payload, whatever runtime the command line names. Nothing from the
 * runtime's payload itself goes in it: no transcript path, model, working directory, prompt or session id
 * ("never sent"); the server's schema is strict and refuses any other key. The labels never
 * change a decision: only a session start sends them.
 *
 * A session start guards no tool call, so the heartbeat never changes the answer: it is sent once,
 * with a short deadline (`HEARTBEAT_BUDGET_MS`), after the answer is ready, and its failure (a
 * missing key, an unreachable server, any HTTP status) is ignored. Whether a missing binary blocks
 * the session is the runtime's call under `onFailure: "block"`.
 */
import type { HookConfig } from './config';

/** The event name the heartbeat reports, whatever the runtime calls its session start. */
export const HEARTBEAT_EVENT = 'SessionStart';
/** How long the heartbeat may take (never past the hook's own request deadline); the answer does not wait for it beyond this. */
export const HEARTBEAT_BUDGET_MS = 2_000;

/** The install modes the server accepts (`AGENT_HEARTBEAT_INSTALL_MODES`); the hook can tell only a managed file from a user one. */
export type HeartbeatInstallMode = 'user' | 'repo' | 'managed';


export const HOOK_INSTALLED_BY = ['vscode-plugin', 'copilot-policy-d'] as const;
export type HookInstalledBy = (typeof HOOK_INSTALLED_BY)[number];

export function isHookInstalledBy(v: unknown): v is HookInstalledBy {
  return typeof v === 'string' && (HOOK_INSTALLED_BY as readonly string[]).includes(v);
}

export interface HeartbeatBody {
  runtime: string;
  event: typeof HEARTBEAT_EVENT;
  hookVersion: string;
  installMode: HeartbeatInstallMode;
  /** From the command's `--installed-by`, only when it has one. */
  installedBy?: HookInstalledBy;
  /** The runtime the payload detection resolved from the SessionStart payload. */
  payloadRuntime?: string;
}

/** The two labels a session start adds. */
export interface HeartbeatLabels {
  installedBy?: HookInstalledBy | null;
  payloadRuntime?: string | null;
}

/** The install mode a configuration stands for: the root-owned `/etc/governagents/config.json` is a managed install. */
export function installModeOf(config: Pick<HookConfig, 'source'>): HeartbeatInstallMode {
  return config.source === 'managed' ? 'managed' : 'user';
}

/** The heartbeat body: four fields and the two labels when given, none of them from the runtime's payload. */
export function heartbeatBody(runtime: string, config: Pick<HookConfig, 'source'>, hookVersion: string, labels: HeartbeatLabels = {}): HeartbeatBody {
  return {
    runtime,
    event: HEARTBEAT_EVENT,
    hookVersion,
    installMode: installModeOf(config),
    ...(labels.installedBy ? { installedBy: labels.installedBy } : {}),
    ...(labels.payloadRuntime ? { payloadRuntime: labels.payloadRuntime } : {}),
  };
}

/**
 * This build's version (`governagents --version`'s). `../version` is loaded only here, on a session start, so the
 * hook's start-up for every other event loads no more than it did (`test/dispatch.test.ts`).
 */
export async function currentHookVersion(): Promise<string> {
  const { buildInfo } = await import('../version');
  return buildInfo().version;
}
