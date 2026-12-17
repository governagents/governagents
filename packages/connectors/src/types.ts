/**
 * What every runtime connector provides.
 *
 * A connector does three things for one runtime: says who the runtime's
 * principal is (identity mapping), turns the runtime's own logs into
 * Govern Agents decisions (evidence import), and ships a starter policy pack with
 * a setup guide. Enforcement before the action is one of the control plane's
 * existing paths; the
 * connector names which apply and, for hook-driven runtimes, adapts the hook
 * protocol. An evidence import decides nothing.
 */
import type { HookAdapterV2 } from './hooks/adapter';
import type { VscodeEnterprisePolicies } from './vscode-capabilities';

/**
 * This appends the four coding-agent runtimes this adds, in this order: OpenAI
 * Codex and GitHub Copilot's three surfaces (the CLI, VS Code agent mode, the cloud agent).
 * `copilot-studio` is Microsoft Copilot Studio, not a coding agent.
 */
export const CONNECTOR_KINDS = ['claude-code', 'cursor', 'bedrock-agentcore', 'langgraph', 'openai-agents', 'copilot-studio', 'n8n', 'zapier', 'make', 'trinity', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;
export type ConnectorKind = (typeof CONNECTOR_KINDS)[number];

/** Matches @governagents/tenant's AGENT_RUNTIME_KINDS (guardrails added the last four). */
export type RuntimeKind = 'claude-code' | 'cursor' | 'bedrock' | 'langgraph' | 'openai' | 'copilot-studio' | 'n8n' | 'trinity' | 'custom' | 'codex' | 'copilot-cli' | 'copilot-vscode' | 'copilot-cloud-agent';

export type EnforcementPath = 'mcp-proxy' | 'hooks' | 'sdk' | 'egress-proxy';

export interface ExternalPrincipal {
  /** Stable id in the runtime's own terms (an IAM role ARN, an Entra object id, a LangSmith project, a session id). */
  externalId: string;
  display: string;
  attributes: Record<string, unknown>;
}

export type ImportedOutcome = 'allowed' | 'denied' | 'error';

export interface ImportedAction {
  /** Stable within the connector: importing the same record twice is a no-op. */
  importRef: string;
  principal: ExternalPrincipal;
  occurredAt: Date;
  server: string;
  toolName: string;
  action: 'tool.call' | 'http.request' | 'sampling.create';
  actionClass: string;
  outcome: ImportedOutcome;
  /** Argument keys and a redacted preview — never raw values. */
  argKeys: string[];
  argumentPreview: unknown;
  responseHash: string | null;
  traceId: string | null;
  costCents: number;
  error: string | null;
  /**
   * The runtime's id for this tool call, as a hook decision
   * names it in `correlation_ref` (Claude Code and Cursor: `tool_use_id`).
   * The import flags a record "not checked" (`gate_missing`) unless a hook
   * pre-tool decision of the same agent carries the same ref. Absent or null
   * when the runtime's log has no such id: such a record can never match.
   */
  correlationRef?: string | null;
}

export interface EvidenceParser {
  /** e.g. `claude-code-hook-events`, `langsmith-runs`. */
  format: string;
  description: string;
  /** Accepts a JSON array, NDJSON text, or an already-parsed value. Unparseable records are skipped, never thrown. */
  parse(input: string | unknown): ImportedAction[];
}

export interface PolicyPack {
  slug: string;
  name: string;
  description: string;
  cedar: string;
}

export interface PolicyCheck {
  title: string;
  action: string;
  resource: { id: string; server: string; name: string; actionClass: string; kind?: 'tool' | 'egress'; attributes?: Record<string, unknown> };
  context?: { arguments?: Record<string, unknown>; dataClasses?: string[]; approved?: boolean; delegation?: { depth: number; root: string; chain: string[] } };
  expect: 'allow' | 'deny';
}

/**
 * HookAdapter v2: `toEvent(input): HookEventV2 | null`,
 * event-aware `toOutput(decision, event)` and `refusal(reason, event?)`, each
 * returning `{ stdout, stderr, exitCode }`. Defined in `./hooks/adapter.ts`
 * so the cedar-free `@governagents/connectors/hooks` subpath does not import
 * this file.
 */
export type { HookAdapterV2, HookOutput } from './hooks/adapter';

/*
 * Hook install data.
 *
 * What an installer writes so a runtime runs the Govern Agents hook, per install
 * mode, as pure data: the file, its shape, the events with their matcher and
 * timeout, the command form, the settings keys that must hold a value, and
 * the native deny floor written beside the hooks. The writers in
 * `packages/cli/src/writers/` read it and
 * hard-code no event; `doctor` and `scan` read it to find the
 * entries. A file is named portably (`HookInstallFile`): the CLI's per-OS path
 * tables (`packages/cli/src/platform/`) turn its `id` into a path on each OS.
 * Helpers that render and check the data are in `./hook-install.ts`.
 *
 * Every value comes from the runtime's own documentation or from
 * `capabilities.json`, never from memory; `sources` names the pages and the
 * date they were read.
 */

/** The install modes an installer writes. `repo` is a committed project file (the capabilities record calls it `project`). */
export const HOOK_INSTALL_MODES = ['user', 'repo', 'managed'] as const;
export type HookInstallMode = (typeof HOOK_INSTALL_MODES)[number];

/** Where a file is rooted: the developer's home, the repository root, or a machine-wide location the path tables give per OS. */
export type HookInstallScope = 'home' | 'project' | 'system';

/** One file an install writes, named portably. */
export interface HookInstallFile {
  /** The key the per-OS path tables resolve: `<runtime>.<file>.<mode>`, e.g. `claude-code.settings.user`. */
  id: string;
  scope: HookInstallScope;
  /**
   * The documented POSIX path: relative to the home directory (`home`), to the
   * project root (`project`), or absolute as documented for Linux (`system`;
   * the path tables give every OS's own). Shown in messages and docs.
   */
  path: string;
  format: 'json' | 'toml' | 'text' | 'yaml';
}

/** How hook entries sit in the file (JSON or TOML alike). */
export interface HookFileShape {
  /** A top-level `version` the runtime requires (Cursor and Copilot: 1). Absent: the file has none. */
  version?: number;
  /**
   * `matcher-groups`: `hooks.<Event>` is a list of `{ matcher?, hooks: [entry] }`
   * groups (Claude Code, Codex). `flat`: `hooks.<event>` is a list of entries,
   * with the matcher on the entry (Cursor, Copilot).
   */
  grouping: 'matcher-groups' | 'flat';
  /** The entry key the command string goes in (`command`; Copilot `bash`). */
  commandKey: string;
  /** The entry key the timeout in seconds goes in (`timeout`; Copilot `timeoutSec`). */
  timeoutKey: string;
  /** `type` on every entry, when the runtime takes one (`command`). */
  entryType?: string;
}

export type HookInstallValue = string | number | boolean;

/** One hook entry: the event, exactly as the runtime spells it, with its matcher and timeout. */
export interface HookInstallEvent {
  event: string;
  /** The matcher (`""` matches every tool). Absent: the entry or group carries no matcher key (the event takes none, or the runtime's default of "all" applies). */
  matcher?: string;
  /** The entry's timeout in seconds; the command's `--timeout` repeats it. */
  timeoutSeconds: number;
  /** Other keys the entry carries, exactly as the runtime spells them: `{ onFailure: 'block' }`, `{ failClosed: true }`. */
  fields?: Readonly<Record<string, HookInstallValue>>;
}

/**
 * How the command names the binary. `absolute`: the installing binary's real
 * path (`realpath(process.execPath)`), for user and managed installs.
 * `per-machine`: a committed project file is shared by teammates, so it names
 * the standard user install path in a form the runtime's shell expands on each
 * machine (`$HOME/.swayantra/bin/swayantra`); `confirmed` says whether the
 * runtime's documentation says its hook commands run through a shell.
 * `fixed`: a committed file read on
 * machines whose home directory and account are not the installer's (the
 * Copilot cloud agent's runner, where hooks get `HOME=/root`) names one
 * absolute path that the setup steps install the binary at: the managed
 * install's root-owned path (5.7.2), so it needs no shell expansion.
 */
export type HookBinaryForm =
  | { kind: 'absolute' }
  | { kind: 'per-machine'; path: string; confirmed: boolean; note: string }
  | { kind: 'fixed'; path: string; note: string };

/** The command form: `<prefix…> <binary> hook <runtime> --timeout <s> [<suffix…>]`. */
export interface HookCommandForm {
  /** Words before the binary: `['/usr/bin/env', '-i']`, the review fix (`HOOK_COMMAND_PREFIX` in the CLI). */
  prefix: readonly string[];
  binary: HookBinaryForm;
  /** The runtime word after `hook`. */
  runtime: string;
  /** Words after `--timeout <s>` (`['--installed-by', 'vscode-plugin']`). */
  suffix?: readonly string[];
}

/** A settings key that must hold a value for the hooks to run (Codex `features.hooks = true`). */
export interface HookInstallSetting {
  file: HookInstallFile;
  /** Dotted key path. */
  key: string;
  value: HookInstallValue;
}

/** The native deny floor written beside the hooks (2b.3 for Codex and Copilot). */
export interface HookInstallNativeFloor {
  /** The floor compiler's runtime: `compileNativeFloor(compiler)` in `@governagents/policy/floors`. */
  compiler: string;
  file: HookInstallFile;
  /** Dotted key path of the rule list (`permissions.deny`). */
  key: string;
  /**
   * How home-directory rules are written. `portable`: the runtime's syntax
   * names the home directory itself (Claude Code `~/`). `absolute`: compiled
   * with this machine's home directory (the Cursor CLI documents no `~`).
   * `skip`: left out, because a committed project file must never carry one
   * machine's home; the compiler reports them as skipped.
   */
  homeRules: 'portable' | 'absolute' | 'skip';
  /** What a file created from nothing holds besides the rules (the Cursor CLI's required keys). */
  skeleton?: Readonly<Record<string, unknown>>;
}

/**
 * The native deny floor as a whole file Govern Agents owns, rather than a key in a
 * settings file (the 2b.3 "text-file variant"): Codex's `~/.codex/rules/governagents.rules`, whose text
 * is `renderCodexRulesFile(compileNativeFloor(compiler))` from `@governagents/policy/floors`. The writer
 * replaces the whole file and `remove` deletes it (or restores what was there before).
 */
export interface HookInstallNativeFloorFile {
  /** The floor compiler's runtime: `compileNativeFloor(compiler)`. */
  compiler: string;
  /** The file (format `text`). */
  file: HookInstallFile;
  /** How the compiled rules become the file's text. */
  render: 'codex-rules-file';
}

/**
 * An offline floor that lives in a managed-settings file another runtime also
 * reads, so it is written only with the tenant's opt-in. Copilot CLI reads `permissions.deny` and
 * `permissions.disableBypassPermissionsMode` from the Copilot managed-settings file, which VS Code
 * reads too (5.10's side effects). The managed writer (`writers/managed/copilot.ts`) builds
 * the keys always and writes the file only when the install options carry `optIn.option`; without
 * it, nothing is written and the install has no T2 floor. `compiler` names the 2b.3 floor
 * compiler (`compileNativeFloor('copilot')`; `copilotManagedSettingsFragment` builds the keys).
 */
export interface HookInstallManagedSettings {
  /** The managed-settings file (machine-wide; the per-OS path tables give each OS's path). */
  file: HookInstallFile;
  compiler: string;
  /** Dotted key path of the deny rule list. */
  denyKey: string;
  /** Keys that hold a fixed value beside the rules. */
  settings: ReadonlyArray<{ key: string; value: HookInstallValue }>;
  /** The opt-in that gates the write: the install option, the runtimes that read the same file, and why. */
  optIn: { option: string; sharedWith: readonly string[]; why: string };
  sources: readonly string[];
}

/**
 * Hook entries delivered inside an agent plugin that device policy force-enables (the Govern Agents VS Code
 * agent plugin, which this builds and lays down as a `file:///` marketplace), rather than written into a hook file the
 * runtime finds on its own. The mode's `file` is the plugin's hooks file; this says which plugin it is, where its
 * marketplace lies, and the device policies and Copilot managed-settings keys that force-enable it, per recorded VS Code
 * version (`capabilities.json` `copilot-vscode` `enterprisePolicies`, copied). A default never includes an opt-in policy:
 * `ChatAllowManagedHooksOnly` is an opt-in under the tenant's `managedHooksOnly` (`hookInstallProblems` checks it).
 */
export interface HookInstallPlugin {
  /** `plugin.json` `name`. */
  name: string;
  /** The marketplace's name: the plugin id is `<name>@<marketplace>`. */
  marketplace: string;
  /** Where the managed install lays the marketplace down (absolute, root-owned). */
  marketplaceDir: string;
  /** The plugin's manifest and hooks file, relative to the plugin's directory (the layout of the test plugin). */
  manifest: string;
  hooksFile: string;
  /** The VS Code version `policies` was recorded for: the newest `copilot-vscode` entry with `enterprisePolicies`. */
  recordedFor: string;
  policies: VscodeEnterprisePolicies;
}

/** Everything one install mode writes. */
export interface HookInstallModeSpec {
  /** The file the hook entries go in. */
  file: HookInstallFile;
  shape: HookFileShape;
  command: HookCommandForm;
  /** The entries, in the order written. */
  events: readonly HookInstallEvent[];
  /** Keys that must hold a value (none for Claude Code and Cursor). */
  settings: readonly HookInstallSetting[];
  nativeFloor?: HookInstallNativeFloor;
  /** The native floor as a whole file of ours (Codex's rules file); a mode has `nativeFloor` or this, not both. */
  nativeFloorFile?: HookInstallNativeFloorFile;
  /** A floor in a shared managed-settings file, written only with the tenant's opt-in (Copilot CLI managed). */
  managedSettings?: HookInstallManagedSettings;
  /** The entries ship inside an agent plugin that device policy force-enables (VS Code managed). */
  plugin?: HookInstallPlugin;
  /** The oldest runtime version on which the entries fail closed as written; older ones are flagged by `detect`, `doctor` and the summary. */
  minimumVersion?: { version: string; why: string };
  /** The documentation each value comes from, with the date read. */
  sources: readonly string[];
  notes?: readonly string[];
}

/** Per install mode; a mode the runtime does not support is absent. */
export type HookInstallSpec = Partial<Record<HookInstallMode, HookInstallModeSpec>>;

/*
 * The `governagents mcp` bridge's MCP server entry ("The installer sets each runtime's MCP tool timeout"), per
 * install mode, as pure data built from `capabilities.json`'s `mcp` entry
 * (`./mcp-bridge-install.ts`). The entry runs
 * `/usr/bin/env -i <binary> mcp --runtime <runtime> --tool-timeout <s>` and,
 * where the runtime has one, sets its per-server tool-timeout key to the same
 * time. The writers write it for Claude Code and Cursor, for Codex
 * and Copilot CLI, 5.7.2 for managed installs.
 */

/**
 * How an MCP entry names the binary: the installing binary's absolute path,
 * or, in a committed project file, the standard user install path in the
 * runtime's own variable syntax (`${HOME}/…` in Claude Code's `.mcp.json`,
 * `${userHome}/…` in Cursor's `mcp.json`), which the runtime expands before
 * it starts the server. `confirmed` says whether the runtime documents that
 * expansion for `args`.
 */
export type McpBridgeBinaryForm =
  | { kind: 'absolute' }
  | { kind: 'per-machine'; spelling: string; confirmed: boolean; note: string };

export interface McpBridgeInstallModeSpec {
  /** The runtime's MCP config file. */
  file: HookInstallFile;
  /** Where the servers map sits: `mcpServers`, `servers` (VS Code), `mcp_servers` (Codex's TOML tables). */
  serversKey: string;
  /** The entry's name, in order of preference: the writer takes the first that is free or already ours, and never renames a user's own entry. */
  serverNames: readonly string[];
  /** `type` on the entry when the runtime takes one (`stdio`; Copilot CLI `local`). */
  entryType?: string;
  /** Keys every entry also carries, exactly as the runtime spells them (Copilot CLI's required `tools: ["*"]`). */
  fields?: Readonly<Record<string, HookInstallValue | readonly string[]>>;
  /** Words before the binary: `/usr/bin/env -i`, as the hook commands (`HOOK_ENV_PREFIX`). */
  prefix: readonly string[];
  binary: McpBridgeBinaryForm;
  /** The `--runtime` word. */
  runtime: string;
  /** The runtime's per-server tool-timeout key and its unit; null when it has none (only `--tool-timeout` carries the time then). */
  toolTimeout: { key: string; unit: 'seconds' | 'milliseconds' } | null;
  /** The tool timeout the entry sets and `--tool-timeout` repeats, in seconds. */
  toolTimeoutSeconds: number;
  /**
   * `hash-only`: the writer keeps no byte copy of the file (Claude Code's
   * `~/.claude.json` holds the sign-in session); `remove` then takes out only
   * our entry and reports a byte-for-byte restore when the result hashes to
   * the original. Absent: a copy, as for the hook files.
   */
  backup?: 'copy' | 'hash-only';
  sources: readonly string[];
  notes?: readonly string[];
}

/** Per install mode; a mode the runtime does not support is absent. */
export type McpBridgeInstallSpec = Partial<Record<HookInstallMode, McpBridgeInstallModeSpec>>;

export interface ConnectorDefinition {
  kind: ConnectorKind;
  name: string;
  runtime: RuntimeKind;
  description: string;
  enforcement: EnforcementPath[];
  identity: { describe: string; extract(record: unknown): ExternalPrincipal | null };
  evidence: EvidenceParser;
  policyPack: PolicyPack;
  setupGuide: string;
  /**
   * HookAdapter v2, for hook-driven
   * runtimes. The server (`governHookEvent`) and the compiled hook both read it;
   * the v1 `hooks` adapter was removed.
   */
  hooksV2?: HookAdapterV2;
  /**
   * What an installer writes for this runtime's hooks, per
   * install mode (`HookInstallSpec`, above). The writers in
   * `packages/cli/src/writers/` read it and hard-code no event. This fills
   * the user and repo modes of `claude-code` and `cursor`, 5.7.2 their
   * managed mode; fills `codex` and the Copilot runtimes.
   */
  hookInstall?: HookInstallSpec;
  /**
   * The `governagents mcp` bridge's MCP server entry and the
   * runtime's tool-timeout key, per install mode (`McpBridgeInstallSpec`,
   * above; `MCP_BRIDGE_INSTALL` in `./mcp-bridge-install.ts`). Set for
   * `claude-code` and `cursor` (the writers write it), `codex` and
   * `copilot-cli` (the writers), and `copilot-vscode` (no writer; the guide
   * shows it). The cloud agent has none.
   */
  mcpBridgeInstall?: McpBridgeInstallSpec;
  conformance: {
    /** Raw evidence in the runtime's own format. */
    fixture: string;
    expect: { imported: number; principals: string[]; tools: string[] };
    policyChecks: PolicyCheck[];
  };
}
