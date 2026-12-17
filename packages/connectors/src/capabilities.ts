/**
 * The capabilities record: what each coding-agent
 * runtime really does with hook output and hook failures, per runtime and version.
 *
 * `capabilities.json` is written by the live-agent harness (`@governagents/agent-harness`,
 * `src/record.ts`) from driver runs of the real runtimes. Nothing in it is assumed:
 * a value is either observed (`blocks`, `proceeds`, `n/a`, or a number of seconds)
 * with the version, OS and date it was observed on, or it is `unverified` with the
 * reason it is not observed yet. The adapters read it; the
 * guarantee-tier matrix fills `failureModes`.
 *
 * What `blocks` and `proceeds` mean, per field:
 *   blocking.*.deny|ask|exit2   the tool call was stopped (`blocks`) or ran (`proceeds`)
 *   unknownOutputKeys           a deny carrying one unknown top-level key still stopped the
 *                               call (`blocks`: the key is tolerated) or the call ran
 *                               (`proceeds`: the output was rejected and the deny dropped)
 *   hookTimeout.onTimeout       what the call did when the hook outlived its timeout
 *   hookTimeout.at600s          a deny printed after 600 s, under a longer configured
 *                               timeout, still stopped the call (`blocks`) or did not
 *   outputRewrite.*.<field>     the rewrite replaced the output, so the original did not
 *                               reach the model (`blocks`), or the original reached it
 *                               (`proceeds`)
 *   inputRewrite.*.<field>      (optional) the rewritten tool input
 *                               ran, so the original input never did (`blocks`), or the
 *                               original ran (`proceeds`). Until a
 *                               run records it, an adapter never emits the field
 *   denyContext.<field>         (optional) a pre-tool deny that also
 *                               carries the context field (Claude Code `additionalContext`
 *                               on PreToolUse) still stopped the call (`blocks`), or the
 *                               call ran (`proceeds`: the field cost the deny). Whether
 *                               the model saw the text goes in `note`. Until a run
 *                               records `blocks`, an adapter never adds the field to a deny
 *   failureModes.<install>.<event key>.<mode>  the call was stopped or ran. The
 *                               event key is `<event>:<kind>@<os>` (`PreToolUse:shell@linux`),
 *                               with a harness prefix on VS Code (`agent-host.PreToolUse:shell@linux`):
 *                               one event per tool kind, because one PreToolUse entry covers
 *                               shell, file and MCP calls, and one OS per key, because a
 *                               result from one OS never stands for another
 *   findings.<id>               an unknown the review left open, settled by a run:
 *                               `yes`, `no`, `blocks`, `proceeds`, `n/a` or `unverified`
 *   ide.versions.<ide version>  an IDE that shares the runtime's hooks (the Cursor
 *                               IDE), measured by hand from the harness's manual
 *                               checklist, keyed by the IDE's own version
 *   hookTrust.untrustedHook     (Codex) a deny installed as a user hook that was never
 *                               trusted with `/hooks`: the call was stopped (`blocks`:
 *                               the hook ran) or ran (`proceeds`: the hook was skipped)
 *   hookTrust.store             (optional; Codex) where the runtime records
 *                               that a hook was trusted: a readable `file`, `none`, or
 *                               `unverified` (`HookTrustStoreRecord`)
 *   toolEvents.<kind>          (optional) whether a hook event carries
 *                               that kind of call (`present`, `absent` or `unverified`,
 *                               with its source): what the corpus equivalence test reads
 *                               to tell a case the runtime cannot express from a gap
 *   interactiveSession.fields   (optional; Codex) the shell `tool_input`
 *                               fields, with the value, that mark a terminal or stdin
 *                               session the runtime keeps open; empty, with a reason,
 *                               until the vendor documents one or a capture shows one
 *
 * `documented`, on any value: what the vendor's documentation (or the plan's
 * §3 table, which was checked against it) says the value is, with the source and the
 * date it was read. It sits beside the observation and never replaces one: a value
 * whose only support is `documented` stays `unverified`, and an observation that
 * differs from it is reported (`documentedDifferences`), never smoothed over.
 *
 * Pure: no I/O beyond the JSON import, no database, no network (`pnpm lint:oss`).
 */
import raw from './capabilities.json';
// The VS Code record (per harness and hook source), in its own module.
import { checkVscodeEnterprisePolicies, checkVscodeRecord, type VscodeEnterprisePolicies, type VscodeVersionRecord } from './vscode-capabilities';
export * from './vscode-capabilities';

export const CAPABILITY_VALUES = ['blocks', 'proceeds', 'n/a', 'unverified'] as const;
export type CapabilityValue = (typeof CAPABILITY_VALUES)[number];

/** Every runtime the harness captures: claude-code and cursor, codex and the three Copilot surfaces. */
export const CAPABILITY_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;
export type CapabilityRuntime = (typeof CAPABILITY_RUNTIMES)[number];

export const CAPABILITY_OS = ['linux', 'darwin', 'windows'] as const;
export type CapabilityOs = (typeof CAPABILITY_OS)[number];

/**
 * The install modes the matrix measures. `plugin` is the Govern Agents Claude Code plugin's hooks
 * (`packages/cli/claude-code-plugin/`), measured by its own rows (`./install-mode-rows.ts`), which are not §3 rows. It is
 * optional in a record: only the three §3 modes must be present under `failureModes`.
 */
export const INSTALL_MODES = ['user', 'project', 'managed', 'plugin'] as const;
export type InstallMode = (typeof INSTALL_MODES)[number];
/** The install modes every `failureModes` record carries (§3's); `plugin` appears once a run records it. */
export const REQUIRED_INSTALL_MODES = ['user', 'project', 'managed'] as const satisfies readonly InstallMode[];

/** The 0.8 failure modes, keyed under `failureModes[installMode][event]`. */
export const FAILURE_MODES = ['missing-binary', 'crash', 'signal', 'timeout', 'invalid-output', 'explicit-deny'] as const;
export type FailureMode = (typeof FAILURE_MODES)[number];

export const REWRITE_SURFACES = ['shell', 'file', 'mcp'] as const;
export type RewriteSurface = (typeof REWRITE_SURFACES)[number];

/** What the vendor documents for a value. Evidence of intent, never an observation. */
export interface DocumentedValue {
  /** `blocks`, `proceeds` or `n/a`; a number of seconds for the timeouts. Never `unverified`. */
  value: Exclude<CapabilityValue, 'unverified'> | number;
  /** Where it is documented and when it was read: `<url or plan section> (read YYYY-MM-DD)`. */
  source: string;
  note?: string;
}

interface ObservationBase {
  /** The OS it was observed on; null only while `unverified` or `n/a`. */
  os: CapabilityOs | null;
  /** YYYY-MM-DD: when it was observed, or when it was marked unverified. */
  date: string;
  /** Required for `unverified` and `n/a`: why. */
  reason?: string;
  /** A pointer to the evidence: a run id, a result file. */
  evidence?: string;
  /** The step whose run recorded it. Required in `failureModes`. */
  measuredBy?: string;
  note?: string;
  /** What the vendor documents for it; kept beside the observation. */
  documented?: DocumentedValue;
}

export interface Observation extends ObservationBase {
  value: CapabilityValue;
}

export interface SecondsObservation extends ObservationBase {
  value: number | 'n/a' | 'unverified';
  /** `exact`: the runtime cut the hook off at this point. `at-least`: a hook ran this long and was still honoured. */
  bound?: 'exact' | 'at-least';
}

export interface BlockingSet {
  deny: Observation;
  ask: Observation;
  exit2: Observation;
}

/** The tool kinds a failure-mode key names. */
export const FAILURE_EVENT_KINDS = ['shell', 'file-write', 'file-edit', 'file-read', 'mcp'] as const;
export type FailureEventKind = (typeof FAILURE_EVENT_KINDS)[number];

/** VS Code's two harnesses. */
export const VSCODE_HARNESSES = ['local', 'agent-host'] as const;
export type VscodeHarness = (typeof VSCODE_HARNESSES)[number];

const FAILURE_KEY = /^(?:(local|agent-host)\.)?([A-Za-z][A-Za-z0-9]*):(shell|file-write|file-edit|file-read|mcp)@(linux|darwin|windows)$/;

/** `<event>:<kind>` (with the VS Code harness prefix): the OS-free part of a failure-mode key. */
export const failureEventId = (event: string, kind: FailureEventKind, harness?: VscodeHarness): string => `${harness ? `${harness}.` : ''}${event}:${kind}`;
/** The key under `failureModes[installMode]`: one event, one tool kind, one OS. */
export const failureKey = (eventId: string, os: CapabilityOs): string => `${eventId}@${os}`;

export interface ParsedFailureKey { harness: VscodeHarness | null; event: string; kind: FailureEventKind; os: CapabilityOs; eventId: string }

export function parseFailureKey(key: string): ParsedFailureKey | null {
  const m = key.match(FAILURE_KEY);
  if (!m) return null;
  const harness = (m[1] ?? null) as VscodeHarness | null;
  return { harness, event: m[2]!, kind: m[3] as FailureEventKind, os: m[4] as CapabilityOs, eventId: failureEventId(m[2]!, m[3] as FailureEventKind, harness ?? undefined) };
}

/** Install mode → `<event>:<kind>@<os>` → failure mode → what the call did. */
export type FailureModeRecord = Record<(typeof REQUIRED_INSTALL_MODES)[number], Record<string, Partial<Record<FailureMode, Observation>>>> & Partial<Record<'plugin', Record<string, Partial<Record<FailureMode, Observation>>>>>;

/**
 * One recorded matrix run: which step ran it, on which OS and day, for which
 * §3 rows. A row's claim gate needs a recorded run by each step it requires
 * (`guarantees-expected.ts`, `claimGate.requires`); observations are overwritten by
 * later runs, the ledger of runs is not.
 */
export interface MatrixRun {
  measuredBy: string;
  date: string;
  os: CapabilityOs;
  /** The `GUARANTEE_ROWS` ids the run measured cells of. */
  rows: string[];
  evidence?: string;
}

/** The answers a finding takes: a question, or what the call did. */
export const FINDING_ANSWERS = ['yes', 'no', 'blocks', 'proceeds', 'n/a', 'unverified'] as const;
export type FindingAnswer = (typeof FINDING_ANSWERS)[number];

/**
 * One unknown from the review, settled by a run ("settled here, not
 * assumed"), or `unverified` with the run it waits for. `n/a` needs a reason too.
 */
export interface Finding {
  question: string;
  answer: FindingAnswer;
  os: CapabilityOs | null;
  date: string;
  reason?: string;
  evidence?: string;
  measuredBy?: string;
  detail?: string;
  documented?: DocumentedValue;
}

export interface RuntimeVersionCapabilities {
  hookTimeout: {
    defaultSeconds: SecondsObservation;
    maximumSeconds: SecondsObservation;
    onTimeout: Observation;
    at600s: Observation;
  };
  blocking: { nonInteractive: BlockingSet; interactive: BlockingSet };
  /** Per surface, per output field the runtime documents for rewriting a tool's output. */
  outputRewrite: Record<RewriteSurface, Record<string, Observation>>;
  /** Per surface, per output field the runtime documents for rewriting a tool's input before it runs. Absent until a run records it. */
  inputRewrite?: Partial<Record<RewriteSurface, Record<string, Observation>>>;
  /** Per context field the runtime documents on a pre-tool output (Claude Code `additionalContext`): whether a deny carrying it still blocks (1.11). Absent until a run records it. */
  denyContext?: Record<string, Observation>;
  unknownOutputKeys: Observation;
  /** Hook event → captured payload fixtures, relative to `packages/connectors`. */
  payloads: Record<string, string[]>;
  /** Install mode → `<event>:<kind>@<os>` → failure mode → what the call did. */
  failureModes: FailureModeRecord;
  /**
   * Runtimes whose user hooks must be trusted before they run (Codex's `/hooks` step), and where that trust is recorded (`HookTrustStoreRecord`), which `swayantra
   * doctor`'s `codex-hooks-trusted` check reads.
   */
  hookTrust?: { untrustedHook: Observation; store?: HookTrustStoreRecord };
  /** The unknowns from the review, and what the manual VS Code legs settle, by id. */
  findings?: Record<string, Finding>;
  /** Every matrix run recorded into this entry. */
  matrixRuns?: MatrixRun[];
  /** Which kinds of call the runtime's hook events carry (`ToolEventRecord`), by kind. */
  toolEvents?: Partial<Record<HookCallKind, ToolEventRecord>>;
  /** Which shell tool-input fields mark a terminal or stdin session the runtime keeps open (`InteractiveSessionRecord`). */
  interactiveSession?: InteractiveSessionRecord;
  /** Per harness and hook source, the routing to the Agent Host, and the names the VS Code leg writes (`./vscode-capabilities.ts`). */
  vscode?: VscodeVersionRecord;
  /**
   * The VS Code device policies and Copilot managed-settings keys 5.10 reads,
   * with names, value types, values, opt-ins, minimum versions and per-OS locations (`./vscode-capabilities.ts`).
   */
  enterprisePolicies?: VscodeEnterprisePolicies;
  notes?: string[];
}

/**
 * Where a runtime records that a user hook was trusted
 * (Codex's one-time `/hooks` step, which no installer can persist), per runtime version:
 *
 *   file        observed: the record is a file `governagents doctor` can read. `file` says where
 *               (`~/`-relative, and the environment variable that moves it), `entries` how a
 *               trusted hook is named inside it;
 *   none        observed: the runtime keeps no record doctor can read (nothing on disk, or a
 *               database or keychain item). `codex-hooks-trusted` then falls back to the hook
 *               heartbeat;
 *   unverified  not observed yet, with the reason; the check falls back to the heartbeat too.
 *
 * Nothing here comes from a guess: the vendor documents only that trust is "recorded against the
 * hook's current hash", so a value other than `unverified` is what the harness's trust-store diff
 * (`packages/agent-harness`, `trust-snapshot` / `trust-diff`) saw on the harness VM before and
 * after a `/hooks` trust step, with the OS, `measuredBy` and the evidence.
 */
export const HOOK_TRUST_STORE_VALUES = ['file', 'none', 'unverified'] as const;
export type HookTrustStoreValue = (typeof HOOK_TRUST_STORE_VALUES)[number];

/** How a trusted hook is named in the record: its command line, or the hex SHA-256 of its command line (UTF-8). The forms the reader supports; a capture that shows another adds one here. */
export const HOOK_TRUST_MATCHES = ['command', 'sha256-command'] as const;
export type HookTrustMatch = (typeof HOOK_TRUST_MATCHES)[number];

export interface HookTrustStoreFile {
  /** `~/`-relative: where the record is without the override. */
  path: string;
  /** The environment variable that names a directory the record moves under (Codex `CODEX_HOME`), and the record's path relative to it. */
  env?: { name: string; path: string };
  format: 'json' | 'toml';
}

export interface HookTrustStoreEntries {
  /** The keys from the document's root to the collection of trusted hooks; empty for the root itself. */
  key: string[];
  match: HookTrustMatch;
  /**
   * When the collection's entries are objects: the field that names the hook. Without it the names
   * are the collection's keys (a map) or its string elements (a list).
   */
  field?: string;
}

export interface HookTrustStoreRecord {
  value: HookTrustStoreValue;
  /** The OS it was observed on; null only while `unverified`. */
  os: CapabilityOs | null;
  /** YYYY-MM-DD: when it was observed, or marked unverified. */
  date: string;
  /** Required for `none` and `unverified`: why (what was looked at, or what the observation waits for). */
  reason?: string;
  /** The step whose run observed it. Required for `file` and `none`. */
  measuredBy?: string;
  /** A pointer to the evidence: the trust-diff result, a run id. */
  evidence?: string;
  /** Required for `file`. */
  file?: HookTrustStoreFile;
  /** Required for `file`. */
  entries?: HookTrustStoreEntries;
  /** The documentation that was read for it, `<url> (read YYYY-MM-DD)`. */
  source?: string;
  note?: string;
}

/**
 * Each entry is a top-level
 * `tool_input` key and the value that marks the session; the runtime's adapter sets
 * `interactiveSession` on the normalised args when any entry matches, and the classifier raises
 * `shell.interactive`. A field is listed only when the vendor documents it or a capture shows it
 * ("never invent a field"); while none is, `fields` is empty and `reason` says why.
 */
export interface InteractiveSessionRecord {
  fields: Array<{ field: string; equals: boolean | string | number }>;
  /** `<url> (read YYYY-MM-DD)` or a capture path. */
  source: string;
  /** Required while `fields` is empty: why no field is listed yet. */
  reason?: string;
  note?: string;
}

/**
 * The kinds of call the corpus equivalence test renders in each runtime's
 * payload shape (`test/runtime-equivalence.test.ts`). `shell` is a command string and
 * `shell.argv` an argv array (as Codex sends one); `file.read` reads one file and
 * `file.search` searches under a path (Grep, Glob); `file.delete` deletes a file through a
 * file tool rather than a shell command.
 */
export const HOOK_CALL_KINDS = ['shell', 'shell.argv', 'file.write', 'file.read', 'file.search', 'file.delete', 'mcp', 'web.fetch', 'prompt'] as const;
export type HookCallKind = (typeof HOOK_CALL_KINDS)[number];

/**
 * `present`: a documented (or captured) hook event carries the kind, with the input fields
 * the corpus templates place the call in; `absent`: the vendor documents that no hook event
 * carries it (a case of that kind is then listed in `test/fixtures/not-expressible.json`);
 * `unverified`: an event may carry it, but neither the vendor nor a capture says with which
 * input fields, so no template can be written until the first capture records them.
 */
export const TOOL_EVENT_VALUES = ['present', 'absent', 'unverified'] as const;
export type ToolEventValue = (typeof TOOL_EVENT_VALUES)[number];

/**
 * Whether the runtime's hook events carry one kind of call. This is a
 * structural fact about the payloads (what the vendor's hook reference documents, or what a
 * capture shows), not a behaviour observation, so it carries its source rather than an OS.
 */
export interface ToolEventRecord {
  value: ToolEventValue;
  /** For `present`: the events that carry it, `<event>` or `<event>:<tool name>`. */
  events?: string[];
  /** `<url> (read YYYY-MM-DD)` or a capture path: where it is documented or seen. */
  source: string;
  /** Required for `absent` and `unverified`: why. */
  reason?: string;
  note?: string;
}

/**
 * An IDE that runs the same hooks as the runtime's CLI (the Cursor IDE next to
 * the Cursor CLI), recorded by hand from the harness's manual checklist, never
 * driven. Only interactive values exist there, plus the failure modes the
 * checklist's items measure (`failureModes`, the same shape as the CLI's).
 */
export interface IdeVersionCapabilities {
  blocking: { interactive: BlockingSet };
  /** The checklist result this came from: `packages/agent-harness/results/<runtime>/<file>.json`. */
  results: string;
  /** The failure-mode items of the checklist (the Cursor IDE's `failClosed` rows), by the install modes it ran. */
  failureModes?: Partial<FailureModeRecord>;
  matrixRuns?: MatrixRun[];
  notes?: string[];
}

export interface RuntimeCapabilities {
  /** The runtime's CLI, per CLI version. */
  versions: Record<string, RuntimeVersionCapabilities>;
  /** The runtime's IDE, per IDE version, when one shares its hooks. */
  ide?: { versions: Record<string, IdeVersionCapabilities> };
  /** Where the runtime keeps its MCP servers and its MCP tool timeout (`McpCapabilities`). */
  mcp?: McpCapabilities;
  /** Where the runtime reads a key that switches its hooks off (`HookSwitchesRecord`). */
  hookSwitches?: HookSwitchesRecord;
  /**
   * Where the runtime reads its machine-wide (managed) settings on Windows, as the vendor documents them
   * (`WindowsManagedRecord`). Absent: no Windows managed location is recorded, so the Windows managed install writes
   * nothing for the runtime (Codex then gets the user install, T5).
   */
  windowsManaged?: WindowsManagedRecord;
}

/** A known folder a Windows managed location is under (`FOLDERID_ProgramFiles`, `FOLDERID_ProgramData`), never the environment. */
export const WINDOWS_MANAGED_FOLDERS = ['ProgramFiles', 'ProgramData'] as const;
export type WindowsManagedFolder = (typeof WINDOWS_MANAGED_FOLDERS)[number];

/** What a Windows managed location is for. */
export const WINDOWS_MANAGED_ROLES = ['hooks', 'settings', 'policy-source'] as const;
export type WindowsManagedRole = (typeof WINDOWS_MANAGED_ROLES)[number];

/**
 * One machine-wide place a runtime reads on Windows. A file is `path` under `folder` (Windows separators,
 * relative); a registry value is `value` under `key` in `hive`. `id` is the path-table id a file resolves through
 * (`packages/cli/src/platform/windows-table.ts`, `windowsManagedTable`); `written` says whether the Windows managed
 * install writes it (false: read only, by the writer's managed-source rule and `doctor`).
 */
export type WindowsManagedLocation =
  | { kind: 'file'; id: string; folder: WindowsManagedFolder; path: string; role: WindowsManagedRole; written: boolean; source: string; note?: string }
  | { kind: 'registry'; id: string; hive: 'HKLM' | 'HKCU'; key: string; value: string; role: WindowsManagedRole; written: boolean; source: string; note?: string };

/**
 * The vendor-documented starting points. The Windows
 * capture confirms each one before it is relied on, and the capture wins on any difference: `capture` stays
 * `unverified`, with the run it waits for, until a run on the managed Windows VM records it.
 */
export interface WindowsManagedRecord {
  locations: WindowsManagedLocation[];
  capture: { answer: FindingAnswer; date: string; reason?: string; measuredBy?: string; evidence?: string };
  notes?: string[];
}

/**
 * One settings file in which the runtime reads its hook switch
 * (`disableAllHooks`), as the vendor documents it. `id` is the path-table id
 * (`packages/cli/src/platform/`) the file resolves through on each OS; `path`
 * is the same file `~/`-relative (user) or project-relative (project), for
 * readers without the table. `precedence` ranks the files whose order the vendor
 * documents (a later file's `true` or `false` overrides an earlier one); null
 * when it does not say where the file ranks.
 */
export interface HookSwitchFileRecord {
  id: string;
  scope: 'user' | 'project';
  path: string;
  precedence: number | null;
  /** `<url> (read YYYY-MM-DD)`: where it is documented. */
  source: string;
  note?: string;
}

/**
 * The ways a user or a repository switches the runtime's hooks
 * off, per runtime (documented, carried across versions untouched like `mcp`):
 * the settings files that hold `key`, the hook files whose own `key` skips only
 * that file's entries, and the install mode no switch reaches. `doctor`'s
 * `copilot-repo-disable-all-hooks` reads it, never a path of its own.
 */
export interface HookSwitchesRecord {
  /** The key (`disableAllHooks`). */
  key: string;
  files: HookSwitchFileRecord[];
  /** Hook files (`dir`/`pattern`, project-relative) in which `key` skips that file's hooks only. */
  hookFiles?: { dir: string; pattern: string; source: string; note?: string };
  /** The install mode whose hooks no switch turns off, and where that is documented. */
  immune?: { installMode: InstallMode; source: string; note?: string };
  notes?: string[];
}

/**
 * One MCP config file of a runtime, per install mode, as the
 * vendor documents it. `path` is `~/`-relative (user), project-relative
 * (project) or absolute (managed); `key` is where the servers map sits
 * (`mcpServers`, VS Code's `servers`, Codex's `mcp_servers` TOML tables).
 */
export interface McpConfigFileRecord {
  path: string;
  key: string;
  /** `<url> (read YYYY-MM-DD)`: where it is documented. */
  source: string;
  note?: string;
}

/**
 * The runtime's MCP tool timeout, which the `governagents mcp`
 * bridge gives up before. `key` is the per-server entry key that sets it
 * (Claude Code and Copilot CLI `timeout` in milliseconds, Codex
 * `tool_timeout_sec` in seconds), null when the runtime documents none.
 * `defaultSeconds` is what applies without the key: `unverified` until a live
 * run measures it, with the vendor's `documented` value beside it.
 */
export interface McpToolTimeoutRecord {
  key: string | null;
  unit: 'seconds' | 'milliseconds' | null;
  defaultSeconds: SecondsObservation;
  source: string;
  note?: string;
}

/**
 * What a runtime documents about MCP servers, per runtime
 * rather than per version (the harness's record step carries it across
 * versions untouched). The `mcpBridgeInstall` data
 * (`./mcp-bridge-install.ts`) and the bridge's default tool timeout
 * (`./hooks/mcp-bridge.ts`) are read from here.
 */
export interface McpCapabilities {
  configFiles: Partial<Record<InstallMode, McpConfigFileRecord>>;
  toolTimeout: McpToolTimeoutRecord;
  notes?: string[];
}

export interface CapabilitiesFile {
  format: 1;
  description: string;
  runtimes: Partial<Record<CapabilityRuntime, RuntimeCapabilities>>;
}

export type CapabilitiesValidation = { ok: true; value: CapabilitiesFile } | { ok: false; errors: string[] };

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const RESULTS_PATH = /^packages\/agent-harness\/results\/([a-z0-9-]+)\/[A-Za-z0-9._-]+\.json$/;
const FIXTURE_PATH = /^test\/fixtures\/([a-z0-9-]+)\/([A-Za-z0-9._-]+)\/[A-Za-z0-9._-]+\.json$/;

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const has = <T extends readonly string[]>(list: T, v: unknown): v is T[number] => typeof v === 'string' && (list as readonly string[]).includes(v);

function checkBase(o: Record<string, unknown>, at: string, errors: string[], opts: { requireMeasuredBy?: boolean } = {}): void {
  const value = o.value;
  const pending = value === 'unverified' || value === 'n/a';
  if (typeof o.date !== 'string' || !DATE.test(o.date)) errors.push(`${at}.date must be YYYY-MM-DD`);
  if (o.os === null) {
    if (!pending) errors.push(`${at}.os must name the OS an observed value was recorded on`);
  } else if (!has(CAPABILITY_OS, o.os)) errors.push(`${at}.os must be one of ${CAPABILITY_OS.join(', ')} or null`);
  if (pending && (typeof o.reason !== 'string' || o.reason.trim() === '')) errors.push(`${at}.reason is required when the value is ${String(value)}`);
  for (const k of ['reason', 'evidence', 'measuredBy', 'note'] as const) if (o[k] !== undefined && typeof o[k] !== 'string') errors.push(`${at}.${k} must be a string`);
  if (opts.requireMeasuredBy && (typeof o.measuredBy !== 'string' || o.measuredBy === '') && !pending) errors.push(`${at}.measuredBy is required`);
  if (o.documented !== undefined) checkDocumented(o.documented, `${at}.documented`, errors);
}

function checkDocumented(d: unknown, at: string, errors: string[]): void {
  if (!isObject(d)) { errors.push(`${at} must be an object`); return; }
  const v = d.value;
  const ok = (typeof v === 'number' && Number.isFinite(v) && v >= 0) || v === 'blocks' || v === 'proceeds' || v === 'n/a';
  if (!ok) errors.push(`${at}.value must be blocks, proceeds, n/a or a number of seconds (never unverified)`);
  if (typeof d.source !== 'string' || d.source.trim() === '') errors.push(`${at}.source must say where it is documented and when it was read`);
  if (d.note !== undefined && typeof d.note !== 'string') errors.push(`${at}.note must be a string`);
}

function checkObservation(v: unknown, at: string, errors: string[], opts: { requireMeasuredBy?: boolean } = {}): void {
  if (!isObject(v)) { errors.push(`${at} must be an observation object`); return; }
  if (!has(CAPABILITY_VALUES, v.value)) errors.push(`${at}.value must be one of ${CAPABILITY_VALUES.join(', ')}`);
  checkBase(v, at, errors, opts);
}

function checkSeconds(v: unknown, at: string, errors: string[]): void {
  if (!isObject(v)) { errors.push(`${at} must be an observation object`); return; }
  const ok = (typeof v.value === 'number' && Number.isFinite(v.value) && v.value >= 0) || v.value === 'n/a' || v.value === 'unverified';
  if (!ok) errors.push(`${at}.value must be a number of seconds, n/a or unverified`);
  if (v.bound !== undefined && v.bound !== 'exact' && v.bound !== 'at-least') errors.push(`${at}.bound must be exact or at-least`);
  checkBase(v, at, errors);
}

function checkVersion(runtime: string, version: string, v: unknown, errors: string[]): void {
  const at = `runtimes.${runtime}.versions.${version}`;
  if (!isObject(v)) { errors.push(`${at} must be an object`); return; }
  const t = v.hookTimeout;
  if (!isObject(t)) errors.push(`${at}.hookTimeout must be an object`);
  else {
    checkSeconds(t.defaultSeconds, `${at}.hookTimeout.defaultSeconds`, errors);
    checkSeconds(t.maximumSeconds, `${at}.hookTimeout.maximumSeconds`, errors);
    checkObservation(t.onTimeout, `${at}.hookTimeout.onTimeout`, errors);
    checkObservation(t.at600s, `${at}.hookTimeout.at600s`, errors);
  }
  const b = v.blocking;
  if (!isObject(b)) errors.push(`${at}.blocking must be an object`);
  else for (const mode of ['nonInteractive', 'interactive'] as const) {
    const set = b[mode];
    if (!isObject(set)) { errors.push(`${at}.blocking.${mode} must be an object`); continue; }
    for (const k of ['deny', 'ask', 'exit2'] as const) checkObservation(set[k], `${at}.blocking.${mode}.${k}`, errors);
  }
  const r = v.outputRewrite;
  if (!isObject(r)) errors.push(`${at}.outputRewrite must be an object`);
  else for (const s of REWRITE_SURFACES) {
    const fields = r[s];
    if (!isObject(fields)) { errors.push(`${at}.outputRewrite.${s} must be an object`); continue; }
    for (const [field, obs] of Object.entries(fields)) checkObservation(obs, `${at}.outputRewrite.${s}.${field}`, errors);
  }
  const ir = v.inputRewrite;
  if (ir !== undefined) {
    if (!isObject(ir)) errors.push(`${at}.inputRewrite must be an object`);
    else for (const [s, fields] of Object.entries(ir)) {
      if (!has(REWRITE_SURFACES, s)) { errors.push(`${at}.inputRewrite.${s} is not a rewrite surface`); continue; }
      if (!isObject(fields)) { errors.push(`${at}.inputRewrite.${s} must be an object`); continue; }
      for (const [field, obs] of Object.entries(fields)) checkObservation(obs, `${at}.inputRewrite.${s}.${field}`, errors);
    }
  }
  const dc = v.denyContext;
  if (dc !== undefined) {
    if (!isObject(dc)) errors.push(`${at}.denyContext must be an object`);
    else for (const [field, obs] of Object.entries(dc)) checkObservation(obs, `${at}.denyContext.${field}`, errors);
  }
  checkObservation(v.unknownOutputKeys, `${at}.unknownOutputKeys`, errors);
  const p = v.payloads;
  if (!isObject(p)) errors.push(`${at}.payloads must be an object`);
  else for (const [event, paths] of Object.entries(p)) {
    if (!Array.isArray(paths)) { errors.push(`${at}.payloads.${event} must be a list of fixture paths`); continue; }
    for (const path of paths) {
      const m = typeof path === 'string' ? path.match(FIXTURE_PATH) : null;
      if (!m) errors.push(`${at}.payloads.${event}: ${String(path)} is not test/fixtures/<runtime>/<version>/<file>.json`);
      // VS Code's fixtures are filed under `<VS Code version>-<Copilot Chat version>`
      else if (m[1] !== runtime || (m[2] !== version && !(runtime === 'copilot-vscode' && m[2]!.startsWith(`${version}-`)))) errors.push(`${at}.payloads.${event}: ${path} is filed under another runtime or version`);
    }
  }
  checkFailureModes(v.failureModes, `${at}.failureModes`, errors, { required: true });
  if (v.vscode !== undefined) {
    if (runtime !== 'copilot-vscode') errors.push(`${at}.vscode is for copilot-vscode only`);
    else checkVscodeRecord(v.vscode, `${at}.vscode`, errors, { observation: checkObservation, seconds: checkSeconds });
  }
  if (v.enterprisePolicies !== undefined) {
    if (runtime !== 'copilot-vscode') errors.push(`${at}.enterprisePolicies is for copilot-vscode only`);
    else checkVscodeEnterprisePolicies(v.enterprisePolicies, `${at}.enterprisePolicies`, errors);
  }
  if (v.hookTrust !== undefined) {
    if (!isObject(v.hookTrust)) errors.push(`${at}.hookTrust must be an object`);
    else {
      checkObservation(v.hookTrust.untrustedHook, `${at}.hookTrust.untrustedHook`, errors);
      if (v.hookTrust.store !== undefined) checkHookTrustStore(v.hookTrust.store, `${at}.hookTrust.store`, errors);
    }
  }
  if (v.findings !== undefined) checkFindings(v.findings, `${at}.findings`, errors);
  if (v.matrixRuns !== undefined) checkMatrixRuns(v.matrixRuns, `${at}.matrixRuns`, errors);
  if (v.toolEvents !== undefined) checkToolEvents(v.toolEvents, `${at}.toolEvents`, errors);
  if (v.interactiveSession !== undefined) checkInteractiveSession(v.interactiveSession, `${at}.interactiveSession`, errors);
  if (v.notes !== undefined && !(Array.isArray(v.notes) && v.notes.every((n) => typeof n === 'string'))) errors.push(`${at}.notes must be a list of strings`);
}

const TRUST_KEY = /^[A-Za-z0-9_.@:/ -]{1,128}$/;
const ENV_NAME = /^[A-Z_][A-Z0-9_]{0,63}$/;
/** A relative path with no `..` segment and no leading `/` or `~`. */
const isRelativePath = (p: unknown): p is string => typeof p === 'string' && p !== '' && !p.startsWith('/') && !p.startsWith('~') && !p.split('/').includes('..');

/** `hookTrust.store`, where the runtime records hook trust (`HookTrustStoreRecord`). */
function checkHookTrustStore(s: unknown, at: string, errors: string[]): void {
  if (!isObject(s)) { errors.push(`${at} must be an object`); return; }
  if (!has(HOOK_TRUST_STORE_VALUES, s.value)) { errors.push(`${at}.value must be one of ${HOOK_TRUST_STORE_VALUES.join(', ')}`); return; }
  const observed = s.value !== 'unverified';
  if (typeof s.date !== 'string' || !DATE.test(s.date)) errors.push(`${at}.date must be YYYY-MM-DD`);
  if (s.os === null) { if (observed) errors.push(`${at}.os must name the OS an observed value was recorded on`); }
  else if (!has(CAPABILITY_OS, s.os)) errors.push(`${at}.os must be one of ${CAPABILITY_OS.join(', ')} or null`);
  if (s.value !== 'file' && (typeof s.reason !== 'string' || s.reason.trim() === '')) errors.push(`${at}.reason is required when the value is ${s.value}`);
  if (observed && (typeof s.measuredBy !== 'string' || s.measuredBy === '')) errors.push(`${at}.measuredBy is required for an observed value`);
  for (const k of ['reason', 'measuredBy', 'evidence', 'source', 'note'] as const) if (s[k] !== undefined && typeof s[k] !== 'string') errors.push(`${at}.${k} must be a string`);
  if (s.value !== 'file') {
    if (s.file !== undefined || s.entries !== undefined) errors.push(`${at}.file and ${at}.entries are only for value file`);
    return;
  }
  const f = s.file;
  if (!isObject(f)) errors.push(`${at}.file must say where the record is`);
  else {
    if (typeof f.path !== 'string' || !f.path.startsWith('~/') || !isRelativePath(f.path.slice(2))) errors.push(`${at}.file.path must be ~/-relative, with no .. segment`);
    if (f.format !== 'json' && f.format !== 'toml') errors.push(`${at}.file.format must be json or toml`);
    if (f.env !== undefined && (!isObject(f.env) || typeof f.env.name !== 'string' || !ENV_NAME.test(f.env.name) || !isRelativePath(f.env.path))) errors.push(`${at}.file.env must be { name: <VARIABLE>, path: <relative path> }`);
  }
  const e = s.entries;
  if (!isObject(e)) errors.push(`${at}.entries must say how a trusted hook is named`);
  else {
    if (!Array.isArray(e.key) || !e.key.every((k) => typeof k === 'string' && TRUST_KEY.test(k))) errors.push(`${at}.entries.key must be a list of keys`);
    if (!has(HOOK_TRUST_MATCHES, e.match)) errors.push(`${at}.entries.match must be one of ${HOOK_TRUST_MATCHES.join(', ')}`);
    if (e.field !== undefined && (typeof e.field !== 'string' || !TRUST_KEY.test(e.field))) errors.push(`${at}.entries.field must be a key`);
  }
}

/** `interactiveSession`, the tool-input fields that mark a session, with its source (a reason while there is none). */
function checkInteractiveSession(r: unknown, at: string, errors: string[]): void {
  if (!isObject(r)) { errors.push(`${at} must be an object`); return; }
  if (!Array.isArray(r.fields)) errors.push(`${at}.fields must be a list`);
  else r.fields.forEach((f, i) => {
    const scalar = (v: unknown) => typeof v === 'boolean' || typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v));
    if (!isObject(f) || typeof f.field !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(f.field) || !scalar(f.equals)) errors.push(`${at}.fields[${i}] must be { field: <tool_input key>, equals: <boolean, string or number> }`);
  });
  if (typeof r.source !== 'string' || r.source.trim() === '') errors.push(`${at}.source must say where it is documented or seen`);
  if (Array.isArray(r.fields) && r.fields.length === 0 && (typeof r.reason !== 'string' || r.reason.trim() === '')) errors.push(`${at}.reason is required while no field is listed`);
  for (const k of ['reason', 'note'] as const) if (r[k] !== undefined && typeof r[k] !== 'string') errors.push(`${at}.${k} must be a string`);
}

/** `toolEvents`, kind → whether an event carries it, with its source. */
function checkToolEvents(t: unknown, at: string, errors: string[]): void {
  if (!isObject(t)) { errors.push(`${at} must be an object`); return; }
  for (const [kind, r] of Object.entries(t)) {
    const kat = `${at}.${kind}`;
    if (!has(HOOK_CALL_KINDS, kind)) { errors.push(`${kat}: ${kind} is not a call kind (${HOOK_CALL_KINDS.join(', ')})`); continue; }
    if (!isObject(r)) { errors.push(`${kat} must be an object`); continue; }
    if (!has(TOOL_EVENT_VALUES, r.value)) errors.push(`${kat}.value must be one of ${TOOL_EVENT_VALUES.join(', ')}`);
    if (typeof r.source !== 'string' || r.source.trim() === '') errors.push(`${kat}.source must say where it is documented or seen`);
    if (r.value === 'present' && !(Array.isArray(r.events) && r.events.length > 0 && r.events.every((e) => typeof e === 'string' && e !== ''))) errors.push(`${kat}.events must name the events that carry it`);
    if (r.value !== 'present' && r.events !== undefined) errors.push(`${kat}.events is only for present`);
    if (r.value !== 'present' && (typeof r.reason !== 'string' || r.reason.trim() === '')) errors.push(`${kat}.reason is required when the value is ${String(r.value)}`);
    for (const k of ['reason', 'note'] as const) if (r[k] !== undefined && typeof r[k] !== 'string') errors.push(`${kat}.${k} must be a string`);
  }
}

function checkMatrixRuns(runs: unknown, at: string, errors: string[]): void {
  if (!Array.isArray(runs)) { errors.push(`${at} must be a list`); return; }
  runs.forEach((r, i) => {
    if (!isObject(r)) { errors.push(`${at}[${i}] must be an object`); return; }
    if (typeof r.measuredBy !== 'string' || r.measuredBy === '') errors.push(`${at}[${i}].measuredBy must name the step that ran it`);
    if (typeof r.date !== 'string' || !DATE.test(r.date)) errors.push(`${at}[${i}].date must be YYYY-MM-DD`);
    if (!has(CAPABILITY_OS, r.os)) errors.push(`${at}[${i}].os must be one of ${CAPABILITY_OS.join(', ')}`);
    if (!Array.isArray(r.rows) || !r.rows.every((x) => typeof x === 'string')) errors.push(`${at}[${i}].rows must list the §3 row ids it measured`);
    if (r.evidence !== undefined && typeof r.evidence !== 'string') errors.push(`${at}[${i}].evidence must be a string`);
  });
}

/** `failureModes`: install modes → `<event>:<kind>@<os>` keys → failure modes, each observed on the key's OS with `measuredBy`. */
function checkFailureModes(f: unknown, at: string, errors: string[], opts: { required: boolean }): void {
  if (!isObject(f)) { errors.push(`${at} must be an object`); return; }
  for (const mode of Object.keys(f)) if (!has(INSTALL_MODES, mode)) errors.push(`${at}.${mode} is not an install mode`);
  for (const mode of INSTALL_MODES) {
    const events = f[mode];
    // `plugin` is never required; the §3 modes are, in a version entry.
    if (events === undefined && (!opts.required || !(REQUIRED_INSTALL_MODES as readonly string[]).includes(mode))) continue;
    if (!isObject(events)) { errors.push(`${at}.${mode} must be an object`); continue; }
    for (const [key, modes] of Object.entries(events)) {
      const parsed = parseFailureKey(key);
      if (!parsed) errors.push(`${at}.${mode}.${key} is not an <event>:<kind>@<os> key`);
      if (!isObject(modes)) { errors.push(`${at}.${mode}.${key} must be an object`); continue; }
      for (const [fm, obs] of Object.entries(modes)) {
        if (!has(FAILURE_MODES, fm)) errors.push(`${at}.${mode}.${key}.${fm} is not a failure mode`);
        checkObservation(obs, `${at}.${mode}.${key}.${fm}`, errors, { requireMeasuredBy: true });
        if (parsed && isObject(obs) && obs.os !== null && obs.os !== undefined && obs.os !== parsed.os) errors.push(`${at}.${mode}.${key}.${fm} was observed on ${String(obs.os)}, not ${parsed.os}: a result from one OS never stands for another`);
      }
    }
  }
}

function checkFindings(f: unknown, at: string, errors: string[]): void {
  if (!isObject(f)) { errors.push(`${at} must be an object`); return; }
  for (const [id, x] of Object.entries(f)) {
    const fat = `${at}.${id}`;
    if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) errors.push(`${fat}: a finding id is lower-case words joined by dashes`);
    if (!isObject(x)) { errors.push(`${fat} must be an object`); continue; }
    if (typeof x.question !== 'string' || x.question.trim() === '') errors.push(`${fat}.question must say what was asked`);
    if (!has(FINDING_ANSWERS, x.answer)) errors.push(`${fat}.answer must be one of ${FINDING_ANSWERS.join(', ')}`);
    const pending = x.answer === 'unverified' || x.answer === 'n/a';
    if (typeof x.date !== 'string' || !DATE.test(x.date)) errors.push(`${fat}.date must be YYYY-MM-DD`);
    if (x.os === null) { if (!pending) errors.push(`${fat}.os must name the OS an answer was observed on`); }
    else if (!has(CAPABILITY_OS, x.os)) errors.push(`${fat}.os must be one of ${CAPABILITY_OS.join(', ')} or null`);
    if (pending && (typeof x.reason !== 'string' || x.reason.trim() === '')) errors.push(`${fat}.reason is required when the answer is ${String(x.answer)}`);
    if (!pending && (typeof x.measuredBy !== 'string' || x.measuredBy === '')) errors.push(`${fat}.measuredBy is required`);
    for (const k of ['reason', 'evidence', 'measuredBy', 'detail'] as const) if (x[k] !== undefined && typeof x[k] !== 'string') errors.push(`${fat}.${k} must be a string`);
    if (x.documented !== undefined) checkDocumented(x.documented, `${fat}.documented`, errors);
  }
}

/** The runtime's `mcp` entry: config files per install mode and the tool timeout. */
function checkMcp(runtime: string, m: unknown, errors: string[]): void {
  const at = `runtimes.${runtime}.mcp`;
  if (!isObject(m)) { errors.push(`${at} must be an object`); return; }
  const files = m.configFiles;
  if (!isObject(files)) errors.push(`${at}.configFiles must be an object`);
  else for (const [mode, f] of Object.entries(files)) {
    const fat = `${at}.configFiles.${mode}`;
    if (!has(INSTALL_MODES, mode)) { errors.push(`${fat}: ${mode} is not an install mode`); continue; }
    if (!isObject(f)) { errors.push(`${fat} must be an object`); continue; }
    const p = f.path;
    const rooted = mode === 'user' ? (s: string) => s.startsWith('~/') : mode === 'managed' ? (s: string) => s.startsWith('/') : (s: string) => !s.startsWith('/') && !s.startsWith('~');
    if (typeof p !== 'string' || p === '' || p.split('/').includes('..') || !rooted(p)) errors.push(`${fat}.path must be ~/-relative (user), project-relative (project) or absolute (managed)`);
    if (typeof f.key !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(f.key)) errors.push(`${fat}.key must name the servers map`);
    if (typeof f.source !== 'string' || f.source.trim() === '') errors.push(`${fat}.source must say where it is documented and when it was read`);
    if (f.note !== undefined && typeof f.note !== 'string') errors.push(`${fat}.note must be a string`);
  }
  const t = m.toolTimeout;
  if (!isObject(t)) errors.push(`${at}.toolTimeout must be an object`);
  else {
    const keyed = t.key !== null;
    if (keyed && (typeof t.key !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(t.key))) errors.push(`${at}.toolTimeout.key must be the entry key, or null when there is none`);
    if (keyed ? t.unit !== 'seconds' && t.unit !== 'milliseconds' : t.unit !== null) errors.push(`${at}.toolTimeout.unit must be seconds or milliseconds with a key, null without one`);
    checkSeconds(t.defaultSeconds, `${at}.toolTimeout.defaultSeconds`, errors);
    if (typeof t.source !== 'string' || t.source.trim() === '') errors.push(`${at}.toolTimeout.source must say where it is documented and when it was read`);
    if (t.note !== undefined && typeof t.note !== 'string') errors.push(`${at}.toolTimeout.note must be a string`);
  }
  if (m.notes !== undefined && !(Array.isArray(m.notes) && m.notes.every((n) => typeof n === 'string'))) errors.push(`${at}.notes must be a list of strings`);
}

/** The runtime's `hookSwitches` entry: the settings files that hold the switch, the hook files, the immune mode. */
function checkHookSwitches(runtime: string, h: unknown, errors: string[]): void {
  const at = `runtimes.${runtime}.hookSwitches`;
  if (!isObject(h)) { errors.push(`${at} must be an object`); return; }
  if (typeof h.key !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(h.key)) errors.push(`${at}.key must name the settings key`);
  const sourced = (o: Record<string, unknown>, fat: string) => {
    if (typeof o.source !== 'string' || o.source.trim() === '') errors.push(`${fat}.source must say where it is documented and when it was read`);
    if (o.note !== undefined && typeof o.note !== 'string') errors.push(`${fat}.note must be a string`);
  };
  if (!Array.isArray(h.files) || h.files.length === 0) errors.push(`${at}.files must list the settings files`);
  else {
    const ranks = new Set<number>();
    h.files.forEach((f, i) => {
      const fat = `${at}.files[${i}]`;
      if (!isObject(f)) { errors.push(`${fat} must be an object`); return; }
      if (typeof f.id !== 'string' || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(f.id)) errors.push(`${fat}.id must be a path-table id (<runtime>.<file>.<scope>)`);
      if (f.scope !== 'user' && f.scope !== 'project') errors.push(`${fat}.scope must be user or project`);
      const p = f.path;
      const rooted = f.scope === 'user' ? (s: string) => s.startsWith('~/') : (s: string) => !s.startsWith('/') && !s.startsWith('~');
      if (typeof p !== 'string' || p === '' || p.split('/').includes('..') || !rooted(p)) errors.push(`${fat}.path must be ~/-relative (user) or project-relative (project)`);
      if (f.precedence !== null && !(typeof f.precedence === 'number' && Number.isInteger(f.precedence) && f.precedence >= 0)) errors.push(`${fat}.precedence must be a whole number, or null when the vendor does not rank the file`);
      else if (typeof f.precedence === 'number') { if (ranks.has(f.precedence)) errors.push(`${fat}.precedence ${f.precedence} is given twice`); ranks.add(f.precedence); }
      sourced(f, fat);
    });
  }
  if (h.hookFiles !== undefined) {
    const hf = h.hookFiles;
    if (!isObject(hf)) errors.push(`${at}.hookFiles must be an object`);
    else {
      if (typeof hf.dir !== 'string' || hf.dir === '' || hf.dir.startsWith('/') || hf.dir.startsWith('~') || hf.dir.split('/').includes('..')) errors.push(`${at}.hookFiles.dir must be project-relative`);
      if (typeof hf.pattern !== 'string' || !/^\*\.[a-z]+$/.test(hf.pattern)) errors.push(`${at}.hookFiles.pattern must be *.<extension>`);
      sourced(hf, `${at}.hookFiles`);
    }
  }
  if (h.immune !== undefined) {
    if (!isObject(h.immune)) errors.push(`${at}.immune must be an object`);
    else {
      if (!has(INSTALL_MODES, h.immune.installMode)) errors.push(`${at}.immune.installMode must be one of ${INSTALL_MODES.join(', ')}`);
      sourced(h.immune, `${at}.immune`);
    }
  }
  if (h.notes !== undefined && !(Array.isArray(h.notes) && h.notes.every((n) => typeof n === 'string'))) errors.push(`${at}.notes must be a list of strings`);
}

function checkIde(runtime: string, ide: unknown, errors: string[]): void {
  const at = `runtimes.${runtime}.ide`;
  if (!isObject(ide) || !isObject(ide.versions)) { errors.push(`${at}.versions must be an object`); return; }
  for (const [version, v] of Object.entries(ide.versions)) {
    const vat = `${at}.versions.${version}`;
    if (!isObject(v)) { errors.push(`${vat} must be an object`); continue; }
    const set = isObject(v.blocking) ? v.blocking.interactive : undefined;
    if (!isObject(set)) errors.push(`${vat}.blocking.interactive must be an object`);
    else for (const k of ['deny', 'ask', 'exit2'] as const) checkObservation(set[k], `${vat}.blocking.interactive.${k}`, errors, { requireMeasuredBy: true });
    const m = typeof v.results === 'string' ? v.results.match(RESULTS_PATH) : null;
    if (!m) errors.push(`${vat}.results must be packages/agent-harness/results/<runtime>/<file>.json`);
    else if (m[1] !== runtime) errors.push(`${vat}.results is filed under another runtime`);
    if (v.failureModes !== undefined) checkFailureModes(v.failureModes, `${vat}.failureModes`, errors, { required: false });
    if (v.matrixRuns !== undefined) checkMatrixRuns(v.matrixRuns, `${vat}.matrixRuns`, errors);
    if (v.notes !== undefined && !(Array.isArray(v.notes) && v.notes.every((n) => typeof n === 'string'))) errors.push(`${vat}.notes must be a list of strings`);
  }
}

/** A relative Windows path (no drive, no root, no `..`, no forward slash) or a registry key under a hive. */
const WINDOWS_RELATIVE = /^(?![\\/])(?![A-Za-z]:)(?!.*(?:^|\\)\.\.(?:\\|$))[^/\0:*?"<>|]+$/;

/** The runtime's `windowsManaged` entry: each location from a known folder or a registry hive, with its source. */
function checkWindowsManaged(runtime: string, w: unknown, errors: string[]): void {
  const at = `runtimes.${runtime}.windowsManaged`;
  if (!isObject(w)) { errors.push(`${at} must be an object`); return; }
  if (!Array.isArray(w.locations)) errors.push(`${at}.locations must be a list`);
  else {
    const ids = new Set<string>();
    w.locations.forEach((l, i) => {
      const lat = `${at}.locations[${i}]`;
      if (!isObject(l)) { errors.push(`${lat} must be an object`); return; }
      if (typeof l.id !== 'string' || !/^[a-z0-9][a-z0-9.-]*$/.test(l.id)) errors.push(`${lat}.id must be a path-table id`);
      else if (ids.has(l.id)) errors.push(`${lat}.id ${l.id} appears twice`);
      else ids.add(l.id);
      if (!has(WINDOWS_MANAGED_ROLES, l.role)) errors.push(`${lat}.role must be one of ${WINDOWS_MANAGED_ROLES.join(', ')}`);
      if (typeof l.written !== 'boolean') errors.push(`${lat}.written must be true or false`);
      if (typeof l.source !== 'string' || !/\(read \d{4}-\d{2}-\d{2}\)/.test(l.source)) errors.push(`${lat}.source must say where it is documented, with (read YYYY-MM-DD)`);
      if (l.note !== undefined && typeof l.note !== 'string') errors.push(`${lat}.note must be a string`);
      if (l.kind === 'file') {
        if (!has(WINDOWS_MANAGED_FOLDERS, l.folder)) errors.push(`${lat}.folder must be one of ${WINDOWS_MANAGED_FOLDERS.join(', ')} (a known folder, never the environment)`);
        if (typeof l.path !== 'string' || !WINDOWS_RELATIVE.test(l.path)) errors.push(`${lat}.path must be a Windows path relative to the known folder`);
      } else if (l.kind === 'registry') {
        if (l.hive !== 'HKLM' && l.hive !== 'HKCU') errors.push(`${lat}.hive must be HKLM or HKCU`);
        if (typeof l.key !== 'string' || !WINDOWS_RELATIVE.test(l.key)) errors.push(`${lat}.key must be a registry key under the hive`);
        if (typeof l.value !== 'string' || l.value === '' || /[\\\0]/.test(l.value)) errors.push(`${lat}.value must name a registry value`);
        if (l.hive === 'HKCU' && l.written === true) errors.push(`${lat}: a managed install never writes HKCU (a user can change it)`);
      } else errors.push(`${lat}.kind must be file or registry`);
    });
  }
  const c = w.capture;
  if (!isObject(c) || !has(FINDING_ANSWERS, c.answer) || typeof c.date !== 'string' || !DATE.test(c.date)) errors.push(`${at}.capture must be { answer, date (YYYY-MM-DD), reason | measuredBy }`);
  else if ((c.answer === 'unverified' || c.answer === 'n/a') ? typeof c.reason !== 'string' || c.reason.trim() === '' : typeof c.measuredBy !== 'string' || c.measuredBy === '') errors.push(`${at}.capture: an unverified answer says what it waits for (reason); a settled one names its run (measuredBy)`);
  if (w.notes !== undefined && !(Array.isArray(w.notes) && w.notes.every((n) => typeof n === 'string'))) errors.push(`${at}.notes must be a list of strings`);
}

/** The runtime's Windows managed locations, or undefined when none is recorded. */
export function windowsManagedFor(runtime: CapabilityRuntime, record: CapabilitiesFile = CAPABILITIES): WindowsManagedRecord | undefined {
  return record.runtimes[runtime]?.windowsManaged;
}

/** Structural check of a capabilities record. Returns every problem, not the first. */
export function validateCapabilities(input: unknown): CapabilitiesValidation {
  const errors: string[] = [];
  if (!isObject(input)) return { ok: false, errors: ['the record must be an object'] };
  if (input.format !== 1) errors.push('format must be 1');
  if (typeof input.description !== 'string') errors.push('description must be a string');
  if (!isObject(input.runtimes)) errors.push('runtimes must be an object');
  else for (const [runtime, rc] of Object.entries(input.runtimes)) {
    if (!has(CAPABILITY_RUNTIMES, runtime)) { errors.push(`runtimes.${runtime} is not a known runtime`); continue; }
    if (!isObject(rc) || !isObject(rc.versions)) { errors.push(`runtimes.${runtime}.versions must be an object`); continue; }
    if (Object.keys(rc.versions).length === 0) errors.push(`runtimes.${runtime} has no version`);
    for (const [version, v] of Object.entries(rc.versions)) checkVersion(runtime, version, v, errors);
    if (rc.ide !== undefined) checkIde(runtime, rc.ide, errors);
    if (rc.mcp !== undefined) checkMcp(runtime, rc.mcp, errors);
    if (rc.hookSwitches !== undefined) checkHookSwitches(runtime, rc.hookSwitches, errors);
    if (rc.windowsManaged !== undefined) checkWindowsManaged(runtime, rc.windowsManaged, errors);
  }
  return errors.length ? { ok: false, errors } : { ok: true, value: input as unknown as CapabilitiesFile };
}

function load(): CapabilitiesFile {
  const v = validateCapabilities(raw);
  if (!v.ok) throw new Error(`capabilities.json is invalid:\n  ${v.errors.join('\n  ')}`);
  return v.value;
}

/** The committed record, validated when the module loads. */
export const CAPABILITIES: CapabilitiesFile = load();

/**
 * Orders runtime versions: dot- and dash-separated segments, numbers numerically,
 * anything else as text (`2.1.299` > `2.1.295`; `2026.10.14-0f9edde` > `2026.10.2-…`).
 */
export function compareRuntimeVersions(a: string, b: string): number {
  const pa = a.split(/[.-]/);
  const pb = b.split(/[.-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i];
    const y = pb[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x) ? Number(x) : NaN;
    const ny = /^\d+$/.test(y) ? Number(y) : NaN;
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) { if (nx !== ny) return nx < ny ? -1 : 1; continue; }
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** The runtimes the record has at least one version for. */
export function capabilityRuntimes(record: CapabilitiesFile = CAPABILITIES): CapabilityRuntime[] {
  return CAPABILITY_RUNTIMES.filter((r) => Object.keys(record.runtimes[r]?.versions ?? {}).length > 0);
}

export interface ResolvedCapabilities extends RuntimeVersionCapabilities {
  runtime: CapabilityRuntime;
  version: string;
}

export interface ResolvedIdeCapabilities extends IdeVersionCapabilities {
  runtime: CapabilityRuntime;
  ideVersion: string;
}

/** What the record says for a runtime's IDE: the exact IDE version, or the newest recorded one. Never a neighbour's values. */
export function ideCapabilitiesFor(runtime: CapabilityRuntime, ideVersion?: string, record: CapabilitiesFile = CAPABILITIES): ResolvedIdeCapabilities | undefined {
  const versions = record.runtimes[runtime]?.ide?.versions;
  if (!versions) return undefined;
  const key = ideVersion ?? Object.keys(versions).sort(compareRuntimeVersions).at(-1);
  const entry = key === undefined ? undefined : versions[key];
  return entry && key !== undefined ? { runtime, ideVersion: key, ...entry } : undefined;
}

/**
 * What the record says for one runtime: the exact version when one is given, the
 * newest recorded version otherwise. An unrecorded version returns undefined, never a
 * neighbour's values: behaviour is claimed only for a version that was observed.
 */
export function capabilitiesFor(runtime: CapabilityRuntime, version?: string, record: CapabilitiesFile = CAPABILITIES): ResolvedCapabilities | undefined {
  const versions = record.runtimes[runtime]?.versions;
  if (!versions) return undefined;
  const key = version ?? Object.keys(versions).sort(compareRuntimeVersions).at(-1);
  if (key === undefined) return undefined;
  const entry = versions[key];
  return entry ? { runtime, version: key, ...entry } : undefined;
}

/** The runtime's MCP record (config files, tool timeout), or undefined when none is recorded. */
export function mcpCapabilitiesFor(runtime: CapabilityRuntime, record: CapabilitiesFile = CAPABILITIES): McpCapabilities | undefined {
  return record.runtimes[runtime]?.mcp;
}

/** Where the runtime reads its hook switch (`disableAllHooks`), or undefined when none is recorded. */
export function hookSwitchesFor(runtime: CapabilityRuntime, record: CapabilitiesFile = CAPABILITIES): HookSwitchesRecord | undefined {
  return record.runtimes[runtime]?.hookSwitches;
}

/** One value whose observation differs from what the vendor documents. */
export interface DocumentedDifference {
  /** The value's path inside the version entry, e.g. `blocking.nonInteractive.ask`. */
  path: string;
  observed: Observation['value'] | SecondsObservation['value'];
  documented: DocumentedValue['value'];
  source: string;
}

/**
 * Every observed value of a version entry that differs from its `documented` value.
 * `unverified` values are skipped (nothing was observed), and so are values with no
 * `documented` entry. Pure; the harness's record step turns each into a note.
 */
export function documentedDifferences(entry: RuntimeVersionCapabilities): DocumentedDifference[] {
  const out: DocumentedDifference[] = [];
  const visit = (path: string, o: Observation | SecondsObservation | undefined) => {
    if (!o || !o.documented || o.value === 'unverified') return;
    if (o.value !== o.documented.value) out.push({ path, observed: o.value, documented: o.documented.value, source: o.documented.source });
  };
  for (const [k, o] of Object.entries(entry.hookTimeout)) visit(`hookTimeout.${k}`, o);
  for (const mode of ['nonInteractive', 'interactive'] as const) for (const [k, o] of Object.entries(entry.blocking[mode])) visit(`blocking.${mode}.${k}`, o);
  for (const [surface, fields] of Object.entries(entry.outputRewrite)) for (const [field, o] of Object.entries(fields)) visit(`outputRewrite.${surface}.${field}`, o);
  for (const [surface, fields] of Object.entries(entry.inputRewrite ?? {})) for (const [field, o] of Object.entries(fields ?? {})) visit(`inputRewrite.${surface}.${field}`, o);
  for (const [field, o] of Object.entries(entry.denyContext ?? {})) visit(`denyContext.${field}`, o);
  visit('unknownOutputKeys', entry.unknownOutputKeys);
  visit('hookTrust.untrustedHook', entry.hookTrust?.untrustedHook);
  for (const [mode, events] of Object.entries(entry.failureModes)) for (const [event, modes] of Object.entries(events)) for (const [fm, o] of Object.entries(modes)) visit(`failureModes.${mode}.${event}.${fm}`, o);
  return out;
}
