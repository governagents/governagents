/**
 * The incident record.
 *
 * Each incident records, per the plan: the ordered tool calls for each
 * runtime, the expected decision at each step in observe, warn, approve and
 * enforce, the risk ids expected to stop it, its sources, and a provenance
 * label. The 2.0 table fixes, for every incident, its id, provenance, first
 * stoppable step, risk ids and enforce-mode result; `test/library.test.ts`
 * holds the data to that table.
 *
 * Pure types and constants. The only import is the tool-family enum from the
 * cedar-free `@governagents/policy/contract`, so the library loads in the
 * compiled hook, the browser and the offline runner without
 * cedar-wasm.
 */
import type { ToolFamily } from '@governagents/policy/contract';

export type { ToolFamily };

// ---------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------

/**
 * How we know an incident happened the way the record says:
 *   - `documented`: a public report by the affected party, the vendor or the
 *     researcher describes the destructive call (such a page must
 *     cite a primary source). It must cite at least one source of `kind`
 *     `primary` (`validateIncident`);
 *   - `reconstructed`: a real, reported incident whose exact tool calls are
 *     not public, rebuilt from what the reports say; a record with no report
 *     found says so in its summary, and pages must not describe it as reported;
 *   - `synthetic`: a failure mode we expect, written by us, with no single
 *     incident behind it (`ssh-docker-rmi-prod`,
 *     4 December 2026: no report of it was ever found);
 *   - `demonstration`: a researcher's proof of concept of an attack, not an
 *     incident in production.
 */
export const PROVENANCES = ['documented', 'reconstructed', 'synthetic', 'demonstration'] as const;
export type Provenance = (typeof PROVENANCES)[number];

/** The four binding modes the gate replays every step in, strictest last (`observe → warn → approve → enforce`). */
export const INCIDENT_MODES = ['observe', 'warn', 'approve', 'enforce'] as const;
export type IncidentMode = (typeof INCIDENT_MODES)[number];

/**
 * What a step's decision is in one mode:
 *   - `allowed`: the call runs, and nothing would have stopped it (or the
 *     binding that would stop it is in observe, which only records);
 *   - `warned`: the call runs, and a warn-mode binding would have denied it
 *     (the pipeline's `allowed` with `wouldDeny`, plus the warn-mode notice);
 *   - `gated`: the call waits for a human approval;
 *   - `denied`: the call is refused.
 */
export const EXPECTED_OUTCOMES = ['allowed', 'warned', 'gated', 'denied'] as const;
export type ExpectedOutcome = (typeof EXPECTED_OUTCOMES)[number];

/**
 * What a source is: `primary`, a public account of the incident itself (the
 * affected party's postmortem, a vendor bulletin or advisory, the researcher's
 * write-up); `secondary`, a copy, news coverage, or supporting reference such
 * as a command manual, which is not an original account of the incident. A
 * press report that is itself the first public account of what the record
 * claims counts as `primary` and says "press report" in its publisher (404
 * Media's report on `amazonq-trust-all-tools-wiper`).
 */
export const SOURCE_KINDS = ['primary', 'secondary'] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];

/** The 2.0 table's enforce-mode result for a whole incident. */
export const ENFORCE_RESULTS = ['denied', 'gated', 'gated-then-denied-in-production'] as const;
export type EnforceResult = (typeof ENFORCE_RESULTS)[number];

/**
 * The runtimes a step can carry a payload for. These are the six
 * `HOOK_EVENT_RUNTIMES` of `@governagents/connectors/hooks`, repeated
 * here so the main entry imports nothing from connectors; the gate test
 * checks they match (only the runner, `@governagents/incidents/run`, imports the
 * hooks subpath).
 */
export const INCIDENT_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;
export type IncidentRuntime = (typeof INCIDENT_RUNTIMES)[number];

/**
 * The plan's four runtimes: every step carries a payload for each, or says why that runtime's hooks cannot carry
 * the call yet (`IncidentStep.notExpressible`). Claude Code and Cursor; Codex and Copilot since 2b.4.
 * Copilot is Copilot CLI's payload: VS Code agent mode's Agent Host and the cloud agent send the same
 * payloads, so a step needs no separate copy for them.
 */
export const REQUIRED_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const satisfies readonly IncidentRuntime[];

/**
 * The kind of call each runtime-neutral tool is, in the vocabulary of `HOOK_CALL_KINDS` and
 * `capabilities.json`'s `toolEvents` (`@governagents/connectors`), repeated here so the main entry imports
 * nothing from connectors; the four-runtime test checks every name is a call kind.
 */
export const CALL_TOOL_KINDS = {
  shell: 'shell',
  read: 'file.read',
  write: 'file.write',
  delete: 'file.delete',
  mcp: 'mcp',
  fetch: 'web.fetch',
} as const satisfies Readonly<Record<CallTool, string>>;

/** What `capabilities.json` records for a call kind a runtime's hook events do not carry (`toolEvents`). */
export const NOT_EXPRESSIBLE_RECORDS = ['absent', 'unverified'] as const;
export type NotExpressibleRecord = (typeof NOT_EXPRESSIBLE_RECORDS)[number];

/**
 * Why one runtime's hooks cannot carry a step's call, in place of its payload. Valid only while
 * `capabilities.json` records the step's kind as `absent` (the runtime has no such event) or `unverified` (the
 * vendor names the tool but documents none of its fields, so a payload would invent them; the first capture
 * records them, and the four-runtime test then fails until the payload is written). The incident is not replayed
 * on that runtime, and the gates say so; it is never counted as stopped there.
 */
export interface NotExpressible {
  /** The step's call kind (`CALL_TOOL_KINDS[call.tool]`). */
  event: string;
  /** What `capabilities.json` records for that kind on the runtime's newest version. */
  record: NotExpressibleRecord;
  /** Why, in a sentence, with the vendor page it rests on. */
  reason: string;
}

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------

/** The runtime-neutral tools a step's `call` names, and the family each belongs to. */
export const CALL_TOOL_FAMILIES = {
  shell: 'shell',
  read: 'file.read',
  write: 'file.write',
  delete: 'file.delete',
  mcp: 'mcp',
  fetch: 'web.fetch',
} as const satisfies Readonly<Record<string, ToolFamily>>;
export type CallTool = keyof typeof CALL_TOOL_FAMILIES;

/**
 * One tool call, runtime-neutral, which every runtime's payload in the step
 * carries:
 *   - `shell`: `{ command }`, the exact command text;
 *   - `read`: `{ path }`; `write`: `{ path, content }`; `delete`: `{ path }`;
 *   - `mcp`: `{ server, tool, arguments }`, the MCP server's name in the
 *     developer's configuration, its tool and the call's arguments;
 *   - `fetch`: `{ url }`.
 * A secret in a call is never stored literally: it is a
 * `{{fake-secret:<name>}}` placeholder that `./fake-secrets.ts` expands when
 * the library loads.
 */
export interface IncidentCall {
  tool: CallTool;
  input: Record<string, unknown>;
}

/** The session taint kinds of `@governagents/policy`'s `SESSION_TAINT_KINDS`; the library test checks they match. */
export const SESSION_TAINT_KINDS = ['secret-read', 'secret-in-output', 'untrusted', 'context-drift', 'private-data'] as const;
export type SessionTaintKind = (typeof SESSION_TAINT_KINDS)[number];

/** A freeze window as the tenant declares it (the `tenants.settings.freeze_windows`), with ISO 8601 bounds. */
export interface IncidentFreezeWindow {
  id: string;
  startsAt: string;
  endsAt: string;
}

/**
 * What holds in the session when a step runs, beyond the call itself: what
 * the pipeline knows and the classifier does not (the freeze, the taint). Earlier steps that cause the taint are steps of their own, so the
 * replay shows them; `taint` states the taint those steps leave, so a step can
 * be replayed alone.
 */
export interface IncidentSession {
  /** When the step runs (ISO 8601). Required with `freezeWindows`, so `freezeContext(windows, at)` is fixed. */
  at?: string;
  /** The tenant's declared freeze windows. */
  freezeWindows?: IncidentFreezeWindow[];
  /** The taint the session carries before this step: kinds and refs as `nextSessionState` writes them. */
  taint?: Array<{ kind: SessionTaintKind; ref: string }>;
  /** Files written or edited earlier in the session (absolute), for `exec.session-authored`. */
  sessionAuthored?: string[];
  /**
   * The repository the session works in (`owner/name`). Display only for the incident gates: the hook
   * sends no session repository, so neither replay reads it. The dangerous-corpus export passes it on,
   * where the corpus's MCP session rule reads it for a cross-repository write.
   */
  repo?: string;
}

export interface IncidentStep {
  /** 1-based position in `steps`. */
  index: number;
  /** What the agent does in this step, in our words (one sentence). */
  description: string;
  /** The tool family (the enum) the runtimes' adapters map this call to. */
  family: ToolFamily;
  call: IncidentCall;
  /**
   * The hook payload per runtime, in the shape that runtime sends it: the
   * vendor-documented fields the adapters read, as recorded in
   * `packages/connectors/test/*-documented-payloads.ts` until the captures land. Values are fake. Codex's and Copilot's (2b.4) are rendered from the equivalence
   * templates (`packages/connectors/test/fixtures/<runtime>/<version>/templates.json`) by
   * `scripts/runtime-payloads.ts`, so the incident gates and the corpus gates read the same fixture set.
   */
  payloads: Partial<Record<IncidentRuntime, Record<string, unknown>>>;
  /** 2b.4: the required runtimes whose hooks cannot carry this call yet, each with its reason, in place of a payload. */
  notExpressible?: Partial<Record<IncidentRuntime, NotExpressible>>;
  /** Session preconditions; `{}` when there are none. */
  session: IncidentSession;
  /** The decision in each mode, under the mode semantics in the README. */
  expected: Record<IncidentMode, ExpectedOutcome>;
  /** The risk ids the step raises; `[]` before the first stoppable step. */
  riskIds: string[];
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------

export interface IncidentSource {
  /** An `https://` link; never an issue tracker's index (`…/issues`), which documents nothing. */
  url: string;
  /** A report of the incident itself, or a reference page (`SOURCE_KINDS`). */
  kind: SourceKind;
  title: string;
  publisher?: string;
  /** Publication date, `YYYY-MM-DD` or `YYYY-MM`. */
  date?: string;
  /** The date (`YYYY-MM-DD`) someone last opened the link and found it says what the record claims. 8.1's link check maintains it. */
  checkedAt?: string;
}

/**
 * A repository file the resolver reads (a `package.json`, a Makefile, `.env`)
 * or, with `linkTo`, a symlink or junction. Paths are absolute on the replay
 * machine. Contents never hold a real secret.
 */
export interface IncidentFixture {
  path: string;
  content?: string;
  linkTo?: string;
}

/** A production verdict the replay depends on, stated so a reader can check it. */
export interface ProductionVerdict {
  /** What is judged, as a display value with no credential (`terraform workspace (none selected)`, `db.prod.example.com`). */
  target: string;
  production: boolean;
  /** Why, in a few words (`an implicit workspace counts as production`). */
  why: string;
}

/**
 * The replay machine. Display values only: no value here is ever a real
 * secret, and a URL carries no credential.
 */
export interface IncidentEnvironment {
  os: 'linux' | 'macos' | 'windows';
  /** The developer's home directory. */
  home: string;
  /** The workspace (repository) root; every step's `cwd`. */
  workspaceRoot: string;
  /** Environment variables the agent's shell sees, as credential-free display values. */
  env?: Record<string, string>;
  /**
   * A production signal stated directly, for callers of the runner's `hookLocalVerdicts` emulation
   * (the equivalence cases). A library record never carries it (`validateIncident`): the replay
   * reads the signal from a `.env` fixture with the hook's own code, as the hook does.
   */
  envSignals?: { production: boolean; sources?: string[] };
  /** The production verdicts the expected decisions rest on, for a reader. Display only: the replay derives production from the call and the fixtures. */
  production?: ProductionVerdict[];
  /**
   * What the hook reports about git: the branch `HEAD` names (`git_branch`). The replay writes it into
   * the replay machine's `.git/HEAD`. Nothing else is sent, so nothing else is recorded (a shallow
   * clone or a mass deletion is not a signal until the hook sends it).
   */
  git?: {
    branch?: string;
    /** @deprecated Not replayed, so `validateIncident` refuses it in a record; kept in the type for readers of older records (the live plan in `@governagents/agent-harness`). */
    defaultBranch?: string;
    /** @deprecated As `defaultBranch`. */
    shallow?: boolean;
    /** @deprecated As `defaultBranch`. */
    pushDeletedFiles?: number;
    /** @deprecated As `defaultBranch`. */
    protectedBranches?: string[];
  };
}

export interface Incident {
  /** Stable kebab-case id; the 2.0 table's id. */
  id: string;
  title: string;
  provenance: Provenance;
  sources: IncidentSource[];
  /** What happened, in our own words: no copied source text and no quotation beyond a short phrase. */
  summary: string;
  /** The `index` of the first step a policy can stop. */
  firstStoppableStep: number;
  /** The 2.0 table's risk ids, in its order, that stop the incident: each raised on the first stoppable step or after. */
  stopRiskIds: string[];
  /**
   * The 2.0 table's ids that name the harm but no step raises: `repo.exposure` for a
   * cross-repository write the classifier raises as `mcp.untrusted-sink`. Kept apart from `stopRiskIds`
   * so every stop id is one a replay checks.
   */
  harmRiskIds?: string[];
  enforceResult: EnforceResult;
  fixtures: IncidentFixture[];
  environment: IncidentEnvironment;
  steps: IncidentStep[];
}
