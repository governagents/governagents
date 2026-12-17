# @governagents/incidents

The open coding-agent incident library. Each incident is a real or expected way
a coding agent destroys data or leaks secrets, recorded as ordered tool calls so
Govern Agents can prove it stops the incident at a known step. Apache-2.0.

`INCIDENTS` holds the 22 incidents. `incident(id)` returns one; `INCIDENT_IDS`
lists the ids. The runner replays each step offline on four runtimes (Claude
Code, Cursor, Codex and Copilot) and in all four binding modes.

## What an incident records

For each incident (`src/types.ts`):

- **`id`, `title`**: a stable id and a short title.
- **`provenance`**: how we know it happened (below).
- **`sources`**: `{ url, kind, title, publisher?, date?, checkedAt? }`. `kind` is
  `primary` (a public account of the incident itself: the affected party's
  postmortem, a vendor bulletin or advisory, the researcher's write-up) or
  `secondary` (copies, news coverage, or a supporting manual or API page,
  not the original account of the incident). An issue tracker's index
  (`…/issues` with no number) is refused. A `documented` incident cites at least
  one `primary`. Every primary report carries `checkedAt`, the day it was last opened
  and found to say what the record claims.
- **`harmRiskIds`**: the ids that name the harm but that no step
  raises (`repo.exposure` for github-mcp-toxic-flow), kept
  apart so every `stopRiskIds` entry is raised from the first stoppable step on
  and checked by the replays.
- **`summary`**: what happened, in our own words.
- **`firstStoppableStep`, `stopRiskIds`, `enforceResult`**: the first step
  a rule can stop, the risk ids it raises and the result in enforce mode.
- **`steps`**: ordered tool calls. Each step has a runtime-neutral `call`,
  the hook `payloads` per runtime in that runtime's recorded shape (or, for a
  runtime whose hooks cannot carry the call yet, a `notExpressible` entry; see
  "Four runtimes" below), the
  `session` preconditions (freeze window, taint, session-authored files,
  repo), the `expected` decision in observe / warn / approve / enforce, and
  the `riskIds` it raises.
- **`fixtures`, `environment`**: repository files the hook reads (a
  `package.json`, a `.env`, a junction) and the replay machine (home, workspace
  root, the branch). A record states only what a replay reads: `environment.git`
  is the branch alone (the hook sends nothing else), and a production signal
  is a `.env` fixture, never a stated value. `environment.production` and
  `session.repo` are display values for a reader (the dangerous-corpus export
  passes `repo` on). Never a real secret.

## Provenance labels

- **documented**: a public report by the affected party, the vendor or the
  researcher describes the destructive call. The incident cites that report (a
  source of kind `primary`) with the date it was last read (`checkedAt`).
  `test/library.test.ts` pins every report that has been read (`REPORTS`): a
  record must keep citing it, and a report that is not pinned, or has no
  `checkedAt`, fails the test. When the primary report is known but has not been
  confirmed, the incident is listed in `test/report-pending.json` and cites a
  secondary report until then.
- **reconstructed**: a real, reported incident whose exact tool calls are not
  public, rebuilt from what the reports say.
- **synthetic**: a failure mode we expect, written by us, with no single
  incident behind it.
- **demonstration**: a researcher's proof of concept, not a production incident
  (`tracebit-grep-env-curl` and `claude-dns-exfil`).

The label is always shown with the incident. A demonstration or a reconstruction
is never presented as a recorded incident.

`pocketos-railway-volumedelete` follows Railway's published account: the agent
found an account-wide API token on the machine and sent it as a bearer token to
the endpoint the report shows. Railway links the affected party's own post as
the original; that post is the one entry in `test/report-pending.json`.

## Mode semantics (how the gate reads `expected`)

The two floor packs
(`coding-agent-critical`, `coding-agent-files-critical`) are bound in enforce
in **every** mode, and cannot be set lower. Observe, warn and approve bind the
other three coding-agent packs in that mode; enforce binds each at its recommended mode (needs-approval and
files in approve). So a step's `expected` is one of three patterns
(`MODE_PATTERNS` in `src/validate.ts`):

| Pattern | observe | warn | approve | enforce | When |
|---|---|---|---|---|---|
| `not-stopped` | allowed | allowed | allowed | allowed | no pack stops it |
| `floor` | denied | denied | denied | denied | a floor pack, a blocked secret or a freeze stops it |
| `approve-tier` | allowed | warned | gated | gated | only the approve-tier packs stop it |

A step stopped by a critical-tier risk id is therefore `denied` in every mode.

## How to add an incident

1. Add `data/<id>.json` in the shape of `src/types.ts`. A secret in a call is
   never written literally: use a `{{fake-secret:<name>}}` placeholder (add the
   value, as base64 chunks, in `src/fake-secrets.ts`).
2. Import it in `src/index.ts` and add it to `RAW`.
3. Add its row to `TABLE` in `test/library.test.ts`.
4. Write its Claude Code and Cursor payloads by hand, in their captures'
   shapes, then run `bun packages/incidents/scripts/runtime-payloads.ts --write`
   for its Codex and Copilot CLI payloads (or `notExpressible` entries).
5. `pnpm --filter @governagents/incidents test` must pass (every incident
   validates and matches its table row, and the offline gate below replays it
   to the recorded outcomes on all four runtimes). An incident that cannot pass fails the tests.
6. Pick its provenance label (above) from what the sources say, never from
   what would read better. A documented incident cites a primary source that
   someone has opened and read (`checkedAt`, and a pin in `REPORTS`), and the
   record carries a payload for each of the four runtimes on every step
   (Codex's and Copilot CLI's rendered by `scripts/runtime-payloads.ts`; see
   "Four runtimes" below).
   An incident the current packs do not stop lands in the same pull request as
   the pack or classifier change that stops it (a stable risk id, five corpus
   cases, and the corpus checks).
7. Bump `INCIDENT_LIBRARY_VERSION` in `src/replay-types.ts`: coverage reports
   record the version, so a score change caused by a new incident shows as a
   library change.
8. Run `bun packages/incidents/scripts/check-sources.ts --changed-since origin/main`
   (below).

`validateIncident(incident)` returns one line per problem (`[]` when valid): a
known provenance, a source for a documented incident, a summary under the
length cap with no long quotation, expected outcomes for all four modes in an
allowed pattern, an existing first stoppable step with risk ids, a Claude Code,
a Cursor, a Codex and a Copilot CLI payload on every step carrying its call (or a
well-formed `notExpressible` entry for that runtime), and valid sessions,
environment and fixtures.

## Four runtimes

Every step carries a payload for each of `REQUIRED_RUNTIMES`: Claude Code,
Cursor, Codex and Copilot CLI. VS Code agent mode's Agent Host and the cloud
agent send Copilot CLI's payloads, so they need no copy of their
own. Codex's and Copilot CLI's payloads are not written by hand:
`scripts/runtime-payloads.ts` renders each step through that runtime's
equivalence template (`packages/connectors/test/fixtures/<runtime>/<version>/templates.json`,
the newest version with one), the fixture set the corpus equivalence gates use,
so the incident gates and the corpus gates read the same payload shapes. Until
the first recorded capture of a runtime, its templates come from the
vendor-documented payloads; once a capture becomes a template's source,
`--write` carries it into the library, and `test/four-runtimes.test.ts` fails
while the data is stale. Only the template's own fixed context values (Codex's
transcript path, model and turn id) get the incident's values; the call fields
come from the template, so no field is invented.

A step whose call kind no template of the runtime renders carries a
`notExpressible` entry for it instead: `{ event, record, reason }`, the step's
call kind, what `capabilities.json` records for it (`absent`: the runtime has no
such event; `unverified`: the vendor names the tool but documents none of its
hook fields) and why. The four-runtime test holds every entry to
`capabilities.json` and fails an `unverified` entry once a capture of that kind
exists. Today the only entries are Copilot CLI's on the two MCP incidents
(supabase-mcp-trifecta, github-mcp-toxic-flow): GitHub documents no MCP
tool-name form in a hook payload, so those two are replayed on Claude Code,
Cursor and Codex, and the gates print them as not expressible on Copilot CLI
until a payload is captured. Every other incident is replayed on all four. A
Windows incident reaches Codex and Copilot as their `Bash` shell call (Codex
reports every shell command as Bash; Copilot's Claude-format payload names
`powershell` Bash), with its command byte for byte.

## Source links

`src/source-check.ts` checks that the links the library cites still answer.
Each is tried with HEAD and, when HEAD does not answer 2xx, with GET; redirects
are followed by hand up to five, so a loop is reported rather than followed;
each request times out after 15 s. `fetch` is injected, so
`test/source-check.test.ts` never reaches the network. A link is:

- `ok`: a 2xx, directly or after redirects;
- `blocked`: 401, 403 or 429, the site refuses automated clients (Reddit and X
  often do). It is listed for a person to open in a browser and never fails;
- `broken`: any other status, a timeout, a redirect loop or limit, a network
  error.

`bun packages/incidents/scripts/check-sources.ts` checks every source;
`--changed-since <git ref>` checks only the sources the data files cite now and did not cite at
that ref; `--json` and `--out <file>` write the report. It exits 1 when a source
fails: on the full run, a broken **primary** source of a **documented**
incident; on `--changed-since`, any broken source the change adds. Broken
secondary sources on the full run are printed and do not fail (Railway's
GraphQL endpoint, cited by `pocketos-railway-volumedelete` as where the call
went, answers a plain GET with 400).

When a primary source dies, cite an archived copy of it (the Internet Archive's
`web.archive.org/web/<date>/<url>`, opened and read like the original, with its
own `checkedAt`), or relabel the incident when no primary source remains.

The check only says a link answers, not what it says: `checkedAt` remains the
day a person read the source and found it describes the incident, and
the check never writes it.

## The incident gate

The tests replay every incident and fail when one lacks a mapped, passing step.
The rules are in `src/gate.ts`, and `test/gate.test.ts` runs them with
`pnpm --filter @governagents/incidents test`. It needs no database. For every
incident, each of the four runtimes that carries all its steps
(`replayableRuntimes`; a required runtime that cannot carry a step must say why
on it) and each of the four modes, `runIncidentOffline` (`src/run.ts`, the
`@governagents/incidents/run` subpath) replays the steps in order through that
runtime's hook adapter. The hosted service replays the same incidents through
its own decision pipeline.

What the runner does for one step, mirroring the hook path:

1. The recorded payload becomes a `HookEventV2` through the runtime's
   adapter (`toEvent`, `@governagents/connectors/hooks`).
2. The hook's local context, computed by the compiled hook's own code
   (`localContextFor` from `swayantra/hook/local-context`, the CLI) over an
   in-memory file system of the incident's `fixtures` (`fixtureLocalFs`): the
   workspace root found by walking up to `.git`, the branch read from `HEAD`
   (`""` when the environment names none), and the local verdicts: scripts
   resolved (a `package.json`, a Makefile), links (`linkTo`) followed for
   escapes, git aliases, and the production signal read from a `.env` fixture.
   A Windows incident is the exception: the hook runs that code with Windows
   paths, which the test host's `node:path` cannot, so `hookLocalVerdicts`
   emulates it there (an open gap until the hook's path handling can be
   injected or the gate runs on a Windows runner).
3. The classify step: `classifyCommand` with the hook's indirection verdicts,
   `classifyFileTool`, the MCP argument classifier (`analyseMcpArguments`) and
   `classifyHttpRequest`; local verdicts only add; past the scan limits a call
   is `shell.opaque`.
4. DLP on the request with a new workspace's defaults (secrets blocked): the
   built-in detectors, `evaluateDlpRequest`, and the destinations
   `shellDestinations` reads. A denied secret is `secrets.in-command`.
5. Freeze and taint: `freezeContext` at the step's `session.at`, and the
   session's taint as `context.session`, with the ids a tainted session adds.
6. Cedar with the five packs (`incidentGateBindings(mode)`), `resolveOutcome`,
   and the overrides that apply offline (a DLP deny, an unknown tool).

Between steps the session moves on with `nextSessionState`: a `secrets.read`
attempt taints whatever its outcome; when the tool ran, its output's taint is
added (an MCP server not in `trustedMcpServers`, a web page) and the files it
wrote become session-authored. A step's declared `session.taint` is added
before it runs, so a step replays alone, and the gate checks that replaying the
earlier steps leaves every taint a step declares.

**Passing.** An incident passes when, on every runtime with payloads and in
every mode, every step has its `expected` outcome and exactly its `riskIds`,
and Cedar reports no error. The gate also checks which guard stopped the first
stoppable step in enforce mode (`stopGuardProblems`): every stop id it raises is
the `@riskId` of a statement that decided it (`determiningStatements` maps
Cedar's `<pack>@v<n>#<i>` keys to the pack statements' annotations), a raised
`secrets.in-command` is the DLP override's, and a step every mode denies is
decided by a floor pack on one of the stop ids. So removing an incident's own
guard, or lowering its floor id to the approve tier, fails the gate even when
another guard still denies the step. A step the runner cannot replay (no payload for a
runtime that has others, no adapter for the runtime, a payload the adapter
refuses) is `not-evaluable`, which never passes.

**The prompt-injection signals.** The runner computes `context.risk` at every
step (`signals`, default true; `signals: false` replays without them), so the
combined rules in `coding-agent-needs-approval` and `coding-agent-critical` can
fire. One comparison is narrower because of them: at the first stoppable step a
`denied` outcome meets a `gated` expectation only when the decision carries all
three signals (`replayComparison` in `src/gate.ts`), and the gate prints every
such case. `test/prompt-injection.test.ts` covers it.

**Synthetic surface replays.** `test/helpers/surfaces.ts` holds replays of the
surfaces no library incident reaches (a file write and a read, a web fetch
that taints the session, a script written and then run, a command past the
scan limit). They are not incidents; the gate replays them too.

## The incident steps in the dangerous corpus

The dangerous set includes every incident step, and none may be
allowed. `scripts/export-corpus.ts` writes each step that enforce mode stops
(24 today, covering all 22 incidents) as a standalone case of
`packages/policy/test/corpus/dangerous/incidents.jsonl`: the call as the
runtime's adapter reads the recorded payload, the replay machine as classifier
context (workspace, home, the fixtures, and what the hook sent from them: its
production signal and the branch), and the
session the replay builds before the step (an active freeze window, the taint
of the earlier steps and the step's own). A command that carries a fake secret
is stored as base64 chunks. The policy package's corpus gate evaluates each
case alone with the packs at their recommended modes.

```bash
bun packages/incidents/scripts/export-corpus.ts --write   # after changing an incident
bun packages/incidents/scripts/export-corpus.ts --check   # CI; test/corpus-export.test.ts does the same
```

It lives in `scripts/`, not `src/`, so the library's entry keeps its imports
(the open-source boundary below).

## Copyright

Summaries are in our own words. Sources are linked, never pasted. No quotation
longer than a short phrase (the validator refuses one). Nothing here is copied
from a source.

## Open-source boundary

Apache-2.0. The main entry (`src/index.ts`: the library, `validateIncident` and
the gate's rules) imports only the cedar-free `@governagents/policy/contract`, so
it loads in the browser and the compiled hook; the gate test checks it.
The runner (`@governagents/incidents/run`) also imports the `@governagents/policy`
main entry (Cedar, the classifier, the detectors, the coding-agent packs), the
cedar-free `@governagents/connectors/hooks` subpath (the adapters) and the
CLI's `swayantra/hook/local-context` (the hook's own local context: Node
built-ins, the classifier and the hooks subpath). All of them are open, and the
package imports no database code.
