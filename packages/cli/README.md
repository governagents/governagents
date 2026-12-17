# governagents (CLI and hook binary)

Apache-2.0, listed in `oss/MANIFEST.json` (`pnpm lint:oss` keeps it free of
proprietary and database code).

**The old name still works.** Before the product was renamed Govern Agents, the command was `swayantra`. `swayantra` (and `swayantra-hook`, `swayantrad`, `swayantra-verify`) still runs the same binary as an alias. `init`, `update` and the installers move an existing `~/.swayantra` folder to `~/.governagents` and leave a link at the old path, so paths saved earlier (hook commands, `keyPath`, backups) keep working; if the move fails, the old folder stays in use and a warning says so.

```
/usr/bin/env -i /usr/local/bin/governagents hook claude-code --timeout 600    # the coding-agent hook as a runtime registers it (stdin: the event; config: ~/.governagents/config.json)
governagents policy check policies/            # offline: compile + run *.test.json cases
governagents policy plan  policies/ --json     # what apply would change on the tenant
governagents policy apply policies/            # create / new version / publish / bind, one audited call each
governagents policy add egress-allowlist       # drop a starter pack into policies/
governagents policy add coding-agent-critical  # a coding-agent pack: also writes its recommended mode (enforce) into bindings.json
governagents evidence verify bundle.json       # offline verification (chain, Merkle roots, receipts)
governagents evidence export --out chain.json  # tenant API token with evidence.read; refuses to overwrite a file
governagents decisions tail                    # follow decisions
governagents docs agents                       # write the skill that tells coding agents what a deny and a pending approval mean
governagents exec --lease <nonce> -- <argv>    # written by the hook, not by hand: runs an approved critical or production command if its context is unchanged
governagents exec --source pg -- psql -c 'select 1' # lease-bound provider credentials in this child only; never the parent environment or disk
governagents doctor [--json]                   # check this machine's install (config, binary, keys, hooks, project settings, runtimes, reachability, clock); docs/dev/doctor.md
governagents scan [--json] [--dir <repo>]      # no account, sends nothing: the coding agents here, their MCP servers and hooks, plaintext credential files (fingerprints only); docs/dev/scan.md
governagents uninstall [--repo]                # take the Govern Agents entries out of each runtime's config, restoring unedited files byte for byte (backups kept); docs/dev/doctor.md
governagents update [--check]                  # install the channel's newer release, checked against its signed manifest (refuses lower versions, expired manifests, managed installs)
governagents replay --all --offline            # replay the incident library against the default packs, in process (no account)
governagents replay --all --policies policies/ --baseline base/policies/ --format github   # the Action's incident gate
governagents replay --all --fail-on-gap        # against the tenant (an API token with policies.read)
governagents copy terraform --approval <id> [--dir infra]                    # try a held change first: terraform plan here, send only addresses and actions
governagents copy postgres --approval <id> -- npx prisma migrate deploy      # run the migration on a disposable database copy and report the result
governagents copy kubernetes --approval <id> --source prod -f k8s/ -n shop   # server-side dry run of the manifests by the Govern Agents proxy (Secrets left out)
```

The current first-run and reporting path is documented in the
coding-agent guide.
`governagents doctor` distinguishes installation health and observation from a
verified enforcement boundary; only `--upload-protection` sends the minimized,
signed snapshot. Refusals across the hook, MCP, egress, CLI and console share a
fixed remediation contract with only eligible next steps. See
[`doctor`](../../docs/dev/doctor.md) and
remediation.

`evidence export` uses `SWAYANTRA_URL`, `SWAYANTRA_TENANT` and
`SWAYANTRA_API_TOKEN`. The exact `evidence.read` scope opens only
`GET /evidence/chain-bundle`; it does not grant audit listing or other exports.
Optional `--from-seq N`, `--to-seq N` and `--max-entries N` select the contiguous
range (the API defaults to 10,000 entries and caps it at 50,000). The new output
file is owner-readable/writable on Unix, includes the export manifest, and must
still be checked with `evidence verify`. No credentials are written to the file.

`governagents docs agents [--runtime claude-code,cursor,codex,copilot] [--scope project|user] [--dir <repo>] [--dry-run] [--force]` writes `governagents-approvals/SKILL.md` to the fewest skills
directories that reach the runtimes asked for: all four in a project is
`.claude/skills/` (Claude Code, Cursor, Copilot) plus `.agents/skills/`
(Codex, Cursor, Copilot); `--runtime cursor` alone is `.cursor/skills/`,
`--runtime copilot` alone `.github/skills/`. The skill explains a deny, the
pending-approval line (`governagents: pending_approval id=… status_url=…
channels=… expires=…`), the MCP `request_created` result and a change-set
approval, and says to wait and re-run the exact command. A second run changes
nothing; a file it did not write is left alone without `--force`.

Tenant commands read `SWAYANTRA_URL`, `SWAYANTRA_TENANT` and
`SWAYANTRA_API_TOKEN` (an API token with `policies.read` / `policies.write`,
minted under Keys in the console). The GitHub Action in
`actions/policy-check` wraps `check` and `plan` for pull requests.

The two floor packs (`coding-agent-critical`, `coding-agent-files-critical`)
are locked at enforce on the server. `policy plan` and
`policy apply` list a change the lock would refuse (a floor pack below
enforce, created or bound below enforce, or archived by `--prune`) as
refused before any call: `plan` exits 1, and `apply` sends nothing and exits
1. A text change to a floor pack is sent, and `apply` prints the server's 422
and stops (`docs/dev/policies.md`, "The floor lock").

Directory layout: `<slug>.cedar`, optional `<slug>.test.json`
(`[{ name, resource: { server, name, actionClass }, context?, expected: "allow" | "deny" }]`),
optional `bindings.json` (`{ "<slug>": { "mode": "enforce", "name": "…" } }`).
The whole directory compiles into one bundle for `check`, exactly as the
tenant evaluates it.

## `governagents hook <runtime> --timeout <s>`

The command a coding-agent runtime runs for each hook event. The runtime
writes the event's JSON to stdin; the hook answers on stdout and with its
exit code.

- `<runtime>` is `claude-code`, `cursor`, `codex`, `copilot-cli`
 , `copilot-vscode` or `copilot-cloud-agent`. It names
  the dialect of the answer and the route, except that a VS Code Local
  harness payload through the Copilot user file (`copilot-cli`) or the
  repository file (`copilot-cloud-agent`) is answered and sent as
  `copilot-vscode`, told apart by the payload alone.
- `--timeout <s>` (or `--timeout=<s>`) is the timeout the runtime was
  configured with, 1 to 86400 seconds. The hook keeps its own deadline inside
  it, counted from process start: the timeout less a fifth of it, at most 1 s
  (a 30 s timeout answers by 29 s).
- A missing or unknown runtime, a missing or invalid `--timeout`, any other
  option or argument, a payload that has not arrived by the deadline, and any
  error inside the hook all print the deny recipe: the reason on
  stderr, the runtime's exact deny JSON on stdout with no extra keys and a
  non-empty reason, exit 2. An unknown runtime gets Claude Code's form; exit 2
  blocks on every runtime.

**Since then, the hook is real.** For each event it reads the
payload with the runtime's HookAdapter v2 (`@governagents/connectors/hooks`,
the same adapter the server uses), loads its configuration, and asks the
control plane:

- **Configuration** (`src/hook/config.ts`): `/etc/governagents/config.json`
  when it exists (managed install; it wins, and must be a regular root-owned
  file not writable by group or others, in a directory with the same rules),
  else `~/.governagents/config.json` of the OS account (owned by it, `chmod
  600`). `~` is the account's home from the account database (`/usr/bin/id
  -P` on macOS, `/etc/passwd` or `getent` on Linux), never `$HOME`. No
  environment variable is read: every `SWAYANTRA_*` variable the old
  `governagents-hook` used changes nothing, and `SWAYANTRA_HOOK_FAIL=open` is
  gone. Schema: `version` (1), `url` (an https origin; plain http on a
  loopback host only in a test build), `tenant`, `agentId`, `keyPath`
  (absolute or `~/`), `pinnedHost` (the url's host must equal it),
  `bundlePublicKeys` (the offline bundle's signing keys, each
  `"<kid>:<base64url raw Ed25519 key>"`), optional `caFile`, optional `proxy`
  (an `http://host:port` CONNECT proxy without credentials: the only proxy the
  hook uses), optional `offline` (`{ "mode"?: "fail-closed", "stale"?:
  "deny-all" }`, restrictions that hold whatever the bundle file says). A
  managed file has `agents: { "<os user>": { agentId, keyPath } }` instead.
  Optional `runtimeAgents` (in the managed file, inside the
  OS account's entry): `{ "<runtime>": { agentId, keyPath } }`, another agent
  for one runtime's calls. A VS Code Local harness call through the Copilot
  user file (`hook copilot-cli`, told apart by its `tool_use_id`) is sent to
  `/hooks/copilot-vscode` and signed with `runtimeAgents["copilot-vscode"]`
  when the file names one, otherwise with `runtimeAgents["copilot-cli"]`, and
  only without either with the file's agent; a runtime agent
  keeps its own offline bundle (`bundle.<runtime>`), local profile and offline
  log. `governagents init` writes it. A user install's file is
  writable by the account the agent runs as (T5): an agent can redirect the
  hook there, which only phase-2 2.2's risk ids and `governagents doctor` report.
- **Transport** (`src/hook/transport.ts`): signed with the agent's Ed25519
  key (`@governagents/agent-identity`), header `x-swayantra-hook-protocol: 2`,
  the payload cut to the runtime's field allowlist (`src/hook/wire-payload.ts`: only the fields its adapter reads, file
  contents as summaries, the cwd relative to the repository, home as `~`;
  `docs/dev/connectors.md`) plus `swayantra_invocation_id` (one per
  invocation, reused on its one transport retry) inside the signed body. It
  sends with `node:https` (`src/hook/http-client.ts`), not `fetch`, so no
  proxy variable in the environment applies; the config's `proxy` is a
  CONNECT tunnel the hook opens itself. It never follows a redirect and
  verifies TLS against the built-in roots (plus `caFile`), so
  `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE`
  cannot weaken it. Failures are `transport` (DNS, TCP, TLS, timeout; the
  only class the offline path may use) or `http` (any answer but a 2xx
  decision, a 503 included: never offline, always a deny).
- **Offline** (`src/hook/offline.ts`; `docs/dev/offline-mode.md`):
  every POST sends `x-swayantra-bundle-seq` (the signed `syb1` bundle's
  sequence, 0 for none or a renewal); a reply's `bundle` is verified against
  `bundlePublicKeys`, this tenant, agent and agent key, and a sequence no
  lower than the one held, then stored at `~/.governagents/bundle` (with
  `bundle.seq`, which also records that bundle's `mode` and `stale`, mode
  0600). A `transport` failure of the first POST is decided from it, with the
  recorded choice and the config's `offline` applied in every bundle state; a
  post event (the tool already ran) is recorded, not decided. A bundle the
  hook refuses (a stale `bundlePublicKeys` entry) is noted in
  `bundle.refused`, said on stderr, and its sequence is sent for an hour
  instead of 0, so the server stops re-issuing it. The binary labels the
  call itself (`src/hook/offline-classifier.ts`): the embedded
  classifier, tier map and secret detectors; a valid bundle allows
  informational calls (reads, prompts, subagent tasks; never a shell command)
  and the tenant's offline-safe operations (exact shapes of build, test,
  lockfile install and local commit) without risk, a stale or missing one
  reads only (`docs/dev/offline-mode.md`).
- **Offline log** (`src/hook/offline-log.ts`): every offline decision
  is appended, before it is printed, to `~/.governagents/logs/hook.ndjson`
  (mode 0600, directory 0700): DLP-redacted, hash-chained in the evidence-log
  format of `@governagents/anchoring`, one writer at a time under a lock file.
  The next successful call uploads what is pending to
  `POST /t/{tenant}/agent/offline-log` with a self-attested anchor signed by
  the agent key (batches of 200, 60 s back-off after a failure, at most 2 s
  after the answer is written). An offline allow that cannot be recorded is
  a deny. A broken log is moved aside (`hook.ndjson.broken-<ms>`) and a new
  one starts with a `log.reset` entry.
- **Answer**: allow prints nothing for Claude Code (its own permission flow
  decides) unless the tenant's auto-approve applied (the
  `x-swayantra-auto-approve: applied` header and the decision's
  `autoApprove` must agree) and the hook is pinned; Cursor gets its allow.
  Deny is the recipe. Ask is the runtime's own prompt (a snapshotted tenant,
  or `local-ask`).
- **Pinned**: Claude Code's allow, from auto-approve
  or after a person's approval, is printed only when the config is the
  managed root-owned `/etc/governagents/config.json`, or the binary was built
  with `--pin-origin <origin> --pin-tenant <slug>` equal to the configured
  ones (`allowTrusted` in `src/hook/main.ts`). A user install's config is
  writable by the agent's account, so it is not a pin: an unpinned hook
  prints nothing for that allow and writes `auto-approve=ignored-unpinned`
  on stderr.
- **Wait** (`src/hook/wait.ts`, `src/hook/notify.ts`): on `wait`, a status
  line on stderr and a desktop notification (`osascript` on macOS,
  `notify-send` on Linux; Windows shows a toast), then a long poll of
  `GET /t/{tenant}/agent/approvals/{id}?wait=25` until `min(tenant wait,
  --timeout − 10 s)`. Approved: the same payload again with
  `swayantra_approval_id` inside the signed body; an allow for that approval
  prints the runtime's allow (a person approved this exact call; not
  auto-approve; Claude Code's needs a pinned hook). Rejected or expired: a
  deny with the reason. The deadline: a deny saying to re-run the exact same
  command once approved.
- **Lost-reply recovery** (`src/hook/attempts.ts`): the
  approved re-POST carries `swayantra_attempt_id`, stored in
  `~/.governagents/attempts.json` (0600) before it is sent. If no reply comes
  back, the attempt is kept and the deny says to re-run the exact same command
  within 2 minutes; the re-run names the approval and the attempt, and the
  control plane replays the recorded allow without a second approval. The
  attempt is marked used before an allow is printed for it, so a later run of
  the command asks again; the call's post event names it, which ends the
  recovery window (docs/dev/approvals-delivery.md).
- **SessionStart** is answered locally with `additionalContext` that
  explains waits to the model.
- **Local secret scan** (`src/hook/local-scan.ts`): before
  anything is sent, the whole payload is scanned with the compiled detector
  catalog and the tenant's detectors, and every secret becomes
  `⟦secret:<detector>:<fingerprint>⟧` under the tenant key from
  `GET /t/{tenant}/agent/local-profile`, cached at
  `~/.governagents/keys/local-profile.json` (0600, directory 0700;
  `src/hook/local-profile.ts`). `bun scripts/bench-local-scan.ts` times it on
  a 1 MB input in the compiled binary (docs/dev/secrets.md); CI runs it,
  blocking, in the Apple-Arm `local-scan-quality-gate` job (`--out` keeps its report).
- **Fail closed** inside its own code: no configuration, a bad or writable
  managed file, an unpinned host, a missing or unreadable key, a signing
  error, a failed local scan, a detector catalog older than the signed
  bundle requires, a missing fingerprint key, any network error and any
  non-2xx answer print the deny recipe; nothing on those paths prints an
  allow.

Tests: `test/hook-spawn.test.ts` runs every failure path on the compiled
binary (a test build, `buildTarget(…, { testOverrides })`, whose two
configuration files are in a temporary directory; release builds cannot
take overrides), `test/hook-wait.test.ts` the wait against a stub control
plane (and the pin rule), `test/hook-config.test.ts` the configuration rules,
`test/hook-http-client.test.ts` the `node:https` client and the CONNECT
tunnel, `test/hook-local-scan.test.ts` the local secret scan on the compiled
binary against a capture server, `test/hook-attempts.test.ts` the attempt
store and lost-reply recovery.

The hook's import graph may not reach cedar-wasm, the `@governagents/policy` or
`@governagents/connectors` main entries, a proprietary package or a third-party
package: only `@governagents/policy/contract` (and,
`/commands` and `/classify`) and `@governagents/connectors/hooks`.
`node scripts/lint-hook-imports.mjs` checks it (`pnpm lint` runs it), and
`--bundle` also bundles the hook entry alone and greps it for cedar-wasm (CI).
`bin/governagents.ts` statically imports only `src/hook/main.ts`; every other
group loads `src/index.ts` with `import()` inside its own branch, so `hook`
starts without Cedar.

## Local mode: `governagents init --local`

The hook with no account. `init --local` writes `{ "version": 1, "mode": "local" }` to `~/.governagents/config.json` and the
usual hook entries, with no login, key, daemon, credential helper or network call. The hook then decides in
`src/hook/local-mode.ts` with the offline classifier: critical risks are denied; approve-tier risks and a secret in a
shell command use the runtime's own question where the adapter prints one (Claude Code, Cursor's shell and MCP events),
else the call goes on with a note, or is denied with `"whenItCannotAsk": "deny"`. `shell.opaque` alone is logged only.
A failed check or log is a note, never a stop. Only the account's own file can choose this mode; a managed file cannot.
Everything else that reads the configuration gets `LOCAL_MODE_REASON`. Tests: `test/local-mode.test.ts`, `test/init.test.ts`.

## `governagents exec --lease <nonce> -- <argv>`

The hook writes this command, not a person. After someone approves a
critical or production shell command (by the classifier compiled into the
hook), on a runtime whose `capabilities.json` record observes the input
rewrite (Claude Code PreToolUse `updatedInput`, Cursor `preToolUse`
`updated_input`), the hook writes a single-use lease at
`~/.governagents/leases/<nonce>.json` (0600 in a 0700 directory, 10 minutes) and
rewrites the command to

```
/usr/bin/env -u BUN_BE_BUN -u BUN_OPTIONS … /usr/local/bin/governagents exec --lease <nonce> -- /bin/zsh -f -c '<the command>'
```

The wrapper (`src/exec/main.ts`, loaded by the dispatcher with `import()`, so
the hook's import graph is unchanged) takes the lease once, checks the argv
and the working directory, recomputes the execution-context digest
with the environment the hook used, compares it with the one the server
checked, and, when the hook saw no environment (the documented `env -i`
registration), recomputes it with the shell's environment and refuses a
target-selecting variable the approval could not see. Then it replaces itself
with the command (`process.execve`) with exactly the environment it hashed.
Any mismatch, or a missing, expired, reused or foreign lease, prints
`governagents exec: refused: <reason>` and exits 126; the command does not run.
When the rewrite applies but cannot be set up (a source checkout cannot name
its own binary, a leases directory that is not private, an unreadable
fingerprint key), the hook denies the call instead of running it unwrapped.
Which commands run through it, what it checks and what stays open:
`docs/dev/approvals-delivery.md`, "The exec wrapper". This is not the broker
helper `governagents exec --source`, which now uses the same command entry
with a separate daemon-backed mode. It injects Postgres `DATABASE_URL`/`PG*`,
GitHub `GH_TOKEN`, Railway project `RAILWAY_TOKEN`, or AWS session variables
only into the exec'd child. Shells, interpreters, named escape hatches and
interactive returned-credential psql are refused; see
`broker-leases.md`.

## `governagents mcp --runtime <runtime> [--tool-timeout <s>]`

The stdio MCP bridge a coding agent registers as an MCP server
(`src/commands/mcp.ts`, `src/mcp-bridge.ts`). The installer writes the entry
(`connector(<runtime>).mcpBridgeInstall`; the Claude Code and Cursor writers
in `src/writers/` today):

```
/usr/bin/env -i /usr/local/bin/governagents mcp --runtime claude-code --tool-timeout 600
```

It reads newline-delimited JSON-RPC on stdin and POSTs each message or batch,
as received, to `<url>/t/<tenant>/mcp`, signed with the agent key of the
hook's configuration (`src/hook/config.ts`: no environment variable, the
pinned host only) and a fresh nonce, through the hook's transport (its proxy
and TLS rules). Answers go to stdout, one per line; status lines to stderr.
On a gated `tools/call` (`structuredContent.status: "request_created"`) it
long-polls the signed status route like the hook (`src/hook/wait.ts`), and
once approved re-sends the identical request with `x-swayantra-approval`; it
gives up at the shorter of the tenant's wait and `--tool-timeout` less 10 s
and passes `request_created` through. Until a later change it answers `server/discover`
and 2026-07-28 requests itself with the non-modern `-32000` error.
`--runtime` is one of `claude-code`, `cursor`, `codex`, `copilot-cli`,
`copilot-vscode`; without `--tool-timeout` it uses the runtime's recorded MCP
tool timeout (`packages/connectors/src/capabilities.json`, `mcp`), at most
600 s. `scripts/lint-hook-imports.mjs` walks it with the hook's import rules.
Details: `docs/integrations/mcp-tools-call.md`.

## `governagents replay <incident>… | --all`

Replays coding-agent incidents from the library (`packages/incidents`) and
says, per incident and runtime, whether the policies stop it at the step the
library maps (`stopped`), later (`stopped-late`) or not at all
(`not-stopped`), what stopped it (the pack and statement, or a pipeline step
such as DLP), the gaps (a missing pack, with its fix) and the findings (a pack
bound in observe or warn, a pack whose text lost the statement, a missing
risk id), and the coverage score.

- **Tenant mode** (the default) calls `POST /t/<slug>/api/v1/incident-replays`
  with `SWAYANTRA_URL`, `SWAYANTRA_TENANT` and `SWAYANTRA_API_TOKEN` (an API
  token with `policies.read`; a CLI login token gets 403). The server replays
  through the pipeline's `decide()` only and records the batch. A 402 prints
  the upgrade URL. A gap prints the console link
  (`<SWAYANTRA_URL>/t/<slug>/admin/incident-replays`) and the
  `POST /incident-replays/fixes` call. `--agent <id>` and `--workspace <id>`
  pick the scope.
- **`--offline`** replays the default packs (the five coding-agent packs at
  their recommended modes) in process: the engine the public page runs. A
  gap names the pack only.
- **`--policies <dir>`** replays a policies-as-code directory, compiled as
  `policy check` compiles it. A gap prints `governagents policy add <pack> <dir>`.
  With **`--baseline <dir>`** it also replays the baseline directory and exits
  1 when an incident the baseline stops is stopped later, or not at all
  (`actions/policy-check` runs this on pull requests).

The offline modes read no tenant state (kill switch, rate limit, budget,
anomaly, canary) and fingerprint secrets with the published replay key, and
say so. `--runtime <r>` (repeatable; default every runtime the incident
records), `--fail-on-gap` (exit 1 when any run has a gap or is not stopped
at its mapped step), `--json`, `--format text|github` (`::error::` and
`::warning::` annotations). Exit 0 clean, 1 a gap or a regression (only with
`--fail-on-gap` or `--baseline`), 2 an error. The command loads with
`import()` from the dispatcher, so Cedar and the library stay out of
`governagents hook`. Details: `docs/dev/incident-replays.md`.

## `governagents copy terraform|postgres|kubernetes`

"Try a risky change on a copy first". When the hook holds a change for
approval it names the approval id; the developer or the agent then runs one of
these so the approver sees, on the change-review card, what the change did on a
disposable copy before approving the real one. Each call is signed as this
machine's agent (the identity and transport the broker routes use) to
`/t/<slug>/copies`; `--runtime <runtime>` signs as that runtime's own agent when
the machine has one per runtime (the approval belongs to the agent whose call
was held).

- **`copy terraform --approval <id> [--dir <path>] [--var-file <file>]… [--terraform <program>] [-- <plan args>]`**
  runs `terraform plan -input=false -lock=false -out=<temp file>` in the
  directory with the user's own terraform and credentials, then
  `terraform show -json` of that file, and sends only `summarizeTerraformPlan`'s
  summary (resource addresses, types and actions; `terraform show -json`
  contains sensitive values, so the plan never leaves the machine). The
  temporary directory is deleted in every case. A failed plan is still
  reported, as `errored` with zero counts. It prints the counts and the
  addresses that will be destroyed (deletes and replacements).
- **`copy postgres --approval <id> [--target <copy target>] [--host <db host>] -- <migration command>…`**
  asks the control plane for a disposable database or branch. `unavailable`
  prints the reason and exits 1: it is never a pass. Otherwise the command runs
  from its argv (no shell) with `DATABASE_URL`, `PGHOST`, `PGPORT`, `PGUSER`,
  `PGPASSWORD`, `PGDATABASE` (and `PGSSLMODE` from the URL) set to the copy;
  every other `PG*` variable is dropped and any other variable holding a
  Postgres URL is pointed at the copy too (named on the terminal). It stops at
  the copy's deadline and reports the exit code (-1 and `timedOut` on the
  deadline), the duration and the last 4,000 characters of its output,
  redacted (`redactReportText`), after which the server removes the copy. The
  connection URL is returned once and is never printed, logged or written to
  disk; it is scrubbed from the output tail too. The command's output is not
  streamed; a failure prints its last lines, redacted. On Windows the command
  must be a program (`.exe`); run a `.cmd` script through `cmd /c`.
- **`copy kubernetes --approval <id> --source <name> -f <file|dir|->… [-n <namespace>]`**
  reads YAML (multi-document, YAML 1.1 as kubectl reads it, so `0644` is
  octal) or JSON, flattens `kind: List` (and other `*List` kinds), leaves out
  every Secret with a notice naming it, checks the rest with
  `parseKubernetesManifests` and sends them. The Govern Agents credential proxy
  runs a server-side apply dry run (and a cloned-namespace run when the tenant
  turned it on); the command polls `GET /copies/<id>` every 2 s until the copy
  is final or its deadline passes, then prints each item's status, effect and
  changed field paths.

Results the machine ran are labelled "reported by the developer's machine" on
the card; the Kubernetes dry run is run by Govern Agents. Exit 0 only when the copy
passed; 1 when it failed, was unavailable or did not finish by its deadline; 2
on an error (arguments, configuration, a refusal such as 404 for an approval
that is not this agent's or 409 for one that is no longer pending).
`governagents copy --help` prints the details. Tests: `test/copy.test.ts` (fake
runner and fetch; no terraform, migration or cluster is started).

## The Claude Code plugin (`claude-code-plugin/`)

`claude-code-plugin/` is the Govern Agents Claude Code plugin and its self-hosted marketplace: the writer's hook entries (`"$HOME/.governagents/bin/governagents" hook claude-code`, the writer's timeouts,
`onFailure: "block"`) and the 1.11 skill, generated from `src/claude-code-plugin/files.ts` by
`bun scripts/build-claude-code-plugin.ts` (`--check` in `test/claude-code-plugin.test.ts`). It never
bundles the binary. `init` finds an installed plugin (`src/claude-code-plugin/detect.ts`) and then
writes no hook entries of its own; `doctor` checks it and reports it beside settings entries as
double registration. Its README is what users read; the public repository is the marketplace
(`oss/public/.claude-plugin/marketplace.json`, written by the same script), so it opens with the Community launch.

## The compiled binary

```
pnpm --filter governagents run build:bin        # five targets → dist/governagents-<target>, plus dist/SHA256SUMS
pnpm --filter governagents run build:bin:host   # this machine's target only
bun scripts/build-bin.ts --host --pin-origin https://app.example.com --pin-tenant acme   # a pinned build
bun scripts/build-bin.ts --host --test-overrides-home <dir>                              # a -test build reading <dir>/.governagents/config.json
node scripts/bench-hook-startup.mjs          # start-up benchmark (p50, p95); --binary <-test build> --home <dir> --expect allow for the allowed path, as CI runs it
```

Targets: `bun-darwin-arm64`, `bun-darwin-x64`, `bun-linux-x64`,
`bun-linux-arm64`, `bun-windows-x64` (`.exe`). Any host builds all five: Bun
downloads each target's runtime for a cross-compile. The pinned Bun is 1.4.x
(the build refuses another). CI's `hook-binary` job compiles all five,
uploads them with `SHA256SUMS`, and records the benchmark on linux-x64 on the
allowed path (a `-test` build reading a temporary home that answers allow).

Every build bakes its target, and `--release-version <semver>` the version,
for `governagents --version` (`governagents 0.2.0 (darwin-arm64)`; from source
`governagents 0.1.0 (source, darwin-arm64)`). The binary run under the name
`governagents-hook` is `governagents hook` (`governagents-hook claude-code --timeout
5`); it reads no environment variable, so a bare `governagents-hook` from an
old configuration denies. The release build (`scripts/release/build.mjs`:
the `governagents-hook` hard link on macOS and Linux, signing, notarization and
the smoke gate, `.github/workflows/release-cli.yml`) is
`docs/dev/release.md`. The supply chain and the install
channels are there too: the signed `srm1` release manifest
(`src/release/manifest.ts`: `verifyManifest`, `checkUpdate` for `update`,
`checkInstalled` for `doctor`), the release public keys compiled in by key id
(`src/release/keys.ts`, empty until the maintainers make the key, so this build
trusts no release), `selfHash` (`src/release/self-hash.ts`), `governagents
release verify --manifest <f> --signature <f> [--binary <p>]` (which
`install.sh` runs on the downloaded binary before it installs it), and the npm
wrapper's launcher (`src/release/npm-launcher.ts`).

Commands live in the dispatcher's table (`COMMANDS` in `bin/governagents.ts`):
each loads its module (`src/commands/<name>.ts`) with `import()`, so nothing
but the hook is evaluated when the hook runs. A command not in this build yet
(`init`, `install`, …) says which step lands it and exits 1.

`scripts/build-bin.ts` is `bun build --compile --bytecode --format esm`
through `Bun.build` (`BUNDLE_OPTIONS`). Every hook event starts a new process,
so the bundle is compiled to JavaScriptCore bytecode at build time instead of
being parsed at every start (about 9 MB more per binary); ESM, not Bun's
CommonJS bytecode default, keeps `import.meta.path` a run-time value (the exec rewrite needs it, and the baked-path check below would fail).
`Bun.build` rather than the CLI flags, for two reasons:

- **Nothing is loaded from the working directory.** A compiled Bun executable
  reads `.env` and `bunfig.toml` from its working directory by default, and a
  `bunfig.toml` `preload` runs code before the hook's. The hook runs in the
  repository the agent works in, so all four autoloads (`.env`,
  `bunfig.toml`, `tsconfig.json`, `package.json`) are switched off.
- **Cedar's wasm is inside the binary.** `@cedar-policy/cedar-wasm/nodejs`
  reads its `.wasm` from `__dirname`, which `bun build --compile` bakes as the
  build machine's path; a bundler plugin points it at the embedded copy, and
  the build fails if any string in the binary still holds the repository's
  absolute path. `policy check` therefore works on any machine. The `hook`
  group never loads it.

### Known limits

- **Failures before the hook's code runs** are outside it: a
  missing binary, one killed by the OS, one too slow to start, or the
  runtime's own timeout. What the tool call then does depends on the runtime
  and install mode (Claude Code v2.1.295+ with `onFailure: "block"` and
  Cursor with `failClosed` block; see §3 and `docs/connectors/guarantees.md`).
- **`BUN_BE_BUN`, `BUN_OPTIONS` and `BUN_INSPECT`** are read by the Bun
  runtime inside the executable before any of the hook's code runs, and Bun
  has no switch to ignore them in a compiled binary. `BUN_BE_BUN=1` makes the
  binary behave as the `bun` CLI (so `governagents hook …` would run a file
  called `hook` from the working directory), `BUN_OPTIONS=--preload <file>`
  runs a file first, and `BUN_INSPECT=<host:port>` opens a debugger port
  (probed on Bun 1.4.2). A runtime setting that can set the hook's
  environment (a project's `.claude/settings.json` `env`, a Cursor
  `sessionStart` hook's `env`) could therefore redirect it, so the hook is
  registered as `/usr/bin/env -i /usr/local/bin/governagents hook <runtime>
  --timeout <s>` (`hookCommand` in `src/hook/main.ts`; the documented command
  in `docs/connectors/claude-code.md` and `cursor.md`, and the form
  `phase-5-install.md` the writers emit): an empty environment, and an
  absolute path a planted `PATH` cannot swap. `test/build-bin.test.ts` runs
  that exact command through `sh -c` with all three and a planted `./hook`,
  and checks every registration in the docs has the form. Out of its reach:
  `LD_PRELOAD` in the runtime's own environment on Linux, which reaches the
  shell that runs the command (T5).
- **Proxies.** No proxy variable in the environment applies (`HTTPS_PROXY`,
  `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`): Bun's `fetch` would honour them,
  even after they are removed from `process.env`, so a repository's `env`
  block could send every call into a dead proxy (offline mode) or, over
  plain http, to one that answers any decision. The hook sends with
  `node:https`, and a release build refuses plain http. The config's
  `proxy` is the one proxy: a CONNECT tunnel carrying TLS the hook verifies,
  which can only pass the call or block it (a deny). (Bun documents
  `BUN_BE_BUN` and `BUN_OPTIONS` for standalone executables,
  bun.com/docs/bundler/executables, read 15 Oct 2026: `BUN_BE_BUN` since
  v1.2.16; it documents no way to turn either off.)
