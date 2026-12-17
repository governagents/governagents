# `governagents doctor`

`governagents doctor` checks this
machine's Govern Agents install without changing enforcement. It reports configuration
health and available observation, not proof that the next tool call is blocked.
It reads local files and probes reachability; optional login checks are described
below. The other day-two commands,
`governagents uninstall` and `governagents update`, are at the end of this
page.

**The old name still works.** Before the product was renamed Govern Agents, the command was `swayantra`. `swayantra` (and `swayantra-hook`, `swayantrad`, `swayantra-verify`) still runs the same binary as an alias. `init`, `update` and the installers move an existing `~/.swayantra` folder to `~/.governagents` and leave a link at the old path, so paths saved earlier (hook commands, `keyPath`, backups) keep working; if the move fails, the old folder stays in use and a warning says so. `doctor` reads whichever folder is in use: `~/.governagents` when it exists, else an older `~/.swayantra`.

```
governagents doctor                       # text: one line per result, the fix under each warn and fail
governagents doctor --json                # version-1 results plus additive protectionReports
governagents doctor --protection          # existing text plus a bounded protection summary
governagents doctor --json --upload-protection # explicitly upload only minimized snapshots, signed per runtime agent
governagents doctor --dir ~/src/app       # check that repository's project settings (default: the git root above the working directory)
governagents doctor --url https://cp.example.com   # probe another control plane than the configured one
```

Each result is `ok`, `warn` or `fail`. `fail` means the install does not do
what it promises: every call is denied, or a hook does not run. `warn` is
something to look at that does not break that. The exit code is 1 when any
result is `fail`, else 0. A check that does not apply here (a runtime that is
not installed) prints nothing.

No check in this needs a CLI login. Their only request is
`GET {apiBase}/readyz`, with no credential, shared by `reachability` and
`clock-skew`. `apiBase` is `--url`, else the `url` in the hook's configuration.
The `login` checks (the `hooks-live`, `agents-per-runtime` and `region`,
the `codex-hooks-trusted` where Codex keeps no readable trust record, and
the `vscode-harness` for its tier) read
`GET /t/{slug}/api/v1/cli/me` with this machine's CLI login, once per run
(`packages/cli/src/doctor/login.ts`). The login is the one `governagents init`
stored, in the keychain or the `--allow-file-credentials` file, and it is sent
only to the hook config's pinned host. A login near expiry is refreshed, which
rewrites the stored login; without `--upload-protection`, doctor writes nothing else. Without a usable login
each of the three says `warn` "sign in to check", never `ok`.

The code is `packages/cli/src/commands/doctor.ts` (flags and output),
`packages/cli/src/doctor/` (the context, the runner and the shared file
readers) and one module per check in `packages/cli/src/doctor/checks/`,
registered in `DOCTOR_CHECKS` (`checks/index.ts`). The tests are
`packages/cli/test/doctor.test.ts`.

## Installation protection report (M1)

`--json` retains `doctor: 1`, `ok`, `counts` and `results`, and adds
`protectionReports`. Existing text output is unchanged unless `--protection`
or `--upload-protection` is requested. Upload failures append an explicit
`protection-upload` failure result, set `ok: false` and exit 1. Collection failures
also fail explicitly. A successful upload is not a successful protection test.

The shared [versioned contract](../../packages/connectors/src/protection.ts)
distinguishes configuration states (`present`, `missing`, `invalid`, `unknown`,
`unsupported`), recent observations, snapshot freshness and installation
verification. An `ok` doctor check means checked configuration is present, not
that a tool was blocked. A passing credential restriction check can mean the
opt-in is disabled, so it remains `unknown` in this report. Managed runtime
configuration, credential/network bypass and baseline drift remain explicitly
unknown where the existing checks cannot establish them.

Failure behavior is joined only on the exact runtime version, OS, surface and
install mode in the capability registry. Ambiguous side-by-side versions or
CLI/IDE installations remain unknown; there is no nearest-version fallback.
Reference measurements show their timestamp, evidence and freshness, but never
certify this machine's binary/configuration. VS Code harness-specific results
are not cross-applied. Disconnection and offline-bundle expiry remain untested.
The existing seven-day heartbeat window is reused for snapshot/reference
freshness, not a new business setting.

Fleet verification builds on these snapshots. It keeps each install's version history
and reports a state per install that never reads "no data" as healthy. It also shows drift after an update
against the pinned release matrix, and one-click remediation.

### Optional signed sharing

Only the explicit `--upload-protection` flag sends a snapshot to
`POST /t/{slug}/agent/protection-report`. `--url` changes the anonymous
reachability target, **not** the signed upload destination: upload uses the
runtime-specific enrollment key and pinned configured origin, with explicit
TLS roots, no environment proxy and no redirects. A missing runtime-specific
mapping may resolve to the default agent; a runtime mismatch is rejected by the
server, not accepted as that runtime's evidence.

Each snapshot is at most 8 KiB and contains only schema/collection timestamp,
runtime/version/surface, OS, install mode, Govern Agents version, fixed health states
and an optional SHA-256 digest of those allowlisted configuration facts. The
digest is **not** a full configuration hash, anonymization or proof of no drift.
No paths, hostname, email, arbitrary doctor messages, configuration contents,
environment values or credentials are uploaded. The original local `results`
may contain paths/messages: do not confuse exporting the whole doctor JSON
with the minimized upload.

The server stores only the latest snapshot per enrolled agent, with server
receipt time and signing-key attribution, under tenant RLS. Every accepted
update is audited; unknown fields/schema, wrong runtime, inactive agents,
future collection timestamps, non-newer snapshots, replayed signatures and
oversized streams are rejected. There is no unbounded history or automatic
probe/provider call.

Admin -> Runtimes shows the same derived installation report separately from
the lab Coverage/Surfaces matrices. `GET /runtimes/protection-report` requires
`governance.read` (session permission or API-token scope), supports
`limit` (1-200, default 100) and `offset`, and returns `total`, `truncated` and
`nextOffset`. Its denominator is enrolled coding agents, including missing/stale
snapshots, not all devices in the company. The console pages 50 agents at a time
and exports the displayed page with its denominator/pagination metadata.

Server-configured published/enabled binding modes supplement device facts:
`none`, `observe`, `warn`, `approve`, `enforce` or `mixed`. Local reports show
`unknown` because they do not query policy bindings. Resource/workspace context
still determines applicability. Observe/warn do not block; even an enforce
binding is not evidence that every execution path passed through it. A signed
request/heartbeat is observation, not an enforced tool effect. Installation
verification remains `untested` until exact release/device evidence exists.

## The checks

In the order doctor runs them.

### `git-credential-helpers`

Reads effective Git configuration (including includes) in the selected repository.
Warns if GitHub's helper list is missing Govern Agents or includes another helper
after the reset. Run `governagents init`, then remove later local or included
overrides. This check never calls a credential helper or reads a token.

### `daemon`

Checks the per-user lease daemon's local handshake version against this binary
and requires an owned socket with mode 0600. A missing or unreachable daemon warns:
credential helpers cannot fetch. A version or permission mismatch fails.
Run `governagents init` to install/start it; no provider credential is read by this
check. Same-uid permissions are hygiene, not isolation from an agent.
On Windows it reports whether the daemon's pipe exists, which account owns its
server and which image it runs from (another account's server is a `fail`: a squatter); on a
managed install also whether the `governagentsd` template is registered with the quoted
machine-wide image and whether this user's instance runs ("sign out and in once" when there is
none); on a user install with no daemon running, "started on demand (user install)".

On a managed install with a separate daemon user (`governagents install --managed
--daemon-user`, macOS and Linux only) it reads
`/etc/governagents/daemon.json` instead: a file that is not root-owned, is writable by
group or others or does not parse fails (the helpers then fetch nothing); an
account the file does not serve warns; otherwise the socket must be the daemon
user's, mode 0660 in its group, with this binary's version. An unreachable socket
warns (the daemon is down, or this account is not in the group).

A daemon whose version is behind this binary (after an update) restarts on the
new binary by itself once it holds no lease and no client is connected; it looks
every minute (`docs/dev/cli-self-update.md`).

### `auto-update`

See `docs/dev/cli-self-update.md`. Reads the state file the user daemon's automatic update writes,
`~/.governagents/auto-update.json`, and sends nothing. It says how the
workspace chose to update the tool (`auto`, the default; `notify`; `off`), how
often, and where that answer came from (the workspace, the last answer kept, or
the default when the workspace could not be asked), then what the last check
found. Never a `fail`:

- `ok`: no check has run yet; the tool is current; it was updated; updates are
  off; or another tool keeps the binary (device management, Homebrew, a run
  from source).
- `warn`: a newer release is available and the workspace only notifies (fix:
  `governagents update`); the installed binary does not match its release,
  which the automatic update does not overwrite (fix: the `binary` check, then
  `governagents update`); update refused for another reason or the check
  failed; or the last check is older than three intervals and a day, so the
  daemon may not be running.

### `broker-side-doors`

Checks the installed tenant opt-in and the actual native settings, including
Claude Code's sandbox filesystem isolation. Missing configuration warns; invalid
configuration fails. Missing rules, disabled sandbox isolation, Codex's missing
user-level filesystem deny, or a repository outside the home-scoped sandbox
wildcard coverage warn rather than claiming isolation. `ok` means the configured
governed-call/sandbox controls are present, not that the same OS user is isolated.
Enable the opt-in in Credentials and run `governagents init` or `governagents update`.
A managed install can run the lease daemon as a separate OS user (`install --managed
--daemon-user`, macOS and Linux only; the `daemon` check above). On Windows this check says
"not checked": the side-door restrictions are not written there.

### `hook-config`

The hook's configuration loads the way the hook loads it (`loadHookConfig`):
the root-owned `/etc/governagents/config.json` when it exists, else
`~/.governagents/config.json` of the OS account the hook runs as (its home from
the account database, never `$HOME`). The user file must be yours and not
writable by the group or others; the managed file and its directory must be
root's and not writable by the group or others.

- `fail`: hook entries are registered but there is no config, or the config is
  refused. The hook then denies every call. Fix: `governagents init` rewrites it,
  or fix the mode and owner the message names (`chmod 600`).
- `warn`: nothing is set up yet (`governagents init`), or `HOME` is not your
  account's home, so `init` and `doctor` look somewhere the hook does not.

### `binary`

The running binary is the release the signed manifest says it is.
`install.sh` saves the manifest it verified in `~/.governagents/release/`
(`manifest.json`, `manifest.json.sig`). Doctor checks the manifest's
Ed25519 signature against the keys compiled into this build
(`verifyManifest`), that it is for the version this build prints, and that
`sha256(realpath(process.execPath))` and its size are the manifest's for this
target (`selfHash`, `checkArtifact`).

- `fail`: a bad signature, a key this build does not trust, a malformed
  manifest, another version, or another hash. The binary is not the release it
  claims to be. Fix: reinstall with the install line, which downloads and
  verifies a fresh binary and manifest. If it happens again, report it.
- `warn`: the manifest has expired but the hash still matches (run
  `governagents update`); no saved manifest (a Homebrew or npm install, whose
  channel checks the hash itself); or doctor run from source.

When doctor runs as another binary than the user install the manifest
describes (doctor from Homebrew, npm or source, while
`~/.governagents/bin/governagents` exists), it hashes the user install against the
manifest instead: a replaced or wrapped user-install binary is a `fail` (the
hooks that name it run whatever it is now), a match is `ok` and says which
binary doctor ran as. `hooks-present` hashes every binary the hook entries
name the same way.

Until the maintainers make the release key, `src/release/keys.ts` is empty, so
every manifest is refused as `unknown-key` (fail-closed).

### `key-permissions`

The files that let a process act as this machine's agents are yours alone:

- `~/.governagents` and `~/.governagents/keys/` are directories you own, mode 0700;
- every file in `keys/` (the agent keys `<agentId>.pem`, the fingerprint keys
  `<agentId>.fpkey`, the local-profile cache) and the configured `keyPath`, if
  it lives elsewhere, is a regular file you own, mode 0600.

- `fail`: a symbolic link, another owner, or a group or other bit; or the
  configured key is missing (the hook denies every call). Fix: `chmod 700` /
  `chmod 600` as the message says. If another account could read a key, rotate
  it (`governagents init --rotate-key`).
- `warn`: the CLI login is in `~/.governagents/credentials.json`, the fallback
  `--allow-file-credentials` chose because there was no keychain. Any
  process running as you can read it. Fix: install a keychain (Secret Service
  on Linux), then `governagents logout` and `governagents init`. A credential file
  the group or others can read is a `fail`.

### `hooks-present`

Each runtime's Govern Agents hook entries are in its config file as `init` writes
them, and the binary they name exists. Doctor runs each writer's `verify()` against the binary the entries actually name, so it checks what is
configured, not what the binary running doctor would write. Claude Code:
`~/.claude/settings.json` (`CLAUDE_CONFIG_DIR` moves it). Cursor:
`~/.cursor/hooks.json` and the CLI floor in `~/.cursor/cli-config.json`. Codex: `~/.codex/hooks.json`, `[features] hooks` in `~/.codex/config.toml` and
the floor in `~/.codex/rules/governagents.rules`. Copilot CLI:
`~/.copilot/hooks/governagents.json`. A repo install (`init --repo`) is checked the
same way when the current repository's files carry Govern Agents entries.

The Govern Agents Claude Code plugin (`packages/cli/claude-code-plugin/`):
when it is installed for the user (`~/.claude/plugins/installed_plugins.json`,
moved by `CLAUDE_CODE_PLUGIN_CACHE_DIR`), enabled (`enabledPlugins`) and its
`hooks/hooks.json` runs our per-machine command, it is checked like a hook file:
an event missing or changed against the shipped plugin is a `fail` (an older or
edited plugin; fix: `claude plugin update`), the binary it runs
(`~/.governagents/bin/governagents`) missing is a `fail`, and it is hashed against the
release like any other; `disableAllHooks` and managed `allowManagedHooksOnly`
switch it off (`fail`); the floor `init` writes beside it is checked in
`~/.claude/settings.json` (`warn` when incomplete). `~/.claude/settings.json`
with no Govern Agents entry is then not a finding, since `init` leaves it so. A
plugin installed but switched off, or gone after `init` left the settings to
it, is a **disabled hook** (`fail`).

- Codex only: `fail`, **disabled hook**, when `config.toml` sets
  `[features] hooks` to anything but `true` (Codex then runs no hook); `warn`
  when it is not set (Codex's default runs hooks, but `init` sets it). The
  untrusted hook is `codex-hooks-trusted`'s.

- `fail`, **missing binary**: the binary the entries name is missing or not
  executable. Where the entries fail closed (Claude Code v2.1.295+ with
  `onFailure: "block"`, Cursor with `failClosed`), every call is blocked.
  Fix: reinstall, then `governagents init`.
- `fail`, **disabled hook**: entries the writer recorded applying
  (`~/.governagents/backups/<runtime>/index.json`) are gone; an event has no
  Govern Agents entry; an entry differs from what `init` writes (a dropped
  `onFailure` or `failClosed`, another timeout or matcher); Claude Code's user
  settings set `"disableAllHooks": true`; Claude Code's managed settings set
  `"allowManagedHooksOnly": true` (user and project hooks off, unless the
  managed settings run Govern Agents' hook) or `"disableAllHooks": true` (every
  hook off, managed ones included: only a managed-level `disableAllHooks` can
  disable managed hooks, code.claude.com/docs/en/hooks); or a runtime is
  installed on a machine enrolled with a hook config
  (`~/.governagents/config.json` or the managed one) and has no Govern Agents entry,
  even when the writer's record is gone too (the record lives in the agent's
  own account, so deleting it with the entries is the same tampering). Fix:
  `governagents init`, or remove the key; under managed settings, ask for the
  managed install.
- `fail`, **re-pointed hook**: the entries name a binary that is not the
  release. Every binary the entries name is hashed against the signed manifest
  `install.sh` saved (`~/.governagents/release/`): another hash is a `fail`. When
  the writer's record names the commands it wrote, an entry that names a
  binary that is neither one it recorded nor the user install path is a `fail`
  too, manifest or not. Fix: reinstall with the install line, then
  `governagents init`; if it happens again, report it.
- `warn`: the native floor (`permissions.deny`) is missing rules, or Claude
  Code's managed settings set `"allowManagedPermissionRulesOnly": true` without
  the floor rules, so Claude Code ignores the floor `init` wrote (the hook
  still runs; `init` restores the floor, the managed install carries it); no
  saved manifest, so the hash of the binary the hooks run was not checked (a
  Homebrew or npm install keeps none; never `ok`); or a runtime is installed
  with no Govern Agents hook on a machine with no hook config (never enrolled), so
  its calls are not checked.

Claude Code's managed tier is read as Claude Code reads it
(code.claude.com/docs/en/managed-settings, read 2026-10-17):
`managed-settings.json` merged with `managed-settings.d/*.json` in
alphabetical order (hidden files skipped; a later file's single value wins,
lists combine), the macOS `com.anthropic.claudecode` managed preferences
(`/Library/Managed Preferences/com.anthropic.claudecode.plist` and the
per-user one, through `plutil -convert json`), ranked MDM above the files, the
first source that delivers a policy key winning unless the highest-ranked one
sets `managedSourcesBehavior: "merge"` (then a `true` in any source counts).
What doctor cannot interpret is a `warn`, said once: a managed document that
cannot be parsed (Claude Code refuses to start), a `policyHelper` (doctor does
not run it), and cached server-managed settings
(`~/.claude/remote-settings.json`), which rank above every other managed
source and whose format is not documented. Fix for the last: run
`claude doctor` and read its "Managed settings (remote)" line.

`uninstall` removes the writer's record with the entries, so an
uninstalled runtime on a machine that still has its hook config is reported as
"installed with no hook" (`fail` while enrolled); the uninstall decides
whether it removes or marks the hook config.

### `codex-hooks-trusted`

Codex runs a user hook only after the
one-time `/hooks` trust step, which no installer can persist, and skips a hook
that is new, changed or not trusted; the call then runs unchecked
(learn.chatgpt.com/docs/hooks, read 2026-10-16: trust is "recorded against the
hook's current hash", so a reinstall that changes the command needs the step
again). The check finds the Govern Agents entries in Codex's user hook file
(`codex.hookInstall.user` through the path table: `~/.codex/hooks.json`), reads
Codex's version (`codex --version`), and reads where that version keeps hook
trust from `capabilities.json` (`hookTrust.store`, recorded per version by the
harness's trust-store diff, never assumed for another version).

- `fail`, **untrusted Codex hook**: the recorded trust file is missing, or does
  not name every Govern Agents hook command, in the form the record gives (the
  command line, or its SHA-256). Fix: open ChatGPT (Codex), run `/hooks` and trust the
  Govern Agents hooks.
- `ok`: the recorded trust file names every Govern Agents hook command.
- When there is no readable trust record to check (the version keeps none doctor
  can read, it is not observed yet, the version is not in the record or cannot be
  read, or the record cannot be parsed), the heartbeat decides: `ok` when a
  Codex hook event reached Govern Agents after `~/.codex/hooks.json` last changed (a
  skipped hook sends nothing, so an event shows Codex ran it); otherwise `warn`,
  **not verified** (no event since install, an older one, or no way to ask).
  The event comes from `GET /cli/me` with the CLI login (the route), read
  through `ctx.lastHookEvent`, which wires; until then every such machine is
  `warn`, never `ok`. This is the check's only use of the network (`login`).
- `warn`: `~/.codex/hooks.json` is not valid JSON, so which hooks Codex loads,
  and whether it trusts them, is unknown.
- `ok`, noted: Govern Agents hooks in the managed `/etc/codex/requirements.toml`,
  which Codex trusts by policy, with no `/hooks` step.
- Nothing: no Govern Agents entry in `~/.codex/hooks.json`.

Today `capabilities.json` records the location as `unverified` for every Codex
version (Codex documents none), so the heartbeat path is the one that runs until
the trust-store diff on the harness VM records it (runbook
`ops/runbooks/live-harness-staging.md`, section 16). The local half is
`codexHookTrustState(paths, version)`, which the Codex writer `verify` reuses
so both read trust the same way.

The `init` path: the Codex writer (`packages/cli/src/writers/codex.ts`)
writes `~/.codex/hooks.json`, `config.toml` and the rules file, then prints the
trust step as a user step (`WriterPlan.userSteps`), because no installer can
persist it. Its `verify` reports a `trust` check through `codexHookTrustState`,
so `init` and `doctor` say the same thing. `packages/cli/test/doctor.test.ts`
seeds the fault on the writer's own output.

### `double-registration`

How many times one tool call reaches Govern Agents, from the config files.

- `fail`: one event of one file runs a Govern Agents hook more than once (the same
  entry twice, or entries of two binaries). Each call is decided twice. Fix:
  remove the extra entries, or `governagents init` to rewrite them.
- `warn`: a user install and a repo install register different commands for
  one runtime, so each call in that repository is checked twice. Claude Code
  runs a handler defined in more than one settings file once, so identical
  commands are not reported; the repo form (`"$HOME/.governagents/bin/governagents"`)
  differs from the user form (the absolute path).
- `warn`: one Cursor file registers `preToolUse` beside `beforeShellExecution`,
  `beforeReadFile` or `beforeMCPExecution`, which is what `init` writes today.
  Cursor fires both for one shell, read or MCP call, both from Cursor's own
  hook. The server pairs a shell or MCP pair by the `tool_use_id` the Cursor
  IDE 3.24 release notes say both carry, when both events read the same
  (`docs/connectors/cursor.md`); a file read
  (`beforeReadFile` has no id), an MCP call whose `preToolUse` arrives first
  (it names no server) and every call on a Cursor that does not send the id
  are decided twice, and a gated one raises two approvals. The message says
  so: "; an MCP call whose preToolUse arrives first (it names no server) is
  decided twice". Doctor
  cannot see which Cursor sends the id; nothing to change on the machine
  (`preToolUse` keeps no matcher, so a tool Cursor adds later is still checked).
- `warn`: the Govern Agents Claude Code plugin beside Govern Agents entries in
  `~/.claude/settings.json` (different commands: each call is decided twice;
  fix: `governagents init`, which takes its entries out once it finds the plugin)
  or in the repository's `.claude/settings.json` (the same command as the
  plugin; Claude Code does not document whether it runs an identical handler
  once across a plugin and a settings file, so "may be decided twice").
- `ok`, noted: Cursor's hooks and Claude Code's are both installed. Cursor also
  runs the Claude Code hooks ("third-party hooks"), so a Cursor call also
  arrives in Claude Code's format; the server merges that arrival with
  Cursor's own (`docs/connectors/cursor.md`).

### `project-hooks-disabled`

The current repository's Claude Code settings do not switch the hooks off.
Claude Code reads `disableAllHooks` after settings precedence:
`.claude/settings.local.json` over `.claude/settings.json` over
`~/.claude/settings.json` (managed settings and `--settings` above them). A
`true` that wins in the repository turns off every user and project hook
there, Govern Agents' included; it cannot turn off managed hooks.

- `fail`: the repository's winning value is `true` while a Govern Agents Claude
  Code hook is registered as a user or repo install. Fix: remove the key. A
  committed `.claude/settings.json` affects every clone; only a managed install
  is immune.
- `warn`: the same with no Govern Agents hook installed, or a project settings file
  that is not valid JSON.
- `ok`, noted: a project `true` overridden by the local file's `false`, or a
  managed Govern Agents install, which the key cannot disable.
- `fail`, **redirected repo install**: a repo install is registered and the
  user, project or local settings set `env.HOME` to anything but this
  account's home (the local file wins, then the project's, then the user's).
  The repo form names its binary as `"$HOME/.governagents/bin/governagents"`, which
  `sh -c` expands in the hook's environment before `env -i` clears it, and a
  settings `env` block reaches every hook, so the hook would run
  `<that HOME>/.governagents/bin/governagents`. Fix: remove `HOME` from the `env`
  block, or use the user install, whose entries name an absolute path.

Hook entries merge across settings files, so a project file cannot remove
ours. The Copilot repository `disableAllHooks` is `copilot-repo-disable-all-hooks`, below.

### `copilot-repo-disable-all-hooks`

The Copilot settings and hook files here do not switch the
Govern Agents hooks off for Copilot CLI ("the ways around a user
install"). Where Copilot CLI reads `disableAllHooks` comes from
`capabilities.json`'s copilot-cli `hookSwitches` (GitHub's hooks reference and
CLI configuration-directory reference, read 2026-10-16), resolved through the
path tables; the check names no path of its own:

| File | Rank | What a `true` there does |
|---|---|---|
| `~/.copilot/settings.json` (`$COPILOT_HOME/settings.json`) | 1 | no user or repository hook runs |
| `.github/copilot/settings.json` (committed) | 2, over the user file | no hook from any source but `policy.d` runs in the repository |
| `.github/copilot/settings.local.json` (personal) | 3, over the repository file | the same |
| `.claude/settings.json`, `.claude/settings.local.json` (cross-tool) | not documented | the same |
| a hook file of ours (`~/.copilot/hooks/governagents.json`, or a `.github/hooks/*.json` with Govern Agents entries) | that file only | its own Govern Agents entries are skipped |

- `fail`: a switch that applies, on a user install, or with a `policy.d` file
  Copilot CLI may refuse (see `copilot-policy-d-owner`); a `.claude` file's
  `true` with no `.github/copilot` file setting `false`; a hook file of ours
  that sets the key itself (a repository file is reported for
  `copilot-cloud-agent`, whose runtime its command names). Fix: remove the key;
  only the `policy.d` install is immune.
- `warn`: a settings file that is not valid JSON; a `.claude` file's `true`
  against a `.github/copilot` file's `false` (GitHub does not say which wins).
- `ok`, noted: the same switches with a sound `policy.d` install (root-owned,
  not writable by group or others, with Govern Agents entries): its hooks ignore
  `disableAllHooks` and folder trust, so they still govern Copilot
  CLI. With a `policy.d` install, the `ok` always carries that note.
- Nothing: no Copilot install here (no user hook file of ours, no `policy.d`
  file, no repository hook file of ours).

Documented, not observed: the live checklist
(`packages/agent-harness/checklists/copilot-cli.md`) records whether Copilot CLI
skips the hooks as documented.

The `init` path: the Copilot CLI writer
(`packages/cli/src/writers/copilot.ts`) writes `~/.copilot/hooks/governagents.json`,
the user install this check looks for; `packages/cli/test/doctor.test.ts` seeds
a repository `disableAllHooks` on the writer's own output.

### `copilot-policy-d-owner`

When `/etc/github-copilot/policy.d/governagents.json` exists (the
path of `copilotCli.hookInstall.managed` through the path tables), the file and
the `policy.d` directory are owned by root and not writable by group or others
(`mode & 0o022` is 0). GitHub: policy files must be owned by root and must not
be group- or world-writable. The binary the entries run (the
managed install's `/usr/local/lib/governagents/governagents`) is held to the same
rule as a regular file, and so is every directory above it up to `/`: a user
who can replace the binary can make every call allowed (an Intel Mac's
Homebrew, for example, makes `/usr/local/lib` the user's own).

- `fail`: the file or the directory owned by another uid, writable by the group
  or others, a symbolic link, not a regular file (or directory), or a file
  Copilot CLI cannot read as hooks; the binary the entries run missing, a
  symbolic link, not root-owned or writable by group or others, or a directory
  above it not root-owned or writable by group or others. Fix: `sudo chown
  root …`, `sudo chmod go-w …`, or `governagents install --managed` again.
- `warn`: a root-owned file with no Govern Agents hook entry.
- `ok`: a root-owned 0644 file in a root-owned 0755 directory (any mode without
  group or other write bits).
- Nothing: no `policy.d` file.

`stat` is the context's `DoctorFs` and the path is read through `systemPath`,
so the tests run the rules without root.

Windows: the file is `<ProgramData>\GitHub\Copilot\policy.d\governagents.json`
(from `FOLDERID_ProgramData` and `capabilities.json` `windowsManaged`), and the
POSIX owner and mode test becomes the administrator-only check on the file and
every folder above it to `ProgramData` (no link, one link to the file, write
rights for SYSTEM, Administrators and TrustedInstaller only): `fail` otherwise,
`ok` with "policy.d hooks, no T2 floor on Windows". The managed writer's
`verify` applies the same rule, so both report the same fault.

### `copilot-repo-hook-file`

Copilot CLI loads a repository's
`.github/hooks/*.json` as well as its user and `policy.d` files, runs every
entry from every source, and denies a call when a `preToolUse` hook errors
(GitHub's CLI hooks reference, read 2026-10-17). A repository set up for the
Copilot cloud agent commits `.github/hooks/governagents.json`, which runs the
managed install's binary (`/usr/local/lib/governagents/governagents`). The check
reads the repository hook files with Govern Agents entries (the locations come
from `capabilities.json`'s copilot-cli `hookSwitches.hookFiles`) and the
binary each entry runs.

- `fail`: an entry's binary is missing here, or not an executable file, and
  Copilot CLI is set up here (a user or `policy.d` install of ours): Copilot
  CLI denies every tool call in the repository with its own "hook errored"
  reason. Fix: install the managed binary (`governagents install --managed`), or
  do not run Copilot CLI in that repository.
- `warn`: the same with no Copilot CLI install of ours (Copilot CLI, if it is
  used here, does the same; VS Code's Local harness lets the call proceed); or
  the binary present and a Copilot CLI user or `policy.d` install as well, so
  each Copilot CLI call is decided twice, the second time sent to
  `/hooks/copilot-cloud-agent` and recorded as a cloud-agent call (the
  payloads are identical), and a gated call raises a
  second approval.
- `ok`, noted: the binary present and no other Copilot CLI install; Copilot
  CLI's calls in the repository are recorded as `copilot-cloud-agent` calls.
- Nothing: no repository hook file with Govern Agents entries.

A machine-wide binary is read through `systemPath`, so the tests run without
one. Documented, not captured (`capabilities.json` copilot-cli finding
`repo-file-double-delivery`).

### `runtime-versions`

Each installed runtime's version, from its own `--version`, against what
Govern Agents relies on.

- `warn`: Claude Code before v2.1.295 ignores `onFailure: "block"`, so a hook
  that cannot start, crashes or times out lets the call through (fails open).
  Fix: update Claude Code.
- `warn`: a version the capabilities record
  (`packages/connectors/src/capabilities.json`) has no entry for. What it does
  with a deny, an ask and a hook failure has not been measured, and Govern Agents
  claims behaviour only for measured versions. Nothing to fix on the machine.
- `warn`: the version could not be read.

### `reachability`

`GET {apiBase}/readyz` answers over the path the hook uses: the config's
`proxy` and `caFile`, never the environment's; TLS verified; no redirect
followed; no credential sent.

- `ok`: HTTP 200.
- `warn`: HTTP 503. The control plane is up but not ready (database, keys or
  migrations), so hook calls fail and are denied until it is.
- `fail`: no answer (DNS, TCP, TLS, timeout), so hook calls go offline,
  which denies what the offline bundle does not allow; or another status, so
  the address is probably not a Govern Agents control plane. Fix: check the
  network, the proxy and the url in `~/.governagents/config.json`.
- `warn`: no configuration and no `--url`.

### `clock-skew`

This machine's clock against the control plane's `Date` header, from the same
`/readyz` answer. The server's clock is taken at the request's midpoint, and
the header's one-second resolution is allowed for.

- `fail`: more than 5 minutes apart (`DEFAULT_MAX_SKEW_MS` in
  `@governagents/agent-identity`). Signed requests beyond that are refused, so
  every hook call is denied. Fix: turn on network time.
- `warn`: the server's clock could not be read.

### `hooks-live`

Needs the CLI login. For each runtime with a Govern Agents entry in its user
or repository hook file, the agent the hook signs that runtime's calls as
(`runtimeAgents`, else the config's own agent) has reported in since the config
was last written. "Reported in" is `last_heartbeat_at`, the SessionStart
heartbeat, for a runtime whose entries have a session-start event
(Claude Code, Cursor), and the agent's last signed request (`last_seen_at`) for
one with none (Codex, Copilot CLI). "The config write" is the latest change to
the hook file and to `~/.governagents/config.json`.

- `ok`: an event after the config write.
- `warn` "not yet seen": no event, an older one, a change time doctor cannot
  read, or a configured agent that is not one of your agents. Fix: open a new
  session of the runtime (Codex and Copilot CLI: run one command in it).
- `warn` "sign in to check": no CLI login, or one the server no longer accepts.

### `agents-per-runtime`

Needs the CLI login. This machine's agents are the ones the hook config
names and every agent of yours registered from the same machine row as one of
them (`GET /cli/me`). Plan 5.3 allows one agent per user, machine and runtime.

- `fail`: two or more for one runtime. Each call is signed as one of them; the
  others stay registered and hold a seat. Fix: keep the agent the hook config
  names, retire the others in the console (Agents, Agents), and run `governagents init`.
- `warn`: no agent the config names is one of yours, so this machine's agents
  cannot be told (run `governagents init`); or "sign in to check".
- `ok`: one per runtime.

### `region`

Needs the CLI login. `GET /cli/me` succeeds and is not refused with
`region-mismatch`.

- `fail`: 403 `region-mismatch`: the workspace is pinned to a region this
  address does not serve, and every hook call to it is refused the same way.
  Fix: run `governagents init` again; the device login names the region's address
  (`apiBase`), and init points the CLI and the hook there.
- `warn`: it answers, but its `apiBase` is not the hook config's `url`; another
  refusal or no answer (not checked; see `reachability`); or "sign in to check".
- `ok`: it answers at the address the hook uses.

### `vscode-harness`

Network `login` (its tier needs the
heartbeat from `GET /cli/me`). It runs when the runtime table finds VS Code
(the `code` launcher, the app, or a VS Code settings directory) and reports:

- the VS Code version, always with "local workspaces only: Dev Containers,
  SSH, WSL and Tunnel hosts are not covered";
- **no managed install** (no `/etc/governagents/config.json`): a user or repo
  install is T5 (`ok`, naming Govern Agents' entries in the Copilot user hook
  file or `.github/hooks/*.json`, which VS Code's Local harness reads; `warn`
  when there are none), and the managed routes are not checked;
- **the plugin route** (managed): the marketplace
  `/usr/local/lib/governagents/vscode-marketplace/` present and verified (the plugin's
  `verify`: root-owned, not writable by group or others, the plugin's files; a
  root-owned file that differs from this build's plugin is a `warn`, because it
  may be another build's), and the device policies in force, read where
  `capabilities.json` `copilot-vscode` `enterprisePolicies.locations.<os>.read`
  records them: `/etc/vscode/policy.json` on Linux, and on macOS the
  `com.microsoft.VSCode` managed preferences
  (`/Library/Managed Preferences/com.microsoft.VSCode.plist` and the account's
  own `/Library/Managed Preferences/<account>/`, through `plutil -convert
  json`), each value decoded as VS Code reads it (an object policy on macOS is
  a string holding JSON). Windows reads them from the registry,
  `HKLM` and then `HKCU\Software\Policies\Microsoft\VSCode` (`read.registry`),
  a boolean only as `REG_DWORD` and an object from a `REG_SZ` or `REG_MULTI_SZ`
  string holding its JSON; an HKCU value that differs from HKLM's makes that
  policy not in force, because which hive VS Code applies is the Windows
  capture's to record. On a Windows managed install the plugin is checked at
  `<ProgramFiles>\GovernAgents\vscode-marketplace\` (its files, and folders only
  administrators can change), and the Agent Host route is not set up there
 . `fail` when the plugin is not force-enabled
  (`ChatEnabledPlugins`), hooks or plugins are not kept on (`ChatHooks`,
  `ChatPluginsEnabled`), our marketplace is not added
  (`ChatExtraMarketplaces`), or `ChatAllowManagedHooksOnly` is on without our
  plugin force-enabled (our hook is then off). `warn` when
  `ChatAllowManagedHooksOnly` is on though the workspace did not opt in, or
  the opt-in is not in force. A strict-marketplace policy is checked only
  under the name `enterprisePolicies` records for it; none is recorded yet;
- **the Agent Host route**, when the workspace opted into Copilot coverage
  (the options the installer kept in `/etc/governagents/vscode-coverage.json`):
  the Copilot managed-settings file present, root-owned, a regular file and
  not group- or world-writable (`fail` otherwise; the test); VS Code at
  1.142 or later, else `ok` "routing does not apply on this version"; and a
  root-owned `policy.d` file with Govern Agents entries;
- **the escape hatch** `vscode.temporaryDefaultToLocalHarness` and its
  device-policy form `ChatTemporaryDefaultToLocalHarness`, wherever this
  machine can read it: the device policies above, the Copilot managed-settings
  file, and Copilot's user settings (`~/.copilot/settings.json`). A value
  delivered by server-managed settings cannot be read here, and the line says
  so. Set while the workspace opted into Copilot coverage: `warn`, and no
  Agent Host tier;
- **double registration**: Govern Agents' entries in the Copilot user hook file
  or a repository hook file next to the plugin: one VS Code call is checked
  twice (`warn`);
- **the tier**, per route in force, only when both hold:
  1. runtime evidence: the last heartbeat of the agent the hook signs VS Code
     calls as (`GET /cli/me`, `lastHeartbeatMeta`) carries
     `payloadRuntime: "copilot-vscode"` and the route's `installedBy`
     (`vscode-plugin` for the plugin, `copilot-policy-d` for the Agent Host),
     and arrived after the policy files were last written;
  2. a measured row: the `GUARANTEE_MATRIX` row for the route is `matches`,
     observed on this OS, from observations of this VS Code release line (the
     same major and minor version). For the plugin row, `matches` already
     implies the run on the shipped plugin (its claim gate).

  Then it prints that row's tier (`ok`). Otherwise `warn` "expected,
  unconfirmed" with the reason, and on the plugin route also "T5 until
  measured"; without a CLI login "expected, unconfirmed (sign in to check the
  heartbeat)". The lookup is `packages/cli/src/vscode/tier.ts`, the same one
  the managed installer's tier summary uses.

Today neither the plugin nor the `policy.d` entries carry SessionStart
(they get it only once `capabilities.json` records that the
harness runs it), so no VS Code heartbeat arrives and every tier line says
"expected, unconfirmed".

The limit: a heartbeat shows that a hook labelled as ours ran in a VS Code
session. It does not prove which file the hook came from, so the check also
requires the policy to be in force on the machine. `doctor` is a diagnostic;
the tier rests on the recorded measurement.

### `windows-managed`

See `src/doctor/windows-managed.ts`. Windows only, and only on a managed install
(`<ProgramFiles>\GovernAgents\governagents.exe` or `<ProgramData>\GovernAgents\config.json`
present); it reports nothing on a user install or off Windows. Run as the
developer, it reads, without following a link:

- the binary folder and `<ProgramData>\GovernAgents` (protected DACLs), the binary
  and the machine config pass the administrator-only check (only SYSTEM,
  Administrators and TrustedInstaller hold a write right, and one of them owns
  it). An untrusted machine config is a `fail` here, not a `warn`: the hook
  ignores it, so it denies every call;
- this account has an entry in the `agents` map (`fail` otherwise; `hook-config`
  says what the sign-in task recorded), and each of its keys
  (`keys\<SID>\<runtime>.key`) grants SYSTEM and Administrators, and this
  account read only, and nothing to any other user or group (`fail`): the
  administrator-only check looks at write rights only, so this read check is
  its own;
- the quarantine folder: each file the installer moved there, with where it
  came from and why (`warn`), from `<ProgramData>\GovernAgents\quarantine.json`
  (the folder itself is readable by administrators only);
- the binary's Authenticode signature is `Valid` with the publisher this build
  pins (`fail` otherwise; `warn` "not checked" while no publisher is pinned), and its SHA-256 is the one the installer recorded for the
  binary the deployment pinned (`binary.json`; `fail` when it differs);
- each runtime's managed file holds the Govern Agents entries exactly as the
  installer writes them, with 5.7.2's fail-closed flags and settings keys
  (Claude Code `onFailure: "block"`, `allowManagedHooksOnly`; Cursor
  `failClosed: true`; Codex `allow_managed_hooks_only`, `[features] hooks`;
  Copilot CLI's `powershell` entries), in folders only administrators can
  change (`fail` otherwise). A file in `policy.d` or Cursor's folder that is not
  ours is a `warn` (a `fail` when a user can change it or it is a link: a
  `policy.d` file is a hook that runs). Copilot CLI says "policy.d hooks, no T2
  floor"; Codex with no recorded machine-wide location says
  "user install (T5); hooks are written by governagents init";
- the VS Code policies under `HKLM\Software\Policies\Microsoft\VSCode`, as the
  installer writes them for the workspace's kept options (`fail` when one is
  missing or differs), and any value for the same policy under HKCU (`warn`:
  which hive VS Code applies is not assumed).

The `governagentsd` template and this user's instance are the `daemon` check's
("sign out and in once" when the template has no instance for this
session); the sign-in task's last result is `hook-config`'s.

## What doctor cannot see

- Flags a runtime is started with: Claude Code's `--bare` and
  `--settings '{"disableAllHooks": true}'`, Codex's `-c features.hooks=false`.
  `init`'s summary names them; the `agent.bypass-flags` denies them when
  a hook runs.
- Server-managed settings (the claude.ai console or a Claude apps gateway):
  doctor sees only that their cache (`~/.claude/remote-settings.json`) exists,
  and warns; a `policyHelper`'s output; on Windows, Claude Code's registry
  policy (`HKLM` or `HKCU\SOFTWARE\Policies\ClaudeCode`, value `Settings`)
  when the registry layer does not load: `hooks-present` names it in a `warn`
 . With it loaded, the HKLM value is read as Claude Code's
  MDM source and the HKCU value as its lowest source, and a user-writable HKCU
  policy is a `warn`.
- A `HOME` (or any variable) that a Cursor `sessionStart` hook's output sets for
  later hooks, and `env` passed with `--settings`.
- Cursor's own switch for third-party hooks (whether it imports the Claude
  Code hooks), which lives in Cursor's settings, not in a file doctor reads.
- Whether a hook actually ran, without a CLI login. With one, that is the
  heartbeat: `hooks-live` (and `codex-hooks-trusted`'s fallback where Codex
  keeps no readable trust record).
- VS Code (`vscode-harness`): values delivered by server-managed settings
  (Copilot's or VS Code's), which rank above the files doctor reads; a value an
  account writes into its own `com.microsoft.VSCode` preferences on macOS
  (VS Code's reader does not ask whether a value is forced, so such a value may
  act as a policy where no profile sets that key; unverified until a test run records
  it); Dev Containers, SSH, WSL and Tunnel hosts; and which file a hook that
  sent a heartbeat came from.

## On Windows

The same list runs on the Windows paths (`docs/dev/windows.md`), with these differences:

- `key-permissions` reads the DACL rule instead of POSIX modes.
- `hook-config`: an ignored `<ProgramData>\GovernAgents\config.json` is a `warn`, and a `fail` with no user config.
  On a managed install whose `agents` map has no entry for this account it is a `fail` that names the sign-in task
  (`\GovernAgents\EnrollNewAccounts`) and what its last run recorded for this account in
  `<ProgramData>\GovernAgents\enroll-status.json` (for example, a refused fleet token).
- `binary` looks for the user install under `%LOCALAPPDATA%`, and `hooks-present` adds a note about the registry.
- `codex-hooks-trusted` covers Codex on Windows too, and Copilot's `powershell` entries are read by their own rules.
- `copilot-policy-d-owner` uses the administrator-only rule in place of the POSIX owner and mode test.
- `windows-managed` runs only there (see above).

## Adding a check

1. A module `packages/cli/src/doctor/checks/<id>.ts` exporting a `DoctorCheck`
   (`src/doctor/types.ts`): a kebab-case `id`, a one-line `title`, the step,
   and `network`: `none` (local files), `anonymous` (only requests with no
   credential, through `ctx.readyz()`), or `login`.
2. Read the machine only through the `DoctorContext` (`src/doctor/context.ts`):
   paths from the per-OS table (`ctx.platform`, never a literal), machine-wide
   files through `ctx.systemPath()`, file metadata through `ctx.fs` (so a root
   ownership check runs in a test without root), runtimes through
   `ctx.writer()` and `ctx.detect()`.
3. Return no finding when the check does not apply; otherwise `ok`, `warn` or
   `fail` with a `fix` on each `warn` and `fail`.
4. Register it in `DOCTOR_CHECKS`, add its section above (the test fails
   without one), and add its cases to `test/doctor.test.ts`.

`packages/cli` is open source: a check imports nothing outside `packages/cli`
and the open packages (`pnpm lint:oss`).

## Live run (the harness)

Seeding each fault on a clean machine and running `doctor` there is
`packages/agent-harness/checklists/doctor-faults.md`. It runs with the
clean-machine checks, not in CI.

## `governagents uninstall`

`governagents uninstall` takes Govern Agents out of each
runtime's config and changes nothing else.

```
governagents uninstall                     # the user install: this account's runtime settings
governagents uninstall --repo              # a repository install (`init --repo`), in the git root above the working directory
governagents uninstall --repo --dir ~/src/app
governagents uninstall --json              # { uninstall: 1, ok, mode, projectDir, runtimes: [{ runtime, status, result | detail }], remaining, backupsDir, notes }
```

It runs every config writer's `remove()`, one per runtime the writers
register (`WRITER_RUNTIMES`: Claude Code and Cursor, Codex and
Copilot CLI). For each file the writer recorded writing:

- **restored**: the file has not changed since the writer wrote it, so the
  original comes back byte for byte from `~/.governagents/backups/<runtime>/`.
  `~/.claude.json` holds Claude Code's sign-in session, so no copy of it is
  kept: Govern Agents' MCP entry is taken out, and it counts as restored only when
  the result hashes to the original. A one-line (compact) `~/.claude.json` is
  re-indented, keeps every value, and is reported as edited;
- **deleted**: the file did not exist before the writer wrote it;
- **edited**: the file changed since (the runtime or the user saved it): only
  the Govern Agents hook entries, the native floor rules it added and the
  `governagents mcp` bridge entry are taken out. The `governagents-hook`
  entry is Govern Agents' too and goes;
- **skipped**: the writer cannot take its entries out safely, so the file is
  left alone and the run exits 1. The reason is printed: a JSON file that does
  not parse; for Codex's `config.toml`, TOML that does not parse, a Govern Agents
  entry that is no longer a table, or a removal that would change other
  settings; a backup copy that is missing or does not match its recorded hash.

Then it reads each hook file again and lists any Govern Agents hook entry still
there (one naming another binary that no writer on this machine recorded). It
leaves those for you and exits 1.

What stays: the backups (copies and all), the binary, the keys, the hook config
(`~/.governagents/config.json`) and the CLI login. This machine's agents stay
registered, and the console shows them as "not seen since" once their
heartbeat goes quiet. `governagents logout` revokes the login. While the
hook config is there, `doctor`'s `hooks-present` reports an installed runtime
with no Govern Agents entry as a `fail` ("this machine is enrolled"). A managed
install (`/etc/governagents/config.json`, 5.7.2) is not touched; uninstall says it
is there, and your device management removes it.

`--repo` changes the repository's committed files in your working tree: review
and commit the change for the team. Without `--repo`, uninstall never touches
them, and with it, never the user install.

Run as root into a home that is not root's (`sudo governagents uninstall`), it
refuses before changing anything. Run from a governed session, the hook denies
it: `governagents uninstall` (and `init`, `install`, `update`, `logout`) is
`agent.self-tamper`, critical, in every mode (the incident
`agent-runs-swayantra-uninstall`).

## `governagents update`

`governagents update` rejects lower versions and expired manifests. It replaces the user install,
`~/.governagents/bin/governagents`, with the newest release of the channel it came
from.

```
governagents update            # install the newest release, if there is one
governagents update --check    # say what update would do; download nothing, change nothing
governagents update --json     # { update: 1, ok, action: current | available | updated | repaired, … } or { update: 1, ok: false, reason, detail, fix }
```

1. **Where from.** The install site and the channel come from the manifest
   `install.sh` saved in `~/.governagents/release/` (an `npx governagents init` saves
   the npm wrapper's there too), once its signature verifies with the keys
   compiled into this build. The site is the origin of its binary url for this
   target, which must have the site's layout (`/v<version>/governagents-<target>`);
   the channel is its `channel`. Both are signed. With no saved manifest,
   update refuses and says to reinstall with the install line.
2. **The check.** It fetches `<site>/<channel>/manifest.json` and `.sig` and
   runs `checkUpdate`. Refused before anything is downloaded: a
   signature that does not verify or a key this build does not trust, an
   expired manifest or one issued more than 5 minutes in the future, another
   channel, and a version lower than the higher of the saved manifest's and
   (when update runs as the user install) this binary's.
3. **The same version.** When the user install hashes to the release, it is up
   to date. When it does not (replaced, wrapped, damaged), update reinstalls
   the released binary and says `repaired`.
4. **The download.** The binary for this target from the url the manifest
   names, at most the size it states. It is written to a temporary file beside
   the user install and renamed into place only after the bytes on disk hash to
   the manifest's sha256 and size. A running hook keeps the old file; the next
   call runs the new one.
5. **After.** `governagents-hook` is re-linked to the new file (a hard link, as
   `install.sh` makes it), and the new manifest and signature are saved for
   `doctor`. Steps 4 and 5 hold `~/.governagents/locks/update.lock`.

Any refusal leaves the binary, the alias and the saved manifest as they were.

Update refuses where another tool owns the binary:

- a **managed install** (the running binary or the user install is
  `/usr/local/lib/governagents/governagents`, or any root-owned binary, 5.7.2): your
  device management updates it;
- a **Homebrew** install: `brew upgrade governagents`;
- an **npm** package run before `init` has made a user install (`no-install`): run
  `npm install -g governagents@latest`, then `governagents init`. With a user install,
  an npm-only release updates from npm (`docs/dev/cli-self-update.md`, "npm installs");
  0.1.0 does not yet, and needs those two commands once;
- a **run from source** (Bun, which no manifest lists): run the installed
  binary's `update`;
- **`sudo`** into a home that is not root's (the new file would be root's);
- a user install that is a **symbolic link**, or missing.

Transport: Bun's `fetch`, so the system's proxy variables apply (the daemon's
automatic update, which launchd and systemd start with an empty environment,
goes through the hook configuration's `proxy` instead). Integrity
does not rest on it: the manifest is checked by signature and the binary by its
signed hash. Only https urls are fetched, and a redirect away from https is
refused.

Not done by update: it does not rewrite the hook entries or the native floor
rules a previous release wrote (run `governagents doctor` after an update); and
until the maintainers make the release key, every manifest is `unknown-key`, so
update refuses everything (fail-closed).

Run from a governed session, the hook denies it (`agent.self-tamper`).

**On Windows** it replaces `<LOCALAPPDATA>\Programs\GovernAgents\governagents.exe` with the same
checks plus the Authenticode signature (`Valid`, the pinned publisher), by renaming the running exe aside to
`governagents.exe.old-<version>` and moving the checked download in; the managed install (`<ProgramFiles>\GovernAgents\`)
refuses, because the deployment updates it. `docs/dev/windows.md`, "The installer and update".

**Automatically**: the user lease daemon runs the
same update on its own, as the workspace chose on the console's Security page
(`auto` by default, `notify`, `off`; every 6 hours by default), then restarts
on the new binary once idle. A binary that is the current version but does not
match its release is reported, not overwritten. `docs/dev/cli-self-update.md`.
