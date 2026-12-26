# governagents-proxy in ten minutes

A single-tenant proxy that puts an MCP server and outbound HTTP under Cedar policy, signs every decision into a hash-chained evidence log, and needs nothing but a JSON file. Approvals, the console, anchoring to a TSA, brokered credentials and anomaly detection are control-plane features.

| The open source proxy does | It does not |
| --- | --- |
| Checks every tool call and web request against your rules, then allows or blocks it | Ask a person. `approve` acts as `enforce`: the call is blocked |
| Hides passwords and keys before a call leaves | Issue short lived keys in place of real ones |
| Keeps a signed, linked record that anyone can verify offline | Add an outside timestamp to that record |
| Serves one team from one settings file | Keep several teams apart, or offer a console |
| Accepts signed agents or one shared token | Spot unusual behaviour or set spending limits |

For a ready to run setup, see the [examples](examples/README.md).

## 1. Configuration

`governagents-proxy.json`:

```json
{
  "token": "change-me",
  "policies": [
    { "slug": "baseline",  "pack": "read-only-by-default", "mode": "enforce" },
    { "slug": "egress",    "pack": "egress-allowlist",     "mode": "enforce" },
    { "slug": "no-secrets","pack": "no-secrets-in-arguments", "mode": "enforce" }
  ],
  "upstreams": [{ "name": "github", "url": "http://host.docker.internal:3001/mcp" }],
  "egress": { "enabled": true },
  "evidence": { "file": "./evidence.jsonl", "keyId": "proxy-1" }
}
```

`egress` also takes `maxRequestBodyBytes` and `maxResponseBytes` (bytes, 5 MiB each by default): a larger request body answers 400 naming the setting, and a larger response is cut to the limit and marked `truncated`.

Any of the 25 starter packs works as `pack`; your own Cedar goes in `file`. Modes: `observe` records, `warn` records and forwards, `enforce` blocks. This OSS proxy has no human approval flow: `approve` is treated as `enforce`; use the control plane when a call must wait for an approver.

## 2. Run

```bash
docker run --rm -p 8788:8788 -v "$PWD:/data" ghcr.io/governagents/governagents-proxy:latest --config /data/governagents-proxy.json
```

On Linux, add `--user "$(id -u):$(id -g)"` after `--rm`, so the proxy can write its record into your folder.

Or from the repository: `bun apps/proxy/src/main.ts --config ./governagents-proxy.json`.

## 3. Make a governed call

```bash
curl -s -X POST http://localhost:8788/egress \
  -H 'authorization: Bearer change-me' -H 'content-type: application/json' \
  -d '{"method":"GET","url":"https://api.github.com/repos/anthropics/anthropic-sdk-typescript"}' | jq .decisionId
```

A host outside the allowlist answers `403 denied by policy: egress`; a body with an API key in it answers `403 denied by policy: no-secrets`. MCP clients point at `http://localhost:8788/mcp`; tools appear as `github__<tool>` and `tools/call` runs the same pipeline.

## 4. Sign as an agent instead of a shared token

```bash
bun -e 'import { generateAgentKeypair } from "@governagents/agent-identity"; const k = generateAgentKeypair(); console.log(JSON.stringify(k))'
```

Put `{ "id": "<uuid>", "slug": "bot", "publicKey": "<publicKey>" }` under `agents` in the config; the SDKs sign every request with the private key (`packages/sdk`, `sdk/python`).

## 5. Evidence

```bash
curl -s http://localhost:8788/evidence/bundle > bundle.json
bun packages/verify/bin/governagents-verify.ts bundle.json
```

The verifier recomputes every line hash, the Merkle root and the self-attested receipt with nothing but the file. The proxy's signing key is ephemeral unless `evidence.signingKeyFile` points at a PKCS#8 Ed25519 PEM.

## 6. The CLI and the hook binary

`packages/cli` (the `governagents` command) is Apache-2.0 too, listed in `oss/MANIFEST.json`: policies as code (`governagents policy check | plan | apply | add | packs`), `governagents evidence verify`, `governagents decisions tail`, and the coding-agent hook, `governagents hook <runtime> --timeout <s>`.

```bash
bun packages/cli/bin/governagents.ts policy check ./policies     # offline, from the repository
pnpm --filter governagents run build:bin:host                   # a standalone binary for this machine
packages/cli/dist/governagents-bun-darwin-arm64 policy packs     # (or -linux-x64, -windows-x64.exe, ...)
```

Or install the released binary from npm (for macOS, Linux with glibc, and Windows x64):

```bash
npm install -g governagents        # or, in one line: npx governagents init
governagents init
npm install -g governagents-verify # the standalone offline verifier
```

The npm wrapper has no install scripts. Its launcher checks the platform binary against the signed release manifest, with the keys compiled into it, before it runs it. npm is the only channel today: `install.sh`, `install.ps1` and Homebrew are built and not published. To update, run `npm install -g governagents@latest`, then `governagents init` again.

**The old name still works.** Before the product was renamed Govern Agents, the command was `swayantra`. `swayantra` (and `swayantra-hook`, `swayantrad`, `swayantra-verify`) still runs the same binary as an alias. `init`, `update` and the installers move an existing `~/.swayantra` folder to `~/.governagents` and leave a link at the old path, so paths saved earlier (hook commands, `keyPath`, backups) keep working; if the move fails, the old folder stays in use and a warning says so.

### On Windows

Windows 11 x64 and Windows Server 2022 (x64 only), in PowerShell 5.1 or 7. No admin rights are needed or asked for:

```powershell
npm install -g governagents
governagents init
```

- **Version.** Setup on Windows needs version 0.5.2 or later; in earlier versions it stops with an error.
- **Which account.** The built-in `Administrator` account, the usual login on a cloud server, needs version 0.5.3 or later; in 0.5.2 setup stops for it. Any other Windows account can use 0.5.2.
- **GitHub Copilot.** Use version 0.5.5 or later. Earlier versions refuse Copilot's calls in a terminal set to UTF-8, and read names with letters such as é wrongly in the others. To update: `npm install -g governagents@latest`, then `governagents update`.
- **If PowerShell refuses.** When it says that running scripts is disabled, use Command Prompt for the same lines.
- **With no account.** `npx governagents init --local` and `npx governagents undo` work on Windows too, for the Bash tool and the PowerShell tool ([below](#try-the-hook-with-no-account)).
- **What it checks.** The npm launcher checks `governagents.exe` (SHA-256 and size) against the signed release manifest before it runs it. The npm release carries no Authenticode signature yet, so a company that allows only signed programs blocks it. On such a PC, install and run Govern Agents inside WSL.
- **Where it goes.** `init` puts the checked binary at `%LOCALAPPDATA%\Programs\GovernAgents\governagents.exe`, with the small `governagents-hook.exe` that the hooks start beside it, because npm can clear its own copy, and the verified release manifest in `%USERPROFILE%\.governagents\release\`.
- **Updating.** Run `governagents update`. From 0.1.0, run `npm install -g governagents@latest` and `governagents init` once instead. For a very short moment there is no file at the path: a hook started then fails to start, which blocks the call on Claude Code v2.1.295+, Cursor and Copilot CLI and lets it proceed on Codex, the VS Code Local harness and older Claude Code.
- **`governagents uninstall`** removes the hook entries and restores the files byte for byte; the binary, keys and login stay. Remove `%LOCALAPPDATA%\Programs\GovernAgents\` to remove the binary, and `npm uninstall -g governagents` for the command.
- **Not on Windows yet.** `governagents sandbox on` and the MCP bridge are for macOS and Linux.
- **What is verified on Windows.** Our automatic tests run the program on Windows Server 2025. How each coding agent behaves there when the hook is missing, crashes or times out has not been measured yet. A user install is T5 on Windows too. The managed Windows install (Intune or Group Policy) is not covered here yet.

### What `governagents init` does, in order

`governagents init --url https://<your Govern Agents address>` names the control plane (a re-run reads it from `~/.governagents/config.json`). `init` then:

1. signs you in with a device login: it prints a code, you open the `/device` page, sign in (or create a free workspace) and type it. The login goes into the OS keychain; with no keychain (a headless Linux box) it stops unless you pass `--allow-file-credentials`. The login refreshes itself while you use it and expires after 30 days unused; your workspace admin may also set how many days a login lives (Security page; off by default), after which the CLI asks you to run `governagents init` again;
2. prints who signed in and in which workspace, and asks to continue;
3. asks the workspace to dry-run `rm -rf ~` (a recorded `tool.check`, never gated), and goes on only if it is denied;
4. finds Claude Code, Cursor, Codex and Copilot CLI on the machine;
5. registers one agent per runtime, with a key made on this machine (`~/.governagents/keys/`, 0600);
6. if you have no second factor, opens the console's Security page so you can enroll one (needed to approve your own agents' requests), or lets you skip;
7. shows each runtime's diff and writes it once you confirm, plus `~/.governagents/config.json` (the pinned host, one agent per runtime), and offers the skill file;
8. asks you to open a new session of each runtime and waits for its SessionStart heartbeat (Enter skips; `governagents doctor` reports a runtime not yet seen);
9. prints a summary.

The summary says what a user install is: **T5, best effort**. It checks every call it sees and blocks what policy denies; it does not claim that every call is checked. The ways around it, per runtime: a project's `disableAllHooks`, and `claude --bare` or `--settings` (Claude Code); a repository `disableAllHooks` (Copilot); the one-time `/hooks` trust step (Codex); and editing or removing the user files. For guarantees a developer cannot switch off, an admin rolls out the managed install through MDM (`docs/connectors/guarantees.md`). Other forms: `init --repo` writes a repository's `.claude/settings.json` and `.cursor/hooks.json` instead, and in a GitHub repository opens the Copilot cloud pull request (`--code-owner <owner,…>`; [the Copilot cloud agent guide](https://governagents.io/docs/coding-agents/copilot-cloud-agent)); `init --rotate-key` gives this machine's agents new keys; `init --token <enrollment token> --tenant <slug> --runtime <runtime> --url <origin>` is the CI path (no device login). There is no observe-only flag: the observe-only trial is chosen in the console, with a second factor. `governagents invite` opens the console's Team page.

**WSL.** An agent that runs inside WSL is governed by the Linux build installed in that distribution: run the install line and `governagents init` inside WSL. A Windows-side install ("On Windows" above) does not govern agents inside WSL, and a WSL install does not govern Windows-side agents.

`build:bin` compiles five targets (macOS arm64 and x64, Linux x64 and arm64, Windows x64) with Bun's `--compile`; each binary carries the Bun runtime and Cedar's wasm, so it needs nothing else installed. `governagents hook <runtime> --timeout <s>` is the coding-agent hook: it reads `~/.governagents/config.json` (or a root-owned `/etc/governagents/config.json`), never environment variables, signs each event to the pinned control plane, waits in place for a remote approval, and denies on every failure inside its own code. It never loads Cedar (`scripts/lint-hook-imports.mjs`), and the binary does not read `.env` or `bunfig.toml` from the directory it runs in. `packages/cli/README.md` has the details and the known limits.

### Try the hook with no account

```bash
npx governagents init --local
```

It finds your coding agents, shows the change to each one's settings, and writes it once you say yes. From the next session on:

- destructive calls are blocked on your machine: deleting your home folder, a force push to a protected branch, running downloaded code, making a repository public, switching these checks off;
- risky ones are put to you first in Claude Code, and in Grok Build (Cursor) for shell commands and MCP tools. ChatGPT (Codex) and GitHub Copilot cannot ask from a hook, so there the call goes on under the agent's own permission settings, with a note. Set `"whenItCannotAsk": "deny"` in `~/.governagents/config.json` to block those calls instead;
- everything else runs as before. A build or test script it cannot read fully (`npm test`, `make`) also runs, and is marked in the log.

Before a command that can lose files, such as `rm -rf src` or `git reset --hard`, a copy of the project folder is saved on your machine. To bring the files back, run this in the project:

```bash
npx governagents undo
```

It shows what would come back and asks first. Files outside the project, and folders that can be made again such as `node_modules`, are not in the copy. By default it keeps 10 copies for each project and uses at most 5 GB in all; `governagents undo settings` changes that or switches it off.

Nothing is sent anywhere. Each decision is one line in `~/.governagents/local/decisions.ndjson`: the time, the tool, the outcome and the kind of risk, never the command, a path or any content.

A machine in local mode does not update itself: run `governagents update` now and then.

Local mode has no remote approvals, team policies, budgets or signed audit log. It guards against mistakes; a program running as you can remove it. `governagents init` connects the same machine to a workspace later, and `governagents uninstall` takes the hooks out. A machine that is already connected to a workspace stays connected: `init --local` stops and says so.

### Scan this machine first (no account)

`governagents scan` needs no account, and without a login it sends nothing. It runs on macOS and Linux, and on Windows. It lists the coding agents on the machine (Claude Code, Cursor, Codex, Copilot CLI and VS Code), the MCP servers in their configs, and whether the Govern Agents hooks are present, trusted and set to fail closed. It also lists plaintext credential files by type and path: the AWS credentials file, `.npmrc`, `.pypirc`, `.netrc`, git's credential store, Docker's `config.json`, kubeconfig, the GitHub CLI's `hosts.yml`, the repository's env files, and secrets in MCP configs. It then offers `governagents init`. It reads each credential value only to fingerprint it, with a key made for that run, and never prints, writes or sends the value. Signed in (after `governagents init`), it then sends only a summary to the machine's record in the console (Machines): the coding agents and their versions, the hook status per install mode, and how many MCP servers and plaintext credential files it found, never a value, a fingerprint or a path; `--no-send` sends nothing.

```bash
packages/cli/dist/governagents-bun-darwin-arm64 scan          # or: bun packages/cli/bin/governagents.ts scan
packages/cli/dist/governagents-bun-darwin-arm64 scan --json   # the same report as JSON
```

[The `governagents scan` guide](https://governagents.io/docs/cli/scan) has every option.
