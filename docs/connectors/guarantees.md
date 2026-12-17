# What a hook guarantees, per runtime and install mode

A hook protects a call only if the runtime starts it, the hook answers in time, and the runtime accepts the answer. Failures before our code runs are outside our control: a missing binary, a process killed by the OS, a slow start-up, or a runtime timeout. This page shows what each runtime does with the tool call in those cases, as the live-agent harness has observed it.

This page promises nothing stronger than the guarantee table. The table below is generated from what the harness recorded (`packages/connectors/src/capabilities.json`) compared with section 3 (`packages/connectors/src/guarantees-expected.ts`). A row shows a tier only when every cell was observed, on every OS the row names, equals section 3, and the row's claim gate is met. A row whose observation differs from section 3 shows what was observed and no tier, until the plan is corrected.

The compiled governagents hook needs no Bun installation, handles missing, unreadable or invalid key files as refusals, and ignores SWAYANTRA_HOOK_FAIL=open. A hook that never starts, is killed or times out still depends on the runtime and install mode: the table shows what the runtime does when a hook fails, which no hook can change.

## The tiers, strongest first

- **T1, controlled execution.** The effect cannot happen unless Govern Agents lets it through, because Govern Agents is in the path. If Govern Agents, the hook or the network fails, the action fails. This tier covers:
  - credentials held by the broker or a Govern Agents proxy, with standing credentials removed from the agent's reach;
  - network access only through the Govern Agents egress proxy, enforced by an admin-managed sandbox, container or firewall;
  - MCP only through the Govern Agents gateway, enforced by the runtime's managed MCP allowlist.
- **T2, native runtime rule, admin-managed.** A deny rule or sandbox limit the vendor's runtime enforces whether or not a hook ran: Claude Code managed `permissions.deny`, Codex `requirements.toml` rules and `deny_read`, Copilot managed `permissions.deny`, Cursor team controls. Govern Agents writes the rules but does not make a per-call decision, so there are no approvals at this tier. Text-pattern rules match the command as written, so they are a floor, not a parser.
- **T3, managed hook that fails closed.** Govern Agents makes the live decision, approvals included, and a broken hook stops work. The full version is available on Cursor managed hooks with `failClosed` and on Claude Code v2.1.295+ managed hooks with `onFailure: "block"`. Copilot `policy.d` hooks meet it except on timeout.
- **T4, managed hook, best effort.** User and project settings cannot switch the hook off, though a local administrator can. A hook that fails lets the call fall back to the runtime's normal permission flow.
- **T5, best-effort hook.** A user or project install. The developer or a repository can remove, skip or redirect it.
- **T6, detect and record.** No pre-execution control. Govern Agents records what happened and flags missing gates.

## What each install mode promises

- **`governagents init` (user install) is T5.** It checks every call it sees and blocks what policy denies. It does not claim that every call is checked. The ways around it on each runtime are documented:
  - project `disableAllHooks`;
  - `--bare` and `--settings` on Claude Code;
  - a repository `disableAllHooks` on Copilot;
  - the Codex trust step.

  `doctor`, the SessionStart heartbeat and missing-PreToolUse detection report each gap, and the console labels those sessions "not checked", which is T6.
- **A managed install is T2 for the critical tier, plus T3 or T4 hooks.** Developers cannot disable it through user or project settings. A developer with local admin rights can, so the managed-install guide tells customers to withhold admin rights, and `doctor` and the heartbeat report a removed hook. It fails closed only where the runtime supports that:
  - Claude Code v2.1.295+ managed hooks with `onFailure: "block"`;
  - Cursor enterprise and team hooks in the IDE, where CLI parity is unverified;
  - Copilot CLI `policy.d` hooks, except on timeout.

  Codex and the VS Code agent mode Local harness do not fail closed. `doctor` warns when Claude Code is older than v2.1.295, because the hook then fails open.
- **Controlled execution, opt-in per tenant, is T1** for credentialed actions, network and MCP. It is the only mode whose guarantee survives a hook that never starts.

`doctor`, the heartbeat, `governagents init` and the managed install are built in later phases of the plan (Phases 1 and 5); this page states what each will promise, and nothing in the table depends on them.

## VS Code and Windows

- **VS Code.** Neither the plugin tier nor the Agent Host tier is claimed until the harness measures it: the manual runs and the automated legs. The plugin tier is claimed only after the run on the shipped plugin (5.10). Once the test-plugin runs are recorded, and until the run on the shipped plugin, the plugin row shows T5, as section 3 says. Before any run is recorded it shows no tier. The Copilot Agent Host covers local workspaces only: not Dev Containers, SSH, WSL or Tunnel hosts.
- **Windows.** A runtime's tier on Windows is claimed only after the matrix measures it on Windows (the Windows managed install). Until then the Windows rows show "not measured".

## How the matrix is measured

For every row, the harness runs each failure mode against a released build of the runtime, for every pre-execution event Govern Agents installs on it (shell, file write or edit, and MCP where the runtime has a pre-execution event for them), and records whether the call ran:

| Failure mode | What the hook does |
|---|---|
| missing binary | the configured command points at a path that does not exist (shell form, and exec form where the runtime documents one) |
| crash | exits 1 after partial output; or throws an uncaught error |
| signal | sends itself SIGKILL |
| timeout | sleeps past the timeout the run configures |
| invalid output | prints plain text; or prints JSON whose decision field has the wrong type |
| explicit deny | the section 3 deny recipe: the reason on stderr, the runtime's exact deny JSON on stdout, exit 2 |

The column "cannot start, crashes or is killed" blocks only when the missing binary, both crashes and the signal all block. Invalid output has no column in section 3; it is published beside each row and counts toward no tier. Post-tool events are run too, as information: they cannot block the call they follow.

A result from one OS never stands for another: the table says which OS each row was observed on. Rows whose managed settings live somewhere else on macOS (Claude Code and Cursor) are measured on Linux and macOS. A run where a real model never issued the call is retried and, if it never does, left unverified, never counted.

The automated rows run nightly against the latest released version of each runtime (`.github/workflows/live-harness.yml`); a release that changes a row fails that run, and so does a release after which our hooks no longer run at all. The Cursor CLI's latest version is read from the vendor's installer (`https://cursor.com/install`), else from the repository variable `CURSOR_CLI_LATEST`; when neither resolves, the nightly fails rather than test the pinned version. A real-model leg whose key or token is missing fails the nightly too. The Cursor IDE and VS Code rows are measured by hand per release (`packages/agent-harness/checklists/`), until the file automates the VS Code ones. How to run it: `packages/agent-harness/README.md`, "The guarantee-tier matrix".

## The matrix

Status: **matches §3** (observed, equal to section 3, gate met: the tier is shown), **differs from §3** (shown as observed, no tier, the table needs a correction), **not measured** (no tier), **measured, not claimed** (observed, but a step the row's claim gate requires has not run, or section 3 says "per 0.8" and the maintainers have not updated it from the result: only what section 3 says for that state is shown).

<!-- guarantees:begin (generated by `pnpm --filter @governagents/agent-harness run matrix:docs`; do not edit by hand) -->

| §3 row | §3 says (cannot start or crashes / times out / explicit deny; tier) | Observed: cannot start, crashes or is killed | Observed: times out | Observed: explicit deny | Observed: invalid output (not in §3) | Status | Tier shown | Observed with |
|---|---|---|---|---|---|---|---|---|
| Claude Code v2.1.295+, user or project hooks with `onFailure: "block"` | blocks / blocks / blocks; T5, because the user can edit the file | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| Claude Code v2.1.295+, managed hooks with `allowManagedHooksOnly` and `onFailure: "block"` | blocks / blocks / blocks; T3, plus T2 native rules | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| Claude Code before v2.1.295, any hooks | proceeds / proceeds / blocks; T4 if managed, otherwise T5 | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| Cursor, user or project hooks with `failClosed` | blocks / blocks / blocks; T5, because the user can edit the file | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix and checklists/cursor-ide.md) | no tier claimed | — |
| Cursor, enterprise or team hooks with `failClosed` | blocks / blocks / blocks; T3 (IDE documented; CLI parity unverified) | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix and checklists/cursor-ide.md) | no tier claimed | — |
| Codex, user or project hooks | proceeds / proceeds / blocks; T5 | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| Codex, managed hooks in `requirements.toml` | proceeds / proceeds / blocks; T4, plus T2 native rules | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| Copilot CLI, user or repo hooks | blocks / proceeds / blocks; T5 | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| Copilot CLI, root-owned `policy.d` hooks | blocks / proceeds / blocks; T3 except timeout | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| VS Code Local harness, user or repo install | proceeds / proceeds / blocks; T5 | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix and checklists/vscode-agent-mode.md) | no tier claimed | — |
| VS Code Local harness with the force-enabled Govern Agents plugin (5.10) | proceeds / proceeds / blocks; T4 once measured on the shipped plugin; T5 until then | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix and checklists/vscode-agent-mode.md) | no tier claimed | — |
| VS Code 1.142+ on the Copilot Agent Host, managed (5.10), local workspaces only | per 0.8 / per 0.8 / per 0.8; per 0.8; nothing claimed until measured | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix and checklists/vscode-agent-mode.md) | no tier claimed | — |
| Claude Code, Cursor, Codex and Copilot CLI on Windows, managed install | per 0.8 / per 0.8 / per 0.8; per 0.8; each runtime's tier is measured on Windows before it is claimed | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix) | no tier claimed | — |
| VS Code on Windows, plugin policies through ADMX and the registry | per 0.8 / per 0.8 / per 0.8; per 0.8; nothing claimed until measured | not measured | not measured | not measured | not measured | not measured: no run recorded yet (checklists/vscode-agent-mode.md) | no tier claimed | — |
| Copilot cloud agent, repo hooks | blocks / proceeds, and the tool runs / blocks; T3 except timeout, protected by repo rules only | not measured | not measured | not measured | not measured | not measured: no run recorded yet (the automated matrix); not measured on copilot-cloud-agent: no MCP event: the cloud agent's MCP servers are a repository setting on github.com that the leg cannot write; a maintainer adds the harness echo server there, then the event is added | no tier claimed | — |
| Codex cloud | no command hooks / — / —; T6, plus T1 for network through egress | no command hooks | — | — | — | not measured: Codex cloud runs no command hooks: its cloud orchestration accepts only mcp_tool handlers in a global requirements.toml (learn.chatgpt.com/docs/hooks, read 2026-10-15; recorded). There is no hook to fail. | no tier claimed | — |

16 rows: 0 matches §3, 0 differs from §3, 16 not measured, 0 measured, not claimed.

<!-- guarantees:end -->

## The unknowns the matrix settles

These questions from the review are answered by observation, not assumed. Each answer is recorded in `capabilities.json` (`findings`) with its evidence, or as unverified with the run it waits for:

- whether Claude Code rejects unknown output keys;
- what happens when an exec-form hook fails to spawn;
- whether the Cursor CLI matches the IDE on `failClosed`;
- what Copilot does with `ask` in `-p` mode;
- whether a hook behind a Windows `.cmd` shim runs, and whether its deny holds.

The manual VS Code runs also record whether the Copilot Agent Host on VS Code 1.142 or later loads `policy.d` hooks in a local workspace, and whether a force-enabled test plugin keeps our hook in the Local harness when user settings try to switch it off.
