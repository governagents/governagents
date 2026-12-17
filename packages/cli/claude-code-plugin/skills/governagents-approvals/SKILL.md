---
name: governagents-approvals
description: What a Govern Agents deny, a pending approval, a change-set approval, a safer alternative and a task scope mean, and how to wait and re-run the exact command. Use when a tool call is denied with a reason that starts with "Govern Agents", "governagents", "swayantra", "governagents: pending_approval" or "swayantra: pending_approval", or when an MCP tool result has status "request_created".
---
<!-- governagents-skill v1: written by `governagents docs agents`; run it again to update this file. -->

# Govern Agents approvals

Govern Agents checks the tool calls in this session against the team's policy. Some calls need a person's approval: a person decides, never the agent, and changing the command does not get around the policy.

## A pending approval

When a call needs approval, the hook holds it while people are asked (in Slack, Microsoft Teams, Telegram, by email or on a phone), and the call continues by itself once someone approves it. If the wait ends first, the call is denied, and the reason's first line is:

```
governagents: pending_approval id=<approval id> status_url=<url> channels=<where people were asked> expires=<when the request expires>
```

An older version writes `swayantra: pending_approval` at the start instead. It means the same.

This means the call did not run and the approval is still pending. Then:

1. Do not rewrite the command to get around it: no other flags, no wrapper (`sh -c`, `bash -c`, `env`, `xargs`), no script file, no split into smaller steps. Only the identical command matches the approval, and a rewritten one is gated again and recorded.
2. Tell the user that the call is waiting for approval: give the approval id, where people were asked (`channels`) and when the request expires (`expires`). Carry on with work that does not depend on the call, or wait.
3. Once it is approved, run exactly the same command again, from the same directory. It runs once: an approval is used by one run and is valid only for a short time after it is approved.
4. After `expires`, re-running the command asks again.

The status URL is for the Govern Agents hook and the `governagents mcp` bridge, which sign their requests. A browser cannot open it and you do not need to: the hook checks it for you.

## Trying a held change on a copy

When the held call is a Terraform change, a Postgres migration or a Kubernetes apply, you can try it on a disposable copy while it waits, so the approver sees what it does before deciding. Use the approval id from the pending line and run, from the same directory:

- Terraform: `governagents copy terraform --approval <approval id> [--dir <dir>]` (a plan only; it sends resource addresses and actions)
- A Postgres migration: `governagents copy postgres --approval <approval id> -- <the migration command>` (the command runs against a disposable copy of the database)
- Kubernetes manifests: `governagents copy kubernetes --approval <approval id> --source <credential source> -f <file>` (a server-side dry run; Secrets are left out)

This never runs the real change and never approves it: the approver sees the result on the change-review card and still decides. The copy must be of the held change (a Postgres copy for a held migration, a Terraform plan for a held Terraform change), one copy of an approval runs at a time, and Govern Agents' policy may hold or refuse a copy like any other call. `unavailable` means no copy could be made; it is not a pass. Do not change the command to make the copy pass. If the command says this machine has an agent per runtime, add `--runtime <runtime>` with the runtime you run in.

## MCP tools

A governed MCP tool call that needs approval returns an error result whose `structuredContent.status` is `request_created`, with `approvalId`, `statusUrl`, `channels` and `expiresAt`, and the same first line in its text. A client signed in with a token reads the status with the MCP method `approvals/status` and the approval id. The rule is the same: once it is approved, make the identical call again, with the same arguments.

## A change-set approval

An approver can approve a set of changes for a limited time, 30 minutes by default: then the commands it names (the tests or the build, for example) run without asking again, as long as the files they are bound to stay unchanged. Changing a bound file, adding a file, or another target or branch ends it, and the next run asks again. It never covers critical risks, production targets, sending secrets over the network, or commands it does not name.

## A safer alternative

When a call is held or denied, the reason may end with a line that starts `Safer alternative`: a dry run, a preview, the same action against staging, or a narrower delete (moving the files to `.swayantra-trash/` in the workspace). Govern Agents already checked that variant against the same policy, and it is allowed now. You may run that exact command on your own and carry on, for example to see what a change would do before asking for the real one. It is checked again like any other call, so changing it makes it an ordinary command that may be held. It does not run the held command: if the user still needs the original, it waits for its approval as above.

## A task scope

A session can be bound to a GitHub issue or pull request: its repository, its branch and the environments it may touch. A call outside them (another repository, another branch, a production target the task does not include) waits for an approver, with a reason that names the task. Stay on the task's branch, and ask the user before working outside it. Credentials issued for the task stop working when the pull request is merged or closed.

## Permanent deletion

Deleting data for good (dropping a database or table, deleting a bucket, a repository, a Kubernetes namespace or cloud resources, destroying infrastructure) waits for a person's approval by default; some teams require two. Data under a legal hold can never be deleted: that deny is final. When a team allows a deletion to run on its own, the reason may say `Govern Agents safety net: back up first`: take that backup or trash step before you delete.

## A deny

A reason that says a call was denied by policy, or that its approval was rejected, is final for that command: do not retry it or work around it. Tell the user the reason and ask how to proceed.
