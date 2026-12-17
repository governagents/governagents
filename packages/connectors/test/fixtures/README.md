# Captured hook payloads

`<runtime>/<version>/<event>-<n>.json`: the stdin payloads the real runtimes sent their hooks,
recorded by the live-agent harness's capture hook (`packages/agent-harness/src/capture-hook.ts`) and listed under `payloads` in `../../src/capabilities.json`.

This package is Apache-2.0 and published, so every file here is scrubbed before it is written
(`packages/agent-harness/src/sanitize.ts`): the home directory becomes `~`, the run's workspace
`<workspace>`, OS user names, git emails, host names and model names are removed, known secret
values become `<secret>`, and every `@governagents/policy` detector hit is masked. A payload that
still shows a leak after scrubbing is not written. The capture job also runs
`gitleaks dir` over the directory before anything is uploaded, and a person reads the files
before committing them.

Copilot sends camelCase payloads to its camelCase events and snake_case payloads to their
PascalCase aliases; the harness captures both, and files the PascalCase registrations' payloads as
`pascal.<Event>-<n>.json`, so no two names here differ only by case. VS Code agent mode's
payloads (`copilot-vscode/<VS Code version>-<Copilot Chat version>/`) are captured
by the harness's VS Code leg (`bun src/cli.ts vscode-capture`) or by hand from its checklist, in a
disposable VM, with the same capture hook and scrubbing; the leg names them
`<harness>.<source>.<event>-<n>.json` (`local.user.PreToolUse-1.json`, `agent-host.policy-d.pascal.PreToolUse-1.json`),
and `test/copilot-vscode-fixtures.test.ts` checks every recorded tool name against the `copilot-vscode`
map in `src/hooks/families.ts`.

The directories are written by a `live-harness.yml` run (or, for VS Code, `vscode-capture --record`
or the checklist's `record-fixtures` step) and committed in a PR; no payload here is hand-written. Until the first run, there are none. `test/conformance.test.ts` lists the tool-event
payloads today's adapters cannot parse, as input.

The one file a person writes is `<runtime>/expected-families.json`: the reviewer
who reads new captures before committing them states the tool family (and phase) each one's event
carries, keyed `<version>/<file>`:

```json
{ "fixtures": { "0.162.1/PreToolUse-1.json": { "family": "shell", "phase": "pre" } } }
```

It sits beside the version directories, not in them, because a capture run replaces a version
directory whole. `runHookConformance` (`../../src/conformance.ts`) proves each adapter against
these families through `loadRecordedFixtures` (`../fixtures.ts`), which fails on a capture with no
reviewed family, a review with no capture, and a capture `capabilities.json` does not list.

Two more files a person writes (the corpus equivalence test; see
`docs/dev/connectors.md`, "The same decision through every adapter"):

- `<runtime>/<version>/templates.json`: one payload template per event that carries a kind of
  call, taken from that version's captures (or, until the first capture run, from the
  vendor-documented payloads in `../claude-code-documented-payloads.ts` and
  `../cursor-documented-payloads.ts`), with placeholders for the call. It is not a capture: the
  loaders skip it, and a capture run keeps it when it replaces the version's captures. A template
  that carries the call in another shape says `decisionOnly: true` (Codex's `apply_patch` for a
  Write or Edit, `{{patch}}`): its raw input is compared by decision, not byte for byte.
- `not-expressible.json`: the corpus cases a runtime cannot express because none of its events
  carries that kind of call in any shape, each with its reviewer; valid only for a kind
  `capabilities.json` records as `absent` (`toolEvents`) for that runtime's version.

Codex cloud has no hooks, so no capture: its evidence fixtures are exports, not
stdin payloads. Until the sandbox run of `packages/agent-harness/checklists/codex-cloud.md`, the
tests use exports built from the documented fields with fake values
(`../codex-cloud-documented-exports.ts`). That run saves a scrubbed pull-request export and OTLP
file as `codex-cloud/<date>/pull-request.json` and `codex-cloud/<date>/otlp.ndjson`, read by a person
before they are committed; `codex-cloud` is not a runtime directory, so the capture loaders skip it.
