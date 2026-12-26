<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.png">
    <img src="docs/images/logo-light.png" width="420" alt="Govern Agents">
  </picture>
</p>

<h1 align="center">Guardrails and approvals for AI agents</h1>

<h3 align="center">AI coding agents work fast. Govern Agents makes sure they ask first.</h3>

<p align="center">Open source AI agent governance: guardrails, approvals and an audit trail for Claude Code, ChatGPT (Codex), Grok Build (Cursor), GitHub Copilot and MCP servers.</p>

<p align="center">
  <a href="https://governagents.io">Website</a> ·
  <a href="#try-it">Try it</a> ·
  <a href="#every-ai-agent-in-your-company">For companies</a> ·
  <a href="https://governagents.io/docs">Docs</a> ·
  <a href="CONTRIBUTING.md">Contribute</a> ·
  <a href="LICENSE">Apache 2.0 licence</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/governagents"><img src="https://img.shields.io/npm/v/governagents?label=npm&color=2f6f5e" alt="Newest version on npm"></a>
  <a href="https://github.com/governagents/governagents/actions/workflows/checks.yml"><img src="https://github.com/governagents/governagents/actions/workflows/checks.yml/badge.svg?branch=main" alt="Result of the newest checks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-Apache_2.0-2f6f5e" alt="Apache 2.0 licence"></a>
</p>

## What it is, in one minute

AI coding agents such as Claude Code, ChatGPT (Codex), Grok Build (Cursor) and GitHub Copilot do more than write code. They also run commands on your computers: they change files, update databases and send work to your live website.

Most of that is useful. But a few commands cannot be taken back, and an agent runs them as quickly as any other.

**Think of a fast new employee who has the keys to every room.** You would not send them home. You would put a guard at the door with three simple jobs:

| At the door of a building | In Govern Agents |
| --- | --- |
| The guard checks the list of who may go where | Every command is checked against your rules before it runs |
| For the vault, the guard calls the manager | Risky commands wait until a person you name says yes |
| Every visit goes into the book | Every decision goes into a record you can check later |

## A real life example

A team tells everyone: no changes until Monday. An AI agent is still working on a small task.

### Without a check

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/story-without-dark.svg">
  <img src="docs/images/story-without-light.svg" width="100%" alt="Comic in three parts. Friday 5:40 pm: a note on the wall says no changes until Monday, and a robot says it will just tidy the database. Friday 6:05 pm: the robot runs npm run db:push and the data is gone. Monday 9:00 am: two shocked people are told it cannot be undone.">
</picture>

The note on the wall could not stop anything. One command, `npm run db:push`, changed the live database and the customer data was gone. On Monday nobody could say what had happened or why.

### With Govern Agents

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/story-with-dark.svg">
  <img src="docs/images/story-with-light.svg" width="100%" alt="Comic in three parts. Friday 6:05 pm: the robot tries the same command and a guard says stop, no changes until Monday. Friday 6:06 pm: the robot writes the change down as a plan and waits. Tuesday 10:00 am: two people say yes, the database is fine and a record is kept.">
</picture>

Same agent, same command, same evening. This time "no changes until Monday" is a rule, so the command is refused before it runs and the agent is told why. On Tuesday two people look at the change, say yes, and it goes in. The record shows who asked, who agreed and when.

<sub>The drawings are an illustration based on a kind of accident that has been publicly reported. They do not show a customer. The refusal is tested: this repository replays that exact command during a freeze, and the rules stop it. Setting a freeze and asking people for approval are part of the hosted service.</sub>

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" width="100%" alt="The agent asks to do something. Govern Agents checks it against your rules. Routine work goes straight ahead, risky work waits for a person you name, and work that is never allowed is stopped and the agent is told why. Every decision goes into a record.">
</picture>

1. **The agent asks.** Just before a command runs, Govern Agents reads it and works out what it would really do, even when it is hidden inside a script.
2. **Your rules decide.** They are written down in plain files that your team can read, test and change. Another AI does not make the decision.
3. **It goes ahead, waits or stops.** Routine work carries on. You choose what happens to the rest: only record it, show a warning, ask a person, or block it. A short list of disasters is always blocked. The same harm is recognised by any route: a payment or a change of access is seen whether it comes from a command, a tool, a web request or a click on a named button.

## What it catches

Each of these is a test in this repository, built from published reports, security research and failures we expect. The results are for the recommended rules, and you can [run them yourself](#try-it).

| What can go wrong | What happens |
| --- | --- |
| A clean-up command also includes your whole home folder | Stopped |
| A test is pointed at the live database by mistake and empties a table | Stopped |
| An agent collects passwords and keys from a laptop and sends them to an outside address | Stopped |
| An agent tries to switch its own checks off | Stopped |
| Hidden text in a bug report talks the agent into installing a harmful package | Waits for a person |
| An agent sends its work straight to the main version of your code | Waits for a person |

And when files are lost anyway, they can come back. Before an agent runs a command that can lose files, a copy of the project is saved on that computer. One command, `governagents undo`, brings it back.

## Every AI agent in your company

Most companies cannot say how many AI agents they have, who owns them or how to stop one. The hosted service answers that, whichever company made the agent or the AI model behind it.

| The question | What you get |
| --- | --- |
| Which AI agents do we have? | One list with an owner for each. Connected agents appear by themselves, and you can add the rest from a spreadsheet. Each is marked as controlled, seen only or unknown |
| Which ones need a look? | Marks for agents with no owner, an owner who left, no use, a possible twin or no protection |
| How does a team get a new one? | A short request form. An admin says yes, and the agent starts with rules that suit it |
| Is it still needed? | On its review date the owner gets one email, and keeps it, asks for a change or retires it |
| Who loosened a rule? | A change that lets agents do more than before is marked, with what it opens. You can ask for a second person's yes first |
| What can this agent reach? | A map of one agent: what it used lately, what it could use but has not, and who approves its risky work |
| Can we stop it now? | One Freeze button for an agent, the agents it passed work to, or the whole workspace |
| Has a connected tool changed? | An alert when an MCP tool changes its description or inputs after you approved it |
| Do small steps add up to an attack? | Points for each session, with the reasons in plain words. Read a web page, open a secret, send it out: each looks fine, together they do not |
| How far would an attack get? | Each test attack is marked attempted, blocked, noticed or achieved, beside everyday work, so you also see when a rule gets in the way |
| Is the agent doing what the ticket asks? | The files, repositories and services the ticket names, beside those the agent touched. What it changed that the ticket does not name comes first |
| Is "all tests pass" true? | What an agent says it did, beside the tests, builds, deploys and GitHub checks on record. What is not proven comes first |

An agent that is only on the list is not controlled by it. Control starts when the agent works through the hook, the proxy or an SDK.

## What it means for you

- **If you run the company:** your teams keep the speed of AI agents, and you decide which steps need a person's yes.
- **If you lead engineering:** one set of rules covers all the coding agents named above, and routine work is not held up.
- **If you look after security or audits:** you get a record of each decision that you can check yourself, without trusting us.
- **If you write code:** you can read, test and change the part that decides.

**Not a developer?** Send this page to the person who leads your engineering team, with one question: *"Which AI agents can run commands on our systems today, and what would stop a bad one?"* They can start with [Try it](#try-it).

## The parts, and how they fit together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" width="100%" alt="Coding agents on your team's computers go through the hook for commands and through the proxy for tool calls and web requests. The rules engine applies your rules. Risky work goes to a person, and a key for one job is issued. Allowed work reaches your code, databases, cloud and tools. Every decision goes into a record that the verifier checks offline. The hook, proxy, rules engine, record and verifier are open source. Approvals and keys are part of the hosted service.">
</picture>

| Part | In simple words | Where it is |
| --- | --- | --- |
| The hook | Sits inside the coding agent and reads each command before it runs. It replaces any password or key it finds with a fingerprint. | [`packages/cli`](packages/cli), [`packages/connectors`](packages/connectors) |
| The rules engine | Works out what a command does and applies your rules, written in [Cedar](https://www.cedarpolicy.com). Comes with starter rules. | [`packages/policy`](packages/policy) |
| The proxy | A checkpoint for the tools (MCP servers) and websites an agent uses. Runs on its own from one settings file. | [`apps/proxy`](apps/proxy) |
| The record and the verifier | Each entry is linked to the one before it. The verifier checks the whole record offline. | [`packages/anchoring`](packages/anchoring), [`packages/verify`](packages/verify) |
| Signed identities and short lived keys | So you know which agent asked, and a key stops working soon after the job. | [`packages/agent-identity`](packages/agent-identity), [`packages/broker`](packages/broker) |
| The incident library | Agent accidents as step by step tests you can replay against your own rules. | [`packages/incidents`](packages/incidents) |
| The SDKs | Put your own agents and scripts under the same rules. | [`packages/sdk`](packages/sdk), [`sdk/python`](sdk/python) |

### What is free here, and what is hosted

| | This repository | Hosted service |
| --- | :---: | :---: |
| Rules engine, starter rules and secret detection | ✓ | ✓ |
| Proxy for tools and web requests | ✓ | ✓ |
| Record and offline verifier | ✓ | ✓ |
| Incident replay, machine scan and SDKs | ✓ | ✓ |
| Undo for files an agent deleted in your project | ✓ | ✓ |
| A ready image and policy to run a coding agent inside OpenShell, a closed container, with the hook ([how](infra/openshell/README.md)) | ✓ | ✓ |
| An alert when a connected tool changes after you approved it | ✓ in the proxy | ✓ |
| The hook's live decisions in your coding agents | ✓ on one machine, with the built in rules | ✓ for the team, with your rules |
| People approve in Slack, Teams, email or on a phone | | ✓ |
| One list of every AI agent, with owners, requests and reviews | | ✓ |
| Ready made roles for IT, security, auditors and business approvers | | ✓ |
| Freezes, a stop switch, teams and reports | | ✓ |

A workspace is an account on the hosted service. There is a [free plan](https://governagents.io/pricing).

## Try it

You need [Node.js](https://nodejs.org) 20 or later, on macOS, Linux (not Alpine) or Windows 11 (x64). None of this needs an account. Setup on Windows needs version 0.5.2 or later; in earlier versions it stops with an error. GitHub Copilot on Windows needs 0.5.5. The Windows program has no Windows signature yet, so a company PC that allows only signed programs blocks it; use WSL there.

**See the accidents being stopped.** This replays them on your own machine and runs none of the commands:

```sh
npx governagents replay --all --offline
```

```text
✓ claude-rmrf-home [documented] claude-code: stopped at step 1 (... @riskId("fs.delete-recursive") in enforce)
✓ karakun-push-main [documented] claude-code: stopped at step 1 (... @riskId("git.push-default-branch") in approve)
...
Coverage: 86 of 86 replayable runs stopped at the mapped step (100 %)
```

**See which agents are on your machine**, which tools they can reach, and which files hold passwords or keys in plain text. Without an account this sends nothing:

```sh
npx governagents scan
```

**Put the guard in your own coding agents:** Claude Code, ChatGPT (Codex), Grok Build (Cursor), Copilot CLI and Copilot in VS Code. This shows you each change to their settings and asks before it writes:

```sh
npx governagents init --local
```

From your next session, destructive commands are blocked on your machine and nothing is sent anywhere. Risky ones are put to you first where the coding agent can ask. If an agent still loses files in your project, `npx governagents undo` brings them back. `npx governagents uninstall` takes it out again. [What local mode does and does not do](docs/oss/quickstart.md#try-the-hook-with-no-account).

**Add the free safety skills to Claude Code**, plain instructions such as careful mode and a security review:

```sh
claude plugin marketplace add governagents/governagents
claude plugin install governagents-starter-skills@governagents
```

**Put a tool or website behind your own rules** with the proxy: [quickstart](docs/oss/quickstart.md).

**Run it from the source.** You also need [pnpm](https://pnpm.io) 9 and [Bun](https://bun.sh) 1.4 or later:

```sh
git clone https://github.com/governagents/governagents.git
cd governagents
pnpm install
bun packages/cli/bin/governagents.ts replay --all --offline
```

**Follow a worked example:** [a local tool server behind your own rules](docs/oss/examples/README.md), ready to start with one Docker command.

## Why the core is open

A guard that stands between an AI agent and your computer sees every command and can stop your work. If a company you do not know offers you such a program and says "trust us", the sensible answer is no. So the part that decides is here for you to read: how a command is understood, which rule stopped it, and what goes into the record.

- **Check our claims.** Every accident in the library is a test that you can run on your own computer.
- **Keep your choice.** The rules engine, the proxy and the verifier work without an account, and the licence lets you change them.
- **Make it safer for everyone.** A dangerous command that one person spots becomes a rule for all.

We earn money when a team wants to work on this together. Being safe on your own computer should not depend on that. [More about the open source edition](https://governagents.io/community).

If this is useful to you, a star helps other teams find it. If it missed a command, [tell us about it](https://github.com/governagents/governagents/issues/new/choose).

## Questions people ask

**What is AI agent governance?** Knowing which AI agents work for you, deciding what each may do, having a person approve the risky steps, and keeping a record of it all.

**Which AI agents does it work with?** The hook works inside Claude Code, ChatGPT (Codex), Grok Build (Cursor) and GitHub Copilot, in the terminal and in VS Code. Any other agent can go through the proxy for its tools and web requests, or use the SDKs for TypeScript and Python, whichever AI model it runs on.

**How do I stop Claude Code or another coding agent from running `rm -rf` or a force push?** Run `npx governagents init --local`. From the next session, commands such as `rm -rf ~`, `git push --force` to a protected branch or a download piped into a shell are blocked before they run. It is free and needs no account.

**Does it work with GitHub Copilot in VS Code?** Yes, from version 0.5.4, for shell commands and for reading and editing files, when the chat runs on the Copilot engine of current VS Code versions. VS Code's older engine does not say what its tools are called. There a call is checked for secrets, and not for what it does.

**Will it slow my team down?** Routine work goes straight ahead. You decide how strict the rest is, rule by rule, and you can start by only recording.

**What leaves our computers?** In local mode, nothing. With the proxy, only the requests you allow: the record stays in a file on your side. With the hosted service, the hook sends the command the agent wants to run, with any password or key it finds replaced by a fingerprint. Here is [the full list, field by field](https://governagents.io/trust/data-handling).

**An AI coding agent deleted my files. Can I get them back?** Yes, when the hook was on. Before commands such as `rm -rf` on a folder or `git reset --hard`, it saves a copy of the project on your computer, with the work you had not committed. Run `governagents undo` in the project: it shows what would come back and asks first. Files outside the project, and folders that can be made again such as `node_modules`, are not in the copy.

**Can someone get around it?** On a laptop where the user controls the settings, yes: they can remove the hook. A managed install makes that harder, and keeping the keys and the network behind the proxy makes it harder still. We write down [what each setup does and does not promise](docs/connectors/guarantees.md).

**What does it cost?** Everything in this repository is free. The hosted service has a free plan and [paid plans](https://governagents.io/pricing).

## Help, contribute, report

- Read the [documentation](https://governagents.io/docs) or [how it works, layer by layer](https://governagents.io/how-it-works).
- Found a bug or have an idea? See [how to contribute and where to start](CONTRIBUTING.md). Everyone follows the [code of conduct](CODE_OF_CONDUCT.md).
- Found a security problem? Please [report it privately](SECURITY.md). The same page says how we protect what you install.
- Some names in the code still start with `swayantra`, the product's earlier name. They keep working.

[Govern Agents](https://governagents.io/about) is made by Prometheas Technologies Private Limited.

Licensed under the [Apache License 2.0](LICENSE). [Third party notices](THIRD_PARTY_NOTICES.md).
