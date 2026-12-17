# Contributing

Thank you for helping. Open an issue to report a bug or suggest a change. For a small fix you can open a pull request straight away. For a larger change, please open an issue first so we can agree on the approach.

## How changes get in

This repository is written from our main project, where the open source parts live beside the hosted service. When we accept a pull request, a maintainer applies it there, and it appears here with the next update. Your name stays on the change.

## Where to help

| If you would like to | Start here | Good to know |
| --- | --- | --- |
| Teach it a dangerous command it misses | [`packages/policy/src/commands`](packages/policy/src/commands) | Add the command, and a harmless one that looks like it, to the tests |
| Add a real accident to the library | [`packages/incidents`](packages/incidents) | Link to a public report. Leave out the name of the company it happened to |
| Support another coding agent | [`packages/connectors/src/kinds`](packages/connectors/src/kinds) | Open an issue first: each agent has its own way of asking a hook |
| Improve the proxy | [`apps/proxy`](apps/proxy) | It stays small: one settings file, no database |
| Improve a guide or an example | [`docs/oss`](docs/oss) | Run every command you write down |

Never used the project before? Run the [examples](docs/oss/examples/README.md), and tell us where you got stuck. That helps more than you might think.

## Before you open a pull request

```sh
pnpm install
pnpm typecheck
pnpm test
```

The same checks run on your pull request. Please add or update a test for what you change. Never put a real password, key or customer detail in an issue, a test or a pull request.

By contributing you agree that your work is licensed under the [Apache License 2.0](LICENSE).

Everyone here follows the [code of conduct](CODE_OF_CONDUCT.md). For a security problem, please follow [SECURITY.md](SECURITY.md) instead of opening an issue.
