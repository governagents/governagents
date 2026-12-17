# `@governagents/connectors`

Pure TypeScript definitions and parsers for runtime identity, evidence,
capabilities, installation surfaces and hook payloads. The package itself has
no database or network dependency. Its registry currently contains 14
connector kinds: Claude Code, Cursor, Bedrock AgentCore, LangGraph, OpenAI
Agents, Copilot Studio, n8n, Zapier, Make, Trinity, Codex, Copilot CLI,
Copilot VS Code and Copilot cloud agent.

## Public entry points

- `@governagents/connectors` exports the connector registry and types,
  conformance helpers, evidence parsers, capabilities, installation data,
  guarantee rows and platform-specific policy values.
- `@governagents/connectors/hooks` exports the versioned hook adapters. Hook
  runtimes are narrower than the full connector registry: Claude Code,
  Cursor, Codex, Copilot CLI, Copilot VS Code and Copilot cloud agent.
- `@governagents/connectors/mcp-headers` exports MCP header and parameter
  helpers.
- The package also publishes the `governagents-hook` binary for the connector
  hook entry point.

The connector registry and its public `kind` values are in
[`src/registry.ts`](src/registry.ts) and [`src/types.ts`](src/types.ts).
The [coding agent guides](https://governagents.io/docs/coding-agents) cover setup, and
[`docs/connectors/guarantees.md`](../../docs/connectors/guarantees.md) holds the
measured guarantees. A definition or conformance fixture is not
proof that a vendor runtime or provider has passed live QA.

Run checks with:

```sh
pnpm --filter @governagents/connectors run typecheck
pnpm --filter @governagents/connectors run test
```

The package is Apache-2.0 and depends only on the workspace agent-identity
and policy packages.
