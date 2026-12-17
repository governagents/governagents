# @governagents/sdk

Talk to the Govern Agents control plane as an agent: signed MCP tool calls, governed HTTP egress, approval wait/retry, and policy dry-run checks. Wrappers for LangChain tools, OpenAI Agents SDK checks and Anthropic tool use carry no framework dependency.

What is decided before it runs: a `callTool` on a tool Govern Agents serves (a registered upstream tool, `up_<32 hex>`) and an `egress` / `fetch` request. A framework's own function tools are not. `asLangChainTool` and `anthropicToolUseMiddleware` forward to `callTool`, so they cover only those tools. `openAiAgentsGuardrail` is a `check` (`policy/check`): a dry run on an upstream tool name that records `tool.check`, raises no approval and executes nothing; it is not an Agents SDK tool-call hook, so do not register it in `inputGuardrails` (`docs/connectors/openai-agents.md`).

```ts
import { GovernAgentsClient } from '@governagents/sdk';

const sy = new GovernAgentsClient({ baseUrl: 'https://app.example.com', tenantSlug: 'acme', agent: { agentId, privateKeyPem } });
const tools = await sy.listTools();
const result = await sy.callTool(tools[0].name, { repo: 'acme/app' }, { waitForApproval: { timeoutMs: 10 * 60_000 } });
const res = await sy.fetch('https://api.github.com/repos/acme/app');  // governed egress, returns a Response
const verdict = await sy.check(tools[0].name, { repo: 'acme/app' }); // { outcome: 'allowed' | 'gated' | 'denied', ... }
```

A gated call throws `ApprovalPendingError` (with the approval id and the retry header) unless `waitForApproval` is set. The approval is single-use, valid 15 minutes after approval. A denial throws `PolicyDeniedError` with the decision id and the policies that fired. Egress can also throw `NotForwardedError` when the request was allowed but the plan does not include forwarding.

With `waitForApproval`, the client follows the one approval the first gated answer named: it long-polls its status (a signed client on `GET /t/{slug}/agent/approvals/{id}?wait=25`, a token client through the MCP method `approvals/wait`) until a person decides or `timeoutMs` passes, then retries the call once with the approval header. That retry's answer is final: the result, `PolicyDeniedError` when the approval was rejected, or `ApprovalPendingError` on the same approval id when it is still pending. `sy.approvalStatus(id, { waitSeconds })` reads one approval directly (`{ id, status, votes, votesRequired, expiresAt, approvedValidUntil, consumed, channelsNotified, consumedByAttempt }`, never an approver's name or email); another principal's approval reads as not found.

The client also provides `delegate()` and `withDelegation()` for signed-agent delegation, `createMessage()` for policy-governed MCP sampling, and `agentCard()` / `sendA2ATask()` for A2A discovery and task delivery through governed egress. `delegate()` requires Ed25519 agent auth. A bearer-token client can use the methods whose routes accept that token, but cannot use signed-agent status polling or mint delegation tokens.

`check()` is a dry run on a registered upstream tool: it records `tool.check`, raises no approval and executes nothing. `callTool()` and the framework wrappers likewise cover only tools Govern Agents serves (registered upstream names such as `up_<32 hex>`), not a framework's local function tools. `openAiAgentsGuardrail` is a policy check, not an Agents SDK tool-call hook; do not register it in `inputGuardrails` (`docs/connectors/openai-agents.md`).

Enroll first: create the agent in the console, then `POST /t/{slug}/mcp/enroll` with the one-time token and `generateAgentKeypair().publicKey`. See `docs/dev/agent-identity.md`.

Publishing this package to npm requires publishing `@governagents/agent-identity` alongside it (or bundling).
