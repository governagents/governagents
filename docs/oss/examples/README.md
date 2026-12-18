# Examples

Each example runs on your own computer and needs no account.

## A local tool server behind your own rules

Coding agents reach tools through MCP servers. This example puts the proxy in front of a small one, so you can watch a rule stop a call. The server keeps a few notes in memory, and one of its two tools deletes a note.

You need Docker with Compose.

```sh
git clone https://github.com/governagents/governagents.git
cd governagents/docs/oss/examples/local-tool-server
PROXY_UID=$(id -u) PROXY_GID=$(id -g) docker compose up -d --wait
```

Set up a short command for the next steps:

```sh
TOKEN=change-me   # the agent key in proxy.json
ask() { curl -s -X POST http://localhost:8788/mcp -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$1"; echo; }
```

**1. Ask which tools there are.** Only `list_notes` comes back. Your rules never allow the other one, so the agent does not see it.

```sh
ask '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

**2. Use a tool your rules allow.** The notes come back.

```sh
ask '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes__list_notes","arguments":{}}}'
```

**3. Try to delete a note anyway.** The answer is `denied by policy: my-tools`, and the notes server is never called.

```sh
ask '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"notes__delete_note","arguments":{"id":"1"}}}'
```

**4. Check the record.** All of it is there, the refusal too. The verifier works offline.

```sh
curl -s http://localhost:8788/evidence/bundle > bundle.json
npx governagents-verify bundle.json
```

npm may print a few warnings of its own first. Then the verifier prints `RESULT: integrity verified`. The verifier also says the signer is not trusted: the proxy made a key for this run, and nobody has vouched for it. Set `evidence.signingKeyFile` to keep your own key.

Stop it with `docker compose down`.

### Change the rule

The rules are in [`rules/tools.cedar`](local-tool-server/rules/tools.cedar). The part that blocks deleting is short:

```cedar
forbid(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { resource.name like "delete_*" };
```

To block another tool as well, add it to the last line and keep the first part, so that deleting stays blocked:

```cedar
) when { resource.name like "delete_*" || resource.name == "list_notes" };
```

Then run `docker compose restart proxy && docker compose up -d --wait`. A `forbid` always wins over a `permit`, and a call that no rule permits is blocked. `SwaYantra` in a rule is the product's earlier name.

To record what a rule would block without blocking it yet, set its `mode` to `observe` in [`proxy.json`](local-tool-server/proxy.json).

### Use it with your own tool server

In `proxy.json`, change the address under `upstreams` to your server's, and change `token` to a long random value. Then point your coding agent at `http://localhost:8788/mcp` with that token. For a server that runs on your own computer, not in Docker, use `http://host.docker.internal:<port>/mcp`. On Linux, also add `extra_hosts: ["host.docker.internal:host-gateway"]` to the proxy in `compose.yaml`.

The [quickstart](../quickstart.md) explains every setting, and what the open source proxy does not do.
