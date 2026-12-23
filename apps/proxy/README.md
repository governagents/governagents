# `@governagents/proxy`

The open-source, single-tenant proxy runs an MCP server and governed HTTP
egress from a JSON configuration file. It evaluates Cedar policies, accepts
signed agent requests (or an optional configured local bearer token), applies
secret redaction, and writes a hash-chained JSONL evidence log that
`governagents-verify` can check offline. It has no database.

This is not the hosted control plane: the proxy does not provide approvals,
multi-tenant administration, TSA/Rekor anchoring, the credential broker,
delegation chains, anomaly detection or compliance packets. In this proxy,
`approve` mode does not create a human approval; it is treated as `enforce`.
Use the control plane when an action must wait for an approver.

## Run

From this repository:

```sh
bun apps/proxy/src/main.ts --config ./governagents-proxy.json
```

The default listener port is `8788`; `--port` or `PORT` can change it. The
default config path is `./governagents-proxy.json`, overridable with `--config` or
`GOVERNAGENTS_PROXY_CONFIG`. See [the OSS quickstart](../../docs/oss/quickstart.md)
for a complete minimal configuration, a governed call and offline evidence
verification.

The local routes are `/mcp`, `/egress`, `/healthz`, `/policies`,
`/policies/reload`, `/evidence/bundle` and `/evidence/public-key`. Egress uses
the shared destination guard, rejects redirects, and connects to vetted
addresses. Its size limits come from the config file:
`egress.maxRequestBodyBytes` (a larger request body answers 400 naming the
setting) and `egress.maxResponseBytes` (a larger response is cut to it and
marked `truncated`), 5 MiB each by default. The evidence log uses canonical hash version 2; its receipt is
self-attested with the proxy signing key. Configure `evidence.signingKeyFile`
to retain a stable key across restarts. A TSA is a control-plane feature.

A delete, a merge or a payment can take effect even when no answer comes back.
When such a call was sent and got no usable answer, the reply says so with
`outcomeUnknown`, tells the agent to look first, and the evidence entry is
marked. The proxy never sends a call a second time itself.

`/policies/reload` only re-compiles the policies already in force and cannot
change them. To limit who can trigger it, set
`reloadToken` in the config file (or `GOVERNAGENTS_PROXY_RELOAD_TOKEN`): the
reload then needs `Authorization: Bearer <reloadToken>` and answers 401
without it. Without a token it works as before and logs a warning.

A connected tool can change its description or inputs after you started using
it. The proxy saves what each tool said the first time in
`tool-definitions.json`, beside the evidence log, and compares later lists with
it. By default a change is a warning in the log and an entry in the evidence,
and calls still run. All settings are optional:

```json
"toolChanges": { "onChange": "hold", "checkMinutes": 5, "file": "./tool-definitions.json" }
```

With `"hold"`, calls to a changed tool are refused until you approve the
change, and agents keep reading the approved text. `checkMinutes` is how often
a tool in use is compared again; `0` compares on every call. To read both texts
and accept the new one, run these on the machine that holds the proxy's files:

```sh
bun apps/proxy/src/main.ts --config ./governagents-proxy.json tool-changes
bun apps/proxy/src/main.ts --config ./governagents-proxy.json approve-tool <upstream>__<tool>
```

With the container image, in the folder that holds the configuration:

```sh
docker run --rm -v "$PWD:/data" ghcr.io/governagents/governagents-proxy:latest --config /data/governagents-proxy.json tool-changes
```

The proxy cannot tell that a tool was harmful from the first time it saw it, and
a server that does not answer never stops a call.

Optional hybrid mode pulls signed policy bundles from the control plane and
pushes local evidence. Configure and pin the control plane bundle public keys
in `controlPlane.bundlePublicKeys`; a missing or unusable key prevents startup.
After a restart the proxy re-applies the bundle it saved, also one that expired
meanwhile (marked stale on `/healthz` and in the log), until a fresh one
arrives. Hybrid mode does not add approval handling.

Run checks with:

```sh
pnpm --filter @governagents/proxy run typecheck
pnpm --filter @governagents/proxy run test
```

Package source: `apps/proxy/src/`. License: Apache-2.0.
