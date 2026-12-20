# governagents (Python)

Talk to the Govern Agents control plane as an agent. Standard library only: Ed25519 signing is implemented in pure Python (RFC 8032), HTTP goes through `urllib`.

```python
from governagents import GovernAgentsClient, AgentKey, ApprovalPendingError, PolicyDeniedError

key = AgentKey.from_pem(open("agent-key.pem").read())          # PKCS#8 from enrollment, or AgentKey.generate()
sy = GovernAgentsClient("https://app.example.com", "acme", agent_id=AGENT_ID, key=key)

tools = sy.list_tools()
result = sy.call_tool(tools[0]["name"], {"repo": "acme/app"}, wait_for_approval=600)   # seconds
res = sy.egress("GET", "https://api.github.com/repos/acme/app")                          # governed HTTP
verdict = sy.check(tools[0]["name"], {"repo": "acme/app"})                               # dry run
```

A gated call raises `ApprovalPendingError` (approval id + retry header) unless `wait_for_approval` is given (the approval is single-use, valid 15 minutes after approval); a denial raises `PolicyDeniedError` with the decision id and the policies that fired.

With `wait_for_approval` (seconds), the client follows the one approval the first gated answer named: it long-polls its status (a signed client on `GET /t/{slug}/agent/approvals/{id}?wait=25`, a token client through the MCP method `approvals/wait`; each poll is capped at the client's `timeout` minus 5 seconds) until a person decides or the time is up, then retries the call once with the approval header. That retry's answer is final: the result, `PolicyDeniedError` when the approval was rejected, or `ApprovalPendingError` on the same approval id when it is still pending. `sy.approval_status(approval_id, wait=0)` reads one approval directly; another principal's approval raises `GovernAgentsError` with `details["status"] == 404`.

Framework helpers: `governagents.langchain.as_langchain_tool`, `governagents.openai_guardrail.policy_guardrail`. Neither decides a framework's own function tools. `as_langchain_tool` wraps a tool Govern Agents serves (a registered upstream tool, `up_<32 hex>`) and forwards each call to `call_tool` with the arguments as given, which is decided before it runs. Pass the tool's `inputSchema` from `list_tools()` as `input_schema`, so the model knows which arguments it takes. `policy_guardrail` is a `check` (`policy/check`): a dry run that records `tool.check`, raises no approval, executes nothing and accepts only an upstream tool name; it is not an Agents SDK tool-call hook.

The client also exposes `delegate` / `with_delegation` for scoped delegation,
`create_message` for policy-governed MCP sampling, and `agent_card` /
`a2a_send` for A2A discovery and tasks through governed egress. These calls do
not bypass the same policy pipeline.

From a shell (for agents such as Codex cloud whose network reaches only Govern Agents): `python3 -m governagents egress METHOD URL [-H, --header 'Name: value']... [--data TEXT | --data-file PATH] [--approval ID | --wait SECONDS] [--check] [--json]` signs one request with the agent named by `GOVERNAGENTS_URL`, `GOVERNAGENTS_TENANT`, `GOVERNAGENTS_AGENT_ID` and `GOVERNAGENTS_AGENT_KEY` (a PKCS#8 PEM; one line with `\n` escapes is accepted). `-H` and `--header` may be repeated; `--data` and `--data-file` are mutually exclusive, as are `--approval` and `--wait` (`--wait` accepts seconds as a number). The request goes through the egress proxy; the upstream body goes to stdout, the status and decision id to stderr. Exit codes: 0 forwarded, 1 forwarded with an upstream status of 400 or more, 2 denied, 3 waiting for an approval, 4 an error, 5 egress forwarding not in the plan (`governagents/cli.py`).

Install it from a copy of this repository; the package is not on PyPI:

```sh
pip install ./sdk/python                 # the base client
pip install './sdk/python[langchain]'    # with the LangChain helper
```

The base SDK supports Python 3.9 and later. The optional `langchain` extra needs `langchain-core>=1.9.4,<2` on Python 3.11 and later. On Python 3.10 it accepts `langchain-core>=1.6.12,<2`, because newer releases need Python 3.11; those versions bring in `orjson`, which has open security advisories, so prefer Python 3.11 or later with this extra. The base client remains standard-library only.

`requirements.txt` is the hashed dependency-audit snapshot, including the optional extra and build dependencies, resolved with Python 3.14. It does not claim that every possible dependency resolution on every supported Python version has been scanned. Regenerate it after changing `pyproject.toml`:

```sh
pip-compile --all-build-deps --extra langchain --allow-unsafe --generate-hashes --strip-extras --output-file sdk/python/requirements.txt sdk/python/pyproject.toml
```

The repository's dependency gate scans this snapshot and the pnpm lockfile. Tests: `python3 -m unittest discover -s sdk/python/tests`.

The package was called `swayantra` before. `import swayantra`, `python3 -m swayantra` and the `SWAYANTRA_` variables keep working.
