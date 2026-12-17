"""OpenAI Agents SDK helper: what policy would say about a registered upstream tool call.

    guardrail = policy_guardrail(client)
    verdict = guardrail("up_<32 hex>", {"repo": "acme/app"})
    if verdict["tripwire_triggered"]: ...

The returned dict mirrors GuardrailFunctionOutput: `tripwire_triggered` and
`output_info` (the policy verdict). It is not a tool-call hook. It calls
`policy/check`, a dry run: the server records a `tool.check` decision, raises
no approval and executes nothing, so a gated verdict can only trip your code.
It accepts only a registered upstream tool name (`up_<32 hex>`); any other name,
such as a function tool's, is refused with an error. Agents SDK input guardrails
(`@input_guardrail`) run on the first agent's user input, not on tool calls, so
wrapping this in one does not check tool calls. To have a call decided before
it runs, send it through `client.call_tool` or `client.egress`
(docs/connectors/openai-agents.md).
"""
from typing import Any, Callable, Dict, Optional

from .client import GovernAgentsClient


def policy_guardrail(client: GovernAgentsClient, trip_on_gate: bool = True) -> Callable[[str, Optional[Dict[str, Any]]], Dict[str, Any]]:
    def guardrail(tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        verdict = client.check(tool_name, arguments or {})
        outcome = verdict.get("outcome")
        tripped = outcome == "denied" or (outcome == "gated" and trip_on_gate)
        return {"tripwire_triggered": tripped, "output_info": verdict}

    return guardrail
