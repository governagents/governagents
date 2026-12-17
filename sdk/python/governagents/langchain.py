"""LangChain: wrap a governed tool as a callable the agent can use.

With langchain-core installed this returns a StructuredTool; otherwise a
plain object with `.name`, `.description` and `.run(**kwargs)` so the same
code works in a bare environment.

The wrapped tool is one Govern Agents serves (a registered upstream tool,
`up_<32 hex>`): each call goes through `call_tool` and is decided before the
upstream runs. It cannot wrap a local function, and it passes no argument
schema (docs/connectors/langgraph.md).
"""
import json
from typing import Any, Dict, Optional

from .client import GovernAgentsClient


def _text_of(result: Any) -> str:
    if isinstance(result, dict) and isinstance(result.get("content"), list):
        text = "\n".join(str(c.get("text", "")) for c in result["content"] if isinstance(c, dict))
        if result.get("isError"):
            raise RuntimeError(text or "tool error")
        return text or json.dumps(result)
    return json.dumps(result)


def as_langchain_tool(client: GovernAgentsClient, tool_name: str, name: Optional[str] = None, description: Optional[str] = None, wait_for_approval: Optional[float] = None):
    def run(**kwargs: Any) -> str:
        return _text_of(client.call_tool(tool_name, kwargs, wait_for_approval=wait_for_approval))

    display = name or tool_name
    desc = description or f"Governed Govern Agents tool {tool_name}"
    try:  # pragma: no cover - depends on the optional extra
        from langchain_core.tools import StructuredTool  # type: ignore

        return StructuredTool.from_function(func=run, name=display, description=desc)
    except Exception:
        class PlainTool:
            def __init__(self) -> None:
                self.name = display
                self.description = desc

            def run(self, **kwargs: Any) -> str:
                return run(**kwargs)

            def invoke(self, input: Dict[str, Any]) -> str:
                return run(**(input or {}))

        return PlainTool()
