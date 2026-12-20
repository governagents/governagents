"""LangChain: wrap a governed tool as a callable the agent can use.

With langchain-core installed this returns a LangChain tool (a `BaseTool`);
otherwise a plain object with `.name`, `.description`, `.args_schema`,
`.run(**kwargs)` and `.invoke(arguments)` so the same code works in a bare
environment.

The wrapped tool is one Govern Agents serves (a registered upstream tool,
`up_<32 hex>`): each call goes through `call_tool` and is decided before the
upstream runs. It cannot wrap a local function.

Every argument of a call is sent on as it was given. Pass the tool's
`inputSchema` from `client.list_tools()` as `input_schema`, so the model is
told which arguments the tool takes.
"""
import asyncio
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


def as_langchain_tool(client: GovernAgentsClient, tool_name: str, name: Optional[str] = None, description: Optional[str] = None, wait_for_approval: Optional[float] = None, input_schema: Optional[Dict[str, Any]] = None):
    def call(arguments: Dict[str, Any]) -> str:
        return _text_of(client.call_tool(tool_name, arguments, wait_for_approval=wait_for_approval))

    display = name or tool_name
    desc = description or f"Governed Govern Agents tool {tool_name}"
    # LangChain reads "properties" from the schema, and MCP allows a schema without it.
    schema = {"type": "object", "properties": {}, **(input_schema or {})}
    try:
        from langchain_core.tools import BaseTool  # type: ignore

        # A subclass, not StructuredTool.from_function: that one builds the schema from the function's signature, and
        # `**kwargs` there drops every argument. It also replaces an argument that is named `config` or `run_manager`.
        class GovernedTool(BaseTool):
            def _run(self, /, **arguments: Any) -> str:
                return call(arguments)

            async def _arun(self, /, **arguments: Any) -> str:
                return await asyncio.to_thread(call, arguments)

        return GovernedTool(name=display, description=desc, args_schema=schema)
    except Exception:
        class PlainTool:
            def __init__(self) -> None:
                self.name = display
                self.description = desc
                self.args_schema = schema

            def run(self, /, **kwargs: Any) -> str:
                return call(kwargs)

            def invoke(self, input: Dict[str, Any]) -> str:
                return call(dict(input or {}))

        return PlainTool()
