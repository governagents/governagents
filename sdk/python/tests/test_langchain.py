"""The LangChain helper: what the agent asks for is what the governed tool receives.

The plain object is tested everywhere. The LangChain tool is tested where the
optional `langchain` extra is installed, and skipped otherwise.
"""
import asyncio
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governagents import PolicyDeniedError  # noqa: E402
from governagents.langchain import as_langchain_tool  # noqa: E402

try:
    from langchain_core.messages import ToolMessage
    from langchain_core.tools import BaseTool
    from langchain_core.utils.function_calling import convert_to_openai_tool
except ImportError:
    BaseTool = None

TOOL = "up_" + "a" * 32
SCHEMA = {"type": "object", "properties": {"repo": {"type": "string"}, "force": {"type": "boolean"}}, "required": ["repo"]}
# Names that a framework or a wrapper may use for itself.
AWKWARD = {"config": "a", "run_manager": "b", "callbacks": "c", "self": "d", "func": "e", "input": "f", "kwargs": {"g": 1}, "arguments": [1]}


class Client:
    """Records the calls; no network."""

    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def call_tool(self, name, arguments=None, wait_for_approval=None):
        self.calls.append((name, arguments, wait_for_approval))
        if self.error:
            raise self.error
        return {"content": [{"type": "text", "text": "done"}]}


class PlainObject(unittest.TestCase):
    def make(self, client, **options):
        with mock.patch.dict(sys.modules, {"langchain_core": None, "langchain_core.tools": None}):
            return as_langchain_tool(client, TOOL, **options)

    def test_every_argument_reaches_the_tool(self):
        client = Client()
        tool = self.make(client, name="delete_branch", description="Delete a branch", wait_for_approval=5)
        self.assertEqual((tool.name, tool.description), ("delete_branch", "Delete a branch"))
        self.assertEqual(tool.invoke({"repo": "acme/app", "force": True}), "done")
        tool.run(repo="acme/app")
        tool.invoke(AWKWARD)
        tool.run(**AWKWARD)
        tool.invoke({})
        self.assertEqual(client.calls, [(TOOL, sent, 5) for sent in ({"repo": "acme/app", "force": True}, {"repo": "acme/app"}, AWKWARD, AWKWARD, {})])

    def test_input_schema(self):
        self.assertEqual(self.make(Client(), input_schema=SCHEMA).args_schema, SCHEMA)
        self.assertEqual(self.make(Client()).args_schema, {"type": "object", "properties": {}})


@unittest.skipUnless(BaseTool, "needs the optional langchain extra")
class LangChainTool(unittest.TestCase):
    def test_every_argument_reaches_the_tool(self):
        for schema in (SCHEMA, None, {"type": "object"}):
            client = Client()
            tool = as_langchain_tool(client, TOOL, input_schema=schema, wait_for_approval=5)
            self.assertIsInstance(tool, BaseTool)
            self.assertEqual(tool.invoke({"repo": "acme/app", "force": True}), "done")
            self.assertEqual(asyncio.run(tool.ainvoke({"repo": "acme/app"})), "done")
            tool.invoke(AWKWARD)
            asyncio.run(tool.ainvoke(AWKWARD))
            tool.invoke({})
            self.assertEqual(client.calls, [(TOOL, sent, 5) for sent in ({"repo": "acme/app", "force": True}, {"repo": "acme/app"}, AWKWARD, AWKWARD, {})])

    def test_a_call_from_the_model(self):
        client = Client()
        answer = as_langchain_tool(client, TOOL, input_schema=SCHEMA).invoke({"type": "tool_call", "id": "call-1", "name": TOOL, "args": {"repo": "acme/app"}})
        self.assertIsInstance(answer, ToolMessage)
        self.assertEqual((answer.content, answer.tool_call_id), ("done", "call-1"))
        self.assertEqual(client.calls, [(TOOL, {"repo": "acme/app"}, None)])

    def test_the_model_is_told_the_arguments(self):
        tool = as_langchain_tool(Client(), TOOL, name="delete_branch", description="Delete a branch", input_schema=SCHEMA)
        shown = convert_to_openai_tool(tool)["function"]
        self.assertEqual((shown["name"], shown["description"]), ("delete_branch", "Delete a branch"))
        self.assertEqual(shown["parameters"]["properties"], SCHEMA["properties"])
        self.assertEqual(shown["parameters"]["required"], ["repo"])
        self.assertEqual(list(tool.args), ["repo", "force"])

    def test_a_refusal_still_reaches_the_caller(self):
        tool = as_langchain_tool(Client(PolicyDeniedError("denied by policy", "d-1", ["floor"])), TOOL)
        with self.assertRaises(PolicyDeniedError):
            tool.invoke({"repo": "acme/app"})
        with self.assertRaises(PolicyDeniedError):
            asyncio.run(tool.ainvoke({"repo": "acme/app"}))


if __name__ == "__main__":
    unittest.main()
