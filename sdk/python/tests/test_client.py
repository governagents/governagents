"""The Python SDK against a stub control plane.

`wait_for_approval` long-polls the one approval it was given
(``GET /t/{slug}/agent/approvals/{id}?wait=...`` signed, or MCP ``approvals/wait``
for a token client), then retries the call once with the approval header. It never
adopts a second pending id, even when the stub hands out a new one on every
un-approved call.
"""
import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governagents import AgentKey, ApprovalPendingError, NotForwardedError, PolicyDeniedError, GovernAgentsClient, GovernAgentsError, pending_approval_of, verify_signed  # noqa: E402
from governagents.langchain import as_langchain_tool  # noqa: E402
from governagents.openai_guardrail import policy_guardrail  # noqa: E402

KEY = AgentKey.generate()
AGENT = "agent-py"
SEEN = []
STATE = {"polls": 0, "next_gate": 9}
# What each approval reads as on the next status poll ("pending" until a test decides it).
DECIDED = {}
STATUS_POLLS = []
LOCK = threading.Lock()


def status_of(approval_id):
    state = DECIDED.get(approval_id, "pending")
    return {"id": approval_id, "status": state, "votes": 1 if state == "approved" else 0, "votesRequired": 1, "expiresAt": "2099-01-01T00:00:00.000Z", "approvedValidUntil": None, "consumed": False, "channelsNotified": ["slack"], "consumedByAttempt": None}


def decide_later(approval_id, state, delay=0.15):
    threading.Timer(delay, lambda: DECIDED.__setitem__(approval_id, state)).start()


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        headers = {k.lower(): v for k, v in self.headers.items()}
        # the signature covers the path without the query string, and an empty body
        ok = verify_signed(KEY.public_key, AGENT, "GET", parts.path, b"", headers)
        prefix = "/t/acme/agent/approvals/"
        if not parts.path.startswith(prefix):
            return self._json(404, {"error": "not-found"})
        approval_id = parts.path[len(prefix):]
        wait = parse_qs(parts.query).get("wait", [None])[0]
        with LOCK:
            STATUS_POLLS.append({"id": approval_id, "wait": wait, "via": "agent-route", "verified": ok})
        if not approval_id.startswith("apr-"):
            return self._json(404, {"error": "not-found", "message": "approval not found"})
        if approval_id not in DECIDED and wait:
            time.sleep(0.03)
        return self._json(200, status_of(approval_id))

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        raw = self.rfile.read(length)
        headers = {k.lower(): v for k, v in self.headers.items()}
        ok = verify_signed(KEY.public_key, AGENT, "POST", self.path, raw, headers)
        SEEN.append({"path": self.path, "verified": ok, "approval": headers.get("x-swayantra-approval")})
        body = json.loads(raw)
        if self.path.endswith("/egress"):
            if "evil" in body["url"]:
                return self._json(403, {"error": "denied-by-policy", "message": "denied by policy: egress", "decisionId": "d-e", "policies": ["egress"]})
            if "unforwarded" in body["url"]:  # Plan without egress forwarding
                return self._json(200, {"outcome": "allowed", "forwarded": False, "message": "egress forwarding is not included in this plan; the request was not sent", "decisionId": "d-nf", "wouldDeny": False, "entitlement": {"code": "egress_forwarding_not_included", "feature": "egress.forwarding"}})
            if body["method"] == "DELETE" and not headers.get("x-swayantra-approval"):
                return self._json(202, {"error": "approval-required", "message": "approval required", "decisionId": "d-g", "pendingApprovalId": "apr-1"})
            return self._json(200, {"decisionId": "d-ok", "responseHash": "h", "wouldDeny": False, "response": {"status": 200, "headers": {}, "body": '{"pong":true}', "bodyEncoding": "utf8", "truncated": False, "bytes": 13}})
        method = body["method"]
        rid = body["id"]
        if method in ("approvals/wait", "approvals/status"):
            params = body["params"]
            with LOCK:
                STATUS_POLLS.append({"id": params["approvalId"], "wait": params.get("wait"), "via": "mcp", "verified": ok})
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": status_of(params["approvalId"])})
        if method == "tools/call" and body["params"]["name"] == "gw__wait":
            approval = headers.get("x-swayantra-approval")
            if approval and DECIDED.get(approval) == "approved":
                return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ran with {approval}"}]}})
            if approval and DECIDED.get(approval) == "rejected":
                return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "denied: a person rejected this exact request; change the request or retry after the rejection cooldown", "data": {"decisionId": "d-r", "policies": []}}})
            if not approval:
                approval = f"apr-{STATE['next_gate']}"
                STATE["next_gate"] += 1
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "held"}], "_meta": {"approvalRequired": True, "pendingApprovalId": approval, "decisionId": f"d-{approval}"}}})
        if method == "tools/call" and body["params"]["name"] in ("gw__new", "gw__sconly"):
            # The request_created result (isError, structuredContent), with or without the older _meta
            approval = headers.get("x-swayantra-approval")
            if approval and DECIDED.get(approval) == "approved":
                return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ran with {approval}"}]}})
            if not approval:
                approval = f"apr-{STATE['next_gate']}"
                STATE["next_gate"] += 1
            sc = {"status": "request_created", "approvalId": approval, "statusUrl": f"/t/acme/agent/approvals/{approval}", "statusMethod": "approvals/status", "channels": ["slack"], "expiresAt": "2026-10-16T12:00:00.000Z", "votesRequired": 1, "decisionId": f"d-{approval}"}
            result = {"content": [{"type": "text", "text": f"swayantra: pending_approval id={approval} status_url=/t/acme/agent/approvals/{approval} channels=slack expires=2026-10-16T12:00:00.000Z\nWaiting for approval."}], "isError": True, "structuredContent": sc}
            if body["params"]["name"] == "gw__new":
                result["_meta"] = {"approvalRequired": True, "pendingApprovalId": approval, "decisionId": f"d-{approval}"}
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": result})
        if method == "tools/list":
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "gw__t1", "description": "one", "inputSchema": {}}]}})
        if method == "policy/check":
            name = body["params"]["name"]
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"outcome": "denied" if name == "gw__bad" else "gated" if name == "gw__gate" else "allowed", "reason": "x", "decisionId": "d", "policies": [], "dataClasses": [], "wouldDeny": False, "mode": "observe"}})
        if method == "tools/call":
            name = body["params"]["name"]
            if name == "gw__bad":
                return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "denied by policy: no-irreversible", "data": {"decisionId": "d-x", "policies": ["no-irreversible"]}}})
            if name == "gw__gate":
                if headers.get("x-swayantra-approval") == "apr-9" and STATE["polls"] >= 2:
                    return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "done after approval"}]}})
                STATE["polls"] += 1
                return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "held"}], "_meta": {"approvalRequired": True, "pendingApprovalId": "apr-9", "decisionId": "d-9"}}})
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ran {name} with {json.dumps(body['params']['arguments'], sort_keys=True)}"}]}})
        return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})

    def _json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Stub)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.client = GovernAgentsClient(f"http://127.0.0.1:{cls.server.server_port}", "acme", agent_id=AGENT, key=KEY)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_signed_list_call_check_and_denial(self):
        self.assertEqual(self.client.list_tools()[0]["name"], "gw__t1")
        result = self.client.call_tool("gw__t1", {"a": 1})
        self.assertEqual(result["content"][0]["text"], 'ran gw__t1 with {"a": 1}')
        self.assertEqual(self.client.check("gw__bad")["outcome"], "denied")
        self.assertTrue(all(s["verified"] for s in SEEN))
        with self.assertRaises(PolicyDeniedError) as ctx:
            self.client.call_tool("gw__bad")
        self.assertEqual(ctx.exception.policies, ["no-irreversible"])

    def test_gated_call_raises_by_default(self):
        with self.assertRaises(ApprovalPendingError) as ctx:
            self.client.call_tool("gw__gate")
        self.assertEqual(ctx.exception.approval_id, "apr-9")

    def test_both_result_shapes_structured_content_first(self):
        # The new shape, with and without the _meta fields older SDKs read
        for tool in ("gw__new", "gw__sconly"):
            expected = f"apr-{STATE['next_gate']}"
            with self.assertRaises(ApprovalPendingError) as ctx:
                self.client.call_tool(tool)
            self.assertEqual(ctx.exception.approval_id, expected)
            self.assertEqual(ctx.exception.decision_id, f"d-{expected}")
            self.assertEqual(ctx.exception.pending, {"status": "request_created", "approvalId": expected, "statusUrl": f"/t/acme/agent/approvals/{expected}", "statusMethod": "approvals/status", "channels": ["slack"], "expiresAt": "2026-10-16T12:00:00.000Z", "votesRequired": 1, "decisionId": f"d-{expected}"})
        # the older shape still works
        with self.assertRaises(ApprovalPendingError) as ctx:
            self.client.call_tool("gw__gate")
        self.assertEqual(ctx.exception.approval_id, "apr-9")
        self.assertEqual(pending_approval_of({"content": [], "_meta": {"approvalRequired": True, "pendingApprovalId": "apr-9", "decisionId": "d-9"}})["approvalId"], "apr-9")
        self.assertIsNone(pending_approval_of({"content": [{"type": "text", "text": "ok"}]}))
        self.assertIsNone(pending_approval_of({"content": [], "isError": True, "structuredContent": {"status": "failed"}}))
        self.assertIsNone(pending_approval_of(None))
        # waiting: the one approval, then the identical call again with the header
        first = f"apr-{STATE['next_gate']}"
        decide_later(first, "approved")
        done = self.client.call_tool("gw__sconly", wait_for_approval=10, poll_interval=0.02)
        self.assertEqual(done["content"][0]["text"], f"ran with {first}")

    def _mcp_calls(self):
        return [s for s in SEEN if s["path"].endswith("/mcp")]

    def test_wait_long_polls_one_approval_then_retries_once(self):
        calls_before = len(self._mcp_calls())
        polls_before = len(STATUS_POLLS)
        first = f"apr-{STATE['next_gate']}"
        decide_later(first, "approved")
        done = self.client.call_tool("gw__wait", wait_for_approval=10, poll_interval=0.02)
        self.assertEqual(done["content"][0]["text"], f"ran with {first}")
        # the first call and exactly one retry, which carries the approval id
        self.assertEqual([c["approval"] for c in self._mcp_calls()[calls_before:]], [None, first])
        polls = STATUS_POLLS[polls_before:]
        self.assertGreaterEqual(len(polls), 1)
        # one approval id throughout: it never adopted another pending id
        self.assertEqual({p["id"] for p in polls}, {first})
        self.assertTrue(all(p["via"] == "agent-route" and p["verified"] and 0 < int(p["wait"]) <= 25 for p in polls))

    def test_rejected_approval_ends_the_wait_with_the_reason(self):
        approval = f"apr-{STATE['next_gate']}"
        decide_later(approval, "rejected", 0.1)
        with self.assertRaises(PolicyDeniedError) as ctx:
            self.client.call_tool("gw__wait", wait_for_approval=10, poll_interval=0.02)
        self.assertIn("rejected", str(ctx.exception))

    def test_timeout_retries_once_and_stays_on_the_same_approval(self):
        calls_before = len(self._mcp_calls())
        approval = f"apr-{STATE['next_gate']}"
        with self.assertRaises(ApprovalPendingError) as ctx:
            self.client.call_tool("gw__wait", wait_for_approval=1.2, poll_interval=0.05)
        self.assertEqual(ctx.exception.approval_id, approval)
        self.assertEqual([c["approval"] for c in self._mcp_calls()[calls_before:]], [None, approval])

    def test_token_client_waits_through_mcp_approvals_wait(self):
        client = GovernAgentsClient(f"http://127.0.0.1:{self.server.server_port}", "acme", token="swy_x")
        polls_before = len(STATUS_POLLS)
        approval = f"apr-{STATE['next_gate']}"
        decide_later(approval, "approved", 0.1)
        done = client.call_tool("gw__wait", wait_for_approval=10)
        self.assertEqual(done["content"][0]["text"], f"ran with {approval}")
        polls = STATUS_POLLS[polls_before:]
        self.assertGreaterEqual(len(polls), 1)
        self.assertTrue(all(p["via"] == "mcp" and p["id"] == approval for p in polls))
        self.assertEqual(client.approval_status(approval)["status"], "approved")

    def test_approval_status_and_not_found(self):
        self.assertEqual(self.client.approval_status("apr-1")["channelsNotified"], ["slack"])
        with self.assertRaises(GovernAgentsError) as ctx:
            self.client.approval_status("nope")
        self.assertEqual(ctx.exception.details["status"], 404)

    def test_egress(self):
        reply = self.client.egress("GET", "https://api.github.com/ping")
        self.assertEqual(json.loads(reply["response"]["body"]), {"pong": True})
        with self.assertRaises(PolicyDeniedError):
            self.client.egress("GET", "https://evil.example/")
        with self.assertRaises(ApprovalPendingError):
            self.client.egress("DELETE", "https://api.github.com/x")
        self.assertEqual(self.client.egress("DELETE", "https://api.github.com/x", approval_id="apr-1")["decisionId"], "d-ok")
        # Not forwarded raises, carrying the decision and the flag
        with self.assertRaises(NotForwardedError) as nf:
            self.client.egress("GET", "https://unforwarded.example/")
        self.assertEqual(nf.exception.decision_id, "d-nf")
        self.assertEqual(nf.exception.entitlement, {"code": "egress_forwarding_not_included", "feature": "egress.forwarding"})
        # A gated egress waits on its approval and retries once with the header
        DECIDED.pop("apr-1", None)
        decide_later("apr-1", "approved", 0.1)
        before = len([s for s in SEEN if s["path"].endswith("/egress")])
        self.assertEqual(self.client.egress("DELETE", "https://api.github.com/x", wait_for_approval=10)["decisionId"], "d-ok")
        self.assertEqual([s["approval"] for s in SEEN if s["path"].endswith("/egress")][before:], [None, "apr-1"])

    def test_wrappers(self):
        tool = as_langchain_tool(self.client, "gw__t1", description="desc")
        self.assertEqual(tool.name, "gw__t1")
        self.assertIn("ran gw__t1", tool.invoke({"repo": "a"}) if hasattr(tool, "invoke") else tool.run(repo="a"))
        guard = policy_guardrail(self.client)
        self.assertTrue(guard("gw__bad", {})["tripwire_triggered"])
        self.assertFalse(guard("gw__t1", {})["tripwire_triggered"])
        self.assertFalse(policy_guardrail(self.client, trip_on_gate=False)("gw__gate", {})["tripwire_triggered"])


if __name__ == "__main__":
    unittest.main()
