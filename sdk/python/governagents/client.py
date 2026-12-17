"""GovernAgentsClient: signed MCP calls, governed egress, approval wait/retry, dry-run checks.

Waiting for an approval: a gated call with `wait_for_approval`
long-polls that one approval's status until a person decides or the time is up
(a signed client polls ``GET /t/{slug}/agent/approvals/{id}?wait=25``, a token
client the MCP method ``approvals/wait``), then retries the call once with the
approval header. The approval is single-use and valid 15 minutes after it is
approved; the client never adopts a second pending id.

A gated tool result is ``isError: true`` with
``structuredContent.status == "request_created"``; the client reads that first
(``pending_approval_of``) and falls back to the older ``_meta`` fields.
"""
import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

from .signing import APPROVAL_HEADER, HEADER_DELEGATION, AgentKey, create_delegation_token, format_delegation_header, signed_headers


class GovernAgentsError(Exception):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.details = details or {}


class PolicyDeniedError(GovernAgentsError):
    def __init__(self, message: str, decision_id: Optional[str], policies: List[str], details: Optional[Dict[str, Any]] = None):
        super().__init__(message, details)
        self.decision_id = decision_id
        self.policies = policies


class NotForwardedError(GovernAgentsError):
    """The proxy answered 200 with the decision but sent nothing, because the
    tenant's plan does not include egress forwarding (`entitlement["code"]` is
    `egress_forwarding_not_included`). Governed endpoints never answer 402."""

    def __init__(self, message: str, decision_id: Optional[str], entitlement: Optional[Dict[str, Any]], details: Optional[Dict[str, Any]] = None):
        super().__init__(message, details)
        self.decision_id = decision_id
        self.entitlement = entitlement


class ApprovalPendingError(GovernAgentsError):
    def __init__(self, message: str, approval_id: Optional[str], decision_id: Optional[str], retry_header: str = APPROVAL_HEADER, pending: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.approval_id = approval_id
        self.decision_id = decision_id
        self.retry_header = retry_header
        #: The result's ``structuredContent`` (``status: "request_created"``), when it carried one.
        self.pending = pending


def pending_approval_of(result: Any) -> Optional[Dict[str, Any]]:
    """The pending approval a tool result carries, or None when it is not gated.

    ``structuredContent`` with ``status: "request_created"`` first: ``approvalId``, ``statusUrl`` (the
    signed-agent route ``/t/{slug}/agent/approvals/{id}``), ``statusMethod`` (``approvals/status``, for a
    token client), ``channels``, ``expiresAt``, ``votesRequired`` and ``decisionId``. Then the ``_meta``
    fields older control planes send (``approvalRequired``, ``pendingApprovalId``), kept for one release.
    """
    if not isinstance(result, dict):
        return None
    sc = result.get("structuredContent")
    if isinstance(sc, dict) and sc.get("status") == "request_created" and isinstance(sc.get("approvalId"), str) and sc.get("approvalId"):
        return {
            "status": "request_created",
            "approvalId": sc["approvalId"],
            "statusUrl": sc.get("statusUrl") if isinstance(sc.get("statusUrl"), str) else None,
            "statusMethod": sc.get("statusMethod") if isinstance(sc.get("statusMethod"), str) else None,
            "channels": [c for c in sc.get("channels") or [] if isinstance(c, str)],
            "expiresAt": sc.get("expiresAt") if isinstance(sc.get("expiresAt"), str) else None,
            "votesRequired": sc.get("votesRequired") if isinstance(sc.get("votesRequired"), int) else None,
            "decisionId": sc.get("decisionId") if isinstance(sc.get("decisionId"), str) else None,
        }
    meta = result.get("_meta")
    if isinstance(meta, dict) and meta.get("approvalRequired"):
        return {"status": "request_created", "approvalId": meta.get("pendingApprovalId"), "statusUrl": None, "statusMethod": None, "channels": [], "expiresAt": None, "votesRequired": None, "decisionId": meta.get("decisionId")}
    return None


#: The longest single long poll the status endpoints hold, in seconds.
MAX_APPROVAL_POLL_SECONDS = 25


class GovernAgentsClient:
    def __init__(self, base_url: str, tenant_slug: str, agent_id: Optional[str] = None, key: Optional[AgentKey] = None, token: Optional[str] = None, timeout: float = 30.0, opener=None, delegation: Optional[List[str]] = None):
        if not ((agent_id and key) or token):
            raise GovernAgentsError("GovernAgentsClient needs agent_id + key, or a token")
        self.base_url = base_url.rstrip("/")
        self.tenant_slug = tenant_slug
        self.agent_id = agent_id
        self.key = key
        self.token = token
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener()
        self._rpc_id = 0
        # Delegation tokens this agent acts under (root first), sent with every call.
        self.delegation: List[str] = list(delegation or [])

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/t/{self.tenant_slug}/mcp"

    @property
    def egress_url(self) -> str:
        return f"{self.base_url}/t/{self.tenant_slug}/egress"

    @property
    def agent_url(self) -> str:
        """The signed-agent routes (approval status)."""
        return f"{self.base_url}/t/{self.tenant_slug}/agent"

    # ---- transport ----

    def _post(self, url: str, body: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None):
        data = json.dumps(body).encode("utf-8")
        headers = {"content-type": "application/json"}
        headers.update(extra_headers or {})
        if self.key and self.agent_id:
            headers.update(signed_headers(self.key, self.agent_id, "POST", urlsplit(url).path, data))
        else:
            headers["authorization"] = f"Bearer {self.token}"
        if self.delegation:
            headers[HEADER_DELEGATION] = format_delegation_header(self.delegation)
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with self._opener.open(req, timeout=self.timeout) as res:
                return res.status, json.loads(res.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", "replace")
            try:
                return err.code, json.loads(raw)
            except ValueError:
                return err.code, {"error": "http-error", "message": raw[:200]}

    def _get_signed(self, url: str, timeout: float):
        """Signed GET: the empty body is what is signed; the query string is not part of the signature."""
        if not (self.key and self.agent_id):
            raise GovernAgentsError("a signed GET needs agent_id + key")
        headers = signed_headers(self.key, self.agent_id, "GET", urlsplit(url).path, b"")
        if self.delegation:
            headers[HEADER_DELEGATION] = format_delegation_header(self.delegation)
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self._opener.open(req, timeout=timeout) as res:
                return res.status, json.loads(res.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as err:
            with err:
                raw = err.read().decode("utf-8", "replace")
            try:
                return err.code, json.loads(raw)
            except ValueError:
                return err.code, {"error": "http-error", "message": raw[:200]}

    def rpc(self, method: str, params: Any, extra_headers: Optional[Dict[str, str]] = None) -> Any:
        self._rpc_id += 1
        status, payload = self._post(self.mcp_url, {"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params}, extra_headers)
        if status != 200:
            raise GovernAgentsError(f"MCP endpoint answered HTTP {status}: {payload}", {"status": status})
        if isinstance(payload, dict) and payload.get("error"):
            err = payload["error"]
            data = err.get("data") or {}
            if any(marker in err.get("message", "") for marker in ("denied by policy", "disabled or blocked", "withheld by DLP", "denied: ")):
                raise PolicyDeniedError(err["message"], data.get("decisionId"), data.get("policies", []), {"dataClasses": data.get("dataClasses", [])})
            raise GovernAgentsError(err.get("message", "rpc error"), {"code": err.get("code"), **data})
        return payload.get("result") if isinstance(payload, dict) else payload

    # ---- approval status ----

    def _poll_seconds(self, remaining: float) -> int:
        """A long poll never outlasts the remaining wait or this client's socket timeout."""
        return max(0, min(MAX_APPROVAL_POLL_SECONDS, int(remaining), int(self.timeout - 5)))

    def approval_status(self, approval_id: str, wait: int = 0) -> Dict[str, Any]:
        """The status of an approval this client raised; with `wait` (0 to 25 s) the server holds the request until it changes.

        A signed client reads ``GET /t/{slug}/agent/approvals/{id}``, a token client the MCP method. Another
        principal's approval reads as not found (GovernAgentsError with status 404).
        """
        wait = max(0, min(MAX_APPROVAL_POLL_SECONDS, int(wait)))
        if not (self.key and self.agent_id):
            if wait > 0:
                return self.rpc("approvals/wait", {"approvalId": approval_id, "wait": wait})
            return self.rpc("approvals/status", {"approvalId": approval_id})
        url = f"{self.agent_url}/approvals/{quote(approval_id, safe='')}" + (f"?wait={wait}" if wait > 0 else "")
        status, payload = self._get_signed(url, timeout=max(self.timeout, wait + 5))
        if status == 200:
            return payload
        message = f"approval {approval_id} not found" if status == 404 else f"approval status answered HTTP {status}: {(payload or {}).get('message') if isinstance(payload, dict) else payload}"
        raise GovernAgentsError(message, {"status": status, **(payload if isinstance(payload, dict) else {})})

    def wait_for_approval_decision(self, approval_id: str, timeout: float, poll_interval: float = 1.0) -> Dict[str, Any]:
        """Long-poll one approval until it is no longer pending or `timeout` seconds pass; returns the last status."""
        deadline = time.monotonic() + timeout
        while True:
            started = time.monotonic()
            status = self.approval_status(approval_id, wait=self._poll_seconds(deadline - started))
            if status.get("status") != "pending":
                return status
            left = deadline - time.monotonic()
            if left <= 0:
                return status
            # a poll that came back early and still pending (a short final wait): pause before the next one
            if time.monotonic() - started < 1.0:
                time.sleep(min(poll_interval, left))
            if time.monotonic() >= deadline:
                return status

    # ---- API ----

    def list_tools(self) -> List[Dict[str, Any]]:
        return self.rpc("tools/list", {})["tools"]

    def check(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """What policy would say, without doing anything."""
        return self.rpc("policy/check", {"name": name, "arguments": arguments or {}})

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None, approval_id: Optional[str] = None, wait_for_approval: Optional[float] = None, poll_interval: float = 1.0) -> Any:
        """Call a tool. Gated calls raise ApprovalPendingError unless `wait_for_approval` (seconds) is given.

        With it, the client long-polls that approval until a person decides or the time is up, then retries
        once with the approval header; the retry's answer is final (the result, PolicyDeniedError when
        rejected, or ApprovalPendingError). `poll_interval` is only the pause before polling again when a
        poll returns early still pending.
        """
        def call(with_approval: Optional[str]) -> Any:
            return self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, {APPROVAL_HEADER: with_approval} if with_approval else None)

        # StructuredContent's request_created first, then the older _meta fields.
        result = call(approval_id)
        gate = pending_approval_of(result)
        if not gate:
            return result
        pending = gate.get("approvalId") or approval_id
        if wait_for_approval is None or not pending:
            raise ApprovalPendingError(f"approval required; retry with {APPROVAL_HEADER}: {pending}", pending, gate.get("decisionId"), pending=gate)
        status = self.wait_for_approval_decision(pending, wait_for_approval, poll_interval)
        retried = call(pending)
        again = pending_approval_of(retried)
        if not again:
            return retried
        still = again.get("approvalId") or pending
        raise ApprovalPendingError(f"approval {status.get('status')}; the call is still waiting for approval {still}", still, again.get("decisionId"), pending=again)

    def egress(self, method: str, url: str, headers: Optional[Dict[str, str]] = None, body: Optional[str] = None, body_encoding: str = "utf8", approval_id: Optional[str] = None, wait_for_approval: Optional[float] = None, poll_interval: float = 1.0) -> Dict[str, Any]:
        """Governed HTTP egress. Returns {decisionId, responseHash, wouldDeny, response: {status, headers, body, ...}}.

        With `wait_for_approval` (seconds), a gated request waits on its approval and is retried once, as call_tool does.
        """
        def send(with_approval: Optional[str]):
            extra = {APPROVAL_HEADER: with_approval} if with_approval else None
            status, payload = self._post(self.egress_url, {"method": method, "url": url, "headers": headers or {}, "body": body, "bodyEncoding": body_encoding}, extra)
            if status == 200 and isinstance(payload, dict) and payload.get("forwarded") is False:
                raise NotForwardedError(payload.get("message", "egress forwarding is not included in this plan"), payload.get("decisionId"), payload.get("entitlement"), payload)
            if status == 200:
                return payload, None
            if status == 403:
                raise PolicyDeniedError(payload.get("message", "denied by policy"), payload.get("decisionId"), payload.get("policies", []), {"dataClasses": payload.get("dataClasses", [])})
            if status == 202:
                return None, payload
            raise GovernAgentsError(f"egress proxy answered HTTP {status}: {payload.get('message') or payload.get('error')}", {"status": status, **(payload if isinstance(payload, dict) else {})})

        reply, gate = send(approval_id)
        if gate is None:
            return reply
        pending = gate.get("pendingApprovalId") or approval_id
        if wait_for_approval is None or not pending:
            raise ApprovalPendingError(gate.get("message", "approval required"), pending, gate.get("decisionId"))
        self.wait_for_approval_decision(pending, wait_for_approval, poll_interval)
        reply, gate = send(pending)
        if gate is None:
            return reply
        raise ApprovalPendingError(gate.get("message", "approval required"), gate.get("pendingApprovalId") or pending, gate.get("decisionId"))

    # ---- delegation, sampling, A2A ----

    def delegate(self, to_agent_id: str, ttl_ms: int = 15 * 60_000, scope: Optional[Dict[str, list]] = None, purpose: Optional[str] = None) -> str:
        """Mint a delegation token another agent presents to act for this one (needs agent_id + key)."""
        if not (self.key and self.agent_id):
            raise GovernAgentsError("delegate() needs agent_id + key: the token is signed with this agent's key")
        return create_delegation_token(self.key, self.agent_id, to_agent_id, ttl_ms=ttl_ms, scope=scope, purpose=purpose)

    def with_delegation(self, tokens: List[str]) -> "GovernAgentsClient":
        """A client acting under a delegation chain (tokens root first; this agent must be the last subject)."""
        return GovernAgentsClient(self.base_url, self.tenant_slug, agent_id=self.agent_id, key=self.key, token=self.token, timeout=self.timeout, opener=self._opener, delegation=self.delegation + list(tokens))

    def create_message(self, messages: List[Dict[str, Any]], system_prompt: Optional[str] = None, max_tokens: Optional[int] = None, temperature: Optional[float] = None, approval_id: Optional[str] = None) -> Dict[str, Any]:
        """MCP sampling as an action: `sampling/createMessage` goes through policy; the completion comes back when the tenant forwards sampling."""
        params: Dict[str, Any] = {"messages": messages}
        if system_prompt is not None:
            params["systemPrompt"] = system_prompt
        if max_tokens is not None:
            params["maxTokens"] = max_tokens
        if temperature is not None:
            params["temperature"] = temperature
        result = self.rpc("sampling/createMessage", params, {APPROVAL_HEADER: approval_id} if approval_id else None)
        meta = (result or {}).get("_meta") or {}
        if meta.get("approvalRequired"):
            raise ApprovalPendingError(f"approval required; retry with {APPROVAL_HEADER}: {meta.get('pendingApprovalId')}", meta.get("pendingApprovalId"), meta.get("decisionId"))
        return result

    def agent_card(self, agent_base_url: str) -> Dict[str, Any]:
        """A2A: fetch a remote agent's card through governed egress."""
        reply = self.egress("GET", f"{agent_base_url.rstrip('/')}/.well-known/agent.json", headers={"accept": "application/json"})
        return json.loads(reply["response"]["body"])

    def a2a_send(self, agent_url: str, text: str, delegation: Optional[List[str]] = None, task_id: Optional[str] = None, context_id: Optional[str] = None, metadata: Optional[Dict[str, Any]] = None, approval_id: Optional[str] = None, wait_for_approval: Optional[float] = None) -> Dict[str, Any]:
        """A2A `message/send` through governed egress; delegation tokens ride in the message metadata under `swayantra/delegation`."""
        import uuid

        self._rpc_id += 1
        message: Dict[str, Any] = {"role": "user", "parts": [{"kind": "text", "text": text}], "messageId": str(uuid.uuid4()), "metadata": dict(metadata or {})}
        if task_id:
            message["taskId"] = task_id
        if context_id:
            message["contextId"] = context_id
        if delegation:
            message["metadata"]["swayantra/delegation"] = list(delegation)
        body = json.dumps({"jsonrpc": "2.0", "id": self._rpc_id, "method": "message/send", "params": {"message": message}})
        reply = self.egress("POST", agent_url, headers={"content-type": "application/json", "accept": "application/json"}, body=body, approval_id=approval_id, wait_for_approval=wait_for_approval)
        raw = reply["response"].get("body") or "{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {}
        return {"decisionId": reply.get("decisionId"), "result": payload.get("result"), "error": payload.get("error"), "status": reply["response"].get("status")}

    # ---- enrollment ----

    @staticmethod
    def enroll(base_url: str, tenant_slug: str, enrollment_token: str, key: AgentKey, timeout: float = 30.0) -> Dict[str, Any]:
        """Present a one-time enrollment token with the key's public half; returns the agent id to use from now on."""
        data = json.dumps({"token": enrollment_token, "publicKey": key.public_key}).encode("utf-8")
        req = urllib.request.Request(f"{base_url.rstrip('/')}/t/{tenant_slug}/mcp/enroll", data=data, headers={"content-type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                return json.loads(res.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raise GovernAgentsError(f"enrollment failed: HTTP {err.code}: {err.read().decode('utf-8', 'replace')[:200]}")
