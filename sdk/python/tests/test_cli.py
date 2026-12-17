"""`python3 -m governagents egress` (Codex cloud): a signed request to the tenant's
egress proxy from a shell, configured from the environment, with exit codes a script can act on.

A fake opener stands in for the control plane: it records each request, checks its signature and
answers what the test queued.
"""
import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governagents import AgentKey, verify_signed  # noqa: E402
from governagents.cli import ENV_VARS, load_key, main  # noqa: E402

KEY = AgentKey.generate()
AGENT = "agent-codex-cloud"


class FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.seen = []

    def open(self, req, timeout=None):
        body = req.data or b""
        headers = {k.lower(): v for k, v in req.header_items()}
        path = urlsplit(req.full_url).path
        self.seen.append({"path": path, "body": json.loads(body.decode("utf-8")), "headers": headers, "verified": verify_signed(KEY.public_key, AGENT, "POST", path, body, headers)})
        status, payload = self.answers.pop(0)
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "error", {}, io.BytesIO(json.dumps(payload).encode("utf-8")))
        return FakeResponse(status, payload)


def env(**over):
    base = {"GOVERNAGENTS_URL": "https://app.example.invalid", "GOVERNAGENTS_TENANT": "acme", "GOVERNAGENTS_AGENT_ID": AGENT, "GOVERNAGENTS_AGENT_KEY": KEY.to_pem()}
    base.update(over)
    return base


def forwarded(status=200, body="pong", encoding="utf8", decision="d-1"):
    return 200, {"decisionId": decision, "responseHash": "h", "wouldDeny": False, "response": {"status": status, "headers": {}, "body": body, "bodyEncoding": encoding, "truncated": False, "bytes": len(body)}}


def run(argv, opener, environ=None):
    out, err = io.BytesIO(), io.StringIO()
    code = main(argv, env=environ or env(), opener=opener, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_the_key_from_one_line_or_many(self):
        pem = KEY.to_pem()
        for value in (pem, pem.replace("\n", "\\n"), " ".join(pem.split("\n")), "  " + pem + "  "):
            self.assertEqual(load_key(value).public_key, KEY.public_key)
        for bad in ("", "not a key", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"):
            with self.assertRaises(ValueError):
                load_key(bad)

    def test_forwarded_prints_the_body_and_signs_the_request(self):
        opener = FakeOpener(forwarded(body='{"zen":"ok"}'))
        code, out, err = run(["egress", "GET", "https://api.github.com/zen", "-H", "Accept: application/json"], opener)
        self.assertEqual(code, 0)
        self.assertEqual(out, b'{"zen":"ok"}')
        self.assertIn("upstream 200", err)
        self.assertIn("decision d-1", err)
        seen = opener.seen[0]
        self.assertEqual(seen["path"], "/t/acme/egress")
        self.assertTrue(seen["verified"])
        self.assertEqual(seen["body"], {"method": "GET", "url": "https://api.github.com/zen", "headers": {"Accept": "application/json"}, "body": None, "bodyEncoding": "utf8"})

    def test_upstream_status_base64_body_and_json(self):
        code, _, _ = run(["egress", "GET", "https://api.github.com/missing"], FakeOpener(forwarded(status=404, body="nope")))
        self.assertEqual(code, 1)
        raw = bytes([0, 255, 1, 2])
        code, out, _ = run(["egress", "GET", "https://example.com/bin"], FakeOpener(forwarded(body=base64.b64encode(raw).decode("ascii"), encoding="base64")))
        self.assertEqual((code, out), (0, raw))
        code, out, _ = run(["egress", "GET", "https://example.com/x", "--json"], FakeOpener(forwarded(decision="d-9")))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.decode("utf-8"))["decisionId"], "d-9")

    def test_denied_pending_not_forwarded_and_errors(self):
        code, _, err = run(["egress", "POST", "https://evil.example/x", "--data", "x"], FakeOpener((403, {"error": "denied-by-policy", "message": "host not allowed", "decisionId": "d-2", "policies": ["egress-allowlist"]})))
        self.assertEqual(code, 2)
        self.assertIn("d-2", err)
        code, _, err = run(["egress", "DELETE", "https://api.github.com/x"], FakeOpener((202, {"error": "approval-required", "decisionId": "d-3", "pendingApprovalId": "apr-7", "retry": {}})))
        self.assertEqual(code, 3)
        self.assertIn("--approval apr-7", err)
        code, _, _ = run(["egress", "GET", "https://example.com/"], FakeOpener((200, {"outcome": "allowed", "forwarded": False, "message": "not in plan", "decisionId": "d-4", "entitlement": {"code": "egress_forwarding_not_included"}})))
        self.assertEqual(code, 5)
        code, _, err = run(["egress", "GET", "https://example.com/"], FakeOpener((502, {"error": "upstream-error", "message": "connect timeout", "decisionId": "d-5"})))
        self.assertEqual(code, 4)
        self.assertIn("502", err)

    def test_approval_header_check_and_data_file(self):
        opener = FakeOpener(forwarded())
        self.assertEqual(run(["egress", "DELETE", "https://api.github.com/x", "--approval", "apr-7"], opener)[0], 0)
        self.assertEqual(opener.seen[0]["headers"].get("x-swayantra-approval"), "apr-7")
        check = FakeOpener((200, {"outcome": "allowed", "decisionId": "d-6", "wouldDeny": False}))
        code, out, _ = run(["egress", "GET", "https://api.github.com/x", "--check"], check)
        self.assertEqual(code, 0)
        self.assertEqual(check.seen[0]["path"], "/t/acme/egress/check")
        self.assertTrue(check.seen[0]["verified"])
        self.assertEqual(json.loads(out.decode("utf-8"))["decisionId"], "d-6")
        self.assertEqual(run(["egress", "GET", "https://x.example/", "--check"], FakeOpener((403, {"decisionId": "d-7"})))[0], 2)
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(bytes([0xFF, 0xFE, 0x00]))
        try:
            files = FakeOpener(forwarded())
            run(["egress", "PUT", "https://example.com/upload", "--data-file", f.name], files)
            self.assertEqual(files.seen[0]["body"]["bodyEncoding"], "base64")
            self.assertEqual(base64.b64decode(files.seen[0]["body"]["body"]), bytes([0xFF, 0xFE, 0x00]))
        finally:
            os.unlink(f.name)

    def test_configuration_and_usage_errors_exit_4(self):
        for missing in ENV_VARS:
            e = env()
            del e[missing]
            code, _, err = run(["egress", "GET", "https://example.com/"], FakeOpener(), e)
            self.assertEqual(code, 4)
            self.assertIn(missing, err)
        self.assertEqual(run(["egress", "GET", "https://example.com/"], FakeOpener(), env(GOVERNAGENTS_AGENT_KEY="nope"))[0], 4)
        self.assertEqual(run(["egress", "GET", "https://example.com/", "-H", "no-colon"], FakeOpener())[0], 4)
        self.assertEqual(run(["egress", "GET"], FakeOpener())[0], 4)
        self.assertEqual(run(["egress", "GET", "https://example.com/", "--approval", "a", "--wait", "5"], FakeOpener())[0], 4)
        self.assertEqual(run(["egress", "GET", "https://example.com/", "--data-file", "/nonexistent/swayantra-doc"], FakeOpener())[0], 4)

    def test_python_dash_m_runs_the_command(self):
        sdk = os.path.join(os.path.dirname(__file__), "..")
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GOVERNAGENTS_")}
        clean["PYTHONPATH"] = sdk
        done = subprocess.run([sys.executable, "-m", "governagents", "egress", "GET", "https://example.com/"], env=clean, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 4)
        self.assertIn("missing environment: GOVERNAGENTS_URL", done.stderr)


if __name__ == "__main__":
    unittest.main()
