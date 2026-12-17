import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governagents.signing import AgentKey, b64url, create_delegation_token, format_delegation_header, parse_delegation_token, swy_checksum, verify_delegation_token  # noqa: E402


class DelegationTokenTests(unittest.TestCase):
    def test_create_parse_verify(self):
        root, child = AgentKey.generate(), AgentKey.generate()
        now = 1_800_000_000_000
        tok = create_delegation_token(root, "root-agent", "child-agent", ttl_ms=60_000, scope={"hosts": ["api.github.com"], "tools": None}, purpose="triage", now_ms=now)
        # The delegation kind of the swy<kind>_ token family.
        self.assertTrue(tok.startswith("swyd_"))
        claims = parse_delegation_token(tok)
        self.assertEqual(claims["iss"], "root-agent")
        self.assertEqual(claims["sub"], "child-agent")
        self.assertEqual(claims["scope"], {"hosts": ["api.github.com"]})
        self.assertEqual(claims["purpose"], "triage")
        self.assertIsNotNone(verify_delegation_token(tok, [root.public_key], now_ms=now + 1, subject_agent_id="child-agent"))
        self.assertIsNone(verify_delegation_token(tok, [root.public_key], now_ms=now + 60_001))
        self.assertIsNone(verify_delegation_token(tok, [child.public_key], now_ms=now))
        self.assertIsNone(verify_delegation_token(tok, [root.public_key], now_ms=now, subject_agent_id="other"))
        self.assertIsNone(verify_delegation_token("syd1.garbage", [root.public_key]))
        with self.assertRaises(ValueError):
            create_delegation_token(root, "same", "same")
        self.assertEqual(format_delegation_header([tok, tok]), f"{tok},{tok}")

    def test_tampered_payload_fails(self):
        root = AgentKey.generate()
        tok = create_delegation_token(root, "root-agent", "child-agent")
        payload, sig = tok[len("swyd_"):-6].split(".")
        import base64
        import json

        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["sub"] = "evil"
        forged = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")
        body = f"{forged}.{sig}"
        # A valid checksum around a forged body: the signature refuses it.
        self.assertIsNone(verify_delegation_token(f"swyd_{body}{swy_checksum(body)}", [root.public_key]))
        # One character changed: the checksum refuses it.
        flipped = tok[:-1] + ("B" if tok.endswith("A") else "A")
        self.assertIsNone(parse_delegation_token(flipped))

    def test_checksum_matches_the_typescript_family(self):
        # CRC-32 check value 0xCBF43926 in base62 (packages/agent-identity/test/token-family.test.ts).
        alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        v, expected = 0xCBF43926, ""
        for _ in range(6):
            expected = alphabet[v % 62] + expected
            v //= 62
        self.assertEqual(swy_checksum("123456789"), expected)
        self.assertEqual(swy_checksum(""), "000000")

    def test_legacy_syd1_tokens_verify_until_their_own_expiry(self):
        root = AgentKey.generate()
        now = 1_800_000_000_000
        import json

        claims = {"v": 1, "iss": "root-agent", "sub": "child-agent", "iat": now, "exp": now + 60_000, "jti": "legacy-jti"}
        payload = b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        legacy = f"syd1.{payload}.{b64url(root.sign(f'syd1.{payload}'.encode('utf-8')))}"
        self.assertEqual(verify_delegation_token(legacy, [root.public_key], now_ms=now + 1)["sub"], "child-agent")
        self.assertIsNone(verify_delegation_token(legacy, [root.public_key], now_ms=now + 60_001))


if __name__ == "__main__":
    unittest.main()
