import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governagents import _ed25519  # noqa: E402
from governagents.signing import AgentKey, canonical_request, signed_headers, verify_signed, b64url_decode  # noqa: E402


class Ed25519Vectors(unittest.TestCase):
    def test_rfc8032_test_vector_1(self):
        secret = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertEqual(_ed25519.public_key(secret), public)
        self.assertEqual(_ed25519.sign(secret, b""), sig)
        self.assertTrue(_ed25519.verify(public, b"", sig))
        self.assertFalse(_ed25519.verify(public, b"x", sig))

    def test_rfc8032_test_vector_2(self):
        secret = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        public = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        msg = bytes.fromhex("72")
        sig = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        self.assertEqual(_ed25519.public_key(secret), public)
        self.assertEqual(_ed25519.sign(secret, msg), sig)
        self.assertTrue(_ed25519.verify(public, msg, sig))


class Signing(unittest.TestCase):
    def test_pem_round_trip_and_public_key(self):
        key = AgentKey.generate()
        again = AgentKey.from_pem(key.to_pem())
        self.assertEqual(again.seed, key.seed)
        self.assertEqual(len(b64url_decode(key.public_key)), 32)
        with self.assertRaises(ValueError):
            AgentKey.from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")

    def test_canonical_string_matches_the_typescript_contract(self):
        s = canonical_request("agent-1", "post", "/t/acme/mcp", b'{"a":1}', 1700000000000, "nonce")
        self.assertEqual(s.split("\n")[0:6], ["sy1", "POST", "/t/acme/mcp", "agent-1", "1700000000000", "nonce"])
        self.assertEqual(s.split("\n")[6], "b5a7b8e7f9ed7b6d1a1fbf27af8c8cf3b0d2e0d78d06e6c88d8f6f1b8e2a8a1c" if False else __import__("hashlib").sha256(b'{"a":1}').hexdigest())

    def test_signed_headers_verify_and_reject_tampering(self):
        key = AgentKey.generate()
        headers = signed_headers(key, "agent-1", "POST", "/t/acme/mcp", b"{}", now_ms=1700000000000, nonce="n")
        self.assertTrue(headers["x-swayantra-signature"].startswith("sy1:"))
        self.assertTrue(verify_signed(key.public_key, "agent-1", "POST", "/t/acme/mcp", b"{}", headers, now_ms=1700000000000))
        self.assertFalse(verify_signed(key.public_key, "agent-1", "POST", "/t/acme/mcp", b"{}x", headers, now_ms=1700000000000))
        self.assertFalse(verify_signed(key.public_key, "agent-1", "POST", "/t/acme/mcp", b"{}", headers, now_ms=1700000000000 + 10 * 60_000))


if __name__ == "__main__":
    unittest.main()
