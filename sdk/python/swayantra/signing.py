"""Canonical request signing, byte-for-byte what packages/agent-identity does.

    sy1\\nMETHOD\\npath\\nagentId\\ntimestamp_ms\\nnonce\\nsha256hex(body)

Headers: x-swayantra-agent, x-swayantra-timestamp, x-swayantra-nonce,
x-swayantra-signature (`sy1:` + base64url(signature) without padding).
"""
import base64
import hashlib
import os
import time
import zlib
from dataclasses import dataclass
from typing import Dict, Optional

from . import _ed25519

SIGNATURE_VERSION = "sy1"
HEADER_AGENT = "x-swayantra-agent"
HEADER_TIMESTAMP = "x-swayantra-timestamp"
HEADER_NONCE = "x-swayantra-nonce"
HEADER_SIGNATURE = "x-swayantra-signature"
APPROVAL_HEADER = "x-swayantra-approval"

# PKCS#8 wrapper for an Ed25519 private key: fixed 16-byte prefix + 32-byte seed.
_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@dataclass
class AgentKey:
    """An agent's Ed25519 keypair. `public_key` is base64url of the raw 32 bytes (what /enroll expects)."""

    seed: bytes

    @classmethod
    def generate(cls) -> "AgentKey":
        return cls(os.urandom(32))

    @classmethod
    def from_pem(cls, pem: str) -> "AgentKey":
        body = "".join(line.strip() for line in pem.strip().splitlines() if not line.startswith("-----"))
        der = base64.b64decode(body)
        if len(der) != 48 or der[:16] != _PKCS8_PREFIX:
            raise ValueError("not a PKCS#8 Ed25519 private key")
        return cls(der[16:])

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "AgentKey":
        return cls(bytes.fromhex(seed_hex))

    def to_pem(self) -> str:
        der = base64.b64encode(_PKCS8_PREFIX + self.seed).decode("ascii")
        lines = [der[i : i + 64] for i in range(0, len(der), 64)]
        return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"

    @property
    def public_key(self) -> str:
        return b64url(_ed25519.public_key(self.seed))

    def sign(self, message: bytes) -> bytes:
        return _ed25519.sign(self.seed, message)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_request(agent_id: str, method: str, path: str, body: Optional[bytes], timestamp_ms: int, nonce: str) -> str:
    return "\n".join([SIGNATURE_VERSION, method.upper(), path, agent_id, str(timestamp_ms), nonce, sha256_hex(body or b"")])


def new_nonce() -> str:
    return b64url(os.urandom(16))


def signed_headers(key: AgentKey, agent_id: str, method: str, path: str, body: Optional[bytes] = None, now_ms: Optional[int] = None, nonce: Optional[str] = None) -> Dict[str, str]:
    ts = int(time.time() * 1000) if now_ms is None else now_ms
    n = nonce or new_nonce()
    sig = key.sign(canonical_request(agent_id, method, path, body, ts, n).encode("utf-8"))
    return {HEADER_AGENT: agent_id, HEADER_TIMESTAMP: str(ts), HEADER_NONCE: n, HEADER_SIGNATURE: f"{SIGNATURE_VERSION}:{b64url(sig)}"}


def verify_signed(public_key_b64url: str, agent_id: str, method: str, path: str, body: Optional[bytes], headers: Dict[str, str], max_skew_ms: int = 5 * 60_000, now_ms: Optional[int] = None) -> bool:
    """Mostly for tests: the control plane is the verifier in production."""
    try:
        ts = int(headers[HEADER_TIMESTAMP])
        nonce = headers[HEADER_NONCE]
        version, sig_b64 = headers[HEADER_SIGNATURE].split(":", 1)
    except (KeyError, ValueError):
        return False
    if version != SIGNATURE_VERSION or headers.get(HEADER_AGENT) != agent_id:
        return False
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if abs(now - ts) > max_skew_ms:
        return False
    msg = canonical_request(agent_id, method, path, body, ts, nonce).encode("utf-8")
    return _ed25519.verify(b64url_decode(public_key_b64url), msg, b64url_decode(sig_b64))


# ---- delegation tokens (act-as chains) ----

DELEGATION_VERSION = "syd1"
HEADER_DELEGATION = "x-swayantra-delegation"
DEFAULT_DELEGATION_TTL_MS = 15 * 60_000

# Govern Agents' checksummed token family (packages/agent-identity/src/token-family.ts).
# A delegation token is `swyd_<base64url(claims)>.<base64url(signature)><checksum>`; the signature
# still covers `syd1.<claims>`. The checksum is the CRC-32 (zlib's) of the body in 6 base62
# characters, so secret scanners detect a leaked token. `syd1.<claims>.<signature>` tokens minted
# before the family are accepted until their own expiry.
DELEGATION_TOKEN_PREFIX = "swyd_"
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def swy_checksum(body: str) -> str:
    """The family checksum: CRC-32 of the body's UTF-8 bytes, 6 base62 characters, most significant first."""
    v = zlib.crc32(body.encode("utf-8")) & 0xFFFFFFFF
    out = ""
    for _ in range(6):
        out = _BASE62[v % 62] + out
        v //= 62
    return out


def _delegation_parts(token: str) -> Optional[list]:
    """`[claims, signature]` (base64url) from either accepted form, or None."""
    t = token.strip()
    if t.startswith(DELEGATION_TOKEN_PREFIX):
        rest = t[len(DELEGATION_TOKEN_PREFIX):]
        if len(rest) <= 6:
            return None
        body, checksum = rest[:-6], rest[-6:]
        if swy_checksum(body) != checksum:
            return None
        parts = body.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None
        return parts
    parts = t.split(".")
    if len(parts) != 3 or parts[0] != DELEGATION_VERSION or not parts[1] or not parts[2]:
        return None
    return parts[1:]


def _canonical_claims(claims: Dict[str, object]) -> str:
    """Fixed key order so a token round-trips byte for byte with the TypeScript SDK."""
    ordered: Dict[str, object] = {"v": claims["v"], "iss": claims["iss"], "sub": claims["sub"], "iat": claims["iat"], "exp": claims["exp"], "jti": claims["jti"]}
    scope = claims.get("scope")
    if scope is not None:
        s: Dict[str, object] = {}
        for k in ("tools", "hosts", "actions"):
            if scope.get(k) is not None:  # type: ignore[union-attr]
                s[k] = list(scope[k])  # type: ignore[index]
        ordered["scope"] = s
    if claims.get("purpose"):
        ordered["purpose"] = claims["purpose"]
    import json

    return json.dumps(ordered, separators=(",", ":"), ensure_ascii=False)


def create_delegation_token(key: AgentKey, issuer_agent_id: str, subject_agent_id: str, ttl_ms: int = DEFAULT_DELEGATION_TTL_MS, scope: Optional[Dict[str, list]] = None, purpose: Optional[str] = None, now_ms: Optional[int] = None) -> str:
    """`swyd_<base64url(claims)>.<base64url(signature)><checksum>`, signed by the issuer (this key) over `syd1.<claims>`."""
    if issuer_agent_id == subject_agent_id:
        raise ValueError("an agent cannot delegate to itself")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    claims: Dict[str, object] = {"v": 1, "iss": issuer_agent_id, "sub": subject_agent_id, "iat": now, "exp": now + ttl_ms, "jti": b64url(os.urandom(12))}
    if scope is not None:
        claims["scope"] = scope
    if purpose:
        claims["purpose"] = purpose
    payload = b64url(_canonical_claims(claims).encode("utf-8"))
    sig = key.sign(f"{DELEGATION_VERSION}.{payload}".encode("utf-8"))
    body = f"{payload}.{b64url(sig)}"
    return f"{DELEGATION_TOKEN_PREFIX}{body}{swy_checksum(body)}"


def parse_delegation_token(token: str) -> Optional[Dict[str, object]]:
    import json

    parts = _delegation_parts(token)
    if parts is None:
        return None
    try:
        claims = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict) or claims.get("v") != 1:
        return None
    for k in ("iss", "sub", "jti"):
        if not isinstance(claims.get(k), str):
            return None
    for k in ("iat", "exp"):
        if not isinstance(claims.get(k), int):
            return None
    return claims


def verify_delegation_token(token: str, public_keys: list, now_ms: Optional[int] = None, subject_agent_id: Optional[str] = None) -> Optional[Dict[str, object]]:
    """The claims when the token is well-formed, unexpired, for the expected subject and signed by one of `public_keys`; else None."""
    claims = parse_delegation_token(token)
    if claims is None or claims["iss"] == claims["sub"]:
        return None
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if claims["exp"] <= now or claims["iat"] > now + 5 * 60_000:  # type: ignore[operator]
        return None
    if subject_agent_id is not None and claims["sub"] != subject_agent_id:
        return None
    parts = _delegation_parts(token)
    message = f"{DELEGATION_VERSION}.{parts[0]}".encode("utf-8")  # type: ignore[index]
    sig = b64url_decode(parts[1])  # type: ignore[index]
    for pk in public_keys:
        try:
            if _ed25519.verify(b64url_decode(pk), message, sig):
                return claims
        except Exception:
            continue
    return None


def format_delegation_header(tokens: list) -> str:
    return ",".join(tokens)
