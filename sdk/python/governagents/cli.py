"""`python3 -m governagents egress …`: governed HTTP from a shell (Codex cloud).

An agent that runs commands but cannot import the SDK (Codex cloud, whose network allowlist holds
only the Govern Agents host) sends each HTTP request through the tenant's egress proxy with:

    python3 -m governagents egress METHOD URL [-H 'Name: value']... [--data TEXT | --data-file PATH]
                                   [--approval ID | --wait SECONDS] [--check] [--json]

The request is signed with the agent key from the environment and sent to
``POST /t/{slug}/egress`` (``/egress/check`` with ``--check``, a dry run that sends nothing upstream):

    GOVERNAGENTS_URL        the control plane's origin (https://…)
    GOVERNAGENTS_TENANT     the tenant slug
    GOVERNAGENTS_AGENT_ID   the enrolled agent's id
    GOVERNAGENTS_AGENT_KEY  the agent's PKCS#8 Ed25519 private key, PEM; a one-line value with literal
                            ``\\n`` escapes, or with the PEM lines joined by spaces, is accepted, because
                            environment-variable fields are often single-line

Each name with the earlier ``SWAYANTRA_`` prefix still works; the new one wins when both are set.

stdout gets the upstream response body (the bytes, when the proxy sent them base64), or the whole
reply as JSON with ``--json``; stderr gets one line with the upstream status and the decision id.

Exit codes: 0 forwarded with an upstream status below 400, or an allowed ``--check``; 1 forwarded with
an upstream status of 400 or more; 2 denied by policy or DLP; 3 waiting for an approval (the approval
id is printed: re-run the same command with ``--approval ID`` once it is approved, or use ``--wait``);
4 a usage, configuration, transport or upstream error; 5 egress forwarding is not in the tenant's plan
(the request was decided, and not sent).
"""
import argparse
import base64
import contextlib
import json
import os
import re
import sys
from typing import Dict, List, Optional, Tuple

from .client import ApprovalPendingError, NotForwardedError, PolicyDeniedError, GovernAgentsClient, GovernAgentsError
from .signing import APPROVAL_HEADER, AgentKey

ENV_VARS = ("GOVERNAGENTS_URL", "GOVERNAGENTS_TENANT", "GOVERNAGENTS_AGENT_ID", "GOVERNAGENTS_AGENT_KEY")
_OLD_PREFIX, _PREFIX = "SWAYANTRA_", "GOVERNAGENTS_"
EXIT_OK, EXIT_UPSTREAM_STATUS, EXIT_DENIED, EXIT_PENDING, EXIT_ERROR, EXIT_NOT_FORWARDED = 0, 1, 2, 3, 4, 5

# The PKCS#8 armour label, kept out of the literals so the PEM pattern below is not itself a
# PEM-shaped string to secret scanners (gitleaks private-key).
_ARMOUR = "PRIVATE KEY"
_PEM = re.compile("-----BEGIN " + _ARMOUR + "-----(.*?)-----END " + _ARMOUR + "-----", re.S)


def load_key(value: str) -> AgentKey:
    """The agent key from an environment value: a PEM, with real newlines, ``\\n`` escapes or spaces."""
    m = _PEM.search(value.replace("\\n", "\n"))
    if not m:
        raise ValueError("GOVERNAGENTS_AGENT_KEY is not a PKCS#8 PEM private key (-----BEGIN PRIVATE KEY----- …)")
    body = "".join(m.group(1).split())
    return AgentKey.from_pem("-----BEGIN " + _ARMOUR + "-----\n" + body + "\n-----END " + _ARMOUR + "-----\n")


def client_from_env(env: Optional[Dict[str, str]] = None, opener=None) -> GovernAgentsClient:
    env = dict(os.environ) if env is None else env
    values = {k: env.get(k) or env.get(_OLD_PREFIX + k[len(_PREFIX):]) for k in ENV_VARS}
    missing = [k for k in ENV_VARS if not values[k]]
    if missing:
        raise GovernAgentsError("missing environment: " + ", ".join(missing))
    return GovernAgentsClient(values["GOVERNAGENTS_URL"], values["GOVERNAGENTS_TENANT"], agent_id=values["GOVERNAGENTS_AGENT_ID"], key=load_key(values["GOVERNAGENTS_AGENT_KEY"]), opener=opener)


def _header(value: str) -> Tuple[str, str]:
    name, sep, rest = value.partition(":")
    if not sep or not name.strip():
        raise argparse.ArgumentTypeError(f"expected 'Name: value', got {value!r}")
    return name.strip(), rest.strip()


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python3 -m governagents", description="Govern Agents from a shell: send HTTP through the tenant's egress proxy, signed as this agent.")
    sub = p.add_subparsers(dest="command", required=True)
    eg = sub.add_parser("egress", help="send one HTTP request through the egress proxy (POST /t/{slug}/egress)")
    eg.add_argument("method")
    eg.add_argument("url")
    eg.add_argument("-H", "--header", action="append", default=[], type=_header, help="a request header, 'Name: value' (repeatable)")
    data = eg.add_mutually_exclusive_group()
    data.add_argument("--data", help="the request body, as text")
    data.add_argument("--data-file", help="the request body, from a file (sent base64 when it is not UTF-8)")
    wait = eg.add_mutually_exclusive_group()
    wait.add_argument("--approval", help="the approval id a gated request was given, once it is approved")
    wait.add_argument("--wait", type=float, help="seconds to wait for a person to decide a gated request, then retry once")
    eg.add_argument("--check", action="store_true", help="dry run (/egress/check): what policy would say; nothing is sent upstream")
    eg.add_argument("--json", action="store_true", help="print the whole reply as JSON instead of the upstream body")
    return p


def _body(args) -> Tuple[Optional[str], str]:
    if args.data is not None:
        return args.data, "utf8"
    if args.data_file:
        with open(args.data_file, "rb") as f:
            raw = f.read()
        try:
            return raw.decode("utf-8"), "utf8"
        except UnicodeDecodeError:
            return base64.b64encode(raw).decode("ascii"), "base64"
    return None, "utf8"


def _check(client: GovernAgentsClient, args, headers: Dict[str, str], body: Optional[str], encoding: str, stdout, stderr) -> int:
    extra = {APPROVAL_HEADER: args.approval} if args.approval else None
    status, payload = client._post(client.egress_url + "/check", {"method": args.method, "url": args.url, "headers": headers, "body": body, "bodyEncoding": encoding}, extra)
    payload = payload if isinstance(payload, dict) else {}
    stdout.write((json.dumps(payload) + "\n").encode("utf-8"))
    print(f"governagents: check {args.method} {args.url}: HTTP {status} (decision {payload.get('decisionId')})", file=stderr)
    if status == 200:
        return EXIT_NOT_FORWARDED if payload.get("forwarded") is False else EXIT_OK
    if status == 403:
        return EXIT_DENIED
    if status == 202:
        print(f"governagents: approval required: {payload.get('pendingApprovalId')}", file=stderr)
        return EXIT_PENDING
    return EXIT_ERROR


def main(argv: Optional[List[str]] = None, env: Optional[Dict[str, str]] = None, opener=None, stdout=None, stderr=None) -> int:
    """Runs one command; returns the exit code. `stdout` is a binary stream (default: sys.stdout.buffer)."""
    stdout = stdout if stdout is not None else sys.stdout.buffer
    stderr = stderr if stderr is not None else sys.stderr
    try:
        # argparse writes usage and errors to sys.stderr itself; send them where the caller asked
        with contextlib.redirect_stderr(stderr):
            args = _parser().parse_args(argv)
    except SystemExit as exit_:
        return EXIT_OK if exit_.code in (0, None) else EXIT_ERROR
    try:
        client = client_from_env(env, opener)
        headers = dict(args.header)
        body, encoding = _body(args)
        if args.check:
            return _check(client, args, headers, body, encoding, stdout, stderr)
        reply = client.egress(args.method, args.url, headers=headers, body=body, body_encoding=encoding, approval_id=args.approval, wait_for_approval=args.wait)
    except NotForwardedError as err:
        print(f"governagents: not forwarded (decision {err.decision_id}): {err}", file=stderr)
        return EXIT_NOT_FORWARDED
    except PolicyDeniedError as err:
        print(f"governagents: denied by policy (decision {err.decision_id}): {err}", file=stderr)
        return EXIT_DENIED
    except ApprovalPendingError as err:
        print(f"governagents: approval required: {err.approval_id} (decision {err.decision_id}); once it is approved, re-run the same command with --approval {err.approval_id}", file=stderr)
        return EXIT_PENDING
    except (GovernAgentsError, ValueError, OSError) as err:
        print(f"governagents: {err}", file=stderr)
        return EXIT_ERROR
    response = reply.get("response") if isinstance(reply, dict) else None
    response = response if isinstance(response, dict) else {}
    upstream = response.get("status")
    if args.json:
        stdout.write((json.dumps(reply) + "\n").encode("utf-8"))
    else:
        text = response.get("body") or ""
        stdout.write(base64.b64decode(text) if response.get("bodyEncoding") == "base64" else str(text).encode("utf-8"))
    truncated = " (truncated)" if response.get("truncated") else ""
    print(f"governagents: {args.method} {args.url}: upstream {upstream}{truncated} (decision {reply.get('decisionId')})", file=stderr)
    return EXIT_OK if isinstance(upstream, int) and upstream < 400 else EXIT_UPSTREAM_STATUS


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
