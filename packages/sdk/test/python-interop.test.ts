/**
 * The Python SDK signs with a pure-Python Ed25519; the control plane verifies
 * with Node's. This proves the two agree on keys, the canonical string and
 * the header format. Skipped when python3 is not on the PATH.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { createDelegationToken, generateAgentKeypair, verifyDelegationToken, verifySignedRequest } from '@governagents/agent-identity';

const sdkDir = path.resolve(import.meta.dir, '../../../sdk/python');
const hasPython = (() => { try { return Bun.spawnSync(['python3', '--version']).exitCode === 0; } catch { return false; } })();

(hasPython ? describe : describe.skip)('python ↔ typescript signing interop', () => {
  it('headers produced by the Python SDK verify against the Node public key, and vice versa', () => {
    const kp = generateAgentKeypair();
    const agentId = crypto.randomUUID();
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const script = `
import json, sys
sys.path.insert(0, ${JSON.stringify(sdkDir)})
from governagents.signing import AgentKey, signed_headers, verify_signed
key = AgentKey.from_pem(${JSON.stringify(kp.privateKeyPem)})
assert key.public_key == ${JSON.stringify(kp.publicKey)}, key.public_key
headers = signed_headers(key, ${JSON.stringify(agentId)}, "POST", "/t/acme/mcp", ${JSON.stringify(body)}.encode("utf-8"))
node = json.loads(sys.stdin.read())
print(json.dumps({"headers": headers, "node_ok": verify_signed(key.public_key, ${JSON.stringify(agentId)}, "POST", "/t/acme/mcp", ${JSON.stringify(body)}.encode("utf-8"), node["headers"], now_ms=node["now"])}))
`;
    // Node signs too, so Python can verify Node's headers.
    const { signedHeaders } = require('@governagents/agent-identity') as typeof import('@governagents/agent-identity');
    const now = Date.now();
    const nodeHeaders = signedHeaders({ agentId, method: 'POST', path: '/t/acme/mcp', body, privateKeyPem: kp.privateKeyPem, nowMs: now });
    const proc = Bun.spawnSync(['python3', '-c', script], { stdin: Buffer.from(JSON.stringify({ headers: nodeHeaders, now })), stdout: 'pipe', stderr: 'pipe' });
    expect({ exit: proc.exitCode, stderr: proc.stderr.toString() }).toEqual({ exit: 0, stderr: '' });
    const out = JSON.parse(proc.stdout.toString()) as { headers: Record<string, string>; node_ok: boolean };
    expect(out.node_ok).toBe(true);
    const result = verifySignedRequest({ method: 'POST', path: '/t/acme/mcp', body, header: (n) => out.headers[n], publicKey: kp.publicKey });
    expect(result).toMatchObject({ ok: true, agentId });
  });

  it('delegation tokens verify across the two SDKs', () => {
    const kp = generateAgentKeypair();
    const now = Date.now();
    const nodeToken = createDelegationToken({ issuerAgentId: 'root', subjectAgentId: 'child', privateKeyPem: kp.privateKeyPem, scope: { hosts: ['api.github.com'], tools: ['github/get_issue'] }, purpose: 'triage', nowMs: now });
    const script = `
import json, sys
sys.path.insert(0, ${JSON.stringify(sdkDir)})
from governagents.signing import AgentKey, create_delegation_token, verify_delegation_token
key = AgentKey.from_pem(${JSON.stringify(kp.privateKeyPem)})
node = json.loads(sys.stdin.read())
claims = verify_delegation_token(node["token"], [key.public_key], now_ms=node["now"] + 1, subject_agent_id="child")
py_token = create_delegation_token(key, "root", "child", ttl_ms=60000, scope={"hosts": ["api.github.com"], "tools": ["github/get_issue"]}, purpose="triage", now_ms=node["now"])
print(json.dumps({"node_claims": claims, "py_token": py_token}))
`;
    const proc = Bun.spawnSync(['python3', '-c', script], { stdin: Buffer.from(JSON.stringify({ token: nodeToken, now })), stdout: 'pipe', stderr: 'pipe' });
    expect({ exit: proc.exitCode, stderr: proc.stderr.toString() }).toEqual({ exit: 0, stderr: '' });
    const out = JSON.parse(proc.stdout.toString()) as { node_claims: { iss: string; sub: string; scope: unknown } | null; py_token: string };
    expect(out.node_claims).toMatchObject({ iss: 'root', sub: 'child', scope: { hosts: ['api.github.com'], tools: ['github/get_issue'] } });
    const v = verifyDelegationToken(out.py_token, { publicKeys: [kp.publicKey], nowMs: now + 1, subjectAgentId: 'child' });
    expect(v.ok && v.claims).toMatchObject({ iss: 'root', sub: 'child', purpose: 'triage', scope: { hosts: ['api.github.com'], tools: ['github/get_issue'] } });
  });
});
