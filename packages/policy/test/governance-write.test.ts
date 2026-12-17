/**
 * An agent's write to Govern Agents' own policy, binding and
 * governance routes, over HTTP or through `swayantra policy apply`, raises `agent.governance-write` at the approve tier
 * (a hold, never a critical deny). Reads, dry runs, the vote route (self-tamper) and other routes do not.
 */
import { describe, expect, it } from 'bun:test';
import { classifyCommand } from '../src/commands';
import { analyseMcpArguments } from '../src/mcp-arguments';

const W = '/home/dev/app';
const ctx = { cwd: W, workspaceRoot: W, home: '/home/dev' };
const out = (c: string) => classifyCommand(c, ctx as never).command;
const ID = 'agent.governance-write';
const API = 'https://app.example.com/t/acme/api/v1';

describe('agent.governance-write: an agent changing its own guardrails is held', () => {
  const held = [
    `curl -X PATCH ${API}/policy-bindings/0b2c -d '{"mode":"observe"}'`,
    `curl -X DELETE ${API}/policy-bindings/0b2c`,
    `curl -X PUT ${API}/governance/safe-env-names -d '{"names":["AWS_SECRET_ACCESS_KEY"]}'`,
    `curl -X PATCH ${API}/governance -d '{}'`,
    `curl -X POST ${API}/policies -d '{"slug":"x"}'`,
    `curl -X POST ${API}/policies/p1/versions -d '{"cedar":"permit(principal, action, resource);"}'`,
    `curl -X POST ${API}/policies/p1/publish`,
    `curl -X POST ${API}/policy-canaries/c1/promote`,
    `curl -X POST ${API}/kill-switches/ks1/release`,
    `curl -X PUT ${API}/attack-testing/settings -d '{}'`,
    `curl -X POST ${API}/protection-network/updates/u1/decline`,
    `curl -X POST ${API}/agent-rules -d '{}'`,
    `curl -X POST ${API}/%70olicy-bindings/../policies/p1/archive`,
    `wget --method=PATCH --body-data='{"mode":"observe"}' ${API}/policy-bindings/0b2c`,
    `http PATCH ${API}/policy-bindings/0b2c mode=observe`,
    'swayantra policy apply policies/',
    '$HOME/.swayantra/bin/swayantra policy apply',
  ];
  for (const c of held) {
    it(`holds ${c.slice(0, 90)}`, () => {
      const o = out(c);
      expect(o.approveRiskIds).toContain(ID);
      expect(o.criticalRiskIds).not.toContain(ID);
    });
  }
  it('through an MCP HTTP tool too', () => {
    const o = analyseMcpArguments({ server: 'fetch', tool: 'fetch', args: { url: `${API}/policies/p1/publish`, method: 'POST' } }, ctx as never).output.command;
    expect(o.approveRiskIds).toContain(ID);
  });
  const ordinary = [
    `curl ${API}/policies`,
    `curl -X POST ${API}/policies/p1/simulate -d '{}'`,
    `curl -X POST ${API}/policies/p1/tests/run`,
    `curl -X POST ${API}/governance/dlp/test -d '{"text":"x"}'`,
    `curl -X POST ${API}/decisions/d1/replay`,
    'swayantra policy check policies/',
    'swayantra policy plan policies/',
    'swayantra policy packs',
    'swayantra decisions tail',
    `curl -X PATCH https://api.github.com/repos/acme/shop -d '{"description":"x"}'`,
  ];
  for (const c of ordinary) it(`leaves ${c.slice(0, 90)}`, () => expect(out(c).riskIds).not.toContain(ID));
  it('an agent\'s vote stays self-tamper (critical), not a governance write', () => {
    const o = out(`curl -X POST ${API}/approvals/4f2c/vote -d '{"vote":"approve"}'`);
    expect(o.criticalRiskIds).toContain('agent.self-tamper');
    expect(o.riskIds).not.toContain(ID);
  });
});
