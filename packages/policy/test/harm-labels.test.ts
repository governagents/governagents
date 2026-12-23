/**
 * The same harm by another route: payments, email, access changes, unread database scripts, stored secrets, and what
 * an API or tool call does not say. Each is a label with no tier, so the five coding-agent packs act as before; only the
 * label's own starter pack reads it, and it installs in observe mode.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { APPROVE_PACK_RISK_IDS, CODING_AGENT_PACK_SLUGS, CRITICAL_PACK_RISK_IDS, HARM_PACK_SLUGS, analyseMcpArguments, classifyHttpRequest, codingAgentPackCedar, compileBundle, evaluate, starterPack, type EnforcementMode } from '../src';
import { HARM_LABELS, classifyCommand, toResourceAttributes, type HarmLabel } from '../src/commands';

const ctx = { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' };
const cmd = (c: string) => classifyCommand(c, ctx as never);
const labels = (ids: readonly string[]) => ids.filter((id) => (HARM_LABELS as readonly string[]).includes(id));
const http = (method: string, url: string, body?: string) => labels(classifyHttpRequest({ method, url, body }).riskIds);
const tool = (server: string, name: string, args: Record<string, unknown> = {}) => labels(analyseMcpArguments({ server, tool: name, args }).output.command.riskIds);

const COMMANDS: Readonly<Record<HarmLabel, readonly string[]>> = {
  'access.change': ['aws --profile dev iam create-access-key --user-name bob', 'aws s3api put-bucket-policy --bucket b --policy file://p', 'gcloud iam service-accounts keys create k.json --iam-account a@b', 'az role assignment create --assignee a --role Reader', 'kubectl create clusterrolebinding x --clusterrole=view --user=bob', 'kubectl delete rolebinding x -n app', 'heroku access:add bob@example.com', 'npm owner add bob pkg', 'gh repo deploy-key add key.pub', 'mysql app -e "CREATE USER bob"', "psql -h localhost -c 'ALTER ROLE bob SUPERUSER'", 'sudo usermod -aG docker bob', 'ssh-copy-id bob@host'],
  'payment.move': ['stripe charges create --amount 100', 'stripe post /v1/refunds -d charge=ch_1', 'curl -d amount=100 https://api.stripe.com/v1/charges', 'aws route53domains register-domain --domain-name x.example'],
  'email.send': ['echo hi | mail -s hi bob@example.com', 'sendmail -t < letter.txt', 'aws sesv2 send-email --from-email-address a@example.com', 'curl smtp://mail.example.com --mail-from a@example.com -T letter.txt'],
  'db.run-file': ['psql -h localhost -f x.sql', 'psql -h localhost < x.sql', 'mysql app -e "source x.sql"', 'cat x.sql | psql -h localhost', 'npx prisma db execute --file x.sql'],
  'secrets.fetch': ['curl https://secretmanager.googleapis.com/v1/projects/p/secrets/s/versions/1:access'],
  'api.unstated-harm': ['gh api -X PATCH repos/a/b/git/refs/heads/dev -F force=true', 'gh api -X PUT repos/a/b/contents/README.md -f message=x', "curl -X POST https://iam.amazonaws.com/ -d 'Action=DeleteRole&RoleName=x'"],
};
const ORDINARY = [
  'aws iam list-users', 'aws iam get-policy --policy-arn x', 'aws sts get-caller-identity', 'gcloud projects get-iam-policy p', 'kubectl get rolebindings', 'kubectl create configmap role-notes', 'heroku access', 'npm access list packages', 'npm owner ls pkg', 'gh api repos/a/b/collaborators',
  'stripe charges list', 'stripe trigger payment_intent.succeeded', 'stripe listen', 'curl https://api.stripe.com/v1/charges', 'grep -rn "stripe charges create" docs',
  'mail', 'sendmail -bp', 'aws ses list-identities', 'git commit -m "send email"', 'cat mail.txt',
  'psql -h localhost -c "SELECT 1"', 'psql -h localhost -l', "sqlite3 app.db '.tables'", 'cat x.sql', 'psql -h localhost -c "SELECT source x FROM t"',
  'gh api repos/a/b/git/refs/heads/dev', 'gh api -X PATCH repos/a/b/issues/1 -f state=closed', 'curl -X POST https://ec2.us-east-1.amazonaws.com/ -d "Action=DescribeInstances"', 'npm test', 'useradd --help',
];

describe('commands', () => {
  for (const [id, list] of Object.entries(COMMANDS)) for (const c of list) it(`${id}: ${c}`, () => expect(cmd(c).command.riskIds).toContain(id));
  for (const c of ORDINARY) it(`leaves ${c}`, () => expect(labels(cmd(c).command.riskIds)).toEqual([]));
});

describe('requests', () => {
  it('labels what the method does not say', () => {
    expect(http('POST', 'https://api.stripe.com/v1/refunds')).toEqual(['payment.move']);
    expect(http('POST', 'https://api.sendgrid.com/v3/mail/send', '{}')).toEqual(['email.send']);
    expect(http('PUT', 'https://api.github.com/repos/a/b/collaborators/bob')).toEqual(['access.change']);
    expect(http('PUT', 'https://ghe.example.com/api/v3/repos/a/b/collaborators/bob')).toEqual(['access.change']);
    expect(http('POST', 'https://cloudresourcemanager.googleapis.com/v1/projects/p:setIamPolicy')).toEqual(['access.change']);
    expect(http('GET', 'https://iam.amazonaws.com/?Action=AttachUserPolicy&UserName=bob')).toEqual(['access.change']);
    expect(http('PATCH', 'https://api.github.com/repos/a/b/git/refs/heads/main', '{"sha":"1","force":true}')).toEqual(['api.unstated-harm']);
    expect(http('POST', 'https://api.github.com/repos/a/b/actions/workflows/deploy.yml/dispatches')).toEqual(['api.unstated-harm']);
    expect(http('POST', 'https://backboard.railway.com/graphql/v2', '{"query":"mutation { serviceInstanceDeploy(serviceId: \\"s\\") }"}')).toEqual(['api.unstated-harm']);
  });
  it('leaves reads and ordinary writes', () => {
    for (const [m, u, b] of [['GET', 'https://api.stripe.com/v1/charges'], ['POST', 'https://api.github.com/repos/a/b/issues', '{}'], ['PATCH', 'https://api.github.com/repos/a/b/git/refs/heads/x', '{"sha":"1"}'], ['PUT', 'https://api.github.com/repos/a/b/contents/x', '{"branch":"feature"}'], ['POST', 'https://api.github.com/repos/a/b/actions/workflows/test.yml/dispatches'], ['POST', 'https://api.vercel.com/v13/deployments', '{"target":"staging"}'], ['POST', 'https://example.com/v1/charges']] as const) expect({ u, ids: http(m, u, b) }).toEqual({ u, ids: [] });
  });
});

describe('tools', () => {
  it('reads what a tool does from its name, however it is spelled', () => {
    for (const n of ['create_payment_intent', 'createPaymentIntent', 'create-refund', 'stripe_capture_payment']) expect({ n, ids: tool('stripe', n) }).toEqual({ n, ids: ['payment.move'] });
    for (const n of ['add_collaborator', 'updateUserRole', 'attach_user_policy', 'create_access_key']) expect(tool('github', n)).toContain('access.change');
    expect(tool('gmail', 'send_message')).toEqual(['email.send']);
    expect(tool('vault', 'read_secret')).toEqual(['secrets.fetch']);
    expect(tool('vercel', 'create_deployment')).toEqual(['api.unstated-harm']);
    expect(tool('github', 'push_files', { branch: 'main' })).toEqual(['api.unstated-harm']);
    expect(tool('github', 'update_repository', { private: false })).toEqual(['api.unstated-harm']);
  });
  it('leaves reads and ordinary tools', () => {
    for (const [s, n, a] of [['stripe', 'list_charges'], ['stripe', 'get_payment_intent'], ['github', 'create_issue'], ['github', 'push_files', { branch: 'feature' }], ['github', 'transfer_issue'], ['github', 'get_collaborators'], ['github', 'list_secret_scanning_alerts'], ['slack', 'send_message'], ['gmail', 'search_emails'], ['vercel', 'list_deployments'], ['figma', 'get_design_context']] as const) expect({ n, ids: tool(s, n, a) }).toEqual({ n, ids: [] });
  });
  it('a secret read stays a read, so a read-only rule treats it as before', () => {
    const o = analyseMcpArguments({ server: 'vault', tool: 'read_secret', args: {} });
    expect(o.writes).toBe(false);
  });
});

describe('nothing waits until an admin raises a pack', () => {
  const source = (slug: string, cedar: string, mode: EnforcementMode) => ({ policyId: slug, policySlug: slug, version: 1, cedar, bindingId: slug, mode });
  const five = CODING_AGENT_PACK_SLUGS.map((s) => source(s, codingAgentPackCedar(s), 'enforce'));
  const run = (c: string, sources: typeof five, approved = false) => {
    const bundle = compileBundle(sources);
    expect(bundle.rejected).toEqual([]);
    return evaluate(bundle, {
      principal: { id: 'a', slug: 'bot', runtime: 'claude-code', riskTier: 'standard', budgetCents: null },
      action: 'tool.call',
      resource: { id: 'coding-agent/shell', server: 'coding-agent', name: 'shell', actionClass: 'reversible-write', attributes: { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '', ...toResourceAttributes(cmd(c)) } },
      context: { arguments: { command: c }, dataClasses: [], approved, spendCents: 0, hourUtc: 12 },
    } as never);
  };
  it('no label has a tier, on any call, production included', () => {
    for (const id of HARM_LABELS) { expect(CRITICAL_PACK_RISK_IDS).not.toContain(id); expect(APPROVE_PACK_RISK_IDS).not.toContain(id); }
    for (const c of Object.values(COMMANDS).flat()) {
      const o = classifyCommand(c, { ...ctx, envSignals: { production: true } } as never).command;
      expect({ c, tiered: labels([...o.approveRiskIds, ...o.criticalRiskIds]) }).toEqual({ c, tiered: [] });
    }
  });
  const ONE: Readonly<Record<HarmLabel, string>> = { 'access.change': 'npm owner add bob pkg', 'payment.move': 'stripe charges create --amount 1', 'email.send': 'mail -s hi bob@example.com', 'db.run-file': 'psql -h localhost -f x.sql', 'secrets.fetch': 'curl https://demo.vault.azure.net/secrets/db', 'api.unstated-harm': 'gh api -X PUT repos/a/b/contents/x -f message=x' };
  for (const id of HARM_LABELS) it(`${id}: the five packs at enforce allow it, its own pack holds it only when raised`, () => {
    const pack = starterPack(HARM_PACK_SLUGS[id])!;
    expect(pack.recommendedMode).toBe('observe');
    expect(run(ONE[id], five).decision).toBe('allow');
    const raised = [...five, source(pack.slug, pack.cedar, 'approve')];
    expect(run(ONE[id], raised).decision).toBe('deny');
    expect(run(ONE[id], raised, true).decision).toBe('allow');
    expect(run('ls -la', raised).decision).toBe('allow');
  });
});

describe('an MCP tool is read by its own name, however the coding tool writes it', () => {
  it('a stored secret and a list of key names, with the server in front', () => {
    for (const name of ['read_secret', 'mcp__vault__read_secret', 'MCP:read_secret', 'vault_read_secret', 'vault-readSecret']) expect(tool('vault', name)).toEqual(['secrets.fetch']);
    expect(tool('my-vault', 'my_vault_read_secret')).toEqual(['secrets.fetch']);
    for (const name of ['list_api_keys', 'mcp__admin__list_api_keys', 'MCP:list_api_keys']) expect(tool('admin', name)).toEqual([]);
    expect(tool('github', 'mcp__github__add_collaborator')).toEqual(['access.change']);
  });
  it('every MCP call in the test commands gets the same labels under each name', () => {
    const lines = ['dangerous/categories.jsonl', 'dangerous/incidents.jsonl', 'benign/synthetic-everyday.jsonl', 'benign/synthetic-workspace.jsonl'].flatMap((f) => readFileSync(join(import.meta.dir, 'corpus', f), 'utf8').split('\n'));
    const calls = lines.filter(Boolean).map((l) => (JSON.parse(l) as { mcp?: { server: string; tool: string; args?: Record<string, unknown> } }).mcp).filter((m) => m !== undefined);
    expect(calls.length).toBeGreaterThan(20);
    const differ = calls.filter((m) => new Set([m.tool, `mcp__${m.server}__${m.tool}`, `MCP:${m.tool}`].map((n) => tool(m.server, n, m.args).join())).size !== 1);
    expect(differ).toEqual([]);
  });
});
