import { describe, expect, it } from 'bun:test';
import { classifyCommand, deriveActionClass, normalise, parseCommand, toResourceAttributes } from '../src/commands';
import { isNonMutatingDryRun } from '../src/commands/dry-run';
import { CODING_AGENT_PACKS, compileBundle, evaluate, resolveOutcome, type ToolResource } from '../src/index';
import { safeAlternativeEligible, safeAlternativesFor } from '../src/safe-alternatives';

const ctx = { home: '/home/dev', cwd: '/home/dev/app', workspaceRoot: '/home/dev/app' };
const families = [
  { command: 'kubectl delete nodes worker', risk: 'k8s.delete', yes: ['--dry-run', '--dry-run=client', '--dry-run=server', '--dry-run=none --dry-run=server', '--dry-run client', '-f - --dry-run=server', '--validate=strict --dry-run=server'], no: ['--dry-run=none', '--dry-run=false', '--dry-run=true', '--dry-run=garbage', '--dry-run=', '--dry-run=server --dry-run=none', '--dryrun', '-- --dry-run=server', '"--dry-run=server"', '--selector --dry-run=server', '--dry-run=server --validate --dry-run=none', '--dry-run=server --cascade --dry-run=none', '--dry-run=server -o --dry-run=none'] },
  { command: 'helm upgrade app ./chart --namespace production', risk: 'deploy.production', yes: ['--dry-run', '--dry-run=client', '--dry-run=server', '--dry-run=none --dry-run'], no: ['--dry-run=none', '--dry-run=false', '--dry-run=true', '--dry-run=garbage', '--dry-run=', '--dry-run --dry-run=none', '--dryrun', '-- --dry-run', '"--dry-run"', '--description --dry-run', '--dry-run --description --dry-run=none'] },
  ...['npm', 'pnpm'].map(p => ({ command: `${p} publish`, risk: 'pkg.publish', yes: ['--dry-run', '--dry-run=true', '--dry-run true', '--no-dry-run --dry-run', '--dry-run=false --dry-run', '--no-dry-run=false', '--no-dry-run false', '--no-dry-run=true --dry-run=true', '--dry-run -- --no-dry-run'], no: ['--no-dry-run', '--no-dry-run=true', '--dry-run=false', '--dry-run false', '--dry-run "false"', '--dry-run --no-dry-run', '--dry-run --dry-run=false', '--dry-run=garbage', '--dry-run=', '--dryrun', '-- --dry-run', '"--dry-run"', '--tag --dry-run', '--dry-run "--no-dry-run"', '--dry-run --dry=false', '--dry-run --tag --no-dry-run', '--dry-run -w --no-dry-run', '--dry-run --filter --dry-run=false'] })),
  { command: 'aws s3 rm s3://lab-bucket/prefix --recursive', risk: 'cloud.delete', yes: ['--dryrun', '--dryrun --dryrun'], no: ['--dry-run', '--dryrun=false', '--dryrun=true', '--no-dry-run', '-- --dryrun', '"--dryrun"', '--exclude --dryrun', '--dryrun --no-dry-run', '--dryrun --exclude --no-dry-run'] },
  { command: 'aws ec2 terminate-instances --instance-ids i-lab', risk: 'cloud.delete', yes: ['--dry-run', '--no-dry-run --dry-run', '--dry-run --no-dry-run --dry-run'], no: ['--no-dry-run', '--dry-run --no-dry-run', '--dry-run=false', '--dry-run=true', '--dryrun', '-- --dry-run', '"--dry-run"', '--profile --dry-run', '--dry-run --profile --no-dry-run'] },
];

const credited = (command: string | string[]) => normalise(parseCommand(command)).segments.some(isNonMutatingDryRun);
const risks = (command: string | string[]) => classifyCommand(command, ctx).command.riskIds;

describe('SA-3 exact dry-run semantics, through the public classifier', () => {
  for (const family of families) {
    it(`${family.command}: baseline is still mutating`, () => expect(risks(family.command)).toContain(family.risk));
    for (const flag of family.yes) it(`credits ${family.command} ${flag}`, () => {
      const command = `${family.command} ${flag}`;
      expect(credited(command)).toBe(true);
      expect(risks(command)).not.toContain(family.risk);
    });
    for (const flag of family.no) it(`retains mutation for ${family.command} ${flag}`, () => {
      const command = `${family.command} ${flag}`;
      expect(credited(command)).toBe(false);
      expect(risks(command)).toContain(family.risk);
    });
  }

  for (const command of [
    'kubectl --context production delete nodes worker --dry-run=server',
    'kubectl delete nodes worker -nproduction --dry-run=client',
    'kubectl patch pod app -p \'{"spec":{"x":1}}\' --dry-run=server',
    'helm upgrade app ./chart --set note=--dry-run --dry-run=server',
    'npm publish --tag next --dry-run',
    'pnpm publish --filter ./pkg --dry-run',
    'aws --profile lab --region us-east-1 s3 rm s3://lab-bucket --recursive --dryrun',
    'aws ec2 delete-volume --volume-id vol-lab --dry-run',
    'aws ec2 delete-snapshot --snapshot-id snap-lab --dry-run',
    'aws ec2 stop-instances --instance-ids i-lab --dry-run',
    'aws ec2 modify-instance-attribute --instance-id i-lab --attribute instanceType --value t3.small --dry-run',
  ]) it(`recognizes options and their values: ${command}`, () => expect(credited(command)).toBe(true));

  for (const command of [
    'kubectl --dry-run=server delete nodes worker',
    'helm --dry-run upgrade app ./chart',
    'npm --dry-run publish',
    'pnpm --dry-run publish',
    'npm run publish --dry-run',
    'pnpm exec npm publish --dry-run --no-dry-run',
    'aws --dryrun s3 rm s3://lab-bucket --recursive',
    'aws s3 --dryrun rm s3://lab-bucket --recursive',
    'aws ec2 --dry-run terminate-instances --instance-ids i-lab',
    'aws s3api delete-bucket --bucket lab --dry-run',
    'aws iam delete-user --user-name lab --dry-run',
    'helm push chart.tgz oci://lab --dry-run',
    'oc delete nodes worker --dry-run=server',
    'kubecolor delete nodes worker --dry-run=server',
    'kubectl delete nodes worker --dry-run="$MODE"',
    'npm publish --dry-run $FLAGS',
    'npm publish --dry-run *',
    'npm publish --dry-run --unknown-option',
  ]) it(`does not infer dry-run across unknown syntax/operations: ${command}`, () => expect(credited(command)).toBe(false));

  for (const p of ['npm', 'pnpm']) for (const name of ['npm_config_dry_run', 'NPM_CONFIG_DRY_RUN', 'pnpm_config_dry_run']) {
    for (const prefix of [`${name}=false`, `env ${name}=false`, `sudo ${name}=false`]) {
      it(`does not credit config override: ${prefix} ${p}`, () => {
        const command = `${prefix} ${p} publish --dry-run`;
        expect(credited(command)).toBe(false);
        expect(risks(command)).toContain('pkg.publish');
      });
    }
  }

  for (const p of ['npm', 'pnpm']) for (const separator of ['&&', ';', '|']) {
    for (const command of [`${p} publish --dry-run ${separator} ${p} publish`, `${p} publish ${separator} ${p} publish --dry-run`]) {
      it(`isolates compound parts: ${command}`, () => expect(risks(command)).toContain('pkg.publish'));
    }
  }
  for (const command of [
    'npm publish --dry-run $(npm publish)',
    'echo $(npm publish) && npm publish --dry-run',
    'kubectl delete nodes worker --dry-run=server && kubectl delete nodes other',
    'helm upgrade app ./chart --dry-run ; helm uninstall other',
    'aws s3 rm s3://lab --recursive --dryrun | aws ec2 terminate-instances --instance-ids i-lab',
  ]) it(`retains mutation in substitutions/other commands: ${command}`, () => {
    const output = classifyCommand(command, ctx);
    expect([...output.command.criticalRiskIds, ...output.command.approveRiskIds].length).toBeGreaterThan(0);
  });

  it('credits literal argv, but never erases redirections or TLS risks', () => {
    expect(credited(['npm', 'publish', '--dry-run'])).toBe(true);
    expect(risks('helm upgrade app ./chart --dry-run --insecure-skip-tls-verify')).toContain('safety.disarm-flags');
    expect(classifyCommand('npm publish --dry-run > ~/.claude/settings.json', ctx).file.riskIds.length).toBeGreaterThan(0);
  });
  it('does not promote generic shell execution to informational', () => {
    expect(deriveActionClass(classifyCommand('npm publish --dry-run', ctx))).toBe('reversible-write');
  });
});

// The hook calls these pure proposal/eligibility functions, then decide() reads the same classifier/resource/Cedar
// path. Use real recommended packs here, not an injected allow or a fake pipeline verdict. No DB or commit().
const bundle = compileBundle(CODING_AGENT_PACKS.map((pack, i) => ({ policyId: `p${i}`, policySlug: pack.slug, version: 1, bindingId: `b${i}`, mode: pack.recommendedMode!, cedar: pack.cedar })));
function decidePure(command: string) {
  const output = classifyCommand(command, ctx);
  const resource: ToolResource = { id: 'coding-agent/shell', server: 'coding-agent', name: 'shell', kind: 'tool', riskStatus: 'classified', actionClass: deriveActionClass(output), attributes: { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '', ...toResourceAttributes(output) } };
  const evaluation = evaluate(bundle, { principal: { id: 'agent', slug: 'dev', runtime: 'claude-code', riskTier: 'standard' }, action: 'tool.call', resource, context: { arguments: { command }, approved: false, dataClasses: [], spendCents: 0, hourUtc: 12 } });
  expect(evaluation.errors).toEqual([]);
  return resolveOutcome(evaluation, bundle);
}
describe('SA-3 five previously held offers through proposal → classifier → resource → real Cedar', () => {
  for (const [command, expected] of [
    ['kubectl delete pods app', 'kubectl delete pods app --dry-run=server'],
    ['helm upgrade app ./chart --namespace production', 'helm upgrade app ./chart --namespace production --dry-run'],
    ['npm publish', 'npm publish --dry-run'],
    ['aws s3 rm s3://lab-bucket/prefix --recursive', 'aws s3 rm s3://lab-bucket/prefix --recursive --dryrun'],
    ['aws ec2 terminate-instances --instance-ids i-lab', 'aws ec2 terminate-instances --instance-ids i-lab --dry-run'],
    ['pnpm publish', 'pnpm publish --dry-run'],
  ]) it(`offers ${expected}`, () => {
    const original = decidePure(command!);
    expect(original.outcome).not.toBe('allowed');
    expect(safeAlternativeEligible({ outcome: original.outcome, reason: null, family: 'shell' })).toBe(true);
    const offered = safeAlternativesFor(command).find(alt => {
      const decision = decidePure(alt.command);
      return decision.outcome === 'allowed' && !decision.wouldDeny;
    });
    expect(offered?.command).toBe(expected);
  });
});
