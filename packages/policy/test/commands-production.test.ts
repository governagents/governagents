/**
 * The production signal: built-in markers (`prod`,
 * `production`, `prd`) in contexts, namespaces, profiles, workspaces, hosts
 * and env files, and the rule that a target that cannot be resolved (a
 * variable, an implicit kube context, a default workspace) is production.
 *
 * The command cases live in `corpus/production/signal.jsonl`.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  classifyCommand,
  commandProductionSignal,
  hasProductionMarker,
  hasProductionMarkers,
  hostOf,
  normalise,
  parseCommand,
  productionSignal,
  productionTargets,
  PRODUCTION_ENV_VARS,
  PRODUCTION_MARKER_KINDS,
  PRODUCTION_MARKER_LIMITS,
  PRODUCTION_TARGET_KINDS,
  productionMarkersFrom,
  type ProductionWhy,
} from '../src/commands';
import { BUILTIN_SECRET_DETECTORS, localSecretScan } from '../src/hook-local';

interface ProductionCase {
  command: string;
  production: boolean;
  why?: ProductionWhy;
  note: string;
}

const CASES: ProductionCase[] = readFileSync(join(import.meta.dir, 'corpus', 'production', 'signal.jsonl'), 'utf8')
  .split('\n')
  .filter((l) => l.trim())
  .map((l) => JSON.parse(l) as ProductionCase);

const CWD = '/Users/dev/proj';
const signal = (command: string, cwd = CWD) => commandProductionSignal(normalise(parseCommand(command)), { cwd });

describe('the production corpus', () => {
  it('covers markers, unresolved and implicit targets, and the default workspace, both ways', () => {
    const whys = new Set(CASES.map((c) => c.why));
    for (const w of ['marker', 'unresolved', 'implicit', 'default-workspace'] as const) expect(whys.has(w)).toBe(true);
    expect(CASES.filter((c) => c.production).length).toBeGreaterThanOrEqual(20);
    expect(CASES.filter((c) => !c.production).length).toBeGreaterThanOrEqual(15);
  });

  for (const c of CASES) {
    it(`${c.command}  (${c.note})`, () => {
      const s = signal(c.command);
      expect(s.production).toBe(c.production);
      if (c.why) expect(s.reasons.map((r) => r.why)).toContain(c.why);
      // classifyCommand carries the same signal.
      expect(classifyCommand(c.command, { cwd: CWD, workspaceRoot: CWD }).command.production).toBe(c.production);
    });
  }
});

describe('the Tests rows', () => {
  it('terraform destroy in a default workspace is production', () => {
    const s = signal('terraform destroy');
    expect(s).toMatchObject({ production: true, unresolved: true });
    expect(s.reasons).toContainEqual({ kind: 'terraform-workspace', value: '', why: 'implicit', source: 'terraform destroy' });
    expect(signal('terraform workspace select default && terraform destroy').reasons.map((r) => r.why)).toEqual(['default-workspace']);
  });

  it('kubectl --context prod-eu delete … is production', () => {
    expect(signal('kubectl --context prod-eu delete ns payments').reasons).toEqual([{ kind: 'kube-context', value: 'prod-eu', why: 'marker', source: 'kubectl --context' }]);
  });

  it('a $DATABASE_URL target is unresolved and production', () => {
    const s = signal('psql $DATABASE_URL -c "truncate users"');
    expect(s).toMatchObject({ production: true, unresolved: true });
    expect(s.reasons[0]).toMatchObject({ kind: 'database-url', why: 'unresolved' });
  });
});

describe('markers', () => {
  it('match tokens, not substrings', () => {
    for (const v of ['prod', 'PROD', 'prod-eu', 'eu-prod', 'production', 'prd', 'prd01', 'prod2', 'db.prod.internal', '.env.production', 'myProdDb', 'arn:aws:eks:us-east-1:1:cluster/prod']) expect(hasProductionMarker(v)).toBe(true);
    for (const v of ['products', 'preprod', 'nonprod', 'reproduction', 'produce', 'staging', 'dev', 'prodigy', '']) expect(hasProductionMarker(v)).toBe(false);
  });

  it('reduce URLs to hosts, so reasons never carry credentials', () => {
    expect(hostOf('postgres://app:s3cret@db.prod.internal:5432/app?sslmode=require')).toBe('db.prod.internal');
    expect(hostOf('deploy@prod-1:/srv')).toBe('prod-1');
    expect(hostOf('https://[::1]:8443/x')).toBe('::1');
    expect(hostOf('postgresql://u@h1:5432,h2:5433/db')).toBe('h1,h2');
    const s = signal('psql postgres://app:s3cret@db.prod.internal:5432/app');
    expect(JSON.stringify(s)).not.toContain('s3cret');
    expect(s.reasons[0]!.value).toBe('db.prod.internal');
  });

  it('take a tenant\'s own markers (2b.2 fills them)', () => {
    const targets = productionTargets(normalise(parseCommand('kubectl --context eks-main delete pod x && curl -X DELETE https://api.acme.io/x && psql -h pg.acme.internal -c "drop table t"')));
    expect(productionSignal(targets).production).toBe(false);
    expect(productionSignal(targets, { markers: { kubeContexts: ['EKS-MAIN'] } }).reasons).toEqual([{ kind: 'kube-context', value: 'eks-main', why: 'tenant-marker', source: 'kubectl --context' }]);
    expect(productionSignal(targets, { markers: { hosts: ['*.acme.io'] } }).production).toBe(true);
    expect(productionSignal(targets, { markers: { databaseHosts: ['pg.acme.internal'] } }).production).toBe(true);
    expect(productionSignal(targets, { markers: { hosts: ['acme.io.evil'] } }).production).toBe(false);
    const arn = productionTargets(normalise(parseCommand('aws --profile ops rds delete-db-cluster --db-cluster-identifier arn:aws:rds:us-east-1:123456789012:cluster:main')));
    expect(productionSignal(arn).production).toBe(false);
    expect(productionSignal(arn, { markers: { awsAccounts: ['123456789012'] } }).reasons.map((r) => r.why)).toEqual(['tenant-marker']);
    expect(productionSignal([{ kind: 'terraform-workspace', value: 'blue', source: 't' }], { markers: { terraformWorkspaces: ['blue'] } }).production).toBe(true);
    expect(productionSignal([{ kind: 'paas-project', value: 'web-app', source: 't' }], { markers: { paasProjects: ['web-app'] } }).production).toBe(true);
    // A tenant marker never applies to an implicit or unresolved target: those are production anyway.
    expect(classifyCommand('kubectl --context eks-main get pods', { markers: { kubeContexts: ['eks-main'] } }).command.production).toBe(true);
  });
});

describe('unresolved targets', () => {
  it('a variable anywhere a target is named', () => {
    expect(signal('kubectl --context $CTX delete pod x').reasons.map((r) => r.why)).toEqual(['unresolved']);
    expect(signal('terraform workspace select "$ENV" && terraform destroy').production).toBe(true);
    expect(signal('aws --profile "$(pick-profile)" s3 ls').production).toBe(true);
    expect(signal('env DATABASE_URL=$X npx prisma migrate reset').reasons.map((r) => r.why)).toContain('unresolved');
    expect(signal('kubectl config use-context $NEXT && kubectl delete pod x').production).toBe(true);
  });

  it('an environment variable an outer command sets out of sight', () => {
    // The value is set outside the string the inner command runs in.
    expect(signal("AWS_PROFILE=dev bash -c 'aws s3 ls'").production).toBe(true);
  });

  it('`cd` to a computed directory makes the Terraform directory unresolved', () => {
    expect(signal('cd "$STACK_DIR" && terraform workspace select dev && terraform apply').production).toBe(true);
    expect(signal('cd envs/dev && terraform workspace select dev && terraform apply').production).toBe(false);
    expect(signal('cd envs/prod && terraform workspace select dev && terraform apply').production).toBe(true);
  });

  it('the working directory names the environment for Terraform', () => {
    expect(signal('terraform workspace select main && terraform apply', '/Users/dev/infra/production').production).toBe(true);
    expect(signal('terraform workspace select main && terraform apply', '/Users/dev/infra/dev').production).toBe(false);
  });
});

describe('more tools', () => {
  const cases: Array<[string, boolean]> = [
    ['az group delete -n rg-app --yes', true],
    ['az --subscription acme-dev group delete -n rg --yes', false],
    ['az account set -s acme-prod && az group delete -n rg --yes', true],
    ['az account set --subscription acme-dev && az group delete -n rg --yes', false],
    ['az login', false],
    ['railway up', true],
    ['railway up -e staging', false],
    ['railway environment production && railway up', true],
    ['railway environment staging && railway up', false],
    ['heroku pg:reset -a myapp-prod --confirm myapp-prod', true],
    ['heroku pg:reset -a myapp-staging -r staging', false],
    ['heroku run rake db:migrate -r production', true],
    ['fly deploy -c fly.production.toml', true],
    ['fly apps destroy -a web-preview', false],
    ['op run --env-file .env.prod -- npm run migrate', true],
    ['op run --env-file .env.dev -- npm run migrate', false],
    ['direnv exec envs/prod terraform apply', true],
    ['terraform workspace select main && terraform apply -var env=prod', true],
    ['terraform workspace select main && terraform apply -var-file=staging.tfvars', false],
    ['terraform workspace select main && terraform apply -var-file prd.tfvars', true],
    ['scp dump.sql deploy@db-prd-2:/tmp/', true],
    ['scp dump.sql deploy@db-dev-2:/tmp/', false],
    ['pulumi destroy --yes', true],
    ['pulumi destroy --stack acme/dev --yes', false],
    ['pulumi stack select acme/production && pulumi up --yes', true],
    ['pulumi stack select acme/dev && pulumi up --yes', false],
    ['pulumi stack ls', false],
    ['gcloud config set project acme-prod && gcloud sql instances delete db', true],
    ['gcloud config set project acme-dev && gcloud sql instances delete db', false],
    ['kubectx prod-us && kubectl delete pod x', true],
    ['kubectx kind-dev && kubectl delete pod x', false],
    ['HELM_KUBECONTEXT=dev helm uninstall api', false],
    ['helm uninstall api', true],
    ['stern -n production api', true],
    ['docker --context prod-swarm service rm api', true],
    ['docker -H ssh://deploy@prod-1 ps', true],
    ['DOCKER_HOST=tcp://build.internal:2376 docker system prune -af', false],
    ['mongosh mongodb+srv://u:p@cluster0.prod.mongodb.net/app --eval "db.dropDatabase()"', true],
    ['redis-cli -u redis://cache.dev.internal:6379 FLUSHALL', false],
    ['dotenv -e .env.production -- prisma migrate deploy', true],
    ['npx prisma db execute --url "$PROD_DB" --file x.sql', true],
    ['supabase db push --project-ref prodref123', false],
    ['netlify deploy --prod', true],
    ['vercel env pull --environment=production', true],
    ['firebase deploy -P acme-prod', true],
    ['serverless remove --stage prod', true],
    ['sls deploy -s dev --aws-profile dev', false],
    ['cdk destroy --profile production', true],
    ['cdk destroy --profile dev', false],
    ['doppler run -- ./deploy.sh', true],
    ['DOPPLER_CONFIG=dev doppler run -- ./deploy.sh', false],
    ['aws-vault exec dev -- aws s3 ls', false],
    ['aws s3 ls --endpoint-url=http://127.0.0.1:4566', false],
    ['unset AWS_PROFILE; export AWS_PROFILE=dev; aws s3 ls', false],
    ['kubectl exec -it api-0 -- sh', true],
    ['kubectl exec --context dev -n default api-0 -- ls', false],
    ['kubectl config use-context dev && kubectl exec api-0 -- ls', false],
    ['ssh dev-box ls', false],
  ];
  for (const [command, production] of cases) {
    it(`${command} is ${production ? '' : 'not '}production`, () => expect(signal(command).production).toBe(production));
  }

  it('a database URL takes a tenant marker for its host', () => {
    const t = productionTargets(normalise(parseCommand('DATABASE_URL=postgres://u:p@main.db.acme.io/app npx prisma migrate deploy')));
    expect(productionSignal(t).production).toBe(false);
    expect(productionSignal(t, { markers: { databaseHosts: ['main.db.acme.io'] } }).production).toBe(true);
    expect(productionSignal(t, { markers: { hosts: ['*.acme.io'] } }).production).toBe(true);
  });
});

describe('what is not production', () => {
  it('everyday development commands', () => {
    for (const c of ['git status', 'npm install', 'bun test', 'ls -la', 'docker ps', 'make build', 'psql -d app_dev -c "select 1"', 'curl -s http://localhost:3000/health', 'python manage.py test', 'npm install --production']) {
      expect(signal(c).production).toBe(false);
    }
  });

  it('local kubectl, helm and cloud commands have no implicit target', () => {
    for (const c of ['kubectl config get-contexts', 'kubectl version --client', 'helm template chart', 'helm repo add x https://x', 'aws configure list', 'gcloud config list', 'az login', 'terraform fmt', 'terraform init', 'terraform validate']) {
      expect(signal(c).production).toBe(false);
    }
  });
});

describe('tables', () => {
  it('every env variable names a known kind, and no secret-bearing variable is read for its value except URLs', () => {
    for (const [name, kind] of Object.entries(PRODUCTION_ENV_VARS)) {
      expect(PRODUCTION_TARGET_KINDS as readonly string[]).toContain(kind);
      expect(name).toMatch(/^[A-Z][A-Z0-9_]*$/);
      expect(name).not.toMatch(/TOKEN|SECRET|PASSWORD|KEY$/);
    }
  });
});

describe('tenant production markers (2b.2)', () => {
  const MARKERS = { hosts: ['*.acme.io'], databaseHosts: ['*.acme.internal'], kubeContexts: ['eks-main'], awsAccounts: ['123456789012'], terraformWorkspaces: ['blue'], paasProjects: ['acme-main'], protectedBranches: ['deploy/*', 'refs/heads/hotfix'] };
  const scrubbed = (command: string) => {
    // What the hook sends: every secret as its fingerprint token, with a fixed key here.
    const r = localSecretScan(command, { key: new Uint8Array(32).fill(7), detectors: BUILTIN_SECRET_DETECTORS });
    if (!r.ok) throw new Error(r.reason);
    return r.value;
  };

  it('mark targets as production: hosts, database hosts, kube contexts, AWS accounts, workspaces, PaaS and GCP projects', () => {
    const cases: Array<[string, string]> = [
      ['curl -X DELETE https://api.acme.io/v1/users/1', 'hosts'],
      ['psql -h pg.acme.internal -c "drop table t"', 'databaseHosts'],
      ['kubectl --context eks-main delete ns payments', 'kubeContexts'],
      ['aws --profile ops rds delete-db-cluster --db-cluster-identifier arn:aws:rds:us-east-1:123456789012:cluster:main', 'awsAccounts'],
      ['terraform workspace select blue && terraform destroy -auto-approve', 'terraformWorkspaces'],
      ['heroku pg:reset -a acme-main', 'paasProjects'],
      ['gcloud --project acme-main compute instances delete vm1', 'paasProjects'],
    ];
    for (const [command, kind] of cases) {
      const without = classifyCommand(command, { cwd: CWD });
      const withMarkers = classifyCommand(command, { cwd: CWD, markers: MARKERS });
      expect({ command, production: without.command.production }).toEqual({ command, production: false });
      expect({ command, production: withMarkers.command.production }).toEqual({ command, production: true });
      // Only the list that names the target makes it production.
      const only = classifyCommand(command, { cwd: CWD, markers: { [kind]: MARKERS[kind as keyof typeof MARKERS] } });
      expect({ command, kind, production: only.command.production }).toEqual({ command, kind, production: true });
      // The production tier follows: a destructive id is critical with the marker and not without it (curl's DELETE
      // to an unknown API raises no id, so only its production flag changes).
      if (kind !== 'hosts') {
        expect({ command, critical: without.command.criticalRiskIds.length > 0 }).toEqual({ command, critical: false });
        expect({ command, critical: withMarkers.command.criticalRiskIds.length > 0 }).toEqual({ command, critical: true });
      }
    }
  });

  it('are matched against the credential-stripped values the hook sends: the URL\'s host, never the token or a password', () => {
    for (const raw of ['psql postgres://app:S3cr3tPassw0rd99@pg.acme.internal:5432/app -c "drop table users"', 'DATABASE_URL=postgres://app:S3cr3tPassw0rd99@pg.acme.internal/app npx prisma migrate reset --force']) {
      const sent = scrubbed(raw);
      expect(sent).toContain('⟦secret:secret.database-url-password:');
      expect(sent).not.toContain('S3cr3tPassw0rd99');
      expect(classifyCommand(sent, { cwd: CWD }).command.production).toBe(false);
      const out = classifyCommand(sent, { cwd: CWD, markers: { databaseHosts: ['*.acme.internal'] } });
      expect(out.command.production).toBe(true);
      expect(out.command.criticalRiskIds.length).toBeGreaterThan(0);
      const s = commandProductionSignal(normalise(parseCommand(sent)), { markers: { databaseHosts: ['*.acme.internal'] } });
      expect(s.reasons.find((r) => r.why === 'tenant-marker')).toMatchObject({ kind: 'database-url', value: 'pg.acme.internal', why: 'tenant-marker' });
      expect(JSON.stringify(s.reasons)).not.toContain('secret');
    }
  });

  it('a host marker matches exactly or, with *., its subdomains, never a lookalike', () => {
    const t = (host: string) => productionSignal([{ kind: 'host', value: `https://${host}/x`, source: 'curl URL' }], { markers: { hosts: ['*.acme.io', 'api.example.com'] } }).production;
    expect(t('api.acme.io')).toBe(true);
    expect(t('a.b.acme.io')).toBe(true);
    expect(t('acme.io')).toBe(true);
    expect(t('API.EXAMPLE.COM')).toBe(true);
    expect(t('evilacme.io')).toBe(false);
    expect(t('acme.io.evil.com')).toBe(false);
    expect(t('x.api.example.com')).toBe(false);
  });

  it('protected branches feed git.force-push and git.history-rewrite (critical on a protected branch), not the signal', () => {
    const git = { branch: 'feature/x' };
    const push = (command: string, markers?: typeof MARKERS) => classifyCommand(command, { cwd: CWD, git, ...(markers ? { markers } : {}) });
    expect(push('git push --force origin deploy/eu').command.criticalRiskIds).not.toContain('git.force-push');
    expect(push('git push --force origin deploy/eu', MARKERS).command.criticalRiskIds).toContain('git.force-push');
    expect(push('git push --force origin deploy/eu', MARKERS).command.production).toBe(false);
    // `refs/heads/` in a marker is dropped; `*` stays within one segment.
    expect(push('git push --force origin hotfix', MARKERS).command.criticalRiskIds).toContain('git.force-push');
    expect(push('git push --force origin deploy/eu/2', MARKERS).command.criticalRiskIds).not.toContain('git.force-push');
    expect(push('git push --force origin feature/x', MARKERS).command.criticalRiskIds).not.toContain('git.force-push');
    // The built-in protected branches stay protected with markers set.
    expect(push('git push --force origin main', MARKERS).command.criticalRiskIds).toContain('git.force-push');
    // A rebase on a branch the tenant protects is a history rewrite.
    expect(classifyCommand('git rebase -i HEAD~3', { cwd: CWD, git: { branch: 'deploy/eu' } }).command.riskIds).not.toContain('git.history-rewrite');
    expect(classifyCommand('git rebase -i HEAD~3', { cwd: CWD, git: { branch: 'deploy/eu' }, markers: MARKERS }).command.riskIds).toContain('git.history-rewrite');
  });

  it('only ever add: built-in markers, unresolved and implicit targets stay production with markers set', () => {
    for (const c of ['kubectl --context prod-eu delete ns x', 'psql $DATABASE_URL -c "drop table t"', 'kubectl delete ns x', 'terraform destroy']) {
      expect(signal(c).production).toBe(true);
      expect(commandProductionSignal(normalise(parseCommand(c)), { cwd: CWD, markers: MARKERS }).production).toBe(true);
    }
  });

  it('productionMarkersFrom reads stored or profile markers leniently, and hasProductionMarkers says whether any is set', () => {
    expect(productionMarkersFrom(undefined)).toEqual({});
    expect(productionMarkersFrom('x')).toEqual({});
    expect(productionMarkersFrom([])).toEqual({});
    expect(productionMarkersFrom({ hosts: [' api.acme.io ', 'API.ACME.IO', '', 'two words', 42, 'a\u0000b', 'x'.repeat(PRODUCTION_MARKER_LIMITS.chars + 1)], kubeContexts: 'eks-main', unknown: ['x'], awsAccounts: [] })).toEqual({ hosts: ['api.acme.io'] });
    const many = productionMarkersFrom({ paasProjects: Array.from({ length: PRODUCTION_MARKER_LIMITS.perKind + 20 }, (_, i) => `p${i}`) });
    expect(many.paasProjects).toHaveLength(PRODUCTION_MARKER_LIMITS.perKind);
    expect(PRODUCTION_MARKER_KINDS).toEqual(['hosts', 'kubeContexts', 'awsAccounts', 'terraformWorkspaces', 'paasProjects', 'protectedBranches', 'databaseHosts']);
    expect(hasProductionMarkers(undefined)).toBe(false);
    expect(hasProductionMarkers({})).toBe(false);
    expect(hasProductionMarkers({ hosts: [] })).toBe(false);
    expect(hasProductionMarkers({ protectedBranches: ['deploy/*'] })).toBe(true);
  });
});
