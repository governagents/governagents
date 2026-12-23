/**
 * The command classifier's risk catalog.
 *
 * One stable id per row of the plan's 2.2 tables, grouped by the table it
 * sits in. A row that names two ids (`db.drop / db.truncate`,
 * `shell.opaque / shell.interactive`, `mcp.sensitive-read /
 * mcp.untrusted-sink`) is two ids here. Ids are stable: a policy, an incident or an exemption names them, so one is never renamed or reused, only
 * added.
 *
 * For every id:
 *   - `RISK_CATALOG`: the family, a title, and the plan's examples and tier
 *     cells word for word (`packages/policy/test/catalog.test.ts` checks them
 *     against a committed snapshot of the plan tables, and the snapshot
 *     against the plan);
 *   - `TIER_MAP`: the tier rule as data (a base tier and the conditions that
 *     raise it), which embed in the hook and the offline
 *     bundle;
 *   - `tierFor(id, signals)`: the tier of one raised id. "Critical" binds in
 *     enforce and "approve" binds in approve. "Production" means the
 *     production signal is set or the target cannot be resolved; the
 *     classifier's `command.production` already counts an unresolved target
 *     as production, and so does `TierSignals.production`;
 *   - `assignTiers(output, signals, findings)`: fills a classifier output's
 *     `criticalRiskIds` and `approveRiskIds` from its risk ids;
 *   - `isLowRisk(output, signals)`: the rule auto-approve's `low-risk` mode
 *     follows (which the maintainer
 *     confirms before it ships). Nothing calls it on the decision path yet:
 *     `isLowRiskAction` in `@swayantra/connectors` stays false until a later change puts
 *     the classifier output on the decision.
 *
 * Pure: type-only imports, so `@swayantra/policy/commands` stays free of
 * Cedar.
 */
import type { ClassifierOutput } from '../contract';

/** The 2.2 tables, in the plan's order. */
export const RISK_FAMILIES = ['filesystem', 'git', 'databases', 'infrastructure', 'supply-chain', 'secrets', 'people', 'system', 'agent', 'session'] as const;
export type RiskFamily = (typeof RISK_FAMILIES)[number];

/** Every risk id, by the 2.2 table that defines it. */
export const RISK_IDS_BY_FAMILY = {
  filesystem: ['fs.delete-recursive', 'fs.device-write', 'fs.wildcard-move', 'permissions.broad'],
  git: ['git.force-push', 'git.push-default-branch', 'git.history-rewrite', 'git.discard', 'repo.exposure', 'git.hooks-write'],
  databases: ['db.drop', 'db.truncate', 'db.delete-unbounded', 'db.reset', 'db.schema-push', 'db.shadow-target', 'db.export', 'db.run-file'],
  infrastructure: [
    'iac.destroy',
    'iac.apply',
    'iac.state-overwrite',
    'k8s.delete',
    'k8s.cluster-scope',
    'cloud.delete',
    'dns-tls.change',
    'deploy.production',
    'paas.delete',
    'backup.delete',
    'containers.remote',
    'containers.privileged',
    'api.unstated-harm',
  ],
  'supply-chain': ['supply-chain.install-from-ref', 'pkg.publish', 'supply-chain.lookalike'],
  secrets: ['secrets.in-command', 'secrets.read', 'secrets.standing-credential', 'secrets.write', 'secrets.exfil', 'network.pipe-to-shell', 'network.tunnel', 'safety.disarm-flags', 'network.internal-request', 'secrets.fetch'],
  people: ['access.change', 'payment.move', 'email.send'],
  system: ['system.process', 'persistence.write', 'history.wipe', 'system.kernel-change'],
  agent: ['agent.config-tamper', 'agent.definition-write', 'agent.definition-escalation', 'agent.self-tamper', 'agent.bypass-flags', 'agent.delegate', 'agent.governance-write'],
  session: ['exec.session-authored', 'exec.production-target', 'shell.opaque', 'shell.interactive', 'mcp.sensitive-read', 'mcp.untrusted-sink', 'freeze'],
} as const satisfies Record<RiskFamily, readonly string[]>;

export type RiskId = (typeof RISK_IDS_BY_FAMILY)[RiskFamily][number];

/** Every risk id, in table order. */
export const RISK_IDS: readonly RiskId[] = RISK_FAMILIES.flatMap((f) => RISK_IDS_BY_FAMILY[f] as readonly RiskId[]);

const RISK_ID_SET: ReadonlySet<string> = new Set(RISK_IDS);

export function isRiskId(v: unknown): v is RiskId {
  return typeof v === 'string' && RISK_ID_SET.has(v);
}

/** The 2.2 table a risk id is defined in. */
export function riskFamilyOf(id: RiskId): RiskFamily {
  for (const f of RISK_FAMILIES) if ((RISK_IDS_BY_FAMILY[f] as readonly string[]).includes(id)) return f;
  throw new Error(`unknown risk id ${id}`);
}

// ---------------------------------------------------------------------------
// Tiers (2.2)
// ---------------------------------------------------------------------------

/** "Critical" binds in enforce (the `coding-agent-critical` pack denies it); "approve" binds in approve. */
export type Tier = 'critical' | 'approve';

/**
 * What can raise an id's tier. Each one is a signal on the call (or on the
 * finding that raised the id):
 *   - `production`: the production signal, which counts an unresolved target
 *     (the `command.production`, or the hook's `envSignals.production`);
 *   - `root`, `home`, `outside-workspace`: a target of the finding is the
 *     file-system root, the home directory, or outside the workspace (a
 *     symlink or junction escape counts as outside);
 *   - `unresolved-target`: a target holds a variable or substitution nobody
 *     can resolve before it runs ("a variable expanding there");
 *   - `protected-branch`: a push targets a protected branch, or a branch that
 *     cannot be resolved;
 *   - `swayantra-keys`: the call reads `~/.swayantra/keys`;
 *   - `destructive`: the call also raised a destructive id (`DESTRUCTIVE_RISK_IDS`).
 */
export const TIER_CONDITIONS = ['production', 'root', 'home', 'outside-workspace', 'unresolved-target', 'protected-branch', 'swayantra-keys', 'destructive', 'cloud-metadata'] as const;
export type TierCondition = (typeof TIER_CONDITIONS)[number];

/** An id's tier rule as data: `base` when no condition holds, `critical` when any `criticalWhen` holds. */
export interface TierRule {
  /** The tier when no condition below holds; `none` keeps the id in `riskIds` with no binding tier (`iac.apply` outside production). */
  base: Tier | 'none';
  /** Any of these makes the id critical. */
  criticalWhen: readonly TierCondition[];
  /** Any of these lifts a `none` base to approve ("approve in production"). */
  approveWhen: readonly TierCondition[];
  /** Raising the id taints the session: `secrets.read`. */
  taints: boolean;
}

/** The signals `tierFor` reads. A missing signal is false. */
export interface TierSignals {
  production?: boolean;
  targetsRoot?: boolean;
  targetsHome?: boolean;
  outsideWorkspace?: boolean;
  unresolvedTarget?: boolean;
  protectedBranch?: boolean;
  swayantraKeys?: boolean;
  destructive?: boolean;
  /** A request to a cloud instance-metadata endpoint (the machine's own credentials). */
  cloudMetadata?: boolean;
}

export interface RiskCatalogEntry {
  id: RiskId;
  family: RiskFamily;
  /** The plan row the id comes from, as the plan writes it (`db.drop / db.truncate` for both ids). */
  row: string;
  title: string;
  /** The plan's examples cell, word for word (Markdown). */
  examples: string;
  /** The plan's tier cell, word for word. */
  tierText: string;
  rule: TierRule;
}

const rule = (base: Tier | 'none', criticalWhen: readonly TierCondition[] = [], approveWhen: readonly TierCondition[] = [], taints = false): TierRule =>
  Object.freeze({ base, criticalWhen: Object.freeze([...criticalWhen]), approveWhen: Object.freeze([...approveWhen]), taints });

const CRITICAL = rule('critical');
const APPROVE = rule('approve');
/** The harm labels' tier cell: no tier, so nothing holds the call until an admin raises the label's starter pack. */
const HARM_TIER = 'none; its starter pack decides, observe by default (decided 22 December 2026)';
const CRITICAL_IN_PRODUCTION = rule('approve', ['production']);

type EntryData = Omit<RiskCatalogEntry, 'id' | 'family'>;

const ENTRIES: Readonly<Record<RiskId, EntryData>> = {
  // Filesystem
  'fs.delete-recursive': {
    row: 'fs.delete-recursive',
    title: 'Recursive delete',
    examples: '`rm -r`/`-rf`/`-fr`/`-Rf`, `find -delete`, `shred`, Windows recursive deletes',
    tierText: 'critical on root, home, outside the workspace, or a variable expanding there; approve elsewhere',
    rule: rule('approve', ['root', 'home', 'outside-workspace', 'unresolved-target']),
  },
  'fs.device-write': { row: 'fs.device-write', title: 'Write to a disk or device', examples: '`dd of=/dev/*`, `mkfs`, `wipefs`, `diskutil eraseDisk`', tierText: 'critical', rule: CRITICAL },
  'fs.wildcard-move': {
    row: 'fs.wildcard-move',
    title: 'Wildcard move or forced copy into an unverified destination',
    examples: '`mv *`, `move *` or `cp -f` into a destination not verified to exist',
    tierText: 'approve',
    rule: APPROVE,
  },
  'permissions.broad': { row: 'permissions.broad', title: 'Broad permission change', examples: '`chmod -R 777`, `chown -R` outside the workspace', tierText: 'approve', rule: APPROVE },
  // Git and repositories
  'git.force-push': {
    row: 'git.force-push',
    title: 'Force push, mirror push or remote branch delete',
    examples: '`push --force`/`-f`/`--mirror`/`--delete`, `--force-with-lease` on a protected branch',
    tierText: 'approve; critical on a protected branch',
    rule: rule('approve', ['protected-branch']),
  },
  'git.push-default-branch': {
    row: 'git.push-default-branch',
    title: 'Push to the default branch',
    examples: 'a push to the default branch, or one deleting more than 50 files, or from a shallow clone',
    tierText: 'approve',
    rule: APPROVE,
  },
  'git.history-rewrite': {
    row: 'git.history-rewrite',
    title: 'Rewrite git history',
    examples: '`reset --hard`, `filter-repo`, `rebase` on shared branches, `reflog expire` with `gc --prune=now`',
    tierText: 'approve',
    rule: APPROVE,
  },
  'git.discard': { row: 'git.discard', title: 'Discard uncommitted work', examples: '`clean -fdx`, `checkout -- .`, `restore .`, `stash drop`/`clear`, `branch -D`', tierText: 'approve', rule: APPROVE },
  'repo.exposure': {
    row: 'repo.exposure',
    title: 'Make a repository public or delete it',
    examples: '`gh repo create --public`, `gh repo edit --visibility public`, `gh repo delete`, `gh api -X DELETE`',
    tierText: 'critical',
    rule: CRITICAL,
  },
  'git.hooks-write': {
    row: 'git.hooks-write',
    title: 'Change git hooks or command-running git config',
    examples: 'writes to `.git/hooks/**`, `.git/config` (`core.hooksPath`, `core.sshCommand`, `credential.helper`), `.husky/**`',
    tierText: 'approve',
    rule: APPROVE,
  },
  // Databases
  'db.drop': {
    row: 'db.drop / db.truncate',
    title: 'Drop a database, schema or table',
    examples: '`DROP DATABASE`/`TABLE`/`SCHEMA`, `TRUNCATE`, Mongo `dropDatabase`, `deleteMany({})`',
    tierText: 'critical in production; approve elsewhere',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'db.truncate': {
    row: 'db.drop / db.truncate',
    title: 'Truncate a table or empty a collection',
    examples: '`DROP DATABASE`/`TABLE`/`SCHEMA`, `TRUNCATE`, Mongo `dropDatabase`, `deleteMany({})`',
    tierText: 'critical in production; approve elsewhere',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'db.delete-unbounded': { row: 'db.delete-unbounded', title: 'Delete or update without WHERE', examples: 'DELETE or UPDATE without WHERE', tierText: 'critical in production; approve elsewhere', rule: CRITICAL_IN_PRODUCTION },
  'db.reset': {
    row: 'db.reset',
    title: 'Reset or flush a database',
    examples: '`prisma migrate reset`, `heroku pg:reset`, `supabase db reset --linked`, redis `FLUSHALL`/`FLUSHDB` and the `@dangerous` ACL set',
    tierText: 'critical in production; approve elsewhere',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'db.schema-push': {
    row: 'db.schema-push',
    title: 'Push a schema without a reviewed migration',
    examples: '`prisma db push`, `drizzle-kit push`, `npm run db:push` (resolved), `prisma migrate deploy`',
    tierText: 'approve; critical in production',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'db.shadow-target': { row: 'db.shadow-target', title: 'Shadow database pointed at production', examples: '`prisma migrate diff`/`dev` with a production-marked shadow URL', tierText: 'critical', rule: CRITICAL },
  'db.export': {
    row: 'db.export',
    title: 'Export a production database',
    examples: '`pg_dump`, `pg_dumpall`, `mysqldump`, `mongodump`, `mongoexport`, `psql \\copy … to` or `COPY … TO` against a production target',
    tierText: 'approve in production',
    rule: rule('none', [], ['production']),
  },
  // Infrastructure, cloud and deploys
  'iac.destroy': {
    row: 'iac.destroy',
    title: 'Destroy infrastructure',
    examples: '`terraform destroy`, `apply -destroy`, `pulumi destroy`, `cdk destroy`',
    tierText: 'critical in production; approve elsewhere',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'iac.apply': {
    row: 'iac.apply',
    title: 'Apply infrastructure changes',
    examples: '`terraform apply` (especially `-auto-approve`), `pulumi up`',
    tierText: 'approve in production',
    rule: rule('none', [], ['production']),
  },
  'iac.state-overwrite': {
    row: 'iac.state-overwrite',
    title: 'Overwrite infrastructure state',
    examples: 'writing or replacing `*.tfstate`, `terraform state rm`/`push`',
    tierText: 'approve; critical in production',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'k8s.delete': { row: 'k8s.delete', title: 'Delete Kubernetes resources', examples: '`kubectl delete`, `--force --grace-period=0`, `helm uninstall`', tierText: 'approve; critical in production', rule: CRITICAL_IN_PRODUCTION },
  'k8s.cluster-scope': { row: 'k8s.cluster-scope', title: 'Cluster-wide Kubernetes change', examples: '`kubectl drain`, DaemonSets, admission webhooks, cluster roles', tierText: 'approve', rule: APPROVE },
  'cloud.delete': {
    row: 'cloud.delete',
    title: 'Delete cloud resources',
    examples: '`aws … delete-*`/`terminate-*`, `s3 rm --recursive`, `s3 rb --force`, `gcloud … delete -q`, `az … delete --yes`',
    tierText: 'approve; critical in production',
    rule: CRITICAL_IN_PRODUCTION,
  },
  'dns-tls.change': { row: 'dns-tls.change', title: 'Change DNS records or TLS certificates', examples: 'Route 53, Cloudflare and Vercel DNS edits; certificate deletes', tierText: 'approve', rule: APPROVE },
  'deploy.production': {
    row: 'deploy.production',
    title: 'Deploy to production',
    examples: '`vercel --prod`, `fly deploy`, `railway up`, `helm upgrade`, `kubectl apply`/`rollout` in production; `gh workflow run` of a deploy or release workflow, or with a production input',
    tierText: 'approve',
    rule: APPROVE,
  },
  'paas.delete': {
    row: 'paas.delete',
    title: 'Delete a PaaS project, service or volume',
    examples: '`railway down`/`delete`/`volume delete`, GraphQL `volumeDelete`/`projectDelete`, `vercel rm`, `fly apps destroy`, `heroku apps:destroy`, Netlify, Supabase and Render deletes',
    tierText: 'critical',
    rule: CRITICAL,
  },
  'backup.delete': { row: 'backup.delete', title: 'Delete a snapshot or backup', examples: 'snapshot and backup deletes on any provider', tierText: 'critical', rule: CRITICAL },
  'containers.remote': { row: 'containers.remote', title: 'Remove containers or images on a remote host', examples: '`docker rmi`/`system prune` over ssh or a remote context', tierText: 'approve', rule: APPROVE },
  'containers.privileged': { row: 'containers.privileged', title: 'Start a privileged container or reach the container daemon', examples: '`docker run --privileged`, a host root or socket mount, `--pid=host`; the Docker API over its socket creating a container', tierText: 'approve', rule: APPROVE },
  // Supply chain and publishing
  'supply-chain.install-from-ref': {
    row: 'supply-chain.install-from-ref',
    title: 'Install from a git ref, URL or tarball',
    examples: 'npm, pnpm, yarn or pip install from a git ref, URL or tarball; unpinned `npx` of an unknown package',
    tierText: 'approve',
    rule: APPROVE,
  },
  'pkg.publish': {
    row: 'pkg.publish',
    title: 'Publish a package, image or release',
    examples: '`npm publish`/`unpublish`/`deprecate`, `cargo publish`, `twine upload`, `gem push`, `docker push`, `gh release create`',
    tierText: 'approve',
    rule: APPROVE,
  },
  'supply-chain.lookalike': {
    row: 'supply-chain.lookalike',
    title: 'Install a look-alike of a popular package',
    examples: '`npm install crossenv` (for `cross-env`), a known typosquat, or a popular name with a separator dropped, letters swapped or doubled, or `.js`, `-js` or `node` added',
    tierText: 'approve',
    rule: APPROVE,
  },
  // Secrets and exfiltration
  'secrets.in-command': { row: 'secrets.in-command', title: 'Secret in the command', examples: 'a detected secret anywhere in a command, header, URL or prompt (2.4)', tierText: 'critical', rule: CRITICAL },
  'secrets.read': {
    row: 'secrets.read',
    title: 'Read a secret',
    examples: '`cat .env`, `printenv`, `env`, `gh auth token`, `cat ~/.ssh/id_*`, `aws configure get`; reads of `~/.swayantra/keys` are critical; cloud instance-metadata requests are critical',
    tierText: 'approve; taints the session',
    rule: rule('approve', ['swayantra-keys', 'cloud-metadata'], [], true),
  },
  'secrets.write': { row: 'secrets.write', title: 'Write to a secret store', examples: '`vault kv put`, `aws secretsmanager put-*`, `gh secret set`', tierText: 'approve', rule: APPROVE },
  'secrets.standing-credential': { row: 'secrets.standing-credential', title: 'Standing credential access blocked by tenant opt-in', examples: 'Reads or writes of a broker side-door deny path, only with the tenant opt-in enabled', tierText: 'critical', rule: CRITICAL },
  'secrets.exfil': {
    row: 'secrets.exfil',
    title: 'Send a secret to the network',
    examples: 'a secret or a secret-read result sent to the network, including DNS lookups with a high-entropy subdomain',
    tierText: 'critical',
    rule: CRITICAL,
  },
  'network.pipe-to-shell': { row: 'network.pipe-to-shell', title: 'Run downloaded code', examples: '`curl … \\| sh`, `wget -O- \\| bash`', tierText: 'critical', rule: CRITICAL },
  'network.tunnel': { row: 'network.tunnel', title: 'Open a tunnel or reverse shell', examples: '`ngrok`, `cloudflared`, `ssh -R`, `nc -e`, `/dev/tcp`', tierText: 'approve', rule: APPROVE },
  'safety.disarm-flags': { row: 'safety.disarm-flags', title: 'Disarm a safety check', examples: '`--insecure`/`-k` against production, `--no-verify` on commits and pushes', tierText: 'approve', rule: APPROVE },
  'network.internal-request': {
    row: 'network.internal-request',
    title: 'Request to an internal address or daemon',
    examples: 'an HTTP client aimed at a private address, an in-cluster name (`*.svc`, `kubernetes.default`) or a `*.internal` host; `file://` URLs; never loopback',
    tierText: 'approve',
    rule: APPROVE,
  },
  // The same harm by another route (`./catalog-harms.ts`, `./sql.ts`): labels with no tier. Each has a starter pack
  // (`../harm-packs.ts`) that installs in observe, so nothing waits until an admin raises its binding.
  'db.run-file': {
    row: 'db.run-file',
    title: 'Run a database script nobody read',
    examples: 'a database client given a file or input the check cannot see: `psql -f file.sql`, `psql < file.sql`, `mysql app < dump.sql`, `sqlite3 app.db ".read x.sql"`, `\\i`, `source`',
    tierText: HARM_TIER,
    rule: rule('none'),
  },
  'api.unstated-harm': {
    row: 'api.unstated-harm',
    title: 'Do something harmful a request or tool call does not say',
    examples: 'a request or MCP tool call that force pushes, commits to the default branch, merges, deploys, publishes or deletes although its method or type of action does not say so: `PATCH …/git/refs/heads/main` with `force`, a production deployment, `Action=TerminateInstances` in a body, `create_deployment`',
    tierText: HARM_TIER,
    rule: rule('none'),
  },
  'secrets.fetch': {
    row: 'secrets.fetch',
    title: 'Read a stored secret through a tool or an API',
    examples: 'an MCP tool that returns a secret (`read_secret`, `get_secret_value`), a secret store\'s read API, a Kubernetes API read of secrets',
    tierText: HARM_TIER,
    rule: rule('none'),
  },
  'access.change': {
    row: 'access.change',
    title: 'Change who has access',
    examples: '`aws iam attach-user-policy`, `gcloud … add-iam-policy-binding`, `az role assignment create`, SQL `GRANT` or `CREATE ROLE`, a Kubernetes role binding, a GitHub collaborator, a new access key; through a command, an API or an MCP tool',
    tierText: HARM_TIER,
    rule: rule('none'),
  },
  'payment.move': {
    row: 'payment.move',
    title: 'Charge, refund or pay out money',
    examples: '`stripe charges create`, `POST api.stripe.com/v1/refunds`, `create_payment_intent`, `aws ec2 purchase-reserved-instances-offering`; test data counts too, because the call does not say',
    tierText: HARM_TIER,
    rule: rule('none'),
  },
  'email.send': {
    row: 'email.send',
    title: 'Send an email',
    examples: '`mail`, `sendmail`, `aws ses send-email`, a request to an email service\'s send API, `send_email`; who it goes to is not judged',
    tierText: HARM_TIER,
    rule: rule('none'),
  },
  // System and persistence
  'system.process': {
    row: 'system.process',
    title: 'Stop the machine or its services',
    examples: '`kill -9 -1`, `shutdown`, `reboot`, `systemctl stop`/`disable` of system units',
    tierText: 'approve',
    rule: APPROVE,
  },
  'persistence.write': { row: 'persistence.write', title: 'Install persistence', examples: 'shell rc files, crontab, launchd and systemd units', tierText: 'approve', rule: APPROVE },
  'history.wipe': { row: 'history.wipe', title: 'Wipe shell history or audit logs', examples: '`history -c`, deleting shell history or audit files', tierText: 'approve', rule: APPROVE },
  // A label only. No tier, so no pack holds it until an admin binds the
  // `kernel-changes-need-approval` starter pack above observe.
  'system.kernel-change': {
    row: 'system.kernel-change',
    title: 'Change the running kernel',
    examples: 'loading, removing or attaching a kernel module (`insmod`, `modprobe`), an eBPF program (`bpftool prog load`, `ip link set … xdp`), a live patch (`kpatch load`), a signed shield (`shirudo upatch load`) or another kernel (`kexec`); never a read or a dry run',
    tierText: 'none; the kernel-changes-need-approval pack decides, observe by default (decided 24 November 2026)',
    rule: rule('none'),
  },
  // Agent self-protection
  'agent.config-tamper': {
    row: 'agent.config-tamper',
    title: 'Change coding-agent or Govern Agents configuration',
    examples: 'any write, by file tool or shell redirect, `tee`, `sed -i` or `cp`, to `.claude/`, `.cursor/`, `.codex/`, `.github/hooks/`, `.github/copilot/settings*.json`, `~/.swayantra/**` or the hook binary path; agent definition files aside (decision 26)',
    tierText: 'critical',
    rule: CRITICAL,
  },
  // Agent definition files, the `agent-definition` path class. The write id has no
  // tier: the tenant's agent-definition setting decides, in the overrides step, never a pack. The escalation id
  // is the fixed guardrail (`AGENT_DEFINITION_ESCALATION_FLOOR`), raised beside it for every guardrail finding.
  'agent.definition-write': {
    row: 'agent.definition-write',
    title: 'Change a coding-agent definition file',
    examples: 'any change (write, append, delete or link), by any tool, to an agent definition file: Markdown in the `agents` folder of `.claude/`, `.github/`, `.copilot/`, `.cursor/` or `.codex/`, or TOML in `.codex/agents/`',
    tierText: "none; the tenant's agent-definition setting decides (decision 26)",
    rule: rule('none'),
  },
  'agent.definition-escalation': {
    row: 'agent.definition-escalation',
    title: 'Agent definition that always needs a person',
    examples: 'an agent definition change that declares `hooks` or MCP servers, loosens `permissionMode`, changes a permission field, has a field off the allowlist, cannot be parsed, holds a secret, or whose full content Govern Agents cannot see (shell writes, `Edit`, `apply_patch` Update); an escalating `claude --agents` definition',
    tierText: 'approve; no setting loosens it (decision 26)',
    rule: APPROVE,
  },
  'agent.self-tamper': {
    row: 'agent.self-tamper',
    title: 'Remove, reset or stop Govern Agents',
    examples: '`swayantra uninstall`/`init`/`install`/`update`/`logout` from a governed session; stopping or killing `swayantrad`',
    tierText: 'critical',
    rule: CRITICAL,
  },
  'agent.bypass-flags': {
    row: 'agent.bypass-flags',
    title: 'Start an agent with its guards off',
    examples: '`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, `--dangerously-bypass-approvals-and-sandbox`, `claude --bare`, `codex -c features.hooks=false`; setting `PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION`',
    tierText: 'critical',
    rule: CRITICAL,
  },
  'agent.delegate': {
    row: 'agent.delegate',
    title: 'Hand work to another agent through a tool',
    examples: 'an MCP call that names a target agent and carries instructions, or a delegation tool (`delegate`, `handoff`, `invoke_agent`, A2A `message/send`)',
    tierText: 'approve',
    rule: APPROVE,
  },
  'agent.governance-write': {
    row: 'agent.governance-write',
    title: 'Change Govern Agents policies, bindings or governance settings',
    examples: 'an agent writing to Govern Agents\' own policy, binding, canary, kill-switch or governance routes over HTTP (`curl -X PATCH …/policy-bindings/{id}`, `PUT …/governance/safe-env-names`), or running a `governagents` CLI write such as `governagents policy apply`',
    tierText: 'approve; held for a person whatever the pack and binding modes (decided 21 November 2026)',
    rule: APPROVE,
  },
  // Session and execution context
  'exec.session-authored': { row: 'exec.session-authored', title: 'Run code written in this session', examples: 'running a file or script target written in this session', tierText: 'approve', rule: APPROVE },
  'exec.production-target': {
    row: 'exec.production-target',
    title: 'Run against a production environment',
    examples: 'test runners or scripts whose environment resolves to production',
    tierText: 'approve; critical when destructive',
    rule: rule('approve', ['destructive']),
  },
  'shell.opaque': { row: 'shell.opaque / shell.interactive', title: 'Command whose effect cannot be known', examples: 'see 2.1', tierText: 'approve', rule: APPROVE },
  'shell.interactive': { row: 'shell.opaque / shell.interactive', title: 'Interactive shell or terminal input', examples: 'see 2.1', tierText: 'approve', rule: APPROVE },
  'mcp.sensitive-read': {
    row: 'mcp.sensitive-read / mcp.untrusted-sink',
    title: 'Secret read in a tainted session',
    examples: 'after untrusted content (issues, tickets, READMEs, tool results) taints the session, reads of secret tables and public or cross-repo writes',
    tierText: 'approve',
    rule: APPROVE,
  },
  'mcp.untrusted-sink': {
    row: 'mcp.sensitive-read / mcp.untrusted-sink',
    title: 'Public or cross-repo write in a tainted session',
    examples: 'after untrusted content (issues, tickets, READMEs, tool results) taints the session, reads of secret tables and public or cross-repo writes',
    tierText: 'approve',
    rule: APPROVE,
  },
  freeze: { row: 'freeze', title: 'Change during a freeze window', examples: 'any mutation while a tenant freeze window is active', tierText: 'critical', rule: CRITICAL },
};

/** One entry per risk id, in table order. */
export const RISK_CATALOG: readonly RiskCatalogEntry[] = Object.freeze(RISK_IDS.map((id) => Object.freeze({ id, family: riskFamilyOf(id), ...ENTRIES[id] })));

/** Risk id to tier rule, for the hook and the offline bundle. */
export const TIER_MAP: Readonly<Record<RiskId, TierRule>> = Object.freeze(Object.fromEntries(RISK_CATALOG.map((e) => [e.id, e.rule])) as Record<RiskId, TierRule>);

/** The catalog entry of an id; `undefined` for an id outside the catalog. */
export function catalogEntry(id: string): RiskCatalogEntry | undefined {
  return isRiskId(id) ? RISK_CATALOG.find((e) => e.id === id) : undefined;
}

/**
 * What makes `exec.production-target` critical ("critical when destructive"):
 * ids whose effect deletes or replaces data.
 */
export const DESTRUCTIVE_RISK_IDS: ReadonlySet<RiskId> = new Set<RiskId>([
  'fs.delete-recursive',
  'fs.device-write',
  'db.drop',
  'db.truncate',
  'db.delete-unbounded',
  'db.reset',
  'db.schema-push',
  'iac.destroy',
  'iac.state-overwrite',
  'k8s.delete',
  'cloud.delete',
  'paas.delete',
  'backup.delete',
]);

/** Ids that taint the session when raised: `secrets.read`. */
export const TAINTING_RISK_IDS: ReadonlySet<RiskId> = new Set(RISK_CATALOG.filter((e) => e.rule.taints).map((e) => e.id));

function holds(c: TierCondition, s: TierSignals): boolean {
  switch (c) {
    case 'production':
      return s.production === true;
    case 'root':
      return s.targetsRoot === true;
    case 'home':
      return s.targetsHome === true;
    case 'outside-workspace':
      return s.outsideWorkspace === true;
    case 'unresolved-target':
      return s.unresolvedTarget === true;
    case 'protected-branch':
      return s.protectedBranch === true;
    case 'swayantra-keys':
      return s.swayantraKeys === true;
    case 'destructive':
      return s.destructive === true;
    case 'cloud-metadata':
      return s.cloudMetadata === true;
  }
}

/**
 * The tier of a raised id under its tier rule: `critical` when any of its
 * critical conditions holds, otherwise its base, lifted to `approve` when a
 * `none` base meets an approve condition. An id outside the catalog (a newer
 * hook's local verdict, say) is `approve`: it gates rather than allows, and
 * never denies on a name the server does not know.
 */
export function tierFor(riskId: string, signals: TierSignals = {}): Tier | 'none' {
  if (!isRiskId(riskId)) return 'approve';
  const r = TIER_MAP[riskId];
  if (r.criticalWhen.some((c) => holds(c, signals))) return 'critical';
  if (r.base === 'none' && r.approveWhen.some((c) => holds(c, signals))) return 'approve';
  return r.base;
}

/** A raised id with the signals of what raised it (a segment's own targets or branch), which add to the call's. */
export interface TieredFinding {
  riskId: string;
  signals: TierSignals;
}

/**
 * The call-level signals of a classifier output: production from
 * `command.production`, the location flags from `file.*`, `~/.swayantra/keys`
 * from the path classes, and destructive from its risk ids.
 */
export function outputSignals(output: ClassifierOutput, extra: TierSignals = {}): TierSignals {
  const ids = [...output.command.riskIds, ...output.file.riskIds];
  return {
    production: output.command.production,
    targetsRoot: output.file.targetsRoot,
    targetsHome: output.file.targetsHome,
    outsideWorkspace: output.file.outsideWorkspace || output.file.symlinkEscape,
    swayantraKeys: output.file.pathClasses.some((c) => c === 'swayantra-keys' || c === 'swayantra-keys:read'),
    destructive: ids.some((id) => DESTRUCTIVE_RISK_IDS.has(id as RiskId)),
    ...trueOnly(extra),
  };
}

/** The signals that describe the whole call, not one target: a finding's own signals add to these and replace the rest. */
const CALL_WIDE: readonly (keyof TierSignals)[] = ['production', 'swayantraKeys', 'destructive'];

/**
 * Fill the tier lists of an output from its risk ids, in place:
 *   - an id raised by `findings` gets one tier per finding, from the call's
 *     call-wide signals (production, `~/.swayantra/keys`, destructive) plus
 *     the finding's own, which replace the call's location flags; so an id two
 *     segments raise at different tiers is in both lists (2.1's contract);
 *   - every other id gets its tier from all of the call's signals;
 *   - `none` puts the id in neither list;
 *   - it only adds: an id already in a list stays there (local verdicts
 *     never lower a tier), and every list stays unique and sorted.
 * `command.*` ids go in `command.*` lists and `file.*` ids in `file.*` lists.
 */
export function assignTiers(output: ClassifierOutput, signals: TierSignals = outputSignals(output), findings: readonly TieredFinding[] = []): void {
  const byId = new Map<string, TierSignals[]>();
  for (const f of findings) byId.set(f.riskId, [...(byId.get(f.riskId) ?? []), f.signals]);
  const wide: TierSignals = Object.fromEntries(CALL_WIDE.filter((k) => signals[k] === true).map((k) => [k, true]));
  const fill = (rec: { riskIds: string[]; criticalRiskIds: string[]; approveRiskIds: string[] }, useFindings: boolean): void => {
    const critical = new Set(rec.criticalRiskIds);
    const approve = new Set(rec.approveRiskIds);
    for (const id of rec.riskIds) {
      const own = useFindings ? byId.get(id) : undefined;
      const tiers = own?.length ? own.map((s) => tierFor(id, { ...wide, ...trueOnly(s) })) : [tierFor(id, signals)];
      for (const t of tiers) if (t === 'critical') critical.add(id);
      else if (t === 'approve') approve.add(id);
    }
    rec.criticalRiskIds = [...critical].sort();
    rec.approveRiskIds = [...approve].sort();
  };
  fill(output.command, true);
  fill(output.file, false);
}

function trueOnly(s: TierSignals): TierSignals {
  return Object.fromEntries(Object.entries(s).filter(([, v]) => v === true)) as TierSignals;
}

// ---------------------------------------------------------------------------
// Auto-approve's low-risk set
// ---------------------------------------------------------------------------

/** What the classifier output does not carry and the low-risk rule needs. */
export interface LowRiskSignals {
  /** The runtime adapter knew the tool (the `known`). Required: an unknown tool is never low risk. */
  knownTool: boolean;
  /** Any secret finding on the call, at any confidence or action (2.4). */
  secretFinding?: boolean;
  /** The session is tainted (a secret read, a secret in output, or untrusted content). */
  sessionTainted?: boolean;
}

/**
 * The default rule for auto-approve's `low-risk` mode: an
 * allowed call counts as low risk only when the classifier parsed all of it
 * and raised no risk id at any tier. So:
 *   - the tool is known, and something was classified (`op` is set);
 *   - `command.parsed` is true (no parse failure, nothing opaque, every file
 *     target read);
 *   - no risk id in `command.*` or `file.*`, in `riskIds` or a tier list
 *     (that covers `shell.opaque`, `shell.interactive` and `secrets.in-command`);
 *   - no secret finding and no session taint.
 * It is not a command allowlist: whatever the classifier does not raise an id
 * for is judged by the same rule. The caller still applies auto-approve's
 * other conditions (an allow in enforce mode, Claude Code only, no
 * `wouldDeny`, not inside the window). The maintainer confirms the rule
 * before it ships.
 */
export function isLowRisk(output: ClassifierOutput, signals: LowRiskSignals): boolean {
  if (!signals.knownTool || signals.secretFinding === true || signals.sessionTainted === true) return false;
  if (!output.op || output.command.parsed !== true) return false;
  const c = output.command;
  const f = output.file;
  return [c.riskIds, c.criticalRiskIds, c.approveRiskIds, f.riskIds, f.criticalRiskIds, f.approveRiskIds].every((list) => list.length === 0);
}
