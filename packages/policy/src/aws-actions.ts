/**
 * AWS CLI calls to IAM actions and resource ARNs ("Scope only narrows":
 * "For AWS, the session policy names exact actions and resource ARNs").
 *
 * `awsCliActions(call)` maps `aws <service> <operation>` to the IAM actions it needs:
 *
 *   - a service-prefix table (`AWS_CLI_SERVICE_PREFIXES`: the CLI's service name to the IAM prefix, `efs` to
 *     `elasticfilesystem`, `stepfunctions` to `states`, `elbv2` to `elasticloadbalancing`, …) and the operation from
 *     kebab-case to PascalCase (`describe-instances` gives `ec2:DescribeInstances`), the CLI's own naming rule. IAM
 *     reads action names without regard to case, so `rds:DeleteDbInstance` is `rds:DeleteDBInstance`;
 *   - an exceptions table for operations whose IAM action has another name (`lambda invoke` needs
 *     `lambda:InvokeFunction`, `ecr get-login-password` needs `ecr:GetAuthorizationToken`, the SQS batch calls need
 *     the single-message actions);
 *   - `s3api` only through its own table (S3's IAM actions often differ from its API names: `list-objects-v2` needs
 *     `s3:ListBucket`, `head-object` needs `s3:GetObject`), and the high-level `s3` commands (`cp`, `mv`, `sync`,
 *     `ls`, `rm`, `mb`, `rb`) expanded to what they call.
 *
 * Resource ARNs are derived for S3, CloudFormation, ECS, Lambda and RDS from the call's own arguments, with the
 * region and account the call or its profile names (`*` for one it does not). Every other service gets `*`: the
 * action is exact, the resource is whatever the role allows.
 *
 * When no exact action can be derived (a service not in the table, a waiter, `configure`, a customization this
 * module does not know such as `cloudformation deploy` or `logs tail`, an `s3api` operation not in its table), the
 * answer is `aws-action-unknown`: no lease opens, and the helper later refuses with that code.
 * A name this module derives that IAM does not know grants nothing, so a wrong guess fails closed.
 *
 * Open package (`oss/MANIFEST.json`); imports nothing, so the command classifier's hook-safe subpath can use it
 * (`./commands/intents.ts`).
 */

/** The AWS CLI's global options that take a value (`aws help global options`). */
export const AWS_CLI_GLOBAL_VALUE_OPTIONS: readonly string[] = ['--profile', '--region', '--endpoint-url', '--output', '--query', '--ca-bundle', '--cli-read-timeout', '--cli-connect-timeout', '--color', '--cli-binary-format'];
/** The AWS CLI's global options that take none. */
export const AWS_CLI_GLOBAL_FLAGS: readonly string[] = ['--debug', '--no-verify-ssl', '--no-paginate', '--no-sign-request', '--no-cli-pager', '--cli-auto-prompt', '--no-cli-auto-prompt', '--version'];
/** Options of the high-level `aws s3` commands that take no value. */
const S3_FLAGS: ReadonlySet<string> = new Set(['--recursive', '--dryrun', '--quiet', '--delete', '--exact-timestamps', '--size-only', '--follow-symlinks', '--no-follow-symlinks', '--only-show-errors', '--no-progress', '--human-readable', '--summarize', '--force', '--no-guess-mime-type', '--ignore-glacier-warnings', '--force-glacier-transfer', '--no-overwrite']);
/** Options of the high-level `aws s3` commands whose value is optional, with the values they take. */
const S3_OPTIONAL_VALUES: Readonly<Record<string, readonly string[]>> = { '--request-payer': ['requester'], '--sse': ['AES256', 'aws:kms', 'aws:kms:dsse'] };

/**
 * The CLI's service name to the IAM service prefix. Only services whose operations follow the CLI's naming rule
 * (an operation's IAM action is its API name) are listed; `s3api` and `s3` have their own tables below.
 */
export const AWS_CLI_SERVICE_PREFIXES: Readonly<Record<string, string>> = Object.freeze({
  acm: 'acm',
  athena: 'athena',
  autoscaling: 'autoscaling',
  backup: 'backup',
  batch: 'batch',
  cloudformation: 'cloudformation',
  cloudfront: 'cloudfront',
  cloudtrail: 'cloudtrail',
  cloudwatch: 'cloudwatch',
  codebuild: 'codebuild',
  codecommit: 'codecommit',
  codedeploy: 'codedeploy',
  codepipeline: 'codepipeline',
  'cognito-idp': 'cognito-idp',
  dynamodb: 'dynamodb',
  ec2: 'ec2',
  ecr: 'ecr',
  ecs: 'ecs',
  efs: 'elasticfilesystem',
  eks: 'eks',
  elasticache: 'elasticache',
  elb: 'elasticloadbalancing',
  elbv2: 'elasticloadbalancing',
  emr: 'elasticmapreduce',
  events: 'events',
  firehose: 'firehose',
  glue: 'glue',
  iam: 'iam',
  kinesis: 'kinesis',
  kms: 'kms',
  lambda: 'lambda',
  logs: 'logs',
  organizations: 'organizations',
  rds: 'rds',
  redshift: 'redshift',
  route53: 'route53',
  secretsmanager: 'secretsmanager',
  ses: 'ses',
  sesv2: 'ses',
  sns: 'sns',
  sqs: 'sqs',
  ssm: 'ssm',
  stepfunctions: 'states',
  sts: 'sts',
  wafv2: 'wafv2',
});

/** Operations whose IAM actions are not their PascalCase name. `null`: no exact action (a customization that calls several, or none). */
const OPERATION_EXCEPTIONS: Readonly<Record<string, readonly string[] | null>> = Object.freeze({
  'lambda invoke': ['lambda:InvokeFunction'],
  'ecr get-login-password': ['ecr:GetAuthorizationToken'],
  'ecr get-login': ['ecr:GetAuthorizationToken'],
  'eks update-kubeconfig': ['eks:DescribeCluster'],
  'eks get-token': null,
  'sqs send-message-batch': ['sqs:SendMessage'],
  'sqs delete-message-batch': ['sqs:DeleteMessage'],
  'sqs change-message-visibility-batch': ['sqs:ChangeMessageVisibility'],
  'cloudformation deploy': null,
  'cloudformation package': null,
  'logs tail': null,
  'rds generate-db-auth-token': null,
  'dynamodb transact-write-items': null,
  'dynamodb transact-get-items': null,
  'dynamodb execute-statement': null,
  'dynamodb batch-execute-statement': null,
  'dynamodb execute-transaction': null,
});

/** `aws s3api <operation>` to its IAM actions (S3 names its actions apart from its API operations). */
const S3API_ACTIONS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'get-object': ['s3:GetObject'],
  'head-object': ['s3:GetObject'],
  'put-object': ['s3:PutObject'],
  'delete-object': ['s3:DeleteObject'],
  'delete-objects': ['s3:DeleteObject'],
  'copy-object': ['s3:GetObject', 's3:PutObject'],
  'create-multipart-upload': ['s3:PutObject'],
  'upload-part': ['s3:PutObject'],
  'complete-multipart-upload': ['s3:PutObject'],
  'abort-multipart-upload': ['s3:AbortMultipartUpload'],
  'list-parts': ['s3:ListMultipartUploadParts'],
  'list-multipart-uploads': ['s3:ListBucketMultipartUploads'],
  'list-objects': ['s3:ListBucket'],
  'list-objects-v2': ['s3:ListBucket'],
  'list-object-versions': ['s3:ListBucketVersions'],
  'head-bucket': ['s3:ListBucket'],
  'list-buckets': ['s3:ListAllMyBuckets'],
  'create-bucket': ['s3:CreateBucket'],
  'delete-bucket': ['s3:DeleteBucket'],
  'get-bucket-location': ['s3:GetBucketLocation'],
  'get-bucket-policy': ['s3:GetBucketPolicy'],
  'put-bucket-policy': ['s3:PutBucketPolicy'],
  'delete-bucket-policy': ['s3:DeleteBucketPolicy'],
  'get-bucket-acl': ['s3:GetBucketAcl'],
  'put-bucket-acl': ['s3:PutBucketAcl'],
  'get-object-acl': ['s3:GetObjectAcl'],
  'put-object-acl': ['s3:PutObjectAcl'],
  'get-bucket-versioning': ['s3:GetBucketVersioning'],
  'put-bucket-versioning': ['s3:PutBucketVersioning'],
  'get-bucket-tagging': ['s3:GetBucketTagging'],
  'put-bucket-tagging': ['s3:PutBucketTagging'],
  'get-object-tagging': ['s3:GetObjectTagging'],
  'put-object-tagging': ['s3:PutObjectTagging'],
  'delete-object-tagging': ['s3:DeleteObjectTagging'],
  'get-public-access-block': ['s3:GetBucketPublicAccessBlock'],
  'put-public-access-block': ['s3:PutBucketPublicAccessBlock'],
  'get-bucket-encryption': ['s3:GetEncryptionConfiguration'],
  'put-bucket-encryption': ['s3:PutEncryptionConfiguration'],
  'get-bucket-lifecycle-configuration': ['s3:GetLifecycleConfiguration'],
  'put-bucket-lifecycle-configuration': ['s3:PutLifecycleConfiguration'],
});

/** The S3 actions whose resource is an object ARN (`arn:aws:s3:::bucket/key`); the others name the bucket. */
const S3_OBJECT_ACTIONS: ReadonlySet<string> = new Set(['s3:GetObject', 's3:PutObject', 's3:DeleteObject', 's3:GetObjectAcl', 's3:PutObjectAcl', 's3:GetObjectTagging', 's3:PutObjectTagging', 's3:DeleteObjectTagging', 's3:AbortMultipartUpload', 's3:ListMultipartUploadParts']);

/** One word of the call: its value and whether the shell expands it at run time (`$B`, `$(…)`, a glob). */
export interface AwsCliWord {
  value: string;
  /** Expanded at run time: the value as written is not the value the CLI sees. */
  dynamic?: boolean;
}

/** An `aws` invocation, read from its words (the program word first). */
export interface AwsCliCall {
  service: string;
  operation: string;
  /** `--profile`, or null when the call names none. */
  profile: string | null;
  /** `--region`, or null when the call names none. */
  region: string | null;
  /** Options after the operation (and the global ones), by name, each value as given. */
  options: ReadonlyMap<string, readonly string[]>;
  /** Flags (options given no value). */
  flags: ReadonlySet<string>;
  /** Positional arguments after the operation (the high-level `s3` commands' paths). */
  positionals: readonly string[];
}

export type AwsCliParse = { ok: true; call: AwsCliCall } | { ok: false; reason: string };

/**
 * Read an `aws` call from its words. A word the shell expands at run time makes the call unresolvable: what it
 * names is not known until it runs (an unresolvable target yields no intent).
 */
export function parseAwsCli(words: readonly AwsCliWord[]): AwsCliParse {
  if (words.some((w) => w.dynamic)) return { ok: false, reason: 'a word is expanded at run time' };
  const tokens = words.slice(1).map((w) => w.value);
  const options = new Map<string, string[]>();
  const flags = new Set<string>();
  const positionals: string[] = [];
  let service = '';
  let operation = '';
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i]!;
    if (t === '--') {
      positionals.push(...tokens.slice(i + 1));
      break;
    }
    if (t.startsWith('--') && t.length > 2) {
      const eq = t.indexOf('=');
      const name = eq > 0 ? t.slice(0, eq) : t;
      const add = (v: string) => options.set(name, [...(options.get(name) ?? []), v]);
      if (eq > 0) { add(t.slice(eq + 1)); continue; }
      if (AWS_CLI_GLOBAL_FLAGS.includes(name) || (service === 's3' && S3_FLAGS.has(name))) { flags.add(name); continue; }
      const optional = service === 's3' ? S3_OPTIONAL_VALUES[name] : undefined;
      const next = tokens[i + 1];
      if (optional) {
        if (next !== undefined && optional.includes(next)) { add(next); i += 1; } else flags.add(name);
        continue;
      }
      if (next !== undefined && !next.startsWith('--')) { add(next); i += 1; } else flags.add(name);
      continue;
    }
    if (!service) service = t;
    else if (!operation) operation = t;
    else positionals.push(t);
  }
  if (!service || !operation) return { ok: false, reason: 'no service and operation' };
  const one = (name: string) => options.get(name)?.at(-1) ?? null;
  return { ok: true, call: { service: service.toLowerCase(), operation: operation.toLowerCase(), profile: one('--profile'), region: one('--region'), options, flags, positionals } };
}

/** `describe-instances` to `DescribeInstances`. */
export function awsOperationName(operation: string): string {
  return operation.split('-').filter(Boolean).map((p) => p[0]!.toUpperCase() + p.slice(1)).join('');
}

/** The ARN partition for a region: `aws-cn` for China, `aws-us-gov` for GovCloud, `aws` otherwise and when none is known. */
export function awsPartitionFor(region: string | null | undefined): string {
  if (region?.startsWith('cn-')) return 'aws-cn';
  if (region?.startsWith('us-gov-')) return 'aws-us-gov';
  return 'aws';
}

export interface AwsArnContext {
  /** The region the call runs in (`--region`, else the profile's); `*` in an ARN when unknown. */
  region?: string | null;
  /** The account the profile's role belongs to; `*` in an ARN when unknown. */
  account?: string | null;
}

export type AwsActionResult =
  | { ok: true; actions: string[]; resources: string[] }
  | { ok: false; code: 'aws-action-unknown'; reason: string };

const unknown = (reason: string): AwsActionResult => ({ ok: false, code: 'aws-action-unknown', reason });
const uniq = (xs: readonly string[]) => [...new Set(xs)];

/** `s3://bucket/key` to `{ bucket, key }`; null for anything else (a local path). */
function s3Path(p: string): { bucket: string; key: string } | null {
  const m = /^s3:\/\/([^/]+)(?:\/(.*))?$/.exec(p);
  if (!m || !m[1]) return null;
  return { bucket: m[1], key: m[2] ?? '' };
}

const s3Bucket = (partition: string, bucket: string) => `arn:${partition}:s3:::${bucket}`;
const s3Object = (partition: string, bucket: string, key: string) => `arn:${partition}:s3:::${bucket}/${key}`;
/** Every key under a prefix (`k` covers `k`, `k/…` and `k…`: the CLI matches the prefix as written). */
const s3Prefix = (partition: string, bucket: string, key: string) => `arn:${partition}:s3:::${bucket}/${key}*`;
const basename = (p: string) => p.replace(/\/+$/, '').split('/').at(-1) ?? '';

/** The high-level `aws s3` commands, expanded to the actions they call. */
function s3Actions(call: AwsCliCall, partition: string): AwsActionResult {
  const recursive = call.flags.has('--recursive');
  const [a, b] = call.positionals;
  const n = call.positionals.length;
  const acl = call.options.has('--acl');
  switch (call.operation) {
    case 'cp':
    case 'mv': {
      if (n !== 2) return unknown(`s3 ${call.operation} needs a source and a destination`);
      const src = s3Path(a!);
      const dst = s3Path(b!);
      if (!src && !dst) return unknown('s3 cp between two local paths');
      const actions: string[] = [];
      const resources: string[] = [];
      if (src) {
        if (recursive) { actions.push('s3:ListBucket'); resources.push(s3Bucket(partition, src.bucket)); }
        actions.push('s3:GetObject');
        resources.push(recursive ? s3Prefix(partition, src.bucket, src.key) : s3Object(partition, src.bucket, src.key));
        if (call.operation === 'mv') actions.push('s3:DeleteObject');
      }
      if (dst) {
        actions.push('s3:PutObject');
        if (acl) actions.push('s3:PutObjectAcl');
        if (recursive) resources.push(dst.key === '' || dst.key.endsWith('/') ? s3Prefix(partition, dst.bucket, dst.key) : s3Prefix(partition, dst.bucket, `${dst.key}/`));
        else {
          // A destination ending in `/` takes the source's file name (`aws s3 cp f s3://b/` writes `b/f`).
          const key = dst.key === '' || dst.key.endsWith('/') ? `${dst.key}${basename(src ? src.key : a!)}` : dst.key;
          if (!key) return unknown('s3 cp: the destination key cannot be named');
          resources.push(s3Object(partition, dst.bucket, key));
        }
      }
      return { ok: true, actions: uniq(actions), resources: uniq(resources) };
    }
    case 'sync': {
      if (n !== 2) return unknown('s3 sync needs a source and a destination');
      const src = s3Path(a!);
      const dst = s3Path(b!);
      if (!src && !dst) return unknown('s3 sync between two local paths');
      const actions: string[] = ['s3:ListBucket'];
      const resources: string[] = [];
      const under = (p: { bucket: string; key: string }) => s3Prefix(partition, p.bucket, p.key === '' || p.key.endsWith('/') ? p.key : `${p.key}/`);
      if (src) { actions.push('s3:GetObject'); resources.push(s3Bucket(partition, src.bucket), under(src)); }
      if (dst) {
        actions.push('s3:PutObject');
        if (acl) actions.push('s3:PutObjectAcl');
        if (call.flags.has('--delete')) actions.push('s3:DeleteObject');
        resources.push(s3Bucket(partition, dst.bucket), under(dst));
      }
      return { ok: true, actions: uniq(actions), resources: uniq(resources) };
    }
    case 'ls': {
      if (n === 0) return { ok: true, actions: ['s3:ListAllMyBuckets'], resources: ['*'] };
      const p = n === 1 ? s3Path(a!) : null;
      if (!p) return unknown('s3 ls takes one s3:// path');
      return { ok: true, actions: ['s3:ListBucket'], resources: [s3Bucket(partition, p.bucket)] };
    }
    case 'rm': {
      const p = n === 1 ? s3Path(a!) : null;
      if (!p) return unknown('s3 rm takes one s3:// path');
      if (recursive) return { ok: true, actions: ['s3:ListBucket', 's3:DeleteObject'], resources: [s3Bucket(partition, p.bucket), s3Prefix(partition, p.bucket, p.key)] };
      if (!p.key) return unknown('s3 rm without a key');
      return { ok: true, actions: ['s3:DeleteObject'], resources: [s3Object(partition, p.bucket, p.key)] };
    }
    case 'mb': {
      const p = n === 1 ? s3Path(a!) : null;
      if (!p || p.key) return unknown('s3 mb takes one bucket');
      return { ok: true, actions: ['s3:CreateBucket'], resources: [s3Bucket(partition, p.bucket)] };
    }
    case 'rb': {
      const p = n === 1 ? s3Path(a!) : null;
      if (!p || p.key) return unknown('s3 rb takes one bucket');
      if (call.flags.has('--force')) return { ok: true, actions: ['s3:ListBucket', 's3:DeleteObject', 's3:DeleteBucket'], resources: [s3Bucket(partition, p.bucket), s3Prefix(partition, p.bucket, '')] };
      return { ok: true, actions: ['s3:DeleteBucket'], resources: [s3Bucket(partition, p.bucket)] };
    }
    default:
      return unknown(`s3 ${call.operation} is not one of the expanded s3 commands`);
  }
}

const NAME = /^[A-Za-z][A-Za-z0-9-]{0,254}$/;
const LAMBDA_NAME = /^[A-Za-z0-9_-]{1,140}$/;

/** `aws s3api` resources: the object for an object action with `--key`, the bucket for a bucket action. */
function s3apiResources(call: AwsCliCall, actions: readonly string[], partition: string): string[] | null {
  const bucket = call.options.get('--bucket')?.at(-1);
  const key = call.options.get('--key')?.at(-1);
  if (call.operation === 'list-buckets') return ['*'];
  if (!bucket) return null;
  const objectActions = actions.filter((x) => S3_OBJECT_ACTIONS.has(x));
  const out: string[] = [];
  if (call.operation === 'copy-object') {
    const source = call.options.get('--copy-source')?.at(-1);
    const m = source ? /^\/?([^/]+)\/(.+?)(?:\?versionId=.*)?$/.exec(source) : null;
    if (!m || !key) return null;
    return [s3Object(partition, m[1]!, m[2]!), s3Object(partition, bucket, key)];
  }
  if (call.operation === 'delete-objects') return [s3Prefix(partition, bucket, '')];
  if (objectActions.length) {
    if (!key) return null;
    out.push(s3Object(partition, bucket, key));
  }
  if (actions.length > objectActions.length) out.push(s3Bucket(partition, bucket));
  return out;
}

/** The ARNs CloudFormation, ECS, Lambda and RDS calls name; `['*']` for everything else. */
function serviceResources(call: AwsCliCall, prefix: string, ctx: AwsArnContext, partition: string): string[] {
  const region = call.region ?? ctx.region ?? '*';
  const account = ctx.account || '*';
  const opt = (name: string) => call.options.get(name)?.at(-1) ?? null;
  const arnOr = (v: string | null, re: RegExp, build: (name: string) => string): string | null => (v === null ? null : v.startsWith('arn:') ? v : re.test(v) ? build(v) : null);
  switch (prefix) {
    case 'cloudformation': {
      const r = arnOr(opt('--stack-name'), NAME, (n) => `arn:${partition}:cloudformation:${region}:${account}:stack/${n}/*`);
      return r ? [r] : ['*'];
    }
    case 'lambda': {
      const r = arnOr(opt('--function-name'), LAMBDA_NAME, (n) => `arn:${partition}:lambda:${region}:${account}:function:${n}`);
      return r ? [r] : ['*'];
    }
    case 'ecs': {
      const cluster = opt('--cluster');
      const service = opt('--service');
      const clusterName = cluster === null ? 'default' : cluster.startsWith('arn:') ? cluster.split('/').at(-1) ?? '' : cluster;
      if (service !== null) {
        if (service.startsWith('arn:')) return [service];
        if (NAME.test(service) && NAME.test(clusterName)) return [`arn:${partition}:ecs:${region}:${account}:service/${clusterName}/${service}`];
        return ['*'];
      }
      if (cluster !== null) {
        if (cluster.startsWith('arn:')) return [cluster];
        if (NAME.test(cluster)) return [`arn:${partition}:ecs:${region}:${account}:cluster/${cluster}`];
      }
      return ['*'];
    }
    case 'rds': {
      const forms: Array<[string, string]> = [['--db-instance-identifier', 'db'], ['--db-cluster-identifier', 'cluster'], ['--db-snapshot-identifier', 'snapshot'], ['--db-cluster-snapshot-identifier', 'cluster-snapshot']];
      const out: string[] = [];
      for (const [flag, kind] of forms) {
        const r = arnOr(opt(flag), NAME, (n) => `arn:${partition}:rds:${region}:${account}:${kind}:${n}`);
        if (r) out.push(r);
      }
      return out.length ? out : ['*'];
    }
    default:
      return ['*'];
  }
}

/**
 * The IAM actions and resource ARNs an `aws` call needs, or `aws-action-unknown` when no exact action can be
 * derived (no lease opens).
 */
export function awsCliActions(call: AwsCliCall, ctx: AwsArnContext = {}): AwsActionResult {
  const partition = awsPartitionFor(call.region ?? ctx.region ?? null);
  if (call.operation === 'wait' || call.operation === 'help') return unknown(`aws ${call.service} ${call.operation} has no single action`);
  if (call.service === 's3') return s3Actions(call, partition);
  if (call.service === 's3api') {
    const actions = S3API_ACTIONS[call.operation];
    if (!actions) return unknown(`aws s3api ${call.operation} is not in the S3 action table`);
    const resources = s3apiResources(call, actions, partition);
    if (!resources) return unknown(`aws s3api ${call.operation}: the bucket or key is not named`);
    return { ok: true, actions: [...actions], resources };
  }
  const prefix = AWS_CLI_SERVICE_PREFIXES[call.service];
  if (!prefix) return unknown(`aws ${call.service} is not in the service table`);
  const key = `${call.service} ${call.operation}`;
  const listed = Object.prototype.hasOwnProperty.call(OPERATION_EXCEPTIONS, key) ? OPERATION_EXCEPTIONS[key] : undefined;
  if (listed === null) return unknown(`aws ${key} calls no single action`);
  if (!/^[a-z][a-z0-9-]*$/.test(call.operation)) return unknown(`aws ${key} is not an operation name`);
  const actions = listed ? [...listed] : [`${prefix}:${awsOperationName(call.operation)}`];
  return { ok: true, actions, resources: serviceResources(call, prefix, ctx, partition) };
}
