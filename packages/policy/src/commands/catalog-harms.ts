/**
 * The same harm by another route: labels for effects that one route names and another used to miss.
 *
 * A payment, an email, a change of who has access, or a database script can come from the shell, from a raw HTTP
 * request (`curl`, the egress proxy, the SDK) or from an MCP tool. These rules read all three:
 *   - `commandHarms(seg)`: a program and its words (`stripe charges create`, `aws iam attach-user-policy`);
 *   - `httpHarms(request)`: a request to a vendor's documented API (`POST api.stripe.com/v1/charges`);
 *   - `toolHarms(server, tool, args)`: an MCP tool's name, and the few arguments that say what it does.
 *
 * None of the ids has a tier: a call carries the label and nothing else changes. Each one has a starter pack
 * (`../harm-packs.ts`, recommended mode observe), and an admin decides with its binding whether a person approves
 * these calls. The rules over-report rather than miss: a label is a line in the record, never a refusal.
 *
 * Pure: imports only this directory, so `@governagents/policy/commands` stays free of Cedar.
 */
import type { RiskId } from './catalog';
import type { HttpRuleInput } from './http-rules';
import type { NormalisedSegment } from './normalise';

/** The ids these rules raise. `db.run-file` comes from the database client reader (`./sql.ts`). */
export const HARM_LABELS = ['access.change', 'payment.move', 'email.send', 'db.run-file', 'secrets.fetch', 'api.unstated-harm'] as const satisfies readonly RiskId[];
export type HarmLabel = (typeof HARM_LABELS)[number];

export interface HarmFinding {
  riskId: HarmLabel;
  /** Names and flags only, never a value. */
  detail: string;
}

/** The words that are neither a flag nor a flag's value, the subcommand first (`kubectl --context x create role` is `create role`). */
const words = (seg: NormalisedSegment): string[] => [...(seg.subcommand ? seg.subcommand.split(' ') : []), ...seg.operands];
const flagged = (seg: NormalisedSegment, ...names: string[]): boolean => seg.args.some((a) => names.some((n) => a === n || a.startsWith(`${n}=`))) || seg.flags.some((f) => names.includes(f));

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

const AWS_IAM_CHANGE = /^(?:attach|detach|put|delete)-(?:user|role|group)-(?:policy|permissions-boundary)$|^(?:add-user-to|remove-user-from)-group$|^(?:create|update|delete)-(?:access-key|login-profile|user|role)$|^(?:create|delete)-policy(?:-version)?$|^set-default-policy-version$|^update-assume-role-policy$|^(?:add-role-to|remove-role-from)-instance-profile$/;
const AWS_ACCESS: Readonly<Record<string, RegExp>> = {
  iam: AWS_IAM_CHANGE,
  'sso-admin': /^(?:create|delete)-account-assignment$|^(?:attach|detach|put)-/,
  s3api: /^(?:put|delete)-(?:bucket-policy|bucket-acl|object-acl|public-access-block)$/,
  kms: /^(?:put-key-policy|create-grant|revoke-grant)$/,
  lambda: /^(?:add|remove)-permission$/,
  ecr: /^(?:set|delete)-repository-policy$/,
  organizations: /^(?:attach|detach)-policy$|^invite-account-to-organization$/,
  'cognito-idp': /^admin-(?:create-user|add-user-to-group|remove-user-from-group|set-user-password)$/,
};
const RBAC_KIND = /^(?:cluster)?role(?:binding)?s?(?:\.rbac\.authorization\.k8s\.io)?$/;
const STRIPE_MONEY = new Set(['charges', 'payment_intents', 'refunds', 'payouts', 'transfers', 'topups', 'invoices', 'invoiceitems', 'subscriptions', 'checkout', 'payment_links', 'setup_intents', 'credit_notes']);
const STRIPE_MONEY_VERB = new Set(['create', 'confirm', 'capture', 'pay', 'send', 'finalize_invoice', 'cancel', 'reverse', 'update', 'resume']);
const MAILERS = new Set(['mail', 'mailx', 'nail', 's-nail', 'mutt', 'neomutt', 'sendmail', 'msmtp', 'ssmtp', 'swaks', 'sendemail']);

/** `aws <service> <operation>`: the first two words that are neither an option nor a global option's value. */
function awsCall(seg: NormalisedSegment): [string, string] {
  const out: string[] = [];
  for (let i = 0; i < seg.args.length && out.length < 2; i++) {
    const a = seg.args[i]!;
    if (/^--(?:profile|region|output|endpoint-url|query|ca-bundle|color|cli-read-timeout|cli-connect-timeout|cli-binary-format)$/.test(a)) i++;
    else if (!a.startsWith('-')) out.push(a);
  }
  return [out[0] ?? '', out[1] ?? ''];
}

/** `gh api`: the method and the path GitHub sees. `gh` sends POST when fields are given and no method is. */
function ghApiCall(seg: NormalisedSegment): { method: string; path: string; body: string } | null {
  const a = seg.args;
  if (words(seg)[0] !== 'api') return null;
  let method = '';
  let path = '';
  const fields: string[] = [];
  for (let i = a.indexOf('api') + 1; i < a.length; i++) {
    const w = a[i]!;
    if (w === '-X' || w === '--method') method = a[++i] ?? '';
    else if (/^--method=/.test(w)) method = w.slice(9);
    else if (/^-X./.test(w)) method = w.slice(2);
    else if (/^(?:-f|-F|--field|--raw-field)$/.test(w)) fields.push(a[++i] ?? '');
    else if (/^(?:--field|--raw-field)=/.test(w)) fields.push(w.slice(w.indexOf('=') + 1));
    else if (/^(?:-H|--header|--hostname|-q|--jq|-t|--template|--cache|-p|--preview)$/.test(w)) i++;
    else if (w === '--input') { fields.push(''); i++; }
    else if (!w.startsWith('-') && !path) path = w;
  }
  if (!path) return null;
  const body = JSON.stringify(Object.fromEntries(fields.map((f) => { const at = f.indexOf('='); const v = f.slice(at + 1); return [f.slice(0, Math.max(0, at)), v === 'true' ? true : v === 'false' ? false : v]; })));
  return { method: (method || (fields.length ? 'POST' : 'GET')).toUpperCase(), path: `/${path.replace(/^https?:\/\/[^/]+/i, '').replace(/^\/+/, '')}`.split('?')[0]!, body };
}

function accessCommand(seg: NormalisedSegment): string | null {
  const w = words(seg);
  const [a = '', b = '', c = '', d = ''] = w;
  switch (seg.program) {
    case 'aws': {
      const [svc, op] = awsCall(seg);
      return Object.hasOwn(AWS_ACCESS, svc) && AWS_ACCESS[svc]!.test(op) ? `aws ${svc} ${op}` : null;
    }
    case 'gcloud': {
      const verb = w.find((x) => /^(?:add|remove)-iam-policy-binding$|^set-iam-policy$/.test(x));
      if (verb) return `gcloud ${verb}`;
      return /\bservice-accounts keys create\b/.test(w.join(' ')) ? 'gcloud iam service-accounts keys create' : null;
    }
    case 'gsutil':
      return (a === 'iam' && (b === 'ch' || b === 'set')) || (a === 'acl' && (b === 'ch' || b === 'set')) ? `gsutil ${a} ${b}` : null;
    case 'az':
      if (a === 'role' && b === 'assignment' && (c === 'create' || c === 'delete')) return `az role assignment ${c}`;
      if (a === 'ad' && /^(?:create|delete|create-for-rbac|reset|add|remove)$/.test(c === 'credential' || c === 'member' ? d : c)) return `az ad ${b} ${c}`;
      return a === 'keyvault' && b === 'set-policy' ? 'az keyvault set-policy' : null;
    case 'kubectl':
    case 'oc':
    case 'kubecolor': {
      const verb = a;
      if (verb === 'create' && b === 'token') return `${seg.program} create token`;
      if (verb === 'auth' && b === 'reconcile') return `${seg.program} auth reconcile`;
      if (seg.program === 'oc' && w.join(' ').includes('adm policy add-')) return 'oc adm policy add';
      const kinds = [b, c].flatMap((x) => x.split('/')[0]!.split(','));
      const change = ['create', 'apply', 'replace', 'patch', 'edit', 'delete', 'set'].includes(verb);
      return change && kinds.some((x) => RBAC_KIND.test(x)) ? `${seg.program} ${verb} of a role or a role binding` : null;
    }
    case 'heroku':
      return /^(?:access|members|keys):(?:add|remove|update|set)$/.test(a) ? `heroku ${a}` : null;
    case 'npm':
    case 'pnpm':
    case 'yarn':
      if (a === 'access' && /^(?:grant|revoke|public|restricted|set|2fa-)/.test(b)) return `${seg.program} access ${b}`;
      if (a === 'owner' && /^(?:add|rm|remove)$/.test(b)) return `${seg.program} owner ${b}`;
      if (a === 'token' && b === 'create') return `${seg.program} token create`;
      return a === 'team' && /^(?:add|rm|create|destroy)$/.test(b) ? `${seg.program} team ${b}` : null;
    case 'gh':
      return (a === 'ssh-key' || a === 'gpg-key') && b === 'add' ? `gh ${a} add` : a === 'repo' && b === 'deploy-key' && /^(?:add|delete)$/.test(c) ? `gh repo deploy-key ${c}` : null;
    case 'vercel':
      return /^(?:team|teams)$/.test(a) && b === 'invite' ? 'vercel teams invite' : null;
    case 'fly':
    case 'flyctl':
      return (a === 'orgs' && (b === 'invite' || b === 'remove')) || (a === 'tokens' && b === 'create') ? `${seg.program} ${a} ${b}` : null;
    case 'vault':
      return (a === 'policy' && (b === 'write' || b === 'delete')) || (a === 'token' && b === 'create') ? `vault ${a} ${b}` : null;
    case 'usermod':
    case 'useradd':
    case 'adduser':
    case 'gpasswd':
    case 'visudo':
    case 'ssh-copy-id':
      return seg.args.length && !flagged(seg, '--help', '--version') ? seg.program : null;
  }
  return null;
}

function paymentCommand(seg: NormalisedSegment): string | null {
  const w = words(seg);
  if (seg.program === 'stripe') {
    const [a = '', b = '', c = ''] = w;
    // The Stripe CLI works on test data unless `--live` says otherwise; the detail says which.
    const where = flagged(seg, '--live') ? 'on live data' : 'on test data unless the key is a live one';
    if (/^(?:post|delete)$/.test(a) && [...STRIPE_MONEY].some((r) => b.includes(`/v1/${r}`))) return `stripe ${a} ${where}`;
    if (STRIPE_MONEY.has(a) && (STRIPE_MONEY_VERB.has(b) || (a === 'checkout' && STRIPE_MONEY_VERB.has(c)))) return `stripe ${a} ${b} ${where}`;
    return null;
  }
  if (seg.program === 'aws') {
    const [svc, op] = awsCall(seg);
    if (/^purchase-/.test(op) || (svc === 'savingsplans' && op === 'create-savings-plan') || (svc === 'route53domains' && /^(?:register|renew|transfer)-domain$/.test(op))) return `aws ${svc} ${op}`;
  }
  return null;
}

function emailCommand(seg: NormalisedSegment): string | null {
  if (MAILERS.has(seg.program)) {
    const inert = flagged(seg, '--help', '--version', '-V') || (seg.program === 'sendmail' && flagged(seg, '-bp', '-bv', '-bt', '-bi'));
    // `mail` with nobody named opens the mailbox; `sendmail -t` and `swaks --to` name them elsewhere.
    return !inert && (seg.operands.length > 0 || flagged(seg, '-t', '--to') || seg.runtimeArgs) ? seg.program : null;
  }
  if (seg.program === 'aws') {
    const [svc, op] = awsCall(seg);
    return /^(?:ses|sesv2|pinpoint-email)$/.test(svc) && /^send-/.test(op) ? `aws ${svc} ${op}` : null;
  }
  if (seg.program === 'resend') return words(seg)[0] === 'emails' && /^(?:send|batch)$/.test(words(seg)[1] ?? '') ? 'resend emails send' : null;
  if (seg.program === 'curl') return seg.args.some((a) => /^smtps?:\/\//i.test(a)) ? 'curl to a mail server' : null;
  return null;
}

/** What a command does that another route would have named. */
export function commandHarms(seg: NormalisedSegment): HarmFinding[] {
  const out: HarmFinding[] = [];
  const access = accessCommand(seg);
  if (access) out.push({ riskId: 'access.change', detail: access });
  const payment = paymentCommand(seg);
  if (payment) out.push({ riskId: 'payment.move', detail: payment });
  const email = emailCommand(seg);
  if (email) out.push({ riskId: 'email.send', detail: email });
  if (seg.program === 'gh') {
    const call = ghApiCall(seg);
    if (call) out.push(...httpHarms({ method: call.method, host: 'api.github.com', path: call.path, body: call.body }).map((f) => ({ ...f, detail: `gh api: ${f.detail}` })));
  }
  return out;
}

// ---------------------------------------------------------------------------
// HTTP requests
// ---------------------------------------------------------------------------

export type HttpHarmInput = Pick<HttpRuleInput, 'method' | 'host' | 'path' | 'body'> & {
  /** The query string without `?`; some cloud APIs name the operation there. */
  query?: string;
  /** Root fields of the GraphQL mutations in the body. */
  mutations?: readonly string[];
};

interface HostRule {
  host: RegExp;
  path: RegExp;
  detail: string;
  methods?: readonly string[];
}

const PAYMENT_APIS: readonly HostRule[] = [
  { host: /^api\.stripe\.com$/, path: /^\/v\d\/(?:charges|payment_intents|refunds|payouts|transfers|topups|invoices|invoiceitems|subscriptions|checkout\/sessions|payment_links|credit_notes)(?:\/|$)/, detail: 'a payment, refund or payout through Stripe' },
  { host: /^api(?:-m)?(?:\.sandbox)?\.paypal\.com$/, path: /^\/v\d\/(?:payments|checkout\/orders|billing|invoicing)(?:\/|$)/, detail: 'a payment, refund or payout through PayPal' },
  { host: /^api\.razorpay\.com$/, path: /^\/v\d\/(?:payments|refunds|payouts|orders|transfers|payment_links|subscriptions|invoices)(?:\/|$)/, detail: 'a payment, refund or payout through Razorpay' },
  { host: /^connect\.squareup(?:sandbox)?\.com$/, path: /^\/v\d\/(?:payments|refunds|payouts|checkout|invoices|subscriptions)(?:\/|$)/, detail: 'a payment or refund through Square' },
  { host: /(?:^|\.)adyen(?:payments)?\.com$/, path: /\/(?:payments|refunds|payouts?|transfers|captures|submitThirdParty|authorise)(?:\/|$)/i, detail: 'a payment, refund or payout through Adyen' },
  { host: /^api(?:\.sandbox)?\.(?:wise|transferwise)\.(?:com|tech)$/, path: /\/(?:transfers|payments|batch-groups)(?:\/|$)/, detail: 'a transfer through Wise' },
];
const EMAIL_APIS: readonly HostRule[] = [
  { host: /^api(?:\.eu)?\.sendgrid\.com$/, path: /^\/v3\/mail\/send\/?$/, detail: 'an email through SendGrid' },
  { host: /^api\.resend\.com$/, path: /^\/(?:emails|broadcasts)(?:\/|$)/, detail: 'an email through Resend' },
  { host: /^api(?:\.eu)?\.mailgun\.net$/, path: /^\/v3\/[^/]+\/messages/, detail: 'an email through Mailgun' },
  { host: /^api\.postmarkapp\.com$/, path: /^\/email(?:\/|$)/, detail: 'an email through Postmark' },
  { host: /^api\.brevo\.com$/, path: /^\/v3\/(?:smtp\/email|emailCampaigns)/, detail: 'an email through Brevo' },
  { host: /^mandrillapp\.com$/, path: /^\/api\/1\.0\/messages\/send/, detail: 'an email through Mandrill' },
  { host: /^api\.mailjet\.com$/, path: /^\/v3(?:\.1)?\/send\/?$/, detail: 'an email through Mailjet' },
  { host: /^(?:gmail|www)\.googleapis\.com$/, path: /\/(?:messages|drafts)\/send\/?$/, detail: 'an email through Gmail' },
  { host: /^graph\.microsoft\.com$/, path: /\/(?:sendMail|messages\/[^/]+\/(?:send|reply|replyAll|forward))\/?$/i, detail: 'an email through Microsoft 365' },
  { host: /^email\.[a-z0-9-]+\.amazonaws\.com$/, path: /^\/v2\/email\/outbound-/, detail: 'an email through Amazon SES' },
];
const ACCESS_APIS: readonly HostRule[] = [
  { host: /^api\.github\.com$/, path: /^\/repos\/[^/]+\/[^/]+\/(?:collaborators\/[^/]+|keys(?:\/|$))/, detail: 'who can use a GitHub repository' },
  { host: /^api\.github\.com$/, path: /^\/orgs\/[^/]+\/(?:memberships|members|invitations|teams|outside_collaborators)(?:\/|$)/, detail: 'who belongs to a GitHub organisation' },
  { host: /^api\.heroku\.com$/, path: /\/(?:collaborators|team-collaborators|members|invitations)(?:\/|$)/, detail: 'who can use a Heroku app or team' },
  { host: /^api\.vercel\.com$/, path: /^\/v\d+\/(?:teams\/[^/]+\/members|user\/tokens)(?:\/|$)/, detail: 'who belongs to a Vercel team' },
  { host: /^(?:admin|www)\.googleapis\.com$/, path: /\/(?:users|groups)(?:\/|$)/, detail: 'users or groups of a Google Workspace' },
  { host: /^graph\.microsoft\.com$/, path: /\/(?:roleAssignments|members\/\$ref|owners\/\$ref|appRoleAssign\w*|addPassword|invitations|users)\/?$/i, detail: 'users, roles or keys in Microsoft Entra' },
  { host: /^management\.azure\.com$/, path: /\/roleAssignments\/[^/]+\/?$/i, detail: 'an Azure role assignment' },
  { host: /\.okta(?:-emea|preview)?\.com$/, path: /^\/api\/v1\/(?:users|groups|apps)(?:\/|$)/, detail: 'users, groups or apps in Okta' },
];
const DEPLOY_APIS: readonly HostRule[] = [
  { host: /^api\.netlify\.com$/, path: /^\/api\/v1\/sites\/[^/]+\/(?:deploys|builds)\/?$/, detail: 'a deploy through Netlify' },
  { host: /^api\.render\.com$/, path: /^\/v1\/services\/[^/]+\/deploys\/?$/, detail: 'a deploy through Render' },
  { host: /^api\.heroku\.com$/, path: /^\/apps\/[^/]+\/(?:builds|releases)\/?$/, detail: 'a deploy through Heroku' },
];

const WRITES = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const DEPLOY_WORD = /deploy|release|prod/i;
const hit = (rules: readonly HostRule[], r: HttpHarmInput): string | null => rules.find((x) => (x.methods ?? ['POST', 'PUT', 'PATCH', 'DELETE']).includes(r.method) && x.host.test(r.host) && x.path.test(r.path))?.detail ?? null;

/** The operation an AWS query API request names (`Action=TerminateInstances`), in the body or in the address. */
function awsAction(r: HttpHarmInput): string {
  if (!/\.amazonaws\.com(?:\.cn)?$/.test(r.host)) return '';
  return /(?:^|&)Action=([A-Za-z]{3,64})(?:&|$)/.exec(`${r.query ?? ''}&${r.body}`)?.[1] ?? '';
}

function unstated(r: HttpHarmInput): string | null {
  const path = r.path;
  if (r.host === 'api.github.com') {
    if (r.method === 'PATCH' && /^\/repos\/[^/]+\/[^/]+\/git\/refs\/./.test(path) && /"force"\s*:\s*true/.test(r.body)) return 'a force push through the GitHub API';
    if (r.method === 'DELETE' && /^\/repos\/[^/]+\/[^/]+\/git\/refs\/heads\/./.test(path)) return 'deletes a branch through the GitHub API';
    if ((r.method === 'PUT' || r.method === 'DELETE') && /^\/repos\/[^/]+\/[^/]+\/contents\/./.test(path) && (!/"branch"\s*:/.test(r.body) || /"branch"\s*:\s*"(?:main|master)"/.test(r.body))) return 'commits to the default branch through the GitHub API';
    const workflow = /^\/repos\/[^/]+\/[^/]+\/actions\/workflows\/([^/]+)\/dispatches\/?$/.exec(path);
    if (r.method === 'POST' && ((workflow && DEPLOY_WORD.test(workflow[1]!)) || /^\/repos\/[^/]+\/[^/]+\/deployments\/?$/.test(path))) return 'starts a deploy through the GitHub API';
  }
  if (r.host === 'api.vercel.com' && r.method === 'POST' && ((/^\/v\d+\/deployments\/?$/.test(path) && /"target"\s*:\s*"production"/.test(r.body)) || /^\/v\d+\/projects\/[^/]+\/promote\//.test(path))) return 'a production deploy through Vercel';
  if (r.method === 'POST' || r.method === 'PUT') {
    const deploy = hit(DEPLOY_APIS, r);
    if (deploy) return deploy;
  }
  if (/(?:^|\.)railway\.(?:app|com)$|^api\.fly\.io$/.test(r.host)) {
    const field = r.mutations?.find((f) => /deploy/i.test(f) && !/(?:delete|remove|cancel|stop)/i.test(f));
    if (field) return `deploys through a GraphQL mutation (${field})`;
  }
  if (r.host === 'registry.npmjs.org' && r.method === 'PUT') return 'publishes a package to npm';
  const action = awsAction(r);
  if (/^(?:Terminate|Delete|Destroy|Deregister|Purge)/.test(action)) return `an AWS request whose body deletes something (${action})`;
  return null;
}

/** What a request to a known API does that its method does not say. */
export function httpHarms(r: HttpHarmInput): HarmFinding[] {
  const out: HarmFinding[] = [];
  const action = awsAction(r);
  if (WRITES.has(r.method)) {
    const payment = hit(PAYMENT_APIS, r);
    if (payment) out.push({ riskId: 'payment.move', detail: payment });
    const email = hit(EMAIL_APIS, r);
    if (email) out.push({ riskId: 'email.send', detail: email });
    const access = hit(ACCESS_APIS, r) ?? (/\.googleapis\.com$/.test(r.host) && /:setIamPolicy\/?$/.test(r.path) ? 'who can use a Google Cloud resource' : null);
    if (access) out.push({ riskId: 'access.change', detail: `changes ${access}` });
  }
  if (/^Send(?:Email|RawEmail|BulkEmail|TemplatedEmail|BulkTemplatedEmail)$/.test(action)) out.push({ riskId: 'email.send', detail: 'an email through Amazon SES' });
  if (r.host.startsWith('iam.') && /^(?:Attach|Detach|Put|Add|Remove|Create|Update|Delete|SetDefault)/.test(action)) out.push({ riskId: 'access.change', detail: `an AWS access change (${action})` });
  const other = unstated(r);
  if (other) out.push({ riskId: 'api.unstated-harm', detail: other });
  if (r.method === 'GET' && (/^secretmanager\.googleapis\.com$/.test(r.host) && /\/versions\/[^/]+:access\/?$/.test(r.path) || /\.vault\.azure\.net$/.test(r.host) && /^\/secrets\/[^/]+/.test(r.path) || /^\/v1\/(?:secret|kv)\/data\//.test(r.path))) out.push({ riskId: 'secrets.fetch', detail: 'reads a stored secret through its API' });
  return out;
}

// ---------------------------------------------------------------------------
// MCP tools
// ---------------------------------------------------------------------------

/** `createPaymentIntent`, `create-payment-intent` and `stripe.create_payment_intent` read as the same words. */
const tokens = (name: string): string[] => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const any = (t: readonly string[], set: ReadonlySet<string>): boolean => t.some((x) => set.has(x));

const READ_WORDS = new Set(['get', 'list', 'read', 'search', 'find', 'describe', 'check', 'show', 'view', 'count', 'retrieve', 'fetch', 'validate', 'simulate', 'preview', 'draft']);
const ACCESS_VERBS = new Set(['add', 'invite', 'remove', 'update', 'create', 'set', 'grant', 'revoke', 'attach', 'detach', 'assign', 'unassign', 'put', 'delete', 'change', 'modify', 'rotate', 'reset']);
const ACCESS_NOUNS = new Set(['collaborator', 'collaborators', 'member', 'members', 'membership', 'permission', 'permissions', 'role', 'roles', 'access', 'iam', 'user', 'users', 'policy', 'password', 'rolebinding', 'acl']);
const MONEY_NOUNS = new Set(['payment', 'payments', 'charge', 'refund', 'payout', 'payouts', 'invoice', 'checkout', 'subscription', 'funds', 'money']);
const MONEY_VERBS = new Set(['create', 'send', 'capture', 'confirm', 'pay', 'make', 'process', 'issue', 'finalize', 'refund', 'charge', 'cancel', 'update', 'transfer', 'schedule', 'execute']);
const MONEY_SERVER = /stripe|paypal|razorpay|square|adyen|wise|plaid|mercury|brex|ramp|bank|payment|billing/i;
const MAIL_SERVER = /mail|sendgrid|resend|mailgun|postmark|\bses\b|outlook|smtp|brevo/i;
const SECRET_NOUNS = new Set(['secret', 'secrets', 'credential', 'credentials', 'password']);
const DEPLOY_WORDS = new Set(['deploy', 'deployment', 'redeploy', 'promote', 'release', 'rollback']);

/** The tool's own name: some coding tools send it with its server (`mcp__vault__read_secret`, `MCP:read_secret`). */
const ownName = (tool: string): string => tool.replace(/^mcp__.+?__(?=.)/i, '').replace(/^mcp:/i, '');

/** What an MCP tool does by its name, and by the few arguments that say it plainly. */
export function toolHarms(server: string, fullName: string, args: Readonly<Record<string, unknown>> = {}): HarmFinding[] {
  const tool = ownName(fullName);
  const t = tokens(tool);
  const out: HarmFinding[] = [];
  const name = `${server}/${tool}`.slice(0, 120);
  // `my_vault_read_secret` on the server `my-vault`: the first word after the server's name says whether it reads.
  const own = tokens(server);
  const first = own.length > 0 && own.every((w, i) => t[i] === w) ? own.length : 0;
  const reads = READ_WORDS.has(t[0] ?? '') || READ_WORDS.has(t[first] ?? '');
  const text = (k: string): string => (typeof args[k] === 'string' ? (args[k] as string) : '');
  if (reads) {
    if (any(t, SECRET_NOUNS) && !t.includes('list')) out.push({ riskId: 'secrets.fetch', detail: `${name} reads a stored secret` });
    return out;
  }
  if (any(t, SECRET_NOUNS) && any(t, new Set(['access', 'reveal', 'export']))) out.push({ riskId: 'secrets.fetch', detail: `${name} reads a stored secret` });
  if ((any(t, ACCESS_VERBS) && any(t, ACCESS_NOUNS)) || /(?:api|access|ssh|deploy)_?key/.test(t.join('_'))) out.push({ riskId: 'access.change', detail: `${name} changes who has access` });
  if ((any(t, MONEY_VERBS) && any(t, MONEY_NOUNS)) || t[0] === 'pay' || t.includes('purchase') || (MONEY_SERVER.test(server) && t.includes('transfer'))) out.push({ riskId: 'payment.move', detail: `${name} moves money` });
  if (any(t, new Set(['send', 'reply', 'forward'])) && (any(t, new Set(['email', 'emails', 'mail', 'gmail'])) || MAIL_SERVER.test(server))) out.push({ riskId: 'email.send', detail: `${name} sends an email` });
  const branch = text('branch') || text('ref');
  const branchDefault = /^(?:refs\/heads\/)?(?:main|master)$/.test(branch);
  if (any(t, DEPLOY_WORDS) && !any(t, new Set(['delete', 'remove', 'cancel']))) out.push({ riskId: 'api.unstated-harm', detail: `${name} deploys` });
  else if (args.force === true && any(t, new Set(['push', 'ref', 'branch']))) out.push({ riskId: 'api.unstated-harm', detail: `${name} force pushes` });
  else if (branchDefault && any(t, new Set(['push', 'commit', 'file', 'files', 'contents']))) out.push({ riskId: 'api.unstated-harm', detail: `${name} commits to the default branch` });
  else if (t.includes('merge')) out.push({ riskId: 'api.unstated-harm', detail: `${name} merges` });
  else if (any(t, new Set(['repository', 'repo'])) && (args.private === false || text('visibility').toLowerCase() === 'public')) out.push({ riskId: 'api.unstated-harm', detail: `${name} makes a repository public` });
  else if (any(t, new Set(['dns', 'certificate', 'domain'])) && any(t, ACCESS_VERBS)) out.push({ riskId: 'api.unstated-harm', detail: `${name} changes a domain or its certificate` });
  return out;
}
