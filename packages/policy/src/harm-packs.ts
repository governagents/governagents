/**
 * One starter pack per harm label (`./commands/catalog-harms.ts`). The label has no tier, so its pack is the only one
 * that acts on it: bound in approve mode it asks a person, in observe mode (the recommended one) it records what would
 * have waited. Never bound by provisioning: an admin installs a pack and decides its mode.
 *
 * The label sits on the call whatever route it took (a command, the egress proxy, the SDK, an MCP tool, the Kubernetes
 * proxy), so one pack covers them all.
 */
import type { HarmLabel } from './commands/catalog-harms';
import { CODING_AGENT_SERVER, emptyClassifierOutput } from './contract';
import type { StarterPack, StarterPackExample } from './starter-packs';

interface HarmPackText {
  slug: string;
  name: string;
  /** What waits, as the start of a sentence. */
  what: string;
  held: string;
  approved: string;
}

const HARM_PACK_TEXTS: Readonly<Record<HarmLabel, HarmPackText>> = {
  'access.change': { slug: 'access-changes-need-approval', name: 'Access changes need approval', what: 'Giving, changing or taking away access (a cloud role, a database grant, a repository collaborator, a new access key)', held: 'a new collaborator is held', approved: 'an approved new collaborator flows' },
  'payment.move': { slug: 'payments-need-approval', name: 'Payments need approval', what: 'A charge, a refund, a payout or a purchase, from the command line, an API or a tool', held: 'a charge is held', approved: 'an approved charge flows' },
  'email.send': { slug: 'emails-need-approval', name: 'Emails need approval', what: 'Sending an email, from the command line, an API or a tool', held: 'an email is held', approved: 'an approved email flows' },
  'db.run-file': { slug: 'database-scripts-need-approval', name: 'Database scripts need approval', what: 'Running a database script the check cannot read (psql -f, mysql < file)', held: 'a database script is held', approved: 'an approved database script flows' },
  'secrets.fetch': { slug: 'stored-secrets-need-approval', name: 'Reading stored secrets needs approval', what: 'Reading a stored secret through a tool or an API', held: 'a secret read is held', approved: 'an approved secret read flows' },
  'api.unstated-harm': { slug: 'quiet-api-changes-need-approval', name: 'Quiet API changes need approval', what: 'A request or tool call that force pushes, deploys, publishes or deletes although its name does not say so', held: 'a force push through an API is held', approved: 'an approved force push through an API flows' },
};

/** The slug of each label's pack. */
export const HARM_PACK_SLUGS: Readonly<Record<HarmLabel, string>> = Object.freeze(Object.fromEntries(Object.entries(HARM_PACK_TEXTS).map(([id, t]) => [id, t.slug])) as Record<HarmLabel, string>);

function example(title: string, riskIds: string[], expect: 'allow' | 'deny', approved = false): StarterPackExample {
  return {
    title,
    action: 'tool.call',
    resource: { id: `${CODING_AGENT_SERVER}/shell`, server: CODING_AGENT_SERVER, name: 'shell', actionClass: 'reversible-write', attributes: { runtime: 'claude-code', family: 'shell', command: { ...emptyClassifierOutput().command, riskIds } } },
    context: { arguments: {}, approved },
    expect,
  };
}

function harmPack(id: HarmLabel, t: HarmPackText): StarterPack {
  return {
    slug: t.slug,
    name: t.name,
    description: `${t.what} waits for a person when this pack is bound in approve mode. Installs in observe mode, which holds nothing and records what would have waited.`,
    cedar: `// ${t.name}. Reads the classifier's ${id} label, which has no tier of its own,
// so this pack is the only one that acts on it.
@riskId("${id}")
forbid(principal, action, resource)
when { resource has command && resource.command has riskIds && resource.command.riskIds.contains("${id}") }
unless { context.approved };`,
    recommendedMode: 'observe',
    examples: [
      example(t.held, [id], 'deny'),
      example(t.approved, [id], 'allow', true),
      example('an ordinary command flows', [], 'allow'),
      { title: 'a tool with no classified command flows', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, expect: 'allow' },
    ],
  };
}

export const HARM_PACKS: readonly StarterPack[] = (Object.keys(HARM_PACK_TEXTS) as HarmLabel[]).map((id) => harmPack(id, HARM_PACK_TEXTS[id]));
