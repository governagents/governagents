/**
 * "Require approval for this target" as an approvable forbid: the Cedar side of the company
 * brain's policy suggestions, which the approvals suggestion flow turns into a candidate policy version a person
 * reviews (impact preview, reviewed canary). Nothing here applies anything. Pure.
 *
 * A brain suggestion names targets by subject key (`host:db.prod.acme.com`, `host:*.acme.com`, `repo:acme/payments`,
 * `kube:prod`, `service:payments`, …). Cedar can see some of them on a governed call:
 *
 *   host:<name> / host:*.<domain>  a shell command's HTTP host or its `ssh` remote, and an egress request's host
 *   repo:<owner>/<name>            the repository of a task-scoped session (`context.task.repo`)
 *
 * The others (a Kubernetes context or namespace, an AWS account, a service name) are not attributes of a call yet:
 * they are listed as not covered, so the person reviewing sees exactly what the rule does and does not reach.
 */

export interface RequireApprovalTargets {
  /** The Cedar condition over the covered targets, or null when none can be written. */
  condition: string | null;
  covered: string[];
  notCovered: string[];
}

const HOST_RE = /^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const REPO_RE = /^[a-z0-9_.-]{1,100}\/[a-z0-9_.-]{1,100}$/;
const q = (s: string) => JSON.stringify(s);

/** The condition that holds for a call on any of the covered targets. */
export function requireApprovalCondition(subjects: readonly string[]): RequireApprovalTargets {
  const clauses: string[] = [];
  const covered: string[] = [];
  const notCovered: string[] = [];
  for (const raw of [...new Set(subjects)].sort()) {
    const subject = raw.trim().toLowerCase();
    const [kind, ...rest] = subject.split(':');
    const value = rest.join(':');
    if (kind === 'host' && HOST_RE.test(value)) {
      // `like` treats `*` as the wildcard; a plain name is an exact match. `command.http` and `command.remote` are
      // always present on a classified call (the output contract), so only `command` itself needs a `has`.
      const match = (expr: string, pattern: string) => (value.startsWith('*.') ? `${expr} like ${q(pattern)}` : `${expr} == ${q(pattern)}`);
      clauses.push(`(resource has command && (${match('resource.command.http.host', value)} || ${match('resource.command.remote', `ssh:${value}`)}))`);
      clauses.push(`(resource has host && ${match('resource.host', value)})`);
      covered.push(subject);
    } else if (kind === 'repo' && REPO_RE.test(value)) {
      clauses.push(`(context has task && context.task.repo == ${q(value)})`);
      covered.push(subject);
    } else {
      notCovered.push(subject);
    }
  }
  return { condition: clauses.length ? clauses.join(' || ') : null, covered, notCovered };
}

/** The marker comment that names the suggestion a rule came from (and finds it again). */
export const requireApprovalMarker = (id: string): string => `// SwaYantra company brain suggestion ${id.replace(/[^A-Za-z0-9-]/g, '')}`;

/**
 * One approvable forbid: calls on the targets wait for a person's approval (`unless { context.approved }`, the form
 * `isApprovableForbid` recognises, so an approval lifts it and the approval flow raises one).
 */
export function requireApprovalStatement(input: { id: string; condition: string; label: string; quote?: string | null; source?: string | null }): string {
  const oneLine = (s: string) => s.replace(/[\r\n]+/g, ' ').slice(0, 240);
  return [
    `${requireApprovalMarker(input.id)}: ${oneLine(input.label)}`,
    ...(input.quote ? [`// "${oneLine(input.quote)}"${input.source ? ` (${oneLine(input.source)})` : ''}`] : []),
    'forbid (principal, action in [SwaYantra::Action::"tool.call", SwaYantra::Action::"http.request"], resource)',
    `when { ${input.condition} }`,
    'unless { context.approved };',
  ].join('\n');
}

export type RequireApprovalEditResult = { ok: true; cedar: string; forbids: number } | { ok: false; reason: 'already-present' };

/** The policy text with the brain's statement appended; a statement for the same suggestion is never added twice. */
export function withRequireApprovalRule(cedar: string, statement: string, id: string): RequireApprovalEditResult {
  if (cedar.includes(requireApprovalMarker(id))) return { ok: false, reason: 'already-present' };
  return { ok: true, cedar: `${cedar.trimEnd()}\n\n${statement}\n`, forbids: 1 };
}
