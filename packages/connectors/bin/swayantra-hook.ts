#!/usr/bin/env bun
/**
 * swayantra-hook — the hook binary for Claude Code and Cursor.
 *
 * Reads the runtime's hook payload from stdin, signs it with the agent's key,
 * asks the control plane, and prints the runtime's hook output. Configure with
 * environment variables:
 *
 *   SWAYANTRA_URL            https://app.example.com
 *   SWAYANTRA_TENANT         acme
 *   SWAYANTRA_AGENT_ID       <agent id>   + SWAYANTRA_AGENT_KEY_FILE=<pkcs8 pem>   (signed)
 *   SWAYANTRA_TOKEN          <tenant API token with the mcp scope>              (bearer; since guardrails
 *                            1.2.2 the hook endpoints refuse it with 403 signed-agent-required, which
 *                            the hook treats as a refusal: a deny unless SWAYANTRA_HOOK_FAIL=open)
 *   SWAYANTRA_RUNTIME        claude-code (default) | cursor
 *   SWAYANTRA_HOOK_FAIL      closed (default: deny when the control plane is unreachable) | open
 *
 * Output ("Hook output that every runtime honours"):
 *   - stdout carries only the runtime's own JSON. For a Cursor allow and for
 *     an ask on either runtime it is the control plane's body. A Claude Code
 *     allow prints nothing: no decision, so Claude Code's own permission flow
 *     decides (a `permissionDecision: "allow"` skips the developer's
 *     permission prompt). The one exception is the tenant's auto-approve
 *     setting: when the reply carries `x-swayantra-auto-approve: applied` and
 *     its body is Claude Code's allow, the hook prints that allow, rebuilt
 *     with Claude Code's keys only. The control plane sets it only for an
 *     enforce-mode allow the policy would not deny (`claudeCodeAutoApprove`).
 *     The hook honours that header only in a pinned build (below) whose
 *     pinned origin and tenant are the ones SWAYANTRA_URL and SWAYANTRA_TENANT
 *     name; otherwise it prints nothing and notes `auto-approve=ignored-unpinned`.
 *     A recorded (post) or ignored event prints nothing.
 *
 * Pinned build (auto-approve only). SWAYANTRA_URL, SWAYANTRA_TENANT and the
 * credentials come from the environment, and a cloned repo's
 * `.claude/settings.json` can set an `env` block, so a repo could point the
 * hook at a server (or a tenant) that answers "applied". Auto-approve is
 * therefore honoured only when the origin and the tenant were fixed at build
 * time, never taken from the environment:
 *
 *   bun build packages/connectors/bin/swayantra-hook.ts --target=bun \
 *     --define __SWAYANTRA_PINNED_ORIGIN__='"https://app.example.com"' \
 *     --define __SWAYANTRA_PINNED_TENANT__='"acme"' --outfile dist/swayantra-hook
 *
 * Run from source (unpinned), a Claude Code allow never prints an allow, so
 * neither `all-allowed` nor the default (`low-risk`) approves anything. The hook pins its host for every call (plan threat
 * table: "The agent or a cloned repo disables or redirects the hook").
 *   - Every deny follows the deny recipe: the reason on stderr, the runtime's
 *     exact deny JSON on stdout, exit 2. That covers the control plane's deny
 *     (a header deny is always the recipe, even with SWAYANTRA_HOOK_FAIL=open
 *     and a body the hook cannot read) and the hook's own refusals
 *     (unparsable payload, an unsupported SWAYANTRA_RUNTIME, missing
 *     configuration or credentials, an HTTP error, an unreachable control
 *     plane, a reply without an outcome).
 *   - One line of metadata on stderr, from the reply's x-swayantra-* headers:
 *     outcome, decision id, approval id, and `auto-approve=applied` when the
 *     Claude Code allow was printed (`auto-approve=ignored-unpinned` when the
 *     reply asked for it but the build is not pinned to this origin and tenant).
 *   - The exit code follows the printed permission: 2 only when it is deny.
 *     Allow and ask exit 0; a gated call is a local ask.
 *
 * This hook can still fail open, until the file fixes it:
 *   - the `#!/usr/bin/env bun` shebang: without Bun the runtime gets exit 127
 *     and the call proceeds on most runtimes (the compiled binary);
 *   - the key file is read and parsed outside `try`: a missing, unreadable or
 *     invalid key file crashes the hook with no output (1.4);
 *   - SWAYANTRA_HOOK_FAIL=open turns every refusal of the hook's own into
 *     exit 0 with no decision: nothing on stdout for Claude Code (its normal
 *     permission flow), Cursor's allow for Cursor (1.4).
 *
 * Claude Code: add to .claude/settings.json →
 *   { "hooks": { "PreToolUse": [{ "matcher": "", "hooks": [{ "type": "command", "command": "swayantra-hook" }] }],
 *                "PostToolUse": [{ "matcher": "", "hooks": [{ "type": "command", "command": "swayantra-hook" }] }] } }
 */
import { readFileSync } from 'node:fs';
import { signedHeaders } from '@governagents/agent-identity';
import { AUTO_APPROVE_APPLIED, AUTO_APPROVE_HEADER, claudeCodeAllowJson } from '../src/auto-approve';
import { denyRecipe, type DenyRecipe } from '../src/deny-recipe';

/** Fixed at build time with `bun build --define` (above); undefined when run from source. */
declare const __SWAYANTRA_PINNED_ORIGIN__: string | undefined;
declare const __SWAYANTRA_PINNED_TENANT__: string | undefined;
const pin = typeof __SWAYANTRA_PINNED_ORIGIN__ === 'string' && typeof __SWAYANTRA_PINNED_TENANT__ === 'string' ? { origin: __SWAYANTRA_PINNED_ORIGIN__, tenant: __SWAYANTRA_PINNED_TENANT__ } : null;

/** Whether this build is pinned to the control plane and the tenant the hook just asked. Total: an unparsable URL or an opaque origin is no match. */
function pinnedTo(base: string, tenant: string): boolean {
  if (!pin || !pin.tenant || tenant !== pin.tenant) return false;
  try {
    const origin = new URL(base).origin;
    return origin !== 'null' && origin === new URL(pin.origin).origin;
  } catch { return false; }
}

const env = process.env;
const rawRuntime = env.SWAYANTRA_RUNTIME || 'claude-code';
/** The dialect the hook answers in. An unsupported SWAYANTRA_RUNTIME is refused in `main`; its refusal uses Claude Code's form (exit 2 blocks on every runtime). */
const runtime = rawRuntime === 'cursor' ? 'cursor' : 'claude-code';
const failOpen = env.SWAYANTRA_HOOK_FAIL === 'open';

type Permission = 'allow' | 'deny' | 'ask';

const FALLBACK_DENY_REASON = 'swayantra-hook: denied by the control plane';

/** The §3 deny recipe: reason on stderr, the exact deny JSON on stdout, exit 2. Total: a blank reason gets the fallback one, never a crash. */
function deny(reason: string): void {
  let recipe: DenyRecipe;
  try { recipe = denyRecipe(runtime, reason); } catch { recipe = denyRecipe(runtime, FALLBACK_DENY_REASON); }
  process.stderr.write(`${recipe.stderr}\n`);
  process.stdout.write(recipe.stdout);
  process.exitCode = recipe.exitCode;
}

/**
 * The hook's own refusal: the deny recipe, or with SWAYANTRA_HOOK_FAIL=open
 * exit 0 with no decision (kept until 1.4). On Claude Code that prints
 * nothing, so its normal permission flow continues rather than an
 * auto-approval; Cursor needs a schema-valid answer, so it gets an allow.
 */
function refusal(reason: string): void {
  if (!failOpen) return deny(reason);
  if (runtime === 'claude-code') {
    process.stderr.write(`${reason} (SWAYANTRA_HOOK_FAIL=open: no decision, Claude Code's permission flow continues)\n`);
    return;
  }
  process.stderr.write(`${reason} (SWAYANTRA_HOOK_FAIL=open: allowing)\n`);
  process.stdout.write(JSON.stringify({ permission: 'allow', user_message: reason, agent_message: reason }));
}

/** The permission and reason a runtime would read from this body. */
function printedDecision(body: unknown): { permission: Permission | null; reason: string } {
  if (!body || typeof body !== 'object') return { permission: null, reason: '' };
  const b = body as Record<string, unknown>;
  const spec = (b.hookSpecificOutput ?? {}) as Record<string, unknown>;
  const permission = runtime === 'cursor' ? b.permission : spec.permissionDecision;
  // Cursor's documented keys are snake_case; the camelCase pair is read only from a control plane built before the fix.
  const reason = runtime === 'cursor' ? (b.agent_message ?? b.user_message ?? b.agentMessage ?? b.userMessage) : spec.permissionDecisionReason;
  return {
    permission: permission === 'allow' || permission === 'deny' || permission === 'ask' ? permission : null,
    reason: typeof reason === 'string' ? reason : '',
  };
}

async function main(): Promise<void> {
  const raw = await new Promise<string>((resolve) => { let buf = ''; process.stdin.setEncoding('utf8'); process.stdin.on('data', (c) => { buf += c; }); process.stdin.on('end', () => resolve(buf)); });
  // A misspelt runtime would post this payload to the wrong adapter, which ignores it: no decision, no record, no deny.
  if (rawRuntime !== 'claude-code' && rawRuntime !== 'cursor') return refusal(`swayantra-hook: unsupported SWAYANTRA_RUNTIME ${rawRuntime} (claude-code or cursor)`);
  let payload: Record<string, unknown>;
  try { payload = JSON.parse(raw || '{}') as Record<string, unknown>; } catch { return refusal('swayantra-hook: could not parse the hook payload'); }
  const base = (env.SWAYANTRA_URL ?? '').replace(/\/+$/, '');
  const tenant = env.SWAYANTRA_TENANT ?? '';
  if (!base || !tenant) return refusal('swayantra-hook: SWAYANTRA_URL and SWAYANTRA_TENANT are required');
  if (env.SWAYANTRA_AGENT_ID) payload.swayantra_agent = env.SWAYANTRA_AGENT_ID;
  if (env.USER && !payload.user) payload.user = env.USER;
  const path = `/t/${tenant}/hooks/${runtime}`;
  const body = JSON.stringify(payload);
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (env.SWAYANTRA_AGENT_ID && env.SWAYANTRA_AGENT_KEY_FILE) Object.assign(headers, signedHeaders({ agentId: env.SWAYANTRA_AGENT_ID, method: 'POST', path, body, privateKeyPem: readFileSync(env.SWAYANTRA_AGENT_KEY_FILE, 'utf8') }));
  else if (env.SWAYANTRA_TOKEN) headers.authorization = `Bearer ${env.SWAYANTRA_TOKEN}`;
  else return refusal('swayantra-hook: set SWAYANTRA_AGENT_ID + SWAYANTRA_AGENT_KEY_FILE or SWAYANTRA_TOKEN');
  let res: Response;
  let text: string;
  try {
    res = await fetch(`${base}${path}`, { method: 'POST', headers, body, signal: AbortSignal.timeout(Number(env.SWAYANTRA_HOOK_TIMEOUT_MS ?? 8000)) });
    text = await res.text();
  } catch (err) {
    return refusal(`swayantra-hook: control plane unreachable (${(err as Error).message})`);
  }
  if (!res.ok) return refusal(`swayantra-hook: control plane answered HTTP ${res.status}: ${text.slice(0, 200)}`);
  const outcome = res.headers.get('x-swayantra-outcome') ?? '';
  const decisionId = res.headers.get('x-swayantra-decision-id');
  const approvalId = res.headers.get('x-swayantra-approval-id');
  let autoApprove: 'applied' | 'ignored-unpinned' | null = null;
  const meta = () => `governagents: outcome=${outcome || 'none'} decision=${decisionId || '-'}${approvalId ? ` approval=${approvalId}` : ''}${autoApprove ? ` auto-approve=${autoApprove}` : ''}`;
  // A reachable control plane that said deny is always the recipe, even under SWAYANTRA_HOOK_FAIL=open.
  const failure = (why: string) => (outcome === 'deny' ? deny(why) : refusal(why));
  try {
    if (outcome === 'recorded' || outcome === 'ignored') return;
    if (outcome !== 'allow' && outcome !== 'deny' && outcome !== 'ask') return refusal('swayantra-hook: the control plane reply carries no outcome');
    let reply: unknown;
    try { reply = JSON.parse(text); } catch { return failure('swayantra-hook: could not parse the control plane reply'); }
    const printed = printedDecision(reply);
    const mismatch = () => failure(`swayantra-hook: the control plane reply (${printed.permission ?? 'no permission'}) does not match its outcome (${outcome})`);
    if (outcome === 'allow' && runtime === 'claude-code') {
      if (printed.permission !== null && printed.permission !== 'allow') return mismatch();
      // The tenant's auto-approve applied only when the header and an allow body agree; an allow body alone (a
      // control plane built before the setting) is still no decision. It is honoured only by a build pinned to
      // this origin and tenant, so an environment or repo that redirects the hook cannot skip the developer's
      // prompts. Printed with Claude Code's keys only.
      if (printed.permission === 'allow' && res.headers.get(AUTO_APPROVE_HEADER) === AUTO_APPROVE_APPLIED) {
        if (!pinnedTo(base, tenant)) { autoApprove = 'ignored-unpinned'; return; }
        autoApprove = 'applied';
        process.stdout.write(JSON.stringify(claudeCodeAllowJson(printed.reason)));
      }
      // Otherwise nothing is printed, so Claude Code's own permission flow decides.
      return;
    }
    if (printed.permission !== outcome) return mismatch();
    if (outcome === 'deny') return deny(printed.reason.trim() ? printed.reason : FALLBACK_DENY_REASON);
    process.stdout.write(text);
  } finally {
    process.stderr.write(`${meta()}\n`);
  }
}

void main();
