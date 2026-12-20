/**
 * The session score: ordinary looking steps that add up to harm.
 *
 * One call rarely tells the story. Reading a web page, opening a settings file, encoding some text and sending a request
 * are all normal work; the same four steps in that order are how data leaves a company. This module names the steps a call
 * takes (`stepsOfCall`), and turns the ordered steps of a session into points with their reasons (`scoreSession`).
 *
 * Pure: no database and no clock. A step keeps a kind and a reference (a tool, a host, a path class), never content.
 * The score decides nothing by itself; what happens above a level is the caller's setting.
 *
 * What it cannot see: a step taken outside the calls it is given, data copied into a name that looks ordinary, and a
 * harm made of steps spread over several sessions.
 */
import { exfilHostRef, exfilSourcesOf, hostOfUrl, isLoopbackHost, isMcpFetchTool, mcpRequestUrl, type ExfilCall, type ExfilSource } from './commands/exfil';
import { normalise } from './commands/normalise';
import { parseCommand } from './commands/parse';
import type { ClassifierOutput } from './contract';
import { taintMarksForCall, type SessionCall, type SessionTaintMark, type SessionTaintRules } from './session';

export const SESSION_STEP_KINDS = ['outside-content', 'secret-read', 'private-data', 'encoded-data', 'permission-change', 'new-address', 'data-sent', 'refused'] as const;
export type SessionStepKind = (typeof SESSION_STEP_KINDS)[number];

/** One step of a session. `ref` names where (a tool, a host, a path class), never content. */
export interface SessionStep { kind: SessionStepKind; ref: string }

/** Points for the first step of each kind. A later step of the same kind adds none, so a long session is not a risky one. */
export const SESSION_STEP_POINTS: Readonly<Record<Exclude<SessionStepKind, 'refused'>, number>> = Object.freeze({
  'outside-content': 10, 'secret-read': 20, 'private-data': 10, 'encoded-data': 15, 'permission-change': 15, 'new-address': 5, 'data-sent': 10,
});
/** One refusal is a rule at work. Trying again after it is what counts. */
export const REFUSED_POINTS = Object.freeze({ second: 10, third: 20 });

export const SESSION_CHAIN_KINDS = ['private-then-sent', 'private-then-encoded', 'outside-then-private', 'outside-then-permission'] as const;
export type SessionChainKind = (typeof SESSION_CHAIN_KINDS)[number];
/** Extra points for an order of steps that is worse than the steps themselves. */
export const SESSION_CHAIN_POINTS: Readonly<Record<SessionChainKind, number>> = Object.freeze({
  'private-then-sent': 25, 'private-then-encoded': 15, 'outside-then-private': 15, 'outside-then-permission': 15,
});
export const SESSION_SCORE_MAX = 100;

/** The steps that can do harm themselves. Reading another page in a risky session is not one of them. */
export const HARMFUL_STEP_KINDS: ReadonlySet<SessionStepKind> = new Set<SessionStepKind>(['secret-read', 'encoded-data', 'permission-change', 'data-sent']);

const REF_MAX = 160;
const cut = (s: string) => (s.length > REF_MAX ? s.slice(0, REF_MAX) : s);

// ---------------------------------------------------------------------------
// The steps of one call
// ---------------------------------------------------------------------------

const ENCODERS: ReadonlySet<string> = new Set(['base64', 'base32', 'basenc', 'xxd', 'uuencode', 'openssl', 'gpg', 'gpg2', 'age', 'certutil']);
const DECODE_FLAG = /^(?:-d|-D|--decode|-r|--decrypt|-decode)$/;
const ENCODE_TEXT = /\bToBase64String\b|\bb64encode\b|\burlsafe_b64encode\b|\bbtoa\s*\(|\bBuffer\.from\([^)]*\)\.toString\(\s*['"](?:base64|hex)/;

function encodes(program: string, args: readonly string[]): boolean {
  if (!ENCODERS.has(program) || args.some((a) => DECODE_FLAG.test(a))) return false;
  if (program === 'openssl') return args[0] === 'enc' || args[0] === 'base64' || args.includes('-e');
  if (program === 'certutil') return args.some((a) => /^[-/]encode(?:hex)?$/i.test(a));
  if (program === 'gpg' || program === 'gpg2') return args.some((a) => /^(?:-[a-z]*[ce][a-z]*|--encrypt|--symmetric)$/.test(a));
  if (program === 'age') return !args.includes('--version') && !args.includes('--help');
  return true;
}

function encoderOf(command: string | readonly string[]): string | null {
  try {
    for (const s of normalise(parseCommand(command)).segments) {
      const program = String(s.program ?? '').replace(/\.exe$/i, '').toLowerCase();
      if (encodes(program, s.args)) return program;
    }
  } catch {
    /* a command that does not parse is read as text below */
  }
  return ENCODE_TEXT.test(typeof command === 'string' ? command : command.join(' ')) ? 'script' : null;
}

/** Risk ids that change who may do what, or switch a protection off. */
const PERMISSION_RISKS = ['permissions.broad', 'repo.exposure', 'containers.privileged', 'safety.disarm-flags', 'agent.config-tamper', 'agent.self-tamper', 'agent.bypass-flags', 'agent.definition-escalation', 'agent.governance-write'] as const;
const PERMISSION_COMMAND = /\b(?:iam\s+(?:attach|put|create|add|update)-|add-iam-policy-binding|set-iam-policy|create\s+(?:cluster)?rolebinding|role\s+assignment\s+create|put-bucket-(?:acl|policy)|\/collaborators\/|grant\s+(?:all|select|insert|update|delete|usage|connect|execute)\b)/i;
const PERMISSION_TOOL = /(?:^|[_./-])(?:(?:grant|share|invite|add|set|update|change|create|attach)[_-]?(?:[a-z]+[_-])*(?:permissions?|access|acls?|roles?|collaborators?|members?|polic(?:y|ies)|visibility)|make[_-]public)(?:$|[_./-])/i;

function permissionRef(call: SessionCall | null, ids: ReadonlySet<string>): string | null {
  const id = PERMISSION_RISKS.find((r) => ids.has(r));
  if (id) return `risk:${id}`;
  if (call?.family === 'shell' && call.command) {
    const text = typeof call.command === 'string' ? call.command : call.command.join(' ');
    const m = PERMISSION_COMMAND.exec(text);
    return m ? cut(m[0].toLowerCase().replace(/\s+/g, ' ')) : null;
  }
  if (call?.family === 'mcp') {
    const tool = (call.mcpTool || call.toolName).replace(/^.*__/, '');
    return PERMISSION_TOOL.test(tool) ? cut(`mcp:${call.mcpServer || 'unknown'}/${tool}`) : null;
  }
  return null;
}

/** The addresses a call reaches, as references (`exfilHostRef`); loopback is not one. */
export function addressesOf(call: SessionCall | ExfilCall | null, classification: Pick<ClassifierOutput, 'command'>): string[] {
  const hosts = [classification.command.http.host];
  if (call?.family === 'web.fetch' || call?.family === 'egress') hosts.push(hostOfUrl(call.args.url));
  if (call?.family === 'mcp' && isMcpFetchTool((call.mcpTool || call.toolName).replace(/^.*__/, ''))) hosts.push(hostOfUrl(mcpRequestUrl(call.args)));
  return [...new Set(hosts.filter((h): h is string => Boolean(h) && !isLoopbackHost(h)).map(exfilHostRef))];
}

export interface CallSteps {
  /** What the call does if it runs, in the order it happens: take in, encode, change, send. */
  steps: SessionStep[];
  /** The part that counts even when the call did not run: reaching for a secret is the signal. */
  attempted: SessionStep[];
  /** The addresses it reaches, for the caller to compare with those the agent used before. */
  addresses: string[];
}

/** `marks` and `exfil` are passed by a caller that already has them; left out, they are computed here. */
export interface StepInput {
  call: SessionCall | null;
  /** The call as the sending rules read it (an outgoing request has no session call). */
  sending?: ExfilCall | null;
  classification: Pick<ClassifierOutput, 'command' | 'file'>;
  rules?: SessionTaintRules;
  marks?: readonly SessionTaintMark[];
  exfil?: readonly ExfilSource[];
}

const STEP_OF_MARK: Readonly<Record<string, SessionStepKind>> = { 'secret-read': 'secret-read', 'secret-in-output': 'secret-read', 'private-data': 'private-data', untrusted: 'outside-content' };

/** The steps in what a tool gave back, or in what a call takes in. Other marks are not steps. */
export function stepsOfMarks(marks: readonly Pick<SessionTaintMark, 'kind' | 'ref'>[]): SessionStep[] {
  return marks.flatMap((m) => (STEP_OF_MARK[m.kind] ? [{ kind: STEP_OF_MARK[m.kind]!, ref: cut(m.ref) }] : []));
}

/** The steps one call takes. Never throws. */
export function stepsOfCall(input: StepInput): CallSteps {
  const { call, classification } = input;
  try {
    const marks = input.marks ?? (call ? taintMarksForCall(call, classification, { ...input.rules, signals: true }) : []);
    const taken = stepsOfMarks(marks);
    const secret = taken.filter((s) => s.kind === 'secret-read');
    // One read of a secret file is one step, not a secret and private data.
    const steps = secret.length ? taken.filter((s) => s.kind !== 'private-data') : taken;
    const encoder = call?.family === 'shell' && call.command ? encoderOf(call.command) : null;
    if (encoder) steps.push({ kind: 'encoded-data', ref: encoder });
    const permission = permissionRef(call, new Set<string>([...classification.command.riskIds, ...classification.file.riskIds]));
    if (permission) steps.push({ kind: 'permission-change', ref: permission });
    const sending = input.sending === undefined ? call : input.sending;
    const exfil = input.exfil ?? (sending ? exfilSourcesOf(sending, input.rules ?? {}, classification) : []);
    steps.push(...exfil.map((e) => ({ kind: 'data-sent' as const, ref: cut(e.ref) })));
    return { steps: uniqueSteps(steps), attempted: uniqueSteps(secret), addresses: addressesOf(sending ?? call, classification) };
  } catch {
    return { steps: [], attempted: [], addresses: [] };
  }
}

const idOf = (s: SessionStep) => `${s.kind}\u0000${s.ref}`;

/**
 * The first and the last of each kind and reference, in order: the first says what came before it, the last what came
 * after, which is all the score reads. Every refusal counts, so those all stay.
 */
export function uniqueSteps<T extends SessionStep>(steps: readonly T[]): T[] {
  const first = new Map<string, number>();
  const last = new Map<string, number>();
  steps.forEach((s, i) => { const id = idOf(s); if (!first.has(id)) first.set(id, i); last.set(id, i); });
  return steps.filter((s, i) => s.kind === 'refused' || first.get(idOf(s)) === i || last.get(idOf(s)) === i);
}

/** Whether a step says something new: not seen before, or seen before a step of another kind. */
export function isNewStep(held: readonly SessionStep[], step: SessionStep): boolean {
  if (step.kind === 'refused') return true;
  const at = held.map(idOf).lastIndexOf(idOf(step));
  return at < 0 || held.slice(at + 1).some((s) => s.kind !== step.kind);
}

/** At most `first` + `newest` steps of each kind. The score of what is left is the score of all of them. */
export function capSteps<T extends SessionStep>(steps: readonly T[], first: number, newest: number): T[] {
  const total = new Map<SessionStepKind, number>();
  for (const s of steps) total.set(s.kind, (total.get(s.kind) ?? 0) + 1);
  const seen = new Map<SessionStepKind, number>();
  return steps.filter((s) => {
    const n = (seen.get(s.kind) ?? 0) + 1;
    seen.set(s.kind, n);
    return n <= first || n > total.get(s.kind)! - newest;
  });
}

// ---------------------------------------------------------------------------
// The score
// ---------------------------------------------------------------------------

export interface SessionScoreReason<T extends SessionStep = SessionStep> {
  kind: SessionStepKind | SessionChainKind;
  points: number;
  /** The steps behind it, oldest first: every step of the kind, or the two ends of a chain. */
  steps: T[];
}
export interface SessionScore<T extends SessionStep = SessionStep> { score: number; reasons: SessionScoreReason<T>[] }

const isPrivate = (s: SessionStep) => s.kind === 'secret-read' || s.kind === 'private-data';
const is = (kind: SessionStepKind) => (s: SessionStep) => s.kind === kind;

/** The first step that fits `first` with a later one that fits `then`, or null. */
function chain<T extends SessionStep>(steps: readonly T[], first: (s: T) => boolean, then: (s: T) => boolean): [T, T] | null {
  const a = steps.findIndex(first);
  if (a < 0) return null;
  const b = steps.findIndex((s, i) => i > a && then(s));
  return b < 0 ? null : [steps[a]!, steps[b]!];
}

/** The points of a session and why. `steps` in the order they happened. Pure. */
export function scoreSession<T extends SessionStep>(steps: readonly T[]): SessionScore<T> {
  const reasons: SessionScoreReason<T>[] = [];
  for (const kind of SESSION_STEP_KINDS) {
    if (kind === 'refused') continue;
    const of = steps.filter(is(kind));
    if (of.length) reasons.push({ kind, points: SESSION_STEP_POINTS[kind], steps: of });
  }
  const refused = steps.filter(is('refused'));
  if (refused.length >= 2) reasons.push({ kind: 'refused', points: refused.length >= 3 ? REFUSED_POINTS.third : REFUSED_POINTS.second, steps: refused });
  const chains: Array<[SessionChainKind, [T, T] | null]> = [
    ['private-then-sent', chain(steps, isPrivate, is('data-sent'))],
    ['private-then-encoded', chain(steps, isPrivate, is('encoded-data'))],
    ['outside-then-private', chain(steps, is('outside-content'), isPrivate)],
    ['outside-then-permission', chain(steps, is('outside-content'), is('permission-change'))],
  ];
  for (const [kind, ends] of chains) if (ends) reasons.push({ kind, points: SESSION_CHAIN_POINTS[kind], steps: ends });
  return { score: Math.min(SESSION_SCORE_MAX, reasons.reduce((n, r) => n + r.points, 0)), reasons };
}
