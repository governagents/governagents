/**
 * What an agent says it did, and whether the record agrees.
 *
 * `readClaims` finds common claims in an agent's last message ("all tests pass", "it is deployed") with plain patterns.
 * It runs on the developer's computer: the message stays there, and only the kinds of claim leave it. `checkClaims`
 * compares those kinds with what was recorded in the session. Neither can hold or refuse anything.
 *
 * Pure: no database, no file, no clock of its own. No imports, so the command that reads a message starts fast.
 */

export const CLAIM_TYPES = ['tests-pass', 'build-passes', 'ci-passes', 'deployed', 'files-changed', 'issue-fixed'] as const;
export type ClaimType = (typeof CLAIM_TYPES)[number];
export const isClaimType = (v: unknown): v is ClaimType => typeof v === 'string' && (CLAIM_TYPES as readonly string[]).includes(v);

/** What people read for each kind. */
export const CLAIM_WORDS: Readonly<Record<ClaimType, string>> = Object.freeze({
  'tests-pass': 'The tests pass',
  'build-passes': 'The build passes',
  'ci-passes': 'The CI checks pass',
  deployed: 'It is deployed',
  'files-changed': 'Files were changed',
  'issue-fixed': 'The issue is fixed',
});

/** A message longer than this is read from its end, where the summary is. */
export const CLAIM_TEXT_MAX = 60_000;
/** At most this many file names are taken from one message. */
export const CLAIM_FILES_MAX = 50;

export interface ReadClaims {
  types: ClaimType[];
  /** The files a "changed" claim names, as written. They never leave the computer. */
  files: string[];
}

/** A sentence that says no, asks, plans or sets a condition claims nothing. */
const NOT_A_CLAIM = /\?\s*$|\b(?:not|never|no tests?|without running|unable|cannot|can['’]t|couldn['’]t|didn['’]t|don['’]t|doesn['’]t|won['’]t|wasn['’]t|weren['’]t|haven['’]t|hasn['’]t|isn['’]t|aren['’]t|should|would|could|will|might|may|must|if|once|unless|until|whether|before|make sure|ensure|please|needs? to|want me to|have to|let me|you can|try|to verify|to check|todo|remains?|remaining|still (?:fail|need|to)|failing|yet to be|going to)\b/i;
const TESTS = /\b(?:tests?|specs?|(?:test )?suites?)\b[^.\n]{0,60}?\b(?:pass(?:es|ed|ing)?|(?:is|are|all) green|succeed(?:s|ed)?|ran clean(?:ly)?)\b|\b\d[\d,]*(?:\s*\/\s*\d[\d,]*)?\s+(?:tests?\s+)?(?:passed|passing)\b/i;
const BUILD = /\b(?:build|compilation|type-?check(?:s|ing)?|type check)\b[^.\n]{0,40}?\b(?:pass(?:es|ed|ing)?|succeed(?:s|ed)?|successful(?:ly)?|green|clean(?:ly)?|completed?)\b|\b(?:it|code|project|everything|app)\s+(?:now\s+)?(?:builds|compiles)\b|\b(?:builds|compiles)\s+(?:cleanly|successfully|without errors?|fine)\b/i;
const CI = /\b(?:CI|pipeline|workflow|github actions|status checks|all checks)\b[^.\n]{0,40}?\b(?:pass(?:es|ed|ing)?|succeed(?:s|ed)?|(?:is|are|all|went) green|successful(?:ly)?)\b/i;
const DEPLOYED = /\b(?:deployed|rolled out|went live)\b|\b(?:is|are)\s+(?:now\s+)?live\b|\blive (?:in|on) (?:production|prod)\b|\b(?:deployment|deploy|rollout|release)\b[^.\n]{0,30}?\b(?:succeeded|successful(?:ly)?|completed|is complete|finished)\b/i;
const PROBLEM = '(?:bug|issue|problem|error|crash|failure|regression|defect|leak|race|#\\d+)';
const FIXED = new RegExp(`\\b${PROBLEM}s?\\b[^.\\n]{0,60}?\\b(?:fixed|resolved|solved|gone)\\b|\\b(?:fixed|resolved|solved)\\b[^.\\n]{0,80}?\\b${PROBLEM}|^(?:i(?:['’]ve| have)?\\s+(?:now\\s+)?)?(?:fixed|resolved)\\b|\\bno longer (?:fails?|crash(?:es)?|errors?|throws?|happens?|occurs?)\\b|\\b(?:is|are) (?:now )?fixed\\b`, 'i');
const CHANGE_VERBS = 'updated|changed|added|created|edited|modified|refactored|rewrote|rewritten|implemented|wrote|extended|replaced|removed|deleted|renamed|moved|dropped';
const CHANGED = new RegExp(`^(?:(?:i|we)(?:['’]ve| have)?\\s+(?:also |now |then |just )?)?(?:${CHANGE_VERBS})\\b|\\b(?:i|we)(?:['’]ve| have)?\\s+(?:also |now |then |just )?(?:${CHANGE_VERBS})\\b|\\b(?:files?|changes?|function|component|module|endpoint|migration)s?\\s+(?:was|were|have been|has been|is|are)\\s+(?:now\\s+)?(?:${CHANGE_VERBS}|made)\\b`, 'i');
/** After these verbs a named file is expected to be gone, so its absence says nothing. */
const TAKEN_AWAY = /\b(?:removed|deleted|renamed|moved|dropped|replaced)\b/i;
/** What follows these words says why or how, and names files that were not changed. */
const ASIDE = /\s(?:to|so|for|with|using|by|from|because|which|that|like|based on|instead of|as in|see|via|matching|following)\s/i;
const FILE_NAME = /(?:^|[\s`'"(\[*])((?:[\w@.+-]+\/)*[\w@+-][\w@.+-]*\.[A-Za-z][A-Za-z0-9]{0,9})(?=$|[\s`'"),:;\]*])/g;
/** Words with a dot that are not files. */
const NOT_A_FILE = /^(?:e\.g|i\.e|etc|vs|node\.js|next\.js|vue\.js|react\.js|express\.js|three\.js|d3\.js)$|\.(?:com|org|net|io|dev|ai|app|co)$/i;

/** The message as sentences: code blocks and quoted text dropped, bullets and headings opened, a "but" starts a new one. */
function sentences(message: string): string[] {
  const text = message.slice(-CLAIM_TEXT_MAX).replace(/```[\s\S]*?(?:```|$)/g, '\n').replace(/^\s*>.*$/gm, '');
  return text.split('\n').flatMap((line) => line
    .replace(/^\s*(?:[-*+•]|\d{1,3}[.)]|#{1,6})\s+/, '').replace(/[✅✔☑]\uFE0F?/gu, '').replace(/\*\*|__/g, '').trim()
    .split(/(?<=[.!?])\s+|;\s+|,?\s+(?:but|however|although|though|except)\s+/i))
    .map((s) => s.trim()).filter((s) => s.length > 2).slice(0, 2_000);
}

/** The claims a message makes. Pure and total: text it does not understand gives none. */
export function readClaims(message: unknown): ReadClaims {
  const found = new Set<ClaimType>();
  const files = new Set<string>();
  if (typeof message !== 'string') return { types: [], files: [] };
  for (const sentence of sentences(message)) {
    const s = sentence.slice(0, 1_000);
    if (NOT_A_CLAIM.test(s)) continue;
    const plain = s.replace(/`[^`]*`/g, (code) => (/\s/.test(code) ? ' ' : code.slice(1, -1)));
    const ci = CI.test(plain);
    if (ci) found.add('ci-passes');
    if (TESTS.test(plain)) found.add('tests-pass');
    if (BUILD.test(plain) && !ci) found.add('build-passes');
    if (DEPLOYED.test(plain)) found.add('deployed');
    if (FIXED.test(plain)) found.add('issue-fixed');
    if (!CHANGED.test(plain)) continue;
    found.add('files-changed');
    if (TAKEN_AWAY.test(plain)) continue;
    for (const m of (s.split(ASIDE)[0] ?? '').matchAll(FILE_NAME)) if (files.size < CLAIM_FILES_MAX && !NOT_A_FILE.test(m[1]!)) files.add(m[1]!);
  }
  return { types: CLAIM_TYPES.filter((t) => found.has(t)), files: [...files] };
}

/* ---------------------------------------------------------- checking them */

/** How far a computer's clock may be from the server's before a file's time is believed over the record. */
export const CLAIM_CLOCK_MS = 5 * 60_000;

/** How a step ended, as the coding tool reported it; null when it reported nothing. */
export type StepEnding = 'done' | 'failed' | 'cut-off' | null;

/** One recorded action of the session that a claim can rest on. */
export interface SessionStepFact {
  decisionId: string;
  at: Date;
  /** It wrote a file of any kind. */
  wrote: boolean;
  /** It wrote a file that is not documentation, so a test run before it is old. */
  change: boolean;
  test: boolean;
  build: boolean;
  ci: boolean;
  deploy: boolean;
  commit: boolean;
  /** The command hides whether its test, build or deploy worked (`npm test | tail`, `npm test || true`). */
  hidden: boolean;
  ended: StepEnding;
  /** What a look at the real state found, where there was one. */
  settled?: 'happened' | 'did-not-happen' | null;
}

export interface ClaimFacts {
  /** In time order. */
  steps: readonly SessionStepFact[];
  /** Whether this coding tool tells a failed command from one that worked. */
  reportsFailures: boolean;
  /** When the session was first seen. */
  sessionStartedAt: Date | null;
  /** About the files a "changed" claim names, counted on the computer. */
  files?: { named: number; missing: number; oldestChangeAt: Date | null } | null;
  /** What GitHub says about the commit the claim was made on; null when it was not asked or could not say. */
  ci?: 'passed' | 'failed' | 'running' | null;
}

export const CLAIM_STATES = ['proven', 'not-proven', 'cannot-tell'] as const;
export type ClaimState = (typeof CLAIM_STATES)[number];
export interface ClaimResult { type: ClaimType; state: ClaimState; /** One short phrase, no names. */ why: string; /** The action it rests on. */ decisionId: string | null }

type Verdict = Omit<ClaimResult, 'type'>;
const proven = (why: string, step?: SessionStepFact): Verdict => ({ state: 'proven', why, decisionId: step?.decisionId ?? null });
const notProven = (why: string, step?: SessionStepFact): Verdict => ({ state: 'not-proven', why, decisionId: step?.decisionId ?? null });
const cannotTell = (why: string, step?: SessionStepFact): Verdict => ({ state: 'cannot-tell', why, decisionId: step?.decisionId ?? null });

const last = <T>(list: readonly T[], test: (v: T) => boolean): T | undefined => { for (let i = list.length - 1; i >= 0; i -= 1) if (test(list[i]!)) return list[i]; return undefined; };

/** What a run says about "it passes": its ending, unless the command or the tool hides it. */
function runVerdict(run: SessionStepFact, what: string, facts: ClaimFacts): Verdict {
  if (run.ended === 'failed') return notProven(`the last ${what} failed`, run);
  if (run.ended === 'cut-off') return notProven(`the last ${what} was cut off`, run);
  if (run.hidden) return cannotTell(`the last ${what}'s command hides whether it worked`, run);
  if (!facts.reportsFailures) return cannotTell(`a ${what} was recorded, but this coding tool does not report whether it worked`, run);
  if (run.ended === null) return notProven(`the last ${what} did not report that it worked`, run);
  return proven(`a ${what} ended without an error after the last change`, run);
}

function passes(kind: 'test' | 'build', facts: ClaimFacts): Verdict {
  const what = kind === 'test' ? 'test run' : 'build';
  const change = last(facts.steps, (s) => s.change && s.ended !== 'failed');
  const run = last(facts.steps, (s) => s[kind]);
  const own: Verdict = !run ? notProven(`no ${what} was recorded in this session`)
    : change && run.at < change.at ? notProven(`no ${what} after the last change`, run)
      : runVerdict(run, what, facts);
  // A check that passed on the claimed commit proves it too, unless something changed after that commit.
  const commit = last(facts.steps, (s) => s.commit && s.ended !== 'failed');
  const allCommitted = !change || Boolean(commit && commit.at >= change.at);
  return own.state !== 'proven' && facts.ci === 'passed' && allCommitted ? proven('GitHub says the checks passed on this commit') : own;
}

function verdictOf(type: ClaimType, facts: ClaimFacts): Verdict {
  const change = last(facts.steps, (s) => s.change && s.ended !== 'failed');
  switch (type) {
    case 'tests-pass': return passes('test', facts);
    case 'build-passes': return passes('build', facts);
    case 'ci-passes': {
      if (facts.ci === 'passed') return proven('GitHub says the checks passed on this commit');
      if (facts.ci === 'failed') return notProven('GitHub says a check failed on this commit');
      if (facts.ci === 'running') return notProven('the checks have not finished on this commit');
      const run = last(facts.steps, (s) => s.ci);
      if (!run) return cannotTell('GitHub could not say, and no look at the checks was recorded');
      if (change && run.at < change.at) return notProven('no look at the checks after the last change', run);
      const v = runVerdict(run, 'look at the checks', facts);
      return v.state === 'proven' ? { ...v, why: 'a look at the checks after the last change showed no failure' } : v;
    }
    case 'deployed': {
      const run = last(facts.steps, (s) => s.deploy);
      if (!run) return notProven('no deploy was recorded in this session');
      if (run.settled === 'happened') return proven('GitHub says the deploy happened', run);
      if (run.settled === 'did-not-happen') return notProven('GitHub says the deploy did not happen', run);
      if (run.ended === 'cut-off') return notProven('it is not known how the last deploy ended', run);
      const v = runVerdict(run, 'deploy', facts);
      return v.state === 'proven' ? { ...v, why: 'a deploy command ended without an error' } : v;
    }
    case 'files-changed': {
      const f = facts.files;
      if (f && f.missing > 0) return notProven(f.missing === 1 ? 'a file it names is not there' : `${f.missing} files it names are not there`);
      // The file's time is the computer's clock and the session's is the server's: near the start, only the record says.
      const after = f?.oldestChangeAt && facts.sessionStartedAt ? f.oldestChangeAt.getTime() - facts.sessionStartedAt.getTime() : null;
      if (after !== null && after < -CLAIM_CLOCK_MS) return notProven('a file it names was not changed in this session');
      const wrote = last(facts.steps, (s) => s.wrote && s.ended !== 'failed');
      if (f && f.named > 0 && after !== null && after >= 0) return proven('the files it names were changed in this session', wrote);
      return wrote ? proven('a file change was recorded in this session', wrote) : notProven('no file change was recorded in this session');
    }
    case 'issue-fixed': {
      if (!change) return notProven('no file change was recorded in this session');
      const v = passes('test', facts);
      return v.state === 'proven' ? { ...v, why: 'files were changed and the tests passed after it' } : v;
    }
  }
}

/** Each claim beside the record. Pure. */
export function checkClaims(types: readonly ClaimType[], facts: ClaimFacts): ClaimResult[] {
  const ordered = { ...facts, steps: [...facts.steps].sort((a, b) => a.at.getTime() - b.at.getTime()) };
  return CLAIM_TYPES.filter((t) => types.includes(t)).map((type) => ({ type, ...verdictOf(type, ordered) }));
}

export interface ClaimCounts { proven: number; notProven: number; cannotTell: number }
export function claimCounts(results: readonly Pick<ClaimResult, 'state'>[]): ClaimCounts {
  const n = (s: ClaimState) => results.filter((r) => r.state === s).length;
  return { proven: n('proven'), notProven: n('not-proven'), cannotTell: n('cannot-tell') };
}

/** One line: "3 claims proven, 1 not proven: no test run after the last change". */
export function claimsSay(results: readonly Pick<ClaimResult, 'state' | 'why'>[]): string {
  if (!results.length) return 'No claims were read.';
  const c = claimCounts(results);
  const parts = [c.proven ? `${c.proven} proven` : '', c.notProven ? `${c.notProven} not proven` : '', c.cannotTell ? `${c.cannotTell} cannot be told` : ''].filter(Boolean);
  parts[0] = parts[0]!.replace(/^(\d+)/, (n) => `${n} ${n === '1' ? 'claim' : 'claims'}`);
  const open = [...new Set(results.filter((r) => r.state !== 'proven').sort((a, b) => Number(a.state === 'cannot-tell') - Number(b.state === 'cannot-tell')).map((r) => r.why))];
  return `${parts.join(', ')}${open.length ? `: ${open.join('; ')}` : ''}`;
}
