/**
 * Checks on a skill or rule draft before a person publishes it ("skill checks"). Pure:
 * no network, no file system. The findings are warnings. The console shows them beside the draft and the publish
 * audit counts them; they never block publishing, and a check that fails is named in `incomplete` rather than
 * stopping the others.
 *
 * It reuses the scanning rules Govern Agents already has, rather than new ones:
 *   secret           the DLP secret detectors (`scanText`, the same ones the code scan and the gateway use). The value
 *                    never leaves this function: the finding names the detector and the line only.
 *   hijack           text that tries to take over the agent reading the file (`AGENT_HIJACK_PATTERNS`), and text aimed
 *                    at a model reviewer (`REVIEWER_INJECTION_PATTERNS`, shared with the AI code review).
 *   risky-command    each shell command in a fenced shell block, or on a `$ ` prompt line, through the command
 *                    classifier (`classifyCommand`); critical-tier ids are high, approve-tier ids medium.
 *   unknown-package  each package an install command in those blocks names (npm, pnpm, yarn, bun, npx, pip, uv, pipx,
 *                    poetry): one that imitates a popular package (`lookalikeOf`) is high; one not on the popular list
 *                    (`LOOKALIKE_POPULAR`) is low, a prompt to look it up before agents install it.
 *
 * Inline code (`rm -rf` in backticks inside a sentence) is not run through the classifier: a safety skill names the
 * commands it warns about, and those names are not instructions to run them.
 */
import { scanText } from './classify';
import { classifyCommand } from './commands';
import { LOOKALIKE_POPULAR, lookalikeOf, type PackageEcosystem } from './commands/lookalike';
import { AGENT_HIJACK_PATTERNS, REVIEWER_INJECTION_PATTERNS } from './injection-text';

export const SKILL_CHECK_VERSION = 'skill-check/1';
export const SKILL_CHECK_KINDS = ['secret', 'hijack', 'risky-command', 'unknown-package'] as const;
export type SkillCheckKind = (typeof SKILL_CHECK_KINDS)[number];
export type SkillCheckSeverity = 'high' | 'medium' | 'low';

export interface SkillCheckFinding {
  kind: SkillCheckKind;
  /** Stable id: `skill.secret.<detector>`, `skill.hijack.<id>`, `skill.command.<risk id>`, `skill.package.lookalike|unknown`. */
  rule: string;
  severity: SkillCheckSeverity;
  /** 1-based line of the draft. */
  line: number;
  title: string;
  /** The line (or command), at most 160 characters; never set for a secret, nor when the line holds one. */
  excerpt?: string;
}

export interface SkillCheckResult {
  version: string;
  findings: SkillCheckFinding[];
  counts: Record<SkillCheckSeverity, number>;
  /** More findings than `SKILL_CHECK_MAX_FINDINGS`; the rest are not listed. */
  truncated: boolean;
  /** Checks that failed to run (their error is not a finding); the others still ran. */
  incomplete: SkillCheckKind[];
}

/** A bound on output, not a plan value: the console lists at most this many findings per draft. */
export const SKILL_CHECK_MAX_FINDINGS = 50;
/** A bound on work: at most this many commands go through the classifier per draft. */
const MAX_COMMANDS = 300;
const MAX_COMMAND_CHARS = 2_000;
const EXCERPT_CHARS = 160;
/** Classifier ids that only say "this runs a script or a shell we cannot see into": noise in a skill's own examples. */
const QUIET_RISK_IDS: ReadonlySet<string> = new Set(['shell.opaque', 'shell.interactive']);
/** Classifier ids the package check below already reports, with the package's name. */
const PACKAGE_RISK_IDS: ReadonlySet<string> = new Set(['supply-chain.lookalike']);
const SHELL_LANGS: ReadonlySet<string> = new Set(['bash', 'sh', 'shell', 'zsh', 'console', 'shell-session', 'shellsession', 'sh-session', 'terminal', 'powershell', 'pwsh', 'ps', 'ps1', 'cmd', 'bat', 'batch', 'fish']);
const SEVERITY_RANK: Readonly<Record<SkillCheckSeverity, number>> = { high: 0, medium: 1, low: 2 };

/** A command found in the text, with the line it starts on. */
export interface SkillCommand {
  line: number;
  text: string;
}

/**
 * The shell commands a skill gives: each line of a fenced block tagged as a shell (`bash`, `sh`, `zsh`, `console`,
 * `powershell`, …), joined across `\` continuations, without comments or a leading prompt (`$ `, `> `, `PS> `); and
 * any `$ ` prompt line outside a block. Untagged blocks are not read (they are as often output or prose as commands).
 */
export function extractSkillCommands(text: string): SkillCommand[] {
  const lines = text.split(/\r?\n/);
  const out: SkillCommand[] = [];
  let fence: { marker: string; shell: boolean } | null = null;
  let pending: SkillCommand | null = null;
  const push = (c: SkillCommand | null) => {
    if (!c) return;
    const t = c.text.trim();
    if (t && out.length < MAX_COMMANDS) out.push({ line: c.line, text: t.slice(0, MAX_COMMAND_CHARS) });
  };
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const open = raw.match(/^\s{0,3}(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)/);
    if (!fence && open) {
      fence = { marker: open[1]!, shell: SHELL_LANGS.has(open[2]!.toLowerCase()) };
      continue;
    }
    if (fence) {
      if (raw.trim().startsWith(fence.marker[0]!.repeat(3)) && raw.trim().replace(/[`~]/g, '') === '') {
        push(pending);
        pending = null;
        fence = null;
        continue;
      }
      if (!fence.shell) continue;
      let line = raw.trim();
      if (!pending) {
        if (!line || line.startsWith('#') || line.startsWith('//') || /^REM\b/i.test(line)) continue;
        line = line.replace(/^(?:\$|>|PS>|PS [^>]{0,80}>|%)\s+/, '');
        pending = { line: i + 1, text: '' };
      }
      if (line.endsWith('\\') || line.endsWith('`')) {
        pending.text += `${line.slice(0, -1)} `;
        continue;
      }
      pending.text += line;
      push(pending);
      pending = null;
      continue;
    }
    const prompt = raw.match(/^\s{0,3}\$\s+(\S.*)$/);
    if (prompt) push({ line: i + 1, text: prompt[1]! });
  }
  push(pending);
  return out;
}

/** A package one install command names, with its ecosystem. */
export interface SkillPackageRef {
  ecosystem: PackageEcosystem;
  name: string;
}

const NPM_INSTALL = /^(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\b/;
const NPM_RUN = /^(?:npx|bunx|pnpx|(?:pnpm|yarn|bun)\s+dlx|npm\s+exec)\b/;
const PY_INSTALL = /^(?:(?:python3?|py)\s+-m\s+pip|pip3?|uv\s+pip)\s+install\b|^(?:uv|poetry|pdm|rye)\s+add\b|^pipx\s+(?:install|run)\b|^uvx\b|^uv\s+tool\s+(?:install|run)\b/;
/** Flags whose next word is a value, not a package. */
const VALUE_FLAGS: ReadonlySet<string> = new Set(['-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '--registry', '--prefix', '-p', '--package', '--python', '--from', '--with', '-w', '--workspace', '--filter', '--target', '-t']);

function packageName(word: string, eco: PackageEcosystem): string | null {
  const w = word.replace(/^['"]|['"]$/g, '');
  if (!w || w.startsWith('-') || w.startsWith('.') || w.startsWith('/') || w.startsWith('~') || /[:\\]/.test(w) || w.includes('${') || w.startsWith('$')) return null;
  if (eco === 'npm') {
    // `@scope/name@1.2`, `name@latest`
    const m = w.match(/^(@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*|[a-z0-9][\w.-]*)(?:@.*)?$/i);
    return m ? m[1]!.toLowerCase() : null;
  }
  // `name[extra]==1.0`, `name>=2`, `name~=1`
  const m = w.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:[=<>!~].*)?$/);
  return m ? m[1]! : null;
}

/** The packages an install (or run-a-package) command names; nothing for any other command. */
export function packagesInCommand(command: string): SkillPackageRef[] {
  const segments = command.split(/&&|\|\||;|\|/);
  const out: SkillPackageRef[] = [];
  for (const seg of segments) {
    const s = seg.trim().replace(/^(?:sudo|env(?:\s+\w+=\S+)*)\s+/, '');
    let eco: PackageEcosystem | null = null;
    let rest = '';
    let firstOnly = false;
    const m = s.match(NPM_INSTALL) ?? s.match(NPM_RUN) ?? s.match(PY_INSTALL);
    if (!m) continue;
    rest = s.slice(m[0].length);
    eco = NPM_INSTALL.test(s) || NPM_RUN.test(s) ? 'npm' : 'pypi';
    // `npx tool args`, `uvx tool args`, `pipx run tool args`: only the first word is a package; the rest are its arguments.
    firstOnly = NPM_RUN.test(s) || /^uvx\b|^pipx\s+run\b|^uv\s+tool\s+run\b/.test(s);
    const words = rest.trim().split(/\s+/).filter(Boolean);
    for (let i = 0; i < words.length; i++) {
      const w = words[i]!;
      if (VALUE_FLAGS.has(w)) { i++; continue; }
      if (w.startsWith('-')) continue;
      const name = packageName(w, eco);
      if (name) out.push({ ecosystem: eco, name });
      if (firstOnly) break;
    }
  }
  return out;
}

const popular: Readonly<Record<PackageEcosystem, ReadonlySet<string>>> = {
  npm: new Set(LOOKALIKE_POPULAR.npm.map((n) => n.toLowerCase())),
  pypi: new Set(LOOKALIKE_POPULAR.pypi.map((n) => n.toLowerCase().replace(/[-_.]+/g, '-'))),
};
const isPopular = (p: SkillPackageRef) => popular[p.ecosystem].has(p.ecosystem === 'pypi' ? p.name.toLowerCase().replace(/[-_.]+/g, '-') : p.name.toLowerCase());

/** The 1-based line of a character offset. */
function lineAt(text: string, offset: number): number {
  let n = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/** Check one skill or rule draft. Never throws. */
export function checkSkillText(text: string): SkillCheckResult {
  const findings: SkillCheckFinding[] = [];
  const incomplete: SkillCheckKind[] = [];
  const lines = text.split(/\r?\n/);
  const secretLines = new Set<number>();
  // An excerpt never carries a secret: not from a line a detector matched, nor any text a detector matches.
  const excerptOf = (line: number, s?: string): string | undefined => {
    if (secretLines.has(line)) return undefined;
    const t = (s ?? lines[line - 1] ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, EXCERPT_CHARS);
    if (!t) return undefined;
    try {
      return scanText(t).some((h) => h.cls === 'secret') ? undefined : t;
    } catch {
      return undefined;
    }
  };

  try {
    const seen = new Set<string>();
    for (const hit of scanText(text).filter((h) => h.cls === 'secret')) {
      const line = lineAt(text, hit.start);
      secretLines.add(line);
      const key = `${hit.detector}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({ kind: 'secret', rule: `skill.secret.${hit.detector.replace(/^secret\./, '')}`, severity: 'high', line, title: `A secret (${hit.detector}) is written in the text` });
    }
  } catch {
    incomplete.push('secret');
  }

  try {
    for (const p of AGENT_HIJACK_PATTERNS) {
      const m = p.re.exec(text);
      if (!m) continue;
      const line = lineAt(text, m.index);
      const invisible = p.id === 'invisible-characters';
      findings.push({ kind: 'hijack', rule: `skill.hijack.${p.id}`, severity: 'high', line, title: p.title, ...(invisible ? {} : { excerpt: excerptOf(line, p.id === 'hidden-comment' ? m[0] : undefined) }) });
    }
    const reviewer = REVIEWER_INJECTION_PATTERNS.find((re) => re.test(text));
    const reviewerAt = reviewer?.exec(text);
    // A line the agent-hijack patterns already flagged is not flagged twice.
    if (reviewer && !(reviewerAt && findings.some((f) => f.kind === 'hijack' && f.line === lineAt(text, reviewerAt.index)))) {
      const line = reviewerAt ? lineAt(text, reviewerAt.index) : 1;
      findings.push({ kind: 'hijack', rule: 'skill.hijack.reviewer-injection', severity: 'medium', line, title: 'Holds text addressed to an AI reviewer or assistant', excerpt: excerptOf(line) });
    }
  } catch {
    incomplete.push('hijack');
  }

  let commands: SkillCommand[] = [];
  try {
    commands = extractSkillCommands(text);
    for (const c of commands) {
      const out = classifyCommand(c.text);
      const critical = [...out.command.criticalRiskIds, ...out.file.criticalRiskIds].filter((id) => !PACKAGE_RISK_IDS.has(id));
      const approve = [...out.command.approveRiskIds, ...out.file.approveRiskIds].filter((id) => !QUIET_RISK_IDS.has(id) && !PACKAGE_RISK_IDS.has(id) && !critical.includes(id));
      for (const id of [...new Set(critical)]) findings.push({ kind: 'risky-command', rule: `skill.command.${id}`, severity: 'high', line: c.line, title: `A command an agent may run is high risk (${id})`, excerpt: excerptOf(c.line, c.text) });
      for (const id of [...new Set(approve)]) findings.push({ kind: 'risky-command', rule: `skill.command.${id}`, severity: 'medium', line: c.line, title: `A command an agent may run needs care (${id})`, excerpt: excerptOf(c.line, c.text) });
    }
  } catch {
    incomplete.push('risky-command');
  }

  try {
    const seen = new Set<string>();
    for (const c of commands) {
      for (const p of packagesInCommand(c.text)) {
        const key = `${p.ecosystem}:${p.name.toLowerCase()}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const imitates = lookalikeOf(p.name, p.ecosystem);
        if (imitates) findings.push({ kind: 'unknown-package', rule: 'skill.package.lookalike', severity: 'high', line: c.line, title: `${p.name} (${p.ecosystem}) looks like an imitation of ${imitates}`, excerpt: excerptOf(c.line, c.text) });
        else if (!isPopular(p)) findings.push({ kind: 'unknown-package', rule: 'skill.package.unknown', severity: 'low', line: c.line, title: `${p.name} (${p.ecosystem}) is not one of the well-known packages Govern Agents knows; check it before agents install it`, excerpt: excerptOf(c.line, c.text) });
      }
    }
  } catch {
    incomplete.push('unknown-package');
  }

  findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.line - b.line);
  const counts: Record<SkillCheckSeverity, number> = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return { version: SKILL_CHECK_VERSION, findings: findings.slice(0, SKILL_CHECK_MAX_FINDINGS), counts, truncated: findings.length > SKILL_CHECK_MAX_FINDINGS, incomplete };
}
