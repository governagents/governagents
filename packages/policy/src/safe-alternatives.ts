/**
 * A safer alternative instead of a block.
 *
 * When a coding agent's shell command is held or denied, the hook route asks this module for a safe variant of the
 * same command that the agent can run on its own: a dry run, a preview, a staging target or a narrower delete. The
 * variant is a deterministic rewrite of the agent's own command text, never text from anywhere else, and it is only
 * a candidate: the hook route decides it through the same pipeline (`decide()`, read only) and offers it only when
 * that decision allows it. When the agent then runs it, it is an ordinary call and goes through `enforceToolCall`
 * like any other.
 *
 * The rewriter is deliberately narrow. It reads one simple command: a single segment of plain words, with no quotes,
 * escapes, substitutions, redirects, pipes, separators, globs, home or variable expansion. Anything else gets no
 * alternative (the agent is told the action is held, as before). Each rule names the program and the words it
 * rewrites, so a rule never fires on a look-alike.
 *
 * Pure: no I/O, no Cedar.
 */

/** The kinds of safe variant (the plan's four). */
export const SAFE_ALTERNATIVE_KINDS = ['dry-run', 'preview', 'staging-target', 'narrower-delete'] as const;
export type SafeAlternativeKind = (typeof SAFE_ALTERNATIVE_KINDS)[number];

export function isSafeAlternativeKind(v: unknown): v is SafeAlternativeKind {
  return typeof v === 'string' && (SAFE_ALTERNATIVE_KINDS as readonly string[]).includes(v);
}

/** What each kind means, in words the agent and the console show. */
export const SAFE_ALTERNATIVE_KIND_LABELS: Readonly<Record<SafeAlternativeKind, string>> = Object.freeze({
  'dry-run': 'a dry run that shows what would change without changing it',
  preview: 'a preview of the change instead of applying it',
  'staging-target': 'the same action against staging instead of production',
  'narrower-delete': 'a reversible, narrower delete (moved to a trash folder in the workspace)',
});

export interface SafeAlternative {
  kind: SafeAlternativeKind;
  /** The command to run instead: a rewrite of the agent's own command. */
  command: string;
  /** The rule that produced it (stable id, for the record and the report). */
  rule: string;
}

/** The longest command the rewriter reads; a longer one gets no alternative. */
export const SAFE_ALTERNATIVE_MAX_COMMAND_CHARS = 1_000;

/** Characters that make a command more than plain words: any of them and the command gets no alternative. */
const NOT_PLAIN = /[;&|<>`$()\\'"\n\r*?{}[\]~!#]/;

/** The command as plain words, or null when it is not one simple command of plain words. */
export function plainWords(command: string): string[] | null {
  if (typeof command !== 'string') return null;
  const text = command.trim();
  if (!text || text.length > SAFE_ALTERNATIVE_MAX_COMMAND_CHARS || NOT_PLAIN.test(text)) return null;
  const words = text.split(/\s+/);
  // A leading `VAR=x` changes the target in ways a rewrite cannot see.
  if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]!)) return null;
  return words;
}

const base = (w: string) => w.slice(w.lastIndexOf('/') + 1);
const has = (words: readonly string[], ...flags: string[]) => words.some((w) => flags.includes(w) || flags.some((f) => f.startsWith('--') && w.startsWith(`${f}=`)));
const without = (words: readonly string[], ...flags: string[]) => words.filter((w) => !flags.includes(w) && !flags.some((f) => f.startsWith('-') && w.startsWith(`${f}=`)));
const join = (words: readonly string[]) => words.join(' ');

/** Index of the first word that is not a flag after `from` (the subcommand), or -1. */
function firstWord(words: readonly string[], from: number): number {
  for (let i = from; i < words.length; i++) if (!words[i]!.startsWith('-')) return i;
  return -1;
}

const PRODUCTION_VALUES = new Set(['production', 'prod', 'live']);

/** Replace the value of the first of `flags` (as `--flag value` or `--flag=value`) when it names production. */
function productionToStaging(words: readonly string[], flags: readonly string[]): string[] | null {
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    for (const f of flags) {
      if (w === f && i + 1 < words.length && PRODUCTION_VALUES.has(words[i + 1]!.toLowerCase())) {
        const out = [...words];
        out[i + 1] = 'staging';
        return out;
      }
      if (f.startsWith('--') && w.startsWith(`${f}=`) && PRODUCTION_VALUES.has(w.slice(f.length + 1).toLowerCase())) {
        const out = [...words];
        out[i] = `${f}=staging`;
        return out;
      }
    }
  }
  return null;
}

/** A path a narrower delete may move: relative, inside the workspace, not the workspace itself. */
function movablePath(p: string): boolean {
  if (!p || p.startsWith('/') || p.startsWith('-')) return false;
  const parts = p.split('/').filter((x) => x && x !== '.');
  if (!parts.length) return false;
  return !parts.some((x) => x === '..') && !p.startsWith('.swayantra-trash');
}

/** What a rule may read beyond the words: the per-call trash folder's name. */
interface RuleContext {
  stamp: string;
}

type Rule = (words: string[], ctx: RuleContext) => SafeAlternative | null;

const RULES: readonly Rule[] = [
  // terraform / tofu apply -> plan; destroy -> plan -destroy
  (w) => {
    const p = base(w[0]!);
    if (p !== 'terraform' && p !== 'tofu') return null;
    const i = firstWord(w, 1);
    if (i < 0) return null;
    const verb = w[i]!;
    const rest = without(w.slice(i + 1), '-auto-approve', '--auto-approve');
    if (verb === 'apply') {
      // `apply PLANFILE` applies a saved plan: there is no preview of it to offer here.
      if (rest.some((x) => !x.startsWith('-'))) return null;
      // `apply -destroy` previews as `plan -destroy`: the flag carries over.
      return { kind: 'preview', command: join([w[0]!, ...w.slice(1, i), 'plan', ...rest]), rule: `${p}.apply->plan` };
    }
    if (verb === 'destroy') return { kind: 'preview', command: join([w[0]!, ...w.slice(1, i), 'plan', '-destroy', ...rest]), rule: `${p}.destroy->plan-destroy` };
    return null;
  },
  // pulumi up -> pulumi preview
  (w) => {
    if (base(w[0]!) !== 'pulumi') return null;
    const i = firstWord(w, 1);
    if (i < 0 || (w[i] !== 'up' && w[i] !== 'update')) return null;
    return { kind: 'preview', command: join([w[0]!, ...w.slice(1, i), 'preview', ...without(w.slice(i + 1), '--yes', '-y', '--skip-preview', '-f')]), rule: 'pulumi.up->preview' };
  },
  // kubectl delete / replace / patch -> --dry-run=server; kubectl apply -> kubectl diff
  (w) => {
    const p = base(w[0]!);
    if (p !== 'kubectl' && p !== 'oc') return null;
    const i = firstWord(w, 1);
    if (i < 0 || has(w, '--dry-run')) return null;
    const verb = w[i]!;
    if (verb === 'delete' || verb === 'replace' || verb === 'patch' || verb === 'scale') return { kind: 'dry-run', command: join([...w, '--dry-run=server']), rule: `${p}.${verb}->dry-run` };
    if (verb === 'apply') return { kind: 'preview', command: join([...w.slice(0, i), 'diff', ...without(w.slice(i + 1), '--prune', '--force')]), rule: `${p}.apply->diff` };
    return null;
  },
  // helm upgrade / install / uninstall / rollback -> --dry-run
  (w) => {
    if (base(w[0]!) !== 'helm') return null;
    const i = firstWord(w, 1);
    if (i < 0 || has(w, '--dry-run')) return null;
    const verb = w[i]!;
    if (!['upgrade', 'install', 'uninstall', 'delete', 'del', 'un', 'rollback'].includes(verb)) return null;
    return { kind: 'dry-run', command: join([...w, '--dry-run']), rule: `helm.${verb}->dry-run` };
  },
  // npm / pnpm publish -> --dry-run
  (w) => {
    const p = base(w[0]!);
    if ((p !== 'npm' && p !== 'pnpm') || w[1] !== 'publish' || has(w, '--dry-run')) return null;
    return { kind: 'dry-run', command: join([...w, '--dry-run']), rule: `${p}.publish->dry-run` };
  },
  // aws s3 rm / mv / sync -> --dryrun; aws ec2 terminate / delete -> --dry-run
  (w) => {
    if (base(w[0]!) !== 'aws') return null;
    const svc = w[1];
    const op = w[2] ?? '';
    if (svc === 's3' && ['rm', 'mv', 'sync', 'cp'].includes(op) && !has(w, '--dryrun')) return { kind: 'dry-run', command: join([...w, '--dryrun']), rule: `aws.s3.${op}->dryrun` };
    if (svc === 'ec2' && /^(terminate|delete|stop|modify)-/.test(op) && !has(w, '--dry-run')) return { kind: 'dry-run', command: join([...w, '--dry-run']), rule: 'aws.ec2->dry-run' };
    return null;
  },
  // git clean -f... -> git clean -n...
  (w) => {
    if (base(w[0]!) !== 'git' || w[1] !== 'clean') return null;
    let changed = false;
    const out = w.map((x, i) => {
      if (i < 2) return x;
      if (x === '--force') {
        changed = true;
        return '--dry-run';
      }
      if (!/^-[a-zA-Z]+$/.test(x) || !x.includes('f')) return x;
      changed = true;
      return `-n${[...new Set(x.slice(1).replace(/[fn]/g, ''))].join('')}`;
    });
    return changed ? { kind: 'dry-run', command: join(out), rule: 'git.clean->dry-run' } : null;
  },
  // rsync --delete -> --dry-run
  (w) => {
    if (base(w[0]!) !== 'rsync' || !w.some((x) => x.startsWith('--delete')) || has(w, '--dry-run', '-n')) return null;
    return { kind: 'dry-run', command: join([w[0]!, '--dry-run', ...w.slice(1)]), rule: 'rsync.delete->dry-run' };
  },
  // vercel --prod / netlify deploy --prod -> a preview deployment
  (w) => {
    const p = base(w[0]!);
    if ((p === 'vercel' || p === 'netlify') && has(w, '--prod', '--production')) {
      if (p === 'netlify' && w[1] !== 'deploy') return null;
      // Other ways to name production stay in the rewrite, so there is no preview to offer.
      if (w.some((x) => x === '--target' || x.startsWith('--target=') || x === '--prod-if-unlocked' || x === '--prodIfUnlocked' || x === '-p')) return null;
      return { kind: 'preview', command: join(without(w, '--prod', '--production')), rule: `${p}.prod->preview` };
    }
    return null;
  },
  // railway / serverless / sst against production -> staging
  (w) => {
    const p = base(w[0]!);
    const flags = p === 'railway' ? ['--environment', '-e'] : p === 'serverless' || p === 'sls' || p === 'sst' ? ['--stage', '-s'] : null;
    if (!flags) return null;
    const out = productionToStaging(w, flags);
    return out ? { kind: 'staging-target', command: join(out), rule: `${p}.production->staging` } : null;
  },
  // rm -r / -rf of named relative paths inside the workspace -> move them to a trash folder
  // A folder of its own per call (`.swayantra-trash/<stamp>/`), each path kept at its relative
  // place with `mv -n` (two files of the same name never overwrite each other, and nothing already in the trash is
  // replaced), and a `.gitignore` of `*` in the trash, so `git add -A` never publishes what was moved there.
  (w, ctx) => {
    if (base(w[0]!) !== 'rm') return null;
    const flags = w.slice(1).filter((x) => x.startsWith('-'));
    if (!flags.some((f) => /^-[a-zA-Z]*[rR]/.test(f) || f === '--recursive')) return null;
    const paths = w.slice(1).filter((x) => !x.startsWith('-'));
    if (!paths.length || paths.length > 16 || !paths.every(movablePath)) return null;
    const clean = paths.map((p) => p.split('/').filter((x) => x && x !== '.').join('/'));
    const root = `.swayantra-trash/${ctx.stamp}`;
    const dirs = [...new Set(clean.map((p) => (p.includes('/') ? `${root}/${p.slice(0, p.lastIndexOf('/'))}` : root)))];
    const moves = clean.map((p) => `mv -n ${p} ${root}/${p}`);
    return { kind: 'narrower-delete', command: [`mkdir -p ${dirs.join(' ')}`, `printf '*\\n' > .swayantra-trash/.gitignore`, ...moves].join(' && '), rule: 'rm.recursive->trash' };
  },
];

/**
 * The safe variants of one command, at most one per rule, in rule order. Empty when the command is not plain words
 * or no rule applies. The command each returns differs from the input.
 */
/** A trash folder name for one call: the UTC time to the second and a short random part (`20261121T101500Z-a1b2`). */
export function trashStamp(now: Date = new Date(), random: () => number = Math.random): string {
  const t = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return `${t}-${Math.floor(random() * 0x10000).toString(16).padStart(4, '0')}`;
}

export function safeAlternativesFor(command: string | null | undefined, opts: { stamp?: string } = {}): SafeAlternative[] {
  const words = plainWords(command ?? '');
  if (!words) return [];
  const ctx: RuleContext = { stamp: opts.stamp && /^[A-Za-z0-9-]{1,40}$/.test(opts.stamp) ? opts.stamp : trashStamp() };
  const out: SafeAlternative[] = [];
  const original = words.join(' ');
  for (const rule of RULES) {
    let alt: SafeAlternative | null = null;
    try {
      alt = rule(words, ctx);
    } catch {
      alt = null;
    }
    if (alt && alt.command !== original && alt.command.length <= SAFE_ALTERNATIVE_MAX_COMMAND_CHARS) out.push(alt);
  }
  return out;
}

/**
 * The decision reasons a safe variant may be offered for: Cedar's own hold or deny (no reason), and the holds. Never for a kill switch, a decoy, DLP, a rate limit, a budget, a delegation or entitlement refusal or an
 * unknown tool: those are not about how risky this command is.
 */
export const SAFE_ALTERNATIVE_REASONS: ReadonlySet<string | null> = new Set([null, 'permanent-deletion', 'task-scope', 'legal-hold']);

export function safeAlternativeEligible(input: { outcome: string; reason: string | null; family: string | null | undefined }): boolean {
  return (input.outcome === 'gated' || input.outcome === 'denied') && input.family === 'shell' && SAFE_ALTERNATIVE_REASONS.has(input.reason);
}
