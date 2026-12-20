/**
 * Does the work match the ticket? Compares what a ticket names with what an agent's calls touch.
 *
 * Facts only, no model: the files, folders, repositories and services in the ticket's text on one side, the files,
 * repositories and services of each call on the other. The answer for one thing is
 *
 *   `named`      the ticket names it, or a file beside it
 *   `not-named`  the ticket names things of this kind, and not this one
 *   `no-telling` the ticket names nothing of this kind, so there is nothing to compare
 *
 * It is a hint for a person. People leave things out of tickets all the time, so "not named" never means "wrong".
 * Pure; never throws.
 */
import { fileToolTargets, type FileToolInput } from './commands/patches';
import { normalise } from './commands/normalise';
import { parseCommand } from './commands/parse';
import { shellFileTargets, type FileTarget } from './commands/paths';

export const TASK_THING_KINDS = ['file', 'repository', 'service'] as const;
export type TaskThingKind = (typeof TASK_THING_KINDS)[number];
export interface TaskThing {
  kind: TaskThingKind;
  /** A path from the project's root, `host/owner/name`, or a host or tool server's name. */
  ref: string;
  /** The call changes it. Reading around is how an agent learns, so only changes are compared strictly. */
  changes: boolean;
}
export type TaskMatch = 'named' | 'not-named' | 'no-telling';

export interface TicketNames { files: string[]; repositories: string[]; services: string[] }
export interface Ticket { title?: string | null; text?: string | null; /** The ticket's own repository, `host/owner/name`. */ repository?: string | null }

export const TASK_REF_MAX = 300;
export const TASK_THINGS_PER_CALL = 32;
/** How much of a ticket is read, and how many names of one kind it gives. */
export const TICKET_TEXT_MAX = 20_000;
export const TICKET_NAMES_MAX = 100;

// ---------------------------------------------------------------------------
// What a ticket names
// ---------------------------------------------------------------------------

const FILE_EXTENSION = /\.(?:[cm]?[jt]sx?|py|rb|go|rs|java|kt|kts|swift|c|cc|cpp|h|hpp|cs|php|scala|ex|exs|erl|clj|lua|dart|vue|svelte|astro|html?|css|scss|sass|less|json[c5]?|ya?ml|toml|ini|cfg|conf|env|xml|sql|prisma|graphql|gql|proto|tf|tfvars|hcl|bicep|sh|bash|zsh|ps1|bat|md|mdx|rst|txt|csv|lock|gradle|plist|ipynb)$/i;
const KNOWN_FILE = /^(?:Dockerfile|Makefile|Jenkinsfile|Procfile|Gemfile|Rakefile|Vagrantfile|CODEOWNERS|\.env[\w.-]*|\.gitignore|\.dockerignore)$/;
const URL_RE = /\bhttps?:\/\/[^\s<>"'`)\]]+/gi;
const SHORTHAND_RE = /(?:^|[\s(,])([A-Za-z0-9][\w.-]{0,99}\/[A-Za-z0-9_][\w.-]{0,99})#\d+/g;
const HOST_RE = /(?:^|[\s(`"',])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,6}(?:com|net|org|io|dev|app|ai|co|cloud|in|eu|uk|us|gov|internal|local))(?=$|[\s)`"',:;/]|\.(?:\s|$))/gi;

const cut = (s: string) => s.slice(0, TASK_REF_MAX);
const unique = (list: string[]) => [...new Set(list)].slice(0, TICKET_NAMES_MAX);
const tidy = (path: string) => path.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').replace(/\/{2,}/g, '/');

function fileWord(word: string, quoted: boolean): string | null {
  const w = tidy(word.replace(/(?::\d+(?:[-:]\d+)?|#L\d+(?:-L\d+)?)$/, '').replace(/[.,;:!?]+$/, ''));
  if (!w || w.length > TASK_REF_MAX || /[\s<>|"*?=@$]/.test(w) || w.startsWith('../')) return null;
  const last = w.split('/').filter(Boolean).pop() ?? '';
  if (FILE_EXTENSION.test(last) || KNOWN_FILE.test(last)) return w.replace(/^\//, '');
  // "and/or" and "client/server" are not folders. A folder ends in a slash, has several parts, or stands in code marks.
  const parts = w.split('/').filter(Boolean).length;
  if (w.includes('/') && (w.endsWith('/') || parts >= 3 || (quoted && parts >= 2))) return `${w.replace(/^\/|\/+$/g, '')}/`;
  return null;
}

/** The files, repositories and services a ticket names. */
export function ticketNames(ticket: Ticket): TicketNames {
  const out: TicketNames = { files: [], repositories: [], services: [] };
  try {
    let text = `${ticket.title ?? ''}\n${ticket.text ?? ''}`.slice(0, TICKET_TEXT_MAX).replace(/<!--[\s\S]*?-->/g, ' ');
    for (const raw of text.match(URL_RE) ?? []) {
      let url: URL;
      try { url = new URL(raw.replace(/[.,;:!?]+$/, '')); } catch { continue; }
      const host = url.hostname.toLowerCase();
      const part = url.pathname.split('/').filter(Boolean);
      if (/^(?:www\.)?(?:github|gitlab)\.com$|^bitbucket\.org$/.test(host) && part.length >= 2) {
        out.repositories.push(`${host.replace(/^www\./, '')}/${part[0]}/${part[1]!.replace(/\.git$/, '')}`.toLowerCase());
        const at = part.findIndex((p) => p === 'blob' || p === 'tree');
        if (at >= 2 && part.length > at + 2) out.files.push(tidy(decodeURI(part.slice(at + 2).join('/'))) + (part[at] === 'tree' ? '/' : ''));
      } else out.services.push(host);
    }
    text = text.replace(URL_RE, ' ');
    for (const m of text.matchAll(SHORTHAND_RE)) out.repositories.push(`${(ticket.repository ?? 'github.com/').split('/')[0]}/${m[1]!}`.toLowerCase());
    text = text.replace(SHORTHAND_RE, ' ');
    for (const m of text.matchAll(/`([^`\n]{1,300})`/g)) for (const w of m[1]!.split(/[\s,()]+/)) { const f = fileWord(w, true); if (f) out.files.push(f); }
    for (const w of text.replace(/`/g, ' ').split(/[\s,()[\]{}"'<>]+/)) { const f = fileWord(w, false); if (f) out.files.push(f); }
    const files = new Set(out.files.map((f) => f.toLowerCase()));
    for (const m of text.matchAll(HOST_RE)) { const host = m[1]!.toLowerCase(); if (!files.has(host)) out.services.push(host); }
  } catch { /* what was read so far stands */ }
  return { files: unique(out.files.map(cut)), repositories: unique(out.repositories.map(cut)), services: unique(out.services.map(cut)) };
}

// ---------------------------------------------------------------------------
// What a call touches
// ---------------------------------------------------------------------------

export interface TaskCall {
  family: string;
  toolName: string;
  args: Record<string, unknown>;
  rawInput?: unknown;
  command?: string | readonly string[] | null;
  cwd?: string | null;
  workspaceRoot?: string | null;
  mcpServer?: string | null;
  /** The addresses the call reaches. */
  hosts?: readonly string[];
  /** The repositories the call names, `host/owner/name`. */
  repositories?: readonly string[];
  /** The method of the request a command makes, when it makes one. */
  httpMethod?: string | null;
  /** The call is more than a read. For a shell command the command itself decides what it does to repositories and services. */
  changes: boolean;
}

const SCRATCH = /^(?:\/private)?\/(?:tmp|var\/folders|var\/tmp|dev)(?:\/|$)/;

/** A target as a path from the project's root, or as written when it lies outside it; null for one that is no file of the work. */
function projectPath(target: Pick<FileTarget, 'path' | 'cwd' | 'unresolved' | 'glob'>, call: TaskCall): string | null {
  if (target.unresolved || target.cwd === null || !target.path) return null;
  const path = target.path.replace(/\\/g, '/');
  const root = call.workspaceRoot?.replace(/\\/g, '/').replace(/\/+$/, '') || null;
  const cwd = (target.cwd ?? call.cwd ?? root ?? '').replace(/\\/g, '/');
  const absolute = /^(?:\/|~|[A-Za-z]:\/)/.test(path) ? path : `${cwd.startsWith('/') || /^[A-Za-z]:/.test(cwd) ? cwd : `${root ?? ''}/${cwd}`}/${path}`;
  const parts: string[] = [];
  for (const p of absolute.split('/')) { if (p === '..') parts.pop(); else if (p && p !== '.') parts.push(p); }
  const full = `${absolute.startsWith('/') ? '/' : ''}${parts.join('/')}`;
  if (SCRATCH.test(full) && !(root && full.startsWith(`${root}/`))) return null;
  if (!root) return /^(?:\/|~|[A-Za-z]:\/)/.test(path) ? full : full.replace(/^\//, '');
  if (full === root) return './';
  return full.startsWith(`${root}/`) ? full.slice(root.length + 1) : full;
}

const GH_READS = new Set(['view', 'list', 'status', 'diff', 'checks', 'watch', 'download', 'browse', 'clone', 'verify', 'get']);

/** Whether a shell command changes something outside this computer: a push, a `gh` command that writes, or a request that is no read. */
function sendsChange(segments: ReturnType<typeof normalise>['segments'], httpMethod: string | null | undefined): boolean {
  if (httpMethod && !/^(?:GET|HEAD|OPTIONS)$/i.test(httpMethod)) return true;
  return segments.some((s) => {
    const words = [...s.args];
    if (s.program === 'git') return words.includes('push') && !words.includes('--dry-run');
    if (s.program !== 'gh') return false;
    const plain = words.filter((w) => !w.startsWith('-'));
    if (plain[0] === 'api') {
      const at = words.findIndex((w) => w === '-X' || w === '--method');
      const method = at >= 0 ? words[at + 1] : words.find((w) => /^(?:-X|--method=)./.test(w))?.replace(/^(?:-X|--method=)/, '');
      return method ? !/^(?:GET|HEAD)$/i.test(method) : words.some((w) => /^(?:-f|-F|--field|--raw-field|--input)(?:=|$)/.test(w));
    }
    return !(plain[0] === 'search' || plain[0] === 'status' || plain[0] === 'auth' || plain.length < 2 || GH_READS.has(plain[1]!));
  });
}

/** The files, repositories and services one call touches. */
export function touchedBy(call: TaskCall): TaskThing[] {
  const out = new Map<string, TaskThing>();
  const add = (kind: TaskThingKind, ref: string | null | undefined, changes: boolean) => {
    if (!ref) return;
    const key = `${kind}\u0000${cut(ref)}`;
    const had = out.get(key);
    if (had) had.changes ||= changes;
    else if (out.size < TASK_THINGS_PER_CALL) out.set(key, { kind, ref: cut(ref), changes });
  };
  let changes = call.changes;
  try {
    let targets: FileTarget[] = [];
    if (call.family === 'shell' && call.command) {
      const parsed = parseCommand(call.command as string | readonly string[]);
      const read = normalise(parsed);
      changes = changes && sendsChange(read.segments, call.httpMethod);
      targets = shellFileTargets(read, parsed).targets;
    } else if (call.family.startsWith('file.')) targets = fileToolTargets({ family: call.family as FileToolInput['family'], toolName: call.toolName, args: call.args, rawInput: call.rawInput }).targets;
    // Changes first, so a long list of reads never pushes one out.
    for (const t of [...targets].sort((a, b) => Number(a.access === 'read') - Number(b.access === 'read'))) add('file', projectPath(t, call), t.access !== 'read');
  } catch { /* a command that does not read names no files */ }
  for (const r of call.repositories ?? []) add('repository', r.toLowerCase(), changes);
  if (call.mcpServer) add('service', call.mcpServer.toLowerCase(), changes);
  for (const h of call.hosts ?? []) {
    const host = h.toLowerCase();
    if (host && !/^(?:localhost|127\.|\[?::1|0\.0\.0\.0)/.test(host)) add('service', host, changes);
  }
  return [...out.values()];
}

// ---------------------------------------------------------------------------
// Comparing them
// ---------------------------------------------------------------------------

/** Files that change along with almost any work. */
const COMPANION = /^(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|Cargo\.lock|go\.sum|poetry\.lock|uv\.lock|Pipfile\.lock|Gemfile\.lock|composer\.lock|CHANGELOG(?:\.\w+)?)$/i;
const baseOf = (path: string) => path.replace(/\/+$/, '').split('/').pop() ?? '';
/** `login.test.ts`, `test_login.py` and `login_test.go` are about `login`. */
const stemOf = (path: string) => baseOf(path).replace(/^\.?/, '').split('.')[0]!.replace(/^test_|_test$|[-_]spec$/i, '').toLowerCase();

function besideNamed(path: string, named: string): boolean {
  const p = path.toLowerCase();
  const n = named.toLowerCase().replace(/^\/+/, '');
  const folder = n.endsWith('/') ? n : n.slice(0, n.lastIndexOf('/') + 1);
  if (p === n || p.endsWith(`/${n}`) || `${p}/` === n) return true;
  if (folder && (p.startsWith(folder) || p.includes(`/${folder}`))) return true;
  const stem = stemOf(named);
  return !n.endsWith('/') && stem.length >= 4 && stem !== 'index' && stem === stemOf(path);
}

const words = (text: string) => new Set(text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
const COMMON_LABEL = new Set(['www', 'api', 'app', 'mcp', 'com', 'net', 'org', 'dev', 'cloud', 'server', 'prod', 'staging', 'test']);

function serviceNamed(ref: string, named: readonly string[], text: ReadonlySet<string>): boolean {
  if (named.some((n) => ref === n || ref.endsWith(`.${n}`) || n.endsWith(`.${ref}`))) return true;
  // "the Stripe webhook" names api.stripe.com, and "Linear" names the tool server linear-mcp.
  const labels = ref.includes('.') ? [ref.split('.').slice(-2)[0]!] : ref.split(/[^a-z0-9]+/);
  return labels.some((l) => l.length >= 3 && !COMMON_LABEL.has(l) && text.has(l));
}

/** A reader for one ticket: whether it names a thing. */
export function matchTicket(ticket: Ticket): { names: TicketNames; matches(thing: Pick<TaskThing, 'kind' | 'ref'>): TaskMatch } {
  const names = ticketNames(ticket);
  const text = words(`${ticket.title ?? ''} ${(ticket.text ?? '').slice(0, TICKET_TEXT_MAX)}`);
  const own = ticket.repository?.toLowerCase() ?? null;
  const empty = !(ticket.text ?? '').trim();
  return {
    names,
    matches({ kind, ref }) {
      if (kind === 'file') {
        if (COMPANION.test(baseOf(ref)) || names.files.some((n) => besideNamed(ref, n))) return 'named';
        return names.files.length ? 'not-named' : 'no-telling';
      }
      if (kind === 'repository') return ref === own || names.repositories.includes(ref) ? 'named' : own || names.repositories.length ? 'not-named' : 'no-telling';
      // The place the ticket itself lives is part of the work.
      if (own && (ref === own.split('/')[0] || ref.endsWith(`.${own.split('/')[0]}`))) return 'named';
      return serviceNamed(ref, names.services, text) ? 'named' : empty ? 'no-telling' : 'not-named';
    },
  };
}

/** Something the work changed that the ticket does not name: worth telling a person. */
export function outsideTicket(reader: ReturnType<typeof matchTicket>, thing: TaskThing): boolean {
  return thing.changes && reader.matches(thing) === 'not-named';
}
