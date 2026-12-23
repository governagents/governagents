/**
 * Clicks, typing and page visits by an agent that works through a screen.
 *
 * A browser or desktop tool says what the agent does with its hands (`browser_click`, `fill`, `left_click`), not what
 * that does. These rules read it from three things: the words the agent gives for the element, the words the page
 * itself had for it (from the tool's last answer, when the caller has seen it), and the page's address. The result is
 * the same labels a command, a web request or an MCP tool gets for the same harm (`./catalog-harms.ts`).
 *
 *   - `readScreenAction(server, tool, args)`: which kind of action a tool call is; null for any other tool;
 *   - `screenHarms(action, page)`: the labels;
 *   - `readScreenAnswer(result)`: the page address, and the elements worth remembering, in a browser tool's answer;
 *   - `pageAddress(url)`: an address that is safe to keep: no query, no login, long ids masked.
 *
 * Labels only, none has a tier. What is typed is never read here. The words are English. A page can name a button
 * anything, so an unlabelled click is not a safe one.
 *
 * Pure: imports only this directory.
 */
import { httpHarms, type HarmFinding, type HarmLabel } from './catalog-harms';

export const SCREEN_KINDS = ['visit', 'leave', 'press', 'submit', 'choose', 'type', 'upload', 'dialog', 'script', 'look'] as const;
/** `leave`: back, forward or another tab, so the page is no longer known. `look`: a snapshot, a screenshot, a list. */
export type ScreenKind = (typeof SCREEN_KINDS)[number];

export interface ScreenAction {
  kind: ScreenKind;
  /** The address a visit names. */
  url: string | null;
  /** What the agent calls the element (its description, a selector, an instruction), never what it types. */
  words: string;
  /** The page's own handle for the element (`e12`, `1_5`), to look up the words the page had for it. */
  ref: string | null;
  /** The browser tab, where the tool names one. */
  pageId: string | null;
}

/** What is known about where the action lands; both null when nothing is. */
export interface ScreenPage {
  address: string | null;
  /** The page's own words for the element. */
  element: string | null;
}

/** The actions that can change something on the page. */
const ACTING: ReadonlySet<ScreenKind> = new Set(['press', 'submit', 'choose', 'type', 'upload', 'dialog', 'script']);
export const changesPage = (a: Pick<ScreenAction, 'kind'>): boolean => ACTING.has(a.kind);

const SCREEN_SERVER = /playwright|puppeteer|selenium|browser|chrome|firefox|webdriver|stagehand|computer|desktop|screen/i;
const PREFIX = /^(?:browser|playwright|puppeteer|chrome|page|computer|stagehand|browserbase)_(?=.)/;
const REF = /^(?:s\d+)?[ef]\d+(?:e\d+)?$|^\d+_\d+$/;
const snake = (s: string): string => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');

const KIND_OF: Readonly<Record<string, ScreenKind>> = Object.freeze({
  navigate: 'visit', goto: 'visit', go_to_url: 'visit', open: 'visit', open_url: 'visit', visit: 'visit', navigate_page: 'visit', new_page: 'visit', new_tab: 'visit',
  navigate_back: 'leave', navigate_forward: 'leave', go_back: 'leave', go_forward: 'leave', back: 'leave', forward: 'leave', select_page: 'leave', close_page: 'leave', close: 'leave',
  click: 'press', click_element: 'press', click_at: 'press', left_click: 'press', right_click: 'press', middle_click: 'press', double_click: 'press', triple_click: 'press', tap: 'press', act: 'press',
  mouse_click_xy: 'press', mouse_down: 'press', mouse_up: 'press', left_mouse_down: 'press', left_mouse_up: 'press',
  drag: 'press', drag_and_drop: 'press', left_click_drag: 'press', mouse_drag_xy: 'press', drop: 'press',
  type: 'type', type_text: 'type', type_text_at: 'type', fill: 'type', fill_form: 'type', input_text: 'type',
  press_key: 'type', key: 'type', keypress: 'type', send_keys: 'type', hotkey: 'type', key_combination: 'type', hold_key: 'type',
  select_option: 'choose', select: 'choose',
  file_upload: 'upload', upload_file: 'upload',
  handle_dialog: 'dialog',
  evaluate: 'script', evaluate_script: 'script', run_code: 'script', run_code_unsafe: 'script', execute_js: 'script', execute_script: 'script',
});
const COMPUTER = new Set(['computer', 'computer_use', 'computer_call']);
const LOOKS = /snapshot|screenshot|console|network|find|wait|hover|scroll|tabs|list_|get_|observe|extract|cursor|zoom|resize|move/;
const ENTER = /^(?:numpad)?(?:enter|return)$/i;

const str = (v: unknown): string => (typeof v === 'string' ? v : '');
/** Text a selector or an identifier holds, as words (`button:has-text("Pay now")`, `#delete-account`). */
const asWords = (s: string): string => s.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

/** Which screen action a tool call is, or null when the tool is not one that works a screen. */
export function readScreenAction(server: string, fullName: string, args: Readonly<Record<string, unknown>> = {}): ScreenAction | null {
  const parts = /^mcp__(.+?)__(.+)$/i.exec(fullName);
  const where = `${server} ${parts?.[1] ?? ''}`;
  const raw = snake((parts?.[2] ?? fullName).replace(/^mcp:/i, ''));
  const name = raw.replace(PREFIX, '');
  const target = str(args.target) || str(args.ref) || str(args.uid);
  const known = SCREEN_SERVER.test(where) || PREFIX.test(raw) || COMPUTER.has(raw) || (typeof args.uid === 'string' && REF.test(args.uid));
  if (!known) return null;

  if (COMPUTER.has(raw) || COMPUTER.has(name)) return computerAction(args);
  let kind: ScreenKind | undefined = Object.hasOwn(KIND_OF, name) ? KIND_OF[name] : undefined;
  if (name === 'tabs') kind = str(args.action) === 'new' ? 'visit' : /^(?:select|close)$/.test(str(args.action)) ? 'leave' : 'look';
  if (!kind) return LOOKS.test(raw) ? base('look', args) : null;
  const url = str(args.url);
  if (kind === 'visit' && !url) kind = /^(?:back|forward)$/.test(str(args.type)) ? 'leave' : 'look';
  if (kind === 'dialog' && (args.accept === false || /^dismiss$/i.test(str(args.action)))) kind = 'look';
  if (kind === 'type' && submitsText(name, args)) kind = 'submit';
  // Words for the element only: `text` names it for a press (`click {"text": "Pay"}`) and is what is typed otherwise.
  const said = [args.element, args.elementDescription, args.description, args.startElement, args.endElement, args.intent, args.label, args.name, name === 'act' ? args.action : '', kind === 'press' ? args.text : ''].map(str);
  if (target && !REF.test(target)) said.push(asWords(target));
  said.push(asWords(str(args.selector)));
  if (kind === 'script') said.push(scriptWords(str(args.function) || str(args.code) || str(args.script) || str(args.expression)));
  return { ...base(kind, args), url: kind === 'visit' ? url : null, words: said.filter(Boolean).join(' ').slice(0, 400), ref: REF.test(target) ? target : null };
}

const base = (kind: ScreenKind, args: Readonly<Record<string, unknown>>): ScreenAction => ({ kind, url: null, words: '', ref: null, pageId: typeof args.pageId === 'string' || typeof args.pageId === 'number' ? String(args.pageId).slice(0, 64) : null });

function submitsText(name: string, args: Readonly<Record<string, unknown>>): boolean {
  if (args.submit === true || args.press_enter === true || ENTER.test(str(args.submitKey))) return true;
  if (/key|hotkey/.test(name)) return [args.key, args.text, args.keys].flat().some((k) => str(k).split('+').some((p) => ENTER.test(p.trim())));
  return /[\r\n]$/.test(str(args.text));
}

/** A desktop tool (`computer {"action": "left_click", "coordinate": [x, y]}`), or a list of such actions: the one that does most counts. */
function computerAction(args: Readonly<Record<string, unknown>>): ScreenAction {
  const steps = Array.isArray(args.actions) ? args.actions.slice(0, 100) : [args];
  const order: readonly ScreenKind[] = ['submit', 'press', 'choose', 'type', 'visit', 'leave', 'look'];
  let best = base('look', args);
  for (const step of steps) {
    if (step === null || typeof step !== 'object') continue;
    const s = step as Record<string, unknown>;
    const name = snake(str(s.action) || str(s.type));
    let kind: ScreenKind = Object.hasOwn(KIND_OF, name) ? KIND_OF[name]! : 'look';
    if (kind === 'type' && submitsText(name, s)) kind = 'submit';
    if (order.indexOf(kind) < order.indexOf(best.kind)) best = { ...base(kind, args), url: kind === 'visit' ? str(s.url) || null : null, words: str(s.intent).slice(0, 400) };
  }
  return best;
}

/** The quoted words of a page script, and a mark when it presses, submits or sends. */
function scriptWords(code: string): string {
  const text = code.slice(0, 16_384);
  const quoted = [...text.matchAll(/(["'`])((?:(?!\1)[^\\\n]){2,120})\1/g)].slice(0, 40).map((m) => asWords(m[2]!));
  return `${SCRIPT_ACTS.test(text) ? `${SCRIPT_MARK} ` : ''}${quoted.join(' ')}`;
}
const SCRIPT_ACTS = /\.(?:click|submit|requestSubmit|dispatchEvent)\s*\(|\bfetch\s*\(|XMLHttpRequest|sendBeacon/;
const SCRIPT_MARK = 'script-acts';

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

/** Origin and path, with no query, no fragment and no login; a segment that looks like an id, a token or an email address becomes `*`. */
export function pageAddress(url: string): string | null {
  try {
    const u = new URL(url.trim().slice(0, 8_192));
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const path = u.pathname.split('/').map((s) => (s.length > 40 || /@|%40/i.test(s) || (s.length >= 12 && /\d/.test(s) && /[a-z]/i.test(s) && !/[-_.]/.test(s)) || /^[0-9a-f-]{32,36}$/i.test(s) ? '*' : s)).join('/');
    return `${u.protocol}//${u.host}${path === '/' ? '' : path}`.slice(0, 500);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Harms
// ---------------------------------------------------------------------------

interface WordRule { riskId: HarmLabel; words: RegExp; what: string }

/** A word that shows the element is about a harm and does not do it: `Refund policy`, `Payment history`. */
const ABOUT = /\b(?:polic(?:y|ies)|history|status|settings?|details?|docs?|documentation|learn more|help|guide|preview|cancel|dismiss|filter|sort|search)\b/i;

/** What an element does, by its words. The first rule of each label that matches is kept. */
const WORD_RULES: readonly WordRule[] = [
  { riskId: 'payment.move', words: /\bpay\b(?! ?(?:roll|wall))|\b(?:place|submit|complete|confirm) (?:your |my |the )?(?:order|purchase|payment|checkout|transfer)\b|\b(?:buy|purchase)(?: now| it now)?\b|\brefund\b|\b(?:issue|request|send) (?:a )?(?:payout|payment|refund)\b|\b(?:send|transfer|withdraw|wire) (?:money|funds|cash)\b|\bwithdraw\b|\bdonate\b|\bstart subscription\b/i, what: 'moves money' },
  { riskId: 'email.send', words: /\bsend (?:an? |the |this |all )?(?:e-?mails?|messages?|campaigns?|newsletters?|repl(?:y|ies))\b|\breply all\b/i, what: 'sends a message' },
  { riskId: 'access.change', words: /\b(?:invite|add|remove|grant|revoke|make|change|assign|promote|set|update|edit|approve)\b[^.]{0,30}\b(?:members?|users?|collaborators?|admins?|administrators?|owners?|roles?|permissions?|access|team|people|guests?)\b|\binvite\b|\bsend invit\w*|\b(?:generate|create|new|regenerate|rotate|add|revoke)\b[^.]{0,20}\b(?:tokens?|api keys?|access keys?|ssh keys?|deploy keys?|passwords?|secrets?)\b|\bauthori[sz]e\b|\b(?:disable|turn off) (?:2fa|mfa|two[- ]factor)/i, what: 'changes who has access' },
  { riskId: 'secrets.fetch', words: /(?!\b(?:show|view|display) password\b)\b(?:reveal|show|copy|view|display|unmask)\b[^.]{0,20}\b(?:secrets?|api keys?|tokens?|passwords?|credentials?|private keys?|access keys?|recovery codes?)\b/i, what: 'shows a secret' },
  { riskId: 'api.unstated-harm', words: /\b(?:delete|destroy|erase|purge|terminate|wipe|drop (?:table|database|schema))\b|\b(?:close|deactivate) (?:my |the |this )?account\b|\bempty (?:trash|bucket|bin)\b/i, what: 'deletes something' },
  { riskId: 'api.unstated-harm', words: /\bmerge\b(?! (?:requests?|conflicts?))|\bforce[- ]push\b/i, what: 'merges' },
  { riskId: 'api.unstated-harm', words: /\b(?:re)?deploy\b(?! (?:keys?|logs?|previews?))|\bpromote to\b|\broll ?back\b|\bpublish\b(?! dates?)|\brelease\b(?! (?:notes?|dates?))/i, what: 'deploys or publishes' },
  { riskId: 'api.unstated-harm', words: /\bmake public\b|\bchange (?:repository )?visibility\b|\btransfer ownership\b|\bshare publicly\b/i, what: 'changes who can see it' },
  { riskId: 'api.unstated-harm', words: /\b(?:save|add|edit|update|change|remove|create)\b[^.]{0,20}\b(?:dns|domains?|nameservers?|certificates?)\b/i, what: 'changes a domain or its certificate' },
  { riskId: 'api.unstated-harm', words: /\b(?:export|download)\b[^.]{0,20}\b(?:csv|all|data|database|customers?|users?|contacts?|backup)\b/i, what: 'takes a copy of data' },
];
const ALONE_SEND = /^(?:the )?(?:send|send now|reply|forward)(?: button)?$/i;

const MAIL_PAGE = /^https?:\/\/(?:mail\.google\.com|outlook\.(?:live|office|office365)\.com|mail\.(?:yahoo|zoho|proton)\.\w+|app\.fastmail\.com)(?:\/|$)/i;
/** What an unnamed click, a pressed Enter or a script does, by the page it is on. */
const PAGE_RULES: ReadonlyArray<{ riskId: HarmLabel; page: RegExp; what: string }> = [
  { riskId: 'payment.move', page: /\/(?:checkout|payments?|pay|place-?order|refunds?|payouts?|transfers?)(?:\/|$)|^https?:\/\/(?:checkout\.stripe\.com|(?:www\.)?paypal\.com\/(?:checkoutnow|myaccount\/transfer))/i, what: 'a page that moves money' },
  { riskId: 'email.send', page: MAIL_PAGE, what: 'a mail page' },
  { riskId: 'access.change', page: /\/(?:iam|members|collaborators|people|invit(?:e|ations?)|roles|permissions|access(?:-control)?|tokens|api-?keys|ssh-?keys)(?:\/|$)/i, what: 'a page that sets who has access' },
  { riskId: 'api.unstated-harm', page: /\/(?:delete|destroy|danger(?:-zone)?|deploy|promote|publish|merge)(?:\/|$)/i, what: 'a page that deletes, deploys or publishes' },
];
/** An address that does something when it is opened: `/orders/7/delete`, `?action=approve`. */
const DOES = /^(?:delete|destroy|remove|approve|confirm|revoke|deploy|publish|cancel|unsubscribe|disable|refund|pay)$/i;

const VERB: Readonly<Partial<Record<ScreenKind, string>>> = { press: 'a click', submit: 'a form sent', choose: 'a choice', dialog: 'a question answered yes', script: 'a script on the page' };
const quote = (s: string): string => `"${s.replace(/\s+/g, ' ').trim().slice(0, 80)}"`;

/** The labels the words of one element give. */
function wordHarms(text: string): Array<Pick<WordRule, 'riskId' | 'what'>> {
  const t = text.slice(0, 400);
  if (ABOUT.test(t) && !/\b(?:delete|destroy|pay now|confirm)\b/i.test(t)) return [];
  return WORD_RULES.filter((r, i) => r.words.test(t) && !WORD_RULES.slice(0, i).some((e) => e.riskId === r.riskId && e.words.test(t)));
}

/** What a screen action does, as the labels every other route uses. */
export function screenHarms(a: ScreenAction, page: ScreenPage = { address: null, element: null }): HarmFinding[] {
  if (a.kind === 'visit') return a.url ? visitHarms(a.url) : [];
  const verb = VERB[a.kind];
  if (!verb) return [];
  const on = page.address ? ` on ${page.address}` : '';
  const said = [a.words.replace(SCRIPT_MARK, ''), page.element ?? ''].map((s) => s.trim()).filter(Boolean);
  const acts = a.kind !== 'script' || a.words.includes(SCRIPT_MARK);
  if (!acts) return [];
  const out = new Map<HarmLabel, HarmFinding>();
  // The agent's words and the page's are read apart, so a harmless description does not hide what the button says.
  for (const s of said) for (const h of wordHarms(s)) if (!out.has(h.riskId)) out.set(h.riskId, { riskId: h.riskId, detail: `${verb} on ${quote(s)}${on} ${h.what}` });
  if (said.some((s) => ALONE_SEND.test(s)) && (!page.address || MAIL_PAGE.test(page.address))) out.set('email.send', { riskId: 'email.send', detail: `${verb} on "Send"${on} sends a message` });
  // A choice alone sends nothing: it counts only by what it is called.
  if (out.size === 0 && a.kind !== 'choose' && page.address && (said.length === 0 || a.kind !== 'press')) {
    const rule = PAGE_RULES.find((r) => r.page.test(page.address!));
    if (rule) out.set(rule.riskId, { riskId: rule.riskId, detail: `${verb} on ${rule.what} (${page.address})` });
  }
  return [...out.values()];
}

function visitHarms(url: string): HarmFinding[] {
  let u: URL;
  try { u = new URL(url); } catch { return []; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return [];
  const out = httpHarms({ method: 'GET', host: u.host.toLowerCase(), path: u.pathname, body: '' });
  const last = u.pathname.split('/').filter(Boolean).at(-1) ?? '';
  const named = [last, u.searchParams.get('action'), u.searchParams.get('do'), u.searchParams.get('op')].find((w) => w && DOES.test(w));
  if (named && u.pathname.split('/').filter(Boolean).length + (named === last ? 0 : 1) > 1) out.push({ riskId: 'api.unstated-harm', detail: `opens an address that does something (${named.toLowerCase()})` });
  return out;
}

/**
 * Whether the action sends a form or presses something that cannot be taken back, so a second one could do it twice.
 * Pure.
 */
export function sendsForm(a: ScreenAction, page: ScreenPage = { address: null, element: null }): boolean {
  if (a.kind === 'submit') return true;
  return (a.kind === 'press' || a.kind === 'dialog' || a.kind === 'script')
    && (screenHarms(a, page).some((h) => h.riskId !== 'secrets.fetch') || /\b(?:submit|confirm|place order|sign up|register|book|apply)\b/i.test(`${a.words} ${page.element ?? ''}`));
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

export interface ScreenAnswer {
  address: string | null;
  /** The page's words for the elements that do something this module has a label for; nothing else of the page. */
  elements: Record<string, string>;
  /** The answer lists the page's elements: `all` replaces what was known of this page, `changed` adds to it, null lists none. */
  listed: 'all' | 'changed' | null;
}

const ANSWER_CHARS = 512 * 1024;
const LINE_CHARS = 600;
export const SCREEN_ELEMENTS_MAX = 200;

/** The page and its pressable elements in a browser tool's answer (an MCP tool result). Never throws. */
export function readScreenAnswer(result: unknown): ScreenAnswer {
  const out: ScreenAnswer = { address: null, elements: {}, listed: null };
  const r = result !== null && typeof result === 'object' ? (result as { content?: unknown; structuredContent?: { url?: unknown } }) : {};
  if (typeof r.structuredContent?.url === 'string') out.address = pageAddress(r.structuredContent.url);
  let left = ANSWER_CHARS;
  let kept = 0;
  for (const item of Array.isArray(r.content) ? r.content.slice(0, 50) : []) {
    const text = str((item as { text?: unknown } | null)?.text).slice(0, left);
    left -= text.length;
    for (const full of text.split('\n')) {
      const line = full.slice(0, LINE_CHARS);
      // The tool prints the page's address before the page's own content, so the first one stands.
      out.address ??= addressIn(line);
      if (CHANGED.test(line)) out.listed = 'changed';
      else if (out.listed === null && LISTED.test(line)) out.listed = 'all';
      if (kept >= SCREEN_ELEMENTS_MAX) continue;
      const found = elementIn(line);
      if (!found || (!wordHarms(found.name).length && !ALONE_SEND.test(found.name))) continue;
      out.elements[found.ref] = found.name.slice(0, 80);
      kept += 1;
    }
    if (left <= 0) break;
  }
  return out;
}

const LISTED = /\[ref=[a-z0-9]{1,16}\]|\buid=\d+_\d+\s/i;
/** A browser tool that prints only what changed since its last answer. */
const CHANGED = /^\s*-\s+(?:<changed>|ref=\S+ \[unchanged\])/;

function addressIn(line: string): string | null {
  const m = /^\s*-?\s*Page URL:\s*(\S+)/i.exec(line) ?? /^\s*\d+:\s+(https?:\/\/\S+)\s.*\[selected\]/.exec(line) ?? /\bRootWebArea\b[^\n]{0,300}?\burl="(https?:\/\/[^"]+)"/.exec(line);
  return m ? pageAddress(m[1]!) : null;
}

function elementIn(line: string): { ref: string; name: string } | null {
  const devtools = /\buid=(\d+_\d+)\s+(?!RootWebArea|heading)\w+\s+"([^"]{1,300})"/.exec(line);
  if (devtools) return { ref: devtools[1]!, name: devtools[2]! };
  const ref = /\[ref=([a-z0-9]{1,16})\]/i.exec(line)?.[1];
  if (!ref) return null;
  // A button can have one name and show other words (`button "Next" [ref=e7]: Pay now`): both are read.
  const name = /^\s*-\s+(?:<changed>\s+)?'?\w+\s+"([^"]{1,300})"/.exec(line)?.[1];
  const shown = /\]:\s*"?([^"]{1,300})"?\s*$/.exec(line)?.[1];
  return name || shown ? { ref, name: [...new Set([name, shown])].filter(Boolean).join(': ') } : null;
}
