/**
 * Shared pieces of the PowerShell and cmd normaliser:
 * the words and segments the Windows readers build, how `powershell`,
 * `pwsh` and `cmd` are invoked, and the Windows programs that are read as
 * their POSIX equivalents wherever they run (PowerShell, cmd or Git Bash).
 *
 *   - `windowsShellInvocation(program, args)` reads a `powershell`, `pwsh` or
 *     `cmd` invocation from Microsoft's parameter lists (about_Pwsh,
 *     about_PowerShell_exe, `cmd /?`): the command text it runs
 *     (`-Command`, `-EncodedCommand` decoded from base64 UTF-16LE,
 *     `-CommandWithArgs`, powershell.exe's positional command, `cmd /c`,
 *     `/k`, `/r`), or why it runs something nothing reads (`-File`, a
 *     command read from input, an unknown parameter, text that does not
 *     decode), or that it opens a prompt.
 *   - `translateWindowsNative(program, words)`: `robocopy /MIR` and `/PURGE`
 *     delete the destination's extra files and `/MOV` and `/MOVE` the
 *     source's (`rm -r`); `xcopy` copies (`cp`); `taskkill /im` and `/pid`
 *     are `pkill` and `kill`; `sc stop`, `sc delete`, `sc config … start=
 *     disabled` and `net stop` are `systemctl stop` and `disable`, so
 *     stopping `governagentsd` (or `swayantrad`) is `agent.self-tamper` as on Linux; `icacls` and
 *     `cacls` that change an ACL are `chmod`, and `takeown` is `chown`, so a
 *     permission change on a managed folder is `agent.config-tamper` as on
 *     POSIX (review). Switches are read with `/`, Git Bash's
 *     `//` and `-`.
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import { quoteArg, type CommandParseResult, type CommandSegment, type ControlOperator, type ParsedWord, type PipelineInfo, type SegmentContext, type SegmentRedirect } from './parse';

export type WindowsDialect = 'powershell' | 'cmd';

/** More commands than this in one Windows text: the reading fails (opaque). */
export const MAX_WINDOWS_SEGMENTS = 4_096;
/** Deeper nesting of blocks, subexpressions and parentheses than this: the reading fails (opaque). */
export const MAX_WINDOWS_NESTING = 64;
/** Longer Windows text is not read (opaque), like `parseCommand`'s limit. */
export const MAX_WINDOWS_LENGTH = 262_144;

/** Thrown by a reader for text it cannot read; `normaliseWindowsCommand` turns it into `{ ok: false }`. */
export class WindowsParseError extends Error {}

// ---------------------------------------------------------------------------
// Words
// ---------------------------------------------------------------------------

/** A literal word: what the program receives is `value`. */
export function literalWord(value: string, opts: { glob?: boolean; quoted?: boolean } = {}): ParsedWord {
  return { raw: quoteArg(value), value, expansions: [], quoted: opts.quoted === true, glob: opts.glob === true };
}

/**
 * A word whose value is only known at run time (a variable, a subexpression, a
 * script block). Its value always holds a `$`, so the path rules read it as
 * unresolved, and `kind` says what expands.
 */
export function computedWord(text: string, kind: 'parameter' | 'command' = 'parameter'): ParsedWord {
  const value = text.includes('$') ? text : `$(${text})`;
  return { raw: value, value, expansions: [kind], quoted: false, glob: false };
}

/** A word with the same value, flags kept (a translated command reuses the operands it was given). */
export function withValue(w: ParsedWord, value: string): ParsedWord {
  return { ...w, value, raw: w.expansions.length ? value : quoteArg(value) };
}

/** An argument as the C runtime quotes it on a Windows command line: wrapped in `"` only when it has a blank or a `"`. */
export function windowsQuote(v: string): string {
  if (v !== '' && !/[\s"]/.test(v)) return v;
  return `"${v.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
}

/**
 * Split a Windows command line the way `CommandLineToArgvW` and the C runtime
 * do: blanks separate, `"` groups, `2n` backslashes before a `"` give `n` and
 * open or close a group, `2n+1` give `n` and a literal `"`, `""` inside a
 * group is a literal `"`.
 */
export function splitWindowsCommandLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuote = false;
  let started = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (c === '\\') {
      let n = 0;
      while (line[i + n] === '\\') n++;
      if (line[i + n] === '"') {
        cur += '\\'.repeat(Math.floor(n / 2));
        if (n % 2 === 1) cur += '"';
        else {
          if (inQuote && line[i + n + 1] === '"') {
            cur += '"';
            i++;
          } else inQuote = !inQuote;
        }
        i += n;
      } else {
        cur += '\\'.repeat(n);
        i += n - 1;
      }
      started = true;
      continue;
    }
    if (c === '"') {
      if (inQuote && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else inQuote = !inQuote;
      started = true;
      continue;
    }
    if (!inQuote && (c === ' ' || c === '\t' || c === '\n' || c === '\r')) {
      if (started) out.push(cur);
      cur = '';
      started = false;
      continue;
    }
    cur += c;
    started = true;
  }
  if (started) out.push(cur);
  return out;
}

// ---------------------------------------------------------------------------
// Segments
// ---------------------------------------------------------------------------

export interface SegmentPlacement {
  nesting: number;
  context: SegmentContext;
  parent: number;
}

/** The commands a Windows reader finds, as parsed segments. */
export class SegmentBuilder {
  readonly segments: CommandSegment[] = [];
  readonly pipelines: PipelineInfo[] = [];
  readonly opaque: string[] = [];

  add(words: readonly ParsedWord[], text: string, place: SegmentPlacement, redirects: readonly SegmentRedirect[] = []): number {
    if (!words.length) return -1;
    if (this.segments.length >= MAX_WINDOWS_SEGMENTS) throw new WindowsParseError(`more than ${MAX_WINDOWS_SEGMENTS} commands`);
    const index = this.segments.length;
    this.segments.push({
      index,
      text: text.slice(0, 4_096),
      argv: words.map((w) => w.value),
      words: [...words],
      assignments: [],
      redirects: [...redirects],
      operator: '',
      background: false,
      negated: false,
      context: place.context,
      nesting: place.nesting,
      parent: place.parent,
      pipeline: -1,
      stage: -1,
    });
    return index;
  }

  /** Record a pipeline of two or more stages: each stage's own segments get its index and their stage. */
  pipeline(stages: readonly (readonly number[])[]): void {
    const real = stages.filter((s) => s.length);
    if (stages.length < 2 || real.length === 0) return;
    const id = this.pipelines.length;
    this.pipelines.push({ stages: stages.map((s) => [...s]), operators: stages.slice(1).map(() => '|' as const) });
    stages.forEach((s, stage) => {
      for (const k of s) {
        const seg = this.segments[k];
        if (seg) {
          seg.pipeline = id;
          seg.stage = stage;
        }
      }
    });
  }

  operator(k: number, op: ControlOperator | '', background = false): void {
    const seg = this.segments[k];
    if (!seg) return;
    seg.operator = op;
    if (background) seg.background = true;
  }

  noteOpaque(reason: string): void {
    if (this.opaque.length < 64 && !this.opaque.includes(reason)) this.opaque.push(reason);
  }

  result(): CommandParseResult & { ok: true } {
    return { ok: true, input: 'argv', segments: this.segments, pipelines: this.pipelines };
  }
}

/** A redirect a Windows reader found: `>`/`>>` (with a descriptor, or `&` for all streams), or `<` (cmd). */
export function redirect(op: '>' | '>>' | '<' | '>&', fd: string, target: ParsedWord): SegmentRedirect {
  if (fd === '*') return { op: op === '>>' ? '&>>' : '&>', fd: '', target, inherited: false };
  return { op, fd: fd === '1' ? '' : fd, target, inherited: false };
}

/** Redirect targets that discard (`$null`, `NUL`): not a file. */
export function discards(value: string): boolean {
  return /^(?:\$null|nul|nul:)$/i.test(value);
}

// ---------------------------------------------------------------------------
// powershell, pwsh and cmd invocations
// ---------------------------------------------------------------------------

/** pwsh and powershell.exe parameters (Microsoft's about_Pwsh and about_PowerShell_exe). */
const PS_PARAMS: Readonly<Record<string, { kind: 'command' | 'encoded' | 'file' | 'cwa' | 'value' | 'flag' | 'info'; aliases?: readonly string[] }>> = {
  command: { kind: 'command', aliases: ['c'] },
  encodedcommand: { kind: 'encoded', aliases: ['e', 'ec', 'en', 'enc'] },
  file: { kind: 'file', aliases: ['f'] },
  commandwithargs: { kind: 'cwa', aliases: ['cwa'] },
  executionpolicy: { kind: 'value', aliases: ['ex', 'ep'] },
  inputformat: { kind: 'value', aliases: ['inp', 'if'] },
  outputformat: { kind: 'value', aliases: ['o', 'of'] },
  windowstyle: { kind: 'value', aliases: ['w'] },
  workingdirectory: { kind: 'value', aliases: ['wd', 'wo'] },
  configurationname: { kind: 'value', aliases: ['config'] },
  configurationfile: { kind: 'value' },
  custompipename: { kind: 'value' },
  settingsfile: { kind: 'value', aliases: ['settings'] },
  psconsolefile: { kind: 'value' },
  encodedarguments: { kind: 'value', aliases: ['encodeda', 'ea'] },
  noprofile: { kind: 'flag', aliases: ['nop'] },
  nologo: { kind: 'flag', aliases: ['nol'] },
  noninteractive: { kind: 'flag', aliases: ['noni'] },
  noexit: { kind: 'flag', aliases: ['noe'] },
  noprofileloadtime: { kind: 'flag' },
  interactive: { kind: 'flag', aliases: ['i'] },
  login: { kind: 'flag', aliases: ['l'] },
  sta: { kind: 'flag' },
  mta: { kind: 'flag' },
  sshservermode: { kind: 'flag', aliases: ['sshs'] },
  version: { kind: 'info', aliases: ['v'] },
  help: { kind: 'info', aliases: ['h', '?'] },
};

type PsShellParam = { name: string; kind: (typeof PS_PARAMS)[string]['kind'] };

/** A parameter by its exact name, an alias, or a unique prefix; a prefix that could be a command parameter is one (fails closed). */
function psShellParam(name: string): PsShellParam | 'ambiguous' | undefined {
  for (const [full, def] of Object.entries(PS_PARAMS)) if (full === name || def.aliases?.includes(name)) return { name: full, kind: def.kind };
  const hits = Object.entries(PS_PARAMS).filter(([full]) => full.startsWith(name));
  if (hits.length === 1) return { name: hits[0]![0], kind: hits[0]![1].kind };
  if (hits.some(([, def]) => def.kind === 'command' || def.kind === 'encoded' || def.kind === 'file' || def.kind === 'cwa')) return 'ambiguous';
  return undefined;
}

export type WindowsShellInvocation =
  /** It runs `texts` (each a reading of the same command) in `dialect`; `stays` when the shell then stays open (`cmd /k`). */
  | { kind: 'run'; dialect: WindowsDialect; texts: string[]; consumed: number; stays: boolean }
  /** It runs something nothing reads: a script file, a command from its input, an unknown parameter, text that does not decode. */
  | { kind: 'code'; detail: string }
  | { kind: 'interactive'; detail: string }
  | { kind: 'info'; detail: string };

/** Decode `-EncodedCommand`'s base64 UTF-16LE text; `undefined` when it is not that. */
export function decodeEncodedCommand(b64: string): string | undefined {
  const s = b64.replace(/\s+/g, '');
  if (!s || s.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return undefined;
  let bin: string;
  try {
    bin = atob(s.padEnd(s.length + ((4 - (s.length % 4)) % 4), '='));
  } catch {
    return undefined;
  }
  if (bin.length % 2 !== 0) return undefined;
  let out = '';
  for (let i = 0; i < bin.length; i += 2) out += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
  // Lone surrogates or NUL mean it was not UTF-16LE text.
  if (/\0/.test(out) || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(out)) return undefined;
  return out;
}

/** The ways a list of words can be joined back into one command line: as given, and as the C runtime quotes it. */
export function commandLines(args: readonly string[]): string[] {
  const plain = args.join(' ');
  const quoted = args.map(windowsQuote).join(' ');
  return plain === quoted ? [plain] : [plain, quoted];
}

/** cmd's own reading of the text after `/c`: a leading `"` and the last `"` are removed (`cmd /?`, the common case). */
function cmdStrip(text: string): string {
  const t = text.replace(/^\s+/, '');
  if (!t.startsWith('"')) return text;
  const last = t.lastIndexOf('"');
  return last > 0 ? `${t.slice(1, last)}${t.slice(last + 1)}` : t.slice(1);
}

/**
 * How `powershell`, `pwsh` or `cmd` is invoked (`program` lower-cased, without
 * `.exe`). Parameters are matched case-insensitively, with `-`, `--` or `/`,
 * by PowerShell's unique-prefix rule; a prefix that could be a command
 * parameter, or an unknown parameter, fails closed as `code`.
 */
export function windowsShellInvocation(program: string, args: readonly string[]): WindowsShellInvocation | undefined {
  if (program === 'powershell' || program === 'pwsh') {
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      const m = /^(?:--?|\/|[–—―])([A-Za-z?][A-Za-z0-9]*)(?::([\s\S]*))?$/.exec(a);
      if (!m) {
        // powershell.exe reads a positional argument as -Command; pwsh as -File.
        if (program === 'powershell') return run('powershell', args.slice(i), i);
        return { kind: 'code', detail: `pwsh runs the script file ${a.slice(0, 60)}, which the classifier does not read` };
      }
      const param = psShellParam(m[1]!.toLowerCase());
      if (!param || param === 'ambiguous') return { kind: 'code', detail: `${program} ${a} (a parameter the classifier does not know) may run code` };
      const attached = m[2];
      switch (param.kind) {
        case 'command': {
          const rest = attached !== undefined ? [attached, ...args.slice(i + 1)] : args.slice(i + 1);
          if (!rest.length || (rest.length === 1 && rest[0] === '-')) return { kind: 'code', detail: `${program} ${a} reads its command from its input` };
          return run('powershell', rest, i + 1);
        }
        case 'encoded': {
          const value = attached ?? args[i + 1];
          const text = value === undefined ? undefined : decodeEncodedCommand(value);
          if (text === undefined) return { kind: 'code', detail: `${program} ${a} runs text that does not decode as base64 UTF-16LE` };
          return { kind: 'run', dialect: 'powershell', texts: [text], consumed: i + 2, stays: false };
        }
        case 'cwa': {
          const value = attached ?? args[i + 1];
          if (value === undefined) return { kind: 'code', detail: `${program} ${a} with no command` };
          return { kind: 'run', dialect: 'powershell', texts: [value], consumed: i + 2, stays: false };
        }
        case 'file':
          return { kind: 'code', detail: `${program} ${a} runs a script file the classifier does not read` };
        case 'info':
          // powershell.exe 5.1's -Version takes a version and starts that PowerShell.
          if (param.name === 'version' && program === 'powershell' && (attached !== undefined || i + 1 < args.length)) {
            if (attached === undefined) i++;
            continue;
          }
          return { kind: 'info', detail: `${program} ${a}` };
        case 'value':
          if (attached === undefined) i++;
          continue;
        case 'flag':
          continue;
      }
    }
    return { kind: 'interactive', detail: `${program} with no command` };
  }
  if (program === 'cmd') {
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      // Git Bash users write `//c` so MSYS does not turn `/c` into a path.
      const m = /^\/+([A-Za-z?])([\s\S]*)$/.exec(a);
      if (!m) return { kind: 'code', detail: `cmd runs ${a.slice(0, 60)}` };
      const c = m[1]!.toLowerCase();
      if (c === 'c' || c === 'k' || c === 'r') {
        const rest = [...(m[2] ? [m[2]] : []), ...args.slice(i + 1)];
        if (!rest.length) return { kind: 'code', detail: `cmd /${c} with no command` };
        const texts = [...new Set(commandLines(rest).map(cmdStrip))];
        return { kind: 'run', dialect: 'cmd', texts, consumed: i + 1, stays: c === 'k' };
      }
      if (c === '?') return { kind: 'info', detail: 'cmd /?' };
      if (!'sqdaut efv'.includes(c)) return { kind: 'code', detail: `cmd ${a} (an unknown switch)` };
    }
    return { kind: 'interactive', detail: 'cmd with no command' };
  }
  return undefined;
}

/**
 * PowerShell's `-Command` takes the rest of its arguments joined with spaces (about_Pwsh), after its own command line
 * was split into them, so only that joining is read (cmd, which reads its raw command line, gets both quotings).
 */
function run(dialect: WindowsDialect, rest: readonly string[], consumed: number): WindowsShellInvocation {
  return { kind: 'run', dialect, texts: [rest.join(' ')], consumed, stays: false };
}

// ---------------------------------------------------------------------------
// Windows programs read as their POSIX equivalents
// ---------------------------------------------------------------------------

/** A Windows switch (`/MIR`, `//f`, `-im`): its name lower-cased and an attached `:value`. */
export function windowsSwitch(value: string): { name: string; value?: string } | undefined {
  const m = /^(?:\/{1,2}|-)([A-Za-z?][A-Za-z0-9?]*)(?::([\s\S]*))?$/.exec(value);
  if (!m) return undefined;
  return { name: m[1]!.toLowerCase(), ...(m[2] !== undefined ? { value: m[2] } : {}) };
}

const lit = (v: string): ParsedWord => literalWord(v);

/** `systemctl <verb> <service>`, so 2.2's system and self-protection rules judge a Windows service command. */
function serviceCommand(verb: 'stop' | 'disable', service: ParsedWord): ParsedWord[] {
  return [lit('systemctl'), lit(verb), service];
}

/**
 * Windows programs read as their POSIX equivalents, so 2.2's rules judge them:
 * the commands to classify instead of the program, or `undefined` for a
 * program (or a use of it) that is not one of them. `program` is lower-cased,
 * without `.exe`.
 */
export function translateWindowsNative(program: string, words: readonly ParsedWord[]): { commands: ParsedWord[][] } | undefined {
  const args = words.slice(1);
  switch (program) {
    case 'robocopy': {
      // `robocopy <source> <destination> [files…] [options]` (Microsoft's robocopy reference).
      const operands = args.filter((w) => !windowsSwitch(w.value));
      const switches = args.flatMap((w) => windowsSwitch(w.value)?.name ?? []);
      const [src, dst] = operands;
      if (!src || !dst) return undefined;
      const commands: ParsedWord[][] = [[lit('cp'), lit('-r'), lit('--'), src, dst]];
      if (switches.includes('mir') || switches.includes('purge')) commands.push([lit('rm'), lit('-r'), lit('-f'), lit('--'), dst]);
      if (switches.includes('move') || switches.includes('mov')) commands.push([lit('rm'), lit('-r'), lit('-f'), lit('--'), src]);
      return { commands };
    }
    case 'xcopy': {
      const operands = args.filter((w) => !windowsSwitch(w.value));
      const switches = args.flatMap((w) => windowsSwitch(w.value)?.name ?? []);
      const [src, dst] = operands;
      if (!src) return undefined;
      return { commands: [[lit('cp'), ...(switches.some((s) => s === 's' || s === 'e') ? [lit('-r')] : []), lit('--'), src, dst ?? lit('.')]] };
    }
    case 'taskkill': {
      // `taskkill [/s system [/u user [/p pw]]] {[/fi filter] [/pid id | /im image]} [/t] [/f]`.
      const commands: ParsedWord[][] = [];
      for (let i = 0; i < args.length; i++) {
        const sw = windowsSwitch(args[i]!.value);
        if (!sw) continue;
        const value = sw.value !== undefined ? withValue(args[i]!, sw.value) : args[i + 1];
        if (sw.name === 'im' && value) commands.push([lit('pkill'), value]);
        else if (sw.name === 'pid' && value) commands.push([lit('kill'), value]);
        else if (sw.name === 'fi' && value) commands.push([lit('pkill'), value]);
        if ((sw.name === 'im' || sw.name === 'pid' || sw.name === 'fi' || sw.name === 's' || sw.name === 'u' || sw.name === 'p') && sw.value === undefined) i++;
      }
      return commands.length ? { commands } : undefined;
    }
    case 'sc': {
      // `sc [\\server] <verb> <service> [option= value …]` (Microsoft's sc.exe reference).
      let i = 0;
      if (args[0]?.value.startsWith('\\\\')) i = 1;
      const verb = args[i]?.value.toLowerCase();
      const service = args[i + 1];
      if (!service) return undefined;
      if (verb === 'stop' || verb === 'pause') return { commands: [serviceCommand('stop', service)] };
      if (verb === 'delete') return { commands: [serviceCommand('stop', service), serviceCommand('disable', service)] };
      if (verb === 'config' || verb === 'failure') {
        const rest = args.slice(i + 2).map((w) => w.value.toLowerCase());
        const k = rest.findIndex((v) => v === 'start=' || v.startsWith('start='));
        const value = k < 0 ? undefined : rest[k] === 'start=' ? rest[k + 1] : rest[k]!.slice('start='.length);
        if (value === 'disabled' || value === 'demand') return { commands: [serviceCommand('disable', service)] };
        if (verb === 'failure' || rest.some((v) => v.startsWith('binpath='))) return { commands: [serviceCommand('disable', service)] };
      }
      return undefined;
    }
    case 'net':
    case 'net1': {
      const verb = args[0]?.value.toLowerCase();
      const service = args[1];
      if ((verb === 'stop' || verb === 'pause') && service) return { commands: [serviceCommand('stop', service)] };
      return undefined;
    }
    case 'icacls': {
      // `icacls <name> [/grant[:r] …] [/deny …] [/remove[:g|:d] …] [/setintegritylevel …] [/inheritance:e|d|r] [/reset]
      // [/setowner <user>] [/t] [/c] [/l] [/q]`, `icacls <directory> [/substitute …] [/restore <aclfile>]` and
      // `icacls <name> /save <aclfile> [/t]` (Microsoft's icacls reference). Review: changing a name's ACL
      // is `chmod` on it (`-R` with `/t`, and for `/restore`, which sets the ACLs of the files under the directory), so a
      // target in a sensitive set is `agent.config-tamper` as `chmod` is on POSIX; `/save` writes the ACL file; with no
      // change switch icacls only displays.
      const target = args[0] && !windowsSwitch(args[0].value) ? args[0] : undefined;
      if (!target) return undefined;
      const commands: ParsedWord[][] = [];
      const switches = args.slice(1).flatMap((w) => windowsSwitch(w.value)?.name ?? []);
      if (switches.some((s) => ICACLS_CHANGES.has(s))) commands.push(aclChange('chmod', target, switches.includes('t') || switches.includes('restore')));
      const save = args.findIndex((w) => windowsSwitch(w.value)?.name === 'save');
      const file = save > 0 ? args[save + 1] : undefined;
      if (file && !windowsSwitch(file.value)) commands.push([lit('tee'), lit('--'), file]);
      return commands.length ? { commands } : undefined;
    }
    case 'cacls': {
      // `cacls <name> [/t] [/m] [/l] [/s[:sddl]] [/e] [/c] [/g user:perm] [/r user …] [/p user:perm …] [/d user …]`
      // (Microsoft's cacls reference): `/g`, `/r`, `/p`, `/d` and `/s:<sddl>` change the ACL (`chmod`, `-R` with `/t`);
      // `/s` alone and no switch only display.
      const target = args[0] && !windowsSwitch(args[0].value) ? args[0] : undefined;
      if (!target) return undefined;
      const switches = args.slice(1).flatMap((w) => windowsSwitch(w.value) ?? []);
      if (!switches.some((s) => s.name === 'g' || s.name === 'r' || s.name === 'p' || s.name === 'd' || (s.name === 's' && s.value !== undefined))) return undefined;
      return { commands: [aclChange('chmod', target, switches.some((s) => s.name === 't'))] };
    }
    case 'takeown': {
      // `takeown [/s <system> [/u [<domain>\]<user> [/p [<password>]]]] /f <name> [/a] [/r [/d {Y|N}]]` (Microsoft's
      // takeown reference): taking ownership of a name is `chown` on it (`-R` with `/r`).
      const files: ParsedWord[] = [];
      let recursive = false;
      for (let i = 0; i < args.length; i++) {
        const sw = windowsSwitch(args[i]!.value);
        if (!sw) continue;
        if (sw.name === 'r') recursive = true;
        if (!['f', 's', 'u', 'p', 'd'].includes(sw.name)) continue;
        const next = args[i + 1];
        const value = sw.value !== undefined ? withValue(args[i]!, sw.value) : next && !windowsSwitch(next.value) ? next : undefined;
        if (sw.value === undefined && value) i++;
        if (sw.name === 'f' && value) files.push(value);
      }
      return files.length ? { commands: files.map((f) => aclChange('chown', f, recursive)) } : undefined;
    }
    default:
      return undefined;
  }
}

/** icacls switches that change an ACL, an owner or an integrity level (Microsoft's icacls reference). */
const ICACLS_CHANGES: ReadonlySet<string> = new Set(['grant', 'deny', 'remove', 'setintegritylevel', 'inheritance', 'reset', 'setowner', 'restore', 'substitute']);

/** An ACL or owner change as its POSIX equivalent: `chmod u+rw -- <name>` or `chown administrators -- <name>`, `-R` when recursive. */
function aclChange(program: 'chmod' | 'chown', target: ParsedWord, recursive: boolean): ParsedWord[] {
  return [lit(program), ...(recursive ? [lit('-R')] : []), lit(program === 'chmod' ? 'u+rw' : 'administrators'), lit('--'), target];
}

/** Is a program one `translateWindowsNative` may read? */
export const WINDOWS_NATIVE_PROGRAMS: ReadonlySet<string> = new Set(['robocopy', 'xcopy', 'taskkill', 'sc', 'net', 'net1', 'icacls', 'cacls', 'takeown']);
