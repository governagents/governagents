/**
 * The command normaliser.
 *
 * Wrappers, prefixes, paths and flag spellings no longer hide what runs:
 * `sudo rm -Rf ~`, `/bin/rm -fr ~`, `FOO=1 rm -rf ~` and
 * `nohup sh -c 'rm -rf ~'` all normalise to program `rm` with flags
 * `--force --recursive` and operand `~`.
 *
 * `normalise(parsed, ctx)` takes `parseCommand`'s result and returns one
 * `NormalisedSegment` per command that runs, in order, plus `opaque` reasons
 * for whatever it could not see through. It:
 *
 *   - strips program paths (`/bin/rm`, `./node_modules/.bin/prisma`; the path
 *     stays in `programPath`) and lower-cases the program, because macOS file
 *     systems ignore case (`RM -rf ~` runs `rm`);
 *   - keeps only the names of `VAR=x` prefixes (`envPrefixNames`), never
 *     their values, which may be secrets; the one exception is a variable
 *     whose value is a command a program runs (`PAGER`, `EDITOR`,
 *     `GIT_SSH_COMMAND`, …; `COMMAND_VARIABLES`), whose value is normalised
 *     one level deeper, as a `-c` string, wherever it is set (a prefix,
 *     `env`/`sudo`, `export`);
 *   - unwraps every wrapper in `WRAPPERS` (`wrappers.ts`), `find -exec`, and
 *     the git commands that run other commands (`!` aliases, `-c` command
 *     settings, `rebase --exec`, `submodule foreach`, `bisect run`,
 *     `filter-branch` filters);
 *   - recurses into `bash`/`sh`/`zsh -c` strings and into `python -c`,
 *     `node -e`, `ruby -e` and `perl -e` code (their shell-outs, through
 *     `interpreters.ts`), up to `MAX_NORMALISE_DEPTH` (10) levels. Each new
 *     string is one level; past 10 the call is opaque;
 *   - splits combined short flags with the per-program arity table
 *     (`flags.ts`), reads an abbreviated long option (`rm --rec`) as the
 *     option(s) it abbreviates, and gives each flag its canonical spelling;
 *   - strips a Windows `.exe`/`.com` suffix from the program (`bash.exe`);
 *   - expands shell aliases (those the command defines itself with
 *     `alias x=…`, the developer's from `ctx`, then the built-in table) and
 *     git aliases (from `ctx` and `git -c alias.…`);
 *   - takes Codex argv arrays (`["bash", "-lc", "…"]`) as they are: no shell
 *     interprets them, so no aliases apply, but `bash -lc` still recurses;
 *   - reads `powershell`/`pwsh -Command`, `-EncodedCommand` (decoded),
 *     powershell.exe's positional command and `cmd /c` (`/k`, `/r`) in their
 *     own dialect (2b.1, `windows.ts`), one level deeper each, and Windows
 *     programs (`robocopy /MIR`, `taskkill /im`, `sc stop`, `net stop`) as
 *     their POSIX equivalents (`windows-native.ts`).
 *
 * Anything it cannot see through is an opaque reason, never a silent pass:
 * a parse failure (of the input or of any nested string), nesting past 10
 * levels, a computed program (`$X -rf ~`), an option a wrapper does not
 * document, interpreter code with computed shell-outs, or a size limit.
 * `classifyCommand` raises `shell.opaque` for any of them (the approve tier:
 * gated, never allowed silently). This adds the rest of the opaque and
 * interactive rules on top of these segments.
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import { BUILTIN_SHELL_ALIASES } from './aliases';
import { flagSpecFor, type FlagSpec } from './flags';
import { scanInlineCode, type InlineLanguage } from './interpreters';
import { parseCommand, quoteArg, type CommandParseResult, type CommandSegment, type ParsedWord } from './parse';
import { runtimePlaceholders } from './paths';
import { COMMAND_OPTIONS, COMMAND_VARIABLES, INTERPRETERS, SHELLS, SSH_LOCAL_COMMAND_OPTIONS, TRANSPORT_VARIABLES, WRAPPERS, imageEntrypoint, optionTable, type InterpreterSpec, type OptionDef, type OptionTable, type WrapperSpec } from './wrappers';
import { normaliseWindowsCommand } from './windows';
import { WINDOWS_NATIVE_PROGRAMS, translateWindowsNative, windowsShellInvocation, type WindowsDialect } from './windows-native';

/** Levels of nested command strings and inline code the normaliser follows; the next level is opaque. */
export const MAX_NORMALISE_DEPTH = 10;
/** More normalised segments than this in one call: opaque. */
export const MAX_NORMALISED_SEGMENTS = 4_096;
/** Wrappers unwrapped around one command (`sudo sudo … rm`): more is opaque. */
export const MAX_UNWRAPS = 64;
/** Alias expansions in one call: more is opaque. */
export const MAX_ALIAS_EXPANSIONS = 64;

export interface NormaliseContext {
  /** The developer's git aliases (`alias.<name>` from their git config files), sent by the hook. The server cannot read them. */
  gitAliases?: Readonly<Record<string, string>>;
  /** The developer's shell aliases, sent by the hook when it can read them; they win over the built-in table. */
  shellAliases?: Readonly<Record<string, string>>;
  /** Use `BUILTIN_SHELL_ALIASES` (default `true`). */
  builtinAliases?: boolean;
}

/** Why part of a call could not be normalised. Any reason makes the call `shell.opaque`. */
export type OpaqueKind =
  /** The input or a nested string (a `-c` string, an alias, a shell-out) does not parse. */
  | 'parse'
  /** Nesting past `MAX_NORMALISE_DEPTH`. */
  | 'depth'
  /** The program is computed (`$X`, `$(…)`, a glob), so nothing knows what runs. */
  | 'program-expansion'
  /** A wrapper option the table does not know, which may move where the command starts. */
  | 'wrapper-option'
  /** Interpreter code whose shell-outs cannot be read (`interpreters.ts`). */
  | 'inline-code'
  /** A PowerShell or cmd construct the Windows readers do not read (2b.1: an unknown cmdlet parameter, a .NET method call, dot-sourcing, a script file). */
  | 'windows'
  /** A size limit. */
  | 'limit';

export interface OpaqueReason {
  kind: OpaqueKind;
  detail: string;
  /** The level the reason was found at. */
  depth: number;
}

/** Where a wrapper runs the command instead of locally. Absent parts are `""`. */
export interface RemoteTarget {
  via: 'ssh' | 'docker' | 'kubectl';
  /** The host (`user@host` gives `host`), the container or service, or the pod (`pod/name` as written). */
  target: string;
  user: string;
  /** `docker --context` / `-H`, `kubectl --context`. */
  context: string;
  /** `kubectl -n`. */
  namespace: string;
}

/** A wrapper around a segment, with its own words (program, subcommand, options and operands) before the command it runs. */
export interface WrapperUse {
  name: string;
  argv: string[];
}

export interface OptionValue {
  /** The canonical flag (`--output`). */
  flag: string;
  value: string;
}

export interface NormalisedSegment {
  /** The program's file name, lower-cased (`rm` for `/bin/RM`); the raw word when it is computed. */
  program: string;
  /** The program word as written (`/bin/rm`, `./seed.sh`). */
  programPath: string;
  /** The subcommand path for programs with subcommands (`push`, `stash drop`, `system prune`), canonical (`npm i` gives `install`); `""` otherwise. */
  subcommand: string;
  /** The arguments after the program, combined short flags split (`-rf` gives `-r`, `-f`), in order. */
  args: string[];
  /** The flags, canonical (`-R`, `-r` and `--recursive` all give `--recursive`), unique and sorted. */
  flags: string[];
  /** The arguments that are not flags, flag values or the subcommand, in order (after `--`, everything). */
  operands: string[];
  /** Values given to flags (`tar -f file` gives `{ flag: '--file', value: 'file' }`). */
  optionValues: OptionValue[];
  /** Names of `VAR=x` prefixes and of variables wrappers set (`env A=1`, `sudo A=1`), unique. Never values. */
  envPrefixNames: string[];
  /** The wrappers unwrapped to reach this command, outermost first (`sudo`, `bash`, `ssh`, `python`). */
  wrappers: string[];
  wrapped: WrapperUse[];
  /** Where the command runs, when a wrapper runs it elsewhere (innermost). */
  remote?: RemoteTarget;
  /** Levels of nested strings around the command: 0 at the top, 1 inside one `bash -c`. */
  depth: number;
  /** More arguments arrive at run time (`xargs` input, `find -exec`'s `{}`), so `operands` is not all of them. */
  runtimeArgs: boolean;
  /** Aliases expanded to reach this command (`gpf!`, `git:pf`). */
  aliases: string[];
  /** The command's words as parsed (quoting, expansions, globs), after unwrapping. */
  words: ParsedWord[];
  /** The parsed segment this command comes from (redirects, here-documents, its pipeline). For an argv a wrapper or interpreter built, the segment that holds that wrapper or interpreter. */
  origin: CommandSegment;
  /** For an interpreter (`python -c`), the inline code it runs; `""` otherwise. */
  inlineCode: string;
}

export interface NormalisedCommand {
  segments: NormalisedSegment[];
  opaque: OpaqueReason[];
}

/**
 * Normalise PowerShell or cmd text (2b.1): `normaliseWindowsCommand` reads it
 * into segments, which are normalised like any parsed command. `parsed` is
 * that reading (or its failure), for the classifier's later steps. Never
 * throws.
 */
export function normaliseWindows(text: string, dialect: WindowsDialect, ctx: NormaliseContext = {}): { parsed: CommandParseResult; n: NormalisedCommand } {
  const w = normaliseWindowsCommand(text, dialect);
  const n = new Normaliser(ctx);
  if (!w.ok) {
    n.addOpaque('parse', w.error, 0);
    return { parsed: { ok: false, error: w.error, errors: [w.error] }, n: { segments: n.segments, opaque: n.opaque } };
  }
  try {
    for (const o of w.opaque) n.addOpaque('windows', o, 0);
    n.parsed(w.parse, rootFrame(false));
  } catch (err) {
    n.addOpaque('limit', `normaliser error: ${err instanceof Error ? err.message : String(err)}`, 0);
  }
  return { parsed: w.parse, n: { segments: n.segments, opaque: n.opaque } };
}

/** Normalise a parsed command. Never throws. */
export function normalise(parsed: CommandParseResult, ctx: NormaliseContext = {}): NormalisedCommand {
  const n = new Normaliser(ctx);
  try {
    if (!parsed.ok) n.addOpaque('parse', parsed.error, 0);
    else n.parsed(parsed, rootFrame(parsed.input === 'string'));
  } catch (err) {
    /* A normaliser bug must not allow: the call is opaque. */
    n.addOpaque('limit', `normaliser error: ${err instanceof Error ? err.message : String(err)}`, 0);
  }
  return { segments: n.segments, opaque: n.opaque };
}

// ---------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------

interface Frame {
  depth: number;
  wrappers: string[];
  wrapped: WrapperUse[];
  env: string[];
  remote?: RemoteTarget;
  runtimeArgs: boolean;
  aliases: string[];
  aliasSeen: ReadonlySet<string>;
  /** The words came from a shell (a string), so aliases apply; argv arrays and built argv have none. */
  shell: boolean;
  origin?: CommandSegment;
}

function rootFrame(shell: boolean): Frame {
  return { depth: 0, wrappers: [], wrapped: [], env: [], runtimeArgs: false, aliases: [], aliasSeen: new Set(), shell };
}

const WRAPPERS_BY_PROGRAM: ReadonlyMap<string, readonly WrapperSpec[]> = (() => {
  const m = new Map<string, WrapperSpec[]>();
  for (const w of WRAPPERS) for (const p of w.programs) m.set(p, [...(m.get(p) ?? []), w]);
  return m;
})();

const FIND_PROGRAMS = new Set(['find', 'gfind']);
/** Builtins that set (and export) variables from `NAME=value` words. */
const EXPORTERS = new Set(['export', 'declare', 'typeset', 'readonly', 'local', 'setenv']);

class Normaliser {
  segments: NormalisedSegment[] = [];
  opaque: OpaqueReason[] = [];
  private aliasExpansions = 0;
  private full = false;
  /** Aliases the command defines itself (`alias x='rm -rf'; x ~`); they win over `ctx` and the built-in table. */
  private inlineAliases = new Map<string, string>();

  constructor(readonly ctx: NormaliseContext) {}

  addOpaque(kind: OpaqueKind, detail: string, depth: number): void {
    if (this.opaque.length < 64) this.opaque.push({ kind, detail, depth });
  }

  parsed(r: CommandParseResult, frame: Frame): void {
    if (!r.ok) {
      this.addOpaque('parse', frame.depth === 0 ? r.error : `a nested command does not parse: ${r.error}`, frame.depth);
      return;
    }
    const shell = frame.shell && r.input === 'string';
    for (const seg of r.segments) {
      // `PAGER='rm -rf ~' git log`: the value is a command the program (or a later one, once exported) runs.
      for (const a of seg.assignments) this.commandVariable(a.name, a.value, { ...frame, shell, origin: seg });
      if (seg.words.length === 0) continue; // an assignment-only command runs nothing
      const env = [...frame.env, ...seg.assignments.map((a) => a.name)];
      this.command(seg.words, { ...frame, env, shell, origin: seg }, 0, shell);
    }
  }

  /**
   * A variable whose value is a command a program runs (`COMMAND_VARIABLES`: `PAGER`, `EDITOR`,
   * `GIT_SSH_COMMAND`, …), set as a prefix, through `env`/`sudo`, or by `export`: normalise that
   * command one level deeper, as a `-c` string. Other values are never read.
   */
  commandVariable(name: string, value: string, frame: Frame): void {
    const kind = Object.prototype.hasOwnProperty.call(COMMAND_VARIABLES, name) ? COMMAND_VARIABLES[name] : undefined;
    if (!kind) return;
    // `LESSOPEN='|lesspipe %s'` and `'||…'`: the leading bars say how less reads the output.
    const text = (name === 'LESSOPEN' || name === 'LESSCLOSE' ? value.replace(/^\|{1,2}-?/, '') : value).trim();
    if (!text) return;
    const f: Frame = { ...frame, wrappers: [...frame.wrappers, `$${name}`], wrapped: [...frame.wrapped, { name: `$${name}`, argv: [name] }] };
    // git and rsync run a remote shell with a host and a command after it, never a login.
    const transport = TRANSPORT_VARIABLES.has(name) ? ['transport.invalid', 'true'] : [];
    if (kind === 'shell') this.shellString([text, ...transport].join(' '), f);
    else this.command([text, ...transport].map(literalWord), f, 0, false);
  }

  /** Normalise a command string one level deeper (`bash -c`, `ssh host '…'`, an `!` alias, `os.system`). */
  private shellString(command: string, frame: Frame): void {
    const depth = frame.depth + 1;
    if (depth > MAX_NORMALISE_DEPTH) {
      this.addOpaque('depth', `command strings are nested more than ${MAX_NORMALISE_DEPTH} levels deep`, frame.depth);
      return;
    }
    this.runtimeInput(command, frame, 'program-expansion', 'a command string');
    this.parsed(parseCommand(command), { ...frame, depth, shell: true });
  }

  /**
   * A command string or inline code that holds a run-time wrapper's placeholder
   * (`xargs -I{} sh -c {}`, `find . -exec sh -c 'gcc {}' \;`, `xargs -I{} python3 -c {}`) is built from that
   * wrapper's input when it runs (`runtimePlaceholders`), so nothing here knows what it runs: opaque. The text is
   * still read afterwards, so its literal parts are judged too (`xargs -I{} sh -c 'rm -rf {}'` stays a delete).
   */
  private runtimeInput(text: string, frame: Frame, kind: OpaqueKind, what: string): void {
    const p = runtimePlaceholders(frame.wrapped).find((x) => text.includes(x));
    if (p !== undefined) this.addOpaque(kind, `${what} holds ${p}, which a run-time wrapper (find -exec, xargs) replaces with its input: ${text.slice(0, 80)}`, frame.depth);
  }

  /** Normalise one command's words: aliases, then wrappers, shells, interpreters, `find`, `git`, or the command itself. */
  private command(words: readonly ParsedWord[], frame: Frame, unwraps: number, aliasOk: boolean): void {
    if (!words.length) return;
    const w0 = words[0]!;
    if (aliasOk && !w0.quoted && !w0.expansions.length && !w0.glob) {
      const expansion = this.aliasFor(w0.value, frame);
      if (expansion !== undefined) {
        this.expandAlias(w0.value, expansion, words, frame);
        return;
      }
    }
    if (w0.glob || w0.expansions.some((e) => e !== 'tilde')) {
      this.addOpaque('program-expansion', `the program is computed: ${w0.raw}`, frame.depth);
      this.emit(words, frame);
      return;
    }
    if (unwraps > MAX_UNWRAPS) {
      this.addOpaque('limit', `more than ${MAX_UNWRAPS} wrappers around one command`, frame.depth);
      this.emit(words, frame);
      return;
    }
    const program = programName(w0.value);
    if (this.wrapper(program, words, frame, unwraps)) return;
    if (SHELLS.programs.includes(program) && this.shell(program, words, frame)) return;
    if ((program === 'powershell' || program === 'pwsh' || program === 'cmd') && this.windowsShell(program, words, frame)) return;
    if (WINDOWS_NATIVE_PROGRAMS.has(program)) {
      const native = translateWindowsNative(program, words);
      if (native) {
        // `robocopy src dst /MIR` is `cp -r src dst` and `rm -r dst`: each judged as the POSIX command it equals.
        const f: Frame = { ...frame, wrappers: [...frame.wrappers, program], wrapped: [...frame.wrapped, { name: program, argv: words.map((w) => w.value) }] };
        for (const c of native.commands) this.command(c, f, unwraps + 1, false);
        return;
      }
    }
    const interpreter = INTERPRETERS.find((s) => s.match.test(program));
    if (interpreter && this.interpreter(interpreter, program, words, frame)) return;
    if (FIND_PROGRAMS.has(program)) return this.find(words, frame, unwraps);
    if (program === 'git') return this.git(words, frame, unwraps);
    const seg = this.emit(words, frame);
    if (seg) this.commandOptions(seg, frame, unwraps);
    if (program === 'alias' && frame.shell) this.defineAliases(words, frame);
    if (EXPORTERS.has(program)) {
      for (const w of words.slice(1)) {
        const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(w.value);
        if (m) this.commandVariable(m[1]!, m[2]!, frame);
      }
    }
  }

  /** Options whose value is a command (`rsync -e`, `tar --to-command`, `scp -o ProxyCommand=`): normalise what they run. */
  private commandOptions(seg: NormalisedSegment, frame: Frame, unwraps: number): void {
    const table = COMMAND_OPTIONS[seg.program];
    if (!table) return;
    for (const ov of seg.optionValues) {
      const kind = table[ov.flag];
      if (!kind) continue;
      const f: Frame = { ...frame, wrappers: [...frame.wrappers, `${seg.program} ${ov.flag}`], wrapped: [...frame.wrapped, { name: `${seg.program} ${ov.flag}`, argv: [seg.programPath, ov.flag] }] };
      if (kind === 'shell') this.shellString(ov.value, f);
      else if (kind === 'exec=') {
        if (/^exec=/.test(ov.value)) this.shellString(ov.value.slice('exec='.length), f);
      } else if (kind === 'program') this.command([literalWord(ov.value)], f, unwraps + 1, false);
      else {
        const m = SSH_LOCAL_COMMAND_OPTIONS.exec(ov.value);
        if (m) this.shellString(m[2]!, f);
      }
    }
  }

  emit(words: readonly ParsedWord[], frame: Frame, inlineCode = ''): NormalisedSegment | undefined {
    if (this.segments.length >= MAX_NORMALISED_SEGMENTS) {
      if (!this.full) this.addOpaque('limit', `more than ${MAX_NORMALISED_SEGMENTS} commands`, frame.depth);
      this.full = true;
      return undefined;
    }
    const w0 = words[0]!;
    const computed = w0.glob || w0.expansions.some((e) => e !== 'tilde');
    const program = computed ? w0.value : programName(w0.value);
    const rest = words.slice(1).map((w) => w.value);
    const a = FIND_PROGRAMS.has(program) ? findArgs(rest) : splitFlags(rest, computed ? undefined : flagSpecFor(program));
    const seg: NormalisedSegment = {
      program,
      programPath: w0.value,
      subcommand: a.subcommand,
      args: a.args,
      flags: a.flags,
      operands: a.operands,
      optionValues: a.optionValues,
      envPrefixNames: unique(frame.env),
      wrappers: [...frame.wrappers],
      // Frames never change their arrays after they are built, so segments may share the wrapper records.
      wrapped: [...frame.wrapped],
      ...(frame.remote ? { remote: { ...frame.remote } } : {}),
      depth: frame.depth,
      runtimeArgs: frame.runtimeArgs,
      aliases: [...frame.aliases],
      words: [...words],
      // Every walk starts in `parsed`, which sets the origin before any command is emitted.
      origin: frame.origin as CommandSegment,
      inlineCode,
    };
    this.segments.push(seg);
    return seg;
  }

  // -------------------------------------------------------------------------
  // Aliases
  // -------------------------------------------------------------------------

  private aliasFor(name: string, frame: Frame): string | undefined {
    if (frame.aliasSeen.has(name)) return undefined;
    if (this.inlineAliases.has(name)) return this.inlineAliases.get(name);
    const own = this.ctx.shellAliases;
    if (own && Object.prototype.hasOwnProperty.call(own, name)) return own[name];
    if (this.ctx.builtinAliases !== false && Object.prototype.hasOwnProperty.call(BUILTIN_SHELL_ALIASES, name)) return BUILTIN_SHELL_ALIASES[name];
    return undefined;
  }

  /**
   * `alias NAME=VALUE` in the command itself. bash expands it on later lines
   * once `expand_aliases` is on, which an interactive shell has and the same
   * command can set (`shopt -s expand_aliases`), so the value is classified
   * where it is defined, as a function body is, and later segments expand the
   * name (also on the same line, which over-reports). A computed value is
   * opaque: nothing knows what the name will run.
   */
  private defineAliases(words: readonly ParsedWord[], frame: Frame): void {
    for (const w of words.slice(1)) {
      const m = /^([^=\s$`"'\\/]+)=([\s\S]*)$/.exec(w.value);
      if (!m) continue; // `-p`, `--`, or a name to print
      if (w.glob || w.expansions.some((e) => e !== 'tilde')) {
        this.addOpaque('program-expansion', `alias ${m[1]} is computed: ${w.raw}`, frame.depth);
        continue;
      }
      this.inlineAliases.set(m[1]!, m[2]!);
      if (m[2]!.trim()) this.shellString(m[2]!, frame);
    }
  }

  /** Replace the alias word with its expansion and parse again, at the same level (an alias is not a new shell). */
  private expandAlias(name: string, expansion: string, words: readonly ParsedWord[], frame: Frame): void {
    if (++this.aliasExpansions > MAX_ALIAS_EXPANSIONS) {
      this.addOpaque('limit', `more than ${MAX_ALIAS_EXPANSIONS} alias expansions`, frame.depth);
      this.emit(words, frame);
      return;
    }
    const origin = frame.origin;
    let text: string | undefined;
    if (origin && origin.words[0] === words[0]) {
      // The segment's own first word: rewrite its source text, so assignments and redirects stay where they were.
      let from = 0;
      for (const a of origin.assignments) {
        const k = origin.text.indexOf(a.raw, from);
        if (k >= 0) from = k + a.raw.length;
      }
      const k = origin.text.indexOf(words[0]!.raw, from);
      if (k >= 0) text = origin.text.slice(0, k) + expansion + origin.text.slice(k + words[0]!.raw.length);
    }
    text ??= [expansion, ...words.slice(1).map((w) => w.raw)].join(' ');
    const seen = new Set(frame.aliasSeen).add(name);
    // A rewritten text carries the segment's assignments again; `emit` keeps each name once.
    this.parsed(parseCommand(text), { ...frame, aliases: [...frame.aliases, name], aliasSeen: seen, shell: true });
  }

  // -------------------------------------------------------------------------
  // Wrappers
  // -------------------------------------------------------------------------

  private wrapper(program: string, words: readonly ParsedWord[], frame: Frame, unwraps: number): boolean {
    const specs = WRAPPERS_BY_PROGRAM.get(program);
    if (!specs) return false;
    let unknownGlobal: string[] = [];
    let globalEnd = 1;
    for (const spec of specs) {
      let start = 1;
      const globals: ReadOpt[] = [];
      const unknown: string[] = [];
      if (spec.subcommand) {
        // Global options may come before each subcommand word (`docker --context x compose -f a.yml exec web …`).
        const table = spec.globalOptions ? optionTable(spec.globalOptions) : EMPTY_TABLE;
        let matched = true;
        for (const word of spec.subcommand) {
          const g = readOptions(words, start, table);
          globals.push(...g.opts);
          unknown.push(...g.unknown);
          globalEnd = g.end;
          if (words[g.end]?.value !== word) {
            matched = false;
            break;
          }
          start = g.end + 1;
        }
        unknownGlobal = unknown;
        if (!matched) continue;
      }
      this.applyWrapper(spec, words, start, globals, unknown, frame, unwraps);
      return true;
    }
    // No subcommand matched. If an unknown global option may have hidden one (`docker --new-flag x exec c rm`), fail closed.
    if (unknownGlobal.length) {
      const subs = new Set(specs.flatMap((s) => s.subcommand ?? []));
      if (words.slice(globalEnd).some((w) => subs.has(w.value))) {
        this.addOpaque('wrapper-option', `${program}: unknown option ${unknownGlobal.join(', ')} before a subcommand that runs a command`, frame.depth);
      }
    }
    return false;
  }

  private applyWrapper(
    spec: WrapperSpec,
    words: readonly ParsedWord[],
    start: number,
    globals: readonly ReadOpt[],
    unknownGlobal: readonly string[],
    frame: Frame,
    unwraps: number,
  ): void {
    const table = optionTable(spec.options);
    const wantOperands = spec.operands ?? 0;
    const operands: ParsedWord[] = [];
    const env: string[] = [];
    const opts: ReadOpt[] = [...globals];
    const unknown: string[] = [...unknownGlobal];
    let dd = false;
    let i = start;
    for (; i < words.length; i++) {
      const w = words[i]!.value;
      if (!dd && w === '--') {
        dd = true;
        if (spec.inner === 'after-dashdash' || operands.length >= wantOperands) {
          i++;
          break;
        }
        continue;
      }
      const optionsAllowed = !dd && (operands.length === 0 || spec.optionsAfterOperands === true || spec.inner === 'shell-option');
      if (optionsAllowed && w.length > 1 && w.startsWith('-') && !(spec.name === 'env' && w === '-')) {
        const r = readOption(table, words, i, spec.numericOption === true);
        opts.push(...r.opts);
        unknown.push(...r.unknown);
        i = r.next;
        continue;
      }
      if (spec.name === 'env' && w === '-' && !dd) continue; // `env -` is `env -i`
      if (operands.length < wantOperands) {
        operands.push(words[i]!);
        continue;
      }
      // `runuser me -c 'cmd'` reads options past its user operand; `runuser -u me cmd` starts the command at `cmd`.
      const argvMode = spec.inner === 'shell-option' && spec.argvOptions !== undefined && opts.some((o) => spec.argvOptions!.includes(o.name));
      if ((spec.inner === 'shell-option' && !argvMode) || (spec.inner === 'after-dashdash' && !dd)) continue;
      if (spec.env && /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(w)) {
        const name = w.slice(0, w.search(/\+?=/));
        env.push(name);
        // `env PAGER='rm -rf ~' git log`: a variable whose value is a command the inner program runs.
        this.commandVariable(name, w.slice(w.indexOf('=') + 1), frame);
        continue;
      }
      break;
    }
    if (unknown.length && !spec.attachedValues) this.addOpaque('wrapper-option', `${spec.name}: unknown option ${unique(unknown).join(', ')}`, frame.depth);
    // `ssh -o ProxyCommand=…` (and LocalCommand, KnownHostsCommand) runs a command here, before any remote one.
    if (spec.name === 'ssh') {
      for (const o of opts) {
        const m = o.name === '-o' ? SSH_LOCAL_COMMAND_OPTIONS.exec(o.value ?? '') : null;
        if (m) this.shellString(m[2]!, { ...frame, wrappers: [...frame.wrappers, 'ssh -o'], wrapped: [...frame.wrapped, { name: 'ssh -o', argv: ['ssh', '-o', m[1]!] }] });
      }
    }

    const has = (names: readonly string[] | undefined): ReadOpt | undefined => (names ? opts.find((o) => names.includes(o.name)) : undefined);
    const remote = spec.remote ? remoteFor(spec.remote, operands[0]?.value ?? '', opts) : undefined;
    const wrapperArgv = words.slice(0, i).map((w) => w.value);
    const inner: Frame = {
      ...frame,
      wrappers: [...frame.wrappers, spec.name],
      wrapped: [...frame.wrapped, { name: spec.name, argv: wrapperArgv }],
      env: [...frame.env, ...env, ...dockerEnvNames(spec, opts)],
      ...(remote ? { remote } : {}),
      runtimeArgs: frame.runtimeArgs || spec.runtimeArgs === true,
    };
    const self = (): void => {
      this.emit(words, remote ? { ...frame, remote } : frame);
    };

    if (opts.some((o) => o.def?.noCommand)) return self();
    if (spec.noCommandOperands?.includes(words[i]?.value ?? '')) return self();
    const rest = words.slice(i);
    if (spec.inner === 'each-shell') {
      // `hyperfine --prepare 'make clean' 'make' 'make -j8'`: every shell option and every word is a command string.
      for (const o of opts) if (spec.shellOptions?.includes(o.name)) this.shellString(o.value ?? '', inner);
      if (!rest.length && !opts.some((o) => spec.shellOptions?.includes(o.name))) return self();
      for (const w of rest) this.shellString(w.value, inner);
      return;
    }
    const shellOpt = has(spec.shellOptions);
    if (shellOpt) return this.shellString(shellOpt.value ?? '', inner);
    if (spec.programOption) {
      // `swayantra copy terraform --terraform <program> -- <args>` runs `<program> plan … <args>`; with no `--`, no args.
      const program = optionWord(words, start, i, spec.programOption.option) ?? literalWord(spec.programOption.default);
      this.command([program, ...spec.programOption.args.map(literalWord), ...(dd ? rest : [])], inner, unwraps + 1, false);
      return;
    }
    if (spec.inner === 'shell-option' && !has(spec.argvOptions)) return self();
    if (spec.inner === 'after-dashdash' && !dd) return self();
    const joined = (spec.inner === 'joined-shell' && !has(spec.argvOptions)) || has(spec.shellModeOptions) !== undefined;
    if (joined) {
      if (!rest.length) return self();
      const plain = rest.map((w) => w.value).join(' ');
      if (!spec.windowsCommandLine) return this.shellString(plain, inner);
      // The line as the C runtime quoted it is what runs; the line unquoted is read too, in case the caller did not quote.
      const quoted = rest.map((w) => windowsQuote(w.value)).join(' ');
      this.shellString(quoted, inner);
      if (plain !== quoted) this.shellString(plain, inner);
      return;
    }
    const split = has(spec.splitStringOptions);
    let cmd: ParsedWord[] = [...rest];
    if (split) {
      const r = parseCommand(split.value ?? '');
      if (!r.ok || r.segments.length !== 1 || r.segments[0]!.redirects.length) {
        this.addOpaque('wrapper-option', `${spec.name} ${split.name}: a string it splits that the normaliser cannot read`, frame.depth);
        return self();
      }
      cmd = [...r.segments[0]!.words, ...rest];
    }
    // G-3: a container's entrypoint runs the words after the image (`docker run curlimages/curl -X POST …`).
    if (spec.containerImage) {
      const entry = has(['--entrypoint'])?.value ?? imageEntrypoint(operands[0]?.value ?? '');
      if (entry) cmd = [literalWord(entry), ...cmd];
    }
    if (!cmd.length) {
      if (!spec.defaultCommand) return self();
      cmd = spec.defaultCommand.map(literalWord);
    }
    if (spec.packageCommand) cmd[0] = { ...cmd[0]!, value: packageBin(cmd[0]!.value) };
    const aliasOk = frame.shell && (spec.name === 'sudo' || spec.name === 'doas');
    this.command(cmd, inner, unwraps + 1, aliasOk);
  }

  // -------------------------------------------------------------------------
  // Shells and interpreters
  // -------------------------------------------------------------------------

  /** `bash -c 'cmd'` (and `-lc`, `-ec`, `-o pipefail -c`, `fish --command=…`). Without `-c` (a script, stdin, a bare shell) it is a plain command. */
  private shell(program: string, words: readonly ParsedWord[], frame: Frame): boolean {
    let hasC = false;
    const strings: string[] = [];
    let i = 1;
    for (; i < words.length; i++) {
      const w = words[i]!.value;
      if (w === '--' || w === '-') {
        i++;
        break;
      }
      if (w.startsWith('--')) {
        const eq = w.indexOf('=');
        const name = eq < 0 ? w : w.slice(0, eq);
        const value = eq < 0 ? undefined : w.slice(eq + 1);
        if (name === '--command' || name === '--init-command') {
          const v = value ?? words[++i]?.value;
          if (v !== undefined) strings.push(v);
          if (name === '--command') hasC = true;
        } else if (SHELLS.longValueOptions.includes(name) && value === undefined) i++;
        continue;
      }
      if ((w.startsWith('-') || w.startsWith('+')) && w.length > 1) {
        for (const c of w.slice(1)) {
          if (c === 'c' && w[0] === '-') hasC = true;
          if (SHELLS.valueOptions.includes(c)) i++;
        }
        continue;
      }
      break;
    }
    if (!hasC && !strings.length) return false;
    if (hasC && !strings.length) {
      const s = words[i];
      if (!s) return false;
      strings.push(s.value);
      i++;
    }
    const inner: Frame = {
      ...frame,
      wrappers: [...frame.wrappers, program],
      wrapped: [...frame.wrapped, { name: program, argv: words.slice(0, i).map((w) => w.value) }],
    };
    for (const s of strings) this.shellString(s, inner);
    return true;
  }

  /**
   * `powershell -Command …`, `pwsh -c`, `-EncodedCommand`, `cmd /c …` (2b.1): the command they run is read in its
   * dialect one level deeper. `cmd /k` also stays open, so its segment is kept for the interactive rule. Other forms
   * (a script file, a command from input, an unknown parameter, no command) are a plain segment, which the `windowsShell` rule judges.
   */
  private windowsShell(program: string, words: readonly ParsedWord[], frame: Frame): boolean {
    const inv = windowsShellInvocation(program, words.slice(1).map((w) => w.value));
    if (!inv || inv.kind !== 'run') return false;
    // A value the calling shell expands first (`powershell -c "$X"`, PowerShell's `cmd /c $cmd`): the text the inner shell
    // reads is not the text written here. Read it as written, and the call is opaque.
    const computed = words.slice(1).find((w) => w.expansions.some((e) => e !== 'tilde'));
    if (computed) this.addOpaque('program-expansion', `${program} runs a command holding ${computed.raw.slice(0, 60)}, which is expanded before it starts`, frame.depth);
    const inner: Frame = {
      ...frame,
      wrappers: [...frame.wrappers, program],
      wrapped: [...frame.wrapped, { name: program, argv: words.slice(0, inv.consumed + 1).map((w) => w.value) }],
    };
    for (const text of inv.texts) this.windowsString(text, inv.dialect, inner);
    if (inv.stays) this.emit(words, frame);
    return true;
  }

  /** Read PowerShell or cmd text one level deeper and normalise what it runs. */
  private windowsString(text: string, dialect: WindowsDialect, frame: Frame): void {
    const depth = frame.depth + 1;
    if (depth > MAX_NORMALISE_DEPTH) {
      this.addOpaque('depth', `command strings are nested more than ${MAX_NORMALISE_DEPTH} levels deep`, frame.depth);
      return;
    }
    this.runtimeInput(text, frame, 'program-expansion', `a ${dialect} command`);
    const w = normaliseWindowsCommand(text, dialect);
    if (!w.ok) {
      this.addOpaque('parse', `a nested ${dialect} command does not parse: ${w.error}`, frame.depth);
      return;
    }
    for (const o of w.opaque) this.addOpaque('windows', o, depth);
    this.parsed(w.parse, { ...frame, depth, shell: false });
  }

  /** `python -c`, `node -e`, `ruby -e`, `perl -e`: the interpreter is a segment, and each shell-out in its code is one more. */
  private interpreter(spec: InterpreterSpec, program: string, words: readonly ParsedWord[], frame: Frame): boolean {
    const codes: string[] = [];
    let i = 1;
    if (spec.codeSubcommand) {
      while (i < words.length && words[i]!.value.startsWith('-')) i++;
      if (words[i]?.value === spec.codeSubcommand && words[i + 1]) codes.push(words[i + 1]!.value);
    } else {
      outer: for (; i < words.length; i++) {
        const w = words[i]!.value;
        if (w === '--' || w === '-' || !w.startsWith('-') || w.length < 2) break;
        if (w.startsWith('--')) {
          const eq = w.indexOf('=');
          const name = eq < 0 ? w : w.slice(0, eq);
          if (spec.codeLong.includes(name)) {
            const v = eq < 0 ? words[++i]?.value : w.slice(eq + 1);
            if (v !== undefined) codes.push(v);
          } else if (spec.valueLong.includes(name) && eq < 0) i++;
          continue;
        }
        for (let j = 1; j < w.length; j++) {
          const c = w[j]!;
          if (spec.codeShort.includes(c)) {
            const rest = w.slice(j + 1);
            // `node -pe 'code'`: the rest of the cluster is more code flags, so the code is the next word.
            const attached = rest !== '' && ![...rest].every((r) => spec.codeShort.includes(r));
            const v = attached ? rest : words[++i]?.value;
            if (v !== undefined) codes.push(v);
            break;
          }
          if (spec.valueShort.includes(c)) {
            if (w.slice(j + 1) === '') i++;
            break;
          }
          if (spec.optionalShort.includes(c)) break;
          if (spec.stopShort.includes(c)) break outer;
        }
      }
    }
    const code = codes.length ? (spec.joinCode ? codes.join('\n') : codes[codes.length - 1]!) : '';
    this.emit(words, frame, code);
    if (!codes.length) return true;
    for (const c of codes) this.runtimeInput(c, frame, 'inline-code', `${program} code`);
    const depth = frame.depth + 1;
    if (depth > MAX_NORMALISE_DEPTH) {
      this.addOpaque('depth', `inline code is nested more than ${MAX_NORMALISE_DEPTH} levels deep`, frame.depth);
      return true;
    }
    this.inline(spec.language, code, {
      ...frame,
      depth,
      shell: false,
      wrappers: [...frame.wrappers, program],
      wrapped: [...frame.wrapped, { name: program, argv: words.slice(0, Math.min(i + 1, words.length)).map((w) => w.value) }],
    });
    return true;
  }

  /** Scan inline code at `frame.depth` and normalise what it runs. */
  private inline(language: InlineLanguage, code: string, frame: Frame): void {
    const scan = scanInlineCode(language, code);
    for (const u of scan.unresolved) this.addOpaque('inline-code', u, frame.depth);
    for (const s of scan.shellOuts) {
      if (s.kind === 'shell') this.shellString(s.command, frame);
      else if (s.kind === 'argv') {
        if (s.argv.length) this.command(s.argv.map(literalWord), frame, 0, false);
      } else if (s.kind === 'delete') {
        // A delete through the language's API is the `rm` it equals, so the path rules and `fs.delete-recursive` judge it.
        const flags = s.recursive ? ['-r', '-f', '--'] : ['-f', '--'];
        const targets = s.targets.map((t) => (t === null ? computedWord(s.via) : literalWord(t)));
        this.command([literalWord('rm'), ...flags.map(literalWord), ...targets], frame, 0, false);
      } else {
        const depth = frame.depth + 1;
        if (depth > MAX_NORMALISE_DEPTH) this.addOpaque('depth', `inline code is nested more than ${MAX_NORMALISE_DEPTH} levels deep`, frame.depth);
        else this.inline(language, s.code, { ...frame, depth });
      }
    }
  }

  // -------------------------------------------------------------------------
  // find and git
  // -------------------------------------------------------------------------

  /** `find` is a command (`-delete`, `-fprint`) and a wrapper: each `-exec`/`-execdir`/`-ok`/`-okdir` clause runs a command. */
  private find(words: readonly ParsedWord[], frame: Frame, unwraps: number): void {
    this.emit(words, frame);
    for (let i = 1; i < words.length; i++) {
      if (!EXEC_PRIMARIES.has(words[i]!.value)) continue;
      let j = i + 1;
      for (; j < words.length; j++) {
        const v = words[j]!.value;
        if (v === ';' || (v === '+' && words[j - 1]?.value === '{}')) break;
      }
      const cmd = words.slice(i + 1, j);
      if (cmd.length) {
        this.command(cmd, {
          ...frame,
          wrappers: [...frame.wrappers, 'find'],
          wrapped: [...frame.wrapped, { name: 'find', argv: words.slice(0, i + 1).map((w) => w.value) }],
          runtimeArgs: true,
        }, unwraps + 1, false);
      }
      i = j;
    }
  }

  private git(words: readonly ParsedWord[], frame: Frame, unwraps: number): void {
    const inlineAliases = new Map<string, string>();
    const configCommands: string[] = [];
    let i = 1;
    for (; i < words.length; i++) {
      const w = words[i]!.value;
      if (w === '-c' || (/^-c./.test(w) && !w.startsWith('--'))) {
        const kv = w === '-c' ? words[++i]?.value ?? '' : w.slice(2);
        const eq = kv.indexOf('=');
        const key = (eq < 0 ? kv : kv.slice(0, eq)).toLowerCase();
        const value = eq < 0 ? '' : kv.slice(eq + 1);
        if (key.startsWith('alias.')) inlineAliases.set(key.slice('alias.'.length), value);
        else if (GIT_COMMAND_CONFIG.test(key) && !GIT_BOOLEAN.test(value) && !(key.startsWith('credential.') && !value.startsWith('!'))) configCommands.push(value.replace(/^!/, ''));
        continue;
      }
      if (GIT_GLOBAL_VALUE.has(w)) {
        i++;
        continue;
      }
      if (w.startsWith('-')) continue;
      break;
    }
    const sub = words[i]?.value ?? '';
    const gitFrame = (name: string, upTo: number): Frame => ({
      ...frame,
      wrappers: [...frame.wrappers, name],
      wrapped: [...frame.wrapped, { name, argv: words.slice(0, upTo).map((w) => w.value) }],
    });
    let bangAlias: { text: string; frame: Frame } | undefined;
    const subKey = sub.toLowerCase();
    if (sub && !GIT_BUILTINS.has(sub) && !frame.aliasSeen.has(`git:${subKey}`)) {
      const own = this.ctx.gitAliases;
      const fromCtx = own ? (Object.prototype.hasOwnProperty.call(own, sub) ? own[sub] : Object.prototype.hasOwnProperty.call(own, subKey) ? own[subKey] : undefined) : undefined;
      const expansion = inlineAliases.get(subKey) ?? fromCtx;
      if (expansion !== undefined) {
        const seen = new Set(frame.aliasSeen).add(`git:${subKey}`);
        const aliased: Frame = { ...frame, aliases: [...frame.aliases, `git:${sub}`], aliasSeen: seen };
        if (expansion.startsWith('!')) {
          // git runs `sh -c '<alias> "$@"'` with the remaining arguments.
          const text = [expansion.slice(1), ...words.slice(i + 1).map((w) => quoteArg(w.value))].join(' ');
          bangAlias = { text, frame: { ...gitFrame('git alias', i + 1), aliases: aliased.aliases, aliasSeen: seen } };
        } else {
          const r = parseCommand(expansion);
          if (!r.ok || r.segments.length !== 1) {
            this.addOpaque('parse', `git alias ${sub} does not parse as one command`, frame.depth);
          } else if (++this.aliasExpansions > MAX_ALIAS_EXPANSIONS) {
            this.addOpaque('limit', `more than ${MAX_ALIAS_EXPANSIONS} alias expansions`, frame.depth);
          } else {
            // The expanded command is read again from the top, `-c` settings included.
            return this.git([...words.slice(0, i), ...r.segments[0]!.words.map((w) => ({ ...w, expansions: [], glob: false })), ...words.slice(i + 1)], aliased, unwraps + 1);
          }
        }
      }
    }

    this.emit(words, frame);
    if (configCommands.length) {
      const f = gitFrame('git', i);
      for (const c of configCommands) this.shellString(c, f);
    }
    if (bangAlias) return this.shellString(bangAlias.text, bangAlias.frame);
    // git commands that run other commands.
    const rest = words.slice(i + 1);
    const values = rest.map((w) => w.value);
    if (sub === 'submodule') {
      const k = values.indexOf('foreach');
      if (k >= 0) {
        let j = k + 1;
        while (j < values.length && values[j]!.startsWith('-')) j++;
        if (j < values.length) this.shellString(values.slice(j).join(' '), gitFrame('git submodule foreach', i + 1 + j));
      }
    } else if (sub === 'bisect' && values[0] === 'run' && values.length > 1) {
      this.command(rest.slice(1), gitFrame('git bisect run', i + 2), unwraps + 1, false);
    } else if (GIT_FILTER_OPTIONS[sub]) {
      const names = GIT_FILTER_OPTIONS[sub]!;
      for (let k = 0; k < values.length; k++) {
        const v = values[k]!;
        const eq = v.indexOf('=');
        const name = eq < 0 ? v : v.slice(0, eq);
        if (v.startsWith('--') && names.includes(name)) {
          const cmd = eq < 0 ? values[++k] : v.slice(eq + 1);
          if (cmd !== undefined) this.shellString(cmd, gitFrame(`git ${sub}`, i + 1));
        } else if (!v.startsWith('--') && v.startsWith('-') && names.includes('-x')) {
          // a short cluster such as `-ix 'cmd'` or `-x'cmd'`
          const x = v.indexOf('x');
          if (x > 0) {
            const cmd = v.slice(x + 1) || values[++k];
            if (cmd !== undefined) this.shellString(cmd, gitFrame(`git ${sub}`, i + 1));
          }
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

interface ReadOpt {
  name: string;
  value?: string;
  def?: OptionDef;
}

const EMPTY_TABLE: OptionTable = new Map();

/** Read one option word (a long option or a short cluster) at `i`. `next` is the last index it used. */
function readOption(table: OptionTable, words: readonly ParsedWord[], i: number, numeric: boolean): { opts: ReadOpt[]; unknown: string[]; next: number } {
  const w = words[i]!.value;
  const last = words.length - 1;
  if (w.startsWith('--')) {
    const eq = w.indexOf('=');
    const name = eq < 0 ? w : w.slice(0, eq);
    const def = table.get(name);
    if (!def) return { opts: [{ name, ...(eq < 0 ? {} : { value: w.slice(eq + 1) }) }], unknown: [name], next: i };
    // An option with more than one value (`bwrap --bind SRC DEST`) takes the rest as the next words.
    const more = def.value ? def.count - 1 : 0;
    if (eq >= 0) return { opts: [{ name, value: w.slice(eq + 1), def }], unknown: [], next: Math.min(i + more, last) };
    if (def.value) return { opts: [{ name, value: words[i + 1]?.value ?? '', def }], unknown: [], next: Math.min(i + 1 + more, last) };
    return { opts: [{ name, def }], unknown: [], next: i };
  }
  if (numeric && /^-\d+$/.test(w)) return { opts: [{ name: '-n', value: w.slice(1), def: table.get('-n') }], unknown: [], next: i };
  const opts: ReadOpt[] = [];
  const unknown: string[] = [];
  let next = i;
  for (let j = 1; j < w.length; j++) {
    const name = `-${w[j]}`;
    const def = table.get(name);
    if (!def) unknown.push(name);
    if (def?.value) {
      const rest = w.slice(j + 1);
      const more = def.count - 1;
      if (rest !== '') {
        opts.push({ name, value: rest, def });
        next = Math.min(i + more, last);
      } else {
        opts.push({ name, value: words[i + 1]?.value ?? '', def });
        next = Math.min(i + 1 + more, last);
      }
      break;
    }
    if (def?.optional) {
      opts.push({ name, value: w.slice(j + 1), def });
      break;
    }
    opts.push({ name, ...(def ? { def } : {}) });
  }
  return { opts, unknown, next };
}

/** Read options from `start` up to the first operand (or `--`). `end` is the index of that operand. An unknown option is taken to have no value. */
function readOptions(words: readonly ParsedWord[], start: number, table: OptionTable): { opts: ReadOpt[]; unknown: string[]; end: number } {
  const opts: ReadOpt[] = [];
  const unknown: string[] = [];
  let i = start;
  for (; i < words.length; i++) {
    const w = words[i]!.value;
    if (w === '--' || !w.startsWith('-') || w.length < 2) break;
    const r = readOption(table, words, i, false);
    opts.push(...r.opts);
    unknown.push(...r.unknown);
    i = r.next;
  }
  return { opts, unknown, end: i };
}

function remoteFor(via: 'ssh' | 'docker' | 'kubectl', operand: string, opts: readonly ReadOpt[]): RemoteTarget {
  const value = (...names: string[]): string => {
    for (let k = opts.length - 1; k >= 0; k--) if (names.includes(opts[k]!.name)) return opts[k]!.value ?? '';
    return '';
  };
  if (via === 'ssh') {
    const at = operand.lastIndexOf('@');
    const target = (at < 0 ? operand : operand.slice(at + 1)).replace(/^ssh:\/\/(?:[^@/]*@)?/, '');
    return { via, target, user: at < 0 ? value('-l') : operand.slice(0, at).replace(/^ssh:\/\//, ''), context: '', namespace: '' };
  }
  if (via === 'docker') return { via, target: operand, user: value('-u', '--user'), context: value('--context', '-c', '-H', '--host'), namespace: '' };
  return { via, target: operand, user: '', context: value('--context'), namespace: value('-n', '--namespace') };
}

function dockerEnvNames(spec: WrapperSpec, opts: readonly ReadOpt[]): string[] {
  if (spec.remote !== 'docker') return [];
  return opts.filter((o) => (o.name === '-e' || o.name === '--env') && o.value).map((o) => o.value!.split('=')[0]!);
}

// ---------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------

interface SplitArgs {
  args: string[];
  flags: string[];
  operands: string[];
  optionValues: OptionValue[];
  subcommand: string;
}

const NO_SPLIT: FlagSpec = { noSplit: true };

/**
 * Split and canonicalise a program's arguments with its `FlagSpec`. Without
 * a spec nothing is split: a dash word is a flag (its `--name=value` value
 * recorded), everything else an operand, options anywhere before `--`.
 */
export function splitFlags(argv: readonly string[], spec: FlagSpec | undefined): SplitArgs {
  const args: string[] = [];
  const flags = new Set<string>();
  const operands: string[] = [];
  const optionValues: OptionValue[] = [];
  const sub: string[] = [];
  let cur: FlagSpec = spec ?? NO_SPLIT;
  /** Tables whose options also apply below their subcommand (`inherit`). */
  const inherited: FlagSpec[] = [];
  let stop = false;
  const all = (): FlagSpec[] => [cur, ...inherited];
  const canon = (f: string): string[] => {
    for (const s of all()) {
      const c = s.canonical?.[f];
      if (c !== undefined) return typeof c === 'string' ? [c] : [...c];
    }
    return [f];
  };
  const longTakesValue = (name: string): boolean => all().some((s) => s.longValue?.includes(name));
  /**
   * The long option(s) a written `--name` is: itself when a table names it
   * exactly, else every known long option it is a prefix of (GNU
   * `getopt_long` and git accept an unambiguous prefix; an ambiguous one is
   * reported as all of them), else itself.
   */
  const longNames = (written: string): string[] => {
    const tables = all();
    if (spec?.abbrev === false || tables.some((s) => s.abbrev === false)) return [written];
    const known = new Set<string>();
    for (const s of tables) {
      for (const [k, v] of Object.entries(s.canonical ?? {})) {
        if (k.startsWith('--')) known.add(k);
        for (const c of typeof v === 'string' ? [v] : v) if (c.startsWith('--')) known.add(c);
      }
      for (const l of s.longValue ?? []) if (l.startsWith('--')) known.add(l);
      for (const l of s.long ?? []) known.add(l);
    }
    if (known.has(written)) return [written];
    const hits = [...known].filter((k) => k.startsWith(written)).sort();
    return hits.length ? hits : [written];
  };
  const shortTakesValue = (c: string): boolean => all().some((s) => s.value?.includes(c));
  const addFlag = (f: string, value?: string): void => {
    const names = canon(f);
    for (const n of names) flags.add(n);
    if (value !== undefined) optionValues.push({ flag: names[0]!, value });
  };

  for (let i = 0; i < argv.length; i++) {
    let w = argv[i]!;
    if (stop) {
      args.push(w);
      operands.push(w);
      continue;
    }
    if (w === '--') {
      stop = true;
      args.push(w);
      continue;
    }
    if (i === 0 && cur.bundledFirst && /^[A-Za-z]+$/.test(w)) w = `-${w}`;
    if (w.startsWith('--') && w.length > 2) {
      const eq = w.indexOf('=');
      const names = longNames(eq < 0 ? w : w.slice(0, eq));
      args.push(w);
      if (eq >= 0) for (const name of names) addFlag(name, w.slice(eq + 1));
      else if (spec && names.every((name) => longTakesValue(name)) && i + 1 < argv.length) {
        // An ambiguous prefix takes the next word only when every option it could be does (over-reporting operands).
        const v = argv[++i]!;
        args.push(v);
        for (const name of names) addFlag(name, v);
      } else for (const name of names) addFlag(name);
      continue;
    }
    if (w.startsWith('-') && w.length > 1) {
      if (all().some((s) => s.numeric) && /^-\d+$/.test(w)) {
        args.push(w);
        flags.add(w);
        continue;
      }
      if (cur.noSplit || !spec) {
        const eq = w.indexOf('=');
        const name = eq < 0 ? w : w.slice(0, eq);
        args.push(w);
        if (eq >= 0) addFlag(name, w.slice(eq + 1));
        else if (spec && longTakesValue(name) && i + 1 < argv.length) {
          const v = argv[++i]!;
          args.push(v);
          addFlag(name, v);
        } else addFlag(name);
        continue;
      }
      if (cur.clusterChars && ![...w.slice(1)].every((c) => cur.clusterChars!.includes(c))) {
        args.push(w);
        operands.push(w);
        continue;
      }
      for (let j = 1; j < w.length; j++) {
        const c = w[j]!;
        const f = `-${c}`;
        if (shortTakesValue(c)) {
          const rest = w.slice(j + 1);
          args.push(f);
          if (rest !== '') {
            args.push(rest);
            addFlag(f, rest);
          } else if (i + 1 < argv.length) {
            const v = argv[++i]!;
            args.push(v);
            addFlag(f, v);
          } else addFlag(f);
          break;
        }
        if (all().some((s) => s.optional?.includes(c))) {
          const rest = w.slice(j + 1);
          args.push(f + rest);
          addFlag(f, rest === '' ? undefined : rest);
          break;
        }
        args.push(f);
        addFlag(f);
      }
      continue;
    }
    args.push(w);
    if (cur.subcommands) {
      const name = cur.subcommandAliases?.[w] ?? w;
      sub.push(name);
      if (cur.inherit) inherited.unshift(cur);
      cur = cur.subcommands[name] ?? NO_SPLIT;
      continue;
    }
    operands.push(w);
    if (cur.posix) stop = true;
  }
  return { args, flags: [...flags].sort(), operands, optionValues, subcommand: sub.join(' ') };
}

const EXEC_PRIMARIES = new Set(['-exec', '-execdir', '-ok', '-okdir']);

/** `find`'s arguments: leading options, starting points, then an expression of single-dash primaries. `-exec` clauses are left to the walk. */
function findArgs(argv: readonly string[]): SplitArgs {
  const flags = new Set<string>();
  const operands: string[] = [];
  const optionValues: OptionValue[] = [];
  let i = 0;
  // Leading options: -H, -L, -P, -D debugopts, -Olevel.
  for (; i < argv.length; i++) {
    const w = argv[i]!;
    if (w === '-H' || w === '-L' || w === '-P' || /^-O\d*$/.test(w)) flags.add(w);
    else if (w === '-D') {
      flags.add(w);
      i++;
    } else break;
  }
  for (; i < argv.length; i++) {
    const w = argv[i]!;
    if (w.startsWith('-') || w === '(' || w === ')' || w === '!' || w === ',') break;
    operands.push(w);
  }
  for (; i < argv.length; i++) {
    const w = argv[i]!;
    if (EXEC_PRIMARIES.has(w)) {
      flags.add(w);
      let j = i + 1;
      for (; j < argv.length; j++) if (argv[j] === ';' || (argv[j] === '+' && argv[j - 1] === '{}')) break;
      i = j;
      continue;
    }
    if (w.startsWith('-') && w.length > 1) {
      flags.add(w);
      if (FIND_VALUE_PRIMARIES.has(w) && i + 1 < argv.length) optionValues.push({ flag: w, value: argv[++i]! });
    }
  }
  return { args: [...argv], flags: [...flags].sort(), operands, optionValues, subcommand: '' };
}

const FIND_VALUE_PRIMARIES = new Set([
  '-name', '-iname', '-path', '-ipath', '-wholename', '-iwholename', '-regex', '-iregex', '-type', '-xtype', '-maxdepth', '-mindepth',
  '-mtime', '-atime', '-ctime', '-mmin', '-amin', '-cmin', '-newer', '-anewer', '-cnewer', '-user', '-group', '-uid', '-gid', '-perm',
  '-size', '-links', '-inum', '-samefile', '-fstype', '-printf', '-fprint', '-fprint0', '-fls', '-lname', '-ilname', '-used', '-context',
]);

// ---------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------

const GIT_GLOBAL_VALUE = new Set(['-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--attr-source']);

/** Config keys whose value git runs as a shell command (`git -c core.pager='…' log`). */
const GIT_COMMAND_CONFIG =
  /^(?:core\.(?:sshcommand|pager|editor|fsmonitor|askpass)|sequence\.editor|diff\.external|pager\..+|gpg\.program|gpg\.[a-z0-9]+\.program|filter\..+\.(?:clean|smudge|process)|diff\..+\.(?:textconv|command)|merge\..+\.driver|uploadpack\.packobjectshook|credential\.helper|credential\..+\.helper|interactive\.difffilter)$/;
const GIT_BOOLEAN = /^(?:|true|false|yes|no|on|off|0|1)$/i;

/** Options of git subcommands whose value is a shell command. */
const GIT_FILTER_OPTIONS: Readonly<Record<string, readonly string[]>> = {
  rebase: ['--exec', '-x'],
  'filter-branch': ['--tree-filter', '--index-filter', '--msg-filter', '--env-filter', '--commit-filter', '--parent-filter', '--tag-name-filter', '--setup'],
  difftool: ['--extcmd', '-x'],
};

/** git's own commands: an alias with one of these names is ignored by git, so it is not expanded. */
const GIT_BUILTINS = new Set(
  (
    'add am annotate apply archive backfill bisect blame branch bugreport bundle cat-file check-attr check-ignore check-mailmap check-ref-format ' +
    'checkout checkout-index cherry cherry-pick citool clean clone column commit commit-graph commit-tree config count-objects credential ' +
    'describe diagnose diff diff-files diff-index diff-tree difftool fast-export fast-import fetch fetch-pack filter-branch fmt-merge-msg ' +
    'for-each-ref for-each-repo format-patch fsck gc get-tar-commit-id grep gui hash-object help hook index-pack init instaweb interpret-trailers ' +
    'log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base merge-file merge-index merge-tree mergetool mktag mktree ' +
    'multi-pack-index mv name-rev notes pack-objects pack-refs prune prune-packed pull push range-diff read-tree rebase reflog refs remote repack ' +
    'replace replay request-pull rerere reset restore rev-list rev-parse revert rm send-email send-pack shortlog show show-branch show-index ' +
    'show-ref sparse-checkout stash status stripspace submodule switch symbolic-ref tag unpack-objects update-index update-ref update-server-info ' +
    'upload-pack var verify-commit verify-pack verify-tag version whatchanged worktree write-tree'
  ).split(' '),
);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * The program's file name, lower-cased, without a Windows `.exe` or `.com`
 * suffix: `/usr/bin/RM`, `C:\Tools\rm` and `rm.exe` give `rm`, so Git Bash's
 * `bash.exe -c '…'` is a shell like `bash -c '…'`.
 */
export function programName(word: string): string {
  const base = word.replace(/[\\/]+$/, '').replace(/^.*[\\/]/, '');
  const name = (base || word).toLowerCase();
  const stripped = name.replace(/\.(?:exe|com)$/, '');
  return stripped || name;
}

/** The bin a package spec runs: `prisma@5.1.0` gives `prisma`, `@railway/cli` gives `railway`, `@scope/tool@1` gives `tool`. URLs and git specs stay as written. */
export function packageBin(spec: string): string {
  if (/^(?:[a-z+]+:|\.{0,2}\/)/i.test(spec) || spec.includes('://')) return spec;
  const m = /^(@[^/@]+\/)?([^@]+)(?:@.*)?$/.exec(spec);
  if (!m) return spec;
  const scope = m[1];
  const name = m[2]!;
  const known = SCOPED_BINS[`${scope ?? ''}${name}`];
  if (known) return known;
  if (scope && (name === 'cli' || name === 'cli-bin')) return scope.slice(1, -1);
  return name;
}

/** Scoped packages whose bin is not the package's own name. */
const SCOPED_BINS: Readonly<Record<string, string>> = {
  '@anthropic-ai/claude-code': 'claude',
  '@openai/codex': 'codex',
  '@google/gemini-cli': 'gemini',
  '@github/copilot': 'copilot',
  '@nestjs/cli': 'nest',
  '@angular/cli': 'ng',
  '@vue/cli': 'vue',
  '@sentry/cli': 'sentry-cli',
  '@aws-amplify/cli': 'amplify',
  '@swayantra/cli': 'swayantra',
  '@governagents/cli': 'governagents',
  '@prisma/cli': 'prisma',
};

/** The word that gave `option` its value between `start` and `end` (`--opt value` or `--opt=value`), expansions kept. */
function optionWord(words: readonly ParsedWord[], start: number, end: number, option: string): ParsedWord | null {
  let found: ParsedWord | null = null;
  for (let k = start; k < end; k++) {
    const w = words[k]!;
    if (w.value === option && k + 1 < end) found = words[k + 1]!;
    else if (w.value.startsWith(`${option}=`)) found = { ...w, value: w.value.slice(option.length + 1) };
  }
  return found;
}

function literalWord(v: string): ParsedWord {
  return { raw: quoteArg(v), value: v, expansions: [], quoted: false, glob: false };
}

/** An argument as the C runtime quotes it on a Windows command line: wrapped in `"` only when it has a blank or a `"`. */
function windowsQuote(v: string): string {
  if (v !== '' && !/[\s"]/.test(v)) return v;
  return `"${v.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
}

/** A word whose value inline code computes at run time (`shutil.rmtree(os.path.expanduser('~'))`): an unresolved target. */
function computedWord(via: string): ParsedWord {
  const v = `\${${via.replace(/[^A-Za-z0-9_]/g, '_')}_target}`;
  return { raw: `"${v}"`, value: v, expansions: ['parameter'], quoted: true, glob: false };
}

function unique(xs: readonly string[]): string[] {
  return [...new Set(xs)];
}
