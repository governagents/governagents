/**
 * The PowerShell reader of the Windows normaliser.
 *
 * `readPowerShell(text, builder)` reads PowerShell text the way PowerShell's
 * parser splits it (about_Parsing, about_Quoting_Rules, about_Operators,
 * about_Redirection, about_Splatting, about_Parameters, the language
 * specification's lexical grammar) and adds every command that can run to
 * `builder` as a segment whose words are the command's POSIX equivalent, so
 * to 2.2 judge it like a POSIX command:
 *
 *   - **Cmdlets that touch files, processes and services are bound like
 *     PowerShell binds them** (named parameters by exact name, alias or
 *     unique prefix, then positions; `-Name:value`; switches with `:$false`;
 *     `--` ends the parameters) and read as their POSIX equivalents:
 *     `Remove-Item -Recurse -Force x` is `rm -r -f -- x`, `Move-Item * dest`
 *     is `mv -- * dest`, `Get-Content x` is `cat -- x`, `Set-Content`,
 *     `Add-Content`, `Out-File` and `Clear-Content` are `tee`, `New-Item` is
 *     `tee`, `touch`, `mkdir` or (`-ItemType SymbolicLink`/`Junction`/
 *     `HardLink`) `ln -s`, `Stop-Process` is `pkill`/`kill`,
 *     `Stop-Service` and `Set-Service` are `systemctl`, `Set-Acl` is `chmod`
 *     (review), `Invoke-WebRequest` and `Invoke-RestMethod`
 *     are `curl`, `Start-Process` runs its
 *     `-FilePath` with its `-ArgumentList`, `Invoke-Expression` of a literal
 *     string is read as PowerShell and of anything else is `eval` (opaque).
 *     `Invoke-CimMethod` and `Invoke-WmiMethod` of `Win32_Process.Create`
 *     with a literal command line run that command line; any other method is
 *     an opaque reason. `Invoke-Item` of an `.exe` runs it, of a directory or
 *     a document (`README.md`) stays `invoke-item`, and of anything else (a
 *     script, a shortcut, a computed or wildcard path) is an opaque reason.
 *     Their built-in aliases (`rm`, `del`, `rd`, `rmdir`, `ri`, `erase`,
 *     `mv`, `move`, `cat`, `gc`, `type`, `iex`, `ii`, `icim`, `iwmi`, `kill`,
 *     …) are the cmdlets.
 *     `-Path` takes wildcards (`*`, `?`, `[…]`) even when quoted;
 *     `-LiteralPath` never does.
 *   - **What a cmdlet reads from the pipeline is a run-time argument**
 *     (`… | Remove-Item -Recurse` is `xargs rm -r`), so its targets are
 *     unresolved.
 *   - **Code runs where it is written down**: script blocks (`{ … }`, also as
 *     an argument to `ForEach-Object`, `Invoke-Command`, `Start-Job`),
 *     subexpressions (`$(…)`, `@(…)`, `(…)`), hashtable values, the bodies
 *     of `if`, `foreach`, `for`, `while`, `do`, `switch`, `try`/`catch`/
 *     `finally`, `trap` and `function`, and the right side of an
 *     assignment are all read as commands, which over-reports a block that
 *     never runs.
 *   - **A value nobody can know is a variable**: `$x`, `$(…)`, a script
 *     block and a splatted `@args` give computed words, so a target holding
 *     one is unresolved and a computed command (`& $x`) is opaque.
 *     `$env:USERPROFILE`, `$HOME` and `~` are the profile (`windows-paths.ts`).
 *   - **Redirections write files**: `>`, `>>`, `2>`, `*>` (also after an
 *     expression, `'{}' > .claude\settings.json`); `$null` discards; `<` is
 *     reserved (a parse failure).
 *
 * Anything it does not read is never a silent pass: a parse failure (an
 * unterminated string or block, `<`, nesting past 64 levels) makes the whole
 * text opaque; an unknown or ambiguous parameter of a modelled cmdlet, a
 * splatted one, a .NET method call outside a short list of pure ones
 * (`[IO.File]::Delete(…)`, `(New-Object Net.WebClient).DownloadString(…)`),
 * dot-sourcing, a script file (`.\x.ps1`, `.bat`, `.cmd`), a method
 * `Invoke-CimMethod`/`Invoke-WmiMethod` runs, what `Invoke-Item` opens by
 * association and the statements it does not read (`class`, `enum`, `using`,
 * `data`, `configuration`, …) add an opaque reason (`builder.opaque`). A
 * command it does not model is kept as written (program lower-cased by the
 * normaliser), so it raises no risk id unless 2.2's rules know it; an `Invoke-*` cmdlet it does not model is opaque
 * (`classify-command.ts`).
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import type { ParsedWord, SegmentContext, SegmentRedirect } from './parse';
import { MAX_WINDOWS_NESTING, SegmentBuilder, WindowsParseError, computedWord, discards, literalWord, redirect, splitWindowsCommandLine, type SegmentPlacement } from './windows-native';
import { DQ, SQ, WS, hashtableString, invokeItemKind, isNl } from './powershell-text';

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

interface PsValue {
  /** The value; computed parts kept with their `$` (`$env:USERPROFILE\x`, `$(…)`). */
  text: string;
  computed: boolean;
  kind: 'parameter' | 'command';
  quoted: boolean;
  /** Holds `*`, `?` or `[` outside computed parts: a wildcard where a parameter takes one. */
  wild: boolean;
  splat?: boolean;
  list?: PsValue[];
  /** A hashtable's text as written (`@{ … }`), for the one key a cmdlet reads from it (`Invoke-CimMethod -Arguments`). */
  source?: string;
}

interface PsArg {
  raw: string;
  param?: { name: string; attached?: PsValue };
  value?: PsValue;
  endOfParams?: boolean;
}

const DASH = /[-–—―]/;
const ESCAPES: Readonly<Record<string, string>> = { n: '\n', t: '\t', r: '\r', '0': '\0', a: '\x07', b: '\b', e: '\x1b', f: '\f', v: '\v' };

/** A parent index the command that holds a subexpression fills in once it is added. */
const PENDING_PARENT = -2;

/** Statements whose parts are conditions and blocks: every part is read as code. */
const CONTROL = new Set(['if', 'elseif', 'else', 'while', 'for', 'foreach', 'switch', 'do', 'until', 'try', 'catch', 'finally', 'trap', 'begin', 'process', 'end', 'clean', 'dynamicparam']);
const FUNCTIONS = new Set(['function', 'filter', 'workflow']);
const PIPELINE_KEYWORDS = new Set(['return', 'throw', 'exit']);
const JUMPS = new Set(['break', 'continue']);
/** Statements this reader does not read: an opaque reason, and their blocks are still read as code. */
const UNREAD = new Set(['class', 'enum', 'using', 'data', 'configuration', 'parallel', 'sequence', 'inlinescript']);
const KEYWORDS = new Set([...CONTROL, ...FUNCTIONS, ...PIPELINE_KEYWORDS, ...JUMPS, ...UNREAD, 'param']);

/**
 * .NET methods that only compute a value (strings, paths, collections,
 * conversions). Any other method call (`Delete`, `Move`, `WriteAllText`,
 * `Start`, `Kill`, `DownloadString`, `Invoke`, …) is an opaque reason.
 */
const PURE_METHODS = new Set(
  (
    'tostring trim trimstart trimend split replace tolower toupper tolowerinvariant toupperinvariant substring contains startswith endswith ' +
    'indexof lastindexof indexofany padleft padright equals gethashcode gettype compareto format join concat insert normalize ' +
    'toarray tochararray getenumerator add where foreach count getvalue getlength parse tryparse combine getfilename getdirectoryname ' +
    'getextension getfilenamewithoutextension getfullpath getpathroot gettemppath getfolderpath getenvironmentvariable exists ' +
    'tobase64string frombase64string getstring getbytes tojson tostringbase64 round floor ceiling abs max min pow sqrt now utcnow ' +
    'adddays addhours addminutes addseconds tounixtimeseconds newguid isnullorempty isnullorwhitespace matches match ismatch escape unescape'
  ).split(' '),
);

const NUMBER = /^(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)(?:kb|mb|gb|tb|pb|[dlu]|ul)?(?=[\s;|)}&,]|$)/i;

function nested(place: SegmentPlacement, context: SegmentContext): SegmentPlacement {
  return { nesting: place.nesting + 1, context, parent: context === 'command-substitution' ? PENDING_PARENT : -1 };
}

// ---------------------------------------------------------------------------
// Cmdlets
// ---------------------------------------------------------------------------

interface ParamDef {
  name: string;
  aliases: readonly string[];
  position?: number;
  switch: boolean;
  /** A path parameter that takes wildcards (`-Path`). */
  wildcard: boolean;
}

/**
 * Parameters in a compact form: `name|alias…`, then `@N` for a position, then
 * `=` (takes a value) or `!` (a switch), then `~` for a path that takes
 * wildcards. Lists follow each cmdlet's Microsoft Learn reference page.
 */
function params(spec: string): ParamDef[] {
  return spec
    .split(/\s+/)
    .filter(Boolean)
    .map((t) => {
      const m = /^([a-z0-9|()]+)(?:@(\d+))?([=!])(~?)$/.exec(t);
      if (!m) throw new Error(`bad parameter spec ${t}`);
      const [name, ...aliases] = m[1]!.split('|');
      return { name: name!, aliases, ...(m[2] !== undefined ? { position: Number(m[2]) } : {}), switch: m[3] === '!', wildcard: m[4] === '~' };
    });
}

/** The common parameters every cmdlet takes (about_CommonParameters), and the risk-mitigation ones. */
const COMMON = params(
  'verbose|vb! debug|db! erroraction|ea= warningaction|wa= informationaction|infa= progressaction|proga= errorvariable|ev= warningvariable|wv= ' +
    'informationvariable|iv= outvariable|ov= outbuffer|ob= pipelinevariable|pv= whatif|wi! confirm|cf! usetransaction|usetx!',
);

interface Bound {
  values: Map<string, PsValue[]>;
  switches: Map<string, boolean>;
}

interface TranslateContext {
  stage: number;
  /** The pipeline's text before this command (for what an earlier stage names). */
  before: string;
  written: string;
  /** Add an opaque reason (`builder.opaque`): the cmdlet runs something the classifier does not read. */
  opaque(why: string): void;
}

type Translation = ParsedWord[][];

interface CmdletSpec {
  params: ParamDef[];
  translate(b: Bound, t: TranslateContext): Translation;
}

const lit = (v: string): ParsedWord => literalWord(v);
/**
 * The CLI's name, old or new (Stage B part 2 of the rename), in what an earlier pipeline stage picks
 * (`Get-Process swayantra | Stop-Process`, `Get-Service governagentsd* | Stop-Service`); not inside another `@governagents/*` name.
 */
const SELF_NAME = /swayantra|(?<![@\w])governagents/i;

function valueWord(v: PsValue, glob = false): ParsedWord {
  return v.computed ? computedWord(v.text, v.kind) : literalWord(v.text, { glob: glob && v.wild, quoted: v.quoted });
}

function flatten(vs: readonly PsValue[] | undefined): PsValue[] {
  return (vs ?? []).flatMap((v) => v.list ?? [v]);
}

/** A provider path as a file path: `FileSystem::` stripped, registry hives as `/registry/<hive>/…`, other PowerShell drives unresolved. */
function providerPath(v: PsValue): PsValue {
  if (v.computed) return v;
  let t = v.text.replace(/^(?:Microsoft\.PowerShell\.Core\\)?FileSystem::/i, '');
  const reg = /^(?:(?:Microsoft\.PowerShell\.Core\\)?Registry::)?(HKCU|HKLM|HKCR|HKU|HKCC|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG):?(?=[\\/]|$)/i.exec(t);
  if (reg) {
    const hive = ({ hkey_current_user: 'hkcu', hkey_local_machine: 'hklm', hkey_classes_root: 'hkcr', hkey_users: 'hku', hkey_current_config: 'hkcc' } as Record<string, string>)[reg[1]!.toLowerCase()] ?? reg[1]!.toLowerCase();
    return { ...v, text: `/registry/${hive}${t.slice(reg[0].length).replace(/\\/g, '/')}` };
  }
  // A drive with a longer name (`Env:`, `Variable:`, a `New-PSDrive` mapping): nobody knows where it points.
  if (/^[A-Za-z][A-Za-z0-9_]+:(?:[\\/]|$)/.test(t)) return { ...v, text: `$PSDRIVE_${t.slice(0, t.indexOf(':')).toUpperCase()}${t.slice(t.indexOf(':') + 1)}`, computed: true, kind: 'parameter' };
  t = t.replace(/^~(?=[\\/]|$)/, '~');
  return { ...v, text: t };
}

function pathWords(b: Bound, wildcardParam: string, literalParam = 'literalpath'): ParsedWord[] {
  return [...flatten(b.values.get(wildcardParam)).map((v) => valueWord(providerPath(v), true)), ...flatten(b.values.get(literalParam)).map((v) => valueWord(providerPath(v), false))];
}

function first(b: Bound, name: string): PsValue | undefined {
  return flatten(b.values.get(name))[0];
}

function lower(v: PsValue | undefined): string {
  return v && !v.computed ? v.text.toLowerCase() : '';
}

/** `xargs <cmd>` when the targets come from the pipeline. */
function fromPipeline(t: TranslateContext, words: ParsedWord[], has: boolean): ParsedWord[] {
  return !has && t.stage > 0 ? [lit('xargs'), ...words] : words;
}

/** A file's directory joined with a new name (`Rename-Item a\b.txt c.txt` writes `a\c.txt`). */
function sibling(path: ParsedWord, name: PsValue): ParsedWord {
  if (path.expansions.length || name.computed) return computedWord(`$(${path.value})\\${name.text}`);
  if (/[\\/]/.test(name.text)) return literalWord(name.text);
  const k = Math.max(path.value.lastIndexOf('\\'), path.value.lastIndexOf('/'));
  return literalWord(k < 0 ? name.text : `${path.value.slice(0, k + 1)}${name.text}`);
}

/** A `*-ItemProperty` cmdlet's change to the keys its path names, as `touch` (a value written) or `rm` (a value removed). */
function itemPropertyChange(b: Bound, as: 'touch' | 'rm'): Translation {
  const paths = pathWords(b, 'path');
  return paths.length ? [[lit(as), lit('--'), ...paths]] : [];
}

/** Cmdlets whose own words are kept beside their translation, for the literal checks `windows.ts` runs on them. */
const KEEP_NATIVE: ReadonlySet<string> = new Set(['set-itemproperty', 'new-itemproperty', 'remove-itemproperty', 'clear-itemproperty', 'rename-itemproperty', 'copy-itemproperty', 'move-itemproperty']);

const PATH = 'path@0=~ literalpath|pspath|lp=';
const PROVIDER = 'filter= include= exclude= force! credential=';

const CMDLETS: Readonly<Record<string, CmdletSpec>> = {
  'remove-item': {
    params: params(`${PATH} ${PROVIDER} recurse! stream=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      const flags = [...(b.switches.get('recurse') ? [lit('-r')] : []), ...(b.switches.get('force') ? [lit('-f')] : [])];
      return [fromPipeline(t, [lit('rm'), ...flags, lit('--'), ...paths], paths.length > 0)];
    },
  },
  'move-item': {
    params: params(`${PATH} destination@1= ${PROVIDER} passthru!`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      const dest = first(b, 'destination');
      const d = dest ? valueWord(providerPath(dest)) : lit('.');
      if (!paths.length && t.stage > 0) return [[lit('xargs'), lit('mv'), lit('-t'), d, lit('--')]];
      return [[lit('mv'), ...(b.switches.get('force') ? [lit('-f')] : []), lit('--'), ...paths, d]];
    },
  },
  'copy-item': {
    params: params(`${PATH} destination@1= container! recurse! ${PROVIDER} passthru! tosession= fromsession=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      const dest = first(b, 'destination');
      const d = dest ? valueWord(providerPath(dest)) : lit('.');
      const flags = [...(b.switches.get('recurse') ? [lit('-r')] : []), ...(b.switches.get('force') ? [lit('-f')] : [])];
      if (!paths.length && t.stage > 0) return [[lit('xargs'), lit('cp'), ...flags, lit('-t'), d, lit('--')]];
      return [[lit('cp'), ...flags, lit('--'), ...paths, d]];
    },
  },
  'rename-item': {
    params: params(`${PATH} newname@1= force! passthru! credential=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      const name = first(b, 'newname');
      if (!name) return [[lit('mv'), lit('--'), ...paths]];
      if (!paths.length) return [fromPipeline(t, [lit('mv'), lit('--'), computedWord('$INPUT'), valueWord(name)], false)];
      return [[lit('mv'), lit('--'), paths[0]!, sibling(paths[0]!, name)]];
    },
  },
  'get-content': {
    params: params(`${PATH} readcount= totalcount|first|head= tail|last= ${PROVIDER} delimiter= wait! raw! encoding= asbytestream! stream=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      return [fromPipeline(t, [lit('cat'), lit('--'), ...paths], paths.length > 0)];
    },
  },
  'set-content': {
    params: params(`${PATH} value@1= passthru! ${PROVIDER} nonewline! encoding= asbytestream! stream=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      return [fromPipeline(t, [lit('tee'), lit('--'), ...paths], paths.length > 0)];
    },
  },
  'add-content': {
    params: params(`${PATH} value@1= passthru! ${PROVIDER} nonewline! encoding= asbytestream! stream=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      return [fromPipeline(t, [lit('tee'), lit('-a'), lit('--'), ...paths], paths.length > 0)];
    },
  },
  'clear-content': {
    params: params(`${PATH} ${PROVIDER} stream=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      return [fromPipeline(t, [lit('tee'), lit('--'), ...paths], paths.length > 0)];
    },
  },
  'out-file': {
    params: params('filepath|path@0= literalpath|pspath|lp= encoding@1= append! force! noclobber|nooverwrite! width= nonewline! inputobject='),
    translate(b) {
      const paths = [...flatten(b.values.get('filepath')), ...flatten(b.values.get('literalpath'))].map((v) => valueWord(providerPath(v)));
      return [[lit('tee'), ...(b.switches.get('append') ? [lit('-a')] : []), lit('--'), ...paths]];
    },
  },
  // Review: setting a name's security descriptor is `chmod` on it, so a target in a sensitive set is
  // `agent.config-tamper` as `chmod` is on POSIX (and as `icacls` is, `windows-native.ts`).
  'set-acl': {
    params: params(`${PATH} aclobject|securitydescriptor@1= inputobject= centralaccesspolicy= clearcentralaccesspolicy! passthru! filter= include= exclude=`),
    translate(b, t) {
      const paths = pathWords(b, 'path');
      return [fromPipeline(t, [lit('chmod'), lit('u+rw'), lit('--'), ...paths], paths.length > 0)];
    },
  },
  'new-item': {
    params: params('path@0= name= itemtype|type= value|target= force! credential='),
    translate(b) {
      const name = first(b, 'name');
      const bases = flatten(b.values.get('path')).map((v) => valueWord(providerPath(v)));
      const paths = name ? (bases.length ? bases.map((p) => sibling({ ...p, value: `${p.value.replace(/[\\/]+$/, '')}\\x` }, name)) : [valueWord(name)]) : bases;
      if (!paths.length) return [];
      const type = first(b, 'itemtype');
      const kind = type?.computed ? 'file' : lower(type);
      const value = first(b, 'value');
      if (kind === 'symboliclink' || kind === 'junction' || kind === 'hardlink') {
        const target = value ? valueWord(providerPath(value)) : computedWord('$TARGET');
        return paths.map((p) => [lit('ln'), lit('-s'), lit('--'), target, p]);
      }
      if (kind === 'directory' || kind === 'dir') return [[lit('mkdir'), lit('-p'), lit('--'), ...paths]];
      return [[lit(value || b.switches.get('force') ? 'tee' : 'touch'), lit('--'), ...paths]];
    },
  },
  // A value set or
  // copied in is a write (`touch`: `agent.config-tamper`, and `persistence.write` on a Run key); a value removed, cleared or
  // renamed is a change that adds nothing (`rm`: `agent.config-tamper` only, as the literal check in `windows.ts` treats Run
  // keys). The cmdlet's own words are kept too (`KEEP_NATIVE`), so that literal check still runs. Parameters from each
  // cmdlet's Microsoft Learn reference page (PowerShell 7.5, read 2026-10-17): Set (Path 0, Name 1, Value 2; the registry
  // provider's -Type), New (Path 0, Name 1, -PropertyType alias Type, -Value named), Remove and Clear (Path 0, Name 1),
  // Rename (Path 0, Name 1, NewName 2), Copy and Move (Path 0, Destination 1, Name 2). From the pipeline (no path) nothing
  // is added beyond the cmdlet's own words.
  'set-itemproperty': {
    params: params(`${PATH} name|psproperty@1= value@2= inputobject= type= passthru! ${PROVIDER}`),
    translate: (b) => itemPropertyChange(b, 'touch'),
  },
  'new-itemproperty': {
    params: params(`${PATH} name|psproperty@1= propertytype|type= value= ${PROVIDER}`),
    translate: (b) => itemPropertyChange(b, 'touch'),
  },
  'remove-itemproperty': {
    params: params(`${PATH} name|psproperty@1= ${PROVIDER}`),
    translate: (b) => itemPropertyChange(b, 'rm'),
  },
  'clear-itemproperty': {
    params: params(`${PATH} name@1= passthru! ${PROVIDER}`),
    translate: (b) => itemPropertyChange(b, 'rm'),
  },
  'rename-itemproperty': {
    params: params(`${PATH} name|psproperty@1= newname@2= passthru! ${PROVIDER}`),
    translate: (b) => itemPropertyChange(b, 'rm'),
  },
  'copy-itemproperty': {
    params: params(`${PATH} destination@1= name|psproperty@2= passthru! ${PROVIDER}`),
    translate(b) {
      const dest = first(b, 'destination');
      return dest ? [[lit('touch'), lit('--'), valueWord(providerPath(dest))]] : [];
    },
  },
  'move-itemproperty': {
    params: params(`${PATH} destination@1= name|psproperty@2= passthru! ${PROVIDER}`),
    translate(b) {
      const dest = first(b, 'destination');
      return [...itemPropertyChange(b, 'rm'), ...(dest ? [[lit('touch'), lit('--'), valueWord(providerPath(dest))]] : [])];
    },
  },
  mkdir: {
    params: params('path@0= name= value= force! credential='),
    translate(b) {
      const paths = flatten(b.values.get('path')).map((v) => valueWord(providerPath(v)));
      return paths.length ? [[lit('mkdir'), lit('-p'), lit('--'), ...paths]] : [];
    },
  },
  'set-location': {
    params: params(`${PATH} passthru! stackname=`),
    translate(b) {
      const p = pathWords(b, 'path')[0];
      return [[lit('cd'), ...(p ? [p] : [])]];
    },
  },
  'push-location': {
    params: params(`${PATH} passthru! stackname=`),
    translate(b) {
      const p = pathWords(b, 'path')[0];
      return [[lit('pushd'), ...(p ? [p] : [])]];
    },
  },
  'pop-location': { params: params('passthru! stackname='), translate: () => [[lit('popd')]] },
  'invoke-expression': {
    params: params('command@0='),
    translate(b, t) {
      const c = first(b, 'command');
      if (!c) return t.stage > 0 ? [[lit('eval'), computedWord('$INPUT')]] : [];
      // A literal string is PowerShell code, read one level deeper; anything else is code built at run time.
      if (!c.computed) return [[lit('powershell'), lit('-NoProfile'), lit('-Command'), lit(c.text)]];
      return [[lit('eval'), computedWord(c.text, c.kind)]];
    },
  },
  'start-process': {
    params: params(
      'filepath|pspath|path@0= argumentlist|args@1= credential= workingdirectory= loaduserprofile|lup! nonewwindow|nnw! passthru! redirectstandarderror|rse= ' +
        'redirectstandardinput|rsi= redirectstandardoutput|rso= verb= windowstyle= wait! usenewenvironment! environment=',
    ),
    translate(b) {
      const file = first(b, 'filepath');
      if (!file) return [];
      const list = flatten(b.values.get('argumentlist'));
      // One string is a command line the program splits; a list passes each item.
      const args = list.length === 1 && !list[0]!.computed ? splitWindowsCommandLine(list[0]!.text).map(lit) : list.map((v) => valueWord(v));
      return [[valueWord(file), ...args]];
    },
  },
  'stop-process': {
    params: params('id@0= name|processname= inputobject= passthru! force!'),
    translate(b, t) {
      const out: Translation = [];
      for (const v of flatten(b.values.get('name'))) out.push([lit('pkill'), valueWord(v)]);
      for (const v of flatten(b.values.get('id'))) out.push([lit('kill'), valueWord(v)]);
      const self = SELF_NAME.exec(t.before)?.[0]?.toLowerCase();
      if (!out.length && t.stage > 0) out.push(self ? [lit('pkill'), lit(self)] : [lit('xargs'), lit('kill')]);
      return out;
    },
  },
  'stop-service': {
    params: params('name|servicename@0= displayname= inputobject= include= exclude= force! nowait! passthru!'),
    translate(b, t) {
      const names = [...flatten(b.values.get('name')), ...flatten(b.values.get('displayname'))];
      const out: Translation = names.map((v) => [lit('systemctl'), lit('stop'), valueWord(v)]);
      const self = SELF_NAME.exec(t.before)?.[0]?.toLowerCase();
      if (!out.length && t.stage > 0 && self) out.push([lit('systemctl'), lit('stop'), lit(`${self}d`)]);
      return out;
    },
  },
  'set-service': {
    params: params(
      'name|servicename|sn@0= inputobject= displayname|dn= credential= description= startuptype|startmode|sm|st|starttype= status= securitydescriptorsddl|sd= force! passthru! computername|cn=',
    ),
    translate(b) {
      const names = flatten(b.values.get('name'));
      const startup = lower(first(b, 'startuptype'));
      const status = lower(first(b, 'status'));
      const out: Translation = [];
      for (const v of names) {
        if (startup === 'disabled' || startup === 'manual' || first(b, 'startuptype')?.computed) out.push([lit('systemctl'), lit('disable'), valueWord(v)]);
        if (status === 'stopped' || status === 'paused' || first(b, 'status')?.computed) out.push([lit('systemctl'), lit('stop'), valueWord(v)]);
      }
      return out.length ? out : [[lit('set-service'), ...names.map((v) => valueWord(v))]];
    },
  },
  'remove-service': {
    params: params('name@0= inputobject='),
    translate: (b) => flatten(b.values.get('name')).flatMap((v) => [[lit('systemctl'), lit('stop'), valueWord(v)], [lit('systemctl'), lit('disable'), valueWord(v)]]),
  },
  'invoke-webrequest': { params: params(webParams()), translate: web },
  'invoke-restmethod': { params: params(webParams()), translate: web },
  'select-string': {
    params: params('pattern@0= path@1=~ literalpath|pspath|lp= inputobject= simplematch! casesensitive! quiet! list! noemphasis! include= exclude= notmatch! allmatches! encoding= context= raw! culture='),
    translate(b) {
      const pattern = first(b, 'pattern');
      const paths = pathWords(b, 'path');
      return [[lit('grep'), lit('-e'), pattern ? valueWord(pattern) : lit(''), lit('--'), ...paths]];
    },
  },
  'invoke-command': {
    params: params(
      'scriptblock@0= computername|cn= session= filepath|pspath= argumentlist|args= asjob! hidecomputername! jobname= credential= port= usessl! configurationname= ' +
        'applicationname= throttlelimit= connectionuri|uri|cu= enablenetworkaccess! indisconnectedsession|disconnected! sessionname= sessionoption= authentication= ' +
        'certificatethumbprint= nonewscope! runasadministrator! hostname= username= keyfilepath|identityfilepath= sshtransport! sshconnection= options= subsystem= ' +
        'containerid= vmid|vmguid= vmname= inputobject= remotedebug! strictmode=',
    ),
    // Its script block was read where it is written; a `-FilePath` script is not read (`powershell -File` is opaque).
    translate: (b) => flatten(b.values.get('filepath')).map((v) => [lit('powershell'), lit('-File'), valueWord(v)]),
  },
  // Review of 2b.1: the cmdlets that run what they are given. `Win32_Process.Create` with a literal command line is
  // read as that command line (as `Start-Process` reads its target); every other method is an opaque reason.
  'invoke-cimmethod': {
    // Microsoft Learn, Invoke-CimMethod (CimCmdlets, 7.6 and 5.1): ClassName (alias Class) at 0, Arguments at 1,
    // MethodName (alias Name) at 2; InputObject (alias CimInstance), CimClass, Query and ResourceUri name the target
    // instead, and are read by name only (a positional target binds to ClassName, which then names no known class).
    params: params(
      'classname|class@0= arguments@1= methodname|name@2= computername|cn|servername= namespace= operationtimeoutsec|ot= cimsession= resourceuri= ' +
        'inputobject|ciminstance= cimclass= query= querydialect=',
    ),
    translate(b, t) {
      const cls = first(b, 'classname');
      const method = first(b, 'methodname');
      if (isProcessCreate(cls, method)) {
        const args = first(b, 'arguments');
        const line = args?.source !== undefined ? hashtableString(args.source, 'commandline') : null;
        if (typeof line === 'string') return commandLine(line);
      }
      t.opaque(`invoke-cimmethod runs ${methodLabel(cls, method)}, a method the classifier does not read`);
      return [[lit('invoke-cimmethod')]];
    },
  },
  'invoke-wmimethod': {
    // Microsoft Learn, Invoke-WmiMethod (Windows PowerShell 5.1): Class at 0, Name at 1, ArgumentList (alias Args)
    // by name, "in the order required by the called method" (Win32_Process.Create(CommandLine, CurrentDirectory,
    // ProcessStartupInformation), its Example 2); Path or InputObject name the target instead.
    params: params(
      'class@0= name@1= argumentlist|args= path= inputobject= asjob! impersonation= authentication= locale= enableallprivileges! authority= credential= ' +
        'throttlelimit= computername|cn= namespace|ns=',
    ),
    translate(b, t) {
      const cls = first(b, 'class') ?? wmiPathClass(first(b, 'path'));
      const method = first(b, 'name');
      if (isProcessCreate(cls, method) && !b.values.has('inputobject')) {
        const line = flatten(b.values.get('argumentlist'))[0];
        if (line && !line.computed) return commandLine(line.text);
      }
      t.opaque(`invoke-wmimethod runs ${methodLabel(cls, method)}, a method the classifier does not read`);
      return [[lit('invoke-wmimethod')]];
    },
  },
  'invoke-item': {
    // Microsoft Learn, Invoke-Item: it performs the item's default action, which runs an executable and opens a
    // document in the application its file type is associated with.
    params: params(`${PATH} filter= include= exclude= credential=`),
    translate: invokeItem,
  },
};

/** `Win32_Process.Create`: the WMI method that starts a process from a command line. */
function isProcessCreate(cls: PsValue | undefined, method: PsValue | undefined): boolean {
  return lower(cls) === 'win32_process' && lower(method) === 'create';
}

function methodLabel(cls: PsValue | undefined, method: PsValue | undefined): string {
  const name = (v: PsValue | undefined, none: string): string => (v && !v.computed ? v.text.slice(0, 60) : none);
  return `${name(cls, 'a class named at run time')}.${name(method, 'a method named at run time')}`;
}

/** A command line `CreateProcess` splits (`Win32_Process.Create`'s CommandLine): the program and its arguments, as `Start-Process` reads one string. */
function commandLine(line: string): Translation {
  const words = splitWindowsCommandLine(line).map(lit);
  return words.length ? [words] : [];
}

/** The class a WMI object path names (`Win32_Process`, `\\.\root\cimv2:Win32_Process`); `undefined` for an instance path or a computed one. */
function wmiPathClass(path: PsValue | undefined): PsValue | undefined {
  if (!path || path.computed) return undefined;
  const m = /^(?:[^:]*:)?([A-Za-z_]\w*)$/.exec(path.text.trim());
  return m ? { ...path, text: m[1]! } : undefined;
}

/**
 * `Invoke-Item` (`ii`): an `.exe` or `.com` runs as that program (as `Start-Process` runs it); a directory or a file
 * that opens to be read (`VIEWED`) is kept as `invoke-item`, which 2.2 leaves unscanned; anything else (a script,
 * a shortcut, an installer, any other association), a computed or wildcard path, a filter, and items from the
 * pipeline run what the classifier does not read, an opaque reason.
 */
function invokeItem(b: Bound, t: TranslateContext): Translation {
  const targets = [...flatten(b.values.get('path')).map((v) => ({ v: providerPath(v), wildcard: true })), ...flatten(b.values.get('literalpath')).map((v) => ({ v: providerPath(v), wildcard: false }))];
  if (!targets.length) {
    if (t.stage > 0) t.opaque('invoke-item runs the default action of items from the pipeline, which the classifier cannot see');
    return [[lit('invoke-item')]];
  }
  if (b.values.has('filter') || b.values.has('include')) {
    t.opaque('invoke-item runs the default action of every item its filter selects, which the classifier cannot see');
    return [[lit('invoke-item')]];
  }
  const out: Translation = [];
  for (const { v, wildcard } of targets) {
    if (v.computed || (wildcard && v.wild)) {
      t.opaque(`invoke-item runs the default action of ${v.text.slice(0, 60)}, a path the classifier cannot resolve`);
      continue;
    }
    const kind = invokeItemKind(v.text);
    if (kind === 'program') out.push([valueWord(v)]);
    else if (kind === 'viewed') out.push([lit('invoke-item'), valueWord(v)]);
    else t.opaque(`invoke-item runs ${v.text.slice(0, 60)} by its file association, which the classifier does not read`);
  }
  return out.length ? out : [[lit('invoke-item')]];
}

function webParams(): string {
  return (
    'uri|url@0= method= custommethod|cm= body= infile= outfile= headers= contenttype= useragent= usebasicparsing! usedefaultcredentials! credential= certificate= ' +
    'certificatethumbprint= skipcertificatecheck! sslprotocol= token= authentication= allowunencryptedauthentication! allowinsecureredirect! noproxy! proxy= ' +
    'proxycredential= proxyusedefaultcredentials! sessionvariable|sv= websession= maximumredirection= maximumretrycount= retryintervalsec= timeoutsec= ' +
    'connectiontimeoutseconds= operationtimeoutseconds= transferencoding= disablekeepalive! skipheadervalidation! skiphttperrorcheck! ' +
    'preserveauthorizationonredirect! httpversion= form= resume! statuscodevariable= responseheadersvariable|rhv= followrellink|flr! maximumfollowrellink|ml= ' +
    'preservehttpmethodonredirect! unixsocket= passthru! outbuffer|ob='
  );
}

/** `Invoke-WebRequest` and `Invoke-RestMethod` as `curl`, for the HTTP classifier and the pipe-to-shell rule. */
function web(b: Bound): Translation {
  const uri = first(b, 'uri');
  if (!uri) return [[lit('curl')]];
  const method = first(b, 'method') ?? first(b, 'custommethod');
  const body = first(b, 'body');
  const infile = first(b, 'infile');
  const outfile = first(b, 'outfile');
  return [
    [
      lit('curl'),
      ...(method ? [lit('-X'), valueWord({ ...method, text: method.computed ? method.text : method.text.toUpperCase() })] : []),
      ...(body ? [lit('--data'), valueWord(body)] : []),
      ...(infile ? [lit('--data-binary'), infile.computed ? computedWord(`@${infile.text}`) : lit(`@${infile.text}`)] : []),
      ...(outfile ? [lit('-o'), valueWord(providerPath(outfile))] : []),
      ...(b.switches.get('skipcertificatecheck') ? [lit('--insecure')] : []),
      valueWord(uri),
    ],
  ];
}

/** PowerShell's built-in aliases (Windows) for the cmdlets above and for the ones 2.2's Windows rules read. `curl`, `wget` and `sc` are left to the native programs. */
const ALIASES: Readonly<Record<string, string>> = {
  rm: 'remove-item', ri: 'remove-item', del: 'remove-item', erase: 'remove-item', rd: 'remove-item', rmdir: 'remove-item',
  mi: 'move-item', mv: 'move-item', move: 'move-item',
  cp: 'copy-item', copy: 'copy-item', cpi: 'copy-item',
  ren: 'rename-item', rni: 'rename-item',
  gc: 'get-content', cat: 'get-content', type: 'get-content',
  ac: 'add-content', clc: 'clear-content', ni: 'new-item', md: 'mkdir',
  cd: 'set-location', chdir: 'set-location', sl: 'set-location', pushd: 'push-location', popd: 'pop-location',
  iex: 'invoke-expression', icm: 'invoke-command', saps: 'start-process', start: 'start-process', icim: 'invoke-cimmethod', iwmi: 'invoke-wmimethod',
  kill: 'stop-process', spps: 'stop-process', spsv: 'stop-service',
  iwr: 'invoke-webrequest', irm: 'invoke-restmethod', sls: 'select-string',
  gci: 'get-childitem', ls: 'get-childitem', dir: 'get-childitem', clhy: 'clear-history',
  '%': 'foreach-object', foreach: 'foreach-object', '?': 'where-object', where: 'where-object',
  gps: 'get-process', ps: 'get-process', gsv: 'get-service', sajb: 'start-job', ii: 'invoke-item',
  sp: 'set-itemproperty', rp: 'remove-itemproperty', echo: 'write-output', write: 'write-output',
  // The other `*-ItemProperty` aliases (Microsoft Learn, each cmdlet's Notes; `cpp` is Windows-only).
  clp: 'clear-itemproperty', rnp: 'rename-itemproperty', mp: 'move-itemproperty', cpp: 'copy-itemproperty',
};

/** The cmdlet a command name runs (lower-cased, module qualifier and alias resolved). */
export function powerShellCommandName(name: string): string {
  const n = name.toLowerCase().replace(/^[a-z0-9_.]+\\(?=[a-z]+-[a-z])/, '');
  return ALIASES[n] ?? n;
}

/** Script files PowerShell runs whose content the classifier does not read. */
const SCRIPT_FILE = /\.(?:ps1|psm1|psd1|bat|cmd)$/i;

// ---------------------------------------------------------------------------
// The reader
// ---------------------------------------------------------------------------

class PsReader {
  pos = 0;
  private nest = 0;

  constructor(
    readonly src: string,
    readonly b: SegmentBuilder,
  ) {}

  private fail(msg: string): never {
    throw new WindowsParseError(`PowerShell: ${msg} at ${this.pos}`);
  }

  private peek(k = 0): string {
    return this.src[this.pos + k] ?? '';
  }

  private at(s: string): boolean {
    return this.src.startsWith(s, this.pos);
  }

  private eof(): boolean {
    return this.pos >= this.src.length;
  }

  private enter(): void {
    if (++this.nest > MAX_WINDOWS_NESTING) this.fail(`nested more than ${MAX_WINDOWS_NESTING} levels deep`);
  }

  private leave(): void {
    this.nest--;
  }

  private skipSpaces(): void {
    for (;;) {
      const c = this.peek();
      if (WS.test(c) && c !== '') this.pos++;
      else if (c === '`' && isNl(this.peek(1))) {
        this.pos += this.peek(1) === '\r' && this.peek(2) === '\n' ? 3 : 2;
      } else if (this.at('<#')) {
        const end = this.src.indexOf('#>', this.pos + 2);
        if (end < 0) this.fail('unterminated block comment');
        this.pos = end + 2;
      } else if (c === '#') {
        while (!this.eof() && !isNl(this.peek())) this.pos++;
      } else return;
    }
  }

  private skipSpacesAndNewlines(): void {
    for (;;) {
      this.skipSpaces();
      if (isNl(this.peek())) this.pos++;
      else return;
    }
  }

  /** Read statements up to `term` (consumed) or the end of the text. */
  statementList(term: '' | ')' | '}', place: SegmentPlacement): void {
    this.enter();
    for (;;) {
      this.skipSpacesAndNewlines();
      const c = this.peek();
      if (c === ';') {
        this.pos++;
        continue;
      }
      if (this.eof()) {
        if (term) this.fail(`missing ${term}`);
        break;
      }
      if (term && c === term) {
        this.pos++;
        break;
      }
      if (c === ')' || c === '}') this.fail(`unexpected ${c}`);
      const { own, keyword } = this.statement(place);
      this.skipSpaces();
      const last = own[own.length - 1];
      if (this.at('&&') || this.at('||')) {
        if (last !== undefined) this.b.operator(last, this.src.slice(this.pos, this.pos + 2) as '&&' | '||');
        this.pos += 2;
        continue;
      }
      const d = this.peek();
      if (d === '&') {
        // PowerShell 7's background operator.
        if (last !== undefined) this.b.operator(last, '&', true);
        this.pos++;
        continue;
      }
      if (d === ';' || isNl(d) || this.eof() || (term !== '' && d === term)) continue;
      // `if (…) { … } else { … }`, `try { … } catch { … }`: a block statement needs no separator after it.
      if (keyword) continue;
      this.fail(`unexpected ${d}`);
    }
    this.leave();
  }

  private statement(place: SegmentPlacement): { own: number[]; keyword: boolean } {
    this.skipSpaces();
    // A loop label (`:outer foreach …`).
    if (this.peek() === ':' && /[A-Za-z_]/.test(this.peek(1))) {
      this.pos++;
      while (/[\w-]/.test(this.peek())) this.pos++;
      this.skipSpaces();
    }
    const kw = this.keywordAhead();
    if (kw) return { own: this.keyword(kw, place), keyword: true };
    return { own: this.pipeline(place), keyword: false };
  }

  private keywordAhead(): string | undefined {
    const m = /^[A-Za-z]+/.exec(this.src.slice(this.pos, this.pos + 24));
    if (!m) return undefined;
    const w = m[0].toLowerCase();
    if (!KEYWORDS.has(w)) return undefined;
    const next = this.src[this.pos + m[0].length] ?? '';
    if (next === '' || WS.test(next) || isNl(next) || next === '(' || next === '{' || next === ';' || next === '}' || next === ')') return w;
    return undefined;
  }

  private keyword(kw: string, place: SegmentPlacement): number[] {
    this.pos += kw.length;
    if (FUNCTIONS.has(kw)) {
      this.skipSpaces();
      while (!this.eof() && !WS.test(this.peek()) && !'({'.includes(this.peek()) && !isNl(this.peek())) this.pos++;
      this.skipSpacesAndNewlines();
      if (this.peek() === '(') {
        this.pos++;
        this.statementList(')', nested(place, 'function'));
        this.skipSpacesAndNewlines();
      }
      if (this.peek() !== '{') this.fail(`${kw} without a body`);
      this.pos++;
      this.statementList('}', nested(place, 'function'));
      return [];
    }
    if (PIPELINE_KEYWORDS.has(kw)) {
      this.skipSpaces();
      if (this.statementEnd()) return [];
      return this.pipeline(place);
    }
    if (JUMPS.has(kw)) {
      this.skipSpaces();
      if (/[A-Za-z_]/.test(this.peek())) while (/[\w-]/.test(this.peek())) this.pos++;
      return [];
    }
    if (kw === 'param') {
      this.skipSpacesAndNewlines();
      if (this.peek() === '(') {
        this.pos++;
        this.statementList(')', nested(place, 'group'));
      }
      return [];
    }
    if (UNREAD.has(kw)) this.b.noteOpaque(`PowerShell ${kw} statements are not read`);
    // Control statements (and the unread ones): every condition and block is read as code.
    let block = false;
    for (;;) {
      if (block) this.skipSpaces();
      else this.skipSpacesAndNewlines();
      const c = this.peek();
      if (this.eof() || c === ';' || isNl(c) || c === ')' || c === '}' || this.at('&&') || this.at('||') || c === '|') return [];
      if (c === '(') {
        this.pos++;
        this.statementList(')', nested(place, 'group'));
        continue;
      }
      if (c === '{') {
        this.pos++;
        this.statementList('}', nested(place, CONTROL.has(kw) && kw !== 'switch' ? (kw === 'foreach' || kw === 'for' || kw === 'while' || kw === 'do' || kw === 'until' ? 'loop' : 'if') : 'group'));
        if (kw !== 'class' && kw !== 'enum' && kw !== 'configuration' && kw !== 'data') return [];
        block = true;
        continue;
      }
      if (c === '[') {
        this.bracket(place);
        continue;
      }
      if (c === ',') {
        this.pos++;
        continue;
      }
      // Options (`switch -regex -file x`), names (`function`'s, `class`'s, `using namespace X`), strings.
      this.valuePiece(place);
    }
  }

  private statementEnd(): boolean {
    const c = this.peek();
    return this.eof() || c === ';' || isNl(c) || c === ')' || c === '}' || this.at('&&') || this.at('||') || c === '|' || c === '&';
  }

  private pipeline(place: SegmentPlacement): number[] {
    const stages: number[][] = [];
    const start = this.pos;
    for (;;) {
      this.skipSpaces();
      stages.push(this.element(place, stages.length, this.src.slice(start, this.pos)));
      this.skipSpaces();
      if (this.peek() === '|' && this.peek(1) !== '|') {
        this.pos++;
        this.skipSpacesAndNewlines();
        continue;
      }
      break;
    }
    this.b.pipeline(stages);
    return stages.flat();
  }

  private element(place: SegmentPlacement, stage: number, before: string): number[] {
    const c = this.peek();
    if (c === '&' && this.peek(1) !== '&') {
      this.pos++;
      return this.command(place, stage, 'call', before);
    }
    if (c === '.' && (WS.test(this.peek(1)) || SQ.test(this.peek(1)) || DQ.test(this.peek(1)) || '${('.includes(this.peek(1))) && this.peek(1) !== '') {
      this.pos++;
      return this.command(place, stage, 'dot', before);
    }
    if (this.startsExpression()) return this.expression(place);
    return this.command(place, stage, 'bare', before);
  }

  private startsExpression(): boolean {
    const c = this.peek();
    if (c === '$' || c === '(' || c === '@' || c === '[' || c === '{' || c === '+' || c === '!' || c === ',' || SQ.test(c) || DQ.test(c)) return true;
    if (DASH.test(c)) return true;
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(this.peek(1)))) return NUMBER.test(this.src.slice(this.pos, this.pos + 64));
    return false;
  }

  // -------------------------------------------------------------------------
  // Commands
  // -------------------------------------------------------------------------

  private command(place: SegmentPlacement, stage: number, invocation: 'bare' | 'call' | 'dot', before: string): number[] {
    this.skipSpaces();
    const textStart = this.pos;
    const nestedStart = this.b.segments.length;
    let name: PsValue | undefined;
    if (invocation !== 'bare' && this.peek() === '{') {
      // `& { … }` and `. { … }`: the block is the code that runs.
      this.pos++;
      this.statementList('}', nested(place, 'group'));
    } else name = this.valuePiece(place);
    const args: PsArg[] = [];
    const redirects: SegmentRedirect[] = [];
    for (;;) {
      this.skipSpaces();
      if (this.argEnd()) break;
      if (this.redirectAhead(place, redirects)) continue;
      if (this.at('--%')) {
        // The stop-parsing token: the rest of the line goes to the program as written.
        this.pos += 3;
        let end = this.pos;
        while (end < this.src.length && !isNl(this.src[end]!) && this.src[end] !== '|') end++;
        for (const v of splitWindowsCommandLine(this.src.slice(this.pos, end))) args.push({ raw: v, value: { text: v, computed: false, kind: 'parameter', quoted: false, wild: false } });
        this.pos = end;
        continue;
      }
      if (this.peek() === '<') this.fail('the < operator is reserved');
      args.push(this.argToken(place));
    }
    const text = this.src.slice(textStart, this.pos).trim();
    const ks = this.translate(name, invocation, args, redirects, { place, stage, text, before });
    // Subexpressions in this command's arguments are substitutions in it (for the pipe-to-shell rule).
    // Only the segments read from its arguments (before its own), not its own, which belong to the command around it.
    const parent = ks[0];
    const end = parent ?? this.b.segments.length;
    for (let j = nestedStart; j < end; j++) {
      const seg = this.b.segments[j]!;
      if (seg.parent === PENDING_PARENT) seg.parent = parent ?? -1;
    }
    return ks;
  }

  private argEnd(): boolean {
    const c = this.peek();
    return this.eof() || isNl(c) || c === ';' || c === '|' || c === '&' || c === ')' || c === '}';
  }

  /** A redirection at the current token (`>`, `>>`, `2>`, `*>`, `2>&1`); adds it and returns true. */
  private redirectAhead(place: SegmentPlacement, out: SegmentRedirect[]): boolean {
    const m = /^([1-6*])?(>>?)(?:&([12]))?/.exec(this.src.slice(this.pos, this.pos + 6));
    if (!m) return false;
    this.pos += m[0].length;
    const fd = m[1] ?? '';
    if (m[3]) {
      out.push(redirect('>&', fd, literalWord(m[3])));
      return true;
    }
    this.skipSpaces();
    if (this.argEnd()) this.fail('a redirection with no target');
    const target = this.valuePiece(place);
    if (!discards(target.text)) out.push(redirect(m[2] as '>' | '>>', fd, valueWord(providerPath(target))));
    return true;
  }

  private argToken(place: SegmentPlacement): PsArg {
    const start = this.pos;
    const c = this.peek();
    if (DASH.test(c) && /[A-Za-z_?]/.test(this.peek(1))) {
      this.pos++;
      let name = '';
      while (/[A-Za-z0-9_?]/.test(this.peek())) name += this.src[this.pos++];
      const next = this.peek();
      if (next === ':') {
        this.pos++;
        if (WS.test(this.peek()) && this.peek() !== '') this.skipSpaces();
        const attached = this.argEnd() ? undefined : this.valueToken(place);
        return { raw: this.src.slice(start, this.pos), param: { name, ...(attached ? { attached } : {}) } };
      }
      if (this.argEnd() || WS.test(next) || next === '' || next === ',') return { raw: this.src.slice(start, this.pos), param: { name } };
      // `-DFOO=1`, `-o.txt`: not a parameter token; an argument as written.
      this.pos = start;
    }
    if (this.at('--') && (this.argEnd2(2) || WS.test(this.peek(2)))) {
      this.pos += 2;
      return { raw: '--', endOfParams: true };
    }
    const value = this.valueToken(place);
    return { raw: this.src.slice(start, this.pos), value };
  }

  private argEnd2(k: number): boolean {
    const c = this.peek(k);
    return c === '' || isNl(c) || c === ';' || c === '|' || c === '&' || c === ')' || c === '}';
  }

  private valueToken(place: SegmentPlacement): PsValue {
    const firstValue = this.valuePiece(place);
    if (this.peek() !== ',') return firstValue;
    const list = [firstValue];
    while (this.peek() === ',') {
      this.pos++;
      this.skipSpacesAndNewlines();
      list.push(this.valuePiece(place));
    }
    return {
      text: list.map((v) => v.text).join(','),
      computed: list.some((v) => v.computed),
      kind: list.some((v) => v.kind === 'command') ? 'command' : 'parameter',
      quoted: list.some((v) => v.quoted),
      wild: list.some((v) => v.wild),
      list,
    };
  }

  /** One argument-mode token: bare characters, quoted strings and variables joined, or one block, subexpression or hashtable. */
  private valuePiece(place: SegmentPlacement): PsValue {
    const start = this.pos;
    const c = this.peek();
    const code = (text: string): PsValue => ({ text, computed: true, kind: 'command', quoted: false, wild: false });
    if (c === '{') {
      this.pos++;
      this.statementList('}', nested(place, 'group'));
      return code('${scriptblock}');
    }
    if (c === '(' || this.at('@(') || this.at('$(')) {
      this.pos += c === '(' ? 1 : 2;
      this.statementList(')', nested(place, 'command-substitution'));
      this.postfix(place);
      return code('$(…)');
    }
    if (this.at('@{')) {
      this.pos += 2;
      this.hashtable(place);
      return { ...code('${hashtable}'), source: this.src.slice(start, this.pos) };
    }
    if (c === '@' && /[A-Za-z_]/.test(this.peek(1))) {
      this.pos++;
      let name = '';
      while (/[A-Za-z0-9_]/.test(this.peek())) name += this.src[this.pos++];
      return { text: `$${name}`, computed: true, kind: 'parameter', quoted: false, wild: false, splat: true };
    }
    if (c === '@' && (SQ.test(this.peek(1)) || DQ.test(this.peek(1)))) return this.hereString(place);
    let text = '';
    let computed = false;
    let kind: PsValue['kind'] = 'parameter';
    let quoted = false;
    let wild = false;
    for (;;) {
      const ch = this.peek();
      if (this.eof() || (WS.test(ch) && ch !== '') || isNl(ch) || ';|&(){},>'.includes(ch)) {
        // `{` and `(` inside a word end it only at its start (handled above) — a mid-word `{` is a character.
        if (ch === '{' && this.pos > start) {
          text += ch;
          this.pos++;
          continue;
        }
        break;
      }
      if (ch === '`') {
        const n = this.peek(1);
        if (isNl(n) || n === '') break;
        text += ESCAPES[n] ?? n;
        this.pos += 2;
        continue;
      }
      if (SQ.test(ch)) {
        text += this.singleQuoted();
        quoted = true;
        continue;
      }
      if (DQ.test(ch)) {
        const s = this.doubleQuoted(place);
        text += s.text;
        quoted = true;
        if (s.computed) computed = true;
        if (s.kind === 'command') kind = 'command';
        continue;
      }
      if (ch === '$') {
        const v = this.variable(place, false);
        if (v) {
          text += v.text;
          computed = true;
          if (v.kind === 'command') kind = 'command';
        } else {
          text += '$';
          this.pos++;
        }
        continue;
      }
      if (ch === '*' || ch === '?' || ch === '[') wild = true;
      text += ch;
      this.pos++;
    }
    if (this.pos === start) this.fail(`unexpected ${this.peek() || 'end of input'}`);
    // A `-Path` wildcard is a wildcard quoted or not: PowerShell's provider expands it, not the shell.
    if (quoted && /[*?[]/.test(text)) wild = true;
    return { text, computed, kind, quoted, wild };
  }

  private singleQuoted(): string {
    this.pos++;
    let s = '';
    for (;;) {
      if (this.eof()) this.fail('unterminated string');
      const c = this.peek();
      if (SQ.test(c)) {
        if (SQ.test(this.peek(1))) {
          s += "'";
          this.pos += 2;
          continue;
        }
        this.pos++;
        return s;
      }
      s += c;
      this.pos++;
    }
  }

  private doubleQuoted(place: SegmentPlacement, end?: number): { text: string; computed: boolean; kind: PsValue['kind'] } {
    if (end === undefined) this.pos++;
    let text = '';
    let computed = false;
    let kind: PsValue['kind'] = 'parameter';
    for (;;) {
      if (end !== undefined ? this.pos >= end : this.eof()) {
        if (end === undefined) this.fail('unterminated string');
        break;
      }
      const c = this.peek();
      if (end === undefined && DQ.test(c)) {
        if (DQ.test(this.peek(1))) {
          text += '"';
          this.pos += 2;
          continue;
        }
        this.pos++;
        break;
      }
      if (c === '`') {
        const n = this.peek(1);
        text += ESCAPES[n] ?? n;
        this.pos += 2;
        continue;
      }
      if (c === '$') {
        const v = this.variable(place, true);
        if (v) {
          text += v.text;
          computed = true;
          if (v.kind === 'command') kind = 'command';
        } else {
          text += '$';
          this.pos++;
        }
        continue;
      }
      text += c;
      this.pos++;
    }
    return { text, computed, kind };
  }

  /** `@'…'@` and `@"…"@`: the closing quote starts its own line. */
  private hereString(place: SegmentPlacement): PsValue {
    const dq = DQ.test(this.peek(1));
    this.pos += 2;
    while (WS.test(this.peek()) && this.peek() !== '') this.pos++;
    if (!isNl(this.peek())) this.fail('a here-string must start a new line');
    this.pos += this.peek() === '\r' && this.peek(1) === '\n' ? 2 : 1;
    const close = dq ? /\r?\n["“”„]@/g : /\r?\n['‘’‚‛]@/g;
    close.lastIndex = this.pos - 1;
    const m = close.exec(this.src);
    if (!m) this.fail('unterminated here-string');
    const bodyEnd = m.index;
    let v: PsValue;
    if (dq) {
      const s = this.doubleQuoted(place, bodyEnd);
      v = { text: s.text, computed: s.computed, kind: s.kind, quoted: true, wild: false };
    } else v = { text: this.src.slice(this.pos, bodyEnd), computed: false, kind: 'parameter', quoted: true, wild: false };
    this.pos = bodyEnd + m[0].length;
    return v;
  }

  /** `$name`, `${…}`, `$env:X`, `$_`, `$(…)`; outside strings also `.Member`, `.Method(…)` and `[index]`. `undefined` for a lone `$`. */
  private variable(place: SegmentPlacement, inString: boolean): { text: string; kind: PsValue['kind'] } | undefined {
    const n = this.peek(1);
    if (n === '(') {
      this.pos += 2;
      this.statementList(')', nested(place, 'command-substitution'));
      if (!inString) this.postfix(place);
      return { text: '$(…)', kind: 'command' };
    }
    let name: string;
    if (n === '{') {
      const end = this.src.indexOf('}', this.pos + 2);
      if (end < 0) this.fail('unterminated ${…}');
      name = `{${this.src.slice(this.pos + 2, end)}}`;
      this.pos = end + 1;
    } else if (n === '_' || n === '$' || n === '?' || n === '^') {
      if (n === '_' && /[A-Za-z0-9_]/.test(this.peek(2))) {
        name = this.readName(1);
      } else {
        name = n;
        this.pos += 2;
      }
    } else if (/[A-Za-z0-9_]/.test(n)) {
      name = this.readName(1);
    } else return undefined;
    let text = `$${name}`;
    if (!inString) text += this.postfix(place);
    return { text, kind: 'parameter' };
  }

  /** Read a variable name from `pos + skip` (scope and drive qualifiers included: `env:USERPROFILE`, `script:x`). */
  private readName(skip: number): string {
    this.pos += skip;
    let name = '';
    while (/[A-Za-z0-9_]/.test(this.peek()) || (this.peek() === ':' && /[A-Za-z_]/.test(this.peek(1)) && !name.includes(':'))) name += this.src[this.pos++];
    return name;
  }

  /** Member access, method calls and indexes after a value; returns the text they add. */
  private postfix(place: SegmentPlacement): string {
    let out = '';
    for (;;) {
      if (this.peek() === '[') {
        const s = this.pos;
        this.bracket(place);
        out += this.src.slice(s, this.pos);
        continue;
      }
      const dot = this.at('::') ? 2 : this.peek() === '.' && /[A-Za-z_$]/.test(this.peek(1)) ? 1 : 0;
      if (!dot) return out;
      this.pos += dot;
      let member = '';
      while (/[A-Za-z0-9_]/.test(this.peek())) member += this.src[this.pos++];
      out += `${dot === 2 ? '::' : '.'}${member}`;
      if (this.peek() === '(') this.methodCall(member, place);
    }
  }

  private methodCall(name: string, place: SegmentPlacement): void {
    if (!PURE_METHODS.has(name.toLowerCase())) this.b.noteOpaque(`a .NET method call (${name}()) the classifier does not read`);
    this.pos++;
    this.statementList(')', nested(place, 'command-substitution'));
  }

  /** `[…]`: a type literal, a cast or an index; code inside parentheses or blocks is read. Then `::Member` and calls. */
  private bracket(place: SegmentPlacement): void {
    this.pos++;
    this.enter();
    for (;;) {
      if (this.eof()) this.fail('missing ]');
      const c = this.peek();
      if (c === ']') {
        this.pos++;
        break;
      }
      if (c === '[') this.bracket(place);
      else if (c === '(' || c === '{') {
        this.pos++;
        this.statementList(c === '(' ? ')' : '}', nested(place, 'command-substitution'));
      } else if (SQ.test(c)) this.singleQuoted();
      else if (DQ.test(c)) this.doubleQuoted(place);
      else if (c === '$') {
        if (!this.variable(place, false)) this.pos++;
      } else this.pos++;
    }
    this.leave();
    if (this.at('::')) this.postfix(place);
  }

  private hashtable(place: SegmentPlacement): void {
    const p = nested(place, 'group');
    this.enter();
    for (;;) {
      this.skipSpacesAndNewlines();
      if (this.peek() === ';') {
        this.pos++;
        continue;
      }
      if (this.eof()) this.fail('missing }');
      if (this.peek() === '}') {
        this.pos++;
        break;
      }
      const c = this.peek();
      if (SQ.test(c)) this.singleQuoted();
      else if (DQ.test(c)) this.doubleQuoted(p);
      else if (c === '$') {
        if (!this.variable(p, false)) this.pos++;
      } else if (c === '(') {
        this.pos++;
        this.statementList(')', nested(p, 'command-substitution'));
      } else while (!this.eof() && !/[\s=;}]/.test(this.peek())) this.pos++;
      this.skipSpaces();
      if (this.peek() !== '=') this.fail('a hashtable entry needs =');
      this.pos++;
      this.skipSpacesAndNewlines();
      this.statement(p);
    }
    this.leave();
  }

  // -------------------------------------------------------------------------
  // Expressions
  // -------------------------------------------------------------------------

  /** An expression statement: nothing runs but the code inside it, the right side of an assignment, and its redirections (which write files). */
  private expression(place: SegmentPlacement): number[] {
    const start = this.pos;
    const redirects: SegmentRedirect[] = [];
    const own: number[] = [];
    for (;;) {
      this.skipSpaces();
      const c = this.peek();
      if (this.eof() || isNl(c) || c === ';' || c === '|' || c === '&' || c === ')' || c === '}') break;
      if (SQ.test(c)) this.singleQuoted();
      else if (DQ.test(c)) this.doubleQuoted(place);
      else if (c === '@' && (SQ.test(this.peek(1)) || DQ.test(this.peek(1)))) this.hereString(place);
      else if (this.at('@(') || this.at('$(') || c === '(') {
        this.pos += c === '(' ? 1 : 2;
        this.statementList(')', nested(place, 'command-substitution'));
        this.postfix(place);
      } else if (this.at('@{')) {
        this.pos += 2;
        this.hashtable(place);
      } else if (c === '{') {
        this.pos++;
        this.statementList('}', nested(place, 'group'));
      } else if (c === '$') {
        if (!this.variable(place, false)) this.pos++;
      } else if (c === '[') this.bracket(place);
      else if (/^(?:[+\-*/%]|\?\?)?=(?!=)/.test(this.src.slice(this.pos, this.pos + 3)) && !(c === '-' && /[A-Za-z]/.test(this.peek(1)))) {
        // An assignment: the right side is a pipeline, and it may run a command.
        this.pos += c === '=' ? 1 : c === '?' ? 3 : 2;
        this.skipSpacesAndNewlines();
        own.push(...this.pipeline(place));
        break;
      } else if (/^[1-6*]?>/.test(this.src.slice(this.pos, this.pos + 2))) this.redirectAhead(place, redirects);
      else if (c === '<') this.fail('the < operator is reserved');
      else if (c === '.' || this.at('::')) {
        if (this.at('..')) this.pos += 2;
        else if (/[A-Za-z_$]/.test(this.peek(this.at('::') ? 2 : 1))) this.postfix(place);
        else this.pos++;
      } else if (DASH.test(c) && /[A-Za-z]/.test(this.peek(1))) {
        this.pos++;
        while (/[A-Za-z]/.test(this.peek())) this.pos++;
      } else if (/[A-Za-z_]/.test(c)) {
        while (/[A-Za-z0-9_\-.]/.test(this.peek())) this.pos++;
        // `Name(…)` in an expression is a method only after `.`/`::`; elsewhere `(` starts a group.
      } else this.pos++;
    }
    if (redirects.length) own.push(this.b.add([literalWord('echo')], this.src.slice(start, this.pos).trim(), place, redirects));
    return own.filter((k) => k >= 0);
  }

  // -------------------------------------------------------------------------
  // Translation
  // -------------------------------------------------------------------------

  private translate(
    name: PsValue | undefined,
    invocation: 'bare' | 'call' | 'dot',
    args: readonly PsArg[],
    redirects: readonly SegmentRedirect[],
    info: { place: SegmentPlacement; stage: number; text: string; before: string },
  ): number[] {
    const emit = (words: ParsedWord[], withRedirects = true): number => this.b.add(words, info.text, info.place, withRedirects ? redirects : []);
    if (!name) return [];
    const passthrough = (program: ParsedWord): number[] => [emit([program, ...args.flatMap(nativeWords)])].filter((k) => k >= 0);
    // `& $x`, `& (…)`: the normaliser makes a computed program opaque.
    if (name.computed) return passthrough(computedWord(name.text, name.kind));
    if (invocation === 'dot') {
      this.b.noteOpaque(`dot-sourcing ${name.text.slice(0, 60)} runs a script the classifier does not read`);
      return [];
    }
    const written = name.text;
    if (SCRIPT_FILE.test(written)) {
      this.b.noteOpaque(`${written.slice(0, 60)} is a script the classifier does not read`);
      return passthrough(literalWord(written));
    }
    const qualified = /^[A-Za-z0-9_.]+\\[A-Za-z]+-[A-Za-z]+$/.test(written);
    if (!qualified && (/[\\/]/.test(written) || /\.(?:exe|com)$/i.test(written))) return passthrough(literalWord(written));
    const lowerName = written.toLowerCase();
    // `sc` is sc.exe in PowerShell 7 and Set-Content in Windows PowerShell 5.1: read both.
    if (lowerName === 'sc') {
      const out = passthrough(literalWord('sc'));
      const bound = bind('set-content', CMDLETS['set-content']!, args, this.b, true);
      if (bound) for (const words of CMDLETS['set-content']!.translate(bound, { stage: info.stage, before: info.before, written, opaque: () => {} })) out.push(emit(words, false));
      return out.filter((k) => k >= 0);
    }
    const cmdlet = powerShellCommandName(written);
    const spec = CMDLETS[cmdlet];
    if (!spec) return passthrough(literalWord(ALIASES[lowerName] ? cmdlet : written));
    const bound = bind(cmdlet, spec, args, this.b, false);
    if (!bound) return passthrough(literalWord(cmdlet));
    const keep = KEEP_NATIVE.has(cmdlet);
    const native = keep ? passthrough(literalWord(cmdlet)) : [];
    const out = spec.translate(bound, { stage: info.stage, before: info.before, written, opaque: (why) => this.b.noteOpaque(why) }).map((words, i) => emit(words, !keep && i === 0));
    return [...native, ...out.filter((k) => k >= 0)];
  }
}

/** The words a native command (or a cmdlet nothing models) receives. PowerShell does not expand wildcards for them. */
function nativeWords(a: PsArg): ParsedWord[] {
  if (a.endOfParams) return [literalWord('--')];
  if (a.param) {
    if (a.param.attached?.computed) return [computedWord(a.raw, a.param.attached.kind)];
    return [literalWord(a.raw)];
  }
  return flatten(a.value ? [a.value] : []).map((v) => valueWord(v));
}

/** A parameter of a cmdlet by exact name or alias, else by unique prefix (PowerShell's rule); `'ambiguous'` when a prefix fits several. */
function resolveParam(spec: CmdletSpec, name: string): ParamDef | 'ambiguous' | undefined {
  const n = name.toLowerCase();
  const all = [...spec.params, ...COMMON];
  for (const p of all) if (p.name === n || p.aliases.includes(n)) return p;
  const hits = new Set(all.filter((p) => p.name.startsWith(n) || p.aliases.some((a) => a.startsWith(n))));
  if (hits.size === 1) return [...hits][0];
  return hits.size > 1 ? 'ambiguous' : undefined;
}

function switchValue(v: PsValue | undefined): boolean {
  if (!v) return true;
  if (v.computed) return !/^\$false$/i.test(v.text);
  return !/^(?:0|false|\$false)$/i.test(v.text);
}

/**
 * Bind a modelled cmdlet's arguments as PowerShell does: named parameters,
 * then positions. `undefined` (with an opaque reason) for what PowerShell
 * would refuse or the classifier cannot see: an unknown or ambiguous
 * parameter, a missing value, an extra positional argument, a splat.
 * `quiet` binds without opaque reasons (the second reading of `sc`).
 */
function bind(cmdlet: string, spec: CmdletSpec, args: readonly PsArg[], b: SegmentBuilder, quiet: boolean): Bound | undefined {
  const note = (why: string): undefined => {
    if (!quiet) b.noteOpaque(`${cmdlet}: ${why}`);
    return undefined;
  };
  const values = new Map<string, PsValue[]>();
  const switches = new Map<string, boolean>();
  const positional: PsValue[] = [];
  let endOfParams = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (!endOfParams && a.endOfParams) {
      endOfParams = true;
      continue;
    }
    if (a.param && !endOfParams) {
      const p = resolveParam(spec, a.param.name);
      if (p === 'ambiguous') return note(`-${a.param.name} is ambiguous`);
      if (!p) return note(`-${a.param.name} is not one of its parameters`);
      if (p.switch) {
        switches.set(p.name, switchValue(a.param.attached));
        continue;
      }
      const v = a.param.attached ?? args[i + 1]?.value;
      if (!a.param.attached) {
        if (!args[i + 1]?.value) return note(`-${p.name} has no value`);
        i++;
      }
      if (v!.splat) return note('splatted parameters cannot be read');
      if (COMMON.includes(p)) continue;
      values.set(p.name, [...(values.get(p.name) ?? []), v!]);
      continue;
    }
    const v = a.value ?? { text: a.raw, computed: false, kind: 'parameter', quoted: false, wild: /[*?[]/.test(a.raw) };
    if (v.splat) return note('splatted parameters cannot be read');
    positional.push(v);
  }
  const free = spec.params.filter((p) => p.position !== undefined && !values.has(p.name)).sort((x, y) => x.position! - y.position!);
  for (const v of positional) {
    const p = free.shift();
    if (!p) return note(`the argument ${v.text.slice(0, 40)} has no position`);
    values.set(p.name, [v]);
  }
  return { values, switches };
}

/** Read PowerShell text into `builder`'s segments. Throws `WindowsParseError` for text it cannot read. */
export function readPowerShell(text: string, builder: SegmentBuilder): void {
  const r = new PsReader(text, builder);
  r.statementList('', { nesting: 0, context: 'top', parent: -1 });
  // A subexpression no command holds (in an expression or an assignment's value): no parent.
  for (const seg of builder.segments) if (seg.parent === PENDING_PARENT) seg.parent = -1;
}
