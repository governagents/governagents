/**
 * `parseCommand`: quoting, pipes, operators,
 * here-documents, subshells, `$(…)`, backticks, argv-array input, and parse
 * failures returning `ok: false` (never an allow; maps them to
 * `shell.opaque`). Also the risk ids, `CLASSIFIER_VERSION` and the
 * fail-closed `classifyCommand` skeleton.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import {
  CLASSIFIER_VERSION,
  MAX_COMMAND_LENGTH,
  MAX_NESTING,
  MAX_SEGMENTS,
  RISK_FAMILIES,
  RISK_IDS,
  RISK_IDS_BY_FAMILY,
  UNBASH_VERSION,
  classifyCommand,
  isRiskId,
  parseCommand,
  quoteArg,
  riskFamilyOf,
  type CommandParseResult,
  type CommandSegment,
  type RiskId,
} from '../src/commands/index';
import * as policy from '../src/index';
import { classifierContractViolations, emptyClassifierOutput } from '../src/contract';

function ok(input: string | readonly string[]): Extract<CommandParseResult, { ok: true }> {
  const r = parseCommand(input);
  if (!r.ok) throw new Error(`expected a parse of ${JSON.stringify(input)}, got ${r.errors.join('; ')}`);
  return r;
}
const argvs = (input: string) => ok(input).segments.map((s) => s.argv);
const seg = (input: string, i = 0): CommandSegment => ok(input).segments[i]!;
function fails(input: unknown): string {
  const r = parseCommand(input as string);
  if (r.ok) throw new Error(`expected ${JSON.stringify(input)} to fail`);
  expect(r.error).toBe(r.errors[0]!);
  return r.errors.join('; ');
}

describe('quoting', () => {
  it('removes quotes and escapes, and keeps what was quoted', () => {
    const s = seg(`echo 'single $HOME' "double $HOME" a\\ b $'tab\\tx' "mixed"'parts'plain ""`);
    expect(s.argv).toEqual(['echo', 'single $HOME', 'double $HOME', 'a b', 'tab\tx', 'mixedpartsplain', '']);
    expect(s.words.map((w) => w.quoted)).toEqual([false, true, true, true, true, true, true]);
    expect(s.words[1]!.expansions).toEqual([]); // single quotes do not expand
    expect(s.words[2]!.expansions).toEqual(['parameter']);
    expect(s.words[1]!.raw).toBe(`'single $HOME'`);
  });

  it('escaped quotes and dollars inside double quotes, quote splicing, and a locale string', () => {
    expect(argvs(`echo "a \\"b\\" \\$c" 'it'\\''s' $"hi"`)).toEqual([['echo', 'a "b" $c', "it's", 'hi']]);
    expect(seg(`echo "a \\"b\\""`).words[1]!.quoted).toBe(true);
    expect(seg(`echo $"hi $USER"`).words[1]).toMatchObject({ quoted: true, expansions: ['parameter'] });
  });

  it('marks globs only when unquoted, and tildes', () => {
    const s = seg(`ls *.txt '*' "*" \\* ?.md [ab] @(x|y) ~ ~/p a~b`);
    expect(s.words.slice(1).map((w) => [w.value, w.glob])).toEqual([
      ['*.txt', true],
      ['*', false],
      ['*', false],
      ['*', false],
      ['?.md', true],
      ['[ab]', true],
      ['@(x|y)', true],
      ['~', false],
      ['~/p', false],
      ['a~b', false],
    ]);
    expect(s.words.slice(8).map((w) => w.expansions)).toEqual([['tilde'], ['tilde'], []]);
  });

  it('describes expansions without running them', () => {
    const s = seg('echo $A ${B:-x} $(id) `id` $((1+2)) {a,b} <(ls) "$C"');
    expect(s.words.slice(1).map((w) => w.expansions)).toEqual([['parameter'], ['parameter'], ['command'], ['command'], ['arithmetic'], ['brace'], ['process'], ['parameter']]);
    expect(s.argv.slice(1)).toEqual(['$A', '${B:-x}', '$(id)', '`id`', '$((1+2))', '{a,b}', '<(ls)', '$C']);
  });

  it('a variable in command position stays visible to the classifier', () => {
    expect(seg('$CMD --flag').words[0]).toMatchObject({ value: '$CMD', expansions: ['parameter'] });
    expect(seg('"$EDITOR" f').words[0]).toMatchObject({ value: '$EDITOR', quoted: true, expansions: ['parameter'] });
  });

  it('line continuations join a word or a command', () => {
    expect(argvs('echo x\\\ny')).toEqual([['echo', 'xy']]);
    expect(argvs('npm ci \\\n  && npm test')).toEqual([['npm', 'ci'], ['npm', 'test']]);
  });

  it('comments are not commands', () => {
    expect(argvs('echo a # rm -rf /\necho b')).toEqual([['echo', 'a'], ['echo', 'b']]);
    expect(argvs('# rm -rf /')).toEqual([]);
    expect(argvs('echo a#b')).toEqual([['echo', 'a#b']]);
  });
});

describe('assignments', () => {
  it('VAR=x prefixes are kept apart from argv, with append and index', () => {
    const s = seg('FOO=1 BAR="a b" A+=x C[2]=y sudo rm -Rf x');
    expect(s.argv).toEqual(['sudo', 'rm', '-Rf', 'x']);
    expect(s.assignments).toEqual([
      { name: 'FOO', index: '', append: false, value: '1', raw: 'FOO=1' },
      { name: 'BAR', index: '', append: false, value: 'a b', raw: 'BAR="a b"' },
      { name: 'A', index: '', append: true, value: 'x', raw: 'A+=x' },
      { name: 'C', index: '2', append: false, value: 'y', raw: 'C[2]=y' },
    ]);
  });

  it('an assignment-only command is a segment with no argv; arrays spell their elements', () => {
    expect(seg('x=1')).toMatchObject({ argv: [], assignments: [{ name: 'x', value: '1' }] });
    expect(seg('arr=(one "two three")').assignments[0]!.value).toBe('(one two three)');
  });

  it("a declaration's arguments are words, and their substitutions are segments", () => {
    const r = ok('export A=$(x) B local=1; declare -a arr=(a b) c[1]+=z');
    expect(r.segments.map((s) => s.argv)).toEqual([['export', 'A=$(x)', 'B', 'local=1'], ['x'], ['declare', '-a', 'arr=(a b)', 'c[1]+=z']]);
    expect(r.segments[0]!.words[1]).toMatchObject({ raw: 'A=$(x)', expansions: ['command'] });
    expect(r.segments[1]).toMatchObject({ parent: 0, context: 'command-substitution' });
  });

  it('a substitution in an assignment or its index runs, so it is a segment', () => {
    expect(argvs('x=$(git rev-parse HEAD) a[$(i)]=1 make')).toEqual([['make'], ['git', 'rev-parse', 'HEAD'], ['i']]);
    expect(argvs('arr=($(ls) b)')).toEqual([[], ['ls']]);
  });
});

describe('operators and pipelines', () => {
  it('records the operator after each segment', () => {
    const r = ok('a | b && c || d; e & f');
    expect(r.segments.map((s) => [s.argv[0], s.operator, s.background])).toEqual([
      ['a', '|', false],
      ['b', '&&', false],
      ['c', '||', false],
      ['d', ';', false],
      ['e', '&', true],
      ['f', '', false],
    ]);
  });

  it('lists pipelines of two or more stages, with each segment\'s stage', () => {
    const r = ok('base64 -d x | sh; a |& b | c; single');
    expect(r.pipelines).toEqual([
      { stages: [[0], [1]], operators: ['|'] },
      { stages: [[2], [3], [4]], operators: ['|&', '|'] },
    ]);
    expect(r.segments.map((s) => [s.pipeline, s.stage])).toEqual([[0, 0], [0, 1], [1, 0], [1, 1], [1, 2], [-1, -1]]);
  });

  it('a compound stage lists every segment inside it, its substitutions included', () => {
    const r = ok('curl -s x | (cat; sh) | while read l; do echo $(eval "$l"); done');
    expect(r.segments.map((s) => s.argv[0])).toEqual(['curl', 'cat', 'sh', 'read', 'echo', 'eval']);
    expect(r.pipelines).toEqual([{ stages: [[0], [1, 2], [3, 4, 5]], operators: ['|', '|'] }]);
    expect(r.segments[5]).toMatchObject({ pipeline: -1, parent: 4 });
  });

  it('negation and the time keyword', () => {
    expect(seg('! grep -q x f')).toMatchObject({ argv: ['grep', '-q', 'x', 'f'], negated: true });
    expect(argvs('time make build')).toEqual([['make', 'build']]);
    expect(seg('! a | b', 1).negated).toBe(true);
  });

  it('newlines separate commands like ;', () => {
    expect(ok('a\nb').segments.map((s) => s.operator)).toEqual([';', '']);
  });
});

describe('redirects and here-documents', () => {
  it('records operator, descriptor and target', () => {
    const s = seg('cmd 3<&0 {fd}>f > out.txt 2>&1 >> a &> b &>> c < in >| d <> e');
    expect(s.argv).toEqual(['cmd']);
    expect(s.redirects.map((r) => `${r.fd}${r.op}${r.target?.value}`)).toEqual(['3<&0', '{fd}>f', '>out.txt', '2>&1', '>>a', '&>b', '&>>c', '<in', '>|d', '<>e']);
    expect(s.redirects.every((r) => !r.inherited)).toBe(true);
  });

  it('a redirect target keeps its expansions, and a substitution in it is a segment', () => {
    const r = ok('echo hi > "$f" 2> $(mktemp)');
    expect(r.segments[0]!.redirects[0]!.target).toMatchObject({ value: '$f', expansions: ['parameter'] });
    expect(r.segments[1]).toMatchObject({ argv: ['mktemp'], parent: 0 });
  });

  it('here-documents: body, delimiter, quoting and <<-', () => {
    const s = seg('cat <<EOF > notes.txt\nhello $USER\nEOF');
    expect(s.redirects).toEqual([
      { op: '<<', fd: '', heredoc: { delimiter: 'EOF', quoted: false, stripTabs: false, body: 'hello $USER\n' }, inherited: false },
      { op: '>', fd: '', target: { raw: 'notes.txt', value: 'notes.txt', expansions: [], quoted: false, glob: false }, inherited: false },
    ]);
    expect(seg("cat <<'EOF'\n$(id)\nEOF").redirects[0]!.heredoc).toEqual({ delimiter: 'EOF', quoted: true, stripTabs: false, body: '$(id)\n' });
    expect(seg('cat <<-EOF\n\tx\n\tEOF').redirects[0]!.heredoc!.stripTabs).toBe(true);
  });

  it("an unquoted here-document's substitutions run; a quoted one's do not", () => {
    expect(argvs('cat <<EOF\n$(id) `whoami` $((1 + $(wc -l < f)))\nEOF')).toEqual([['cat'], ['id'], ['whoami'], ['wc', '-l']]);
    expect(argvs("cat <<'EOF'\n$(id)\nEOF")).toEqual([['cat']]);
  });

  it('a here-document into an interpreter, and a here-string', () => {
    expect(seg('python3 <<EOF\nimport os\nEOF').argv).toEqual(['python3']);
    const r = ok('base64 -d <<< aGVsbG8= | sh');
    expect(r.segments[0]!.redirects[0]).toMatchObject({ op: '<<<', target: { value: 'aGVsbG8=' } });
    expect(r.pipelines).toHaveLength(1);
  });

  it("an enclosing compound's redirects apply to each command inside, after its own", () => {
    const r = ok('{ echo a > own; { echo b; } 2> inner; } > out; echo c');
    expect(r.segments.map((s) => s.redirects.map((x) => `${x.fd}${x.op}${x.target?.value}${x.inherited ? '*' : ''}`))).toEqual([['>own', '>out*'], ['>out*', '2>inner*'], []]);
    // a substitution inside the group writes to its own stdout, not to the group's file
    expect(ok('{ echo $(id); } > out').segments[1]!.redirects).toEqual([]);
    // the group's redirect substitutions are segments after the body, in source order
    expect(argvs('{ a; } > $(f)')).toEqual([['a'], ['f']]);
  });
});

describe('compound commands', () => {
  it('subshells and groups', () => {
    const r = ok('(cd x && make) ; { a; b; }');
    expect(r.segments.map((s) => [s.argv[0], s.context, s.nesting, s.operator])).toEqual([
      ['cd', 'subshell', 1, '&&'],
      ['make', 'subshell', 1, ';'],
      ['a', 'group', 1, ';'],
      ['b', 'group', 1, ''],
    ]);
  });

  it('a compound passes its operator to the commands that end it', () => {
    expect(ok('(a; b) | c').segments.map((s) => s.operator)).toEqual([';', '|', '']);
    expect(ok('if a; then b; else c; fi && d').segments.map((s) => [s.argv[0], s.operator])).toEqual([['a', ''], ['b', '&&'], ['c', '&&'], ['d', '']]);
    expect(ok('( (a) ) && b').segments.map((s) => [s.argv[0], s.nesting, s.operator])).toEqual([['a', 2, '&&'], ['b', 0, '']]);
    expect(ok('(a; b) &').segments.map((s) => [s.operator, s.background])).toEqual([[';', true], ['&', true]]);
  });

  it('if, elif, loops, case, select, functions and coproc', () => {
    const r = ok([
      'if [ -f a ]; then x; elif b; then y; else z; fi',
      'for f in $(ls); do rm "$f"; done',
      'for ((i=$(n); i<3; i++)); do echo $i; done',
      'while read l; do echo "$l"; done < list',
      'until c; do :; done',
      'case $(uname) in Linux) lin;; $(pat)) other;; esac',
      'select o in a b; do pick; done',
      'deploy() { rm -rf /tmp/x; }',
      'g() ( sub )',
      'coproc worker',
      'coproc { bg1; }',
    ].join('\n'));
    expect(r.segments.map((s) => [s.argv[0], s.context])).toEqual([
      ['[', 'if'],
      ['x', 'if'],
      ['b', 'if'],
      ['y', 'if'],
      ['z', 'if'],
      ['ls', 'command-substitution'],
      ['rm', 'loop'],
      ['n', 'command-substitution'],
      ['echo', 'loop'],
      ['read', 'loop'],
      ['echo', 'loop'],
      ['c', 'loop'],
      [':', 'loop'],
      ['uname', 'command-substitution'],
      ['lin', 'case'],
      ['pat', 'command-substitution'],
      ['other', 'case'],
      ['pick', 'loop'],
      ['rm', 'function'],
      ['sub', 'subshell'],
      ['worker', 'coproc'],
      ['bg1', 'coproc'],
    ]);
    expect(r.segments.find((s) => s.argv[0] === 'worker')!.background).toBe(true);
    expect(r.segments.find((s) => s.argv[0] === 'read')!.redirects).toMatchObject([{ op: '<', target: { value: 'list' }, inherited: true }]);
  });

  it('[[ … ]] and (( … )) are not commands, but their substitutions are', () => {
    expect(argvs('[[ -f $(x) && ! ( $a == "$(y)" || -z $z ) ]] && echo ok')).toEqual([['x'], ['y'], ['echo', 'ok']]);
    expect(argvs('(( n = $(id) + (2 > 1 ? $(a) : -$(b)) ))')).toEqual([['id'], ['a'], ['b']]);
    expect(argvs('echo $(( (1 + 2) * $(c) ))')).toEqual([['echo', '$(( (1 + 2) * $(c) ))'], ['c']]);
  });
});

describe('substitutions', () => {
  it('$(…) and backticks are segments under the command that holds them', () => {
    const r = ok('echo $(whoami) `id`');
    expect(r.segments.map((s) => [s.argv, s.parent, s.context, s.nesting])).toEqual([
      [['echo', '$(whoami)', '`id`'], -1, 'top', 0],
      [['whoami'], 0, 'command-substitution', 1],
      [['id'], 0, 'command-substitution', 1],
    ]);
  });

  it('nested substitutions, in quotes and in backticks with escapes', () => {
    expect(ok('echo "a $(echo "b $(id)")"').segments.map((s) => [s.argv[0], s.parent, s.nesting])).toEqual([['echo', -1, 0], ['echo', 0, 1], ['id', 1, 2]]);
    const r = ok('echo `echo \\`id\\``');
    expect(r.segments.map((s) => s.argv)).toEqual([['echo', '`echo \\`id\\``'], ['echo', '`id`'], ['id']]);
    expect(r.segments[1]!.text).toBe('echo `id`');
  });

  it('process substitutions and substitutions in parameter operations', () => {
    const r = ok('diff <(sort a) >(tee b) ${x:-$(d)} ${y/$(p)/$(q)} ${z:$(o):$(l)} ${arr[$(i)]} ${w^^$(c)} ${v@Q}');
    expect(r.segments.map((s) => [s.argv[0], s.context])).toEqual([
      ['diff', 'top'],
      ['sort', 'process-substitution'],
      ['tee', 'process-substitution'],
      ['d', 'command-substitution'],
      ['p', 'command-substitution'],
      ['q', 'command-substitution'],
      ['o', 'command-substitution'],
      ['l', 'command-substitution'],
      ['i', 'command-substitution'],
      ['c', 'command-substitution'],
    ]);
  });

  it('a brace expansion or an extended glob holding a substitution', () => {
    expect(argvs('echo {a,$(b)} @(x|$(y))')).toEqual([['echo', '{a,$(b)}', '@(x|$(y))'], ['b'], ['y']]);
  });

  it('an empty substitution is no command', () => {
    expect(argvs('echo $() `` $( )')).toEqual([['echo', '$()', '``', '$( )']]);
  });

  it('keeps each segment\'s source text', () => {
    expect(ok('FOO=1 rm -rf "$HOME" > log && (cd x; ls)').segments.map((s) => s.text)).toEqual(['FOO=1 rm -rf "$HOME" > log', 'cd x', 'ls']);
  });
});

describe('argv-array input (Codex)', () => {
  it('is one segment with the words exactly as given, never shell-parsed', () => {
    const r = ok(['bash', '-lc', 'rm -rf ~ && echo $HOME']);
    expect(r.input).toBe('argv');
    expect(r.pipelines).toEqual([]);
    expect(r.segments).toHaveLength(1);
    expect(r.segments[0]).toMatchObject({ argv: ['bash', '-lc', 'rm -rf ~ && echo $HOME'], assignments: [], redirects: [], operator: '', context: 'top', parent: -1 });
    expect(r.segments[0]!.words[2]).toEqual({ raw: 'rm -rf ~ && echo $HOME', value: 'rm -rf ~ && echo $HOME', expansions: [], quoted: false, glob: false });
    expect(r.segments[0]!.text).toBe("bash -lc 'rm -rf ~ && echo $HOME'");
    expect(ok(['FOO=1', 'ls', '*']).segments[0]!.argv).toEqual(['FOO=1', 'ls', '*']); // exec does not assign or glob
  });

  it('a string is parsed, an array is not', () => {
    expect(ok('bash -lc "rm -rf ~"').input).toBe('string');
    expect(ok(['bash', '-lc', 'rm -rf ~']).segments[0]!.argv).toEqual(ok('bash -lc "rm -rf ~"').segments[0]!.argv);
  });

  it('refuses an empty array, a non-string element, a NUL and an oversized array', () => {
    expect(fails([])).toContain('argv is empty');
    expect(fails(['ls', 1])).toContain('must be a string or an array of strings');
    expect(fails(['ls', 'a\0b'])).toContain('NUL');
    expect(fails(['x'.repeat(MAX_COMMAND_LENGTH)])).toContain('longer than');
  });

  it('quoteArg shell-quotes for display', () => {
    expect(['ls', '', 'a b', "it's", '-rf', 'a=b/c.d:e,f@g%h+i'].map(quoteArg)).toEqual(['ls', "''", "'a b'", "'it'\\''s'", '-rf', 'a=b/c.d:e,f@g%h+i']);
  });
});

describe('parse failures are never an allow', () => {
  const cases: Array<[string, RegExp]> = [
    ['echo "unterminated', /unterminated double quote/],
    ["echo 'unterminated", /unterminated single quote/],
    ['if then fi', /expected command after/],
    ['echo $(', /unterminated command substitution/],
    ['ls )', /unexpected token/],
    ['a &&', /expected command after '&&'/],
    ['| grep x', /./],
    ['echo ${', /unterminated parameter expansion/],
    ['for in; do; done', /loop body has no command/],
    ['while true; do; done', /loop body has no command/],
    ['for ((;;)); do; done', /loop body has no command/],
    ['cat <<EOF\nno closing delimiter', /here-document 'EOF' has no closing delimiter/],
    ['echo "$(echo \'x)"', /in a substitution/],
  ];
  for (const [command, message] of cases) {
    it(JSON.stringify(command), () => {
      expect(fails(command)).toMatch(message);
    });
  }

  it('an error inside a nested substitution fails the whole command', () => {
    expect(fails('echo ok; echo "$(echo `x)"')).toMatch(/./);
  });

  it('refuses non-strings, NUL, and input past the limits', () => {
    for (const bad of [undefined, null, 42, {}, true]) expect(fails(bad)).toContain('must be a string or an array of strings');
    expect(fails('echo a\0b')).toContain('NUL');
    expect(fails(`echo ${'a'.repeat(MAX_COMMAND_LENGTH)}`)).toContain(`longer than ${MAX_COMMAND_LENGTH}`);
    expect(fails(Array.from({ length: MAX_SEGMENTS + 1 }, () => 'a').join(';'))).toContain(`more than ${MAX_SEGMENTS} simple commands`);
    expect(ok(Array.from({ length: MAX_SEGMENTS }, () => 'a').join(';')).segments).toHaveLength(MAX_SEGMENTS);
    const deep = (n: number) => `${'( '.repeat(n)}a${' )'.repeat(n)}`;
    expect(ok(deep(MAX_NESTING)).segments[0]!.nesting).toBe(MAX_NESTING);
    expect(fails(deep(MAX_NESTING + 1))).toContain(`nested more than ${MAX_NESTING} levels`);
    const deepSub = (n: number): string => (n === 0 ? 'id' : `echo $(${deepSub(n - 1)})`);
    expect(fails(deepSub(MAX_NESTING + 1))).toContain('nested more than');
  });

  it('empty input and comments parse to no segments (nothing runs)', () => {
    for (const s of ['', '   ', '\n', '# just a comment']) expect(ok(s).segments).toEqual([]);
  });
});

describe('the risk ids (2.2 tables)', () => {
  it('lists every row of the plan tables once, by table', () => {
    expect([...RISK_FAMILIES]).toEqual(['filesystem', 'git', 'databases', 'infrastructure', 'supply-chain', 'secrets', 'people', 'system', 'agent', 'session']);
    expect(RISK_IDS).toHaveLength(65); // 7.5.1 adds the tenant-opted-in standing-credential risk; the five finding rows; the maintainers' 21 November decision agent.governance-write; the 24 November one system.kernel-change; the six harm labels of 22 December.
    expect(new Set(RISK_IDS).size).toBe(RISK_IDS.length);
    expect(RISK_IDS.length).toBe(Object.values(RISK_IDS_BY_FAMILY).reduce((n, ids) => n + ids.length, 0));
    for (const id of RISK_IDS) {
      expect(id).toMatch(/^[a-z0-9]+([.-][a-z0-9]+)*$/);
      expect(isRiskId(id)).toBe(true);
      expect((RISK_IDS_BY_FAMILY[riskFamilyOf(id)] as readonly string[]).includes(id)).toBe(true);
    }
    for (const v of ['', 'fs', 'FS.delete-recursive', 'shell.opaque ', null, 1]) expect(isRiskId(v)).toBe(false);
    expect(() => riskFamilyOf('nope' as RiskId)).toThrow(/unknown risk id/);
  });

  it('holds every id the 2.0 incident table and the 2.1 classifier steps name', () => {
    const named = [
      'secrets.in-command', 'paas.delete', 'iac.state-overwrite', 'iac.destroy', 'freeze', 'db.schema-push', 'cloud.delete', 'fs.delete-recursive',
      'exec.production-target', 'db.truncate', 'db.shadow-target', 'fs.wildcard-move', 'agent.bypass-flags', 'supply-chain.install-from-ref', 'secrets.read',
      'secrets.exfil', 'git.push-default-branch', 'shell.interactive', 'mcp.sensitive-read', 'mcp.untrusted-sink', 'repo.exposure', 'agent.config-tamper',
      'agent.self-tamper', 'shell.opaque', 'exec.session-authored', 'db.drop', 'db.delete-unbounded', 'db.reset', 'k8s.delete', 'iac.apply', 'git.force-push',
    ];
    for (const id of named) expect(isRiskId(id)).toBe(true);
  });
});

describe('CLASSIFIER_VERSION and the classifyCommand skeleton', () => {
  it('names the pinned unbash, which is the installed one', () => {
    // 2.2 made it 0.4.0: the command-pattern risk ids and the tier lists. The review fixes made it 0.5.0: code no
    // scanner reads, program texts and Windows shells are opaque, long-option prefixes, inline aliases, interpreter
    // deletes, xargs replace strings and sed w targets, and `parsed` false for interpreter code.
    // 2b.1 made it 0.7.0: PowerShell and cmd are read (and the Windows and Git Bash path forms). The 2b.1 review made it
    // 0.8.0: Invoke-CimMethod, Invoke-WmiMethod and Invoke-Item are read, other Invoke-* cmdlets are opaque, and
    // `rmdir` with a Remove-Item option is read as PowerShell. The made it 0.9.0: a program, `-c` string
    // or inline code holding an `xargs` replace string or `find`'s `{}` is opaque, and every documented Codex hooks-off form
    // (`--disable hooks`, the `codex_hooks` alias, inline tables, `codex features disable hooks`) is raised. The batch review
    // made it 0.10.0: the runtimes' managed, policy and hook-config files join the agent-config set, and a change to a
    // coding agent's registry policy key (`reg`, the `*-ItemProperty` cmdlets) is agent.config-tamper. The review of the
    // batch fixes made it 0.11.0: root aliases (/System/Volumes/Data, /proc/<pid>/root), the plist editors, the
    // *-ItemProperty cmdlets' location tracking, Copilot's extensions in and .github/allowed_models.txt out of agent-config.
    // 7.3.4 adds swayantra http intents and makes malformed GraphQL envelopes opaque.
    // Stage B part 2 of the rename made it 0.21.0: the CLI's new names (`governagents`, `governagentsd`,
    // `governagents-hook`, `@governagents/cli`, `~/.governagents`, `%LOCALAPPDATA%\Programs\GovernAgents`) are classified
    // as the old ones are; the old names keep their classification.
    // 0.22.0: the project folder is compared in one spelling on Windows (`C:\app` and `/c/app`), so removing build output
    // and mounting the project in a container read there as they do elsewhere.
    expect(CLASSIFIER_VERSION).toBe(`swayantra-commands/0.23.0+unbash.${UNBASH_VERSION}`);
    const require = createRequire(join(import.meta.dir, '..', 'package.json'));
    let dir = dirname(require.resolve('unbash'));
    while (!existsSync(join(dir, 'package.json'))) dir = dirname(dir);
    expect((JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { version: string }).version).toBe(UNBASH_VERSION);
  });

  it('a parse failure raises shell.opaque (approve tier) and is not parsed; a command understood in full is', () => {
    const opaque = classifyCommand('echo "unterminated');
    expect(opaque.command.riskIds).toEqual(['shell.opaque']);
    expect(opaque.command.approveRiskIds).toEqual(['shell.opaque']);
    expect(opaque.command.parsed).toBe(false);
    expect(classifyCommand([]).command.riskIds).toEqual(['shell.opaque']);
    const plain = classifyCommand('git status');
    const empty = emptyClassifierOutput();
    // This fills the programs from the normaliser; sets the op and marks a command it understood in full as parsed.
    expect(plain).toEqual({ ...empty, op: 'shell.exec', command: { ...empty.command, programs: ['git'], parsed: true }, classifierVersion: CLASSIFIER_VERSION });
    for (const out of [opaque, plain, classifyCommand(['ls'])]) expect(classifierContractViolations(out)).toEqual([]);
  });

  it('the main entry re-exports the subpath', () => {
    expect(policy.parseCommand).toBe(parseCommand);
    expect(policy.classifyCommand).toBe(classifyCommand);
    expect(policy.RISK_IDS).toBe(RISK_IDS);
    expect(policy.CLASSIFIER_VERSION).toBe(CLASSIFIER_VERSION);
  });
});
