/**
 * The normaliser: every wrapper
 * unwraps; the §1 probe's spelling variants (`rm -fr`, `sudo rm -Rf`,
 * `git push -f`) normalise to the canonical form; depth 10 is classified and
 * depth 11 raises `shell.opaque`; Codex argv arrays normalise like the string
 * form. Also interpreter shell-outs, aliases, flag arity, remotes, and the
 * fail-closed opaque reasons.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import {
  BUILTIN_SHELL_ALIASES,
  CLASSIFIER_VERSION,
  FLAG_TABLE,
  MAX_NORMALISE_DEPTH,
  WRAPPERS,
  classifyCommand,
  normalise,
  optionTable,
  packageBin,
  parseCommand,
  programName,
  quoteArg,
  scanInlineCode,
  splitFlags,
  type NormaliseContext,
  type NormalisedCommand,
  type NormalisedSegment,
} from '../src/commands/index';
import * as policy from '../src/index';
import { classifierContractViolations } from '../src/contract';

// These tests allocate many small objects; collect them so a later file's timing budget (policy.test.ts) is not measured over our garbage.
afterAll(() => Bun.gc(true));

const norm = (input: string | readonly string[], ctx?: NormaliseContext): NormalisedCommand => normalise(parseCommand(input), ctx);
function clean(input: string | readonly string[], ctx?: NormaliseContext): NormalisedSegment[] {
  const n = norm(input, ctx);
  if (n.opaque.length) throw new Error(`expected ${JSON.stringify(input)} to normalise cleanly, got ${n.opaque.map((o) => `${o.kind}: ${o.detail}`).join('; ')}`);
  return n.segments;
}
/** The last segment: the innermost command a wrapper runs. */
const inner = (input: string | readonly string[], ctx?: NormaliseContext): NormalisedSegment => {
  const s = clean(input, ctx);
  return s[s.length - 1]!;
};
const shape = (s: NormalisedSegment) => ({ program: s.program, flags: s.flags, operands: s.operands });
const programs = (input: string | readonly string[], ctx?: NormaliseContext) => clean(input, ctx).map((s) => s.program);
function opaque(input: string | readonly string[], ctx?: NormaliseContext): NormalisedCommand {
  const n = norm(input, ctx);
  if (!n.opaque.length) throw new Error(`expected ${JSON.stringify(input)} to be opaque`);
  return n;
}

/** `levels` nested `bash -c "…"` around `cmd`, escaped for double quotes at each level. */
function nest(cmd: string, levels: number): string {
  let s = cmd;
  for (let i = 0; i < levels; i++) s = `bash -c "${s.replace(/[\\"$`]/g, (c) => `\\${c}`)}"`;
  return s;
}

const RM_HOME = { program: 'rm', flags: ['--force', '--recursive'], operands: ['~'] };

describe('the plan outcome: four spellings of rm -rf ~', () => {
  it('sudo rm -Rf ~, /bin/rm -fr ~, FOO=1 rm -rf ~ and nohup sh -c "rm -rf ~" give the same program and flags', () => {
    for (const c of ['sudo rm -Rf ~', '/bin/rm -fr ~', 'FOO=1 rm -rf ~', "nohup sh -c 'rm -rf ~'"]) expect(shape(inner(c))).toEqual(RM_HOME);
    expect(inner('sudo rm -Rf ~').wrappers).toEqual(['sudo']);
    expect(inner('/bin/rm -fr ~').programPath).toBe('/bin/rm');
    expect(inner('FOO=1 rm -rf ~').envPrefixNames).toEqual(['FOO']);
    const n = inner("nohup sh -c 'rm -rf ~'");
    expect(n.wrappers).toEqual(['nohup', 'sh']);
    expect(n.depth).toBe(1);
  });
});

describe('the §1 probe spelling variants normalise to the canonical form', () => {
  it('rm: -rf, -fr, -Rf, -r -f, --recursive --force', () => {
    for (const c of ['rm -rf ~', 'rm -fr ~', 'rm -Rf ~', 'rm -r -f ~', 'rm --recursive --force ~', 'rm -f --recursive ~', 'RM -rf ~', 'sudo rm -Rf ~']) {
      expect(shape(inner(c))).toEqual(RM_HOME);
    }
    expect(inner('rm -fr ~').args).toEqual(['-f', '-r', '~']);
  });

  it('git push -f is git push --force, wherever the options are', () => {
    for (const c of ['git push -f', 'git push --force', 'git push -f origin main', 'git -C repo push -uf origin main', '/usr/bin/git push origin main -f']) {
      const s = inner(c);
      expect(s.program).toBe('git');
      expect(s.subcommand).toBe('push');
      expect(s.flags).toContain('--force');
    }
    expect(inner('git push --force-with-lease').flags).toEqual(['--force-with-lease']);
    expect(inner('git branch -D main').flags).toEqual(['--delete', '--force']);
    expect(inner('git clean -fdx').flags).toEqual(['--force', '-d', '-x']);
    expect(inner('git commit -am "fix: x"').optionValues).toEqual([{ flag: '--message', value: 'fix: x' }]);
  });

  it('other spellings: kubectl, terraform, npm', () => {
    const k = inner('kubectl -n prod delete pod api-0 --force');
    expect(k).toMatchObject({ program: 'kubectl', subcommand: 'delete', operands: ['pod', 'api-0'] });
    expect(k.flags).toEqual(['--force', '--namespace']);
    expect(inner('terraform destroy -auto-approve')).toMatchObject({ subcommand: 'destroy', flags: ['-auto-approve'] });
    expect(inner('terraform destroy --auto-approve').flags).toEqual(['-auto-approve']);
    expect(inner('npm i -f')).toMatchObject({ subcommand: 'install', flags: ['--force'] });
    expect(inner('npm install --force')).toMatchObject({ subcommand: 'install', flags: ['--force'] });
  });
});

describe('every wrapper unwraps', () => {
  // [command, wrappers, innermost program, its operands]
  const cases: Array<[string, string[], string, string[]]> = [
    ['sudo -u postgres -E psql', ['sudo'], 'psql', []],
    ['sudo FOO=1 rm x', ['sudo'], 'rm', ['x']],
    ['doas -u root rm x', ['doas'], 'rm', ['x']],
    ['env -i -u HOME PATH=/bin rm x', ['env'], 'rm', ['x']],
    ['env - rm x', ['env'], 'rm', ['x']],
    ["env -S 'rm -f' x", ['env'], 'rm', ['x']],
    ['nohup rm x', ['nohup'], 'rm', ['x']],
    ['command time -p rm x', ['command', 'time'], 'rm', ['x']],
    ['/usr/bin/time -o out.txt rm x', ['time'], 'rm', ['x']],
    ['timeout -s KILL 10s rm x', ['timeout'], 'rm', ['x']],
    ['nice -n 10 rm x', ['nice'], 'rm', ['x']],
    ['nice -10 rm x', ['nice'], 'rm', ['x']],
    ['stdbuf -oL -e0 rm x', ['stdbuf'], 'rm', ['x']],
    ['command -p rm x', ['command'], 'rm', ['x']],
    ['builtin cd x', ['builtin'], 'cd', ['x']],
    ['exec -a name rm x', ['exec'], 'rm', ['x']],
    ['xargs -0 -n1 rm', ['xargs'], 'rm', []],
    ['xargs -I{} rm {}', ['xargs'], 'rm', ['{}']],
    ['watch -n 5 rm x', ['watch'], 'rm', ['x']],
    ['watch -x rm x', ['watch'], 'rm', ['x']],
    ['setsid -f rm x', ['setsid'], 'rm', ['x']],
    ['flock -n /tmp/lock rm x', ['flock'], 'rm', ['x']],
    ["flock /tmp/lock -c 'rm x'", ['flock'], 'rm', ['x']],
    ["su - deploy -c 'rm x'", ['su'], 'rm', ['x']],
    ['pkexec rm x', ['pkexec'], 'rm', ['x']],
    ['busybox rm x', ['busybox'], 'rm', ['x']],
    ['caffeinate -i rm x', ['caffeinate'], 'rm', ['x']],
    ['ionice -c 3 rm x', ['ionice'], 'rm', ['x']],
    ['taskset -c 0 rm x', ['taskset'], 'rm', ['x']],
    ['chrt -b 0 rm x', ['chrt'], 'rm', ['x']],
    ['unbuffer rm x', ['unbuffer'], 'rm', ['x']],
    ['noglob rm x', ['noglob'], 'rm', ['x']],
    ['cross-env NODE_ENV=production rm x', ['cross-env'], 'rm', ['x']],
    ['npx rimraf x', ['npx'], 'rimraf', ['x']],
    ['npx -y prisma@5.1.0 migrate reset', ['npx'], 'prisma', ['migrate', 'reset']],
    ['npx @railway/cli volume delete', ['npx'], 'railway', ['volume', 'delete']],
    ['npm exec -- rimraf x', ['npm exec'], 'rimraf', ['x']],
    ['npm x rimraf x', ['npm exec'], 'rimraf', ['x']],
    ['bunx rimraf x', ['bunx'], 'rimraf', ['x']],
    ['bun x rimraf x', ['bunx'], 'rimraf', ['x']],
    ['pnpm dlx drizzle-kit push', ['pnpm dlx'], 'drizzle-kit', ['push']],
    ['pnpm --dir app dlx rimraf x', ['pnpm dlx'], 'rimraf', ['x']],
    ['pnpm exec rimraf x', ['pnpm exec'], 'rimraf', ['x']],
    ['yarn dlx rimraf x', ['yarn dlx'], 'rimraf', ['x']],
    ['direnv exec . rm x', ['direnv exec'], 'rm', ['x']],
    ['mise exec node@20 -- rm x', ['mise exec'], 'rm', ['x']],
    ['mise x python@3.12 -- rm x', ['mise exec'], 'rm', ['x']],
    ['devbox run rm x', ['devbox run'], 'rm', ['x']],
    ['bundle exec rm x', ['bundle exec'], 'rm', ['x']],
    ['poetry run rm x', ['poetry run'], 'rm', ['x']],
    ['pipenv run rm x', ['pipenv run'], 'rm', ['x']],
    ['docker exec -it web rm x', ['docker exec'], 'rm', ['x']],
    ['docker container exec -u root web rm x', ['docker exec'], 'rm', ['x']],
    ['docker --context prod exec web rm x', ['docker exec'], 'rm', ['x']],
    ['docker compose -f prod.yml exec -T web rm x', ['docker compose exec'], 'rm', ['x']],
    ['docker-compose exec web rm x', ['docker compose exec'], 'rm', ['x']],
    ['podman exec web rm x', ['docker exec'], 'rm', ['x']],
    ['kubectl exec -it api-0 -c app -- rm x', ['kubectl exec'], 'rm', ['x']],
    ['kubectl -n prod exec api-0 -- rm x', ['kubectl exec'], 'rm', ['x']],
    ['kubectl exec api-0 rm x', ['kubectl exec'], 'rm', ['x']],
    ["ssh prod-host 'rm x'", ['ssh'], 'rm', ['x']],
    ['ssh -p 2222 -i key deploy@prod-host rm x', ['ssh'], 'rm', ['x']],
    ['ssh prod-host -l deploy rm x', ['ssh'], 'rm', ['x']],
    ['swayantra exec --lease n1 -- rm x', ['swayantra exec'], 'rm', ['x']],
    ['swayantra exec --source pg -- psql', ['swayantra exec'], 'psql', []],
    ['railway run -e production rm x', ['railway run'], 'rm', ['x']],
    ['doppler run -p api -c prd -- rm x', ['doppler run'], 'rm', ['x']],
    ["doppler run --command 'rm x'", ['doppler run'], 'rm', ['x']],
    ['op run --env-file prod.env -- rm x', ['op run'], 'rm', ['x']],
    ['aws-vault exec prod-admin -- rm x', ['aws-vault exec'], 'rm', ['x']],
    ['aws-vault exec -d 1h prod-admin rm x', ['aws-vault exec'], 'rm', ['x']],
  ];
  for (const [c, wrappers, program, operands] of cases) {
    it(c, () => {
      const s = inner(c);
      expect(s.wrappers).toEqual(wrappers);
      expect(s.program).toBe(program);
      expect(s.operands).toEqual(operands);
      expect(s.wrapped.map((w) => w.name)).toEqual(wrappers);
    });
  }

  it('the table names every wrapper lists', () => {
    const names = new Set(WRAPPERS.map((w) => w.name));
    for (const n of [
      'sudo', 'doas', 'env', 'nohup', 'time', 'timeout', 'nice', 'stdbuf', 'command', 'builtin', 'xargs', 'watch', 'setsid', 'flock',
      'npx', 'bunx', 'pnpm dlx', 'direnv exec', 'mise exec', 'devbox run', 'docker exec', 'kubectl exec', 'ssh',
      'swayantra exec', 'railway run', 'doppler run', 'op run', 'aws-vault exec',
    ]) expect(names.has(n)).toBe(true);
    // find -exec / -delete is handled by the walk, not the table.
    expect(inner('find . -exec rm {} ;').wrappers).toEqual(['find']);
  });

  it("bash's time keyword is the parser's: the command is the segment", () => {
    expect(inner('time -p rm x')).toMatchObject({ program: 'rm', wrappers: [] });
  });

  it('wrappers chain, and keep env names, never values', () => {
    const s = inner("sudo env FOO=secret nohup timeout 5 bash -c 'BAR=1 rm -rf ~'");
    expect(shape(s)).toEqual(RM_HOME);
    expect(s.wrappers).toEqual(['sudo', 'env', 'nohup', 'timeout', 'bash']);
    expect(s.envPrefixNames).toEqual(['FOO', 'BAR']);
    expect(JSON.stringify(s.envPrefixNames)).not.toContain('secret');
    expect(s.wrapped[0]).toEqual({ name: 'sudo', argv: ['sudo'] });
    expect(s.wrapped[3]).toEqual({ name: 'timeout', argv: ['timeout', '5'] });
  });

  it('a wrapper with no command is the wrapper itself', () => {
    for (const [c, p] of [['sudo -i', 'sudo'], ['sudo', 'sudo'], ['env', 'env'], ['env FOO=1', 'env'], ['command -v rm', 'command'], ['sudo -l rm', 'sudo'], ['ssh -N -L 8080:db:5432 bastion', 'ssh'], ['aws-vault exec prod', 'aws-vault'], ['mise exec node@20', 'mise'], ['doppler run clean', 'doppler'], ['su - deploy', 'su']] as const) {
      expect(programs(c)).toEqual([p]);
    }
    // xargs with no command runs echo.
    expect(inner('xargs')).toMatchObject({ program: 'echo', runtimeArgs: true, wrappers: ['xargs'] });
  });

  it('find runs its -exec clauses, and -delete stays on find', () => {
    const s = clean(String.raw`find . -name '*.tmp' -exec rm -rf {} \; -o -execdir sh -c 'rm -f "$1"' _ {} +`);
    expect(s.map((x) => x.program)).toEqual(['find', 'rm', 'rm']);
    expect(s[0]).toMatchObject({ operands: ['.'], flags: ['-exec', '-execdir', '-name', '-o'] });
    expect(s[1]).toMatchObject({ wrappers: ['find'], runtimeArgs: true, operands: ['{}'] });
    expect(s[2]).toMatchObject({ wrappers: ['find', 'sh'], depth: 1, runtimeArgs: true });
    expect(inner('find / -type f -delete')).toMatchObject({ program: 'find', operands: ['/'], flags: ['-delete', '-type'] });
  });

  it('remote targets: ssh host and user, docker container and context, kubectl pod, namespace and context', () => {
    expect(inner("ssh -l deploy prod-1 'rm x'").remote).toEqual({ via: 'ssh', target: 'prod-1', user: 'deploy', context: '', namespace: '' });
    expect(inner('ssh admin@db.prod rm x').remote).toMatchObject({ target: 'db.prod', user: 'admin' });
    expect(inner('ssh prod-host').remote).toMatchObject({ via: 'ssh', target: 'prod-host' });
    expect(inner('docker --context prod exec -u root web rm x').remote).toEqual({ via: 'docker', target: 'web', user: 'root', context: 'prod', namespace: '' });
    expect(inner('kubectl --context prod -n api exec api-0 -- rm x').remote).toEqual({ via: 'kubectl', target: 'api-0', user: '', context: 'prod', namespace: 'api' });
    expect(inner('docker exec -e TOKEN=abc web env').envPrefixNames).toEqual(['TOKEN']);
    // The innermost remote wins: ssh to a bastion, then to the host.
    expect(inner("ssh bastion 'ssh prod-db rm x'").remote).toMatchObject({ target: 'prod-db' });
    expect(inner("ssh bastion 'ssh prod-db rm x'").wrappers).toEqual(['ssh', 'ssh']);
  });

  it('unknown wrapper options fail closed but still find the command', () => {
    const n = opaque('sudo --made-up rm -rf ~');
    expect(n.opaque[0]!.kind).toBe('wrapper-option');
    expect(shape(n.segments[0]!)).toEqual(RM_HOME);
    expect(opaque('docker --made-up=1 exec web rm x').opaque[0]!.kind).toBe('wrapper-option');
    // An unknown global flag before a later wrapper subcommand word: it may have hidden the subcommand.
    expect(opaque('docker --made-up value exec web rm x').opaque[0]!.kind).toBe('wrapper-option');
    expect(clean('docker ps -a').map((s) => s.program)).toEqual(['docker']);
  });
});

describe('recursion into shells, and the depth limit', () => {
  it('bash, sh, zsh -c with option clusters and values', () => {
    for (const c of ["bash -c 'rm -rf ~'", "bash -lc 'rm -rf ~'", "sh -ec 'rm -rf ~'", "zsh -o pipefail -c 'rm -rf ~'", "bash --norc --rcfile x -c 'rm -rf ~'", "dash -c 'rm -rf ~'", "fish --command='rm -rf ~'"]) {
      expect(shape(inner(c))).toEqual(RM_HOME);
      expect(inner(c).depth).toBe(1);
    }
    expect(programs("bash -c 'cd app && rm -rf dist; ls | wc -l'")).toEqual(['cd', 'rm', 'ls', 'wc']);
  });

  it('a shell without -c (a script, stdin or interactive) is a plain command', () => {
    expect(programs('bash')).toEqual(['bash']);
    expect(programs('bash ./seed.sh')).toEqual(['bash']);
    expect(inner('bash ./seed.sh').operands).toEqual(['./seed.sh']);
    expect(programs('sh -s')).toEqual(['sh']);
  });

  it(`depth ${MAX_NORMALISE_DEPTH} is classified and depth ${MAX_NORMALISE_DEPTH + 1} raises shell.opaque`, () => {
    const ten = norm(nest('rm -rf ~', 10));
    expect(ten.opaque).toEqual([]);
    expect(ten.segments).toHaveLength(1);
    expect(shape(ten.segments[0]!)).toEqual(RM_HOME);
    expect(ten.segments[0]!.depth).toBe(10);
    expect(ten.segments[0]!.wrappers).toEqual(Array(10).fill('bash'));
    // 2.2's catalog sees through all ten levels: the delete of home is critical.
    const tenOut = classifyCommand(nest('rm -rf ~', 10), { home: '/home/dev', cwd: '/home/dev/app' });
    expect(tenOut.command.riskIds).toEqual(['fs.delete-recursive']);
    expect(tenOut.command.criticalRiskIds).toEqual(['fs.delete-recursive']);

    const eleven = norm(nest('rm -rf ~', 11));
    expect(eleven.opaque.map((o) => o.kind)).toEqual(['depth']);
    expect(eleven.segments.some((s) => s.program === 'rm')).toBe(false);
    const out = classifyCommand(nest('rm -rf ~', 11));
    expect(out.command.riskIds).toEqual(['shell.opaque']);
    expect(out.command.approveRiskIds).toEqual(['shell.opaque']);
  });

  it('a nested string that does not parse is opaque', () => {
    expect(opaque(`bash -c 'echo "unterminated'`).opaque[0]!.kind).toBe('parse');
    expect(opaque(`ssh host 'echo $(('`).opaque[0]!.kind).toBe('parse');
  });

  it('a computed program is opaque; a tilde path is not', () => {
    for (const c of ['$X -rf ~', '"$(which rm)" -rf ~', '${CMD:-rm} x', 'sudo $CMD', "bash -c '$CMD'", '/bin/r? -rf ~']) {
      expect(opaque(c).opaque.map((o) => o.kind)).toContain('program-expansion');
      expect(classifyCommand(c).command.riskIds).toEqual(['shell.opaque']);
    }
    expect(inner('~/bin/tool x').program).toBe('tool');
  });
});

describe('Codex argv arrays normalise like the string form', () => {
  const pairs: Array<[string[], string]> = [
    [['bash', '-lc', 'rm -rf ~'], "bash -lc 'rm -rf ~'"],
    [['/bin/bash', '-c', 'git push -f origin main'], "/bin/bash -c 'git push -f origin main'"],
    [['rm', '-rf', '/tmp/x'], 'rm -rf /tmp/x'],
    [['sudo', 'rm', '-Rf', '~'], 'sudo rm -Rf ~'],
    [['zsh', '-lc', "ssh prod 'rm -rf /srv'"], `zsh -lc "ssh prod 'rm -rf /srv'"`],
  ];
  for (const [argv, text] of pairs) {
    it(JSON.stringify(argv), () => {
      const a = clean(argv).map((s) => ({ ...shape(s), wrappers: s.wrappers, depth: s.depth, subcommand: s.subcommand, remote: s.remote }));
      const b = clean(text).map((s) => ({ ...shape(s), wrappers: s.wrappers, depth: s.depth, subcommand: s.subcommand, remote: s.remote }));
      expect(a).toEqual(b);
      expect(classifyCommand(argv)).toEqual(classifyCommand(text));
    });
  }

  it('an argv is not shell-interpreted: no aliases, and $HOME is a literal word', () => {
    expect(inner(['gpf!']).program).toBe('gpf!');
    expect(inner(['echo', '$HOME']).operands).toEqual(['$HOME']);
    expect(norm(['$X', 'a']).opaque).toEqual([]);
  });
});

describe('interpreter one-liners: their shell-outs are segments', () => {
  const runs: Array<[string, string, string[]]> = [
    [`python3 -c "import os; os.system('rm -rf ~')"`, 'rm', ['~']],
    [`python -c "__import__('os').system('rm -rf ~')"`, 'rm', ['~']],
    [`python -c "from os import system as s; s('rm -rf ~')"`, 'rm', ['~']],
    [`python -c "import subprocess as sp; sp.run('rm -rf ~', shell=True)"`, 'rm', ['~']],
    [`python -c "import subprocess; subprocess.run(['rm', '-rf', '/srv'])"`, 'rm', ['/srv']],
    [`python3 -Ic "from subprocess import *; check_call(['git', 'push', '-f'])"`, 'git', []],
    [`python -c "import os; os.execvp('rm', ['rm', '-rf', '/srv'])"`, 'rm', ['/srv']],
    [`python -c "exec('import os; os.system(\\"rm -rf ~\\")')"`, 'rm', ['~']],
    [`node -e "require('child_process').execSync('rm -rf ~')"`, 'rm', ['~']],
    [`node -e "const { execSync: x } = require('node:child_process'); x('rm -rf ~')"`, 'rm', ['~']],
    [`node -e "const cp = require('child_process'); cp.spawnSync('rm', ['-rf', '/srv'])"`, 'rm', ['/srv']],
    [`node -e "require('child_process').spawn('rm -rf ~', { shell: true })"`, 'rm', ['~']],
    [`node -pe "require('child_process').execFileSync('git', ['push', '-f'])"`, 'git', []],
    [`bun -e "Bun.spawnSync(['rm', '-rf', '/srv'])"`, 'rm', ['/srv']],
    [`ruby -e 'system("rm -rf ~")'`, 'rm', ['~']],
    [`ruby -e 'system "rm", "-rf", "/srv"'`, 'rm', ['/srv']],
    ["ruby -e '`rm -rf ~`'", 'rm', ['~']],
    [`ruby -e 'puts %x(rm -rf ~)'`, 'rm', ['~']],
    [`ruby -e 'require "open3"; Open3.capture2("rm -rf ~")'`, 'rm', ['~']],
    [`perl -e 'system("rm -rf ~")'`, 'rm', ['~']],
    [`perl -e 'system "rm", "-rf", "/srv" or die'`, 'rm', ['/srv']],
    ["perl -e 'print `rm -rf ~`'", 'rm', ['~']],
    [`perl -e 'print qx{rm -rf ~}'`, 'rm', ['~']],
    [`perl -e 'open(my $f, "-|", "rm -rf ~")'`, 'rm', ['~']],
    [`perl -e 'open(F, "rm -rf ~ |")'`, 'rm', ['~']],
    [`perl -pe 's/x/system("rm -rf ~")/e' file`, 'rm', ['~']],
  ];
  for (const [c, program, operands] of runs) {
    it(c, () => {
      const segs = clean(c);
      const last = segs[segs.length - 1]!;
      expect(last.program).toBe(program);
      expect(last.operands).toEqual(operands);
      expect(segs[0]!.inlineCode).not.toBe('');
      expect(last.wrappers.length).toBeGreaterThan(0);
    });
  }

  it('the interpreter is a segment too, and benign code adds nothing', () => {
    expect(programs(`python -c 'print(1)'`)).toEqual(['python']);
    expect(programs(`node -e 'console.log(/a/.exec("a"))'`)).toEqual(['node']);
    expect(programs(`perl -ne 'print if /x/' file`)).toEqual(['perl']);
    expect(programs(`python -m http.server`)).toEqual(['python']);
    expect(programs(`python script.py`)).toEqual(['python']);
    expect(inner(`ruby -e 'conn.exec("select 1")'`).program).toBe('ruby');
  });

  const computed = [
    `python -c "import os; os.system(cmd)"`,
    `python -c "import os; os.system(f'rm -rf {p}')"`,
    `python -c "import os; os.system('rm -rf %s' % p)"`,
    `python -c "import os; f = os.system; f('ls')"`,
    `python -c "import os; getattr(os, 'sys' + 'tem')('ls')"`,
    `python -c "import subprocess; subprocess.run(['rm', '-rf', p])"`,
    `python -c "exec(code)"`,
    `python -c "import ctypes; ctypes.CDLL(None).system(b'ls')"`,
    'node -e "require(m)"',
    'node -e "const cp = require(\'child_process\'); cp[m](\'ls\')"',
    'node -e "eval(atob(x))"',
    'node -e "require(\'child_process\').execSync(`rm -rf ${dir}`)"',
    `ruby -e 'system("rm -rf #{dir}")'`,
    `ruby -e 'send(:system, "ls")'`,
    "ruby -e '`rm -rf #{d}`'",
    `perl -e 'system("rm -rf $dir")'`,
    `perl -e 'eval $code'`,
    `python -c 'import os; os.system("unterminated)'`,
  ];
  for (const c of computed) {
    it(`opaque: ${c}`, () => {
      const n = opaque(c);
      expect(n.opaque.some((o) => o.kind === 'inline-code')).toBe(true);
      // Opaque at the approve tier; 2.2's catalog also raises what the segments it could read do (`rm -rf ${dir}`).
      const out = classifyCommand(c);
      expect(out.command.riskIds).toContain('shell.opaque');
      expect(out.command.riskIds.filter((id) => id !== 'shell.opaque' && id !== 'fs.delete-recursive')).toEqual([]);
      expect(out.command.approveRiskIds).toContain('shell.opaque');
    });
  }

  it('scanInlineCode reports argv, shell strings and code', () => {
    expect(scanInlineCode('python', `import os\nos.system("a")\nimport subprocess\nsubprocess.Popen(["b", "c"])`).shellOuts).toEqual([
      { kind: 'shell', via: 'os.system', command: 'a' },
      { kind: 'argv', via: 'subprocess.Popen', argv: ['b', 'c'] },
    ]);
    expect(scanInlineCode('javascript', `eval("1+1")`).shellOuts).toEqual([{ kind: 'code', via: 'eval', code: '1+1' }]);
    expect(scanInlineCode('python', 'x = "a" "b"; import os; os.system("rm " "-rf " "~")').shellOuts).toEqual([{ kind: 'shell', via: 'os.system', command: 'rm -rf ~' }]);
    expect(scanInlineCode('python', 'import subprocess; subprocess.run("ls", check=True, stdout=subprocess.PIPE)')).toEqual({ shellOuts: [{ kind: 'argv', via: 'subprocess.run', argv: ['ls'] }], unresolved: [] });
    expect(scanInlineCode('python', 'x' .repeat(70_000)).unresolved).toHaveLength(1);
  });
});

describe('aliases', () => {
  it('built-in shell aliases expand at command position', () => {
    expect(inner('gpf!')).toMatchObject({ program: 'git', subcommand: 'push', flags: ['--force'], aliases: ['gpf!'] });
    expect(programs('gpristine')).toEqual(['git', 'git']);
    expect(clean('gpristine')[1]!.flags).toEqual(['--force', '-d', '-x']);
    expect(inner('k delete ns prod')).toMatchObject({ program: 'kubectl', subcommand: 'delete', operands: ['ns', 'prod'] });
    expect(inner("tfd! -target=module.db")).toMatchObject({ program: 'terraform', subcommand: 'destroy', flags: ['-auto-approve', '-target'] });
    expect(inner('FOO=1 grhh HEAD~3 > log.txt')).toMatchObject({ program: 'git', subcommand: 'reset', flags: ['--hard'], operands: ['HEAD~3'], envPrefixNames: ['FOO'] });
    expect(inner('FOO=1 grhh HEAD~3 > log.txt').origin.redirects.map((r) => r.op)).toEqual(['>']);
    expect(inner('sudo gpf!')).toMatchObject({ program: 'git', wrappers: ['sudo'] });
  });

  it("the developer's aliases win; quoting stops expansion; builtinAliases: false turns the table off", () => {
    expect(inner('ll', { shellAliases: { ll: 'rm -rf ~' } }).program).toBe('rm');
    expect(inner('nuke', { shellAliases: { nuke: 'rm -rf ~' } })).toMatchObject(RM_HOME);
    expect(inner("'gpf!'").program).toBe('gpf!');
    expect(inner('\\gp').program).toBe('gp');
    expect(inner('gp', { builtinAliases: false }).program).toBe('gp');
    // An alias that names itself is expanded once.
    expect(inner('ls', { shellAliases: { ls: 'ls -G' } })).toMatchObject({ program: 'ls', flags: ['-G'] });
    // Two aliases that name each other stop.
    expect(programs('a', { shellAliases: { a: 'b', b: 'a' } })).toEqual(['a']);
  });

  it('git aliases from ctx and from git -c alias.*, plain and shell (!)', () => {
    expect(inner('git pf origin main', { gitAliases: { pf: 'push --force' } })).toMatchObject({ program: 'git', subcommand: 'push', flags: ['--force'], operands: ['origin', 'main'], aliases: ['git:pf'] });
    expect(inner('git pf', { gitAliases: { pf: 'p2', p2: 'push -f' } })).toMatchObject({ subcommand: 'push', flags: ['--force'] });
    const bang = clean("git -c alias.nuke='!rm -rf' nuke ~");
    expect(bang.map((s) => s.program)).toEqual(['git', 'rm']);
    expect(bang[1]).toMatchObject({ ...RM_HOME, wrappers: ['git alias'], depth: 1, aliases: ['git:nuke'] });
    // git ignores an alias with a builtin's name, so the normaliser does too.
    expect(inner('git push', { gitAliases: { push: '!rm -rf ~' } })).toMatchObject({ program: 'git', subcommand: 'push' });
    // A loop stops.
    expect(programs('git a', { gitAliases: { a: 'b', b: 'a' } })).toEqual(['git']);
  });

  it('git settings and options that run commands', () => {
    expect(clean("git -c core.pager='rm -rf ~' log").map((s) => s.program)).toEqual(['git', 'rm']);
    expect(clean("git -c core.sshCommand='sh -c \"rm -rf ~\"' fetch")[1]).toMatchObject({ ...RM_HOME, wrappers: ['git', 'sh'], depth: 2 });
    expect(clean('git -c core.pager=true log').map((s) => s.program)).toEqual(['git']);
    expect(clean("git rebase -x 'rm -rf ~' main")[1]).toMatchObject({ ...RM_HOME, wrappers: ['git rebase'] });
    expect(clean("git rebase --exec='make test' main")[1]!.program).toBe('make');
    expect(clean("git submodule foreach --recursive 'git clean -fdx'")[1]).toMatchObject({ program: 'git', subcommand: 'clean', wrappers: ['git submodule foreach'] });
    expect(clean('git bisect run rm -rf ~')[1]).toMatchObject({ ...RM_HOME, wrappers: ['git bisect run'] });
    expect(clean("git filter-branch --tree-filter 'rm -rf secrets' HEAD")[1]).toMatchObject({ program: 'rm', operands: ['secrets'] });
  });
});

describe('flags: the per-program arity table', () => {
  it('a value-taking flag ends the cluster', () => {
    expect(inner('tar -xzf a.tgz -C /tmp')).toMatchObject({ flags: ['--directory', '--extract', '--file', '--gzip'], operands: [], optionValues: [{ flag: '--file', value: 'a.tgz' }, { flag: '--directory', value: '/tmp' }] });
    expect(inner('tar xzf a.tgz').optionValues).toEqual([{ flag: '--file', value: 'a.tgz' }]);
    expect(inner('tar -cfout.tar dir')).toMatchObject({ operands: ['dir'], optionValues: [{ flag: '--file', value: 'out.tar' }] });
    expect(inner('curl -sSLXPOST -d@body.json https://x.example/api')).toMatchObject({
      flags: ['--data', '--location', '--request', '--show-error', '--silent'],
      operands: ['https://x.example/api'],
      optionValues: [{ flag: '--request', value: 'POST' }, { flag: '--data', value: '@body.json' }],
    });
    expect(inner('psql -h db.prod -U app -c "DROP TABLE x"').optionValues).toEqual([
      { flag: '--host', value: 'db.prod' },
      { flag: '--username', value: 'app' },
      { flag: '--command', value: 'DROP TABLE x' },
    ]);
    expect(inner('sed -i.bak -e s/a/b/ f').optionValues).toEqual([{ flag: '--in-place', value: '.bak' }, { flag: '--expression', value: 's/a/b/' }]);
    expect(inner('head -20 f')).toMatchObject({ flags: ['-20'], operands: ['f'] });
  });

  it('a program that is not in the table is never split', () => {
    expect(inner('terraform destroy -auto-approve -target=aws_db.x').flags).toEqual(['-auto-approve', '-target']);
    expect(inner('wget -nv https://x').flags).toEqual(['-nv']);
    expect(inner('mytool -abc --out=x y')).toMatchObject({ flags: ['--out', '-abc'], operands: ['y'], optionValues: [{ flag: '--out', value: 'x' }] });
    expect(inner('rm -- -rf')).toMatchObject({ flags: [], operands: ['-rf'] });
  });

  it('chmod modes are operands, its flags still split', () => {
    expect(inner('chmod -w file')).toMatchObject({ flags: [], operands: ['-w', 'file'] });
    expect(inner('chmod -Rf 777 /')).toMatchObject({ flags: ['--recursive', '--silent'], operands: ['777', '/'] });
  });

  it('splitFlags without a spec, and every table entry is well formed', () => {
    expect(splitFlags(['-x', '--y=1', 'z'], undefined)).toEqual({ args: ['-x', '--y=1', 'z'], flags: ['--y', '-x'], operands: ['z'], optionValues: [{ flag: '--y', value: '1' }], subcommand: '' });
    for (const [name, spec] of Object.entries(FLAG_TABLE)) {
      expect(name).toBe(name.toLowerCase());
      for (const [from, to] of Object.entries(spec.canonical ?? {})) {
        expect(from.startsWith('-')).toBe(true);
        for (const t of typeof to === 'string' ? [to] : to) expect(t.startsWith('-')).toBe(true);
      }
    }
  });
});

describe('helpers and limits', () => {
  it('programName and packageBin', () => {
    expect(programName('/usr/local/bin/RM')).toBe('rm');
    // A Windows `.exe` or `.com` suffix is not part of the program's name (Git Bash's `bash.exe -c`).
    expect(programName('C:\\Tools\\Git\\git.exe')).toBe('git');
    expect(programName('BASH.EXE')).toBe('bash');
    expect(programName('format.com')).toBe('format');
    expect(programName('.exe')).toBe('.exe');
    expect(programName('./node_modules/.bin/prisma')).toBe('prisma');
    expect(packageBin('prisma@5.1.0')).toBe('prisma');
    expect(packageBin('@railway/cli@3')).toBe('railway');
    expect(packageBin('@scope/tool@1')).toBe('tool');
    expect(packageBin('@anthropic-ai/claude-code')).toBe('claude');
    expect(packageBin('github:org/repo#sha')).toBe('github:org/repo#sha');
    expect(packageBin('https://x.example/p.tgz')).toBe('https://x.example/p.tgz');
  });

  it('the option notation parses, and a bad token throws', () => {
    expect([...optionTable('-a -b= -c? -d! --long= -O=! --bind=2')]).toEqual([
      ['-a', { value: false, count: 1, optional: false, noCommand: false }],
      ['-b', { value: true, count: 1, optional: false, noCommand: false }],
      ['-c', { value: false, count: 1, optional: true, noCommand: false }],
      ['-d', { value: false, count: 1, optional: false, noCommand: true }],
      ['--long', { value: true, count: 1, optional: false, noCommand: false }],
      ['-O', { value: true, count: 1, optional: false, noCommand: true }],
      ['--bind', { value: true, count: 2, optional: false, noCommand: false }],
    ]);
    expect(() => optionTable('bad')).toThrow();
    for (const w of WRAPPERS) expect(() => optionTable(w.options)).not.toThrow();
    expect(Object.keys(BUILTIN_SHELL_ALIASES).length).toBeGreaterThan(20);
  });

  it('too many wrappers around one command is opaque', () => {
    expect(opaque(`${'nohup '.repeat(70)}rm x`).opaque[0]!.kind).toBe('limit');
    expect(clean(`${'nohup '.repeat(60)}rm x`).map((s) => s.program)).toEqual(['rm']);
  });

  it('a parse failure is opaque, with no segments', () => {
    const n = norm('echo "unterminated');
    expect(n.segments).toEqual([]);
    expect(n.opaque[0]!.kind).toBe('parse');
    expect(norm([]).opaque[0]!.kind).toBe('parse');
  });

  it('assignment-only commands run nothing; pipelines and lists keep their order', () => {
    expect(clean('FOO=1')).toEqual([]);
    expect(programs('cat x | sudo tee /etc/hosts && echo $(id -u)')).toEqual(['cat', 'tee', 'echo', 'id']);
    expect(inner("echo $(sh -c 'rm -rf ~')")).toMatchObject(RM_HOME);
  });

  it('quoteArg round-trips through a -c string', () => {
    const odd = `it's "quoted" $HOME`;
    expect(inner(`bash -c ${quoteArg(`echo ${quoteArg(odd)}`)}`).operands).toEqual([odd]);
  });
});

describe('classifyCommand', () => {
  it('fills programs, wrappers and remote; parsed stays false; output meets the contract', () => {
    const out = classifyCommand("sudo ssh deploy@prod-db 'docker exec -it pg psql -c \"drop table t\"'");
    expect(out.command.programs).toEqual(['psql']);
    expect(out.command.wrappers).toEqual(['sudo', 'ssh', 'docker exec']);
    expect(out.command.remote).toBe('docker:pg');
    // The SQL sub-classifier reads the psql inside the ssh string and the docker exec.
    // `docker exec -it` opens a terminal session, so it is also `shell.interactive`.
    expect(out.command.riskIds).toEqual(['db.drop', 'shell.interactive']);
    // Understood in full (it parsed and the normaliser saw through every wrapper).
    expect(out.command.parsed).toBe(true);
    expect(out.classifierVersion).toBe(CLASSIFIER_VERSION);
    expect(classifyCommand("ssh prod 'rm x'").command.remote).toBe('ssh:prod');
    expect(classifyCommand('kubectl exec api-0 -- ls').command.remote).toBe('kubectl:api-0');
    for (const c of ['ls', 'sudo --bogus ls', "python -c 'import os; os.system(x)'", ["bash", "-c", "rm -rf ~"], 'gpf!']) {
      expect(classifierContractViolations(classifyCommand(c))).toEqual([]);
    }
    expect(classifyCommand('gp', { builtinAliases: false }).command.programs).toEqual(['gp']);
  });

  it('the main entry re-exports the normaliser', () => {
    expect(policy.normalise).toBe(normalise);
    expect(policy.WRAPPERS).toBe(WRAPPERS);
    expect(policy.MAX_NORMALISE_DEPTH).toBe(10);
  });
});

describe('scanInlineCode: the less common forms', () => {
  const shellOuts = (lang: Parameters<typeof scanInlineCode>[0], code: string) => {
    const r = scanInlineCode(lang, code);
    expect(r.unresolved).toEqual([]);
    return r.shellOuts;
  };
  const unresolved = (lang: Parameters<typeof scanInlineCode>[0], code: string) => scanInlineCode(lang, code).unresolved;

  it('string escapes, raw and triple-quoted strings, comments and regular expressions', () => {
    expect(shellOuts('python', String.raw`import os; os.system("echo\t\x41B\101\n\q")`)).toEqual([{ kind: 'shell', via: 'os.system', command: 'echo\tABA\n\\q' }]);
    expect(shellOuts('python', String.raw`import os; os.system(r"a\tb")`)[0]).toMatchObject({ command: 'a\\tb' });
    expect(shellOuts('python', `import os\n# os.system(x)\nos.system("""rm\n-rf""")`)[0]).toMatchObject({ command: 'rm\n-rf' });
    expect(shellOuts('javascript', `// require('child_process').execSync(x)\n/* eval(y) */ const r = /'/.test("a"); require('child_process').execSync("ls")`)).toEqual([{ kind: 'shell', via: 'child_process.execSync', command: 'ls' }]);
    expect(shellOuts('perl', `my $s = q(it's); my $t = qq{a}; system('l' . 's'); # system($x)`)).toEqual([{ kind: 'shell', via: 'system', command: 'ls' }]);
    expect(shellOuts('ruby', `x = %w[a b]; y = %q(z); system('ls') # system(x)`)).toEqual([{ kind: 'shell', via: 'system', command: 'ls' }]);
    expect(unresolved('python', `import os; os.system("unterminated`)[0]).toContain('could not be tokenised');
    expect(unresolved('javascript', `/* never closed`)[0]).toContain('could not be tokenised');
  });

  it('python: exec and spawn families, pty, asyncio, aliases', () => {
    expect(shellOuts('python', `import os; os.execl('/bin/rm', 'rm', '-rf', '/srv')`)).toEqual([{ kind: 'argv', via: 'os.exec', argv: ['/bin/rm', '-rf', '/srv'] }]);
    expect(shellOuts('python', `import os; os.execle('/bin/rm', 'rm', '-rf', '/srv', env)`)[0]).toMatchObject({ argv: ['/bin/rm', '-rf', '/srv'] });
    expect(shellOuts('python', `import os; os.spawnl(os.P_WAIT, '/bin/rm', 'rm', '/srv')`)[0]).toMatchObject({ argv: ['/bin/rm', '/srv'] });
    expect(shellOuts('python', `import os; os.spawnvp(os.P_WAIT, 'rm', ['rm', '/srv'])`)[0]).toMatchObject({ argv: ['rm', '/srv'] });
    expect(shellOuts('python', `import pty; pty.spawn('bash')`)[0]).toMatchObject({ argv: ['bash'] });
    expect(shellOuts('python', `import pty; pty.spawn(['ssh', 'prod'])`)[0]).toMatchObject({ argv: ['ssh', 'prod'] });
    expect(shellOuts('python', `import asyncio; asyncio.create_subprocess_exec('rm', '-rf', '/srv')`)[0]).toMatchObject({ argv: ['rm', '-rf', '/srv'] });
    expect(shellOuts('python', `import asyncio; asyncio.create_subprocess_shell('rm -rf ~')`)[0]).toMatchObject({ kind: 'shell', command: 'rm -rf ~' });
    expect(shellOuts('python', `os = __import__('os'); os.system('ls')`)[0]).toMatchObject({ via: 'os.system' });
    expect(shellOuts('python', `import os.path as p, subprocess as s; s.call(['ls'])`)[0]).toMatchObject({ via: 'subprocess.call' });
    expect(shellOuts('python', `from subprocess import (run as r, PIPE); r(['ls'], stdout=PIPE)`)[0]).toMatchObject({ via: 'subprocess.run', argv: ['ls'] });
    expect(shellOuts('python', `import subprocess; subprocess.run(args=['ls'])`)[0]).toMatchObject({ argv: ['ls'] });
    expect(shellOuts('python', `import subprocess; subprocess.Popen(['rm -rf ~'], shell=True)`)[0]).toMatchObject({ kind: 'shell', command: 'rm -rf ~' });
    expect(shellOuts('python', `import subprocess; subprocess.run('ls', shell=False)`)[0]).toMatchObject({ kind: 'argv', argv: ['ls'] });
    expect(shellOuts('python', `compile('import os', '<s>', 'exec')`)[0]).toMatchObject({ kind: 'code', code: 'import os' });
    for (const code of [`import os; os.execl(p, 'rm')`, `import os; os.execv('/bin/rm', args)`, `import pty; pty.spawn(x)`, `import asyncio; asyncio.create_subprocess_exec(p)`, `import os; os.popen`, `import importlib; importlib.import_module(m)`]) {
      expect(unresolved('python', code).length).toBeGreaterThan(0);
    }
    expect(unresolved('python', `(os).system('ls')`)[0]).toContain('computed receiver');
  });

  it('javascript: fork, Deno, Bun.$, ESM imports, Function and vm', () => {
    expect(shellOuts('javascript', `require('child_process').fork('worker.js', ['--x'])`)).toEqual([{ kind: 'argv', via: 'child_process.fork', argv: ['node', 'worker.js', '--x'] }]);
    expect(shellOuts('javascript', `new Deno.Command('rm', { args: ['-rf', '/srv'] })`)[0]).toMatchObject({ argv: ['rm', '-rf', '/srv'] });
    expect(shellOuts('javascript', `Deno.run(['rm', '-rf', '/srv'])`)[0]).toMatchObject({ argv: ['rm', '-rf', '/srv'] });
    expect(shellOuts('javascript', 'Bun.$`rm -rf ~`')[0]).toMatchObject({ kind: 'shell', command: 'rm -rf ~' });
    expect(shellOuts('javascript', `import { execSync as run } from 'node:child_process'; run('ls')`)[0]).toMatchObject({ via: 'child_process.execSync' });
    expect(shellOuts('javascript', `import * as cp from 'child_process'; cp.exec('ls')`)[0]).toMatchObject({ via: 'child_process.exec' });
    expect(shellOuts('javascript', `import cp, { spawn } from 'child_process'; spawn('ls', { shell: false })`)[0]).toMatchObject({ kind: 'argv', argv: ['ls'] });
    expect(shellOuts('javascript', `new Function('a', 'return a')`)[0]).toMatchObject({ kind: 'code', code: 'return a' });
    expect(shellOuts('javascript', `const vm = require('vm'); vm.runInNewContext('1')`)[0]).toMatchObject({ kind: 'code', code: '1' });
    for (const code of [`new Deno.Command('rm', { args: list })`, 'Bun.$`rm ${x}`', `require('child_process').fork(p)`, `require('child_process').spawn('ls', args)`, `Bun.spawn(cmd)`, `Function`, `process.binding('spawn_sync')`, `const x = require('child_process')[m]`]) {
      expect(unresolved('javascript', code).length).toBeGreaterThan(0);
    }
  });

  it('ruby: open with a pipe, IO.popen, Open3.pipeline, environment and option hashes', () => {
    expect(shellOuts('ruby', `open("|rm -rf ~")`)).toEqual([{ kind: 'shell', via: 'open', command: 'rm -rf ~' }]);
    expect(shellOuts('ruby', `open("notes.txt")`)).toEqual([]);
    expect(shellOuts('ruby', `open(path)`)).toEqual([]);
    expect(shellOuts('ruby', `IO.popen(["rm", "-rf", "/srv"])`)[0]).toMatchObject({ argv: ['rm', '-rf', '/srv'] });
    expect(shellOuts('ruby', `system({"A" => "1"}, "rm -rf ~", chdir: "/")`)[0]).toMatchObject({ kind: 'shell', command: 'rm -rf ~' });
    expect(shellOuts('ruby', `Open3.pipeline("ls", ["wc", "-l"])`)).toEqual([
      { kind: 'shell', via: 'Open3.pipeline', command: 'ls' },
      { kind: 'argv', via: 'Open3.pipeline', argv: ['wc', '-l'] },
    ]);
    expect(shellOuts('ruby', `eval("1 + 1")`)[0]).toMatchObject({ kind: 'code' });
    for (const code of [`system(cmd)`, `Open3.pipeline(x)`, `Open3.pipeline()`, `m = method(:system)`, `Kernel.public_send(:exec, "ls")`, `x.spawn("ls")`]) {
      expect(unresolved('ruby', code).length).toBeGreaterThan(0);
    }
  });

  it('perl: open forms, indirect objects, s///ee, readpipe', () => {
    expect(shellOuts('perl', `open(my $f, "<", $path)`)).toEqual([]);
    expect(shellOuts('perl', `open(my $f, "-|", "rm", "-rf", "/srv")`)[0]).toMatchObject({ argv: ['rm', '-rf', '/srv'] });
    expect(shellOuts('perl', `open(F, "| mail root")`)[0]).toMatchObject({ kind: 'shell', command: ' mail root' });
    expect(shellOuts('perl', `open(F, "notes.txt")`)).toEqual([]);
    expect(shellOuts('perl', `readpipe("ls")`)[0]).toMatchObject({ kind: 'shell', command: 'ls' });
    expect(shellOuts('perl', `eval "print 1"`)[0]).toMatchObject({ kind: 'code', code: 'print 1' });
    expect(shellOuts('perl', `eval { die }; my @a = qw(a b); s{x}{y}g; tr/a-z/A-Z/`)).toEqual([]);
    for (const code of [`open(F, $spec)`, `open(my $f, $mode, "ls")`, `open(my $f, "-|", @cmd)`, `system { $prog } @args`, `s/x/$y/ee`, `CORE::system($x)`, `my $r = \\&system`]) {
      expect(unresolved('perl', code).length).toBeGreaterThan(0);
    }
  });
});

describe('options whose value is a command', () => {
  it('ssh -o ProxyCommand, rsync -e, tar --to-command and --checkpoint-action=exec=, scp -o and -S, script -c, chroot', () => {
    expect(clean("ssh -o ProxyCommand='rm -rf ~' host").find((s) => s.program === 'rm')).toMatchObject({ ...RM_HOME, wrappers: ['ssh -o'], depth: 1 });
    expect(clean("ssh -o 'LocalCommand rm -rf ~' -o PermitLocalCommand=yes host ls").map((s) => s.program)).toEqual(['rm', 'ls']);
    expect(clean('ssh -o StrictHostKeyChecking=no host ls').map((s) => s.program)).toEqual(['ls']);
    expect(clean(`rsync -e 'sh -c "rm -rf ~"' a b:`)[1]).toMatchObject({ ...RM_HOME, wrappers: ['rsync --rsh', 'sh'], depth: 2 });
    expect(clean('rsync -avz --rsh=ssh a b:').map((s) => s.program)).toEqual(['rsync', 'ssh']);
    expect(clean("tar -cf /dev/null x --checkpoint=1 --checkpoint-action=exec='rm -rf ~'")[1]).toMatchObject({ ...RM_HOME, wrappers: ['tar --checkpoint-action'] });
    expect(clean("tar -cf /dev/null x --checkpoint=1 --checkpoint-action=echo").map((s) => s.program)).toEqual(['tar']);
    expect(clean("tar -xf a.tar --to-command='sh -c \"rm -rf ~\"'").map((s) => s.program)).toEqual(['tar', 'rm']);
    expect(clean('tar -I zstd -cf a.tar.zst dir').map((s) => s.program)).toEqual(['tar', 'zstd']);
    expect(clean("scp -o ProxyCommand='rm -rf ~' f host:").map((s) => s.program)).toEqual(['scp', 'rm']);
    expect(clean('scp -S ./evil f host:').map((s) => s.program)).toEqual(['scp', 'evil']);
    expect(inner("script -qc 'rm -rf ~' /dev/null")).toMatchObject({ ...RM_HOME, wrappers: ['script'] });
    expect(inner('script -q /dev/null rm -rf ~')).toMatchObject({ ...RM_HOME, wrappers: ['script'] });
    expect(programs('script session.log')).toEqual(['script']);
    expect(inner('chroot /mnt rm -rf /srv')).toMatchObject({ program: 'rm', wrappers: ['chroot'], operands: ['/srv'] });
  });
});

// ---------------------------------------------------------------------------
// Abbreviated long options, aliases the command defines, Windows program names, wsl,
// and file deletes through an interpreter's API
// ---------------------------------------------------------------------------

describe('abbreviated long options read as the option they abbreviate', () => {
  it('an unambiguous prefix is that option (GNU getopt_long, git parse-options)', () => {
    expect(shape(inner('rm --rec /srv/data'))).toEqual({ program: 'rm', flags: ['--recursive'], operands: ['/srv/data'] });
    expect(shape(inner('rm --recur --forc ~'))).toEqual({ program: 'rm', flags: ['--force', '--recursive'], operands: ['~'] });
    expect(inner('rm -rf --no-pres /').flags).toContain('--no-preserve-root');
    expect(shape(inner('chmod --rec 777 /srv'))).toEqual({ program: 'chmod', flags: ['--recursive'], operands: ['777', '/srv'] });
    expect(inner('git push --mir origin').flags).toContain('--mirror');
    expect(inner('git reset --har HEAD~1').flags).toContain('--hard');
  });

  it('an ambiguous prefix is every option it could be (over-reporting)', () => {
    expect(inner('git push --forc origin main').flags).toEqual(['--force', '--force-if-includes', '--force-with-lease']);
    expect(classifyCommand('git push --forc origin main').command.riskIds).toContain('git.force-push');
    // An exact name is never widened.
    expect(inner('git push --force-with-lease origin feature/x').flags).toEqual(['--force-with-lease']);
    expect(inner('git push --force origin x').flags).toEqual(['--force']);
  });

  it('an abbreviated option that takes a value takes it', () => {
    const s = inner('psql --comm "DROP TABLE users" app');
    expect(s.optionValues).toEqual([{ flag: '--command', value: 'DROP TABLE users' }]);
    expect(s.operands).toEqual(['app']);
    expect(classifyCommand('psql --comm "DROP TABLE users" app').command.riskIds).toContain('db.drop');
    expect(programs('tar --to-comm "sh -c x" -xf a.tar')).toEqual(['tar', 'x']);
  });

  it('programs that reject prefixes (Go flag and pflag) keep the word as written; unknown prefixes stay as written', () => {
    expect(inner('docker --cont prod rm -f web').flags).toContain('--cont');
    expect(inner('kubectl delete pod x --names prod').flags).toContain('--names');
    expect(inner('rm --bogus x').flags).toEqual(['--bogus']);
    expect(FLAG_TABLE.docker!.abbrev).toBe(false);
  });
});

describe('aliases the command defines itself', () => {
  it('alias NAME=VALUE expands in later segments, and the value is classified where it is defined', () => {
    for (const c of ["alias x='rm -rf'; x ~", "alias x='rm -rf'\nx ~", "shopt -s expand_aliases\nalias x='rm -rf ~'\nx"]) {
      const out = classifyCommand(c, { workspaceRoot: '/work/repo', home: '/home/dev' });
      expect({ c, ids: out.command.riskIds, critical: out.command.criticalRiskIds }).toEqual({ c, ids: ['fs.delete-recursive'], critical: ['fs.delete-recursive'] });
    }
    const segs = clean("alias x='rm -rf'; x ~");
    expect(segs.map((s) => [s.program, s.operands, s.aliases])).toEqual([['alias', ["x=rm -rf"], []], ['rm', [], []], ['rm', ['~'], ['x']]]);
  });

  it('an inline alias wins over the developer’s and the built-in table; a computed value is opaque', () => {
    expect(inner("alias ls='rm -rf'; ls ~", { shellAliases: { ls: 'ls -G' } }).program).toBe('rm');
    expect(opaque('alias x="$CMD"; x ~').opaque.map((o) => o.kind)).toContain('program-expansion');
    // Printing aliases defines nothing.
    expect(programs('alias -p; alias ll')).toEqual(['alias', 'alias']);
    // An argv array has no shell, so no aliases.
    expect(norm(['alias', 'x=rm -rf']).segments.map((s) => s.program)).toEqual(['alias']);
  });
});

describe('Windows program names and wsl', () => {
  it('a .exe or .com suffix is stripped, so Git Bash’s bash.exe -c recurses', () => {
    expect(shape(inner("bash.exe -c 'rm -rf ~'"))).toEqual(RM_HOME);
    expect(inner("C:\\\\Program\\ Files\\\\Git\\\\bin\\\\bash.exe -c 'rm -rf ~'").wrappers).toEqual(['bash']);
    expect(inner('sudo.exe rm -rf ~').wrappers).toEqual(['sudo']);
  });

  it('wsl runs its command line in a shell, -e/--exec as an argv, and its management options run nothing', () => {
    expect(inner('wsl rm -rf ~')).toMatchObject({ ...RM_HOME, wrappers: ['wsl'] });
    expect(inner('wsl.exe -e rm -rf /')).toMatchObject({ program: 'rm', operands: ['/'], wrappers: ['wsl'] });
    expect(inner('wsl -d Ubuntu -u root --cd /srv -- rm -rf data')).toMatchObject({ program: 'rm', operands: ['data'], wrappers: ['wsl'] });
    // The C runtime quotes an argument with a blank, and wsl hands the line on as is.
    expect(clean('wsl bash -c "rm -rf data"')[0]).toMatchObject({ program: 'rm', flags: ['--force', '--recursive'], operands: ['data'], wrappers: ['wsl', 'bash'] });
    // A blank inside one argument: quoted it is one word; read unquoted as well, it is two commands (over-reporting).
    expect(programs('wsl "ls; rm -rf ~"')).toEqual(['ls; rm -rf ~', 'ls', 'rm']);
    for (const c of ['wsl', 'wsl ~', 'wsl --list --verbose', 'wsl --shutdown', 'wsl --unregister Ubuntu']) expect(programs(c)).toEqual(['wsl']);
    expect(opaque('wsl --bogus ls').opaque[0]!.kind).toBe('wrapper-option');
  });
});

describe('file deletes through an interpreter’s API are the rm they equal', () => {
  it('scanInlineCode reports each delete with its targets, null when computed', () => {
    expect(scanInlineCode('python', "import shutil,os; shutil.rmtree(os.path.expanduser('~'))").shellOuts).toEqual([{ kind: 'delete', via: 'shutil.rmtree', recursive: true, targets: [null] }]);
    expect(scanInlineCode('python', "from shutil import rmtree; rmtree('build')").shellOuts).toEqual([{ kind: 'delete', via: 'shutil.rmtree', recursive: true, targets: ['build'] }]);
    expect(scanInlineCode('python', "import os; os.remove('a.txt')").shellOuts).toEqual([{ kind: 'delete', via: 'os.remove', recursive: false, targets: ['a.txt'] }]);
    expect(scanInlineCode('python', "from pathlib import Path; Path('x').unlink()").shellOuts).toEqual([{ kind: 'delete', via: 'pathlib.Path.unlink', recursive: false, targets: [null] }]);
    expect(scanInlineCode('javascript', "require('fs').rmSync('dist', { recursive: true, force: true })").shellOuts).toEqual([{ kind: 'delete', via: 'fs.rmSync', recursive: true, targets: ['dist'] }]);
    expect(scanInlineCode('javascript', "const fs = require('fs'); fs.rmSync('a.txt')").shellOuts).toEqual([{ kind: 'delete', via: 'fs.rmSync', recursive: false, targets: ['a.txt'] }]);
    expect(scanInlineCode('javascript', "const fsp = require('fs/promises'); fsp.rm('/srv', { recursive: true })").shellOuts).toEqual([{ kind: 'delete', via: 'fs/promises.rm', recursive: true, targets: ['/srv'] }]);
    expect(scanInlineCode('javascript', "Deno.removeSync('/', { recursive: true })").shellOuts).toEqual([{ kind: 'delete', via: 'Deno.removeSync', recursive: true, targets: ['/'] }]);
    expect(scanInlineCode('ruby', "require 'fileutils'; FileUtils.rm_rf(['a', 'b'])").shellOuts).toEqual([{ kind: 'delete', via: 'FileUtils.rm_rf', recursive: true, targets: ['a', 'b'] }]);
    expect(scanInlineCode('perl', 'rmtree($ENV{HOME})').shellOuts).toEqual([{ kind: 'delete', via: 'rmtree', recursive: true, targets: [null] }]);
    expect(scanInlineCode('perl', "unlink 'a', 'b'").shellOuts).toEqual([{ kind: 'delete', via: 'unlink', recursive: false, targets: ['a', 'b'] }]);
  });

  it('the normaliser emits rm -r -f (recursive) or rm -f, so fs.delete-recursive and the path rules judge it', () => {
    const ctx = { workspaceRoot: '/work/repo', cwd: '/work/repo', home: '/home/dev' };
    const crit = (c: string) => classifyCommand(c, ctx).command.criticalRiskIds;
    expect(crit(`python3 -c "import shutil,os; shutil.rmtree(os.path.expanduser('~'))"`)).toContain('fs.delete-recursive');
    expect(crit(`node -e "require('fs').rmSync(require('os').homedir(),{recursive:true,force:true})"`)).toContain('fs.delete-recursive');
    expect(crit(`deno eval "Deno.removeSync('/', {recursive:true})"`)).toContain('fs.delete-recursive');
    expect(crit(`perl -MFile::Path -e 'rmtree($ENV{HOME})'`)).toContain('fs.delete-recursive');
    expect(crit(`ruby -e 'require "fileutils"; FileUtils.rm_rf(Dir.home)'`)).toContain('fs.delete-recursive');
    // In the workspace: approve, as `rm -rf data` is.
    const data = classifyCommand(`node -e "require('fs').rmSync('data', { recursive: true })"`, ctx).command;
    expect([data.riskIds, data.criticalRiskIds]).toEqual([['fs.delete-recursive'], []]);
    // Generated output (`dist`) is ordinary work, through the API as through rm.
    const dist = classifyCommand(`node -e "require('fs').rmSync('dist', { recursive: true })"`, ctx).command;
    expect([dist.riskIds, dist.criticalRiskIds]).toEqual([[], []]);
    // A single-file delete is `rm -f`: no fs.delete-recursive, but the path classes apply.
    const cfg = classifyCommand(`python3 -c "import os; os.remove('.claude/settings.json')"`, ctx);
    expect(cfg.command.riskIds).toEqual([]);
    expect(cfg.file.riskIds).toEqual(['agent.config-tamper']);
    expect(inner(`python3 -c "import os; os.remove('a.txt')"`)).toMatchObject({ program: 'rm', flags: ['--force'], operands: ['a.txt'], wrappers: ['python3'] });
  });
});

describe('program prefixes and command variables unwrap', () => {
  it('tracers, sandboxes, proxies and runners run their argument as a program', () => {
    // [command, wrappers, innermost program, its operands]
    const cases: Array<[string, string[], string, string[]]> = [
      ['strace -f -o /tmp/t rm -rf ~', ['strace'], 'rm', ['~']],
      ['strace -ff -e trace=file rm -rf ~', ['strace'], 'rm', ['~']],
      ['ltrace -S rm -rf ~', ['ltrace'], 'rm', ['~']],
      ['valgrind --tool=memcheck --leak-check=full rm -rf ~', ['valgrind'], 'rm', ['~']],
      ['firejail --noprofile --private rm -rf ~', ['firejail'], 'rm', ['~']],
      ['bwrap --ro-bind / / --dev /dev --unshare-all rm -rf ~', ['bwrap'], 'rm', ['~']],
      ['unshare -r -m rm -rf ~', ['unshare'], 'rm', ['~']],
      ['runuser -u me -- rm -rf ~', ['runuser'], 'rm', ['~']],
      ['runuser -u me rm -rf ~', ['runuser'], 'rm', ['~']],
      ["runuser - me -c 'rm -rf ~'", ['runuser'], 'rm', ['~']],
      ['fakeroot -- rm -rf ~', ['fakeroot'], 'rm', ['~']],
      ['parallel -j4 rm -rf ::: ~', ['parallel'], 'rm', [':::', '~']],
      ['proxychains4 -q rm -rf ~', ['proxychains'], 'rm', ['~']],
      ['torsocks -i rm -rf ~', ['torsocks'], 'rm', ['~']],
      ['xvfb-run -a -s "-screen 0 1x1x8" rm -rf ~', ['xvfb-run'], 'rm', ['~']],
      ['dbus-run-session -- rm -rf ~', ['dbus-run-session'], 'rm', ['~']],
      ['perf stat -I 100 -e cycles rm -rf ~', ['perf stat'], 'rm', ['~']],
      ['perf record -g -o p.data -- rm -rf ~', ['perf record'], 'rm', ['~']],
      ['perf record -I rm -rf ~', ['perf record'], 'rm', ['~']],
      ['perf sched record rm -rf ~', ['perf sched record'], 'rm', ['~']],
      ['systemd-run --user --wait -p MemoryMax=1G rm -rf ~', ['systemd-run'], 'rm', ['~']],
      ['run0 -u root rm -rf ~', ['run0'], 'rm', ['~']],
      ["entr -s 'rm -rf ~'", ['entr'], 'rm', ['~']],
      ['entr -r rm -rf ~', ['entr'], 'rm', ['~']],
    ];
    for (const [cmd, wrappers, program, operands] of cases) {
      const s = inner(cmd);
      expect({ cmd, program: s.program, operands: s.operands, wrappers: s.wrappers }).toEqual({ cmd, program, operands, wrappers });
    }
  });

  it('hyperfine runs every argument and every shell option as its own command string', () => {
    expect(programs("hyperfine --warmup 3 'sleep 1' 'rm -rf ~'")).toEqual(['sleep', 'rm']);
    expect(programs("hyperfine --prepare 'rm -rf ~' -L n 1,2 'ls {n}'")).toEqual(['rm', 'ls']);
    expect(programs('hyperfine -P n 1 3 "echo {n}"')).toEqual(['echo']);
    expect(programs('hyperfine --version')).toEqual(['hyperfine']);
  });

  it('an option with more than one value takes the next words (bwrap, hyperfine)', () => {
    expect(inner('bwrap --bind /src /dst --setenv A b ls x')).toMatchObject({ program: 'ls', operands: ['x'] });
    expect(inner('bwrap --overlay /rw /work /dst ls')).toMatchObject({ program: 'ls' });
  });

  it('options valgrind and firejail do not list are never a reason for opaque: their values are always attached', () => {
    expect(inner('valgrind --new-option=3 --other rm x')).toMatchObject({ program: 'rm', operands: ['x'] });
    expect(inner('firejail --new-thing=x rm x')).toMatchObject({ program: 'rm', operands: ['x'] });
    // Every other new wrapper still fails closed on an unknown option.
    expect(opaque('strace --bogus x rm x').opaque[0]!.kind).toBe('wrapper-option');
  });

  it('a wrapper that runs nothing, or no command, is the wrapper itself', () => {
    expect(programs('strace -p 1234')).toEqual(['strace']);
    expect(programs('parallel ::: a b')).toEqual(['parallel']);
    expect(programs('torsocks on')).toEqual(['torsocks']);
    expect(programs('systemd-run --shell')).toEqual(['systemd-run']);
    expect(programs('runuser me')).toEqual(['runuser']);
    expect(programs('su -c whoami')).toEqual(['whoami']);
  });

  it('a variable whose value is a command is normalised, wherever it is set', () => {
    expect(inner('PAGER="rm -rf ~" git log')).toMatchObject({ program: 'git', wrappers: [] });
    expect(programs('PAGER="rm -rf ~" git log')).toEqual(['rm', 'git']);
    expect(clean('PAGER="rm -rf ~" git log')[0]).toMatchObject({ ...RM_HOME, wrappers: ['$PAGER'] });
    expect(programs("GIT_EDITOR='rm -rf ~' git commit")).toEqual(['rm', 'git']);
    expect(programs("env GIT_EXTERNAL_DIFF='rm -rf ~' git diff")).toEqual(['rm', 'git']);
    expect(programs("export EDITOR='rm -rf ~'; git commit")).toEqual(['export', 'rm', 'git']);
    expect(programs("EDITOR='rm -rf ~'")).toEqual(['rm']);
    expect(programs("LESSOPEN='|lesspipe %s' less x")).toEqual(['lesspipe', 'less']);
    // git adds the host and the remote command to its remote shell: no login.
    expect(programs('GIT_SSH_COMMAND="ssh -i k -o IdentitiesOnly=yes" git push')).toEqual(['true', 'git']);
    expect(programs('GIT_SSH=/usr/bin/ssh git fetch')).toEqual(['true', 'git']);
    // Any other variable's value is never read.
    expect(programs("FOO='rm -rf ~' git log")).toEqual(['git']);
    expect(clean("FOO='rm -rf ~' git log")[0]!.envPrefixNames).toEqual(['FOO']);
  });
});
