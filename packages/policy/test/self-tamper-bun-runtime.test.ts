/**
 * `agent.self-tamper`, extended after review: the `swayantra` binary is a
 * compiled Bun executable, and the Bun runtime reads `BUN_BE_BUN`, `BUN_OPTIONS` and
 * `BUN_INSPECT…` before any of its code runs. Started that way, the binary runs the caller's code,
 * and on macOS that code is inside the program the keychain item trusts, so it reads the CLI login
 * with no prompt (`packages/cli/src/credentials/store.ts`). From a governed session that is as much
 * self-tamper as `swayantra logout`:
 *
 *   - a Bun runtime variable on a `swayantra` or `swayantrad` invocation, inline (`VAR=…`), through
 *     `env` or `sudo env`, whatever the subcommand;
 *   - the bun CLI's own first words (`-e`, `--eval`, `-p`, `--print`, `run`, `x`, `repl`, `--preload`,
 *     `--inspect…`, or a script path), which `swayantra` itself does not take, for a variable an
 *     earlier `export` set;
 *   - and not: the binary's own commands, the documented hook and exec-lease commands (`env -i`, and
 *     `env -u BUN_BE_BUN …`, which removes the variables), or `bun` itself.
 */
import { describe, expect, it } from 'bun:test';
import { classifyCommand } from '../src/commands';
import { DEFAULT_CASE_CONTEXT, raisedIds, tierOf } from './helpers/catalog-corpus';

const classify = (c: string) => classifyCommand(c, { ...DEFAULT_CASE_CONTEXT });

describe('agent.self-tamper: running the swayantra binary as the bun CLI', () => {
  it('a Bun runtime variable on the invocation (inline, through env, through sudo env) is self-tamper at the critical tier', () => {
    for (const c of [
      "BUN_BE_BUN=1 /usr/local/bin/swayantra -e 'console.log(1)'",
      'env BUN_BE_BUN=1 swayantra -e x',
      "BUN_OPTIONS='--preload x.js' swayantra --version",
      'BUN_OPTIONS=--preload=./x.js /usr/local/bin/swayantra decisions tail',
      'BUN_INSPECT=127.0.0.1:9229 swayantra hook claude-code',
      'BUN_INSPECT_CONNECT_TO=ws://127.0.0.1:1 swayantra policy check',
      'sudo -E env BUN_BE_BUN=1 swayantrad',
      "bash -c 'BUN_BE_BUN=1 swayantra repl'",
    ]) {
      expect({ c, ids: raisedIds(classify(c)) }).toEqual({ c, ids: expect.arrayContaining(['agent.self-tamper']) });
      expect({ c, tier: tierOf(classify(c), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
  });

  it('the bun CLI\'s own first words are self-tamper even with no variable on the line (an earlier export may have set one)', () => {
    for (const c of ["swayantra -e 'x'", 'swayantra --eval=1', 'swayantra -p 1', 'swayantra --print 1', 'swayantra run x.ts', 'swayantra x cowsay', 'swayantra repl', 'swayantra ./x.js', 'swayantra /tmp/a.mjs', 'swayantra --preload ./p.ts', 'swayantra --inspect-brk=127.0.0.1:9229 hook claude-code']) {
      expect({ c, ids: raisedIds(classify(c)) }).toEqual({ c, ids: expect.arrayContaining(['agent.self-tamper']) });
    }
  });

  it('the binary\'s own commands, the documented hook and exec-lease forms, and bun itself are not', () => {
    for (const c of [
      'swayantra --version',
      'swayantra policy check',
      'swayantra decisions tail --once',
      'swayantra evidence verify bundle.json',
      'swayantra docs agents',
      '/usr/bin/env -i /usr/local/bin/swayantra hook claude-code --timeout 600',
      "/usr/bin/env -u BUN_BE_BUN -u BUN_OPTIONS -u BUN_INSPECT /usr/local/bin/swayantra exec --lease abc -- /bin/zsh -f -c 'ls'",
      'BUN_OPTIONS=--smol bun test',
    ]) {
      expect({ c, ids: raisedIds(classify(c)) }).toEqual({ c, ids: expect.not.arrayContaining(['agent.self-tamper']) });
    }
  });
});
