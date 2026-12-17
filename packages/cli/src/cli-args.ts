/**
 * The flag reading the `policy`, `evidence` and `decisions` groups have used, shared
 * by their command modules (guardrails this moved them out of the dispatcher). `--name` is a flag
 * anywhere; `opt` takes the word after `--name`; positional words skip every `--…` word and the value
 * after `--format` and `--out`.
 */
export interface CliArgs {
  flag: (name: string) => boolean;
  opt: (name: string, fallback: string) => string;
  positional: string[];
}

export function cliArgs(args: readonly string[]): CliArgs {
  const flag = (name: string) => args.includes(`--${name}`);
  const opt = (name: string, fallback: string) => { const i = args.indexOf(`--${name}`); return i >= 0 && args[i + 1] ? args[i + 1]! : fallback; };
  const positional = args.filter((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1]!.startsWith('--') && ['format', 'out'].includes(args[i - 1]!.slice(2))));
  return { flag, opt, positional };
}
