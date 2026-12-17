/**
 * `governagents evidence verify <bundle.json> [--json] [--tsa-ca <ca.pem>]`, moved out of the
 * dispatcher into the command table. Loaded with `import()`.
 *
 * `args` are the words after `evidence`. Returns the exit code, or `'usage'`.
 */
import { writeFileSync } from 'node:fs';
import { clientFromEnv, formatReport, verifyFile, type ApiClient } from '../index';
import { cliArgs } from '../cli-args';

export interface EvidenceDeps {
  client?: Pick<ApiClient, 'get'>;
  write?: (line: string) => void;
}

export async function evidenceMain(args: readonly string[], deps: EvidenceDeps = {}): Promise<number | 'usage'> {
  const { flag, positional } = cliArgs(args);
  const [command, file] = positional;
  const write = deps.write ?? console.log;
  if (command === 'export') {
    const options = new Map<string, string>();
    const accepted = new Set(['out', 'from-seq', 'to-seq', 'max-entries']);
    for (let i = 1; i < args.length; i += 2) {
      const key = args[i]?.slice(2);
      const value = args[i + 1];
      if (!args[i]?.startsWith('--') || !key || !accepted.has(key) || options.has(key) || !value || value.startsWith('--')) return 'usage';
      options.set(key, value);
    }
    const out = options.get('out');
    if (!out) return 'usage';
    const query = new URLSearchParams();
    for (const [option, field] of [['from-seq', 'fromSeq'], ['to-seq', 'toSeq'], ['max-entries', 'maxEntries']] as const) {
      const value = options.get(option);
      if (value === undefined) continue;
      const n = Number(value);
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(n) || n < (option === 'max-entries' ? 1 : 0)) return 'usage';
      query.set(field, String(n));
    }
    if (options.has('from-seq') && options.has('to-seq') && Number(options.get('from-seq')) > Number(options.get('to-seq'))) return 'usage';
    const suffix = query.size ? `?${query}` : '';
    const bundle = await (deps.client ?? clientFromEnv()).get<unknown>(`/evidence/chain-bundle${suffix}`);
    writeFileSync(out, `${JSON.stringify(bundle, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    write(`Evidence exported to ${out}. Verify it with governagents evidence verify ${JSON.stringify(out)}.`);
    return 0;
  }
  if (command !== 'verify' || !file) return 'usage';
  const report = verifyFile(file, { tsaCaFile: args.includes('--tsa-ca') ? args[args.indexOf('--tsa-ca') + 1] ?? null : null });
  write(flag('json') ? JSON.stringify(report, null, 2) : formatReport(report));
  return report.ok ? 0 : 1;
}
