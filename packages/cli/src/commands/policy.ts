/**
 * `governagents policy check|plan|apply|add|packs`, moved out of
 * the dispatcher into the command table. Loaded with `import()` from
 * `bin/governagents.ts`, so Cedar (through `../index`) never loads on the hook's start-up.
 *
 * `args` are the words after `policy`. Returns the exit code, or `'usage'` for a sub-command it does
 * not know (the dispatcher prints the usage and exits 1).
 */
import { addStarterPack, applyPlan, checkPolicies, clientFromEnv, describeServerRefusal, formatCheck, isFloorPackSlug, loadPolicyDir, planPolicies, refusedChanges, STARTER_PACKS } from '../index';
import { cliArgs } from '../cli-args';

export async function policyMain(args: readonly string[]): Promise<number | 'usage'> {
  const { flag, opt, positional } = cliArgs(args);
  const [command, ...rest] = positional;
  if (command === 'packs') { for (const p of STARTER_PACKS) console.log(`${p.slug.padEnd(40)} ${p.recommendedMode ? `[${p.recommendedMode}] ` : ''}${p.description}`); return 0; }
  if (command === 'add') {
    // A pack with a recommended mode (the coding-agent packs) also gets it in bindings.json.
    const added = addStarterPack(rest[0] ?? '', rest[1] ?? 'policies', { force: flag('force') });
    for (const line of added.lines) (added.ok ? console.log : console.error)(line);
    return added.ok ? 0 : 1;
  }
  if (command !== 'check' && command !== 'plan' && command !== 'apply') return 'usage';
  const dir = rest[0] ?? 'policies';
  const loaded = loadPolicyDir(dir);
  if (command === 'check') {
    const result = checkPolicies(loaded);
    console.log(formatCheck(result, opt('format', 'text') as 'text'));
    return result.ok ? 0 : 1;
  }
  const check = checkPolicies(loaded);
  if (!check.ok) { console.error(formatCheck(check, 'text')); return 1; }
  // The directory's warnings (a floor pack given a mode below enforce, say) on stderr.
  for (const w of loaded.warnings) console.error(`! ${w}`);
  const client = clientFromEnv();
  const plan = await planPolicies(loaded, client, { prune: flag('prune') });
  // A change the floor lock refuses is listed, never sent, and makes plan and apply exit 1.
  const refused = refusedChanges(plan);
  if (command === 'plan') {
    if (flag('json')) console.log(JSON.stringify(plan, null, 2));
    else {
      for (const c of plan.changes) console.log(`${c.kind === 'refused' ? '✗' : '~'} ${c.detail}`);
      for (const u of plan.unchanged) console.log(`= ${u} unchanged`);
      for (const r of plan.remoteOnly) console.log(`? ${r} exists on the tenant only (--prune archives it${isFloorPackSlug(r) ? '; a safety floor is never archived' : ''})`);
      console.log(`${plan.changes.length - refused.length} change(s)${refused.length ? `, ${refused.length} refused (safety floor)` : ''}`);
    }
    return refused.length ? 1 : 0;
  }
  if (refused.length) {
    // Nothing is sent, so a plan never stops half-applied on a floor pack.
    for (const c of refused) console.error(`✗ ${c.detail}`);
    console.error(`nothing applied: ${refused.length} change(s) refused by the safety floor; fix the directory and run apply again`);
    return 1;
  }
  try {
    const { applied, waiting } = await applyPlan(loaded, plan, client, (l) => console.log(l));
    console.log(`${applied} change(s) applied${waiting ? `, ${waiting} waiting for a second person (Rules page in the console)` : ''}`);
    return 0;
  } catch (err) {
    // A 422 the server still sent (applyPlan printed it as it came): stop here, exit 1.
    if (describeServerRefusal(err)) { console.error('apply stopped: the change above was refused by the server; the changes before it are applied'); return 1; }
    throw err;
  }
}
