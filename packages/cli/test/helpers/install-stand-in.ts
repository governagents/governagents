/**
 * It
 * records how it was run in `$SWAYANTRA_TEST_MARKER`, so the test can tell that nothing ran before the checks:
 *
 *   release verify …   exit $SWAYANTRA_TEST_VERIFY_EXIT (default 0)
 *   hold <ms>          stay running for <ms> (a hook running from the installed copy)
 *   anything else      print it and exit 0 (`init` among them)
 */
import { appendFileSync } from 'node:fs';

const args = process.argv.slice(2);
const marker = process.env.SWAYANTRA_TEST_MARKER;
if (marker) appendFileSync(marker, `${args.join(' ')}\n`);
if (args[0] === 'release') process.exit(Number(process.env.SWAYANTRA_TEST_VERIFY_EXIT ?? '0'));
if (args[0] === 'hold') setTimeout(() => process.exit(0), Number(args[1] ?? '30000'));
else {
  process.stdout.write(`stand-in ${args.join(' ')}\n`);
  process.exit(0);
}
