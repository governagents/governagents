/**
 * The entry `scripts/release/build-npm.mjs` bundles into the npm wrapper as `bin/swayantra.js`: the wrapper package is the directory above `bin/`. See `./npm-launcher.ts`.
 *
 * The script's own path comes from `process.argv[1]` resolved through symbolic links (npm's
 * `node_modules/.bin/swayantra` is a link to it), not `__dirname`, which the bundler fixes at build
 * time to the build machine's directory.
 */
import { realpathSync } from 'node:fs';
import * as path from 'node:path';
import { launch } from './npm-launcher';

const self = process.argv[1];
if (!self) {
  process.stderr.write('governagents (npm): refused: cannot tell where the launcher is installed\n');
  process.exit(1);
}
launch(path.resolve(path.dirname(realpathSync(self)), '..'), process.argv.slice(2));
