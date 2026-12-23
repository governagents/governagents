/** Compiled by `compiled-self.test.ts`: says what a compiled program thinks it is. */
import { compiledSelf } from '../../src/hook/main';
import { installedBinary } from '../../src/writers/common';

process.stdout.write(JSON.stringify({ modulePath: import.meta.path, installed: installedBinary(), self: compiledSelf() }));
