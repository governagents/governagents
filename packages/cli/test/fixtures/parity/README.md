# The golden-parity fixture tree

`tree/` is copied into the parity test's sandbox home (`<sandbox>/home/work/doc`), so every path the hook sees under
it goes out as `~/work/doc/...` on macOS and Linux and `~\work\doc\...` on Windows. The test adds `.git/HEAD` at run
time (git refuses to commit a `.git` entry). `bin/` is the whole `PATH` the hook runs with; it holds no program, so no
command resolves on any platform. Every file here keeps its exact bytes on every checkout (`.gitattributes`, `-text`),
so content hashes are the same on Windows. The golden files are `../../golden/parity.json`; regenerate them with
`UPDATE_GOLDEN=1 bun test test/golden-parity.test.ts` on macOS or Linux and review the diff.
