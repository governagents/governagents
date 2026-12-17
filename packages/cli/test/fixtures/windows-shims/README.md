# Windows package-manager shims

The shims `test/ecd-windows.test.ts` reads, written by the package managers' own generators, not by hand
(read and run 2026-10-20):

- `npm/node_modules/.bin/`: `cmd-shim` 8.0.0, the copy npm 11.16.0 bundles (`npm/node_modules/cmd-shim`), run on
  `node_modules/typescript/bin/tsc` (a `#!/usr/bin/env node` script) and `node_modules/native-tool/bin/tool.exe`
  (no shebang). It writes `<bin>.cmd` with CRLF line ends, `<bin>.ps1` and the extensionless sh shim `<bin>`
  that Git Bash runs. The targets themselves were removed after the run.
- `pnpm/node_modules/.bin/`: `@zkochan/cmd-shim` 6.0.0, the copy pnpm 9.12.0 bundles in `dist/pnpm.cjs`, run
  with Windows path rules (`path.win32`) on `C:\Users\Ada\repo\node_modules\typescript\bin\tsc`: `tsc` with
  the `nodePath` option pnpm passes for its virtual store (`NODE_PATH` lines), `tsc-plain` without it.

The byte layout is what the generators produce on Windows: `cmd-shim` builds the relative target with
`path.relative` and joins it with `\` for the `.cmd` file and `/` for the others, so the output does not depend
on the host it ran on. `.gitattributes` keeps these files' bytes (`-text`).

Bun's `.bunx` files are built in the test from the layout in Bun's encoder
(`src/install/windows-shim/BinLinkingShim.rs`, oven-sh/bun at c1df64b), not committed.

The root `.gitignore` ignores every `node_modules/`; its `!packages/cli/test/fixtures/windows-shims/*/node_modules/`
line keeps these two folders in the repository.
