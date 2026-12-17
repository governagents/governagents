# Hook import-graph fixtures

Inputs for `../../lint-hook-imports.test.ts`: each file is a pretend hook entry that
`scripts/lint-hook-imports.mjs` must pass or fail. None of them is built, run or
type-checked (`packages/cli/tsconfig.json` covers `src`, `bin` and `scripts` only).

`commands-subpath.ts` imports the classifier and the
detectors through `@governagents/policy/commands` and `@governagents/policy/classify`
and must pass. The failing cases (a `commands` subpath that reaches
`./cedar`, an allowed third-party package that reaches cedar-wasm, leaves its
package or imports one that is not allowed) need a package layout of their own,
so the test builds them as small repositories in a temporary directory.

`classifier-entry.ts` is the one fixture CI also uses as a
root: `node scripts/lint-hook-imports.mjs --bundle` (no `--entry`) walks, bundles
and compiles it beside the hook entry (`BUNDLE_ONLY_ENTRIES`), because the hook
entry does not import the classifier for now. It calls
`classifyCommand`, `analyseCommand`, `classifyFileTool` and `scanText`, so the
bundler keeps the whole classifier. Remove it from `BUNDLE_ONLY_ENTRIES` once
`src/hook/main.ts` imports `@governagents/policy/commands`.
