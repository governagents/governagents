// Classifier fixture: it was the CI-only bundle root until a later change wired the classifier into
// `src/hook/main.ts`. packages/cli/test/lint-hook-imports.test.ts still bundles it, so the cedar-wasm check covers the
// whole classifier (`classifyCommand`, `analyseCommand`, `classifyFileTool`), its parser and the detectors, not only
// what the hook entry calls. Calling them keeps the bundler from tree-shaking them away.
import { analyseCommand, classifyCommand, classifyFileTool } from '@governagents/policy/commands';
import { scanText } from '@governagents/policy/classify';

export const run = (command: string) => [
  classifyCommand(command),
  analyseCommand(command),
  classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: command, content: '' } }),
  scanText(command),
];
