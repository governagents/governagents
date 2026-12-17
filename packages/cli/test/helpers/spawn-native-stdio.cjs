/**
 * Launch one Windows conformance child with Node's native child_process implementation.
 * Bun 1.4's compatibility stream can close before redirected stdin reaches powershell.exe -Command on Windows.
 * The parent test stays in Bun (and keeps its fixture server responsive); this helper owns only the OS pipe.
 */
const { spawn } = require('node:child_process');

const {
  SWAYANTRA_TEST_LAUNCH_FILE: file,
  SWAYANTRA_TEST_LAUNCH_ARGS: argsJson,
  SWAYANTRA_TEST_LAUNCH_CWD: cwd,
  SWAYANTRA_TEST_LAUNCH_STDIN: stdinBase64,
  ...childEnv
} = process.env;

if (!file || !argsJson || !cwd || stdinBase64 === undefined) {
  process.stderr.write('spawn-native-stdio: incomplete launch request\n');
  process.exitCode = 125;
} else {
  const request = JSON.parse(argsJson);
  const args = Array.isArray(request) ? request : request.args;
  const verbatim = !Array.isArray(request) && request.windowsVerbatimArguments === true;
  const child = spawn(file, args, {
    cwd,
    env: childEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    windowsVerbatimArguments: verbatim,
  });
  child.stdout.pipe(process.stdout);
  child.stderr.pipe(process.stderr);
  child.once('error', (error) => {
    process.stderr.write(`spawn-native-stdio: ${error.message}\n`);
    process.exitCode = 125;
  });
  child.once('close', (code) => {
    process.exitCode = code ?? 125;
  });
  child.stdin.end(Buffer.from(stdinBase64, 'base64'));
}
