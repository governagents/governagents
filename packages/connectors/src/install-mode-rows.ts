/**
 * §3 has no row for the Govern Agents Claude Code plugin (`packages/cli/claude-code-plugin/`), so its two rows live here,
 * not in `./guarantees-expected.ts` (editing that file is editing §3). They are compared with the record by the same
 * derivation (`deriveRow` in `./guarantees.ts`) and published only where the plugin is: its README, its listing text
 * and the Claude Code guide's plugin section (`scripts/build-public-claims.mjs` writes and checks those blocks).
 *
 * What each row expects is what §3 already says for the hooks the plugin carries, and no more:
 *
 *   - v2.1.295+: the plugin's entries carry `onFailure: "block"`, and the plugin is a user install the user can
 *     disable or uninstall, so §3's "Claude Code v2.1.295+, user or project hooks with onFailure: block" row applies:
 *     blocks / blocks / blocks, T5.
 *   - before v2.1.295: §3's "Claude Code before v2.1.295, any hooks" row: proceeds / proceeds / blocks; "T4 if
 *     managed, otherwise T5", and the plugin is not managed: T5.
 *
 * A tier is shown only once the 0.8 harness has measured every cell on every OS the row names, equal to these
 * values, with a recorded run (`claimGate`). A measured cell that differs makes the row `differs`, and the
 * plugin's pages then show what was observed. The maintainer decides whether §3 takes these rows over (STATUS.md).
 *
 * The matrix runs them through the `plugin` install mode (`failureModes.plugin` in `capabilities.json`): the harness
 * lays the case's hooks down as a plugin and starts Claude Code with `--plugin-dir` (`packages/agent-harness`,
 * `src/matrix/runner.ts`). Pure: no I/O (`pnpm lint:oss`).
 */
import { deriveGuaranteeMatrix, type GuaranteeMatrixRow } from './guarantees';
import { GUARANTEE_ROWS, type GuaranteeRow } from './guarantees-expected';
import { CAPABILITIES, type CapabilitiesFile } from './capabilities';
import { CLAUDE_CODE_ON_FAILURE_MIN_VERSION } from './hook-install';

/** Where the plugin rows' expectations come from (the §3 rows whose words they reuse). */
export const CLAUDE_CODE_PLUGIN_ROW_SOURCE = 'the guarantee table, the rows "Claude Code v2.1.295+, user or project hooks with onFailure: \\"block\\"" and "Claude Code before v2.1.295, any hooks"; the plugin is a user install (T5: the user can disable or uninstall it)';

const blocks = { value: 'blocks' as const, text: 'blocks' };
const proceeds = { value: 'proceeds' as const, text: 'proceeds' };
const gate = { requires: ['0.8a' as const], needsTableUpdate: false, why: 'The plugin\'s behaviour is measured by its own 0.8 row before its listing states a tier' };

/** The Claude Code plugin's two rows: Claude Code v2.1.295+ and before it. */
export const CLAUDE_CODE_PLUGIN_ROWS: GuaranteeRow[] = [
  {
    id: 'claude-code-plugin-block',
    label: 'Claude Code v2.1.295+, the Govern Agents plugin\'s hooks with `onFailure: "block"` (a user install; not a §3 row)',
    runtimes: ['claude-code'], installModes: ['plugin'], versions: { atLeast: CLAUDE_CODE_ON_FAILURE_MIN_VERSION },
    settings: ['the plugin enabled for the user (the harness loads it with --plugin-dir)', 'onFailure: "block" on every hook entry'], os: ['linux'],
    cells: { start: blocks, timeout: blocks, deny: blocks },
    tier: { section3: 'not in §3; expected as §3\'s user-hooks row: T5, because the user can disable or uninstall the plugin', claimed: 'T5', whileUnclaimed: null },
    claimGate: gate, measurement: { automated: true, manual: null },
    note: `Expectation from ${CLAUDE_CODE_PLUGIN_ROW_SOURCE}. Measured on Linux, as §3's user-hooks row is: the plugin's hooks file sits inside the plugin on every OS.`,
  },
  {
    id: 'claude-code-plugin-before-2.1.295',
    label: 'Claude Code before v2.1.295, the Govern Agents plugin\'s hooks (a user install; not a §3 row)',
    runtimes: ['claude-code'], installModes: ['plugin'], versions: { below: CLAUDE_CODE_ON_FAILURE_MIN_VERSION },
    settings: ['the plugin enabled for the user (the harness loads it with --plugin-dir)', 'onFailure: "block" written anyway (the version predates it)'], os: ['linux'],
    cells: { start: proceeds, timeout: proceeds, deny: blocks },
    tier: { section3: 'not in §3; expected as §3\'s "before v2.1.295, any hooks" row: T5 (the plugin is not managed)', claimed: 'T5', whileUnclaimed: null },
    claimGate: gate, measurement: { automated: true, manual: null },
    note: `Expectation from ${CLAUDE_CODE_PLUGIN_ROW_SOURCE}. Before v2.1.295 Claude Code ignores onFailure, so a hook that cannot start, crashes or times out lets the call run unchecked.`,
  },
];

/** Every install-mode row outside §3 (today: the Claude Code plugin's). */
export const INSTALL_MODE_ROWS: GuaranteeRow[] = [...CLAUDE_CODE_PLUGIN_ROWS];

/** What the 0.8 matrix plans and records by default: §3's rows, then the install-mode rows. */
export const MATRIX_ROWS: GuaranteeRow[] = [...GUARANTEE_ROWS, ...INSTALL_MODE_ROWS];

/** The plugin rows compared with a record, as its README, listing text and guide section show them. Pure. */
export function deriveClaudeCodePluginRows(record: CapabilitiesFile = CAPABILITIES): GuaranteeMatrixRow[] {
  return deriveGuaranteeMatrix(record, CLAUDE_CODE_PLUGIN_ROWS);
}
