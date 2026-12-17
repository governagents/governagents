/**
 * The managed Cursor writer.
 *
 * Writes Cursor's enterprise hooks file, `/Library/Application Support/Cursor/hooks.json` on macOS and
 * `/etc/cursor/hooks.json` on Linux (cursor.com/docs/agent/hooks, read 2026-10-19; the path tables), from
 * `connector('cursor').hookInstall.managed`:
 *
 *   { version: 1, hooks: { preToolUse, beforeShellExecution, beforeMCPExecution, beforeReadFile, beforeSubmitPrompt,
 *     afterFileEdit: [{ command: "/usr/bin/env -i /usr/local/lib/governagents/governagents hook cursor --timeout <n>", timeout: <n>, failClosed: true }],
 *     sessionStart: [{ command, timeout: <n> }] } }
 *
 * The file may hold the organization's own enterprise hooks: only our entries are added, replaced or removed.
 * Enterprise hooks rank above team, project and user hooks, and a deny wins whatever its source. Cursor's page does
 * not say whether a user can turn enterprise hooks off, nor whether the Cursor CLI reads the file as the IDE does; the
 * 0.8 matrix measures both, and nothing here claims them.
 */
import { connector } from '@governagents/connectors';
import { WRITER_LABELS } from '../types';
import { createManagedJsonWriter, type ManagedWriter, type ManagedWriterEnv } from './common';

export function managedCursorWriter(env: ManagedWriterEnv): ManagedWriter {
  const def = connector('cursor');
  return createManagedJsonWriter({ runtime: 'cursor', label: WRITER_LABELS.cursor, install: def?.hookInstall, mcpBridge: def?.mcpBridgeInstall }, env);
}
