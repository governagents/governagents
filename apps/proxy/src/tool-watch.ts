/**
 * Notices when a connected tool changes what it says about itself.
 *
 * The first time an upstream lists a tool, its description and input schema are saved as the approved definition. Every
 * later list is compared with it. A change is reported once, in the evidence log and on the console, and stays open
 * until the upstream serves the approved definition again or an operator approves the new one
 * (`governagents-proxy approve-tool <upstream>__<tool>`).
 *
 * The definitions live in one JSON file beside the evidence log. It is read again when it changes on disk, so an
 * approval reaches a running proxy without a restart. A file that cannot be read or written is a warning: the proxy
 * keeps working from memory and calls carry on.
 *
 * It cannot tell that a tool was harmful from the first day: the first definition is the one later ones are held to.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { toolDefinitionChanges, toolDefinitionOf, toolFingerprint, type ToolDefinition, type ToolDefinitionField } from '@governagents/policy/tool-definition';

interface SavedDefinition extends ToolDefinition { fingerprint: string; at: string }
interface SavedTool { approved: SavedDefinition; changed?: SavedDefinition }
interface SavedFile { version: 1; tools: Record<string, SavedTool> }

export interface ToolChange {
  /** `<upstream>__<tool>`, the name agents call. */
  name: string;
  fields: ToolDefinitionField[];
  before: SavedDefinition;
  after: SavedDefinition;
}

/** What one list of an upstream's tools showed. */
export interface ToolObservation { changed: ToolChange[]; restored: string[] }

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isSaved = (v: unknown): v is SavedDefinition => isRecord(v) && typeof v.fingerprint === 'string' && (v.description === null || typeof v.description === 'string') && 'inputSchema' in v;

export class ToolWatch {
  private tools = new Map<string, SavedTool>();
  private stamp = '';
  /** The last write failed: what is in memory is not in the file. */
  unsaved = false;
  /** Called for a change another process approved in the file (`approve-tool`). */
  onApproved: (change: ToolChange) => void = () => {};

  constructor(
    readonly file: string,
    private readonly now: () => number = Date.now,
    private readonly warn: (line: string) => void = console.warn,
  ) {
    this.load();
  }

  private fileStamp(): string {
    try { const s = statSync(this.file); return `${s.mtimeMs}:${s.size}:${s.ino}`; } catch { return ''; }
  }

  /** Read the file when it changed since the last read or write. */
  private load(): void {
    const stamp = this.fileStamp();
    if (stamp === this.stamp || !stamp) return;
    this.stamp = stamp;
    try {
      const raw = JSON.parse(readFileSync(this.file, 'utf8')) as unknown;
      if (!isRecord(raw) || raw.version !== 1 || !isRecord(raw.tools)) throw new Error('not a tool definitions file');
      const next = new Map<string, SavedTool>();
      for (const [name, t] of Object.entries(raw.tools)) {
        if (isRecord(t) && isSaved(t.approved)) next.set(name, { approved: t.approved, ...(isSaved(t.changed) ? { changed: t.changed } : {}) });
      }
      const before = this.tools;
      this.tools = next;
      for (const [name, t] of before) {
        if (t.changed && next.get(name)?.approved.fingerprint === t.changed.fingerprint) this.onApproved(this.changeOf(name, t)!);
      }
    } catch (e) {
      this.warn(`[governagents-proxy] WARNING: ${this.file} could not be read (${(e as Error).message}); keeping the tool definitions already in memory`);
    }
  }

  private save(): void {
    const body: SavedFile = { version: 1, tools: Object.fromEntries([...this.tools].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) };
    const tmp = `${this.file}.${process.pid}.tmp`;
    try {
      mkdirSync(path.dirname(this.file), { recursive: true });
      // A file this proxy could not read is kept under another name, never overwritten.
      if (this.tools.size && existsSync(this.file) && !this.readable()) renameSync(this.file, `${this.file}.unreadable`);
      writeFileSync(tmp, `${JSON.stringify(body, null, 2)}\n`, { mode: 0o600 });
      renameSync(tmp, this.file);
      this.stamp = this.fileStamp();
      this.unsaved = false;
    } catch (e) {
      this.unsaved = true;
      this.warn(`[governagents-proxy] WARNING: ${this.file} could not be written (${(e as Error).message}); tool definitions are kept in memory until the proxy stops`);
    }
  }

  private readable(): boolean {
    try { const raw = JSON.parse(readFileSync(this.file, 'utf8')) as unknown; return isRecord(raw) && raw.version === 1 && isRecord(raw.tools); } catch { return false; }
  }

  private changeOf(name: string, t: SavedTool): ToolChange | null {
    return t.changed ? { name, fields: toolDefinitionChanges(t.approved, t.changed), before: t.approved, after: t.changed } : null;
  }

  /** Compare what an upstream lists now. Each change is returned once; `restored` names tools that went back. */
  observe(upstream: string, listed: ReadonlyArray<{ name: string; description?: unknown; inputSchema?: unknown }>): ToolObservation {
    this.load();
    const at = new Date(this.now()).toISOString();
    const out: ToolObservation = { changed: [], restored: [] };
    let dirty = false;
    for (const tool of listed) {
      const name = `${upstream}__${tool.name}`;
      const definition = toolDefinitionOf(tool);
      const fingerprint = toolFingerprint(definition);
      const known = this.tools.get(name);
      if (!known) {
        this.tools.set(name, { approved: { ...definition, fingerprint, at } });
        dirty = true;
      } else if (fingerprint === known.approved.fingerprint) {
        if (known.changed) { delete known.changed; out.restored.push(name); dirty = true; }
      } else if (fingerprint !== known.changed?.fingerprint) {
        known.changed = { ...definition, fingerprint, at };
        out.changed.push(this.changeOf(name, known)!);
        dirty = true;
      }
    }
    if (dirty) this.save();
    return out;
  }

  /** The open change of one tool, or null. */
  change(name: string): ToolChange | null {
    this.load();
    const t = this.tools.get(name);
    return t ? this.changeOf(name, t) : null;
  }

  /** Every open change, by name. */
  changes(): ToolChange[] {
    this.load();
    return [...this.tools].flatMap(([name, t]) => this.changeOf(name, t) ?? []).sort((a, b) => (a.name < b.name ? -1 : 1));
  }

  /** Accept a tool's new definition. Returns the change that was accepted, or null when there was none. */
  approve(name: string): ToolChange | null {
    const change = this.change(name);
    if (!change) return null;
    this.tools.set(name, { approved: change.after });
    this.save();
    return change;
  }
}
