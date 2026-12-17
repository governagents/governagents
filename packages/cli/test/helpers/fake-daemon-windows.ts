/**
 * A fake Windows machine for `governagentsd`: the named-pipe namespace (machine-wide, so another
 * account can squat a name), the process table with creation times and command lines, the service control manager
 * with per-user instances, and the service dispatcher, so `../../src/daemon/windows-*.ts` and
 * `../../src/platform/service-windows.ts` run on macOS and Linux. Pipe servers are driven by `drive()` (no timers):
 * a client read drives them until the reply is there.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import type { FailureActions, ScmApi, ServiceConfig } from '../../src/platform/service-windows';
import type { ScmClientApi, WindowsDaemonHost } from '../../src/daemon/windows-client';
import type { ServiceDispatcher, ServiceStatus } from '../../src/daemon/windows-daemon';
import type { PipeClientApi, PipeClientEnd, PipeServerApi, PipeServerEnd, PipeServerIdentity } from '../../src/daemon/windows-pipe';
import type { SnapshotEntry, WindowsProcessApi } from '../../src/daemon/windows-process';

export const SID = 'S-1-5-21-1111111111-2222222222-3333333333-1001';
export const OTHER = 'S-1-5-21-1111111111-2222222222-3333333333-1002';
export const LOCAL = 'C:\\Users\\Jane Doe\\AppData\\Local';
export const USER_IMAGE = `${LOCAL}\\Programs\\SwaYantra\\swayantra.exe`;
export const MANAGED_IMAGE = 'C:\\Program Files\\GovernAgents\\governagents.exe';

export interface FakeProcess { pid: number; parent: number; exe: string; created: bigint; sid: string; image: string; cmdline?: string }

class Channel { chunks: Buffer[] = []; closed = false }

class FakeServerEnd implements PipeServerEnd {
  state: 'listening' | 'connected' | 'closed' = 'listening';
  toServer = new Channel();
  toClient = new Channel();
  clientPidValue = 0;
  private pendingWrite: number | null = null;
  constructor(readonly name: string, readonly sddl: string, private readonly onClose: (end: FakeServerEnd) => void) {}
  pollConnect(): 'pending' | 'connected' { return this.state === 'connected' || this.state === 'closed' ? 'connected' : 'pending'; }
  clientPid(): number { return this.clientPidValue; }
  pollRead(): Uint8Array | null | 'closed' {
    const c = this.toServer.chunks.shift();
    if (c) return c;
    return this.toServer.closed ? 'closed' : null;
  }
  startWrite(bytes: Uint8Array): void {
    if (this.toClient.closed) { this.pendingWrite = -1; return; }
    // Writes land in two halves, so the client reassembles lines.
    const half = Math.max(1, Math.floor(bytes.length / 2));
    this.toClient.chunks.push(Buffer.from(bytes.subarray(0, half)));
    this.pendingWrite = half;
  }
  pollWrite(): number | null | 'closed' { const n = this.pendingWrite; this.pendingWrite = null; return n === -1 ? 'closed' : n; }
  /** `DisconnectNamedPipe` and `CloseHandle`: what the client has not read yet is discarded, as Windows discards it. */
  close(): void { if (this.state === 'closed') return; this.state = 'closed'; this.toClient.chunks = []; this.toClient.closed = true; this.onClose(this); }
}

class FakeClientEnd implements PipeClientEnd {
  constructor(private readonly pipes: FakePipes, private readonly end: FakeServerEnd, private readonly pid: number) {}
  serverPid(): number { return this.pid; }
  write(bytes: Uint8Array): void { if (this.end.state === 'closed') throw Object.assign(new Error('broken'), { code: 109 }); this.end.toServer.chunks.push(Buffer.from(bytes)); }
  async read(timeoutMs: number): Promise<Uint8Array | 'closed' | 'timeout'> {
    const until = Date.now() + Math.min(timeoutMs, 2_000);
    for (;;) {
      const c = this.end.toClient.chunks.shift();
      if (c) return c;
      if (this.end.toClient.closed) return 'closed';
      if (Date.now() >= until) return 'timeout';
      this.pipes.drive();
      await sleep(0);
    }
  }
  close(): void { this.end.toServer.closed = true; }
}

/** The machine-wide pipe namespace and the processes behind it. */
export class FakePipes {
  readonly names = new Map<string, { pid: number; sddl: string; listening: FakeServerEnd[]; open: Set<FakeServerEnd> }>();
  readonly creates: Array<{ name: string; sddl: string; first: boolean; pid: number }> = [];
  readonly procs = new Map<number, FakeProcess>();
  readonly servers = new Set<{ tick(): void }>();
  /** The client process id the next connection reports (the helper's own process). */
  clientPid = 0;

  process(p: FakeProcess): this { this.procs.set(p.pid, p); return this; }

  /** The server side of a process (its `CreateNamedPipeW`). */
  serverApi(pid: number): PipeServerApi {
    return {
      create: (name, sddl, first) => {
        this.creates.push({ name, sddl, first, pid });
        const entry = this.names.get(name.toLowerCase());
        // FILE_FLAG_FIRST_PIPE_INSTANCE fails when the name exists; any other process's later instance fails too (the DACL).
        if (entry && (first || entry.pid !== pid)) throw Object.assign(new Error('CreateNamedPipeW'), { code: 5 });
        const key = name.toLowerCase();
        // The pipe is deleted when the last handle to its last instance is closed (CreateNamedPipeW's remarks).
        const end = new FakeServerEnd(name, sddl, (e) => { const n = this.names.get(key); if (!n) return; n.open.delete(e); n.listening = n.listening.filter((x) => x !== e); if (!n.open.size) this.names.delete(key); });
        if (entry) { entry.listening.push(end); entry.open.add(end); } else this.names.set(key, { pid, sddl, listening: [end], open: new Set([end]) });
        return end;
      },
    };
  }

  /** A process squatting `name` with its own instance (another account's). */
  squat(name: string, pid: number): void { this.serverApi(pid).create(name, 'D:P(A;;GA;;;WD)', true); }

  /** The client side (`CreateFileW` on the pipe). */
  clientApi(): PipeClientApi {
    return {
      open: (name) => {
        const entry = this.names.get(name.toLowerCase());
        if (!entry) return null;
        // All instances busy: `WaitNamedPipeW` waits for the server to create the next one (here: one pass of the servers).
        if (!entry.listening.some((e) => e.state === 'listening')) this.drive();
        const end = entry.listening.find((e) => e.state === 'listening');
        if (!end) throw Object.assign(new Error('busy'), { code: 231 });
        end.state = 'connected';
        end.clientPidValue = this.clientPid;
        entry.listening = entry.listening.filter((e) => e !== end);
        return new FakeClientEnd(this, end, entry.pid);
      },
    };
  }

  /** A server stopped: its name goes when its last instance closes. */
  drop(name: string): void { this.names.delete(name.toLowerCase()); }

  ids(): PipeServerIdentity {
    return { imagePath: (pid) => this.procs.get(pid)?.image ?? null, userSid: (pid) => this.procs.get(pid)?.sid ?? null };
  }

  processApi(): WindowsProcessApi & { lines: number } {
    const self = this;
    return {
      lines: 0,
      snapshot: (): SnapshotEntry[] => [...this.procs.values()].map((p) => ({ pid: p.pid, parent: p.parent, exe: p.exe })),
      createdAt: (pid) => this.procs.get(pid)?.created ?? null,
      commandLines(pids) { this.lines += 1; void self; const m = new Map<number, string>(); for (const pid of pids) { const c = self.procs.get(pid)?.cmdline; if (c !== undefined) m.set(pid, c); } return m; },
    };
  }

  drive(): void { for (const s of this.servers) s.tick(); }
}

/** The service control manager. */
export class FakeScm implements ScmApi, ScmClientApi {
  elevated = true;
  readonly services = new Map<string, { config: ServiceConfig; actions?: FailureActions; onNonCrash?: boolean; running: boolean; startName: string | null }>();
  readonly calls: string[] = [];
  /** What `start` of an instance does (a test starts a fake daemon there); a code refuses it. */
  onStart: ((name: string) => void) | null = null;
  refuseStart: number | null = null;
  isElevated(): boolean { return this.elevated; }
  create(name: string, config: ServiceConfig): void {
    this.calls.push(`create ${name}`);
    if (this.services.has(name)) throw Object.assign(new Error('exists'), { code: 1073 });
    this.services.set(name, { config, running: false, startName: null });
  }
  change(name: string, config: ServiceConfig): void { this.calls.push(`change ${name}`); this.services.get(name)!.config = config; }
  setFailureActions(name: string, actions: FailureActions): void { this.calls.push(`failure ${name}`); this.services.get(name)!.actions = actions; }
  setFailureActionsOnNonCrash(name: string, on: boolean): void { this.calls.push(`flag ${name}`); this.services.get(name)!.onNonCrash = on; }
  config(name: string): ServiceConfig | null { return this.services.get(name)?.config ?? null; }
  failure(name: string) { const s = this.services.get(name); return s ? { actions: s.actions!, onNonCrash: s.onNonCrash === true } : null; }
  list(prefix: string) { return [...this.services.entries()].filter(([n]) => n.toLowerCase().startsWith(prefix.toLowerCase())).map(([name, s]) => ({ name, running: s.running })); }
  stop(name: string): void { this.calls.push(`stop ${name}`); const s = this.services.get(name); if (s) s.running = false; }
  remove(name: string): void { this.calls.push(`delete ${name}`); this.services.delete(name); }
  templateExists(): boolean { return this.services.has('governagentsd'); }
  instances() { return [...this.services.entries()].filter(([n]) => /^governagentsd_/i.test(n)).map(([name, s]) => ({ name, startName: s.startName, running: s.running })); }
  start(name: string): void {
    this.calls.push(`start ${name}`);
    if (this.refuseStart !== null) throw Object.assign(new Error('refused'), { code: this.refuseStart });
    const s = this.services.get(name);
    if (!s) throw Object.assign(new Error('missing'), { code: 1060 });
    s.running = true;
    this.onStart?.(name);
  }
  /** Windows creating this user's instance at sign-in. */
  signIn(suffix: string, account: string, running = false): void {
    this.services.set(`governagentsd_${suffix}`, { config: this.services.get('governagentsd')!.config, running, startName: account });
  }
}

/** The service dispatcher: `connect` as the service control manager starts the service; `control` sends a control. */
export class FakeDispatcher implements ServiceDispatcher {
  readonly statuses: ServiceStatus[] = [];
  private handlers: { onStart(): void; onControl(code: number): void } | null = null;
  constructor(readonly asService = true) {}
  connect(_name: string, handlers: { onStart(): void; onControl(code: number): void }) {
    if (!this.asService) return { ok: false as const, code: 1063 };
    this.handlers = handlers;
    // Windows calls the service main on a thread of its own, after the dispatcher connected.
    queueMicrotask(() => handlers.onStart());
    return { ok: true as const };
  }
  setStatus(s: ServiceStatus): void { this.statuses.push(s); }
  control(code: number): void { this.handlers!.onControl(code); }
}

/** A daemon host over the fakes (`windowsDaemonRequest`'s), recording what it spawns. */
export function fakeHost(pipes: FakePipes, o: { managed?: boolean; scm?: FakeScm; image?: string; files?: Set<string>; onSpawn?: (image: string, args: readonly string[], env: Record<string, string>) => void } = {}): WindowsDaemonHost & { spawned: Array<{ image: string; args: readonly string[]; env: Record<string, string> }> } {
  const spawned: Array<{ image: string; args: readonly string[]; env: Record<string, string> }> = [];
  const managed = o.managed ?? false;
  const image = o.image ?? (managed ? MANAGED_IMAGE : USER_IMAGE);
  return {
    sid: SID,
    accountNames: [SID, 'Jane Doe', '.\\Jane Doe', 'WINBOX\\Jane Doe'],
    managed,
    image,
    pipe: pipes.clientApi(),
    ids: pipes.ids(),
    scm: o.scm ?? new FakeScm(),
    isFile: (p) => (o.files ?? new Set([image.toLowerCase()])).has(p.toLowerCase()),
    spawnDetached: (img, args, env) => { spawned.push({ image: img, args, env }); o.onSpawn?.(img, args, env); },
    systemDir: 'C:\\WINDOWS\\system32',
    sleep: async () => { pipes.drive(); await sleep(0); },
    now: () => Date.now(),
    spawned,
  };
}
