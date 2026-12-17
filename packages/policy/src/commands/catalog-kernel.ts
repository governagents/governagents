/**
 * `system.kernel-change`: a command that changes what runs inside the kernel. It loads,
 * unloads or attaches a kernel module, an eBPF program, a live patch, a signed shield or another kernel.
 *
 * The id has no tier, so no pack holds or refuses it: the call carries the label and nothing else changes. The
 * `kernel-changes-need-approval` starter pack (`../starter-packs.ts`, recommended mode observe) reads the label, and
 * an admin decides with its binding whether a person approves these calls.
 *
 * Reads stay ordinary: listing modules or programs, dry runs, help and version.
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays free of Cedar.
 */
import type { NormalisedSegment } from './normalise';

const MODPROBE_READS = new Set(['-n', '--dry-run', '--show', '-c', '--showconfig', '--show-config', '-D', '--show-depends', '-R', '--resolve-alias', '--show-modversions', '--dump-modversions', '--show-exports']);
const HELP = new Set(['-h', '--help', '-V', '--version']);

/** Programs that change the kernel whatever their arguments, help and version aside. */
const ALWAYS: Readonly<Record<string, string>> = {
  insmod: 'insmod loads a kernel module',
  rmmod: 'rmmod removes a kernel module',
  kldload: 'kldload loads a kernel module',
  kldunload: 'kldunload removes a kernel module',
  kextload: 'kextload loads a kernel extension',
  kextunload: 'kextunload removes a kernel extension',
};

/** Programs that change the kernel for some first words. */
const VERBS: Readonly<Record<string, ReadonlySet<string>>> = {
  kmod: new Set(['insert', 'remove', 'insmod', 'rmmod', 'modprobe']),
  dkms: new Set(['install', 'uninstall', 'remove', 'autoinstall']),
  kmutil: new Set(['load', 'unload', 'install']),
  kpatch: new Set(['load', 'unload', 'install', 'uninstall', 'force', 'signal']),
  'xdp-loader': new Set(['load', 'unload', 'clean']),
};

/** bpftool's objects and the verbs that change the kernel; every other verb reads. */
const BPFTOOL: Readonly<Record<string, readonly string[]>> = {
  prog: ['load', 'loadall', 'attach', 'detach', 'pin', 'run'],
  map: ['create', 'update', 'delete', 'pin', 'push', 'pop', 'enqueue', 'dequeue', 'freeze'],
  link: ['pin', 'detach'],
  cgroup: ['attach', 'detach'],
  net: ['attach', 'detach'],
  struct_ops: ['register', 'unregister'],
  iter: ['pin'],
};
const BPFTOOL_READS = ['show', 'list', 'tree', 'dump', 'lookup', 'getnext', 'peek', 'event_pipe', 'tracelog', 'profile', 'help'];

const words = (seg: NormalisedSegment) => seg.args.filter((a) => !a.startsWith('-'));
const has = (seg: NormalisedSegment, names: ReadonlySet<string>) => seg.args.some((a) => names.has(a) || (a.startsWith('--') && names.has(a.slice(0, a.indexOf('=') < 0 ? undefined : a.indexOf('=')))));

function bpftool(seg: NormalisedSegment): string | null {
  // Options come before the object (`bpftool -j prog load`); `--base-btf FILE` takes a value.
  const ws: string[] = [];
  for (let i = 0; i < seg.args.length; i++) {
    const a = seg.args[i]!;
    if (a === '-B' || a === '--base-btf') i++;
    else if (!a.startsWith('-')) ws.push(a);
  }
  const [object = '', verb = ''] = ws;
  if (object === 'batch' || seg.args[0] === 'batch') return 'bpftool batch runs commands from a file';
  // bpftool takes any unambiguous prefix of an object or a verb (`bpftool p loada`).
  const full = Object.keys(BPFTOOL).find((o) => object.length > 0 && o.startsWith(object));
  if (!full || !verb) return null;
  const change = BPFTOOL[full]!.find((v) => v.startsWith(verb));
  if (!change || (change !== verb && BPFTOOL_READS.some((r) => r.startsWith(verb)))) return null;
  return `bpftool ${full} ${change}`;
}

function modprobe(seg: NormalisedSegment): string | null {
  if (has(seg, MODPROBE_READS) || has(seg, HELP)) return null;
  if (words(seg).length === 0 && !seg.runtimeArgs) return null;
  return seg.args.includes('-r') || seg.args.includes('--remove') ? 'modprobe -r removes a kernel module' : 'modprobe loads a kernel module';
}

function kexec(seg: NormalisedSegment): string | null {
  if (has(seg, new Set([...HELP, '-v', '-S', '--status']))) return null;
  return seg.args.length ? 'kexec loads or starts another kernel' : null;
}

/** eBPF through iproute2: `ip link set … xdp…` and `tc filter|action add … bpf …`. */
function iproute(seg: NormalisedSegment): string | null {
  const ws = words(seg);
  if (seg.program === 'ip') {
    const set = ws.indexOf('set');
    if (set < 0 || !'link'.startsWith(ws[0] ?? '-')) return null;
    const rest = ws.slice(set + 1);
    return rest.some((w, i) => /^xdp(?:generic|drv|offload)?$/.test(w) && i > 0 && rest[i - 1] !== 'dev') ? 'ip link set … xdp changes an eBPF program on a network device' : null;
  }
  if (ws[0] !== 'filter' && ws[0] !== 'action' && ws[0] !== 'actions') return null;
  if (!/^(?:add|replace|change|del|delete)$/.test(ws[1] ?? '')) return null;
  return ws.slice(2).includes('bpf') ? `tc ${ws[0]} ${ws[1]} … bpf changes an eBPF program on a network device` : null;
}

/** Shirudo, the signed-shield runtime: what loads, removes, fetches, publishes or trusts a shield. */
function shirudo(seg: NormalisedSegment): string | null {
  const [a = '', b = '', c = '', d = ''] = words(seg);
  const dry = seg.args.includes('--dry-run');
  const hit =
    (a === 'init' && !seg.args.includes('--check-only')) ||
    (a === 'upatch' && /^(?:load|unload|reconcile)$/.test(b)) ||
    (a === 'bpm' && /^(?:install|uninstall|upgrade|push)$/.test(b)) ||
    (a === 'bpm' && b === 'tree' && (c === 'append' || (c === 'sync' && !dry))) ||
    (a === 'bpm' && b === 'key' && c === 'add') ||
    (a === 'bpm' && b === 'config' && c === 'register' && /^(?:add|remove|rm)$/.test(d)) ||
    (a === 'image' && /^(?:update|stage)$/.test(b)) ||
    (a === 'keys' && /^(?:add|revoke)$/.test(b));
  return hit ? `shirudo ${[a, b, a === 'bpm' && /^(?:tree|key|config)$/.test(b) ? c : ''].filter(Boolean).join(' ')}` : null;
}

/** What kernel change a segment makes, or null. */
export function kernelChange(seg: NormalisedSegment): string | null {
  const p = seg.program;
  switch (p) {
    case 'modprobe':
      return modprobe(seg);
    case 'bpftool':
      return has(seg, HELP) ? null : bpftool(seg);
    case 'bpftrace':
      // Tracing reads; `--unsafe` lets the script run commands and write memory.
      return seg.args.includes('--unsafe') ? 'bpftrace --unsafe' : null;
    case 'kexec':
      return kexec(seg);
    case 'ip':
    case 'tc':
      return iproute(seg);
    case 'shirudo':
    case 'shirudo-runtime':
      return has(seg, HELP) ? null : shirudo(seg);
  }
  if (Object.hasOwn(ALWAYS, p)) return has(seg, HELP) || (seg.args.length === 0 && !seg.runtimeArgs) ? null : ALWAYS[p]!;
  const verbs = Object.hasOwn(VERBS, p) ? VERBS[p]! : null;
  const verb = words(seg)[0] ?? '';
  return verbs?.has(verb) && !has(seg, HELP) ? `${p} ${verb}` : null;
}
