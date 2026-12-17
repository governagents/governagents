/**
 * `system.kernel-change` labels commands that change the running kernel. The label
 * has no tier, so the five coding-agent packs act as before; only the `kernel-changes-need-approval` pack reads it,
 * and it installs in observe mode.
 */
import { describe, expect, it } from 'bun:test';
import { APPROVE_PACK_RISK_IDS, CODING_AGENT_PACK_SLUGS, CRITICAL_PACK_RISK_IDS, KERNEL_CHANGES_PACK, codingAgentPackCedar, compileBundle, evaluate, starterPack, type EnforcementMode } from '../src';
import { classifyCommand, toResourceAttributes } from '../src/commands';

const ctx = { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' };
const out = (c: string) => classifyCommand(c, ctx as never);
const ID = 'system.kernel-change';

const CHANGES = [
  'insmod ./x.ko', 'sudo insmod /lib/modules/x.ko', 'sudo -n /sbin/insmod x.ko', 'bash -c "sudo insmod x.ko"', 'echo x.ko | xargs sudo insmod',
  'rmmod x', 'modprobe wireguard', 'modprobe -r ip_tables', 'sudo modprobe -v br_netfilter', 'kmod insert wireguard', 'dkms install -m nvidia -v 1', 'dkms autoinstall',
  'kextload /Library/Extensions/x.kext', 'kmutil load -p /Library/Extensions/x.kext', 'kldload if_wg',
  'bpftool prog load x.o /sys/fs/bpf/x', 'bpftool -j prog loadall x.o /sys/fs/bpf/x', 'bpftool p loada x.o /sys/fs/bpf/x', 'bpftool prog attach id 1 msg_verdict id 2', 'bpftool map update id 1 key 1 value 2', 'bpftool cgroup attach /sys/fs/cgroup egress id 1', 'bpftool net detach xdp dev eth0', 'bpftool struct_ops register x.o', 'bpftool batch file cmds.txt',
  'bpftrace --unsafe -e \'BEGIN { system("id") }\'',
  'ip link set dev eth0 xdp obj x.o', 'sudo ip link set eth0 xdpgeneric off', 'tc filter add dev eth0 ingress bpf da obj x.o', 'tc filter del dev eth0 ingress bpf', 'xdp-loader load eth0 x.o',
  'kpatch load x.ko', 'kexec -l /boot/vmlinuz', 'kexec -e',
  'shirudo upatch load x.upatch', 'sudo shirudo upatch unload x', 'shirudo upatch reconcile', 'shirudo bpm install oci://r/n/a:1', 'shirudo bpm push a.bee oci://r/n/a --keys-dir k', 'shirudo bpm tree sync', 'shirudo bpm tree append a.bee oci://r/t', 'shirudo bpm key add k.pem', 'shirudo bpm config register add s oci://r', 'shirudo init', 'shirudo keys add c.pem --vouch v', 'shirudo image stage p',
];

const READS = [
  'lsmod', 'modinfo wireguard', 'modprobe -n wireguard', 'modprobe --dry-run wireguard', 'modprobe --show-depends wireguard', 'modprobe -c', 'modprobe', 'insmod --help', 'insmod', 'kmod list', 'dkms status', 'kmutil showloaded',
  'bpftool', 'bpftool prog', 'bpftool prog show', 'bpftool -j map dump id 1', 'bpftool p list', 'bpftool link show', 'bpftool feature probe', 'bpftool btf dump file vmlinux format c', 'bpftool gen skeleton x.o', 'bpftool prog help', 'bpftool prog l',
  'bpftrace -l', "bpftrace -e 'tracepoint:syscalls:sys_enter_open { printf(\"%s\", comm) }'",
  'ip link show', 'ip addr', 'ip link set eth0 up', 'ip link set dev xdp up', 'tc filter show dev eth0', 'tc qdisc add dev eth0 root netem delay 10ms', 'kexec --status',
  'shirudo status', 'shirudo upatch list', 'shirudo upatch info x', 'shirudo bpm build . --version 1', 'shirudo bpm list', 'shirudo bpm tree sync --dry-run', 'shirudo init --check-only', 'shirudo attest', 'shirudo image status',
  'echo insmod x.ko', 'grep -rn insmod docs', 'cat insmod.md', 'git commit -m "insmod x"', 'man insmod', 'npm test', 'make', 'cargo build',
];

describe(`${ID}: the label`, () => {
  for (const c of CHANGES) it(`labels ${c}`, () => expect(out(c).command.riskIds).toContain(ID));
  for (const c of READS) it(`leaves ${c}`, () => expect([...out(c).command.riskIds, ...out(c).file.riskIds]).not.toContain(ID));
  it('has no tier on any call, production included', () => {
    for (const c of CHANGES) for (const extra of [{}, { envSignals: { production: true } }]) {
      const o = classifyCommand(c, { ...ctx, ...extra } as never).command;
      expect([...o.approveRiskIds, ...o.criticalRiskIds]).not.toContain(ID);
    }
  });
});

describe('nothing is held until an admin raises the pack', () => {
  const pack = starterPack(KERNEL_CHANGES_PACK)!;
  const source = (slug: string, cedar: string, mode: EnforcementMode) => ({ policyId: slug, policySlug: slug, version: 1, cedar, bindingId: slug, mode });
  const five = CODING_AGENT_PACK_SLUGS.map((s) => source(s, codingAgentPackCedar(s), 'enforce'));
  const run = (cmd: string, sources: typeof five, approved = false) => {
    const bundle = compileBundle(sources);
    expect(bundle.rejected).toEqual([]);
    return evaluate(bundle, {
      principal: { id: 'a', slug: 'bot', runtime: 'claude-code', riskTier: 'standard', budgetCents: null },
      action: 'tool.call',
      resource: { id: 'coding-agent/shell', server: 'coding-agent', name: 'shell', actionClass: 'irreversible-write', attributes: { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '', ...toResourceAttributes(out(cmd)) } },
      context: { arguments: { command: cmd }, dataClasses: [], approved, spendCents: 0, hourUtc: 12 },
    } as never);
  };

  it('is in no coding-agent pack rule of its own', () => {
    expect(CRITICAL_PACK_RISK_IDS).not.toContain(ID);
    expect(APPROVE_PACK_RISK_IDS).not.toContain(ID);
  });
  it('the five packs, all at enforce, still allow insmod and bpftool', () => {
    for (const c of ['insmod x.ko', 'bpftool prog load x.o /sys/fs/bpf/x', 'shirudo upatch load x']) {
      const ev = run(c, five);
      expect({ c, decision: ev.decision, errors: ev.errors }).toEqual({ c, decision: 'allow', errors: [] });
    }
  });
  it('installs in observe, and holds only what carries the label once raised', () => {
    expect(pack.recommendedMode).toBe('observe');
    const with_ = [...five, source(pack.slug, pack.cedar, 'approve')];
    expect(run('insmod x.ko', with_).decision).toBe('deny');
    expect(run('insmod x.ko', with_, true).decision).toBe('allow');
    expect(run('lsmod', with_).decision).toBe('allow');
  });
});
