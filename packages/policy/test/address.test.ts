/**
 * The one address list: every refused IPv4 and IPv6 range, each
 * metadata address, the translation prefixes classified by their embedded
 * IPv4, 6to4 and Teredo refused outright, legacy IPv4 encodings, and the
 * operator-allowlist CIDR helpers.
 */
import { describe, expect, it } from 'bun:test';
import { cidrContains, classifyAddress, ipFamily, parseCidr, type AddressClass } from '../src/address';
import * as policy from '../src';

function expectClasses(cases: Array<[string, AddressClass]>) {
  for (const [ip, cls] of cases) expect({ ip, cls: classifyAddress(ip) }).toEqual({ ip, cls });
}

describe('classifyAddress: IPv4', () => {
  it('refuses one address from every special-purpose range', () => {
    expectClasses([
      ['0.0.0.0', 'unspecified'],
      ['0.1.2.3', 'unspecified'],
      ['10.0.0.1', 'private'],
      ['10.255.255.255', 'private'],
      ['172.16.0.1', 'private'],
      ['172.31.255.255', 'private'],
      ['192.168.1.1', 'private'],
      ['127.0.0.1', 'loopback'],
      ['127.255.255.254', 'loopback'],
      ['169.254.1.1', 'link-local'],
      ['100.64.0.1', 'cgnat'],
      ['100.127.255.255', 'cgnat'],
      ['192.0.0.1', 'reserved'],
      ['192.0.0.9', 'reserved'],
      ['192.0.0.170', 'reserved'],
      ['192.0.2.1', 'documentation'],
      ['198.51.100.7', 'documentation'],
      ['203.0.113.9', 'documentation'],
      ['192.31.196.1', 'reserved'],
      ['192.52.193.1', 'reserved'],
      ['192.88.99.1', 'reserved'],
      ['192.88.99.2', 'reserved'],
      ['192.175.48.1', 'reserved'],
      ['198.18.0.1', 'reserved'],
      ['198.19.255.255', 'reserved'],
      ['224.0.0.1', 'multicast'],
      ['239.255.255.250', 'multicast'],
      ['240.0.0.1', 'reserved'],
      ['255.255.255.255', 'reserved'],
    ]);
  });

  it('reports each cloud metadata address as metadata, including the ones in CGNAT and public space', () => {
    expectClasses([
      ['169.254.169.254', 'metadata'],
      ['169.254.170.2', 'metadata'],
      ['100.100.100.200', 'metadata'],
      ['168.63.129.16', 'metadata'],
    ]);
  });

  it('keeps the boundaries of each range public', () => {
    expectClasses([
      ['8.8.8.8', 'public'],
      ['1.1.1.1', 'public'],
      ['9.255.255.255', 'public'],
      ['11.0.0.0', 'public'],
      ['172.15.255.255', 'public'],
      ['172.32.0.0', 'public'],
      ['100.63.255.255', 'public'],
      ['100.128.0.0', 'public'],
      ['169.253.255.255', 'public'],
      ['169.255.0.0', 'public'],
      ['168.63.129.15', 'public'],
      ['192.0.1.255', 'public'],
      ['192.0.3.0', 'public'],
      ['198.17.255.255', 'public'],
      ['198.20.0.0', 'public'],
      ['223.255.255.255', 'public'],
    ]);
  });

  it('classifies legacy numeric encodings by the address they denote', () => {
    expectClasses([
      ['2130706433', 'loopback'],
      ['0x7f000001', 'loopback'],
      ['0x7f.1', 'loopback'],
      ['0177.0.0.1', 'loopback'],
      ['127.1', 'loopback'],
      ['0', 'unspecified'],
      ['0xa.0x0.0x0.0x1', 'private'],
      ['3232235777', 'private'],
      ['0xA9FEA9FE', 'metadata'],
      ['134744072', 'public'],
    ]);
  });
});

describe('classifyAddress: IPv6', () => {
  it('refuses one address from every special-purpose range', () => {
    expectClasses([
      ['::', 'unspecified'],
      ['0:0:0:0:0:0:0:0', 'unspecified'],
      ['::1', 'loopback'],
      ['0:0:0:0:0:0:0:1', 'loopback'],
      ['::1.2.3.4', 'reserved'], // IPv4-compatible (deprecated)
      ['::8.8.8.8', 'reserved'],
      ['fe80::1', 'link-local'],
      ['febf:ffff::1', 'link-local'],
      ['fe80::1%eth0', 'link-local'],
      ['fec0::1', 'reserved'], // deprecated site-local
      ['fc00::1', 'private'],
      ['fd12:3456:789a::1', 'private'],
      ['ff02::1', 'multicast'],
      ['ff0e::1', 'multicast'],
      ['100::1', 'reserved'],
      ['100:0:0:1::1', 'reserved'],
      ['2001::1', 'reserved'], // Teredo
      ['2001:0:4136:e378:8000:63bf:3fff:fdd2', 'reserved'], // Teredo (RFC 4380 example)
      ['2001:1::1', 'reserved'],
      ['2001:2::1', 'reserved'],
      ['2001:3::1', 'reserved'],
      ['2001:4:112::1', 'reserved'],
      ['2001:10::1', 'reserved'],
      ['2001:20::1', 'reserved'],
      ['2001:30::1', 'reserved'],
      ['2001:1ff:ffff::1', 'reserved'],
      ['2001:db8::1', 'documentation'],
      ['3fff::1', 'documentation'],
      ['3fff:fff:ffff::1', 'documentation'],
      ['2002:c0a8:101::1', 'reserved'], // 6to4 of 192.168.1.1
      ['2002:808:808::1', 'reserved'], // 6to4 of a public address: refused outright
      ['2620:4f:8000::1', 'reserved'],
      ['5f00::1', 'reserved'],
      ['4000::1', 'reserved'], // outside 2000::/3
      ['e000::1', 'reserved'],
    ]);
  });

  it('reports the IPv6 metadata addresses as metadata', () => {
    expectClasses([
      ['fd00:ec2::254', 'metadata'],
      ['fd20:ce::254', 'metadata'],
      ['[fd00:ec2:0:0:0:0:0:254]', 'metadata'],
    ]);
  });

  it('classifies IPv4-mapped and NAT64 addresses by their embedded IPv4', () => {
    expectClasses([
      ['::ffff:127.0.0.1', 'loopback'],
      ['::ffff:7f00:1', 'loopback'],
      ['::ffff:10.0.0.1', 'private'],
      ['::ffff:169.254.169.254', 'metadata'],
      ['::ffff:8.8.8.8', 'public'],
      ['64:ff9b::10.0.0.1', 'private'],
      ['64:ff9b::a00:1', 'private'],
      ['64:ff9b::127.0.0.1', 'loopback'],
      ['64:ff9b::169.254.169.254', 'metadata'],
      ['64:ff9b::8.8.8.8', 'public'],
      ['64:ff9b:1::10.0.0.1', 'private'],
      // 10.0.0.1 in the RFC 6052 /48 format under the local-use prefix
      ['64:ff9b:1:a00:0:100::', 'private'],
      // 10.0.0.5 in the /64 format: its /96 reading (5.0.0.0) looks public
      ['64:ff9b:1:0:a:0:500::', 'private'],
      // the local-use prefix fails closed: the /48 reading of this one is 0.0.0.0
      ['64:ff9b:1::8.8.8.8', 'unspecified'],
    ]);
  });

  it('keeps global unicast public', () => {
    expectClasses([
      ['2606:4700:4700::1111', 'public'],
      ['2a00:1450:4001:80b::200e', 'public'],
      ['[2001:4860:4860::8888]', 'public'],
      ['2001:200::1', 'public'], // just past 2001::/23
      ['2003::1', 'public'],
      ['3ffe::1', 'public'],
    ]);
  });
});

describe('classifyAddress: input that is not an address fails closed', () => {
  it('returns reserved for names, malformed text and zones on public addresses', () => {
    expectClasses([
      ['', 'reserved'],
      ['example.com', 'reserved'],
      ['1.2.3.4.5', 'reserved'],
      ['256.1.1.1', 'reserved'],
      ['08.0.0.1', 'reserved'],
      ['1.2.3.', 'reserved'],
      ['::g', 'reserved'],
      ['1:2:3:4:5:6:7:8:9', 'reserved'],
      ['1::2::3', 'reserved'],
      [':1::', 'reserved'],
      ['::ffff:1.2.3.04', 'reserved'],
      ['fe80::1%', 'reserved'],
      ['2606:4700::1111%eth0', 'reserved'],
      [undefined as unknown as string, 'reserved'],
    ]);
  });
});

describe('ipFamily, parseCidr and cidrContains', () => {
  it('tells IP literals from names', () => {
    expect(ipFamily('10.0.0.1')).toBe(4);
    expect(ipFamily('2130706433')).toBe(4);
    expect(ipFamily('::1')).toBe(6);
    expect(ipFamily('[2001:db8::1]')).toBe(6);
    expect(ipFamily('splunk.corp.internal')).toBe(0);
    expect(ipFamily('')).toBe(0);
  });

  it('parses CIDRs and bare addresses, and rejects malformed ones', () => {
    expect(parseCidr('10.0.0.0/8')).toMatchObject({ family: 4, len: 8 });
    expect(parseCidr('10.0.0.5')).toMatchObject({ family: 4, len: 32 });
    expect(parseCidr('fd00::/8')).toMatchObject({ family: 6, len: 8 });
    expect(parseCidr('fd00::1')).toMatchObject({ family: 6, len: 128 });
    for (const bad of ['10.0.0.0/33', '10.0.0/8', '010.0.0.0/8', 'fd00::/129', 'fe80::1%eth0/64', 'x', '10.0.0.0/a', '10.0.0.0/', '']) expect({ bad, parsed: parseCidr(bad) }).toEqual({ bad, parsed: null });
  });

  it('matches addresses inside a CIDR, comparing IPv4-mapped addresses as IPv4', () => {
    expect(cidrContains('10.0.0.0/8', '10.200.1.1')).toBe(true);
    expect(cidrContains('10.0.0.0/8', '11.0.0.1')).toBe(false);
    expect(cidrContains('10.0.0.0/8', '::ffff:10.0.0.5')).toBe(true);
    expect(cidrContains('172.16.0.0/12', '172.31.0.1')).toBe(true);
    expect(cidrContains('172.16.0.0/12', '172.32.0.1')).toBe(false);
    expect(cidrContains('fd00::/8', 'fd12::1')).toBe(true);
    expect(cidrContains('fd00::/8', 'fc00::1')).toBe(false);
    expect(cidrContains('10.0.0.5', '10.0.0.5')).toBe(true);
    expect(cidrContains('10.0.0.5', '10.0.0.6')).toBe(false);
    expect(cidrContains('0.0.0.0/0', '8.8.8.8')).toBe(true);
    expect(cidrContains('10.0.0.0/8', 'fd00::1')).toBe(false);
    expect(cidrContains('bad', '10.0.0.1')).toBe(false);
    expect(cidrContains('10.0.0.0/8', 'not-an-ip')).toBe(false);
    expect(cidrContains(parseCidr('10.0.0.0/8')!, '10.1.1.1')).toBe(true);
  });

  it('is exported from the main entry, which stays free of node: modules', () => {
    expect(typeof policy.classifyAddress).toBe('function');
    expect(typeof policy.cidrContains).toBe('function');
    expect((policy as Record<string, unknown>).checkDestination).toBeUndefined();
    expect((policy as Record<string, unknown>).guardedFetch).toBeUndefined();
  });
});
