import { describe, expect, it } from 'vitest';
import { parseIp, parsePrefix, prefixContains } from './networkHelpers';

describe('networkHelpers', () => {
  it('parses IPv4/IPv6 addresses, rejects IPv4-mapped IPv6, and masks CIDR prefixes', () => {
    expect(parseIp('192.168.1.1')).toEqual({ family: 4, value: 0xc0a80101n });
    expect(parseIp('FD00:0000:0000:0001::000a')).toEqual({ family: 6, value: 0xfd00000000000001000000000000000an });
    expect(parseIp('192.168.1.1/24')).toBeNull();
    expect(parseIp('fe80::1%eth0')).toBeNull();
    expect(parseIp('::ffff:1.2.3.4')).toBeNull();
    expect(parseIp('::ffff:102:304')).toBeNull();

    const v4Net = parsePrefix('192.168.1.5/24');
    expect(v4Net).not.toBeNull();
    expect(v4Net!.network).toBe(parseIp('192.168.1.0')!.value);
    expect(prefixContains(v4Net!, parseIp('192.168.1.50')!)).toBe(true);
    expect(prefixContains(v4Net!, parseIp('10.0.0.1')!)).toBe(false);

    const v6Host = parsePrefix('2001:db8::1');
    expect(v6Host?.bits).toBe(128);
    expect(prefixContains(v6Host!, parseIp('2001:db8::1')!)).toBe(true);
  });
});
