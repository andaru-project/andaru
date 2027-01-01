// endpoint is an address with its port as the engine's filter of connections matches it: [2001:db8::1]:443.
export const endpoint = (address: string, port?: number) =>
  port === undefined ? address : `${address.includes(':') ? `[${address}]` : address}:${port}`;
// Protocols read as elsewhere on the screens: TCP, UDP, ICMPv6.
export const protocolLabel = (protocol: unknown) => (typeof protocol !== 'string' || !protocol ? '—' : protocol.toLowerCase() === 'icmpv6' ? 'ICMPv6' : protocol.toUpperCase());
