# UPnP IGD and NAT-PMP/PCP Design

Status: approved direction (2026-11-28).
Parent spec: [2026-11-18-appliance-image-design.md](2026-11-18-appliance-image-design.md).
Sibling slice: [2026-11-28-vpn-pki-acme-design.md](2026-11-28-vpn-pki-acme-design.md), whose conventions this follows.

---

## Objective

Let LAN clients open their own IPv4 port forwards on one uplink through UPnP IGD and NAT-PMP/PCP, the way pfSense's
*Services → UPnP IGD & PCP* page does, inside Andaru's declarative configuration, atomic apply/confirm/rollback cycle and
nftables model. The administrator chooses which LAN segments may ask, which uplink is opened, which protocols answer,
and which clients may map which ports; everything else is denied.

Key user outcomes:

1. **Settings (`upnp`):** one singleton at **Services → UPnP & NAT-PMP** (`/services/upnp`): enable, external uplink,
   listen segments, UPnP IGD on/off, NAT-PMP/PCP on/off, secure mode (on by default), the public address of an
   uplink behind another NAT, found by STUN or entered, the download and upload bitrates reported to clients, and an ordered
   allow/deny ACL by internal IPv4 network and internal port range.
2. **Active mappings:** the same screen lists the live mappings (protocol, external port, internal client and port,
   the client's description, traffic counters), with **Clear all mappings**.

## Daemon

Fedora packages `miniupnpd` 2.3.10 (`fedora` repository, built against `libnftnl`, so its nftables backend is the
only one), and the image installs it. Its stock `miniupnpd.service`, which runs shell scripts from `/etc/miniupnpd`, stays
disabled. Andaru ships its own unit, `andaru-upnp.service`:

- `ConditionPathExists=/run/andaru-upnp/miniupnpd.conf`, so it never starts on a box without the service.
- `ExecStartPre=/usr/bin/andaru realize upnp-ready` refuses the start until each listen interface has exactly the IPv4
  addresses the file's `# <ifname> serves <addresses>` lines name and the uplink has an IPv4 address, and says what is missing.
- `ExecStartPre=/usr/sbin/nft -f /usr/share/andaru/upnp.nft` creates miniupnpd's table (below).
- `ExecStart=/usr/sbin/miniupnpd -f /run/andaru-upnp/miniupnpd.conf -P /run/andaru-upnp/miniupnpd.pid`, `Type=forking`.
- `ExecStopPost=/usr/sbin/nft destroy table inet miniupnpd`, so a stopped daemon leaves no mapping behind.

The realizer starts the unit when a generation carries `miniupnpd.conf`, restarts it only when that file's content
changed, and stops it when the file goes. Starts and restarts are queued (`--no-block`), not waited for: networkd may
not have put a listen segment's new address up yet, or taken its old one down. miniupnpd reads an interface's address
once, as it starts, so one started on the old address would keep serving it while nothing failed. `upnp-ready` turns
that into a failed start, which the unit tries again every 5 seconds (`Restart=always`, no start limit) until the
addresses match, rather than failing the apply. Boot queues it the same way. While miniupnpd waits, the status API
says what for (`waiting`), the UPnP screen shows it, and after 30 seconds the engine raises the warning `upnp/listen`,
cleared once the addresses match. Teardown (factory reset) stops it with the
generation's other files.

A PPPoE external interface is a new device, with a new index, after each reconnect, and miniupnpd's rules match the
interface by index. `/etc/ppp/ip-up.local` (`packaging/ppp/ip-up.local`), which Fedora's `/etc/ppp/ip-up` runs once
the link has its IPv4 address, restarts the unit when that link is `ext_ifname`: the restart drops the dead rules and
reads the new address. It also covers a miniupnpd started before the link first came up, which takes no mapping.
Clients that renew their mappings get them back, as after any restart.

On any other uplink, miniupnpd 2.3.10 maps nothing once the interface has been without an IPv4 address, also after the
address is back, until it is restarted ([#1060](https://github.com/andaru-project/andaru/issues/1060)). So
`upnp-ready` also holds the start until the uplink has an IPv4 address, and the engine, which follows the kernel's
address messages, restarts the unit when the uplink loses one.
Neither applies when the file names the address (`ext_ip`): miniupnpd then does not look at the interface's.

Fedora's build has no lease file (`ENABLE_LEASEFILE` is off), so mappings live only in miniupnpd's memory and table.

## Firewall

`table inet andaru` stays the only table Andaru renders. miniupnpd gets its own table, which Andaru's generations never
touch: Andaru's atomic apply deletes and recreates `table inet andaru` only.

```nft
table inet miniupnpd {
	chain forward {}                 # miniupnpd's filter rules, one per mapping with the remote host a client named
	chain filter {                   # drops a new translated connection none of them accepts
		type filter hook forward priority filter - 1; policy accept;
		ct mark & 0x08000000 == 0x08000000 ct state new jump forward
		ct mark & 0x08000000 == 0x08000000 ct state new drop
	}
	chain prerouting { type nat hook prerouting priority dstnat + 1; policy accept; meta mark & 0x10000000 == 0 fib daddr . iif type local jump prerouting_upnp; }
	chain prerouting_upnp {}         # miniupnpd's DNAT rules
	chain postrouting { type nat hook postrouting priority srcnat + 1; policy accept; jump postrouting_upnp; }
	chain postrouting_upnp {}        # miniupnpd's PCP PEER rules
}
```

Andaru's filter decides what is forwarded: its `forward` chain has policy drop, and a drop there wins over any accept
in another table, so miniupnpd's own filter rules cannot admit anything. They can still refuse: miniupnpd's DNAT rules
match no source, even for a mapping a client restricted to one remote host, which only its filter rule names, so the
`filter` chain drops a translated connection none of them accepts. miniupnpd deletes only the rules it added, so the
chain's own two stay. Andaru admits miniupnpd's translations precisely, without trusting `ct status dnat` alone (a
port forward whose filter rule is not `auto` translates too), by a conntrack bit: the NAT chain sees only a
connection's first packet, and a UDP flow's later packets are still `new` until the client replies.

- `prerouting` (Andaru's NAT chain, priority `dstnat`) ends with
  `iifname "<uplink>" meta nfproto ipv4 fib daddr . iif type local ct mark set ct mark | 0x08000000`. Every Andaru
  translation is terminal, so only a packet Andaru did not translate reaches it, and miniupnpd's chain at `dstnat + 1`
  translates only those. miniupnpd's DNAT rules match no destination address, so only a connection to the firewall's
  own address is marked: one to a host the firewall routes (a routed block, a 1:1 address), on a mapped port, is never
  handed to a mapping. With policy-based IPsec, decrypted traffic (which keeps the uplink as its interface) is not
  marked, and miniupnpd's prerouting jump skips it by the `0x10000000` tag Andaru's NAT chain sets first.
  miniupnpd's own prerouting chain carries the same `fib daddr . iif type local` guard on its jump, so its DNAT
  never rewrites a connection to a routed host either, whatever rule would admit it.
- `forward`, before the rules:
  `iifname "<uplink>" oifname { <listen interfaces> } ct mark & 0x08000000 == 0x08000000 ct status dnat accept`. The bit
  is clear of `acmeMark`'s, the only other full conntrack mark.
- `input`, before the rules, from the listen interfaces: SSDP `udp dport 1900` and the IGD's `tcp dport 2869` when UPnP
  is on, `udp dport 5351` when NAT-PMP/PCP is on.

**Static port forwards win.** Andaru's NAT chain runs before miniupnpd's, so a static forward always takes its port.
miniupnpd is also told: the rendered ACL starts with a `deny` line for every external port an enabled IPv4 port
forward on the uplink's zone takes, every port an enabled accept rule from that zone (or from any network, whatever source addresses it names) opens on the
firewall, the WireGuard listen ports, enabled OpenVPN servers' ports and IPsec's NAT-T port 4500, so a client asking for one gets an error instead of a
mapping that never receives traffic or that takes the firewall's own service. miniupnpd's permissions name no protocol,
so a TCP-only port is denied to UDP mappings too. A static forward on the same
external port is therefore not a conflict, and validation does not refuse it.

**Mappings across applies.** An apply that does not change `miniupnpd.conf` leaves the daemon and its table alone, so
its mappings survive. One that changes it restarts miniupnpd and drops them; the file names each listen interface's
addresses, so a changed address is a changed file, since miniupnpd reads it only as it starts; clients renew their mappings (NAT-PMP and
PCP leases expire and are renewed by design, and UPnP clients re-add theirs on renewal or reconnection). This was
chosen over persisting mappings because Fedora's build cannot reload a lease file, and a restart is what makes a
tightened ACL take effect on mappings already granted.

## Configuration

Additive to `schemaVersion: 4`; a singleton versioned and written like `dns` (`replace`/`delete`), recorded in a new
`upnp_changes` table.

```text
upnp: {
  enabled,                    // bool
  externalSegment,            // segmentID: an IPv4 uplink
  listenSegments[],           // segmentIDs: LAN segments with a static IPv4 address, 1..16
  upnp,                       // bool, UPnP IGD
  natpmp,                     // bool, NAT-PMP and PCP
  secureMode?,                // bool, default true: a client maps only to its own address
  externalAddress?,           // public IPv4 reported and used instead of the uplink's own (double NAT)
  externalStun?,              // bool: miniupnpd asks stun.nextcloud.com for the public address; not with externalAddress
  downloadKbps?, uploadKbps?, // bitrates reported to clients, 1..4294967 (a UPnP ui4 in bit/s)
  acl[]: { action ("allow"|"deny"), address (IPv4 CIDR), ports ("N" or "N-M"), description? }  // 0..64, in order
}
```

Every ACL line maps external ports 1024-65535 for `allow` and 0-65535 for `deny`; ports below 1024 are never mapped.
The ACL ends with miniupnpd's `deny 0-65535 0.0.0.0/0 0-65535`.

### Validation (rejected at save, restore and apply)

A disabled service renders nothing, so it keeps only its references (segments that exist) and its own syntax; the
checks below that depend on the topology apply only while it is enabled, so a later topology change never blocks
unrelated saves.

- `externalSegment` must exist and be an IPv4 uplink: a static IPv4 gateway, DHCPv4, or a PPPoE link that takes IPv4.
- Each listen segment must exist, appear once, differ from the external segment, not be an uplink of either family,
  and hold a static IPv4 address, which miniupnpd binds SSDP and its listeners to. Its addresses must be in one network
  and none public: miniupnpd takes one address of the interface, which Andaru does not choose, serves that network
  only, and refuses a public one.
- When enabled: at least one listen segment, at least one of `upnp` and `natpmp`, and at least one `allow` line whose
  network overlaps a listen segment's subnet; without one, every request is refused.
- `externalAddress` must be a public unicast IPv4 address: miniupnpd refuses a private one. It cannot be one an enabled
  1:1 NAT entry on the uplink's zone maps, whose destination NAT runs ahead of miniupnpd's.
- `externalStun` renders `ext_perform_stun=allow-filtered` and one server, all that miniupnpd takes; it must support
  RFC 5780. miniupnpd's test also asks for replies from another address and port, which Andaru's input filter drops:
  with `yes` it would then turn port mapping off. miniupnpd asks as it starts, and exits without an answer, so the unit
  tries again 5 seconds later. With `upnp` on, it asks again when the uplink's address changes. Two limits of miniupnpd
  2.3.10: once a later request fails, or the uplink loses its address for a moment, it maps nothing until it is
  restarted (**Clear all mappings** does), and it does not notice a new public address on the router in front.
- An external segment whose static IPv4 addresses are all private, without `externalAddress` or `externalStun`, is
  refused: miniupnpd disables port mapping on a private external address. When a static uplink holds a public address beside
  private ones, it is rendered as `ext_ip`, since miniupnpd would otherwise take the interface's first address. An
  address an enabled 1:1 entry on the uplink's zone maps is skipped, and an uplink whose every public address such
  an entry maps is refused without `externalAddress`.
- A rule that opens every port on the firewall from the uplink (any network, no sources, no ports) leaves miniupnpd no
  port to map; rendering warns `UPNP_NO_PORTS`.
- ACL addresses are canonical IPv4 networks; ports are 1..65535 with first ≤ last.
- Rendering also needs the packet filter, so an enabled service without a management segment is a `MANAGEMENT_REQUIRED`
  error, as for WireGuard.

## APIs

| Method and path | Capability | Purpose |
| --- | --- | --- |
| `GET`, `PUT`, `DELETE /api/v1/config/upnp` | `configuration.read` / `configuration.write` | The singleton, with `If-Match: "upnp.<version>"`. |
| `GET /api/v1/status/upnp` | `status.read` | `{ serviceActive, mappings: [{ protocol, externalPort, internalAddress, internalPort, description, packets, bytes }] }` |
| `POST /api/v1/upnp/mappings/clear` | `configuration.apply` | Restarts miniupnpd, dropping every mapping; `409 UPNP_NOT_RUNNING` when it is stopped. Audited as `upnp.mappings_cleared` (audit `LayoutVersion` 4). |

Status comes from the lock-free `andaru realize upnp-status <file>`, which reads miniupnpd's table with
`nft -j list chain inet miniupnpd prerouting_upnp` and the descriptions miniupnpd keeps in each rule's user data with
`nft --debug=netlink`. Clearing runs `andaru realize upnp-ctl clear`.

A single mapping cannot be deleted cheaply: deleting its rule behind miniupnpd's back leaves the daemon's cache
believing the port is still mapped, and secure mode refuses a `DeletePortMapping` from any address but the client's.

## Out of scope

IPv6 pinholes (`ipv6_disable=yes`), a lease file, per-mapping deletion, multiple external uplinks, and miniupnpd's
regex description filters.

## Testing

- `internal/config`: validation table tests for every rule above, canonical defaults, change attribution.
- `internal/render`: golden render of `miniupnpd.conf` and the `table inet andaru` lines (input, NAT mark, forward
  accept), deny lines for static forwards and WireGuard/IPsec ports, `MANAGEMENT_REQUIRED`.
- `internal/generation`: start, unchanged-content no-op, restart on change, stop on removal, boot; status parser on
  recorded `nft` output; the listen-address check against missing, old and extra addresses.
- `internal/engine`: status and clear handlers, capability gates, audit.
- `web`: Vitest for the settings form and the mappings table.
