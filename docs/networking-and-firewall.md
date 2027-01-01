# Networking, firewall, and VPNs

This guide introduces Andaru's core networking, firewall, and VPN model and where each
setting lives in the web interface.

## Links, segments, and zones

Andaru models networking in three clean layers:

1. **Links (`Network › Interfaces`):** Physical Ethernet NICs (matched by permanent MAC
   address so interface renames never break a configuration), VLANs, bonds, bridges, and
   PPPoE uplinks.
2. **Segments (`Network › Interfaces`, `Network › VLANs & segments`):** Layer-3 networks
   attached to links, with static IPv4/IPv6 addressing, DHCPv4/DHCPv6/SLAAC uplinks,
   DHCPv6 prefix delegation, virtual IPs (including Proxy ARP and Proxy NDP), and routed
   blocks.
3. **Zones (`Firewall › Zones`):** Logical trust boundaries (for example `wan`, `lan`,
   `guest`, `iot`) grouping one or more segments so firewall rules stay readable even as
   interfaces change.

> **Management segment:** One internal segment is designated as the management segment
> (always with a static IPv4 address). Andaru automatically generates anti-lockout rules
> for the web UI (`8443`) and SSH (when enabled) on management and optional recovery
> segments.

## DHCP, DNS, and network services

- **DHCP (`Network › DHCP`):** Managed by Kea DHCPv4 and DHCPv6, with pools, options,
  static leases, and automatic registration of client hostnames in local DNS.
- **DNS (`Network › DNS`):** pfBlockerNG's `pfB-DNS` answers DNS. In recursive mode, Unbound
  resolves for it and checks DNSSEC. In forward mode, `pfB-DNS` asks the upstream servers, over
  plain DNS or encrypted over TLS, HTTPS or QUIC, and Unbound does not run. `pfB-DNS` does not check
  DNSSEC itself, relying on the upstream servers for that. If you want DNSSEC checked, enter only
  servers that check it, because `pfB-DNS` asks the next server when one answers with a failure. Use
  an encrypted protocol too, because someone on the way can change the answers of plain DNS.
  HTTPS is tried over HTTP/3 first. With a server that has no HTTP/3, the first answers after a start
  take about five seconds, and some devices may ask again.
  `Network › DNS` is the home for DNS server settings, and `pfBlockerNG › DNS` is the
  one for blocking.
- **Static routes (`Network › Routes`):** Static IPv4/IPv6 routes and gateways.
- **Dynamic DNS (`Services › Dynamic DNS`):** Automated DNS record updates with
  credentials held in Andaru's secret store.
- **UPnP & NAT-PMP (`Services › UPnP & NAT-PMP`):** Scoped MiniUPnPd port mapping for
  selected internal segments.

## Firewall rules, NAT, and aliases

- **Rules (`Firewall › Rules`):** Ordered `nftables` rules evaluated per zone/direction
  with live packet and byte counters. When pfBlockerNG IP groups are enabled, their
  automatic rules appear read-only in their actual evaluation position alongside your own
  rules.
- **NAT (`Firewall › NAT`):** Inbound port forwards (with reflection/hairpin support),
  outbound NAT, and 1:1 NAT. Port forwards that would intercept management ports (`8443`
  or the configured SSH port) on management interfaces are rejected at validation time.
- **Aliases (`Firewall › Aliases`):** Reusable address and port groups, plus dynamic
  alias feeds refreshed on a schedule.
- **Schedules (`Firewall › Schedules`):** Named times of the week, such as Sun–Thu 21:00 to
  07:00, in the time zone set on that page. A rule with a schedule, or a policy of
  pfBlockerNG, applies only while the schedule is active, and by default the open connections
  that the rule decides on are closed with it.
  The pages go by the browser's clock. They can say that a schedule is active when it is not,
  or the reverse, while that clock is wrong, and around a clock change when a schedule starts or
  ends in the time that is skipped or repeated. The firewall itself has it right.
- **Diagnostics (`Diagnostics › Traffic simulator`, `Diagnostics › Connections`):**
  Inspect live conntrack connections and simulate how routes, NAT, and firewall rules
  handle a packet before or after applying changes.
  **Simulate**, on a row of Connections, the firewall log or the DNS log, opens it with that
  traffic filled in. For a DNS query for an address in the client's address family, or for an
  HTTPS record, the form opens with an HTTPS connection to the name. An HTTPS query with a
  port in its name fills in that port. A simulation opened from the DNS log checks DNS policies
  locally, so its destination address may be unknown.
  The simulator does not know VPN connections yet: where a WireGuard, OpenVPN or IPsec connection
  may take a packet or send it, its answer is "unknown".

## VPNs and certificates

- **WireGuard (`VPN › WireGuard`):** Tunnel interfaces, peer key management, allowed IPs,
  and QR codes for client setup.
- **IPsec (`VPN › IPsec`):** Site-to-site and remote-access tunnels powered by
  strongSwan.
- **OpenVPN (`VPN › OpenVPN`):** Server and client tunnels integrated with Andaru's PKI.
- **Certificates & ACME (`System › Certificates`):** Built-in certificate authority,
  imported certificates, and automated ACME (Let's Encrypt) issuance. Active ACME HTTP-01
  challenges are automatically permitted ahead of pfBlockerNG groups only while a challenge
  runs.

## Network topology and Netplane

Under **Network**, Andaru includes built-in topology and fleet visibility screens
(**Topology**, **VLAN flow**, **Devices**, **Clients**, and **Tools & events**).

Andaru is always on the map itself. It can also read the other devices on your network,
whoever makes them: other Andaru firewalls, OpenWrt, OPNsense, pfSense, UniFi, switches
that run RTLPlayground, and anything that answers SNMP. Andaru reads them to draw
these screens and never changes their settings.

To add a device:

1. Open **Network › Devices** and choose **Add device** under **Device connections**.
2. Give it a name, choose its type, and enter its address.
3. Enter the credentials that type of device needs, such as an API key or a user name and
   password. An account that can only read is enough for most devices. Andaru never shows
   the credentials again.
4. Choose how often to read it while someone is looking, and save. This takes effect at
   once; there are no changes to apply.

Andaru reads your other devices only while someone looks at them: while one of these pages
is open and visible, or when a program asks Andaru's API for the devices. The rest of the
time it leaves them alone and opens no connection to them. When you open a page after a
while, it first shows what Andaru saw last, and updates by itself when the devices have
answered, usually within a few seconds. A device that has gone away in the meantime shows as
offline after two failed reads, usually within a minute. Andaru keeps what it reads in memory
only: after a restart, the pages show just this firewall until the devices have answered, and
say so. What changed while nobody was looking shows on the pages, but not in the list of
events, except that an optical alarm is listed again after a restart. Traffic rates return
once a port was read twice.

If you write a program that uses the API, let it ask for the devices as often as it needs
fresh data. After a while without questions, the first answer is what Andaru saw last, and
the `last_seen` of a device usually says when that was (a UniFi controller gives its own
times); ask again a few seconds later for what the devices say now. Listening to the event
stream does not make Andaru read the devices: a program that only listens gets events about
them only while a page is open or another program asks. One that asks less often than every
few intervals gets no traffic rates.

A device's address must be on one of your own networks or behind a VPN. Andaru does not
connect to an address that it reaches through the WAN, even a private one, or only through
a VPN that carries all your internet traffic. If you change a device's address,
its saved credentials go to the new one, so check the address before you save.

A service of its own, `andaru-netplane`, makes the connections to your devices. It runs
without administrator rights, connects only when Andaru reads a device or runs a diagnostic
on it, and saves nothing. Andaru approves the address of each connection to a device. To
look up a device's name, the service also asks the name server Andaru itself uses. It stops
15 minutes after the last device was read, and starts again when it is needed. Its
messages are in the Andaru log.

A port shows no traffic rate when it could not be worked out. Some switches count traffic over
SNMP with 32 bits only, and at full speed such a counter of a 1 Gbit/s port starts again after
34 seconds: choose a shorter interval for such a switch.

**Last poll** says when Andaru last read each device, whether it could and, if not, why. An
RTLPlayground switch that refuses its password still counts as read, because its metrics need no password:
check the password if the switch's neighbors are missing, or its forwarding table where the switch's metrics address does not serve it. It is read about
every 30 seconds at most.

Use **Edit** to change a device or replace its credentials, and **Remove** to take it off
the screens. If someone else changed the device after you opened it, Andaru refuses your
change instead of undoing theirs: close the form, open it again, and repeat your change.

Devices are saved with the rest of Andaru's settings, and their credentials with its other
secrets. An appliance that kept them in files of their own (`fleet-secrets.enc` and
`fleet.key`) moves them when it starts and then deletes those files, together with the
database in which it kept what it had read from the devices (`netplane.db`). If a device cannot be
moved, the log of the engine names it and says why, and the files stay with every
credential they hold, also those you change or remove later. Add that device again, and drop
the old one with `DELETE /api/v1/fleet/targets/<id>`. If the log says that `netplane.db`
itself cannot be read, Andaru cannot tell which devices it held: add them again. The old
files then stay where they are.

A [portable backup](operations.md#portable-backups-system--backups) can include the
devices, and you can move them to or from a standalone Netplane that way. A
[settings repository](settings-sync.md#netplane-devices) can include them too.

You need the `status.read` and `configuration.read` permissions to see this
list, and `configuration.write` to change it.

What to prepare on each type of device is described in
[`packaging/netplane/README.md`](../packaging/netplane/README.md#drivers). That page is
written for standalone Netplane, so its configuration file and variables do not apply here.

The same interface also comes as **Netplane**, a separate container
(`ghcr.io/andaru-project/netplane`) and program, for networks without an Andaru firewall.
It reads the same types of devices, listed in its configuration file; see
[`packaging/netplane/README.md`](../packaging/netplane/README.md).
