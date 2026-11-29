# PPPoE lab qualification

Part of [#77](https://github.com/andaru-project/andaru/issues/77), and of slice 4 of the
[first boot design](../superpowers/specs/2026-11-19-first-boot-safe-mode-resets-design.md). Run on 2026-11-29 against
v0.5.0-a.5, installed from its x86_64 ISO. #203 lifted the apply gate and dials PPPoE between network namespaces in
CI. This lab dials it on the image itself, against a separate PPPoE server, with SELinux enforcing.

## Result

Everything #203 left to the lab passed. No change to Andaru was needed.

| Check | Result |
| --- | --- |
| Dial | The apply started `andaru-pppoe-<name>.service` (`Type=notify`, active, no restarts). CHAP authenticated, and pppd took IPv4 from the server's pool, `10.31.0.11 peer 10.31.0.1`, with the default route. Traffic reached the Internet through the server's NAT. |
| IPv6 over the session | networkd took the server's RA (Managed and Other flags), solicited DHCPv6 on the PPP link and got an address (`fd31:ad:0:1::100/128`) and a delegated `/56` (`fd31:ad:100::/56`). The LAN, `delegated` with subnet ID `1`, carried `fd31:ad:100:1::/64` by SLAAC. `andaru ctl prefixes` showed both. |
| Confirmation | The apply verified, then was confirmed from a second root shell on the console. |
| SELinux | Enforcing. pppd ran as `pppd_t`; `/run/andaru-ppp` and its files were `pppd_etc_t`. The boot logged no denial for pppd, and the unit's readiness notification (`up_sdnotify`) worked. The only denials of that boot were Fedora CoreOS's own early-boot generators, logged in permissive mode. |
| Reboot | The session dialled again by itself with a new IPv4 (`10.31.0.12`). The DHCPv6 address, the `/56` and the LAN `/64` came back within a minute. The apply stayed confirmed. |
| Factory reset | The reset stopped the session and removed its unit, options and stamp files, and the saved configuration was empty again. No `last-lan/` copy existed, since no administrator had used the LAN from the web, so the box fell back to `CONSOLE_REQUIRED`, as designed. On restore, a kept LAN copy turns a `delegated` IPv6 into `none` (`config.KeptDeclaration`), since the copy holds no uplink. |

Two things seen on the way are not Andaru bugs:

- **The first apply rolled back** with `not verified in time: ens19 is configuring`: the LAN NIC had no carrier, and verification waits for every configured link. Expected.
- **DHCPv6 waited in its retransmission backoff** (about two minutes between Solicits by then): the server's DHCPv6 service was not up when the session first came up. That is the client's normal backoff, and an ISP's server is already running.

## The lab

Three machines, all VMs on one Proxmox node. Nothing changed the hypervisor's network.

- **The PPPoE server**, Debian 13 from the cloud image, one NIC on the WAN VLAN. PPPoE is layer 2, so it shares the VLAN with the existing DHCP server there without either seeing the other.
- **The Andaru box**: WAN port on the same VLAN, LAN port on a bridge of its own.
- **The upstream router** on that VLAN, which gives the server its address and Internet access.

### The PPPoE server

The cloud kernel has no PPP: install `linux-image-amd64` and remove the `-cloud-` kernels before anything else. Then
install `pppoe` (rp-pppoe's `pppoe-server`), `ppp`, `kea-dhcp6-server`, `radvd` and `nftables`.

`/etc/ppp/pppoe-server-options`:

```text
require-chap
lcp-echo-interval 10
lcp-echo-failure 3
ms-dns 9.9.9.9
+ipv6
ipv6 ::1,
ifname pppoe-lab
mtu 1492
mru 1492
```

`/etc/ppp/chap-secrets` (`0600`) holds `"andaru-lab" * "<password>" *`, and the server runs as a unit:

```text
ExecStart=/usr/sbin/pppoe-server -F -I eth0 -L 10.31.0.1 -R 10.31.0.10 -N 4 -C andaru-lab -S internet -O /etc/ppp/pppoe-server-options
```

Forwarding is on (`net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`, `net.ipv6.conf.eth0.accept_ra=2`), and
nftables masquerades `10.31.0.0/24` out of `eth0`.

On the session, the server acts as an ISP does:

- radvd sends RAs on `pppoe-lab`, with the Managed and Other flags (`IgnoreIfMissing on`, no prefix).
- Kea DHCPv6, bound to `pppoe-lab`, hands out an address from `fd31:ad:0:1::/64` and a `/56` from the `pd-pools` prefix `fd31:ad:100::/40`. Kea 2.6 only accepts its default lease file: give `lease-database` no `name`.

Kea and radvd need the session's interface, so `/etc/ppp/ipv6-up.d/50-lab` starts them when a session comes up and
routes both prefixes to it. It also works around Kea on a point-to-point link: Kea binds to the peer's link-local
address and fails (`Cannot assign requested address`), so the hook replaces the session's peer-style link-local with a
plain one first. The hook must be executable (`chmod 755`), or `run-parts` skips it:

```sh
#!/bin/sh
# $1 interface, $4 local link-local, $5 remote link-local.
ip -6 addr del "$4" peer "$5"/128 dev "$1" 2>/dev/null && ip -6 addr add "$4"/64 dev "$1"
ip -6 route replace fd31:ad:100::/40 dev "$1"
ip -6 route replace fd31:ad:0:1::/64 dev "$1"
systemctl restart kea-dhcp6-server radvd
```

### The Andaru box

Installed from the ISO; the installer's answers do not matter yet, since nothing applies the seed (slice 3). The
network was saved in one batch with `andaru ctl config changes`:

- the WAN NIC as an `ethernet` link, with no segment of its own;
- a `pppoe` link on it: `mtu` 1492, `username`, and `password` as a new named secret (`{"secret":"WAN_PASSWORD","set":"…","expectedVersion":"0"}`);
- the WAN segment on the PPPoE link: IPv4 `ppp`, IPv6 `dhcp6` with `requestPrefixLength` 56;
- the LAN segment: a static IPv4, and IPv6 `delegated` from the WAN segment, subnet ID `1`, RA `unmanaged`;
- management on the LAN, automatic outbound NAT, and a rule from the LAN zone to the WAN zone.

Then `andaru ctl preview network` (no findings), `andaru ctl apply network`, and `andaru ctl applies confirm` from a
second shell. A root shell on the serial console came from `systemd.debug_shell=ttyS0` on the first boot, then from
enabling `debug-shell.service` with `TTYPath=/dev/ttyS0`, which only a lab box should do.

## Not covered

- A real ISP: its redial times against the 30 s verification, and its AC and service names.
- PPPoE on a VLAN, which fibre ISPs often use.
- aarch64.
- The installer's PPPoE choice, which waits for the seed to be applied (slice 3).
