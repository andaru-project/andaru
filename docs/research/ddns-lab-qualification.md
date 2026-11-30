# Dynamic DNS lab qualification

Slice 1 of the [dynamic DNS design](../superpowers/specs/2026-11-29-ddns-design.md), after
[#286](https://github.com/andaru-project/andaru/pull/286) and [#287](https://github.com/andaru-project/andaru/pull/287).
Run on 2026-11-30 against nightly v2026-11-30.1.17bf27e on the lab box (x86_64, SELinux enforcing), with entries made
through `andaru ctl config create ddns`.

## Result

Custom, RFC 2136 and the LAN host source passed, over a DHCP uplink and over PPPoE. No change to Andaru was needed.
DuckDNS and Cloudflare were not run: they need the owner's accounts.

| Check | Result |
| --- | --- |
| RFC 2136, interface source | A and AAAA written to the lab server's `named` with a TSIG `hmac-sha256` key, within a second of saving. |
| IPv6 interface source | The uplink had a DHCPv6 `/128` and a SLAAC address. The entry published the DHCPv6 address. |
| Custom, combined | One POST with bearer authentication carried both families: `h={hostname}&v4={ipv4}&v6={ipv6}`. The `success` regex matched. |
| Check source | Both families came from the built-in services: the IPv4 address was the upstream NAT's public one, and IPv6 was the uplink's. With no IPv6 Internet path (on PPPoE), the IPv6 check failed after its 5-minute refresh and kept the last address. |
| Custom, per family | A GET for IPv4, and a PUT for IPv6 to an IPv6-literal URL, each sent over its own family. |
| Failure notice | An entry failing every IPv6 attempt raised `ddns/<id>` after 3 failures. Turning off its IPv6 cleared the notice. |
| Update now | `andaru ctl ddns update` was accepted. A second call within 10 s got `RATE_LIMITED`: "Ask again in 10 s." |
| PPPoE uplink | After the WAN moved to PPPoE, the interface source followed: IPv4 `10.31.0.10`, and the session's DHCPv6 address. |
| LAN host, prefix change | `::10` on the LAN published `2001:db8:100:1::10`. The server then delegated a new `/56` and dropped the session. Andaru redialled, and the record was `2001:db8:200:1::10` 27 s after the drop. |

## Findings

None of these blocks the slice.

1. **A Custom per-family URL with an IPv4 literal fails every IPv6 request at run time**, with `dial tcp6: address
   10.30.0.102: no suitable address found`. The save could refuse it: per-family mode, IPv6 published and an IPv4
   literal host (or the reverse). The error is clear enough to fix by hand, and the notice says the entry is failing.
2. **The interface and host sources skipped unique local IPv6 addresses**, though an RFC 2136 server on the LAN, or
   any split-horizon zone, wants them. The lab used `2001:db8::/32` prefixes instead. Since fixed: an RFC 2136 entry, or a
   Custom one with `allowPrivateAddress`, publishes a `fd00::/8` address when no global one is there, and a host
   source can ask for the segment's unique local /64.
3. **A missing `name` gets no useful error.** The API answered `VALIDATION_FAILED` with "Value does not satisfy the
   declared shape or constraint." at `""`, `/settings`, `/enabled` and `/provider`, and never named `name`. The web
   screen always sends a name, so only API clients see this. It is how the schema reports any `oneOf` failure, not
   something DDNS added.
4. **A new entry's first successful update logs a `notification.cleared.v1`** for a notice that was never raised. It
   is cosmetic.

## The lab

Two VMs on one Proxmox node, as in the [PPPoE lab](pppoe-lab-qualification.md), whose server setup this reuses.

- **The lab server**, Debian 13, on the WAN VLAN, serves:
  - a PPPoE server with radvd and Kea DHCPv6;
  - `named` with the zone `lab.andaru.test`, updatable with the TSIG key `ddns-lab` (`update-policy { grant ddns-lab
    zonesub ANY; }`);
  - an HTTP endpoint on port 8080 that logs each request and answers `good`.

  Kea gave out `2001:db8:ad:1::/64` addresses and `/56`s from `2001:db8:100::/40`, then from `2001:db8:200::/40` to
  force the prefix change. Kea's lease file was removed with each change, so the old lease did not come back.
- **The Andaru box** had its usual DHCP uplink for the first checks. The WAN then moved to PPPoE: IPv4 `ppp`, IPv6
  `dhcp6` with `requestPrefixLength` 56. The LAN took IPv6 `delegated`, subnet ID `1`. Both changes were applied and
  confirmed. Afterwards the box went back to its DHCP uplink, and its lab entries were deleted.

Custom entries to the lab server set `allowInsecureHttp`, and `allowPrivateAddress` where they publish a private
address.

## Not covered

- DuckDNS and Cloudflare, against real accounts. Their API calls are covered only by the tests in `internal/ddns`.
- Hetzner, DigitalOcean and Porkbun, which also need accounts.
- The web screen. Its tests run in CI.
- aarch64, and a real ISP's prefix changes.
