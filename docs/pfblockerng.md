# pfBlockerNG in Andaru

[pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG) is built directly into Andaru as a core subsystem rather than a third-party package.

This page covers how pfBlockerNG integrates with Andaru — configuration lifecycle, firewall rule placement, scripting, backups, and what is included. For pfBlockerNG's own concepts, feed formats, reputation scoring, and group options, see [pfBlockerNG's documentation](https://github.com/pfBlockerNG/pfBlockerNG).

## Architecture

Two pfBlockerNG binaries ship inside the Andaru appliance image, each running under its own systemd service, dedicated system user, and sandbox:

- **Core (`pfblockerng-core.service`, user `pfb-core`, `CAP_NET_BIND_SERVICE`):** Answers DNS (`pfB-DNS`) while the DNS service under **Network › DNS** is on, downloads and parses feeds, resolves countries/ASNs, runs Starlark scripts and hooks, and manages Update schedules.
- **Outpost (`pfblockerng-outpost.service`, user `pfb-outpost`, `CAP_NET_ADMIN`):** Updates `nftables` sets atomically over netlink on behalf of Core.

Key integration principles:

- **Andaru owns the configuration and firewall rules.** Every pfBlockerNG setting lives in Andaru's saved configuration store (with full history, API/CLI access, backups, and settings sync). Andaru writes every `nftables` rule; pfBlockerNG only populates the sets those rules reference.
- **No on/off switch:** A fresh Andaru appliance has no groups enabled, so nothing is blocked until you enable a group. Core and Outpost run while a group is enabled or `pfB-DNS` answers DNS.
- **Engine-mediated access:** The web UI never talks to Core directly; Andaru's engine enforces RBAC, validates settings against `pfb-core --check-settings`, and translates status and failure codes without leaking feed URLs or credentials.

## Configuration, apply, and Updates

pfBlockerNG changes follow Andaru's standard **save → preview → apply → confirm** lifecycle, with one important distinction between **rules** and **list contents**:

1. **Apply changes rules:** Applying a configuration updates `nftables` set declarations and firewall rules immediately behind the confirmation rollback timer.
2. **Updates populate sets:** List contents are runtime state, not part of a configuration generation. Andaru signals Core that new settings are pending only **after** you confirm the apply (so an unconfirmed apply that rolls back does not leave new list contents under old rules).
3. **When an Update runs:** Once confirmed, Core runs an Update automatically at the next quarter-hour (even if no feed download is due), or immediately when you click **Run now** on **pfBlockerNG › Update**.

A newly enabled group matches nothing until its first Update completes.

## Firewall rule placement

Under **Firewall 'Auto' rule order** on **pfBlockerNG › IP › General**, you choose where pfBlockerNG's automatic rules sit relative to your own firewall rules for inbound (`input`) and forwarded (`forward`) traffic:

| Setting | Evaluation order (`input` / `forward`) |
| --- | --- |
| **Groups first** (default) | Permit groups → Deny groups → Port forwards & UPnP → Own rules |
| **Your own rules before Deny groups** | Permit groups → Port forwards & UPnP → Own rules → Deny groups |
| **Your own rules first** | Port forwards & UPnP → Own rules → Permit groups → Deny groups |

Important details:

- **Host-originated traffic (`output`):** Connections initiated by the firewall itself do not contain your own firewall rules and always evaluate outbound pfBlockerNG groups. Changing the rule order has no effect on host-originated traffic.

- **Anti-lockout and ACME always come first:** Established connections, management access (web UI, SSH, recovery segments), and active ACME HTTP-01 challenges are always permitted ahead of pfBlockerNG groups.
- **Inbound Permit groups apply to forwarded traffic only:** To avoid accidentally exposing services running on the firewall itself, inbound Permit groups are placed in the `forward` chain only. To open a firewall-hosted service to a group, use an **Alias** group and reference it in your own firewall rule.
- **Match groups** only count packets, and log them when that is on, and always evaluate ahead of Permit/Deny rules.
- **Firewall › Rules** displays the rules of active pfBlockerNG groups read-only in their actual evaluation position with live hit counters.

## Feeds, Custom Lists, scripts, and hooks

- **Shared feeds and catalog:** Feeds are defined once under **pfBlockerNG › Feeds** and can be shared by several IP groups. Predefined feeds follow the feeds catalog unless you make your own version.
- **Custom Lists:** Inline lists of IP addresses, CIDRs, ranges, and domain names (with periodic DNS refresh when domains are present).
- **Local `file://` feeds:** Supported from `/var/lib/andaru/pfblockerng/feeds/<name>` (must be world-readable). Local feed files are not included in portable backups.
- **Starlark-only scripts and hooks:** Administrator-supplied list pre-scripts (`ip_pre_*.star`) and Update hooks (`hook_pre_*.star`, `hook_post_*.star`) are restricted to sandboxed **Starlark** — shell and Python execution is not permitted on the firewall. Scripts and hooks are stored in Andaru's configuration, validated on save, and included in backups.
  - Note: Hooks currently do not receive stored credential sets; avoid hardcoding sensitive secrets in hook source code.
- **Secrets:** Feed API keys, credential sets, MaxMind license keys, and IPinfo tokens are stored in Andaru's secret store and never appear in logs, events, or notifications.

## Backups, resets, and memory sizing

- **Backups & Settings Sync:** All pfBlockerNG configuration, Custom Lists, Starlark scripts, and hooks are included. Downloaded list files are excluded and re-downloaded automatically after a restore.
- **Factory reset:** Removes all pfBlockerNG configuration and `/var/lib/andaru/pfblockerng` state cleanly with the old stateroot.
- **Memory sizing for large IP sets:** Routine Updates via the Outpost use netlink and take very little memory (~16 MiB). Full `nftables` table reloads (on boot or firewall apply) require more memory in `nft` proportional to total set size — roughly 70 MiB for 100,000 disjoint addresses, 210 MiB for 300,000, and ~700 MiB for 1,000,000. Size your groups accordingly on memory-constrained hardware.

## Users, user groups and policies

By default, pfB-DNS blocks the same for everyone. A policy changes that for some clients:

- **A user** (**pfBlockerNG › Users**) is a person or a device, by IP addresses, networks or MAC addresses. **A user group** has users, networks and address aliases as members.
- **A policy** (**pfBlockerNG › Policies**) is for one or more user groups, always or while a schedule is active. It adds DNS groups and turns settings such as SafeSearch or TLD Allow on or off, or it blocks nothing for its groups.
- **The policies have an order.** What a policy says nothing about is for the next policy of the client to decide, and at last for the DNS settings. Your own Custom Lists are stronger than TLD Allow and IDN blocking, and these are stronger than feeds, whichever policy they are in.
- **Policies work in pfB-DNS only.** They need the DNS service to be on, and change no firewall rule.

A schedule starts and ends a policy on time, without an Update. A change of a policy applies with the next Update after its apply.

## What is included

- **IP filtering:** IPv4 and IPv6 groups (`deny`, `permit`, `match`, `alias`, `exempt`), aggregated aliases, per-group direction/zone/address/port filters, and CIDR limits.
- **Feeds & enrichment:** Curated feeds catalog, shared feeds, Custom Lists, local `file://` feeds, GeoIP country selection, Reputation, Kill States, and Temporary Unlocks.
- **Automation:** Scheduled and manual Updates, Starlark list scripts and Update hooks, failure notifications, and live entry/hit counters.
- **Policies:** DNS blocking for each user group, with schedules.
