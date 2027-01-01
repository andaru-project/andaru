# pfBlockerNG in Andaru

[pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG) is built directly into Andaru as a core subsystem rather than a third-party package.

This page covers how pfBlockerNG integrates with Andaru — configuration lifecycle, firewall rule placement, scripting, backups, and what is included. For pfBlockerNG's own concepts, feed formats, reputation scoring, and group options, see [pfBlockerNG's documentation](https://github.com/pfBlockerNG/pfBlockerNG).

## Architecture

Two pfBlockerNG binaries ship inside the Andaru appliance image, each running under its own systemd service, dedicated system user, and sandbox:

- **Core (`pfblockerng-core.service`, user `pfb-core`, `CAP_NET_BIND_SERVICE`):** Answers DNS (`pfB-DNS`) while the DNS service under **Network › DNS** is on, downloads and parses feeds, resolves countries/ASNs, runs Starlark scripts and hooks, and manages Update schedules.
- **Outpost (`pfblockerng-outpost.service`, user `pfb-outpost`, `CAP_NET_ADMIN`):** Updates `nftables` sets atomically over netlink on behalf of Core.

Key integration principles:

- **Andaru owns the configuration and firewall rules.** Every pfBlockerNG setting lives in Andaru's saved configuration store (with full history, API/CLI access, backups, and settings sync). Andaru writes every `nftables` rule; pfBlockerNG only populates the sets those rules reference.
- **No on/off switch:** A fresh Andaru appliance has no groups enabled, so nothing is blocked until you enable a group, CrowdSec or a DNS setting that blocks by itself: TLD Allow, IDN Blocking, SafeSearch, YouTube Restrictions or Block DNS over HTTPS Servers. Core and Outpost run while one of them is enabled or `pfB-DNS` answers DNS.
- **Engine-mediated access:** The web UI never talks to Core directly; Andaru's engine enforces RBAC, validates settings against `pfb-core --check-settings`, and translates status and failure codes without leaking feed URLs or credentials.

## Configuration, apply, and Updates

pfBlockerNG changes follow Andaru's standard **save → preview → apply → confirm** lifecycle, with one important distinction between **rules** and **list contents**:

1. **Apply changes rules:** Applying a configuration updates `nftables` set declarations and firewall rules immediately behind the confirmation rollback timer.
2. **Updates populate sets:** List contents are runtime state, not part of a configuration generation. Andaru signals Core that new settings are pending only **after** you confirm the apply (so an unconfirmed apply that rolls back does not leave new list contents under old rules).
3. **When an Update runs:** Once confirmed, Core runs an Update automatically at the next quarter-hour (even if no feed download is due), or immediately when you click **Run now** on **pfBlockerNG › Update**. A changed account ID, license key or token for country and AS number data is the exception: while there is country data, the next daily check is the first to use it, and the first to download AS number data. To use it at once, choose **All feeds and country data** under **More options** there.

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
- **Match groups** only count and log packets, and always evaluate ahead of Permit/Deny rules.
- **Logging:** A group logs what its rules match, unless you turn off **Log what this group matches** in its settings. **System › Logs**, source **Firewall**, shows such a packet with the group, and the feed, country or AS number that had the address, and forwarding to a syslog server includes them.
- **DNS log:** **System › Logs**, source **DNS**, shows each query with the device that asked and the answer, or the group and feed that blocked it. A DNS over HTTPS server that the DNS settings block reads "no record found", as the log does not hold the reason yet. Turn it off with **Log DNS queries and their answers** on the same page; what is recorded already stays until it is too old, and blocks are logged until the next Update succeeds.
- **Which group has an address:** Select an address under **Diagnostics › Connections**, in the firewall log, or on a host alias under **Firewall › Aliases**. A box says which groups have it now, and the feed, country or AS number behind each, whether an unlock or an Exempt group takes it out of them, whether CrowdSec bans it, and where the address is, as far as GeoIP knows. Of several Deny groups that list an address and act in the same directions, usually only the first one keeps it, so the box may not name the others. It needs the right to read the configuration, and at least one IP group that is on.
- **Firewall › Rules** displays the rules of active pfBlockerNG groups read-only in their actual evaluation position with live hit counters. **Logged packets**, in the row of each group and rule that logs, opens the firewall log with its packets.

## Feeds, Custom Lists, scripts, and hooks

- **Shared feeds and catalog:** Feeds are defined once under **pfBlockerNG › Feeds** and can be shared by several groups, IP or DNS. Predefined feeds follow the feeds catalog unless you make your own version. The page shows them by what they block, with their license and how often they are updated, and adds each to a group of your choice.
- **Mirrors:** Under the address of a feed you can enter up to 16 more, which pfBlockerNG tries in order when the address fails. All are read in the format and with the script of the feed, and a script that fails does not lead to the next address. A feed with **Authentication** on has none. Those of a predefined feed are the catalog's.
- **Custom Lists:** For IP groups, inline lists of IP addresses, CIDRs, ranges, and domain names (with periodic DNS refresh when domains are present). For DNS groups, inline lists of domain names, TLDs or regular expressions. The editor marks each line that a save would refuse while you type, up to 20 of them; only the save checks a list of more than 256 KiB.
- **Local `file://` feeds:** Supported from `/var/lib/andaru/pfblockerng/feeds/<name>` (must be world-readable). Local feed files are not included in portable backups.
- **Starlark-only scripts and hooks:** Administrator-supplied list pre-scripts (`ip_pre_*.star`, `dnsbl_pre_*.star`) and Update hooks (`hook_pre_*.star`, `hook_post_*.star`) are restricted to sandboxed **Starlark** — shell and Python execution is not permitted on the firewall. Scripts and hooks are stored in Andaru's configuration, validated on save, and included in backups.
  - Note: Hooks currently do not receive stored credential sets; avoid hardcoding sensitive secrets in hook source code.
- **Newer feeds catalog:** pfBlockerNG looks for one once a day, and **pfBlockerNG › Feeds** offers it: an account that may apply changes puts it to use with **Use new catalog**, and each predefined feed follows it from its next download on.
- **Cloudflare Radar as the source of TOP1M:** Needs an API token with the permission **Account › Radar › Read**. Its data is for non-commercial use only. The list is in no order, so a smaller **Number of domains** takes any of them, not the most visited.
- **Secrets:** Feed API keys, credential sets, MaxMind license keys, the tokens of IPinfo, IP2Location and Cloudflare, and the key of the CrowdSec bouncer are stored in Andaru's secret store and never appear in logs, events, or notifications.

## DNS blocking

The DNS service under **Network › DNS** answers every device that uses this firewall for DNS, and pfBlockerNG decides which names it blocks. While that service is off, nothing is blocked.

- **Groups** (**pfBlockerNG › DNS › Groups**) hold DNS feeds, Custom Lists and the category blacklists of Université Toulouse Capitole. Each entry has the action Deny, Permit or No AAAA. Permit wins over Deny, whichever group it is in, but what a Custom List denies only another Custom List can permit. When several groups block a name, one whose Custom List has it comes before those whose feeds have it, and the first of them gives the answer and is named in the log.
- **No AAAA** is an action for a Custom List of domain names or TLDs: its names get no IPv6 address.
- **Settings** (**pfBlockerNG › DNS › Settings**) hold the answer to a blocked name, Wildcard Blocking, the most visited domains that feeds and categories do not block in groups with **TOP1M** on, and what blocks without a group: TLD Allow, IDN Blocking, SafeSearch, YouTube Restrictions and DNS over HTTPS servers. The list of those servers also has the names by which Firefox and Apple's Private Relay find out whether they may go around this firewall's DNS.

## Backups, resets, and memory sizing

- **Backups & Settings Sync:** All pfBlockerNG configuration, Custom Lists, Starlark scripts, and hooks are included. Downloaded list files are excluded and re-downloaded automatically after a restore.
- **Factory reset:** Removes all pfBlockerNG configuration and `/var/lib/andaru/pfblockerng` state cleanly with the old stateroot.
- **Memory sizing for large IP sets:** Routine Updates via the Outpost use netlink and take very little memory (~16 MiB). Full `nftables` table reloads (on boot or firewall apply) require more memory in `nft` proportional to total set size — roughly 70 MiB for 100,000 disjoint addresses, 210 MiB for 300,000, and ~700 MiB for 1,000,000. Size your groups accordingly on memory-constrained hardware.

## Users, user groups and policies

By default, pfB-DNS blocks the same for everyone. A policy changes that for some clients:

- **A user** (**pfBlockerNG › Users**) is a person or a device, by IP addresses, networks or MAC addresses. **A user group** has users, networks and address aliases as members.
- **A policy** (**pfBlockerNG › Policies**) is for one or more user groups, always or while a schedule is active. It adds DNS groups and turns settings such as SafeSearch or TLD Allow on or off, or it blocks nothing for its groups.
- **A DNS group only for policies** (**pfBlockerNG › DNS**, in the group) blocks only for the user groups of the policies that use it, and its own **TOP1M** does not count there: the policy has one. Without this switch, a group blocks for everyone.
- **The policies have an order.** What a policy says nothing about is for the next policy of the client to decide, and at last for the DNS settings. Your own Custom Lists are stronger than TLD Allow and IDN Blocking, and these are stronger than feeds, whichever policy they are in.
- **Policies work in pfB-DNS only.** They need the DNS service to be on, and change no firewall rule.

A schedule starts and ends a policy on time, without an Update. A change of a policy applies with the next Update after its apply.

## What is included

- **IP filtering:** IPv4 and IPv6 groups (`deny`, `permit`, `match`, `alias`, `exempt`), aggregated aliases, per-group direction/zone/address/port filters, and CIDR limits.
- **DNS blocking:** Groups of feeds, Custom Lists and categories, SafeSearch, TLD Allow, IDN Blocking, blocking of DNS over HTTPS servers, and a log of all queries.
- **Feeds & enrichment:** Curated feeds catalog, shared feeds, Custom Lists, local `file://` feeds, GeoIP country selection with data from MaxMind, IPinfo, or IP2Location, AS numbers with data from IPinfo or IP2Location, Reputation, Kill States, and Temporary Unlocks.
- **CrowdSec:** Blocks the addresses that a CrowdSec server elsewhere bans, in both directions (Andaru runs no CrowdSec server itself). Its rules stand where the Deny groups' rules stand, so the rule order under **IP › General** places them the same way, and a Permit group wins over a ban for traffic through the firewall. A ban of a single address ends its open connections, a ban of a range does not; an Exempt group or a temporary unlock does not lift it. Its blocks are written to the firewall log only when "Log what CrowdSec blocks" is on (off by default, as in pfBlockerNG); its row under **Firewall › Rules** then has **Logged packets** too.
- **HAProxy:** The HAProxy add-on can ask pfBlockerNG about each client and refuse one that is in a Deny group or that CrowdSec bans (**IP › HAProxy**, then per frontend in the add-on's settings). The answer looks only at the addresses: it is the same for a Deny group that is limited to some ports or to one direction and for an Alias group whose aggregated alias is Deny, and a Permit group does not change it. To let such a client through, add its address to an Exempt group, which takes it out of the Deny groups at the firewall too; that does not help where the address is typed in a Custom List of the Deny group that holds no domain names, or while CrowdSec bans it. A temporary unlock lets the address through HAProxy too while it lasts, except where a continent's list, a Custom List or CrowdSec blocks it. While pfBlockerNG does not answer, HAProxy lets requests pass.
- **Automation:** Scheduled and manual Updates, Starlark list scripts and Update hooks, failure notifications, and live entry/hit counters.
- **Policies:** DNS blocking for each user group, with schedules.
