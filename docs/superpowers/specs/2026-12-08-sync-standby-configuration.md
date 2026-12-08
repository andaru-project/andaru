# A standby runs its standby configuration (#565)

Amends the [settings sync design](2026-12-02-settings-git-sync-design.md), "Explicit takeover" and "Takeover
addressing". Decided with the owner on 2026-12-08, after the two-node lab of #564.

## Problem

A node keeps running the generation it last confirmed. Switching it to standby stops its DDNS updates, ACME orders
and saved-only alias feeds, and refuses applies by accounts and tokens, but changes nothing it runs. A node that was
active, switched to standby after a takeover or to switch back, still holds the takeover addresses and runs the shared
DHCP servers, router advertisements, virtual addresses, uplinks, VPN tunnels and add-ons. Reconnected, the networks get
two of each. Nodes that only sync (an active node and a standby prepared with its management access only) are not
affected.

## Design

### The standby block

`management.standby` is a new, optional, node-local setting (all of `management` is node-local, `splitDeclaration`):

```json
"standby": { "address": "192.168.1.2/24", "gateway": "192.168.1.1" }
```

- `address` is the IPv4 address, with its prefix, the node keeps on the management segment as a standby. It must be one
  of the management segment's static IPv4 addresses, so the active node holds it too and nothing changes for whoever
  reaches the node at it.
- `gateway` is the IPv4 address the standby sends its own traffic through, such as the repository's pushes: the
  address the active node serves clients at. It must be a host address of `address`'s subnet (not its network or
  broadcast address, which a /31 lacks) other than `address`; a /32 `address` leaves no room for one.

The management segment's other addresses are the ones the node takes over with. IPv4 only: the management segment is
static IPv4 (`policy.go`), and its IPv6 is dropped in the standby configuration as in the kept LAN.

### The standby configuration

`config.StandbyDeclaration` derives it from a saved version's declaration, reusing the kept LAN (`managementLAN`,
`boxDefaults`):

- the management segment, its link ancestry, its zone and the allowed sources' aliases, as `managementLAN` takes them;
  the segment's IPv4 addresses are `[standby.address]`, its IPv6 `none`;
- a route `0.0.0.0/0` via `standby.gateway` on the management segment (the segment itself may carry no gateway);
- the box defaults: the default rules from the management zone, automatic outbound NAT, and the DNS resolver, which
  answers for the node itself;
- no DHCP server, no virtual address, no other segment, no VPN, no add-on, no port forward;
- the saved version's certificate for the web interface when it has one, else none (the bootstrap certificate).

Recovery segments are left out: the console is the way in when the standby address fails. `shortcut:` a standby with
its recovery segments would need their addresses split as the management segment's are; add it when a two-node setup
needs one.

### Applying it

- **Switching to standby applies it.** `PUT /api/v1/sync/role {role: "standby"}` (and `andaru ctl sync role standby`)
  needs `configuration.apply` besides `backups.create`, as it activates a generation (root is exempt), and
  `management.standby` in the saved head, else it is refused (403 `api.sync.roleApplyForbidden`; 409
  `api.sync.standbyMissing`). A saved head that cannot be read for it (such as 409 `SETTINGS_UPGRADE_PENDING`) or
  from which no standby configuration derives is answered as `POST /api/v1/applies` answers it. Under the applies lock, it sets the role and activates a generation of the standby
  configuration derived from the saved head, with a fixed confirmation deadline of 120 seconds. The response names the
  apply to confirm. Asked again on a standby, it derives and applies again, such as after `management.standby` changed;
  the web interface offers that as "Apply the standby configuration again".
- **A switch that does not start puts the role back.** The role before the switch is read before it is saved and,
  in the same request, put back when the standby configuration did not start: refused before a generation is stored,
  or a generation that ended failed for any reason (realize failed it, or never started it, its state never written).
  Only an outcome that cannot be read once realize returns keeps the standby role, as the standby configuration may
  run; the rollback rule below repairs it once that generation reads as failed. Accepted risk: an engine stopped between
  saving the role and storing the generation (under a second, and the request has already failed in front of the
  operator) leaves the standby role on the full generation, which shows; switching to standby again, or to active,
  repairs it.
- **Other ports are left out on purpose.** The apply gate's WOULD_UNCONFIGURE and realize's check that connected
  physical ports keep their IPv4 address do not hold a standby configuration to the ports it leaves out, such as a WAN
  or recovery port: the catch-all takes them. networkd removes the static addresses it configured that the new files
  no longer declare (the takeover addresses), so verifying the standby address's presence is enough, as for any apply.
- **The generation is marked.** Its manifest carries `standby: true` beside the saved version it was derived from,
  and `standbyFrom`, the role the switch replaced (`active` or `standby`; a standby generation without it was a
  switch from active).
  Nothing treats it as realizing that saved version: Review and apply shows the saved version as not applied, so a
  takeover applies it as today.
- **A rollback or failure reverts the role.** When the newest generation overall is a standby generation that was
  rolled back (asked for, at its deadline or at boot) or failed, and the generation live afterwards is not a standby
  generation, the role goes back to the one the switch replaced (`standbyFrom`), so a node never runs as a standby on
  its active generation by Andaru's own doing, and a node that was a standby before the switch (on a generation not
  marked standby) stays one rather than turning active beside the real active node. The engine checks at its start, once it follows apply events (so a deadline rollback in between is not missed),
  on each apply event and after a rollback it makes. A standby configuration applied again and rolled back or failed
  leaves the earlier one live, and the node a standby; an older failed attempt never flips a later state.
- **Boot.** A confirmed standby generation is what the node boots into; nothing else changes at boot.
- **Switching to active** changes nothing the node runs: switch, then apply and confirm the saved version. Neither
  switch is made while an apply awaits confirmation (409 `APPLY_IN_PROGRESS`): confirmed afterwards, an active node
  would run a standby configuration, and one rolled back at its deadline would restore the full one under the standby
  role.
- **What reads the live generation.** The applies list marks a standby generation (`standby: true`). Review and apply
  then offers the saved version it was derived from as well as newer ones, so a takeover with an unchanged head is
  one apply away; the traffic simulator evaluates only the saved configuration. The adapter notices and the LAN a
  factory reset keeps read the generation's own LAN closure. `shortcut:` a backup taken while a standby configuration
  derived from the saved head runs still reports the network as applied: saying otherwise needs a new archive format,
  as formats 1 and 2 tie the unapplied areas to the live saved version and format 3 to a newer one; add it with the
  next format change.

### Console

`andaru ctl sync role active|standby` calls the role endpoint as root (no password). A node
brought back cut off from its networks is switched there, its apply confirmed with `andaru ctl applies confirm N`,
then reconnected.

### Web interface

The management settings take the standby address and gateway. Switching the role to standby says it applies the
standby configuration and leads to its confirmation.

## Out of scope

- Recovery segments in the standby configuration (above).
- Announcing taken-over addresses (gratuitous ARP).
- Automatic failover.
