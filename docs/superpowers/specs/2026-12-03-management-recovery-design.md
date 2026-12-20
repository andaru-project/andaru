# Management recovery on trusted LAN segments, and missing adapters

Issues: [#401](https://github.com/andaru-project/andaru/issues/401) (recovery state) and
[#404](https://github.com/andaru-project/andaru/issues/404) (missing or ambiguous adapters). This is the "next slice"
the [setup design](2026-11-18-andaru-setup-design.md) deferred, under the rules of the
[factory reset design](2026-11-15-factory-reset-design.md) ("recovery LAN path").

## Rules it keeps

- Recovery first keeps the previous management configuration: nothing changes while the management path can be
  realized.
- The trusted LAN segments are an explicit, ordered setting. Nothing infers them from names, zones, DHCP or routes.
- WAN (an uplink segment) and unclassified interfaces never listen for recovery.
- Authentication stays as it is: the web interface and SSH ask for the same credentials as always.

## The setting

`management.recoverySegments` is an ordered list of segment IDs, empty by default. A save refuses a segment that does
not exist, appears twice, is the management segment, or is an uplink (a gateway, DHCPv4, DHCPv6, SLAAC or PPPoE).
The management card of the Interfaces page edits it. The installer creates only the management segment, so it has no
segment to offer; an administrator adds LAN segments, then names them here.

## When recovery starts and ends

The management path is lost when every Ethernet card under the management segment's link is missing: its own card,
the parent of its VLAN or PPPoE link, or every member of its bridge or bond. A card that is present but has no carrier
is not missing.

The renderer writes one comment line at the top of the filter script, beside the `# interface` lines that already
follow a renamed card:

```
# recovery {"management":["ens19"],"segments":[{"interface":"ens20","cards":["ens20"],"listen":"192.168.2.1"}]}
```

The filter loader already rewrites each card's name to what the kernel calls it now, and to `gone:N` when no card has
its permanent MAC. After that rewrite it decides: when every management card is gone, it fills the filter's
`recovery` set with the interfaces of the recovery segments that still have a card, in the same transaction as the
filter. The input chain always holds `iifname @recovery tcp dport { 22, 8443 } accept`, before the management rules;
empty, the set matches nothing. The management segment's allowed sources do not apply to it: they name addresses on
the lost management network.

The loader runs at boot and at every apply, rollback and confirm, so recovery starts at boot when the card is gone
and ends with the apply that brings the management path back: the card's permanent MAC rebound to the new adapter, or
another segment elected for management. Like every apply that moves the management path, it is confirmed from the
new path: from the management network after the adapter is rebound, or over SSH from the recovery segment once it is
the management segment. The web interface does not follow a management move until the engine writes its listener
([#409](https://github.com/andaru-project/andaru/issues/409)). An apply whose management card is missing is refused already
(`MANAGEMENT_REQUIRED`), so no apply can enter recovery. A card removed while the box runs is noticed at the next boot
or apply.

## The web listener

`andaru-web` listens on the management segment's static addresses. While recovery is on, the loader writes
`/run/andaru-web/recovery.env`, which `andaru-web.service` reads after the generation's `/run/andaru-web/web.conf`, so
its listener and origin win (`ANDARU_WEB_LISTEN` is the engine's, for the recovery state):

```
ANDARU_WEB_LISTEN=192.168.2.1:8443
ANDARU_WEB_ARGS=--listen 192.168.2.1:8443 --origin https://192.168.2.1:8443
```

The address is the first static address (IPv4 first) of the first recovery segment that still has a card. A client
on any other recovery segment reaches it through the box, since the filter matches the interface the packet arrives
on. With allowed sources set, the filter drops 8443 to that address from any other interface, so no rule opens it ([#492](https://github.com/andaru-project/andaru/issues/492)). When recovery ends the file goes, and the loader restarts `andaru-web` if it runs. Each change is marked pending
(`/run/andaru-web/recovery.env.pending`) until that restart succeeds: a failed restart is made again at the next
filter load. The marker holds the recovery file `andaru-web` was last told. Meanwhile the engine reports no recovery
address, but trusts both origins: the file's, since an `andaru-web` that restarted on its own reads the file too, and
the marker's, where an `andaru-web` not yet restarted still listens, also after recovery ended. A successful `try-restart` says `andaru-web` was told (restarted on the file,
or not running, so it reads the file when it starts), not that it bound the address: a unit that then fails is
systemd's `Restart=` to recover, as outside recovery ([#494](https://github.com/andaru-project/andaru/issues/494)). A recovery segment without a
static address still gets SSH: the file names the recovery segments' interfaces (`# recovery-interfaces`), and sshd listens on each address they hold. Without `/run/andaru-web/web.conf` (a management segment with no static address) the web service is not set up and only SSH answers.
Port 8443 on a recovery segment's static addresses is reserved for the web interface, as it is on the management
segment's, so no add-on takes it. The management closure kept for a factory reset holds the management segment only,
so it drops the recovery segments.

## What the administrator sees

- The engine reads `/run/andaru-web/recovery.env`: `GET /api/v1/system` reports `recovery.active` and its address (once
  `andaru-web` was restarted for it), the
  shell shows a banner on every page, and a critical notification is raised until the file goes.
- Each minute, and after each save, the engine matches the live generation's links against the host's adapters with
  the renderer's own binding rules (`render.BindingFindings`). Each missing or ambiguous adapter is a line of one
  warning notification that links to Interfaces, where the rows already show them as missing. It clears once the
  adapter is back or the running configuration no longer names it.

## Not in this slice

- Noticing a card removed while the box runs, before the next boot or apply.
- `andaru ctl` re-election of the management segment from the console; an apply from the trusted LAN does the same.
