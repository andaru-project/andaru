# Changing other vendors' devices from Netplane

Status: a draft for the owner, 2026-12-29. Not implemented.
Issue: [#739](https://github.com/andaru-project/andaru/issues/739).
Plan: [2026-12-29-netplane-device-changes.md](../plans/2026-12-29-netplane-device-changes.md).

Owner direction, from the issue: Andaru manages the whole network, not only its own box. An operator changes a supported
device from Andaru, or from standalone Netplane, with the guarantees of a change to Andaru itself: review, apply,
confirm, and the previous settings back if no confirmation arrives. Everything else here is the author's proposal. The
calls that need the owner are marked **[Owner n]** and listed at the [end](#decisions-for-the-owner).

## Decision

1. **Four changes come first:** a Wi-Fi network on or off, PoE of a port on or off, a port on or off, and a port's
   VLANs.
2. **OpenWrt is the first driver.** It is the only one here whose device takes a change back by itself when nobody
   confirms it. UniFi follows, then RTLPlayground, then SNMP. pfSense, OPNsense and Andaru stay read-only in Netplane.
3. **One component runs every change,** the same for all drivers. It writes down the old and the new values before it
   touches the device, and it puts the old ones back.
4. **On a device without a rollback of its own, Netplane is the timer.** If Netplane then loses contact, the change
   stays until contact returns. The review says so before the operator applies, and a change that would cut Netplane's
   own way to such a device is refused.
5. **Every target is read-only until the operator allows changes on it.**

## The starting point

- `ConfigDriver` (`internal/netplane/driver/driver.go:302`) and `ChangeRequest`, `ChangePreview` and `ApplySession`
  (`internal/netplane/model/config.go`) exist. No driver implements them and no API uses them, so they can change
  freely.
- The Andaru driver and the built-in local device claim `cap:config_preview`, `cap:config_apply`,
  `cap:config_rollback_timer` and `cap:config_backup` (`driver/andaru/andaru.go:94`, `engine/fleet_local.go:117`).
  Netplane can do none of these today.
- Drivers do not read all that a change needs. OpenWrt reads no VLAN membership, and takes an SSID as enabled when its
  radio is up. SNMP reads no VLAN membership either. UniFi reads the port table, but no networks and no Wi-Fi settings.
- The poller runs one poll per target at a time, and the drivers' sessions rely on that instead of on locks.

## What the devices can do

Checked on 2026-12-29 against the sources linked, not against hardware.

| Device | How it is changed | Takes a change back by itself? | Tells what the account may do? |
| --- | --- | --- | --- |
| OpenWrt | `uci` over ubus, documented by its source | **Yes.** `uci.apply` with `rollback` and `timeout`, then `uci.confirm` | Yes, `session.access` |
| UniFi | Controller API. The official one can only power-cycle a port; the rest is the undocumented API | No | The site role |
| RTLPlayground | Text commands to `POST /cmd`, which change the running settings only | No, but a restart returns to the saved settings | No: the password allows everything |
| SNMP switch | Standard MIB objects | No | No |
| OPNsense | Core API | Firewall rules only, and only up to 26.1 | No |
| pfSense | REST API package, with `dry_run` | No | No |
| Andaru | Its own API | Yes | Yes |

**OpenWrt.** [rpcd](https://github.com/openwrt/rpcd/blob/master/uci.c) copies the configuration files, commits the
change, and restores the copies when `uci.confirm` does not arrive in time. Three limits follow from its source:

- The copies are in `/var/run` and the timer is in memory. If the device **restarts** within the time, or rpcd does, the
  change stays: it is already in `/etc/config`.
- There is one timer for the device. While someone else's change waits for its confirmation, as in LuCI, ours is
  refused, and the other way round.
- Only the session that applied can confirm, but a new login **with the same user name gets that session back**
  ([session.c](https://github.com/openwrt/rpcd/blob/master/session.c)). So Netplane can go on after a restart. It also
  means that anyone who signs in as that user meanwhile shares the session, and that ending it makes the confirmation
  impossible. Netplane therefore wants a user of its own, and runs no diagnostics on the device while a change is open,
  since those end their session.
- LuCI's own access groups grant `apply` and `confirm`, but not `rollback`
  ([luci-base](https://github.com/openwrt/luci/blob/master/modules/luci-base/root/usr/share/rpcd/acl.d/luci-base.json)).

**UniFi.** The [official API](https://developer.ui.com/network/v11.1.61/getnetworksoverviewpage) (11.1.61, from its
OpenAPI document) has one port action, `POWER_CYCLE`, and `PUT` for a whole Wi-Fi network. It cannot turn PoE off or set
a port's VLANs. The undocumented API that our driver reads can: `PUT rest/device/<id>` with `port_overrides`, and
`PUT rest/wlanconf/<id>` with `enabled`. Home Assistant's UniFi integration depends on both, through
[aiounifi](https://github.com/Kane610/aiounifi/blob/master/aiounifi/models/device.py). `port_overrides` is one list for
the whole switch: a client sends all of it back, with the overrides of every port. There is no plain "port off":
aiounifi gets one by turning on MAC filtering with an empty list, and has to repair VLAN settings afterwards.

**RTLPlayground.** `/cmd` takes the commands of the serial console: `poe port <n> on|off`, `port <n> on|off`,
`vlan <id> <ports>`, `pvid <port> <id>`. The switch reads the whole request before it runs any of it, so a lost
connection never leaves half a request. A command that fails does not stop the ones after it. Settings are kept only
when the whole configuration text is written with `POST /config`. PoE commands are in the `andrebrait` fork, for one
board with four PoE ports, and SFP ports cannot be turned off. There is no TLS. The configuration text can hold the
password and SNMP communities.

**SNMP.** `ifAdminStatus` ([RFC 2863](https://www.rfc-editor.org/rfc/rfc2863)), `pethPsePortAdminEnable`
([RFC 3621](https://www.rfc-editor.org/rfc/rfc3621)), `dot1qPvid` and `dot1qVlanStaticEgressPorts`
([RFC 4363](https://www.rfc-editor.org/rfc/rfc4363)) may be written. Whether a switch implements the write is up to its
vendor. RFC 4363 requires a changed PVID to survive a restart; RFC 3621 says nothing about it, and there is no standard
object that saves the configuration.

**OPNsense.** Its `savepoint` and `cancelRollback` calls covered firewall rules. They are in the
[25.1, 25.7 and 26.1](https://github.com/opnsense/core/blob/26.1/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/FilterBaseController.php)
sources and gone in
[26.7](https://github.com/opnsense/core/blob/26.7/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/FilterBaseController.php).
Interfaces and VLANs never had them.

**pfSense.** The [REST API package](https://github.com/pfrest/pfSense-pkg-RESTAPI) changes interfaces and VLANs, and
checks a request without applying it (`dry_run`). It lists and deletes old configurations, but cannot restore one.

## Which changes, and in which order

**[Owner 1]** Recommended, by how often an operator needs a change, and by how well it can be undone:

| Change | OpenWrt | UniFi | RTLPlayground | SNMP |
| --- | --- | --- | --- | --- |
| Wi-Fi network on/off | **1st** | **2nd** | n/a | n/a |
| PoE on/off | later: the way to set it differs by release and board | **2nd** | **4th**, the one board | **6th** |
| Port VLANs (untagged VLAN, tagged VLANs) | **3rd**, DSA bridges with VLAN filtering | **5th** | **4th** | no |
| Port on/off | **3rd** | no: only through MAC filtering | **4th**, copper ports | **6th** |

- **The Wi-Fi switch is first** because it is small and it proves the whole path on the device that gives the real
  guarantee: turning off the Wi-Fi one is connected through is the classic way to lock oneself out.
- **PoE is second** because it is the most useful single switch: it restarts a camera or an access point. UniFi is where
  most PoE ports are.
- **VLANs come where the device can undo them first.** They are the change most likely to cut the way to the device.
- **SNMP is last and small.** VLAN membership is written as a map of all ports, and switches differ in how they take it.
  It waits for a switch to test with.

Not planned:

- **pfSense and OPNsense.** Neither has switch ports or a timer that covers interfaces, and both are often the router
  between Netplane and the rest. Their own interfaces serve better. **[Owner 2]**
- **A remote Andaru.** It has its own review, apply and rollback for its whole configuration. Netplane links to its web
  interface rather than showing a second, smaller way to change it. The false capabilities go.
- **One change over several devices,** such as a VLAN on all trunks between two rooms. No two devices can be confirmed
  in one step, so this needs a design of its own. Until then a change is for one target. **[Owner 3]**
- **Creating** networks and VLANs, passphrases, channels, link aggregation, firmware.

## Netplane keeps no wanted state

Andaru saves a configuration and then applies it. For other devices, the device itself holds the settings, and people go
on changing them in its own interface. A second copy in Netplane would drift, and applying it would undo their work. So
nothing is saved first: the operator edits what the device has now, reviews and applies. Netplane keeps the record of
each change, never a configuration to enforce. **[Owner 4]**

## How a change runs

### The contract

```go
type ConfigDriver interface {
	// ChangeAccess says what the target allows, and why not.
	ChangeAccess(ctx context.Context, cfg TargetConfig) (model.ChangeAccess, error)
	// PreviewChange reads the present values and checks the change. It never writes.
	PreviewChange(ctx context.Context, cfg TargetConfig, change model.ChangeRequest) (*model.ChangePreview, error)
	// ReadChange reads the values that the preview names, over a new connection.
	ReadChange(ctx context.Context, cfg TargetConfig, p *model.ChangePreview) (model.ChangeValues, error)
	ApplyChange(ctx context.Context, cfg TargetConfig, p *model.ChangePreview, timeout time.Duration) error
	ConfirmApply(ctx context.Context, cfg TargetConfig, p *model.ChangePreview) error
	RollbackApply(ctx context.Context, cfg TargetConfig, p *model.ChangePreview) error
}
```

The names stay; sessions leave the drivers. A **coordinator** in `internal/netplane/change` owns the identifiers, times,
states and the record, once for all drivers. A driver only talks to its device. `Patch map[string]any` becomes a list of
typed operations: a kind (`port.enabled`, `port.poe`, `port.vlans`, `ssid.enabled`), what it is about, and the value.

Each call holds the target's poll lock, so a change and a poll never share a driver's session at the same time.

### The steps

1. **Preview.** The driver reads the device now, not the last poll, and answers with the old and new value of each
   setting, the risks, who undoes the change, and a **version**: a hash of what it read around the change, such as the
   whole VLAN table of the bridge.
2. **Apply** names that version. The coordinator reads again. If the version differs, it answers
   `412 PRECONDITION_FAILED` and the operator reviews anew. UniFi and RTLPlayground cannot check and write in one step,
   so someone who changes the same device within that moment can still be overwritten; the read right before the write
   keeps it to about a second.
3. **Record.** The old and new values go into the database before anything is sent.
4. **Send, and check.** The coordinator reads the values back over a new connection. If they are not the new ones, it
   rolls back at once.
5. **Wait for the confirmation,** 120 seconds by default and 30 to 600 on request, as Andaru's own applies do.
6. **Confirm,** which is refused after the deadline and while the device cannot be read. Or **roll back**, at the
   deadline or on request.

One change per target is open at a time. A second gets `409 CHANGE_IN_PROGRESS`, and so does an edit or removal of the
target, except of its credentials: a changed password may be why the device is `unreachable`. For anything else the
operator abandons the change first. An undo that is due runs even if changes on the target are no longer allowed. A
target that has gone from `netplane.yaml` at a start ends its open change as `failed`, with a notice.

| State | Meaning |
| --- | --- |
| `applying` | Recorded; perhaps sent |
| `awaiting_confirmation` | On the device and read back |
| `confirming` | Being made permanent |
| `rolling_back` | Being undone |
| `unreachable` | The result is not known, or the undo is due, and the device does not answer |
| `confirmed`, `rolled_back` | Done; the values were read back |
| `failed` | Needs a person: the values are neither the old nor the new ones, or the device refuses the undo. It counts as open until the operator abandons it |

### Who undoes it

| Driver | Apply | Confirm | Undo | If nobody can reach the device |
| --- | --- | --- | --- | --- |
| OpenWrt | `uci.set` in a session of its own, then `uci.apply` with the device's timer | `uci.confirm` | `uci.rollback`, or the device's timer | **The device undoes it** |
| UniFi | `PUT` of the changed setting | nothing to send | `PUT` of the old value | The change stays until contact returns |
| RTLPlayground | `POST /cmd` | `POST /config` with the changed lines | `POST /cmd` with the old values | The change stays; **restarting the switch undoes it** |
| SNMP | `SET` | nothing to send | `SET` of the old values | The change stays until contact returns |

- **OpenWrt's timer is 30 seconds longer than ours,** so that it never fires during a confirmation. It is the backstop,
  as systemd's timer is for Andaru's own applies. The login asks for a session that outlives both. The session's
  identifier stays in memory only; after a restart, a new login gets the session back.
- **OpenWrt's timer may be someone else's.** Netplane confirms or undoes only while its own record has an open change
  and the device holds that change's values.
- **RTLPlayground is saved only on confirmation.** The coordinator fetches the configuration text, changes the lines of
  the setting, writes it, and reads it back. The text holds secrets, so it is never recorded or logged. If it would pass
  the switch's size limit, the preview refuses.
- **UniFi and SNMP keep a change at once.** Nothing undoes it but Netplane.

### When contact is lost

The rule for every case: **read the device, compare with the record, then act.** The old values are written only where
the new ones are found. Values that are neither belong to someone else, are left alone, and end in `failed`.

| What happens | What Netplane does |
| --- | --- |
| The answer to the apply is lost | `unreachable`. It keeps reading: new values found before the deadline continue as `awaiting_confirmation`, old ones end as `rolled_back` |
| Contact is lost while waiting | It keeps reading. Back before the deadline: the operator can still confirm |
| The deadline passes without contact, OpenWrt | The device has undone it. Netplane says "expected to be undone" until it has read the old values |
| The same, other drivers | `unreachable`, with a notification that the change is **still active**. It undoes the change when the device answers |
| OpenWrt restarted within the time | The timer is gone and the change stayed. Netplane finds the new values after the deadline and writes the old ones |
| The answer to a confirmation is lost | It confirms again if there is still time, and reads. New values with no timer left on OpenWrt, or new lines in RTLPlayground's saved text, mean `confirmed`. Otherwise it is undone |
| Netplane restarts | It takes the open changes from its record, and the wait goes on to the same deadline |
| Netplane never returns | OpenWrt: undone. RTLPlayground: until the switch restarts. UniFi and SNMP: the change stays |

It tries again after 5 seconds, then less often, up to every 5 minutes, without an end. The operator may **abandon** the
change: Netplane stops, and says which values it last saw. **[Owner 5]**

### Not cutting one's own way

The preview names what a change may break:

- `management_path`: the change is on the port through which Netplane reaches the device. That is the port where the
  switch has learnt the address of Netplane, of the router before it or, for UniFi, of the controller. UniFi also names
  a device's uplink port. For a Wi-Fi network: Netplane, or an access point that has its uplink through it, is one of
  its clients.
- `management_path_unknown`: Netplane cannot tell.
- `power_loss`: turning PoE off for a port behind which LLDP shows another managed device, which it names.
- `clients_disconnected`: how many clients are on the Wi-Fi network or port now.

| | The device undoes it | Netplane undoes it |
| --- | --- | --- |
| On the management path | Allowed, with a warning | **Refused** |
| Not known | A warning | Allowed when the operator confirms that point (`acknowledged` in the request) |

There is no override for the refusal: the operator makes that change on the device. **[Owner 6]**

### Confirming without a person

A Home Assistant automation that restarts a camera cannot wait for someone to confirm. So an apply may ask for
`"confirmation": "automatic"`: once the coordinator has read the new values over a new connection, it confirms by
itself. If it cannot, it rolls back as always.

It is accepted for PoE, a port and a Wi-Fi network, and refused for VLANs and for any change with `management_path` or
`management_path_unknown`. The web interface never asks for it. **[Owner 7]**

This proves less than a person does: that the device answers Netplane, not that the network does what one wanted.

## Accounts, and read-only devices

**Off until allowed.** A target gets `allow_changes`, false by default: in `netplane.yaml`, and in the device's form in
Andaru ([#738](https://github.com/andaru-project/andaru/issues/738)). Many accounts that only read today could already
write, such as OpenWrt's `root`, any UniFi administrator and the RTLPlayground password. An update must not turn them
into accounts that change the network. **[Owner 8]**

| Driver | What the account needs beyond today's |
| --- | --- |
| OpenWrt | An access file that we ship and document, `netplane.json`: `uci` `get`, `set`, `delete`, `apply`, `confirm`, `rollback`, `revert`, and writing `wireless` and `network`. LuCI's groups also work, but allow more and lack `rollback`: an early undo then waits for the device's timer |
| UniFi | A local administrator of the site rather than a read-only one. An API key has to be tried on a real controller first |
| RTLPlayground | Nothing: the password it has. It crosses the network in clear text, as `allow_insecure_http` already says |
| SNMP | v3 with authentication and encryption, and write access to the four objects. Never v2c: its community is sent in clear text |

Netplane learns the access when it polls, never by a trial write, and puts it in the device as `change_access`:

```json
{"state": "read_only", "reason": "missing_permission", "missing": ["uci.apply"], "kinds": [], "undone_by": "device"}
```

| `reason` | What the interface says |
| --- | --- |
| `driver` | Netplane can only read this kind of device |
| `not_allowed` | Changes are not allowed for this device, with a link to its settings |
| `missing_permission` | The account may not change it, with what is missing |
| `insecure_transport` | SNMP v2c, or v3 without encryption |
| `model` | This model or firmware has no such setting |
| `offline` | The device does not answer |

`state` can also be `unknown`, for SNMP: only the first apply shows whether the switch accepts it, and the interface
says that. A refused write changes nothing and ends as `rolled_back`, with the reason.

`change_access` replaces the four `cap:config_*` capabilities. They are removed: the only devices that claim them cannot
be changed by Netplane, and one flag cannot carry a reason.

**Who may ask Andaru.** One new capability, `fleet.change`, covers preview, apply, confirmation, rollback and abandon;
`configuration.read` covers the list. With `configuration.apply` instead, a token for Home Assistant's PoE switches
could also apply the firewall's settings. Administrators get `fleet.change`; existing custom roles do not. **[Owner 9]**

Standalone Netplane has one token, and it allows changes on the targets that allow them. A server started with
`--allow-unauthenticated`, or on loopback without a token, refuses all changes. In the Home Assistant add-on, whoever
may open its panel may make them.

**The record.** Andaru writes an audit event for an apply, a confirmation, a rollback and an abandon, with the account,
the device and the settings, and raises a notification for `unreachable` after the deadline and for `failed`. Both
products keep the changes of the last 90 days in `netplane.db`. None of the four changes carries a secret. Drivers
decode only the fields they need: OpenWrt's `wireless` and UniFi's Wi-Fi settings hold passphrases, which are never
recorded.

**During an update's trial** ([design](2026-12-29-update-rollback-design.md)) Andaru refuses device changes, as it
refuses its own: going back would also bring back an older `netplane.db`, without the record of a change made since. An
update does not start while a change awaits its confirmation. An `unreachable` or `failed` one, which could last for
weeks, does not hold it up: that record is in the snapshot, and an undo that ran twice finds the old values and does
nothing.

## API

The same in both products, under `/api/v1/fleet` in Andaru and `/api/v1` in standalone Netplane:

| Call | Does |
| --- | --- |
| `POST /targets/{id}/changes/preview` | Reads and checks; writes nothing |
| `POST /targets/{id}/changes` | Applies. `202` with the change |
| `GET /changes`, `GET /changes/{id}` | Open and past changes, by `target_id` and `state` |
| `POST /changes/{id}/confirmation` | Confirms |
| `POST /changes/{id}/rollback` | Undoes now |
| `POST /changes/{id}/abandon` | Stops trying, for `unreachable` and `failed` only |

```json
{
  "operations": [{"kind": "port.poe", "device_id": "unifi:02:00:5e:00:53:01", "link": "port7", "enabled": false}],
  "expected_version": "sha256:…", "confirm_timeout_seconds": 120, "confirmation": "operator", "acknowledged": []
}
```

- **A change belongs to a target, not to a device:** a UniFi Wi-Fi network is on every access point of the site, and the
  preview lists them.
- `Ssid` gets an `id` for the operation to name, and `enabled` comes to mean what is set, not whether the radio is up.
  `Link` gets its VLANs where a driver did not read them.
- An event `change.updated` on the event stream carries the new state. After a change the target is polled at once.
- Errors are keyed messages, as everywhere. `openapi.json` of both products gets the calls first, and the schema in
  `andaru-project/netplane-ha` follows it.
- **No CLI in the first slices.** `andaru ctl` has no fleet commands today.

## Web interface

It is one set of screens for both products, inside `FleetWorkspace`.

- **Device page.** Each port and Wi-Fi network that can be changed has **Edit**. A read-only device has a "Read-only"
  badge with the reason and the way to change it, once at the top and not on each port.
- **Review.** Old and new values, what may break, and one sentence that is always there. Either: "If you do not confirm
  within 2 minutes, the device goes back by itself, even if Netplane cannot reach it." Or: "If you do not confirm within
  2 minutes, Netplane puts the old settings back. If it cannot reach the device then, the change stays until it can."
- **While it waits,** a notice above every page counts down, with **Keep** and **Undo now**, in the manner of the
  shell's notice for Andaru's own applies, which stays separate. It survives a reload. In `unreachable` it says what is
  active on the device as far as is known, and offers **Stop trying**.
- **History** on the device page: when, who, what, and how it ended.
- Everything is translatable, works by keyboard and below 900 px.

## Home Assistant

In `andaru-project/netplane-ha`: the schema, then the Python client, then the integration.

- **A switch for each PoE port and each Wi-Fi network** whose `change_access` allows it. A port on/off switch exists
  too, but disabled until someone enables the entity. VLANs get none: they are not something to automate from a
  dashboard.
- **Turning a switch** applies with automatic confirmation and waits for the end. If the change is refused or undone,
  the call fails with the translated reason, and the switch shows what the device has.
- **A device that turns read-only** makes its switches unavailable.
- Unique IDs follow the present ones: `<entry>_<device>_<port>_poe` and `<entry>_<target>_<ssid id>_wifi`.
- **Only standalone Netplane, at first.** The client asks for `/api/v1/state`; Andaru serves the fleet under
  `/api/v1/fleet`. Letting the integration use an Andaru box takes a prefix in the client and a token with `status.read`
  and `fleet.change`. It is a slice of its own. **[Owner 10]**

## Tests without the hardware

| Level | What it proves |
| --- | --- |
| Coordinator, with a scripted driver and fake time (`testing/synctest`) | Every row of the contact table; a stop of Netplane after each step, then a start on the same database; the three-way comparison; that nothing is sent before the record is written |
| Each driver, against a fake server in the test | The exact requests, against answers in the format of the sources above; that other ports' and other people's settings are sent back unchanged; a refused permission; that no secret reaches the record or a log |
| OpenWrt, against the real rpcd | The [official x86-64 image](https://downloads.openwrt.org) in QEMU, with simulated radios (`mac80211_hwsim`): apply, confirm, early undo, **the network cut during the wait**, and a restart during the wait. A CI job of its own, run when the driver or the coordinator changes and before a release |
| Web | Each reason, both sentences, the countdown, a reload during the wait |
| Home Assistant | Its test harness and a fake server |

That OpenWrt job still has to be shown to work: the simulated radios are the uncertain part. Its port and VLAN tests
need only virtual network cards.

UniFi, RTLPlayground and SNMP have no such substitute. The fakes prove that we send what the sources say, not that the
device does what we expect. So each of them has a **checklist for a real device**, kept with the driver: every change
once, confirmed and undone, and the network pulled during the wait. Until someone has gone through it, the driver's
changes are marked experimental in the documentation and in the review dialog. **[Owner 11]**

## Decisions for the owner

| # | Question | Recommended |
| --- | --- | --- |
| 1 | Which changes first? | Wi-Fi on OpenWrt, then PoE and Wi-Fi on UniFi, then VLANs and ports on OpenWrt, then RTLPlayground |
| 2 | Leave pfSense and OPNsense read-only? | Yes, for now |
| 3 | One device at a time; a VLAN across devices later, by its own design? | Yes |
| 4 | Keep no wanted state for other devices? | Yes. The other way is to enforce one, and undo what people change elsewhere |
| 5 | Try to undo without an end, until the operator stops it? | Yes. It writes only where it finds its own values |
| 6 | Refuse a change on the management path when only Netplane could undo it, without an override? | Yes |
| 7 | Allow automatic confirmation, for Home Assistant? | Yes, for PoE, ports and Wi-Fi off the management path |
| 8 | Changes off for each target until allowed? | Yes |
| 9 | A capability of its own, `fleet.change`, that existing custom roles do not get? | Yes |
| 10 | Home Assistant with standalone Netplane first, with an Andaru box in a later slice? | Yes |
| 11 | Release drivers that nobody has tried on hardware, marked experimental? Which devices can the owner test? | Yes, marked |
| 12 | Use UniFi's undocumented API? | Yes. The official one cannot turn PoE off. An update of the controller can break it: a changed answer makes the device read-only |

## Calls made (author's, not the owner's)

- **Sessions move out of the drivers** into one coordinator; the four method names stay, their arguments change.
- **The device timer is 30 seconds longer** than the operator's time.
- **No writes over SNMP v2c.**
- **The record is kept for 90 days.**
- **No "power-cycle" button:** two changes do it, and UniFi's official action can be added when someone asks.
