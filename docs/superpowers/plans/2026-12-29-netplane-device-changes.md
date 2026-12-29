# Changing other vendors' devices from Netplane

**Spec:** [2026-12-29-netplane-device-changes-design.md](../specs/2026-12-29-netplane-device-changes-design.md), a draft.
Nothing below starts before the owner has decided the spec's
[questions](../specs/2026-12-29-netplane-device-changes-design.md#decisions-for-the-owner). An answer that differs from
the recommendation changes the slice named beside it.

**Goal:** an operator changes a Wi-Fi network, PoE, a port or a port's VLANs on a supported device, from Andaru or
standalone Netplane, with review, confirmation and the previous settings back without one.

## Slices

Each row is a pull request with a review round of its own, and leaves both products working.

| PR | Content | Depends on | Owner's questions |
| --- | --- | --- | --- |
| 1 | **Say which devices Netplane can change:** none yet. `change_access` with its reason, the "Read-only" badge, and the four `cap:config_*` capabilities removed | — | 2 |
| 2 | **A Wi-Fi network on or off on OpenWrt, through the API:** `allow_changes`, the account's access, the coordinator, the record, the calls, `fleet.change`, audit and notifications, and the driver | 1 | 1, 3, 4, 5, 6, 8, 9 |
| 3 | **The same in the web interface:** edit, review, the countdown, the history | 2 | — |
| 4 | **PoE and Wi-Fi on UniFi:** the undo by Netplane, on a device that has none | 2 (3 for the review's second sentence) | 11, 12 |
| 5 | **Automatic confirmation,** and the Python client's calls (`netplane-ha`) | 4 | 7 |
| 6 | **Home Assistant switches** for PoE and Wi-Fi (`netplane-ha`) | 5, released | 7, 10 |
| 7 | **Ports and port VLANs on OpenWrt,** with reading the VLANs, and the VLAN editor | 3 | — |
| 8 | **RTLPlayground:** ports, VLANs, and PoE on the board that has it | 7 | 11 |
| 9 | **Port VLANs on UniFi** | 4, 7 | 12 |
| 10 | **SNMP v3:** PoE, ports | 4, and a switch to test with | 11 |
| 11 | **Home Assistant with an Andaru box:** the client's path prefix | 6 | 10 |

PR 1 is the smallest that is useful: it ends the false claim that Andaru devices can be changed, and settles the field
that every client reads. PR 2 is the first that changes a device, and can be used with `curl`. It is the largest; if its
review shows that, the coordinator with its scripted driver goes first, on its own. PRs 4 and 7 do not wait for each
other.

## PR 1: say which devices Netplane can change

- [ ] `model.ChangeAccess`, with named constants for its state and reasons, on `model.Device`. The poller fills it:
  `driver` for a driver that is no `ConfigDriver`, which is all of them.
- [ ] Remove `CapConfigPreview`, `CapConfigApply`, `CapConfigRollbackTimer` and `CapConfigBackup`, and their uses in
  `driver/andaru` and `engine/fleet_local.go`.
- [ ] Both `openapi.json` files, then `schema/` in `netplane-ha`.
- [ ] The badge and its reason on the device page and in the list, in `en.json`. Andaru's own device links to its
  settings instead.
- [ ] Tests: each driver's devices, and a device stored before the update, which has no `change_access`.

## PR 2: Wi-Fi on or off on OpenWrt, through the API

**Access**

- [ ] `TargetConfig.AllowChanges` (`allow_changes`), false by default: `internal/netplane/config`, the engine's
  `fleetTargetRequest`, and the stored target. An update of a target that leaves it out keeps it, as with `secrets`.
  Stored targets and `netplane.yaml` files from before allow nothing.
- [ ] `ConfigDriver` as in the spec. OpenWrt answers `ChangeAccess` from `session.access`, with the calls it lacks. The
  poller adds `not_allowed` and `offline`.
- [ ] The switch in the device's form, with [#738](https://github.com/andaru-project/andaru/issues/738) or after it.

**Coordinator** (`internal/netplane/change`)

- [ ] Migration `0003_device_changes.sql`: target, account, state, old and new values, version, deadline, reason, times.
  An index that allows one open change per target.
- [ ] The states and steps of the spec. The clock and the waits are injected.
- [ ] A way to run a call under the poller's lock for a target (`poller.pollLocks`), used for every driver call. The
  wait for a confirmation does not hold it: polling goes on.
- [ ] The start: take up the open changes, before the poller and the API run.
- [ ] While a change is open: a second one, a diagnostic, and an edit or removal of the target get
  `409 CHANGE_IN_PROGRESS`. New credentials are accepted.
- [ ] Old records are pruned with the samples.

**OpenWrt driver**

- [ ] `Ssid.ID` (the `wifi-iface` section) and `Ssid.Enabled` from `uci`. It decodes named fields only, never `key`.
  Without permission to read `wireless` it keeps today's list, and the access says what is missing.
- [ ] Preview, read, apply, confirm and roll back. The version covers the section's type, device, network, SSID and
  `disabled`, so that a changed order of unnamed sections is noticed.
- [ ] Someone else's open change is `409`. A lost confirmation is settled by reading. An undo without permission for
  `uci.rollback` waits for the device's timer.
- [ ] `packaging/netplane/openwrt/netplane.json`, the access file, and its place in `packaging/netplane/README.md`.

**API and engine**

- [ ] The calls of the spec in `internal/netplane/api`, and both `openapi.json` files. Bodies have a size limit and
  refuse unknown fields. The errors are keyed.
- [ ] A server without a token and without the trusted ingress proxy refuses changes.
- [ ] `fleet.change` in `internal/authz`, in the built-in administrator role, and on the routes in
  `internal/engine/security.go`. The account goes from the engine to the record.
- [ ] Four audit actions: a migration of the `CHECK` in `internal/audit/sqlite.go`, as earlier ones did. Notifications
  for `unreachable` after the deadline and for `failed`.
- [ ] `409 UPDATE_TRIAL`, and an update that does not start while a change awaits its confirmation, once
  [#712](https://github.com/andaru-project/andaru/issues/712) has landed.

**Tests**

- [ ] The contact table row by row, with a scripted driver under `testing/synctest`, and a stop after every write.
- [ ] The driver against an `httptest` server that keeps `uci` files, one timer, and sessions that a login gets back.
- [ ] **First of all tasks, as it may change the design:** the CI job with the official OpenWrt image in QEMU. If the
  simulated radios do not work there, the job covers `uci` and the timer without radios, and the pull request says so.

## PR 3: the web interface

- [ ] Edit and review on `DeviceDetailScreen`, the notice with the countdown in `FleetWorkspace` so that both shells
  have it, and the history.
- [ ] The state comes from `GET /changes?state=open` at the start, then from `change.updated`.
- [ ] Tests for each state, both sentences, a reload during the wait, an account without `fleet.change`, and the
  keyboard. Screenshots of both products in the pull request.
- [ ] `docs/networking-and-firewall.md`: what can be changed, on which devices.

## PR 4: PoE and Wi-Fi on UniFi

- [ ] Reading networks, Wi-Fi settings and `port_overrides`, and the site role. The passphrase is not decoded.
- [ ] PoE: read, compare, then send all overrides back with one port changed and every unknown field as it came. The old
  value may be "no override", which the undo restores by removing the entry it added.
- [ ] Wi-Fi: only `enabled` is sent. The preview names the access points.
- [ ] It counts as applied when the switch reports the new value, not when the controller accepts it.
- [ ] `management_path` from the uplink port and the learnt addresses; `power_loss` from LLDP.
- [ ] An answer without the expected fields turns the target's access to `model` instead of guessing.
- [ ] An API key is tried on a real controller. Until then the documentation asks for a local administrator.
- [ ] The device checklist, and "experimental" until it is done.

## PRs 5 and 6: automatic confirmation and Home Assistant

- [ ] Server: `"confirmation": "automatic"`, refused for VLANs and the two `management_path` risks. The answer to the
  apply can wait for the end (`?wait=true`, at most 60 seconds), so that a switch needs one call.
- [ ] `netplane-ha`: `schema/` first, then the client (`preview_change`, `apply_change`, `get_change`), then the
  `switch` platform. No AGPL code crosses into its Apache-2.0 directories.
- [ ] Tests: a refused and an undone change raise the translated error; a device that turns read-only; unique IDs; a
  server without `change_access`, which gets no switches.

## PR 7: ports and port VLANs on OpenWrt

- [ ] Reading `bridge-vlan` and `device` sections into `PVID` and `TaggedVLANs`. A device with `swconfig`, or a bridge
  without VLAN filtering, gets the reason `model` for that kind. Netplane does not turn filtering on.
- [ ] `port.vlans` states the port's whole membership. The preview refuses a VLAN that the bridge does not have.
- [ ] `port.enabled` through the `enabled` option of the `device` section, added if there is none and removed on undo.
- [ ] The VLAN editor on the port. The CI job cuts the management port's VLAN and expects it back.

## PRs 8 to 11

Each gets its tasks here when the one before it has landed. What is known:

- **RTLPlayground:** one command per request, since a failed command does not stop the next. `vlan` replaces the whole
  membership, so it is built from a fresh read. The confirmation edits the saved text, which must fit. The driver's pace
  of one request at a time stays. The firmware without PoE commands is recognized by `poe_ports`.
- **UniFi VLANs:** names of networks to IDs; "all", "none" and "all but these" for tagged VLANs; ports that follow a
  profile.
- **SNMP:** `SET` through `gosnmp`; the first apply tells whether the switch accepts it. Whether the change survives a
  restart is stated as unknown.
- **Home Assistant with Andaru:** the prefix in the config flow, and a token with `status.read` and `fleet.change`.

## Not in this plan

pfSense and OPNsense, a remote Andaru, one change over several devices, creating networks, and enforcing a wanted state:
see the spec.
