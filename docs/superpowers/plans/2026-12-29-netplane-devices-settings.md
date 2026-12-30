# Netplane devices in the saved configuration: plan

**Spec:** [2026-12-29-netplane-devices-settings-design.md](../specs/2026-12-29-netplane-devices-settings-design.md).

**Goal:** Netplane's devices and their credentials are saved settings with versions, saved whole, moved from the old
files once, and included in exports when chosen.

It is a stack, because one pull request would be too large to review. Each is complete by itself: after the second, a
backup and the settings repository leave the devices out, as they do today, and a restore does not touch them.

| PR | Holds | Base |
| --- | --- | --- |
| 1 | This design and plan | `main` |
| 2 | The collection, the service that follows it, the move, version checks, the web form | PR 1 |
| 3 | The export part in portable backups, and `netplane backup` and `restore` | PR 2 |
| 4 | The export part in the settings repository; closes #747 | PR 3 |

## PR 2: storage and move

1. `internal/config`: the `netplane.devices` collection in the schema, change handling, object versions, secrets, views
   and validation. `realized` leaves it out.
2. `internal/config`: exports leave the section and its secrets out; restores and imports keep the destination's.
3. `internal/engine`: the fleet service reads devices from the configuration store and follows the head. Its handlers
   save through the store and check versions, and `openapi.json` says so.
4. `internal/engine`: the move from `targets` and `fleet-secrets.enc`, with retry.
5. `web`: the form and the removal send versions and show a conflict.
6. `docs/networking-and-firewall.md`.

## PR 3: portable backups and standalone Netplane

1. A small package for the document, used by the engine and `cmd/netplane`.
2. `internal/backup`: the `netplane` scope. An archive without configuration and users is valid only with that scope.
   With every part, an archive has six files, one more than the reader allowed.
3. `internal/config` and `internal/engine`: export and restore of the part, including the restore journal and
   `openapi.json`.
4. `andaru backup` options and the web interface's checkboxes.
5. `netplane backup` and `netplane restore`.
6. `docs/operations.md`, `packaging/netplane/README.md`.

## PR 4: settings repository

1. `internal/config`: `shared/netplane.json`, split, joined and encrypted.
2. `internal/engine`: the switch, following a head, the commit it makes.
3. The settings repository panel.
4. `docs/settings-sync.md`.

## Overlap with other changes

- **#745**, **#746** and **#748** are in `main`, which this stack is based on. PR 2 rewrites the handler that #748 checks
  addresses in, and keeps that check and its tests.
- **#755** moves the connections to devices into a service of their own, and changes the same parts of
  `internal/engine/fleet.go` and `internal/engine/socket_linux.go` as PR 2.
