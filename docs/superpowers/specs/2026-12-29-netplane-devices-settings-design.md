# Netplane devices in the saved configuration

Issue: [#747](https://github.com/andaru-project/andaru/issues/747).
Status: proposed.
Parent specs: [2026-11-27-netplane-standalone-design.md](2026-11-27-netplane-standalone-design.md) for Netplane, and
[2026-12-02-settings-git-sync-design.md](2026-12-02-settings-git-sync-design.md) for the settings repository.

## Objective

The devices Netplane polls, and the credentials it signs in to them with, are saved settings like any other. They have
versions, a restore brings them back, and a save either stores a device whole or not at all.

Before this change the list is in `netplane.db` and the credentials are in `fleet-secrets.enc`, encrypted with the key
beside it. No backup and no settings repository holds either, and one save writes both files, so it can fail halfway.

### Decided by the owner

- Device credentials are in the secrets store with every other secret, and are exported with the same post-quantum
  encryption.
- The device list is part of the saved configuration.
- A device takes effect when it is saved, like single sign-on and dynamic DNS: it has versions and is exported, but
  has no apply and no confirmation timer.
- In an export, the devices are an optional part, chosen the way secrets are, and always come with their credentials.
- That part is the same as standalone Netplane's own backup. One file format serves both products, so devices and
  their credentials move between them in either direction (section 5).
- Standalone Netplane keeps taking credentials from environment variables.
- A saved credential follows a device to a new address (#743). This change does not alter that.

### Out of scope

Observed state (topology, history, link samples) in any export: polling collects it again. Editing devices in
standalone Netplane, whose list stays a file its operator writes.

## Summary of the design

| Question | Answer |
| --- | --- |
| Where the list is | `netplane.devices` in the saved configuration, a collection with a version per device |
| Where credentials are | The secrets store, `core` scope, kind `netplane`; the device holds references |
| When a change takes effect | When saved. The polling service follows the saved configuration |
| Who writes it | `/api/v1/fleet/targets`, as before, which now makes one atomic save |
| Two people editing | A save or removal names the version it changes, and is refused when that is no longer the current one |
| Active and standby | The same devices on both. Each polls them, as always only while someone reads them there |
| Exports | One document, `netplane.json`, chosen separately, never without credentials |
| Existing installations | Moved once at start; the old files go only when everything in them was moved |

## 1. Settings and secrets

```json
"netplane": {
  "devices": [
    {
      "id": "dev-1f0c2b7a9d3e4c55",
      "name": "Core switch",
      "driver": "snmp",
      "endpoint": "192.0.2.20",
      "enabled": true,
      "pollInterval": 30,
      "settings": { "version": "2c" },
      "secrets": { "community": { "secret": "netplane_6c1e…" } }
    }
  ]
}
```

The section is absent until there is a device. At most 256 devices. `pollInterval` is in whole seconds.

- **IDs** are the caller's, as they are today, because polled state, history and Home Assistant refer to them. The rule
  stays: 1 to 64 letters, digits, `.`, `_` and `-`, and not `.`, `..` or `local`. A removed device's ID can be used
  again.
- **Secret names** are made by the engine: `netplane_` and 32 random hexadecimal digits. No one types them. A device's
  credentials are dropped from the head when the device is removed, or when a save replaces them with others.
- **Validation.** The rules every saved device must meet are checked with the configuration, so they also hold for a
  device that arrives by a restore or an import: the ID, a name of at most 128 characters, an interval of 5 seconds to
  10 minutes, no user name or password in the address, and no `unix://` or `local://` address, which would reach the
  engine's own sockets. What a driver asks of its settings and credentials is checked by the driver on a save through
  the API, and by every poll. The configuration does not depend on the drivers.
- **Where an address leads** (#743) is checked on a save through the API that sets or changes it, and again at every
  connection. So a device that arrives in another way with an address on the internet is listed, with the reason, and
  never contacted.
- **Schema version.** It stays 4. The compatibility rules begin with the first release, and `oidc`, `logs`, `ddns` and
  `pfblockerng` were added the same way.

The section joins those that `realized` leaves out of the comparison between versions, so saving a device never asks
for an apply, and no generation holds a device's credentials.

## 2. The polling service

The service follows the saved head. After its own saves, and whenever another save (a restore, a rollback, an accepted
import) changes the head, it reads the devices and compares each with the one it is polling, credentials included. A
device that is new, changed or removed is replaced in the poller, and results of polls still running then are dropped,
as they are today. What was observed through a device that was removed or turned off is deleted, whichever save did it,
so its last state is not shown as current. One that did not change keeps its state.

Following the saved head polls nothing: as before, a device is polled when someone reads the devices and its next poll
is due, which a new or changed one's is. A save that changes a device ends the polls that run, and the next read starts
them again. Other saves leave them alone.

What was observed is kept in memory ([#790](https://github.com/andaru-project/andaru/issues/790)). No
reading is written to `netplane.db` any more. Only the move (section 3), and removing an old device that it could not
move, read and change its `targets` table.

If the devices cannot be read, the service keeps polling those it has, logs the reason, and reads them again 15 seconds
later.

## 3. Moving existing devices

At start, after the engine has finished an interrupted restore and before any device can be polled:

1. Read the rows of `targets` except the built-in `local`, and decrypt `fleet-secrets.enc`.
2. Leave out devices whose ID the saved configuration has, or had since the engine started: a move that was interrupted
   after its save. What is saved wins, a removal included. Only their old rows are left to delete.
3. Save the rest, with their credentials, as one change made by the system. When it is refused, each device is
   saved by itself. An interval outside 5 seconds to 10 minutes, or with a fraction of a second, which old
   versions accepted, becomes the nearest one allowed.
4. Delete the moved rows. When none is left, delete `netplane.db`, with all that was observed of the devices, then
   `fleet-secrets.enc`, then `fleet.key`.

Every step can be repeated, so an interruption at any point is finished by the next attempt. If any step fails, the
engine starts all the same, polls what is saved, logs the failure without any credential, and tries again after the
next save and at the next start. Only a save that the storage fails halfway stops the engine, as every such save does,
and systemd starts it again. Old files are deleted only after the save that holds their contents.

Some things cannot be moved, and are never thrown away silently:

- **A device the configuration refuses**, also for being more than the 256 it holds. The others are moved. The refused
  one stays in the old place, and so does the whole file of credentials, and the log names the device and the reason. A
  `DELETE` of its ID settles it, which needs no version because nothing saved has that ID, and so does saving a device
  with the same ID. The web form gives a new device a new ID, so the log names the `DELETE`.
- **An encrypted file that cannot be read.** Nothing is moved, since a device without its credentials would look moved
  and not work. The files stay, and the log says so. Once each old device was saved again or removed, nothing needs the
  file and it goes.

No export and no downgrade path reads the old files again.

## 4. API and web interface

`GET` and `POST /api/v1/fleet/targets` and `DELETE /api/v1/fleet/targets/<id>` keep their paths, permissions and shapes.
The changes:

- Each saved device in the list has a `version`. The built-in `local` has none.
- `POST` takes `expected_version`: the version that was read, or `"0"` for a new device. `DELETE` takes it in the
  `If-Match` header, as the configuration API does. Without it the answer is 428 `PRECONDITION_REQUIRED`. When it is no
  longer the current one the answer is 412 `PRECONDITION_FAILED`, and nothing changes.
- A save is one transaction of the configuration store, which writes the secrets document and the version that refers
  to it. A credential that cannot be written fails the whole save, and a removal takes the credentials with it.
- `POST` without `secrets` still keeps the saved credentials.

The web form sends the version it was opened with. On a conflict it says that the device was changed or removed
meanwhile and keeps what was typed; closing and reopening the form shows the current device. The list is read again
after every attempt, as it is now.

The devices are also in `GET /api/v1/config`, with each credential shown as set or not, never its value. The generic
change endpoint does not take them, so that a device cannot be saved without its driver's checks.

## 5. The export part

### Format

```json
{
  "schemaVersion": 1,
  "devices": [
    {
      "id": "dev-1f0c2b7a9d3e4c55",
      "name": "Core switch",
      "driver": "snmp",
      "endpoint": "192.0.2.20",
      "enabled": true,
      "pollInterval": 30,
      "settings": { "version": "2c" },
      "secrets": { "community": "the value" }
    }
  ]
}
```

This is `netplane.json`. Credentials are in the device itself, because the names under which a store keeps them mean
nothing to another one.

The devices are **only** ever in this document. The configuration document of an export leaves out the `netplane`
section, and its secrets document leaves out the credentials, whether or not the part was chosen. So a choice of the
other parts can never carry half of a device, and:

- a restore **without** the part keeps the devices and credentials the appliance has;
- a restore **with** the part replaces them with the exported ones, and can be made from the part alone. It checks what
  every saved device must meet (section 1), not what each driver asks: a device whose credentials its driver refuses is
  restored, and its last poll says why it is not read. One such device does not hold back a whole restore.

### Portable backup

The part is a new scope, `netplane`, chosen on its own (`includeNetplane`, `--include-netplane`, a checkbox). It always
holds credentials, so it asks for what secrets ask for: the `backups.exportSecrets` permission, the account's password
and a passphrase, and the archive is encrypted. On a restore, `netplane` is one of the parts to choose from. Restoring
it takes effect when saved, like the rest of the section.

### Standalone Netplane

It has no backup today: `cmd/netplane` has `serve` and `version`. Two commands are added, over the same archive with
only the `netplane` part in it:

- `netplane backup --config FILE --output FILE` reads the configuration file and the environment as `serve` does, and
  writes an encrypted archive. In the Home Assistant add-on, `--ha-options FILE` adds the credentials in its options,
  also as `serve` does. A device that is off goes without a credential that is not set, and the command says so.
- `netplane restore --input FILE --config FILE --env-file FILE` reads such an archive, or an Andaru backup that has the
  part, and writes two new files: the devices as configuration, and their credentials as environment variables, in a
  file only its owner can read. It never overwrites a file, and never puts a credential in the configuration.

The passphrase comes from `NETPLANE_BACKUP_PASSPHRASE`. Settings that are not devices, such as the listen address, are
not in the backup.

Not everything moves. An appliance refuses a device with a `unix://` address, or an ID or interval outside its rules,
and says which. `restore` refuses a credential with a line break, which a file of environment variables cannot hold.

A credential restored on an appliance gets a name worked out from the saved version, the device and the field. So a
restore that a crash interrupted is finished as exactly the version its journal records.

### Settings repository

The document is `shared/netplane.json`, with each credential encrypted by itself to the repository's hybrid
`mlkem768x25519` recipient and bound to its device and field, as other secrets there are.

Whether it is included is a property of the repository, not of a node: the document is there or it is not. A switch in
the settings repository's panel, off by default, adds or removes it in a commit. A node that takes a head follows it.
With the document, the node's devices become those; without it, the node keeps its own and stops exporting them. Were
the switch each node's own, an active and a standby that differed would add and remove the document in turns.

Keeping a node's own settings over another's commit keeps its choice too. A new history starts with the document if the
old one had it. Turning the switch takes the password and `backups.exportSecrets`, as an export with secrets does.

## 6. Active and standby

Devices are **shared**: both nodes have the same list and credentials when the repository includes them.

- The devices are those of the network, not of the node. Both nodes stand in the same place in it.
- After a takeover, monitoring goes on without anyone adding every device again.
- Polling only reads, so two nodes doing it do no harm. A device sees two sign-ins instead of one, and each node keeps
  its own observations, in memory only: after a restart its pages say that the devices are still being read, until they answer.

A device only one node can reach is listed on both and shown as failing on the other. It can be told from a real
failure by looking at the node that reaches it. Lists per node would avoid this and lose the takeover, which matters
more.

## 7. Security

- Credentials are typed secrets from the request to the driver. The store's values are scrubbed from outputs and logs,
  as for other secrets.
- `fleet.key` stood beside what it encrypted and protected nothing that file permissions did not. The secrets store has
  the same permissions, and one place to protect replaces two.
- Saved versions keep the credentials they were saved with, as for every other secret, so that a rollback works. They
  go when the version is pruned.
- Reading an export part is reading a file from outside: strict decoding, size limits, and the validation of section 1.

## 8. Tests

- Store: a device and its credential are saved together; when the secrets cannot be written neither is; a stale, a
  missing and a zero version; a removed ID used again; credentials dropped with their device; no apply asked for.
- Service: a restored, changed or removed device reaches the poller; an unchanged one keeps its state.
- Move: complete; interrupted after each step; a failed save, then a retry; a device removed while its old row stays; a
  refused device; an unreadable file; an engine that starts through all of them.
- Export: no export's configuration names a device; a restore without the part keeps devices; one with it replaces
  them; the part alone; a round trip from Andaru to standalone Netplane and back; the switch and both heads it can meet.
