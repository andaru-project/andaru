# Wipeable state and factory-reset boot

Superseded on 2026-12-19 by [A factory reset that is a fresh installation](2026-12-19-factory-reset-fresh-start-design.md) ([#688](https://github.com/andaru-project/andaru/issues/688)): the reset installs Andaru afresh beside the old installation, and wipes nothing in place. This document stays as a record.

Partly superseded on 2026-11-18 by [Andaru as an appliance image](2026-11-18-appliance-image-design.md): the Debian, dpkg, takeover and OpenSSH rules no longer apply. The wipe, the kept copies and the boot after a wipe stay. The superseded parts were deleted in slice 3.

Status: approved by the owner on 2026-11-17, as the playback in that conversation. This amends the approved [LAN-recoverable factory-reset design](https://github.com/andaru-project/andaru/pull/59) ([2026-11-15-factory-reset-design.md](2026-11-15-factory-reset-design.md)). Where the two documents disagree, this one wins.

Amended by #423 (2026-12-04): a factory reset keeps only the management interface's settings, `last-lan/`. The stored post-reset copy `recovery/` no longer exists, and, as amended by #489, the reset asks for the new administrator password: the box comes back with `admin` and that password, with no forced change. The sections below say so.

Amended by [#681](https://github.com/andaru-project/andaru/issues/681) (2026-12-19): a factory reset also deletes every log on the box, the journals of all namespaces and log forwarding's queues included, after the wipe of `/var/lib/andaru`. What is logged from then on stays.

This document does not implement factory reset. It records where Andaru data lives, what a wipe deletes, and which kept copy boots afterwards. Shipping a reset command still waits for the prerequisites named in the 2026-11-15 design, except where this document changes the recovery contract those prerequisites must satisfy.

## Intent

All Andaru data, including add-on settings, lives in one directory. An operator may put that directory on its own partition. Wiping it must not destroy the copy Andaru needs in order to boot. Reset clears Andaru state. The exception is the management interface's settings, and only within the limits below: the last LAN setup on which an administrator could reach the box and change a setting.

Old accounts are not part of a factory-reset boot. The first setup is kept for a different failure: disk loss, or a script that damages the live tree without going through factory reset. That copy exists so the box can still bring a LAN up. Factory reset does not apply it.

## Owner decisions

From the 2026-11-17 conversation:

- There is one directory for Andaru-related data, including add-ons and their settings. An operator may place it on a separate partition.
- Wiping that directory boots the management interface's settings, from the last successful LAN setup (#423).
- Andaru stores the first setup and the last successful LAN configuration. The first setup is the disaster copy: disk failure, or damage that did not go through factory reset. Success for the last LAN means an administrator could reach the box and change a setting while that configuration was live. Factory reset does not boot the first setup.
- A reset reverts to the last successful LAN setup, and keeps nothing else: no WAN, no other segment, no stored post-reset settings (#423).
- Plugin upgrades are add-on data. They are wiped with the rest of that directory. Bundled plugin programs are not stored there.
- Reset clears everything except the management interface's settings. Old Andaru accounts, the administrator's password and the SSH keys are not restored.
- The reset asks for the new administrator password, twice, and carries only its hash in the reset journal. The administrator comes back as `admin` with that password (#489, superseding #423's `admin` / `admin`).

Earlier rulings that this conversation did not reopen remain binding. They are listed under "Still binding" below.

## Calls

These are the author's calls. The owner accepted the playback that contained them.

- `/var/lib/andaru` is the wipeable tree and the mount point when the operator uses a separate partition. Andaru does not create or format that partition. Reset deletes the tree's contents. It does not run `mkfs`.
- The filesystem at that path must be local. SQLite cannot live on NFS.
- The kept copies live on the root disk, at `/var/lib/andaru-kept/`, never inside the wipeable tree. A formatted or missing data partition must still boot.
- `last-lan/` is only the LAN and management path from the last successful live configuration. It is not a copy of the whole configuration.
- `first/` is the LAN closure from the first setup that came up. It is written once and never replaced. It holds no accounts and no credential verifiers. Factory reset does not apply it and does not delete it.
- Reset applies `last-lan/`. If it is missing, or that apply does not come up, the reset requires the console. It does not wait for a person to declare the reset a failure.
- On the LAN fallback, WAN and add-ons stay down. Old identity stays down. The new administrator account is still created. The way back in is that account, and SSH from the management LAN using the Debian SSH account that reset does not change.
- The success signal updates `last-lan/` only. It does not overwrite `first/`.
- `/var/lib/andaru-upgrades` stays on the root disk. Factory reset does not delete it, and restoring one of those copies is not how reset works. That tree remains the package-upgrade repair copy from the approved upgrade design.
- A bundled plugin's program files ship in the Andaru `.deb` under `/usr`. Reset does not uninstall them. Their settings live under `/var/lib/andaru` and are wiped, so the plugin comes back unconfigured.
- An installable plugin, including a downloaded newer version or a copy kept for a plugin rollback, lives under `/var/lib/andaru`. Reset deletes the plugin and that upgrade copy together.
- This design does not build add-ons, a partition migrator, or a reset command.
- An uplink is never written into `last-lan/` and never listens after reset. The management segment is never an uplink: the configuration gives it a static IPv4 address and refuses an IPv4 gateway and any IPv6 on it (#423, #427). A reset with no `last-lan/` requires the console.
- The sole post-reset Andaru account is named `admin`. Reset deletes every previous account and copies no verifier.
- The `admin` password is the one the reset asked for, with no forced change (#489, superseding #423's `admin` / `admin`).

## What this supersedes

In the 2026-11-15 factory-reset design, the following no longer hold:

- Recovery order is not "previous live management, then an ordered setup allowlist, then console re-election before reset may start." Reset applies `last-lan/`, then requires the console.
- The automatic failure path is not a rollback to the pre-reset tree. After reset starts, the pre-reset tree is not a product fallback.
- Waiting for an authenticated confirmation before choosing the LAN fallback no longer holds. Reset applies `last-lan/` at once.
- Deleting `/var/lib/andaru-upgrades` after reset commitment no longer holds.
- The ordered recovery-LAN allowlist is not the automatic fallback. `last-lan/` is the recorded last successful LAN setup, not a list the operator maintains separately.
- `last-lan/` is the post-reset network, not a temporary profile that exists only until `andaru setup` finishes, and not a restore of accounts. Reset itself creates the `admin` account. That is not a second setup workflow.
- Factory reset does not return previous Andaru accounts. The 2026-11-15 rule "no built-in `admin`/`admin`" does not hold for this reset. The account is the one named below.

## Still binding

From issue #13, issue #14, and the 2026-11-15 design, where they do not conflict with the sections above:

- Reset affects Andaru only. Debian, the installed core package, the keyring, unrelated packages and unrelated host configuration remain.
- Reset is available from an administrator-only GUI and from root-local `andaru ctl factory-reset`, once those clients exist. GUI initiation still requires the administrator permission, fresh password reauthentication, a typed confirmation, a backup offer and an audit event before destructive work. Console initiation is UID 0 only, requires typed confirmation, and has no `--yes`, password flag or network bypass.
- No default credential, anywhere (#489, replacing #423's `admin` / `admin`). The reset asks for the new `admin` password, and only its hash travels in the reset journal. A box whose identity store holds no account and has no install seed to create one from gets no administrator: the web interface signs nobody in until the password is set on the console (`andaru ctl users admin-password`).
- WAN and unclassified interfaces never listen for recovery. Do not infer a LAN from an interface name, a zone name, DHCP, the absence of a default route, or "not currently WAN."
- Default-deny protects every recovery state. Andaru does not install OpenSSH or change Debian SSH accounts or keys.
- A management path may share an interface with a LAN and may depend on VLAN, bridge, bond or PPPoE. A physical parent alone is not a management path.
- Portable backup is offered before reset. Portable backup files and remote objects are not deleted. They remain a different product from `/var/lib/andaru-upgrades`.
- No reset command ships until its claims can be fulfilled end to end. Identity and audit already exist. Setup, the management-recovery substrate and the authenticated web boundary are still prerequisites for the GUI path. Recording `last-lan/` must not open a network endpoint.

## Goals

- One wipeable directory holds live Andaru data and, later, add-on settings and installable plugin files.
- An operator can mount a local filesystem on that directory without losing the boot copies.
- After a wipe, the box comes back on the last LAN an administrator could administer.
- A factory reset cannot destroy the package-upgrade repair copy.

## Non-goals

- Building add-ons, a plugin installer, or plugin rollback.
- Creating, formatting or migrating a data partition.
- Deleting or restoring `/var/lib/andaru-upgrades`.
- Debian security updates, unattended package installs, or a custom APT transaction.
- A network API for recording the kept copies before authentication exists.
- Physical erasure of deleted bytes from SSDs, snapshots or external backups.

## Anti-goals

- Putting `first/` or `last-lan/` inside `/var/lib/andaru`, so formatting the data partition also destroys the boot copies.
- Treating a missing mount as an empty live tree and then recording that empty tree as `last-lan/` or `first/`.
- Restoring a wiped installable plugin from a copy outside the wipeable tree.
- Using a package-upgrade repair set as the factory-reset boot.
- Bringing WAN, add-ons or Andaru identity back on the LAN fallback.
- Keeping anything but the management interface's settings across a reset.

## Constraints

- Live configuration and secrets are SQLite databases under `/var/lib/andaru`. The wipeable path must stay a local filesystem.
- Generations, pointers, prefix and next-hop state, and the identity stores that exist today also live under `/var/lib/andaru`. A wipe removes them with the rest of that tree.
- Package maintainer scripts must not delete `/var/lib/andaru-kept/` or `/var/lib/andaru-upgrades/`. Purge already leaves `/var/lib/andaru` because uninstall is unsupported. That rule is unchanged.
- Kept copies contain secrets. They are root-owned, directories mode 0700, files mode 0600, and are not exposed by the API, a debug export, or a portable backup unless the operator explicitly exports them.
- The upgrade design's boundary still holds: preparing or keeping a package-upgrade copy must not restart networkd, resolved, Kea, Unbound or SSH, and must not disable connectivity rollback timers.

## Approaches considered

### 1. Three directories — selected

`/var/lib/andaru` is the wipeable data disk. `/var/lib/andaru-kept/` on the root disk holds `first/` and `last-lan/`. `/var/lib/andaru-upgrades/` on the root disk remains the package-upgrade repair copy and is not part of reset.

This is the only layout that still boots after the operator formats the data partition, and that does not resurrect a wiped add-on from an upgrade cache. The owner accepted it.

### 2. Kept copies inside the wipeable tree

A `retained/` subdirectory, skipped by the wipe, is smaller and keeps one mount. It fails the operator's partition requirement: formatting or losing that partition deletes the recovery boot with the data. Rejected.

### 3. Plugin upgrades outside the wipe

Keeping installable plugin packages next to the package-upgrade repair copy would let a plugin roll back after a reset. It also puts the add-on back after the operator wiped it. The owner wants add-ons and their settings gone. Rejected.

## Layout

```text
/var/lib/andaru/                  wipeable tree; mount point for a local data partition
  configuration/                  live saved configuration and secrets, as today
  generations/                    rendered generations and pointers, as today
  ...                             identity and other Andaru stores, as they exist
  addons/                         later: installable plugin files, plugin upgrades, plugin settings

/var/lib/andaru-kept/             root disk; reset never deletes this directory
  last-lan/                       last successful management-LAN closure
  first/                          first setup LAN; written once; disaster recovery only

/var/lib/andaru-upgrades/         root disk; package-upgrade repair only; reset does not read or delete it
```

`addons/` is a reserved name so later plugin work does not invent a second data root. This design does not create plugin contents there.

If `/var/lib/andaru` is a mount point and the mount is absent at boot, Andaru does not create a replacement directory and use it as live state. It boots from the kept copies and reports the missing mount. It does not update `first/` or `last-lan/` from that boot.

## What each kept copy contains

`last-lan/` is the management-path closure from the 2026-11-15 design, taken from the last successful live configuration:
- the elected management segment, its allowed sources, and the link ancestry required to realize it;
- the addressing on that closure;
- enough firewall state to default-deny and to allow SSH from that management segment;
- no WAN, no uplink, no add-on state, no Andaru users or credentials, no user policy, no NAT, and no DHCP or DNS service state beyond what that LAN closure itself needs in order to be reachable.

It does not include an Andaru login. On this fallback the administrator uses the Debian SSH account.

`first/` is that same LAN closure, taken when the first setup's LAN comes up. The writer refuses to replace an existing `first/`. It stores no password verifiers. Factory reset does not read it.

## Boot after a wipe

1. Stop Andaru writers. Delete the contents of `/var/lib/andaru`. Do not delete `/var/lib/andaru-kept/` or `/var/lib/andaru-upgrades/`. Then delete the box's logs (#681).
2. Apply `last-lan/` as the new live network.
3. If `last-lan/` is absent or cannot be realized, or its apply does not come up, stop and require the local console. Do not invent an address. Do not listen on WAN.
4. On every path, including console-required, create one Andaru account named `admin` with the password whose hash the reset journal holds (#489). Do not restore any previous account.

"Does not come up" means the apply does not produce a reachable management path. It does not mean the operator later failed to log in and change a setting. The success signal is only for recording `last-lan/`. It is not the trigger that starts the fallback.

A crash before either boot is up is the builder's problem to make safe. Any short-lived checkpoint used for that crash must live outside both `/var/lib/andaru` and `/var/lib/andaru-upgrades`, and must be deleted once `last-lan/` is the running configuration. It must not become a way to restore the pre-reset configuration after that boot is up.

## Boot when the live tree is damaged

This is not factory reset. It covers a missing or unreadable `/var/lib/andaru`, including a missing data-partition mount and a script that deleted or corrupted that tree without a factory-reset operation.

1. Do not delete `/var/lib/andaru-kept/` or `/var/lib/andaru-upgrades/`.
2. If `last-lan/` exists and can be realized, apply it.
3. Otherwise apply `first/` if it can be realized.
4. If neither can be realized, require the console. Do not invent an address. Do not listen on WAN.
5. Restore LAN reachability only. Do not wipe accounts that survived. If the identity store holds no account, nobody can sign in until the console sets the `admin` password (`andaru ctl users admin-password`, #489); there is no default password. Debian SSH is unchanged.


## Success recording

Success is an authenticated administrator session changing a setting while that configuration is the live one. Apply confirmation alone is not success. A package upgrade is not success.

The installer's management settings are the exception (#685): they count as confirmed by an administrator (#465), and a reset must be possible from the web interface alone (#489). Once the apply of the install seed came up and is confirmed, its LAN closure is written to `last-lan/` as well as to `first/`, unless a `last-lan/` exists. A seed whose apply did not come up records nothing.

Every time that signal fires, Andaru replaces `last-lan/` with the management-path closure of the configuration that was live for that change. A change made on the LAN fallback does not update `last-lan/` until Andaru identity is up, because the signal requires an Andaru administrator session. `first/` is written at the first setup whose LAN came up, not on later success signals.

Recording reads the live configuration. It does not take the package-upgrade repair copy, and it does not run during a reset apply that has not come up.

## Plugins

Bundled plugin code is part of the Andaru package. Replacing it is an Andaru package upgrade. Reset leaves `/usr` alone and wipes the plugin's settings under `/var/lib/andaru`.

Installable plugin files and plugin-upgrade copies are add-on data. They live under `/var/lib/andaru/addons/` and are deleted with that tree. Nothing outside the wipeable tree may reinstall them as part of reset.

Until add-ons exist, the only requirement is that the wipeable tree is the only legal place for their future files and settings, and that a reset of that tree removes them.

## Left to the builder

- The file format inside each kept directory, as long as the contents above can be applied or read without a second store.
- How a crash between the wipe and a reached boot is made recoverable, within the checkpoint limits above.
- How "the apply came up" is tested for `last-lan/`, using the existing generation and reachability checks rather than a new probe framework.
- The exact pause and lock order, reusing the writer exclusion the 2026-11-15 design already requires, without adopting that design's rollback-to-old-state outcome.
- Operator documentation for mounting a local filesystem at `/var/lib/andaru` before first setup, or stopping Andaru and moving an existing tree onto that mount. No migration command.

The builder must not add a network endpoint, a default address, a factory-reset boot from `first/`, a reset deletion of `/var/lib/andaru-upgrades` or `first/`, or a restore of previous password verifiers.
