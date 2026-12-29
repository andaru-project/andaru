# Operations and recovery

This guide covers day-2 administration of an Andaru appliance: OS updates and rollbacks, backups, SSH access, management recovery, safe mode, resets, add-ons, and CLI man pages.

## OS updates and channels

Andaru updates by pulling and staging a new cosign-signed Fedora CoreOS–based image (`ghcr.io/andaru-project/andaru`, mirrored at `quay.io/andaru-project/andaru`). The image policy refuses any update not signed by Andaru's release key (`image/cosign.pub`, or `image/cosign-nightly.pub` on the nightly repository).

An installed appliance tracks a moving channel tag rather than a pinned version:

| Channel | Tracked by | Purpose |
| --- | --- | --- |
| `stable` | Standard release ISOs | Stable releases |
| `next` | Prerelease ISOs (alphas, betas, RCs) | Prereleases and releases |
| `nightly` | Nightly ISOs | Daily development builds |

Manage updates under **System › Updates** (or via `andaru ctl`):

- **Check and stage:** Andaru checks for updates daily and lets you stage a new image in the background without interrupting traffic.
- **Reboot into the new image:** Rebooting switches to the staged deployment.
- **Manual rollback:** If something misbehaves after an update, you can roll back to the previous image deployment from **System › Updates** or the console (`bootc rollback`).
  > **Coming soon ([#712](https://github.com/andaru-project/andaru/issues/712)):** Trial boots with a pre-boot `/var` state snapshot will automatically roll back both the OS image and its state if a newly updated image fails to come up healthy.

## Backups and settings sync

Andaru offers two complementary ways to protect your configuration:

### Portable backups (**System › Backups**)
Portable backups export logical JSON documents (`config.json`, `users.json`, and optionally encrypted configuration secrets) rather than raw SQLite files or OS snapshots. You can restore a backup onto another Andaru appliance of the same or newer version, previewing the restore before saving and applying it.

Portable backups intentionally exclude:
- Runtime state, logs, audit logs, connection tables, and local configuration history.
- Downloaded pfBlockerNG list contents (re-downloaded after restore) and local `file://` feed files.
- Add-on runtime state that should not be cloned across hosts (such as Tailscale node keys).

### Git-backed settings sync
For continuous versioned backups and active/standby node synchronization, Andaru can sign and push every configuration and user change to a Git repository over SSH, with secrets encrypted via `age`. See **[Settings Sync](settings-sync.md)** for full setup instructions.

## SSH and console access

- **SSH is disabled by default.** Enable it in the management settings by configuring authorized public keys, port, password-authentication preference, and allowed segments.
- **Root SSH login is always disabled** (`PermitRootLogin no`).
- **Anti-lockout rules track SSH:** When SSH is enabled, Andaru's built-in anti-lockout rules permit the configured SSH port alongside the web UI port (`8443`) on the management segment (and management zones). Port forwards that would shadow the web UI or SSH port on management interfaces are rejected at validation time.
- **Local and serial console:** Sign in as `admin` (same password as the web UI) and use `sudo` for administrative commands.

## Management recovery

If the Ethernet hardware backing your management segment fails or is removed, Andaru can automatically open management access on designated **recovery segments** (`management.recoverySegments`, configured on the management card of **Network › Interfaces**):

- Recovery segments must be explicit, trusted internal LAN segments (uplinks and unclassified interfaces are never eligible).
- Recovery activates automatically at boot or apply only when every physical NIC beneath the management segment is missing (a link simply unplugged / no carrier does not trigger recovery).
- While active, `andaru-web` listens on port `8443` of the first available recovery segment's static IP address, and SSH (if enabled) listens on recovery segment addresses. Normal authentication still applies.
- Recovery ends automatically once you rebind the management NIC's MAC or elect a new management segment and confirm the apply.

## Safe mode

Safe mode boots Andaru with networking and the firewall running normally, but with **all add-ons disabled**. Use it to recover if a misbehaving add-on interferes with the host.

Safe mode is a one-boot flag — the next normal reboot returns to regular operation. You can trigger it in two ways:

- From the local/serial console (writes a one-boot flag and reboots).
- By adding `andaru.safe=1` to the kernel command line at the boot menu.

Both the console and the web UI clearly indicate when the appliance is running in safe mode.

## Soft reset and factory reset

Andaru provides two reset levels depending on how much you want to keep:

### Soft reset
Keeps your physical and logical network interfaces (links, VLANs, bonds, bridges, PPPoE), segments, zones, management LAN DHCP/DNS, the administrator performing the reset, and the audit log. Drops firewall rules, NAT, other accounts, API tokens, sessions, and add-ons.

### Full factory reset
Deploys a fresh ostree stateroot of the currently booted image beside the old installation, carrying over **only** your management interface settings and a new `admin` password you choose during the reset. After the appliance boots and confirms the management LAN, it deletes the previous installation completely — including `/var`, logs, audit history, SSH keys, add-ons, and containers.

## Recovering a forgotten password

If you have physical or hypervisor console access and have forgotten the `admin` password:

- From a root shell on the console, run:
  ```sh
  andaru ctl users admin-password
  ```
  This sets a new password for `admin` (re-enabling the account if needed), ends active sessions, revokes `admin`'s API tokens, and writes an audit entry without changing your network configuration.
- If you cannot sign in on the console, add `andaru.recovery=1` to the kernel command line at the boot menu to access password reset and factory reset from the console without the current password.

## Add-ons

Andaru runs add-ons as sandboxed, rootless Podman Quadlet containers from a curated, digest-pinned signed catalog under **System › Add-ons**:

- **Explicit staging:** Container images are pulled before entering the configuration apply window; Quadlets enforce `Pull=never` at runtime.
- **No third-party UI code:** Each add-on's settings page is rendered directly from its manifest by Andaru's own UI under a strict Content Security Policy.
- **Event-bus permissions:** Add-ons request publish/subscribe topic patterns in their manifest; you grant or deny each permission explicitly, and revoking a grant disconnects the add-on immediately.

## CLI and man pages

Every Andaru component ships with manual pages installed on the appliance:

- `man andaru` — overview
- `man andaru-ctl` — CLI for inspecting status, editing/applying configuration, managing users, backups, and resets
- `man andaru-engine`, `man andaru-realize`, `man andaru-web`, `man andaru-firewall-log`, `man andaru-metrics`, `man andaru-outbound` — service references
