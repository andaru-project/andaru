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

Manage updates under **System › Updates**:

- **Check and stage:** Andaru checks for updates daily and lets you stage a new image in the background without interrupting traffic.
- **Reboot into the new image:** Rebooting switches to the staged deployment.
- **Automatic check:** After the reboot, Andaru checks the new image for up to 10 minutes: the web UI and its engine answer, the confirmed configuration runs, and the network and its services work. Usually it passes within one or two minutes. What already failed before the update does not count. Until then you can sign in and look at everything, but every change is refused; a banner on every page says so and goes away when the check is over.
- **Automatic return:** If the check fails, or the box starts three times without completing it, Andaru reboots into the previous image and restores its state (settings, accounts, history, and add-on data) as it was before the update. Logs and DHCP leases are kept. This needs a previous image that passed the check itself, so the first image after an installation or a factory reset has nothing to return to.
- **An update that does not start:** If the new image's kernel crashes, the box restarts by itself and is back on the previous image after three attempts. If it hangs instead, switch the box off and on until it is back, three times at most. If it still is not, choose the previous image in the boot menu on the console: the boot loader could not count the attempts, for example because the firmware does not let it. That choice holds for one start; if the update had never started, run `sudo bootc rollback` and restart the box to keep it.
- **After an automatic return:** Andaru notifies you once: which version was undone, why, and when it started, so that you can find that time in **System › Logs** (an update that did not start left no logs). The audit log records it too. **System › Updates** shows the version with what the check found, and does not offer it as a new update. If the cause was elsewhere, for example power cuts during the startup, choose **Try again**: this does not reboot the firewall yet, and the version is checked again after you reboot. A newer version is offered as usual. If there was no image to return to, the notification says that the new version keeps running.
- **The previous image started during the check:** This also counts as an update that did not pass, whether someone chose the image in the boot menu or a full disk kept the result from being saved. The notification is then a warning and names both causes.
- **Manual rollback:** If something misbehaves later, you can roll back to the previous image from **System › Updates** or the console (`bootc rollback`). This changes the image only: settings changed since the update stay. There is one exception, for versions that kept the devices under **Network › Devices** outside the settings: they cannot read settings that hold such devices.
  - **What happens after such a rollback:** If the saved settings hold devices, Andaru's engine does not start; its log says `configuration storage unavailable` and `STORE_UNAVAILABLE`. If only the applied settings hold them, the engine starts, but nobody can sign in to the web interface.
  - **Before such a rollback:** Note each device's settings and credentials first, because removing a device deletes them. A backup with **Include Netplane devices** holds them too, but only this version or a newer one can restore it. Then remove the devices, change any other setting, then apply and confirm the change. Removing the devices alone is not enough, as it leaves nothing to apply and the applied settings still hold them.
  - **If you have already rolled back:** Sign in on the console, run `sudo bootc rollback`, and reboot, to return to the newer image.

## Backups and settings sync

Andaru offers two complementary ways to protect your configuration:

### Portable backups (**System › Backups**)
Portable backups export logical JSON documents (`config.json`, `users.json`, and optionally encrypted configuration secrets, user credentials, and Netplane devices) rather than raw SQLite files or OS snapshots. You can restore a backup onto another Andaru appliance of the same or newer version, previewing the restore before saving and applying it.

**Netplane devices** are the devices you added under **Network › Devices**. A backup leaves them out unless you turn on **Include Netplane devices** (`--include-netplane` on the command line), and then it holds their credentials too, so it asks for a passphrase and is encrypted. When you restore:

- Without the Netplane devices, the appliance keeps the devices it has.
- With them, the backup's devices replace the ones there now, at once, and Andaru reads them when someone next looks at them. You can restore them alone and leave every other setting as it is.
- A backup made by [standalone Netplane](../packaging/netplane/README.md#back-up-and-move-devices) restores the same way, and standalone Netplane reads the devices in an Andaru backup.

What Andaru has read from the devices is not in the backup: it is kept in memory only, and read again after a restart.

A settings repository can hold the devices too; see [Settings sync](settings-sync.md#netplane-devices).

Portable backups intentionally exclude:
- Runtime state, logs, audit logs, connection tables, and local configuration history.
- Downloaded pfBlockerNG list contents (re-downloaded after restore) and local `file://` feed files.
- Add-on runtime state that should not be cloned across hosts (such as Tailscale node keys).

### Git-backed settings sync
For continuous versioned backups and active/standby node synchronization, Andaru can sign and push every configuration and user change to a Git repository over SSH, with secrets encrypted via `age`. See **[Settings Sync](settings-sync.md)** for full setup instructions.

## SSH and console access

- **SSH is disabled by default.** Enable it in the management settings by configuring authorized public keys, port, password-authentication preference, and allowed segments.
- **Only `admin` sets SSH keys:** a key opens a shell with `sudo`, so adding or changing one, and applying it, takes `admin`'s own signed-in session or the root console. Other administrators and API tokens cannot, and cannot restore a backup that brings a key back. An apply that turns SSH on with keys also takes `admin`. Anyone signed in who manages users can remove a key; an API token can do so only by restoring settings without it.
- **Root SSH login is always disabled** (`PermitRootLogin no`).
- **Anti-lockout rules track SSH:** When SSH is enabled, Andaru's built-in anti-lockout rules permit the configured SSH port alongside the web UI port (`8443`) on the management segment (and management zones). Port forwards that would shadow the web UI or SSH port on management interfaces are rejected at validation time.
- **Local and serial console:** Sign in as `admin` (same password as the web UI) and use `sudo` for administrative commands.

## Management recovery

If the Ethernet hardware backing your management segment fails or is removed, Andaru can automatically open management access on designated **recovery segments** (`management.recoverySegments`, configured on the management card of **Network › Interfaces**):

- Recovery segments must be explicit, trusted internal LAN segments (uplinks and unclassified interfaces are never eligible).
- Recovery activates automatically at boot or apply only when every physical NIC beneath the management segment is missing (a link simply unplugged / no carrier does not trigger recovery).
- While active, `andaru-web` listens on port `8443` of the first available recovery segment that has a static IP address (configure a static address on at least one recovery segment if you need web UI recovery). SSH, when enabled, listens on available recovery segment addresses even without a static address. Normal authentication still applies.
- Recovery ends automatically once you rebind the management NIC's MAC or elect a new management segment and confirm the apply.

## Safe mode

Safe mode boots Andaru with networking and the firewall running normally, but with **all add-ons disabled**. Use it to recover if a misbehaving add-on interferes with the host.

Safe mode is a one-boot flag — the next normal reboot returns to regular operation. Trigger it by adding `andaru.safe=1` to the kernel command line at the boot menu.

Both the console and the web UI clearly indicate when the appliance is running in safe mode.

## Factory reset

A full factory reset (from **System › Backups** or `andaru ctl factory-reset run` on the console) deploys a fresh ostree stateroot of the currently booted image beside the old installation, carrying over **only** your management interface settings and a new `admin` password you choose during the reset. After the appliance boots and confirms the management LAN, it deletes the previous installation completely — including `/var`, logs, audit history, SSH keys, add-ons, and containers.

## Recovering a forgotten password

From a root shell on the local or serial console, run:

```sh
andaru ctl users admin-password
```

This sets a new password for `admin` (re-enabling the account if needed), ends active sessions, revokes `admin`'s API tokens, and writes an audit entry without changing your network configuration.

## Add-ons

Andaru runs add-ons as sandboxed Podman containers from a curated, digest-pinned signed catalog under **System › Add-ons**:

- **Runtime isolation:** Add-ons without `systemAccess` run as rootless systemd services invoking `podman run` under their own dedicated user with all capabilities dropped. Add-ons that require `systemAccess` run as rootful Podman Quadlet `.container` units granted only the specific capabilities and devices declared in their manifest.
- **Explicit staging:** Container images are pulled before entering the configuration apply window; runtime units enforce `Pull=never`.
- **No third-party UI code:** Each add-on's settings page is rendered directly from its manifest by Andaru's own UI under a strict Content Security Policy.
- **Event-bus permissions:** Add-ons request publish/subscribe topic patterns in their manifest; you grant or deny each permission explicitly, and revoking a grant disconnects the add-on immediately.

## CLI and man pages

Every Andaru component ships with manual pages installed on the appliance:

- `man andaru` — overview
- `man andaru-ctl` — CLI for inspecting status, editing/applying configuration, managing users, backups, and resets
- `man andaru-engine`, `man andaru-realize`, `man andaru-web`, `man andaru-firewall-log`, `man andaru-metrics`, `man andaru-netplane`, `man andaru-outbound` — service references
