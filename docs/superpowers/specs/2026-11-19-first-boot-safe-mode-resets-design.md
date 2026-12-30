# First boot, safe mode and resets

Status: owner decisions from 2026-11-19 below, revised by [#423](https://github.com/andaru-project/andaru/issues/423) on 2026-12-04 and by [#489](https://github.com/andaru-project/andaru/issues/489) on 2026-12-06; the author calls await review. Not implemented behaviour. Contracts remain provisional until Andaru 1.0.

## Intent

Andaru ships as its own image ([appliance image design](2026-11-18-appliance-image-design.md)). This document designs how a box gets from an install medium to a working first configuration, and how an operator gets a misbehaving box back. It covers four things:

- an offline installer that asks for the management interface and carries it into the installed box;
- console and SSH access, with the SSH keys of `admin` in Andaru's settings;
- a safe-mode boot that runs no add-ons;
- a soft reset beside the existing full factory reset.

## Owner decisions

From the 2026-11-19 conversation:

- **One ISO per release.** The release workflow builds an x86_64 and an aarch64 install ISO for each release. Each installs exactly its own release.
- **Offline install media.** The ISO carries the release's Andaru image, so installing needs no network.
- **The installer asks for the management interface and the administrator password, and they carry over** (#423, #489). The management NIC and its static IPv4 address with its prefix become the installed box's first configuration: no WAN, no other segments, no DHCP pool, no dynamic addressing, no IPv6 and no SSH key. The password of `admin` is asked twice and only its hash goes into the seed. The rest of the setup happens in the web interface.
- **Management has a static IPv4 address** (#423). The configuration refuses a management interface without one, wherever it comes from.
- **Disk choice:** the installer prompts for the disk, unless a kernel argument presets it.
- **First access is the local console and the web interface** (#423). The administrator is `admin`, with the password given to the installer. There is no default password and no forced change (#489).
- **Console:** tty1 and the serial console log in automatically to Andaru's console. Once setup is complete, its root shell and both resets ask for an administrator's password.
- **Andaru owns SSH keys.** The keys `admin` signs in with are in Andaru's settings (`management.ssh.keys`, [SSH settings](2026-12-08-ssh-settings-design.md)), not in the operating system.
- **Safe mode:** a boot that enables no add-ons at all, to recover from an add-on that broke the box.
- **Soft reset:**
  - It wipes everything except each interface's own network settings.
  - Every link stays with its own settings: physical links, VLANs, bonds, bridges and PPPoE links. On fibre the WAN is often a VLAN, and an uplink may be a bond. (This revises the first ruling that VLANs go.)
  - It keeps only the administrator performing the reset, with their password.
  - It keeps DHCP and DNS on the management LAN, and the audit log.
- **Full factory reset:** a fresh installation ([2026-12-19 design](2026-12-19-factory-reset-fresh-start-design.md)). It keeps only the management interface's settings and drops everything else, the audit log, every other log, accounts, passwords and SSH keys included. It asks for the new password of `admin`; its hash travels in the install seed, and the box comes back with `admin` and that password (#489).
- **Release rebuilds on a newer Fedora CoreOS wait for slice 5** (updates).

## Author calls

1. **The ISO is Fedora CoreOS's live ISO, plus an OCI archive of the release's image.** The release workflow customises the live ISO of the same Fedora CoreOS build as the image's pinned base, which the image records as a label (`org.fedoraproject.coreos.version`, read from the base at build time: today it records none, and the spike found the base only by matching layers), so the NIC names the installer shows are the ones the installed box uses. It adds `andaru.oci` to the ISO by rebuilding it with `xorriso -indev <fcos.iso> -outdev <out.iso> -compliance iso_9660_level=1 -map andaru.oci /andaru.oci -boot_image any replay`, keeping the volume label and the 8.3 names of the embed areas (`COREOS/KARGS.JSO`, `COREOS/IGNINFO.JSO`) that coreos-installer looks up, because `coreos-installer iso customize` cannot carry a file that size. It then embeds a small installer with `coreos-installer iso customize --live-ignition`, which still finds its embed areas in the rebuilt ISO. The live system sees the archive at `/run/media/iso/andaru.oci`; the installer refuses to start without it, so booting the ISO from RAM or over PXE is unsupported. The archive is the architecture's image exactly as published, made with `skopeo copy --preserve-digests` from the per-architecture manifest digest, which the release records, so the booted digest is the signed one (call 3). A from-scratch build such as `bootc install to-disk` produced an unbootable disk for a Fedora CoreOS–based image in the [uCore spike](../../research/ucore-spike.md), so the install stays on Fedora CoreOS's own route.
2. **The installed box's first boot rebases from the local archive, offline.**
   - The installer writes Fedora CoreOS to the disk with `coreos-installer install`. After `coreos-installer install` and before growing the root, it runs `sgdisk --disk-guid=R --move-second-header`, as Fedora CoreOS's first boot would: that boot's own run of it aborts once the root partition reaches the end of the disk, and drops to the emergency shell ([offline install spike](../../research/offline-install-spike.md)). Then it grows the root partition (`growpart`), mounts the installed root, grows its filesystem (`xfs_growfs` needs it mounted), and stages two files in the stateroot's var, in `ostree/deploy/fedora-coreos/var/andaru-install/`, mode 0700: the archive `andaru.oci`, written under a temporary name, synced and renamed so a partial copy never has the final name, and the seed `seed.json` (0600 root). That directory is outside the `/var` directories Fedora CoreOS creates and labels on first boot, so writing it does not stop that labelling, as a pre-created `/var/lib` would. Neither file goes through Ignition, so no answer is written to `/boot`. The installer passes `--console tty0 --console ttyS0,115200n8` (x86_64) or `--console tty0 --console ttyAMA0,115200n8` (aarch64) to `coreos-installer install`. The deploy below keeps the installed system's kernel arguments and never applies the image's `kargs.d`, so the installer sets the same consoles itself, giving both the screen and the serial port the boot menu and a console.
   - The stock first boot deploys it with `ostree container image deploy --imgref ostree-unverified-image:oci-archive:/var/andaru-install/andaru.oci --target-imgref ostree-image-signed:docker://ghcr.io/andaru-project/andaru:<version>`, which records the signed registry reference as the deployment's origin from the start, and reboots. Fedora CoreOS mounts `/sysroot` read-only, so the unit runs the deploy in a private mount namespace with `/sysroot` remounted writable (`unshare -m` then `mount -o remount,rw /sysroot`). The deploy stages the deployment, and the reboot finalizes it. The rebase unit runs only on the stock system (`ConditionPathExists=!/usr/bin/andaru`), so it never runs again once Andaru is booted. Early in Andaru's first boot, before the seed check (call 8) and before anything can reset, `andaru-network-boot` moves the seed to `/var/lib/andaru/install-seed.json` in the wipeable tree and restores its SELinux label. It moves it only when `/var/lib/andaru` is its real data location, never into a directory standing in for a missing data partition (2026-11-17). The move writes a temporary file in the target directory, syncs it, renames it into place, and only then removes the staged copy; a staged copy found next to an existing target is stale and discarded. Once the deployment's origin is the registry and that boot has come up, Andaru deletes the archive, the staging directory and the rebase unit. A full reset also removes `/var/andaru-install`, under the same condition on the origin. The disk must be at least 24 GB ([the partitions](2026-12-29-update-rollback-design.md)); the archive is extracted to `/var/tmp` and its layers are stored uncompressed, several GB in all.
   - If slice 1's spike finds `--target-imgref` unusable, the fallback is `rpm-ostree rebase` from the archive, then Andaru's first boot runs `bootc switch --mutate-in-place --enforce-container-sigpolicy` to the registry reference, retrying on each boot until it succeeds; the archive stays until then. Either way the deployment's origin ends at the registry, so later updates are signature-checked as usual. Slice 5 decides how the box moves on from that version.
3. **The installed image is verified once the box is online.** The archive carries no registry signature, and anything inside the ISO is only as trustworthy as the ISO: the operator verifies the ISO against the signed `SHA256SUMS` (call 5), as with any operating system. On the box, the first time Andaru can reach the registry, it checks that the release's signature covers the digest it booted, with the image's own policy. Until then the console and the web UI say the image is unverified; a mismatch is shown as a failure and audited.
4. **The stock first boot has no network and no SSH.** Its Ignition config masks NetworkManager and `zincati`, disables `sshd.service` and `sshd.socket`, and holds the rebase unit, nothing else. Disable, not mask, for sshd, so Andaru can enable it later. Fedora's presets would otherwise enable sshd and DHCP on every port during that boot, and the enable link would survive the rebase. The image already ships the signature policy and keys, so Ignition writes none: copies written there would count as local changes and stop later images from updating them.
5. **The ISO is signed.** The release workflow publishes `SHA256SUMS` for both ISOs and one `cosign sign-blob` bundle over it, made with the release key. That requires the release workflow to create the GitHub release, with `contents: write` for that job.
   - A GitHub release asset is limited to 2 GiB. If an ISO exceeds that, it is published as an OCI artifact under `ghcr.io/andaru-project/andaru-iso:<version>`, and the release links to it.
6. **The installer is a small shell program and writes `andaru setup`'s answer document.** It checks only the form of each answer. Andaru on the installed box turns the answers into a declaration with the same code `andaru setup` uses, so a refused answer reopens setup, prefilled. NICs are recorded by permanent MAC address, which the renderer already matches on.
7. **The administrator starts with the password given to the installer** (#489, replacing #423's default password). The installer asks for the password of `admin` twice, hashes it with the image's own `andaru hash-password` (which the ISO carries at `/andaru`, so the box's password policy applies), and the seed carries only that hash. On a box with no account, the engine creates `admin` from the seed's hash; no change is forced. A box with no account and no seed (its data partition was lost) creates none: the web interface accepts no sign-in and says console access is required, until `andaru ctl users admin-password`, as root on the console, sets the password. There is no setup code. Amended by #535: the same password logs the OS account `admin` (in `wheel`, so it administers with `sudo`; root stays locked) in on the console, and the console's password follows each change of the web interface's `admin` password.
8. **The seed is applied automatically once, and counts as confirmed at install time** (#465).
   - **When:** only when no generation, no kept copy and no reset journal exist, and the seed has not been applied before: the seed file records the first apply, written and synced by atomic rename before the apply starts. That is never after a reset, which applies `last-lan/`.
   - **Confirmation:** the engine confirms the seed's apply itself, as root, as soon as it is live. The operator chose these settings on the console, so there is no remote lockout for a confirmation to guard against, and a reboot before anyone signs in keeps them. The console shows the management address, the web interface's URL and its certificate's fingerprint, and, on that boot, that the install settings are live and confirmed. Every later apply needs the usual confirmation.
   - **Timer:** the apply is made with the longest rollback timer Andaru allows. Until it is confirmed, the engine tries again every few seconds, also after a restart, and only for an apply of the version the seed saved, and the administrator may confirm it as any other: the console names the change and its deadline, since the operator may be walking from the console to a laptop.
   - **Rollback:** an apply that fails to activate, or is not confirmed in time, returns the box to the factory network and filter, as the appliance design's call 6 defines, and the console says so. The seed is not applied again automatically.
   - **After confirmation:** the confirm writes `first/` as today, and the seed file is deleted in the same step, with an audit record. A seed that fails Andaru's checks applies nothing, and the console shows the refusal.
9. **Management has a static IPv4 address** (#423). The installer offers nothing else, and the configuration refuses a management interface without one, wherever the configuration comes from. This replaces DHCP management with a warning. The management segment never reaches out: the configuration refuses a gateway, PPPoE, and IPv6 from SLAAC or DHCPv6 on it (#427). It may carry IPv6 beside its static IPv4 address, static or from a delegated prefix, and a factory reset keeps the static IPv4 address only (#450). Named allowed sources include an IPv4 one, since the web interface listens on IPv4 only. Management is never an uplink, so the success signal (an administrator's saved change while the configuration is live, as the [factory reset data design](2026-11-17-factory-reset-data-design.md) defines it) always records the live configuration's management in `last-lan/`; it is never skipped as an uplink.
10. **SSH: Andaru renders the authorized keys, and sshd reads only Andaru's file.** Superseded by the [SSH settings design](2026-12-08-ssh-settings-design.md).
   - **The file:** the engine writes `/var/lib/andaru/ssh/authorized_keys`, root-only, from the keys of accounts holding the administrator role, whenever accounts change. The file lives in the wipeable tree.
   - **The image** removes Fedora CoreOS's `/etc/ssh/sshd_config.d/40-ssh-key-dir.conf` (its `AuthorizedKeysCommand`), and its own drop-in sorts first, so its values win. It sets:
     - `AuthorizedKeysFile /var/lib/andaru/ssh/authorized_keys`;
     - `PasswordAuthentication no`;
     - `AllowUsers root` and `PermitRootLogin prohibit-password`, so an administrator's key cannot log in as `core`.
   - **Who logged in:** the login is root. Andaru records which account's key was used from the fingerprint in sshd's "Accepted publickey" log line. A key is accepted for one account only, so the fingerprint names one account.
   - **No per-login program:** no program runs per login, and the engine's root-only socket is not involved.
   - **SELinux:** a file context labels `/var/lib/andaru/ssh(/.*)?` as `ssh_home_t`. The engine restores the label each time it creates the directory, including after a full reset's wipe, because a file context applies only on relabel.
   - **When sshd runs:** Andaru enables sshd when the first key exists and disables it when none is left.
11. **Console.** `andaru console` is a menu on tty1 and the serial console. It is open until an administrator account with a password exists, and opens on the setup step while setup is incomplete. Once an administrator has a password, the root shell and both resets ask for an administrator's password, while safe mode and status stay open. A full reset recreates `admin` with the new password it asked for (#489). A forgotten password is reset without touching the configuration with `andaru ctl users admin-password` from a root shell on the console (#452): it sets `admin`'s password (creating `admin` if no account has that login, otherwise enabling it and giving it back the administrator role), ends its sessions, revokes its API tokens and writes an audit event. The kernel argument `andaru.recovery=1`, typed at the boot menu by someone with physical or hypervisor console access, makes that boot's console offer the password reset and the full factory reset without the password. Until the console menu exists, both are the root commands `andaru ctl users admin-password` and `andaru ctl factory-reset run`. Its entries are:
    - setup;
    - status;
    - reboot into safe mode;
    - soft reset;
    - factory reset;
    - a root shell.
12. **Safe mode is a one-boot flag.**
    - **Setting it:**
      - The console entry writes `/var/lib/andaru/safe-mode-next` immediately before it reboots, and `andaru-network-boot` moves it to `/run/andaru/safe-mode`, so only the next boot is affected.
      - The kernel argument `andaru.safe=1`, in exactly that form, sets the same flag for a box that never reaches the console.
    - **Effect:** every add-on unit Andaru renders carries `After=andaru-network-boot.service` and three conditions, so it fails closed: `ConditionPathExists=!/run/andaru/safe-mode`, `ConditionPathExists=!/var/lib/andaru/safe-mode-next` (a flag that boot failed to move still counts), and `ConditionKernelCommandLine=!andaru.safe=1`. The network and filter come up as usual. The console and the web UI say that the box is in safe mode.
13. **Soft reset is its own journaled operation.** It runs in the engine, which stays up, and it keeps its journal at `/var/lib/andaru/soft-reset.json`, inside the wipeable tree, so a full reset wipes it with everything else. The full reset's code and older images read only `/var/lib/andaru-reset/operation.json`, so a rollback to an older image can never take it for a full wipe. It does not use the full reset's fence: the box keeps its network while it runs. Its steps:
    1. **Identity first:** every other account, every API token and every session are revoked. Identity is not connectivity, so this step has no rollback and closes a compromised credential before anything else runs.
    2. **Network:** the soft-reset declaration is applied with the usual rollback timer and confirmed from a new session. If it rolls back, the network stays as it was.
    3. **Cleanup,** only after step 2 is confirmed: add-ons' state and secrets no kept link references are removed. If step 2 rolls back, the soft reset ends there: identity stays revoked, and the network, its secrets and the add-ons stay as they were, so the live configuration still finds everything it names.
    4. **Done:** the journal records each step, so a power loss resumes where it stopped. The journal records step 2's apply ID as soon as the apply exists, and whether step 2 succeeded is decided from that apply's own state, not the journal step: that generation confirmed means it succeeded. An apply still pending at boot has rolled back, and a journal with no apply ID means step 2 never started; either way the soft reset ends there. Step 3 is retried on each of the next three boots; if it still fails, the soft reset ends failed, which the console and the audit log show, and it no longer counts as active. The console then offers to retry step 3.
    - **Exclusion:** an image update refuses to start while a soft reset is active, and the engine's idle check counts it. A soft reset is never a reason for a full reset to refuse. Before the full reset plans, it rolls back a pending step 2 as a rollback timer would and stops step 3. The pending apply is therefore gone before the full reset's preview binds its inputs, as the 2026-11-15 design requires. Its wipe then removes the soft-reset journal with everything else. Add-ons are stopped before step 3.
14. **The soft-reset declaration** is built from the saved one by removing, never by rebuilding, so it works whatever management is (an uplink included):
    - **Links kept:** every link, with its own addressing, so nothing a kept link sits on can go missing.
    - **Segments and zones:** every segment, and the zones they belong to, with no rules.
    - **Management:** management, with its allowed sources and the address objects they name, and its DHCP and DNS service settings (and its DHCPv6 service when management carries IPv6, #450). The DNS service keeps only the management segment and no virtual addresses, since the objects those name go.
    - **Secrets:** exactly the secrets kept links reference, such as a PPPoE password.
    - **Everything else goes:** rules, NAT, other objects, DHCP and DNS on segments other than management's, and zones no segment belongs to.
15. **The full reset keeps only the management interface's settings** (#423): it comes back on `last-lan/`, and the stored recovery copy (`recovery/`) no longer exists. It removes the install staging directory, and a soft reset never stops it. It asks for the new password of `admin` and creates `admin` with it; only the password's hash is written, to the reset journal, which survives the wipe (#489). SSH keys now live in the wipeable tree, so it wipes them and disables sshd, and SSH comes back when `admin` adds a key in the web UI, or root from the console (#741). Until then, the console and the web UI on the management LAN are the way in.

## Installer

1. **Start:** the ISO boots into the installer on tty1 and the serial console.
2. **Disk:** the installer lists the disks with size, model and serial, and asks which to erase. A typed confirmation follows. `andaru.disk=/dev/…` on the kernel command line skips both. Not `coreos.inst.install_dev`, which would start Fedora CoreOS's own automatic install.
3. **Management:** the operator picks the NIC from a list showing name, MAC address, driver and link state, then its static IPv4 address with its prefix (default `192.168.1.1/24`). Nothing else is asked about the network: no WAN, no DHCP pool, no dynamic addressing, no IPv6 and no SSH key (#423). The rest of the setup happens in the web interface.
4. **Administrator password:** the password of `admin`, twice, hidden. The installer refuses one the password policy refuses and asks again; only the hash goes into the seed (#489).
5. **Review:** the installer shows the answers and the warnings, and asks for confirmation. Then it:
   - writes Fedora CoreOS with the Ignition config of call 4;
   - grows the root and writes the archive and the seed into it (call 2).
6. **First boots:**
   - The stock boot rebases offline and reboots.
   - Andaru boots:
     - it applies the seed (call 8) and creates `admin` with the password given to the installer (call 7);
     - the console shows the management address, the web interface's URL and its certificate's fingerprint, and that the install settings are live and confirmed; the administrator signs in there;
     - once online, it verifies the booted image (call 3).

## Slices

1. **Lab spike, first** (x86_64 deploy proven by the [offline install spike](../../research/offline-install-spike.md); the screen's boot menu, the `/var/tmp` peak, a refused `bootc upgrade` and all of aarch64 are still open): rebuild the ISO with the archive and check that `iso customize` still works on it; write into the installed stateroot before first boot; deploy from the `oci-archive` with `--target-imgref` (or the fallback in call 2); check that the next `bootc upgrade` is signature-checked and that the booted digest can be verified against the release signature. Assert `coreos-installer iso kargs show` on the rebuilt ISO, both `console=tty0` and the serial console in `/proc/cmdline` and the GRUB menu on both consoles on the first Andaru boot, on x86_64 and on aarch64, where GRUB's serial support for the PL011 `ttyAMA0` is unproven, and the SELinux labels of `/var/lib` and `/var/lib/andaru`. Record the ISO size against the 2 GiB asset limit.
2. **Installer and ISO:** the installer, the archive, the seed, the ISO build, `SHA256SUMS` and its signature, and the GitHub release in the release workflow.
3. **First boot:**
   - applying the seed, confirmed with no action;
   - `andaru console` with its setup step and its password gate;
   - autologin;
   - SSH keys owned by Andaru, rendered for sshd.
4. **PPPoE** ([#77](https://github.com/andaru-project/andaru/issues/77)): apply and lab qualification.
5. **Safe mode:** the flag, the kernel argument, the console entry, and the add-on unit condition, which the image design's add-on slice then honours.
6. **Soft reset:** the declaration, the journaled operation, and the console entry, then the web UI.

## What this changes

- **[Appliance image design](2026-11-18-appliance-image-design.md):**
  - Its call 10 (first install route) is replaced by calls 1 to 4 here. Its slice 2 becomes slices 1 and 2 here, and its slice 4 (setup) loses the console setup step, the first administrator and SSH to slice 3 here.
  - The rebase target is the release's own version, not `:stable`.
  - The scheduled rebuild moves to slice 5.
- **[First setup design](2026-11-18-andaru-setup-design.md):** its workflow starts from the seed, not a takeover. Its management election is the installer's, its first administrator is `admin` with the installer's password (call 7), and the rest of it happens in the web interface.
- **Factory reset designs:** the full reset keeps only the management interface's settings and asks for the new admin password (call 15). A soft reset now exists beside the full reset. The full reset rolls back a soft reset's pending apply before it plans, instead of refusing, and removes `/var/andaru-install`. The full reset also wipes SSH keys and add-ons. With SSH keys wiped, its "SSH from the management LAN" way back in becomes the console and the web UI until a key is added.
- **`docs/dev/core-api.md`:** installing is from the ISO, and the lab route stays for development.

## Non-goals

- A network installer: the ISO is the only install route.
- Disk encryption, RAID or partition layouts other than Fedora CoreOS's default.
- A graphical installer.
- Choosing an update channel at install.

## Risks

- **ISO size.** The live ISO plus the image archive may exceed GitHub's 2 GiB asset limit. Call 5's fallback to GHCR covers it, but downloading from GHCR needs an OCI client, not a browser.
- **ISO size, measured:** the x86_64 install ISO for 0.5.0-a.1 is 2,026,438,656 B (1.89 GiB), about 115 MiB under the 2 GiB asset limit; aarch64 should be about 1.73 GiB.
- **Parts of the install are unproven.** The [offline install spike](../../research/offline-install-spike.md) proved the route on x86_64 under UEFI Secure Boot: the origin is the signed registry reference, a pull under that policy refuses another key's signature, and the booted digest is the published one. The install gate shows `bootc upgrade` itself refusing a badly signed image ([VM gate design](2026-12-18-vm-gate-design.md)). Not yet shown:
  - aarch64, with GRUB's serial menu on `ttyAMA0`;
  - the boot menu on the screen;
  - legacy BIOS boot;
  - the peak use of `/var/tmp`.

  If the deploy fails on aarch64, call 2's fallback (`rpm-ostree rebase`, then `bootc switch`) applies there.
- **The boot menu says Fedora CoreOS.** Andaru's image keeps Fedora CoreOS's os-release, so the Andaru deployment and the stock rollback both read "Fedora CoreOS …" in GRUB. An operator choosing at the menu cannot tell them apart. Slice 2 gives the image an Andaru os-release (`NAME`, `PRETTY_NAME`, `VARIANT`).
- **A wrong management NIC** is caught only by the rollback timer. The box then returns to the factory network and factory filter, which admits no new inbound connection, so only the console recovers it.
- **The console before setup is an open root shell,** as on most appliances. That is accepted: there is nothing to protect yet.
- **The console password gate is not a boundary against the boot menu:** anyone who can edit kernel arguments there can reach a root shell anyway (`rd.break`, `init=`). The gate keeps casual console access, such as IPMI or a hypervisor console, from a root shell, and `andaru.recovery=1` weakens nothing beyond that.
