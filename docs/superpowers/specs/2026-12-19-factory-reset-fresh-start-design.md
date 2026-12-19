# A factory reset that is a fresh installation

Status: proposed on 2026-12-19.
Issue: [#688](https://github.com/andaru-project/andaru/issues/688).
Replaces how the reset works in the designs of [2026-11-15](2026-11-15-factory-reset-design.md) and
[2026-11-17](2026-11-17-factory-reset-data-design.md), and the part of
[#681](https://github.com/andaru-project/andaru/issues/681) that deletes logs.

## Decision

A factory reset no longer cleans the running system. It installs the booted image a second time, beside the old
installation, and restarts into it:

1. **Prepare**, while the box runs as before: create a new ostree stateroot, which has an empty `/var`; put one file in
   it, the install seed; deploy the booted image there with the image's own `/etc`.
2. **Switch**: the last act of that deployment replaces the bootloader's entries. This is the point of no return.
3. **Restart.** The box finds an install seed, as after the ISO's installer, and the code of the first boot does the
   rest: it creates `admin`, applies the management LAN and confirms it.
4. **Delete** the old installation, once the engine runs: its deployments, its `/var`, its kernel.

What is kept is therefore a list, the seed's content and the kernel arguments named below. Anything else is gone
because nobody copied it, and a program that starts to keep state later needs no change here.

A prototype of these steps, a shell script using the image's `ostree`, was run in VMs on the image of `1af9ebbb`, with
SELinux enforcing. Preparing took 10 to 20 seconds. After a hard reset of the VM right after the switch, the web
interface answered 39 seconds later, and `admin` signed in with the new password. No code of Andaru was changed for it.

## What is on a box

Two listings were compared (`find /var /boot`, `ostree admin config-diff`, `bootc status`, SHA-256 of all of `/etc`): the
box after its first boot, and the same box after the install gate's steps (the services' configuration, an update, a
rollback), with an add-on running with storage, and files planted by hand.

| Group | Found | Verdict |
| --- | --- | --- |
| Andaru's state | `/var/lib/andaru`, `-kept`, `-sync`, `/var/cache/andaru-outbound` | Deleted. The management LAN goes into the seed |
| Add-ons | `/var/lib/andaru-addons` (storage, and each user's Podman images), root's `/var/lib/containers`, the users in `/etc/passwd`, `/etc/subuid`, `/etc/subgid` | Deleted |
| Services' state | Kea's leases and its DHCPv6 server ID, rsyslog's queues, chrony's drift, systemd's timers and random seed | Deleted; each service makes its own again |
| Logs and dumps | `/var/log`, the journals, `/var/lib/systemd/coredump` and `pstore`, `/var/crash`, `lastlog` | Deleted. `dmesg` ends with the restart |
| Homes | `/var/home/*`, `/var/roothome`, shell histories and SSH keys included | Deleted; `systemd-tmpfiles` makes those of `admin` and root |
| Places for an administrator | `/var/opt`, `srv`, `usrlocal`, `mnt`, `spool`, `tmp` | Deleted |
| Identity in `/etc` | machine ID, SSH host keys, web certificate and key | Deleted; made at the first boot |
| Other changes in `/etc` | units, cron jobs, sudoers, sysctl, host name, time zone, hosts, accounts, registries, the update key | Deleted; `/etc` is the image's |
| Deployments | a staged update, the previous image | Deleted |
| The image, and which image and channel the box follows | ostree's repository; the deployment's origin file | Kept: it is the installed system |
| `/boot`, the EFI partition, `/sysroot` outside `ostree/deploy` | boot programs; nothing of the gate's steps beyond kernels and their entries | Kept: the box cannot boot without them, and both are mounted read-only |

After the prototype's reset, the box had no file in `/var` or `/etc` that a new box lacks. A planted unit, cron job,
account, container volume, image and shell history were all gone. Only files planted in `/boot` and at the top of
`/sysroot` stayed, where nothing of the box writes.

What surprised:

- **A box installed from the ISO carries leftovers of Fedora CoreOS's own first boot**: the account `core` with a home,
  Ignition's preset and result files. A reset box has none of them.
- **The reset's boot is the first one that systemd sees as a first boot.** An installed box takes its machine ID over
  from Fedora CoreOS. A new stateroot has none, so systemd applies the presets, and `10-andaru.preset` lacks
  `andaru-update-check.timer`: the box came back with its daily update check disabled. Slice 1 fixes that.
- **`/boot` (350 MB) has room for two kernels, not three**, and a stateroot has a copy of its own, 137 MB, even of the
  same kernel. With two already there, the deployment failed with `No space left on device`. The old installation was
  untouched by that and booted again.
- **`ostree admin undeploy` and `ostree admin cleanup` leave the old stateroot's kernel in `/boot`** when the new one has
  the same kernel. It must be removed by name, or the next update does not fit.

## The ways compared

| | What it cannot do | How it fails | Code of ours |
| --- | --- | --- | --- |
| **`ostree admin` into a new stateroot** (recommended) | Remove the old stateroot: three commands more | Before the switch: an error, while the box runs on. After it: the new installation is complete | About 350 lines, and some 1,100 fewer |
| `bootc install reset --experimental` | The same. It also drops `mitigations=auto,nosmt` and other arguments a new box has | It stages: the switch runs during shutdown, where an error reaches nobody. `--stateroot NAME` failed here (`No such stateroot`); only its own name worked | The same |
| systemd's `factory-reset.target` | Anything for our layout: it erases partitions that `systemd-repart` marks, and `/var` shares one with the image | – | All of it |
| `systemd-tmpfiles --purge` | Find what no `tmpfiles.d` line names, which is the point of the issue | Silently incomplete | A list to maintain |
| Clear all but a list, early in the boot | Give a new `/etc` without copying `/usr/etc` ourselves | A cut leaves a half-empty tree that has to boot far enough to go on | A journal, a walker, an early unit, SELinux labels |
| Today's order, extended | Files in use, and everything nobody listed | As today: seven phases to resume | Today's 1,200 lines and more |

The first two are one mechanism. Calling `ostree` directly, with commands that are not experimental, gives an error
while the administrator can still read it, and full choice of the kernel arguments. If `bootc install reset` becomes
stable, it can take the place of two commands.

Taken from others:

- From [bootc](https://cgwalters.github.io/bootc/experimental-install-reset.html): the new stateroot, and how the old
  one is removed. Red Hat documents
  [the same for RHEL](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_image_mode_for_rhel_to_build_deploy_and_manage_operating_systems/managing-rhel-bootc-images),
  as a technology preview.
- From [Flatcar's `flatcar-reset`](https://github.com/flatcar/init): listing what is kept, not what is deleted.
- From [systemd](https://systemd.io/FACTORY_RESET): a reset is asked for in one boot and is in force in the next. Its
  own tooling works on partitions, which this disk layout does not have.

## The steps

**Checks, before anything changes.** Those of today: authorization, password policy, the DHCP range against the kept
LAN. The kept LAN is `last-lan`, or `first` when that one is missing or cannot be read. With neither the reset is
refused, saying to install again: the box would come back with nobody able to reach it. The update lock is taken, so no
update is staged meanwhile. The wait for an idle box goes: an apply in progress is in the old installation.

**Prepare**, `andaru realize factory-reset` in a transient unit, with `/sysroot` and `/boot` writable in its own mount
namespace only:

1. Delete what an earlier, interrupted attempt left: every stateroot that has no deployment.
2. Drop the staged update and the previous image (`rpm-ostree cleanup -p -r`), to make room in `/boot`.
3. `ostree admin stateroot-init andaru-<random>`; write `var/andaru-install/install-seed.json` (mode 0600) in it; sync.
4. `ostree admin deploy --stateroot=… --no-merge --origin-file=<the booted one's> --karg-append=… <booted commit>`. It
   labels the new `/var`, then swaps the bootloader's entries in one step.
5. `systemctl reboot`.

**The seed** is the installer's, version 1 ([docs](../../dev/install-seed.md)), with two new parts: `lan`, the kept LAN's
closure, in place of `management`, because a management interface can be a VLAN, a bridge or a bond; and `reset`, who
asked, from where, when, and whether a backup was written. The engine saves a `lan` as the reset does today
(`config.KeptDeclaration`), then applies and confirms it as any seed. It also writes the `factory_reset.started` event
into the new audit store.

**Delete**, in `andaru-install-cleanup.service`, which already removes the installer's leftovers once the engine runs:
undeploy every deployment of another stateroot, delete those stateroots, delete their kernels in `/boot/ostree`.
`/var/andaru-install` goes last, so a deletion that was cut or failed runs again at the next boot.

## What stays true

| | How |
| --- | --- |
| Started from the web interface alone, it ends on the management LAN with the new password working | The seed brings both, through the code that every installation uses |
| A failure before the point of no return deleted nothing | The old installation is only read. One exception: the previous image, and a staged update, go first. They hold no settings or data |
| Cut at any point, it goes on, and ends in the same state | Before the switch, the box boots as it was and the reset has not happened: cut after 4 and 7 seconds, it came up on the old installation. After it, the new one is complete. The seed's steps ([#493](https://github.com/andaru-project/andaru/issues/493)) and the deletion each resume |
| Never open | Until the switch, the old filter stays. The new installation boots as an installed one does: the factory filter before networkd, no SSH, the web interface only once the LAN is confirmed |
| No default password | The seed holds the hashes of the new one. It is readable by root only, and no log has them |
| The data partition | See below |
| SELinux | Enforcing throughout. `ostree` labels the new tree, the seed included, and the fresh box's and the reset box's labels were the same |

**A data partition** at `/var/lib/andaru` was foreseen for an operator to mount. The installer makes none, and the line
in `/etc` that mounts it goes with the rest. Deleting the old stateroot would leave its content. So prepare notes the
UUID of a filesystem mounted at `/var/lib/andaru` or `/var/lib/andaru-addons` next to the seed, and the deletion mounts
it privately, empties it and unmounts it. If it is absent, that is logged and tried again at the next boot. The UUID
does what the marker `.andaru-reset` did: an empty directory is never taken for the partition. The check that the
state directory holds Andaru's state stays, so a reset does not start without its mount. Other mounts, such as a USB disk
with backups, are left alone.

## Decisions

- **Restart:** always part of a reset. The console's question about it goes.
- **Web interface:** the answer comes after the switch (10 to 20 seconds), so every failure is said in the dialog. Then a
  page says that the box restarts, names its address, and says that the browser will warn of a new certificate, whose
  fingerprint the console shows. It does not wait for the box: a browser refuses to ask a server whose certificate it
  does not know.
- **Machine ID, SSH host keys, web certificate:** new. An SSH client warns, as for a new box. Kea's server ID and the
  DHCP client ID are new as well, so a provider may give the WAN another address.
- **`admin`:** a new account with the new password, for the web and the console, and an empty home.
- **Update channel and key:** the origin, which names image and channel, belongs to the installed image and is
  kept. The key is the image's. A key replaced by hand goes.
- **Kernel arguments kept:** `root`, `rootflags`, `rootfstype`, `rw`, `boot` and `rd.*`, to find the disk; `console`, to
  reach the box; `ignition.platform.id` and `mitigations`, which every installed box has. Others go: the installer's own
  system booted without them, and one like `enforcing=0` must not outlive a reset.
- **Rollback:** impossible. No deployment of the old stateroot is left. Until the deletion, seconds after the engine's
  start, the boot menu on the console still lists it.
- **Swap and other partitions:** the box has no swap, and no other partition holds state.
- **The record of the reset:** the `factory_reset.started` event in the new audit store, with who asked. The seed's
  `setup.completed` ends it. `recovery.completed` goes.
- **Erasing:** files are deleted, not overwritten, as before.

## What goes away

- In `internal/reset`: the journal and its phases, the marker, the request file, stopping and starting units, the wipe,
  the deletion of logs, `fresh`, `applyLastLAN`, rolling back, and abort. What stays is the check for a running apply,
  which updates use. About 1,200 lines of code become 200,
  and most of the 1,400 lines of tests go.
- `andaru-factory-reset.service`; the fence in `andaru realize` and the engine's checks for an active reset.
- `andaru ctl factory-reset status` and `abort`: before the switch there is nothing to abort, after it the box restarts.
- The message keys and the parts of [core-api.md](../../dev/core-api.md) that describe these.

## Slices

1. **The preset** enables `andaru-update-check.timer`, and a test holds the preset to the units the Containerfile
   enables. About 30 lines. It stands on its own.
2. **The seed carries a kept LAN and a reset's record.** `internal/config`, `internal/engine`, `install-seed.md`. About
   200 lines, and 200 of tests. Nothing writes such a seed yet.
3. **The reset installs afresh.** Prepare, delete, the data partition, the console command, the API, the removals above,
   and the gate's step. About 350 new lines and 1,100 fewer, tests aside.
4. **The web interface**: the dialog's text, the page after it, with a second opinion on the screens. About 100 lines.

**The gate.** At the first boot it records the paths in `/var` and the changes in `/etc`. Before the reset it plants a
file in each group of the table, with the gate's add-on given an image and storage. After the reset it checks that:

- no planted file, and no path in `/var` or change in `/etc` is there that the first record lacks, save a short list of
  named ones;
- there is one deployment, one stateroot and one kernel;
- the units that run are those of the first boot, none has failed, and no SELinux denial is logged;
- the LAN is confirmed, the new password works and the old one does not.

A second run cuts the power right after the switch.

## Questions for the owner

1. **Is a data partition still wanted?** Nothing creates or documents one for the appliance. Recommended: no; drop it,
   and about 60 lines of slice 3 with it. Until that is decided, the design empties it and does not mount it again.
2. **Shall the page after a reset show the new certificate's fingerprint?** An administrator without a console accepts
   the new certificate unseen, as after an installation. Prepare could make the certificate and show its fingerprint
   over the old, trusted connection. Recommended: not now; it is about 40 lines, and can be added later.

## Not checked

- A seed with `lan`, the data partition, and a cut during the deletion: they need code that does not exist yet.
- An update from the registry after a reset. A new deployment in the new stateroot, with a restart into it, worked.
- An old and a new image with different kernels, BIOS boot, aarch64, and real hardware.
