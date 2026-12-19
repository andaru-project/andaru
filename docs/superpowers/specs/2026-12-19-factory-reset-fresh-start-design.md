# A factory reset that is a fresh installation

Status: accepted on 2026-12-19.
Issue: [#688](https://github.com/andaru-project/andaru/issues/688).
Replaces how the reset works in the designs of [2026-11-15](2026-11-15-factory-reset-design.md) and
[2026-11-17](2026-11-17-factory-reset-data-design.md), and the part of
[#681](https://github.com/andaru-project/andaru/issues/681) that deletes logs. A data partition of its own for
`/var/lib/andaru`, which the design of 2026-11-17 left room for, is dropped.

## Decision

A factory reset no longer cleans the running system. It installs the booted image a second time, beside the old
installation, and restarts into it:

1. **Prepare**, while the box runs as before: create a new ostree stateroot, which has an empty `/var`; put one file in
   it, the install seed; deploy the booted image there with the image's own `/etc`.
2. **Switch**: the last act of that deployment replaces the bootloader's entries. This is the point of no return.
3. **Restart.** The box finds an install seed, as after the ISO's installer, and the code of the first boot does the
   rest: it creates `admin`, applies the management LAN and confirms it.
4. **Delete** the old installation, once the management LAN is confirmed: its deployments, its `/var`, its kernel.

What is kept is therefore a list, the seed's content and the kernel arguments named below. Anything else is gone
because nobody copied it, and a program that starts to keep state later needs no change here.

A prototype of these steps, a shell script using the image's `ostree`, was run in VMs on the image of `1af9ebbb`, with
SELinux enforcing, on EFI and on BIOS. Preparing took 10 to 26 seconds there, and will take minutes on a slow disk.
After a hard reset of the VM right after the switch, the web interface answered 39 seconds later, and `admin` signed in
with the new password. No code of Andaru was changed for it.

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
| `/boot`, the EFI partition, `/sysroot` outside `ostree/deploy` | boot programs; nothing of the gate's steps beyond kernels and their entries | Kept, with what was put there by hand, such as a GRUB password in `/boot/grub2/user.cfg`: the box cannot boot without them, and they are mounted read-only |

After the prototype's reset, the box had no file in `/var` or `/etc` that a new box lacks. A planted unit, cron job,
account, container volume, image and shell history were all gone. Only files planted in `/boot` and at the top of
`/sysroot` stayed, where nothing of the box writes.

What surprised:

- **A box installed from the ISO carries leftovers of Fedora CoreOS's own first boot**: the account `core` with a home,
  Ignition's preset and result files. A reset box has none of them.
- **The reset's boot is the first one that systemd sees as a first boot.** An installed box takes its machine ID over
  from Fedora CoreOS. A new stateroot has none, so systemd applies the presets, and `10-andaru.preset` lacked
  `andaru-update-check.timer`: the box came back with its daily update check disabled. The preset now enables it.
- **`/boot` (350 MB) has room for two kernels, not three**, and a stateroot has a copy of its own, 137 MB, even of the
  same kernel. With two already there, the deployment failed with `No space left on device`. The old installation was
  untouched by that and booted again.
- **`ostree admin undeploy` and `ostree admin cleanup` leave the old stateroot's kernel in `/boot`** when the new one has
  the same kernel. It must be removed by name, or the next update does not fit.
- **A cut while the kernel is copied leaves the new stateroot's kernel in `/boot`**, for the same reason, and an
  immutable deployment that `rm` cannot delete. Every later attempt then failed with `No space left on device`. After
  `ostree admin cleanup`, and with the kernel removed by name, the next attempt worked. An update cut at the same point
  needs nothing: its kernel has another checksum, and staging the next update removed it.
- **`andaru ctl management` needs a saved management segment.** On a box without a configuration it ends with `no
  management segment is saved`, so it cannot give a LAN to a box that came back without one.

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

**Checks, before anything changes.** Authorization, the password policy, the DHCP range against the LAN, and:

- **The LAN.** It is `last-lan`, or else `first`, or else the LAN closure of the confirmed generation. When none can be
  read, the web interface refuses, and names the console. The console asks for the port, the address and the DHCP range
  instead, with the questions of `andaru ctl management`, so the box always comes back on a LAN.
- **The seed.** It is read, turned into a configuration and validated by the code that will do so after the restart,
  which is the same image's. Nothing is left to refuse after the point of no return.
- **Packages layered by hand.** `bootc status` calls such a box `incompatible`. The reset refuses, and says to remove
  them (`rpm-ostree reset`): it would install the layered system again, not the image.
- **Free space**: 200 MB on the root file system, and the size of the kernel and its initramfs in `/boot`, where the
  directories that step 1 below deletes count as free: a box without the room is refused before it loses its previous
  image. The message says what to free. The deployment itself needs about 15 MB, but `auditd` suspends its log below
  50 MB.
- **Kernel arguments.** Those that the reset will drop are listed, and the dialog and the console show them before the
  confirmation.

The update lock is taken, so that no update is staged meanwhile. The wait for an idle box goes: an apply in progress is
in the old installation.

**Prepare**, `andaru realize factory-reset` in a transient unit, with `/sysroot` and `/boot` writable in its own mount
namespace only:

1. Make room, and delete what an interrupted attempt left: drop the staged update and the previous image
   (`rpm-ostree cleanup -p -r`) and every other deployment but the booted one; `ostree admin cleanup`; then every
   stateroot without a deployment, and every directory in `/boot/ostree` that no boot entry names.
2. `ostree admin stateroot-init andaru`, or `andaru-2` when the box runs from `andaru`. Write
   `var/andaru-install/install-seed.json` (mode 0600) in it; sync.
3. `ostree admin deploy --stateroot=… --no-merge --origin-file=<the booted one's> --karg-append=… <booted commit>`.
   It labels the new `/var`, then swaps the bootloader's entries in one step.

The unit has the type `notify`. It reports that it is ready after the switch, which is when `systemd-run` returns and the
engine answers, and restarts the box 5 seconds later. One process thus holds the update lock from the checks until the
box is down, and the restart comes even if the engine or the console session has gone. Nothing limits the unit's time:
ending it inside the kernel copy would only cost an attempt.

**The seed** is the installer's, version 1 ([docs](../../dev/install-seed.md)), with two new parts: `lan`, the kept LAN's
closure, in place of `management`, because a management interface can be a VLAN, a bridge or a bond; and `reset`, who
asked, from where, when, and whether a backup was written. A LAN typed on the console goes into `management`, as the
installer's does. The engine saves a `lan` as the reset does today (`config.KeptDeclaration`), then applies and confirms
it as any seed. With `reset`, it also writes the `factory_reset.started` event into the new audit store, and the console
says that the reset is done rather than that the install settings are live.

**Delete**, `andaru realize factory-reset-cleanup` in a transient unit. The engine starts it when the seed's apply is
confirmed, and at each of its starts after that while another stateroot is there. It takes the update lock and:

1. Proves which installation runs: the stateroot in the kernel's `ostree=` argument is the one `ostree admin status`
   marks as booted, and that deployment is the default one. If not, it stops and deletes nothing.
2. Builds the list of the other stateroots, and deletes that list: their deployments (`ostree admin undeploy`), their
   directories, and the directories in `/boot/ostree` that no boot entry names.
3. Resumes `auditd` (`auditctl --signal resume`), which does not do so by itself if the disk was nearly full.

It took 12 to 28 seconds. A deletion that was cut or failed runs again at the engine's next start, as does one for the
leftovers of an attempt that never reached the switch. `andaru-install-cleanup.service` stays as it is: it runs before
the LAN is confirmed, so the deletion cannot be a part of it.

**If the LAN is never confirmed**, the old installation stays, with its password and its secrets on the disk. It also
stays in the boot menu on the console, which is the way back: started from there it is the complete old box, and, not
being the default, it deletes nothing. A new reset from there starts over.

## What stays true

| | How |
| --- | --- |
| Started from the web interface alone, it ends on the management LAN with the new password working | The seed brings both, through the code that every installation uses |
| A failure before the point of no return deleted nothing | The old installation is only read. One exception: the previous image, and a staged update, go first, to make room in `/boot`. They hold no settings or data, and the checks have passed by then |
| Cut at any point, it goes on, and ends in the same state | Before the switch, the box boots as it was and the reset has not happened; it can be asked for again. After it, the new one is complete. Over ten cuts, on EFI and BIOS, gave one or the other, each time whole. The seed's steps ([#493](https://github.com/andaru-project/andaru/issues/493)) and the deletion each resume |
| Never open | Until the switch, the old filter stays. The new installation boots as an installed one does: the factory filter before networkd, no SSH, the web interface only once the LAN is confirmed |
| No default password | The seed holds the hashes of the new one. It is readable by root only, and no log has them |
| SELinux | Enforcing throughout. `ostree` labels the new tree, the seed included, and the fresh box's and the reset box's labels were the same |

## Decisions

- **Restart:** always part of a reset. The console's question about it goes.
- **Backup from the console:** deleting the old `/var` deletes a backup in it. So the console refuses a path on the
  device of `/var` or `/boot`, or on a file system in memory, and says to mount a USB disk or to download the backup in
  the web interface. A USB disk's directory with nothing mounted on it is on the device of `/var`, so it is refused too.
- **Web interface:** the answer comes after the switch, so every failure is said in the dialog. A lost connection while
  the request runs means that the box may be restarting, not that the reset failed. Then a page says that the box
  restarts and links to its IP address, not to a name: browsers remember that a name was served with a trusted
  certificate (`Strict-Transport-Security`) and then allow no exception for the new one. The page says that the browser
  will warn of a new certificate, whose fingerprint the console shows. It does not wait for the box: a browser refuses
  to ask a server whose certificate it does not know.
- **Machine ID, SSH host keys, web certificate:** new. An SSH client warns, as for a new box. Kea's server ID and the
  DHCP client ID are new as well, so a provider may give the WAN another address. Kea's leases are gone, so for one lease
  time it can offer an address that a client still uses.
- **`admin`:** a new account with the new password, for the web and the console, and an empty home.
- **Update channel and key:** the origin, which names image and channel, belongs to the installed image and is
  kept. The key is the image's. A key replaced by hand goes.
- **Kernel arguments kept**, by name: `root`, `rootflags`, `rootfstype`, `rw`, `boot`, `rd.luks.*`, `rd.md.*`,
  `rd.lvm.*`, `rd.dm.*`, `rd.auto` and `rd.driver.pre`, to find the disk; `console`, to reach the box;
  `ignition.platform.id` and `mitigations`, which every installed box has. They are read from the booted deployment's
  boot entry, not from `/proc/cmdline`, which also has what was typed once at the boot menu. Others go: `enforcing=0` or
  `rd.break` must not outlive a reset. One set by hand because the hardware needs it goes as well, which is why the
  list is shown first. `ostree=` and Ignition's `$ignition_firstboot` are the system's own and are not shown.
- **Rollback:** impossible. No deployment of the old stateroot is left. Until the deletion, seconds after the LAN
  is confirmed, the boot menu on the console still lists it, by its stateroot's name.
- **Swap and other partitions:** the box has no swap, and no other partition holds state. A disk mounted by hand is
  left alone, but the unit or line in `/etc` that mounted it goes.
- **Crash records in the firmware** need no step. Fedora's kernel writes none by default (`efi_pstore.pstore_disable`),
  and with that turned on, `systemd-pstore` had moved them into the old `/var` at the next boot.
- **The record of the reset:** the `factory_reset.started` event in the new audit store, with who asked. The seed's
  `setup.completed` ends it. `recovery.completed` goes.
- **Erasing:** files are deleted, not overwritten, as before.

## What goes away

- In `internal/reset`: the journal and its phases, the marker, the request file, stopping and starting units, the wipe,
  the deletion of logs, `fresh`, `applyLastLAN`, rolling back, and abort. What stays is the check for a running apply,
  which updates use. About 1,200 lines of code become 200,
  and most of the 1,400 lines of tests go.
- What was there for a data partition: `WantsMountsFor=/var/lib/andaru` in `andaru-network-boot.service` with its
  comment, and the mentions in the code and in [core-api.md](../../dev/core-api.md).
- `andaru-factory-reset.service`; the fence in `andaru realize` and the engine's checks for an active reset.
- `andaru ctl factory-reset status` and `abort`: before the switch there is nothing to abort, after it the box restarts.
- The message keys and the parts of [core-api.md](../../dev/core-api.md) that describe these.

## Slices

1. **The preset** enables `andaru-update-check.timer`, and a test holds the preset to the units the Containerfile
   enables, both ways. Done with this design.
2. **The seed carries a kept LAN and a reset's record.** `internal/config`, `internal/engine`, `install-seed.md`. About
   200 lines, and 200 of tests. Nothing writes such a seed yet.
3. **The reset installs afresh.** The checks, prepare, delete, the console command, the API, the removals above, and the
   gate's step. About 380 new lines and 1,100 fewer, tests aside. Run once by hand on BIOS.
4. **The web interface**: the dialog's text, with what is kept and the kernel arguments that go, the page after it,
   with a second opinion on the screens. About 100 lines.

**The gate.** At the first boot it records the paths in `/var` and the changes in `/etc`. Before the reset it plants a
file in each group of the table, with the gate's add-on given an image and storage. After the reset it checks that:

- no planted file, and no path in `/var` or change in `/etc` is there that the first record lacks, save a short list of
  named ones;
- there is one deployment, one stateroot and one kernel, though the box had a previous image to roll back to;
- the units that run are those of the first boot, none has failed, and no SELinux denial is logged;
- the LAN is confirmed, the new password works and the old one does not.

A second run cuts the power inside the kernel copy, resets again, and cuts it right after the switch.

## Ruled out for now

**The new certificate's fingerprint on the page after a reset.** An administrator without a console accepts the new
certificate unseen, as after an installation. Prepare could make the certificate and show its fingerprint over the old,
trusted connection. That is about 40 lines, and can be added later.

## Not checked

- A seed with `lan` and the questions on the console: they need code that does not exist yet.
- A cut during the deletion. Its steps can each be repeated.
- Writes that a real disk loses at a power cut: the cuts ended the VM, which keeps what the guest had written.
- aarch64, and real hardware.
