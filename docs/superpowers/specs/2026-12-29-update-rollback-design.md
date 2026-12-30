# Going back automatically after a failed update

Status: approved on 2026-12-29.
Issue: [#712](https://github.com/andaru-project/andaru/issues/712).
Amends the decision of 2026-11-23 in [#121](https://github.com/andaru-project/andaru/issues/121), that no snapshot of the
stores is planned: there is one now, for the automatic rollback only. Replaces, in the
[factory reset design](2026-12-19-factory-reset-fresh-start-design.md), the decision against a partition for the data.

## Decision

The first boot into an image that this box has never run well is a **trial**:

1. Before anything of Andaru starts, the box takes a **snapshot** of its state.
2. A check outside the engine watches the new image. It has 10 minutes to be healthy.
3. **Healthy:** the image joins the list of those that passed, and the snapshot is deleted. The update is done.
4. **Not healthy:** the box restarts into the previous image, and before anything of Andaru starts there, the snapshot
   takes the place of the state. The administrator is told which version failed and why.

It needs an image to go back to: until a new box, or one after a factory reset, has passed its first check, the check
only takes note. There is one snapshot at most, and only a trial makes one. A rollback that the administrator asks for
later stays as it is today: it changes the image and not the state, and what comes of that is theirs to judge (owner,
2026-12-29).

## Why the state must go back too

The image is immutable, and `bootc rollback` brings the previous one back whole, with its own `/etc`. `/var` is shared
by both images, so what the new one wrote there stays:

| State | Can the previous Andaru read what the new one left? |
| --- | --- |
| Settings (`config.db`) | Mostly: it opens the newest saved version whose format it knows (#158) |
| Accounts, audit log (`identity.db`, `audit.db`) | No: it refuses a layout it does not know, and the engine does not start |
| Secrets, notifications, the event bus, generations | Not promised |
| pfBlockerNG's and the add-ons' data | Not promised, and not ours to promise |

Without the snapshot, a rollback could exchange an engine that does not start for another one.

## The disk

The state gets a partition of its own, and the installer asks for its file system (owner, 2026-12-29): **XFS**, the
default, or **btrfs**.

| Partition | File system | Holds |
| --- | --- | --- |
| root | XFS, 12 GiB | The images. One takes 1.6 GiB, and a box has two or three. The size is final: the next partition follows, and XFS cannot shrink |
| `andaru-var` | XFS or btrfs, the rest of the disk | `/var` |

An installation needs a disk of 24 GB, up from 8, and 32 GB or more is recommended (owner, 2026-12-29). `/boot` and the EFI partition stay as they are.

**One directory for the state.** Everything a rollback must put back is in `/var/lib/andaru`:

| Directory | Now |
| --- | --- |
| `/var/lib/andaru/engine` | `/var/lib/andaru`, with the prefix files that some programs name by their full path |
| `/var/lib/andaru/sync` | `/var/lib/andaru-sync` |
| `/var/lib/andaru/pfblockerng` | `/var/lib/pfblockerng` |
| `/var/lib/andaru/addons/<slug>` | `/var/lib/andaru-addons/<slug>`: an add-on's storage, and the images of its user |
| `/var/lib/andaru/containers` | `/var/lib/containers`: the images of the add-ons with system access |

The images are inside, though they could be downloaded again: the state says which images are there, a unit never
downloads one, and a new Podman may change the database that lies beside them. Put back together, the three always
agree, also without the internet.

A new add-on or a new program of Andaru is covered by being there; no list has to name it. The top directory lets other
users pass through (0711), and each directory below keeps the owner and the mode it has now.

**Outside it**, in `/var/lib`:

- `andaru-kept`, the LAN that a damaged state is brought back with. It is there to outlast the state, and it changes
  only with a saved or confirmed LAN, which a trial refuses;
- `andaru-update`, the record of the updates and the snapshot. What the engine has in `update/` moves there.

**`/var` follows the installation.** The factory reset relies on each installation (ostree stateroot) having its own
`/var`. So each has a directory of its name at the top of the partition. A small systemd generator in the image reads
the stateroot from the kernel's `ostree=` argument and mounts that directory (`X-mount.subdir=`, on both file systems).
The bootloader's entry thus still decides on the image and its `/var` in one step. ostree writes a `var.mount` of its
own, which would hide a unit in `/usr`; one from a generator's early directory goes before both.

**The installer** writes Fedora CoreOS as today, grows the root partition to 12 GiB instead of to the end of the disk,
makes the second partition with the chosen file system and the installation's directory, and puts the archive and the
seed there. The Ignition file mounts it for the one boot that has no generator yet. An unattended installation names the
file system with the kernel argument `andaru.fs=`, and gets XFS without one.

**The factory reset** keeps the file system. It checks that the partition has room for a new installation's first state
beside the old one, as it does for `/boot` and the images, and refuses before it changes anything. It makes the new
stateroot, then its directory on the partition, labels it and writes the seed there, and only then deploys, which
switches. The deletion afterwards takes the old directory first and the stateroot's own last, since that one is what
tells a later start that something is left to delete. A name is used again only when neither is there.

The console refuses a backup path that the reset deletes. It compares devices with `/var` today, which `/etc` then no
longer shares, and a btrfs subvolume has a device number of its own. So it refuses every path on the root file system
and on the partition `andaru-var`, besides those it refuses today.

**If the partition cannot be mounted**, the boot stops in systemd's emergency mode, with the network closed, as it does
today when the root file system is damaged. The console is the way in. A failure of the early unit below ends the same
way.

### The two file systems

They differ in two commands: how the snapshot is made, and that on btrfs `/var/lib/andaru` is a subvolume. That
subvolume is made by the installer, the reset and the early unit; `systemd-tmpfiles` would make a plain directory, as
the root file system is not btrfs. All else, the mount, the way back and the deletions, is the same code.

| | XFS (default) | btrfs |
| --- | --- | --- |
| Making the snapshot | A copy of each file that shares its blocks: 11 s for 100,000 files | One step: under 0.1 s |
| Putting it back | One exchange | The same |
| 4 KB written in place and synced | 4 KB to the disk | 146 KB (73 KB with copy-on-write off) |
| A small SQLite commit | 12 KB to the disk | 161 KB (80 KB with copy-on-write off) |
| A consistent copy while programs write | No | Yes |
| Damaged data | Not noticed | Found by checksums, except with copy-on-write off |

Measured on 2026-12-29 with the tools of Fedora CoreOS 45. The writes are the reason for the default: a database that
commits once a second writes about 1 GB a day on XFS and 14 GB on btrfs, and a VM on storage that copies on write adds
its own share to both. The installer says so in a sentence beside the choice.

For btrfs the installer then shows its most used options on one screen, where Enter goes on with the defaults (owner,
2026-12-29). There are no others, and none for XFS.

| Option | Default | Others | Mount option |
| --- | --- | --- | --- |
| Compression | `zstd` | `lzo`, `off` | `compress=` |
| Record access times | off | on, the kernel's default (`relatime`) | `noatime` when off |
| Automatic defragmentation, which writes more to the disk | off | on | `autodefrag` when on |

The generator needs them before `/var` is mounted, so they are kernel arguments of the installed box: `andaru.fs=btrfs`,
`andaru.btrfs.compress=`, `andaru.btrfs.atime=` and `andaru.btrfs.autodefrag=`. An update keeps them as it keeps all
kernel arguments, and the factory reset carries them over. An unattended installation names them with the same arguments
beside `andaru.fs=btrfs`; the installer refuses an unknown value, and any of them without it. The generator takes known
values only and never passes text through to the mount: for anything else it takes the default, as a boot must not fail
over an option. The archive and the seed are written with the chosen options; the one boot of stock Fedora CoreOS, which
has no generator, mounts with none.

btrfs is there for snapshots of single add-ons on a running box, which are not part of this design. On XFS such an
add-on would be stopped for the copy. A file system cannot be changed later without a new installation.

What was tried: in a VM with stock Fedora CoreOS and SELinux enforcing, `/var` came up through the generator, on XFS as
written here and on btrfs with the `subvol=` option; the option above was then tried on btrfs outside a VM. The
installer, the reset and add-ons under their own users were not part of it.

ZFS was not considered further: Fedora's kernel has no module for it, and the [appliance image
design](2026-11-18-appliance-image-design.md) decided against the image that builds one.

## The trial

**Which boot is one.** The box keeps a list of the deployments that passed the check. A deployment that is not in it is
checked:

- If one of this installation that passed is still on the disk, the boot is a trial, with a snapshot and a way back.
- If none is, as on a new box or after a factory reset, the check runs without a snapshot and undoes nothing. It only
  puts the deployment on the list once it is healthy, which protects the next update, and is repeated until then.

It follows that a rollback to an image that passed before is no trial, one to an image that never passed is, and that an update started on
the console with `bootc upgrade` is one.

A deployment is named by its stateroot, commit and serial, as the factory reset names them. The kernel's `ostree=`
argument is only a link to it, which changes when boot entries are written again, so the link is followed.

**The record** is in `/var/lib/andaru-update/`, outside everything the snapshot covers: the list; the trial, with the
image it came from, the image on trial, the number of its boots, its phase and the last result of each check; and the
last update that was undone. A factory reset starts with an empty `/var`, so neither the record nor a snapshot outlives
one.

It is one file, replaced as a whole and synced. A trial that ends well is thus one step: the image joins the list and
the trial goes, and the snapshot is a leftover from then on. Images that are no longer on the disk leave the list.

**An early unit**, `andaru-update-state.service`, compares the record with the booted deployment before anything writes
to what the snapshot covers. A snapshot that no trial names is a leftover, of a trial that ended or of a cut before the
record was written, and goes first. Then the first row that fits applies:

| Finds | Does |
| --- | --- |
| The record says that the state is being put back | Finishes that and ends the trial, whichever image is booted, then starts this table again |
| A trial, and an image that passed | The new image was left without a result: makes the booted image the default one if it is not, then notes that the state is being put back, puts the snapshot back, records the update as undone, and ends the trial |
| No trial, and an image that passed | Nothing |
| No trial, and none on the disk that passed | Nothing: the check runs without a snapshot |
| No trial, and an image that has not passed | Takes the snapshot, then records the trial |
| A trial, and the image on trial, at its second or third boot | Keeps the snapshot it has; never takes a new one. Makes the booted image the default one, which a failed check may have changed |
| The same, at its fourth boot | Goes back at once: the image does not get as far as a result |
| A trial, and a third image that has not passed, installed on the console meanwhile | It becomes the image on trial, and the default one. The snapshot stays the one of the last image that passed |

So the way back does not depend on how the box got there: through the check, through the boot menu on the console, or
through `bootc rollback` during a trial. The state is put back by an image that is known to work, while none of its
services runs. The failing image only has to restart the box.

The unit is a shell script and does not use Andaru's program, as that program may be what is broken. It runs after
`/var` is mounted and before `systemd-tmpfiles-setup.service` and networkd. For an image that passed and has nothing to
put back it only reads the record and ends what the boot loader counted ([below](#a-kernel-that-does-not-start)); a
record that is damaged stops the boot, as it may say that the state is half put back. When the unit fails on an image
that has not passed, the box goes back as after a failed check. When that is not possible either, or it fails while it puts the state back, the boot stops in emergency
mode, as for a file system that cannot be mounted: an ordering alone would let networkd start without the filter.

**The check**, `andaru-update-trial.service`, holds the update lock from start to end of a trial. When it fails in a trial, for
whatever reason, its `OnFailure=` unit makes the image that the trial came from the default one (`ostree admin
set-default`) and restarts the box. That unit is a few lines of shell as well: an `andaru` that cannot even start, or a
check that hangs until its time is up, ends the same way. It finds that image by its name in the record and checks
afterwards that it is the default. `bootc rollback` takes no target: with a third image on the disk it could choose one
that never passed, a second call takes the first one back, and it has failed after the exchange was done
([bootc#2687](https://github.com/bootc-dev/bootc/issues/2687)).

If no image that passed is on the disk any more, as after an installation on the console during a trial, there is no way
back. The trial then ends as failed: the box stays up as it is, the snapshot goes, changes are possible again, and the
notification says that the running version did not pass. The same holds at the fourth boot.

## What healthy means

All of these must hold together, without a break and without a restart of a unit, for 60 seconds:

| Check | Catches |
| --- | --- |
| The engine answers on its socket | The fault of #712 |
| The web interface answers over HTTPS on an address of the box and passes a request on to the engine, with the certificate that the running generation names | A broken web service or certificate |
| The running generation is the confirmed one | A new image that cannot load it: the boot falls back to an older generation, or to the bare filter, and goes on |
| That generation passes the checks that an apply makes at its end: links, network files, DHCP's sockets, the services it turns on | A service that runs and does not work, such as Kea without its sockets |
| pfBlockerNG's lists are loaded | A boot that went on with empty lists, as it does when they do not load |

A box without a confirmed generation, before its setup, needs only the engine.

Rules for the checks:

- **The apply's own checks, not new ones.** They exist, and know that an unplugged cable or a silent VPN peer is no
  fault. Only their observations are used: an apply also places files, reloads services and waits for add-ons, and
  compares with the links that were up before it, which a trial does not.
- **Only what the box controls counts.** No check needs the internet, the provider, a VPN peer or a plugged cable. The
  web interface listens on its addresses without a cable, and is asked from the box itself. A cable that is pulled can
  take the address along: then it is enough that the web interface runs.
- **What was broken before does not count**, or a service that was already down would undo every update. Each minute,
  with its notifications, the engine writes down what fails, for which image and generation, and stops doing so when the
  box shuts down. Each failure is named by the check and what it looked at, such as the unit or the interface, and every
  check runs also after one has failed. A service that does not run and one that runs and does not work are two failures,
  so that the lesser one excuses no worse one. A trial leaves out exactly what failed without a break in the last five minutes:
  a service that was restarting in the last minute is no excuse. If there is none for the image the box came from and
  this generation, every check counts.
- **Add-ons do not count.** They are other people's software and may need the internet to start. One that no longer runs
  is shown as today.
- **Settings that wait for a decision are healthy.** After an update with a breaking change, the engine serves the
  questions of *Finish the upgrade* and applies nothing until they are answered. That is the design working, and the
  snapshot goes.
- **State of a unit and answers of an API only.** The check reads no log to judge.

## What must not happen during a trial

A change made during the trial would be lost if the box goes back. Worse, a removed account, a revoked token or a
changed password would be valid again, which the [appliance image design](2026-11-18-appliance-image-design.md) forbids.

So from the first boot of a trial until its record is closed:

- **The engine** answers every request that changes something with `409 UPDATE_TRIAL`. Reading works, and so does
  signing in and out. The web interface shows a banner: Andaru is checking the update. A healthy box shows it for one or
  two minutes. `andaru ctl` goes through the engine and gets the same answer.
- **Signing in through a provider** can create an account or change its roles. During a trial it does what it does on a
  standby box: only an existing account whose roles already match gets in.
- **Update, rollback, restart and factory reset** are helpers with root rights, and the console starts the factory reset
  without the engine. They refuse by themselves, from the record and under the update lock, also in the seconds between
  a failed check and the restart: a factory reset would delete the image to go back to.
- **The settings sync** waits. The engine may save an automatic migration as a new version at its start, and a
  repository or a standby box must not receive a version that this box then takes back.

The snapshot is taken after the old image has stopped and before the new one starts, so it has everything that was
removed until then as removed. Root on the console can still change files past Andaru.

What the box itself does goes on and is lost with a rollback: a certificate renewed in those minutes is ordered again,
lists are downloaded again, and an add-on loses what it stored in that time.

## The snapshot

**What is in it:** the directory `/var/lib/andaru`, whole.

**What is not:**

- the logs, so that the journal of the failed boot is still there to read;
- Kea's leases and Unbound's root key. Leases given during the trial are in use by clients, and forgetting them would
  offer their addresses again. Kea reads a lease file that a newer version wrote with more columns: it drops those and
  writes the file again (run with the Kea of our image);
- `/etc`, which belongs to each deployment: the previous image finds its own, as it was when the update restarted the
  box.

**How it is made.** On XFS, a copy with `cp --reflink=always` to a temporary name in `/var/lib/andaru-update/`, a sync,
and a rename, so that a copy that was cut short does not count. The attributes and SELinux labels are named in
`--preserve=`, as `cp -a` ignores it when they cannot be copied. On btrfs, `btrfs subvolume snapshot`. It leaves
out a subvolume inside the state. Andaru makes none there: Podman's storage driver is set to `overlay`, and an add-on's
storage is made of plain directories. But a process in an add-on's container may make one in its storage. When the state
has one, the snapshot is a new subvolume that the state is copied into as on XFS: the copy reads through the subvolumes
inside, shares their blocks too, and has plain directories in their place. The directory is readable by root only. The snapshot then gets a random name of its own in a file inside it,
`.snapshot`, and the trial's record names it by that.

The files of a shared copy keep their content when the originals change: XFS writes a changed block to a new place. Five
files of 100 MB were copied, then the originals overwritten at 3,000 random places, rewritten, appended to, truncated
and deleted. After mounting again, all five copies had their old checksums.

The first boot after an update takes longer by the time of the copy, on XFS some 10 seconds for 100,000 files. The
images of large add-ons are most of them.

**How it is put back.** The snapshot and the state exchange their places (`mv --exchange`), one step of the file system:
at any moment `/var/lib/andaru` is either the state that the failed image left or the one from before the update. If the
state's `.snapshot` already has the name in the record, it has been exchanged, and a cut before the end of the trial
does not exchange it back. The file system is synced before the record ends the trial.

This was run on both file systems: the state was the old one, with owners, hard links, attributes and device files, and
a second run recognized the first.

**On a full disk.** The snapshot keeps the old blocks, so what the new image writes can fill the disk, and then neither
the record nor the exchange can be written. A file of 4 MB is made with the snapshot and deleted before the state is put
back. This was run on both file systems with a disk filled to the last block.

What then lies in the snapshot's place is a leftover. A leftover is renamed at once and deleted after the services have
started, as deleting 100,000 files took up to 16 seconds.

All of this runs before the network, the firewall's own unit and every service, so there is no moment at which the box
is reachable without its filter. The time to put the state back does not depend on how much data there is.

**When it cannot be made** (a full or damaged file system), the box restarts into the previous image at once: nothing
was changed yet, and an update without a way back is what this design removes. The notification says so; what the commands
wrote is in the record and the logs. If not even the record can be written, only the logs tell of it.

A snapshot does not protect against a failing disk. A backup is for that.

## After going back

- **Notification**, critical (a warning when another image was started before the check had a result): the update to version X was undone, with the checks that failed or that the box did not
  get that far, and that the previous version runs with the state from before the update. It names the time, by which
  the Logs page shows that boot.
- **Audit:** an event `update.reverted` in the restored audit log. Events recorded during the trial went with it; the
  journal still has what the services logged.
- **System › Updates** shows the failed version as such, with its reason, instead of offering it as new. *Try
  again* is possible, as the cause may have been outside the image. That is a trial again, also when it is asked for as
  a rollback to that image. Only the last failed version is remembered; an older one that is offered once more has its
  trial like any other. Andaru never installs an update by itself, so there is no loop.
- A newer version is offered as usual.

If the previous image does not work either, the box stays up with whatever runs. It does not restart again, because that
image is no trial.

## A kernel that does not start

The early unit cannot count the starts of an image whose kernel never gets to it. The boot loader does:

- **Counting begins at the shutdown** (`andaru-update-arm.service`), after ostree has made the update the default entry,
  when the running image has passed and is the second entry, and the default one has not. It sets `andaru_starts=3` in GRUB's `grubenv`. The
  update page, `bootc upgrade` on the console and a rollback to an image that did not pass are all covered. An update
  that did not become the default entry is not counted.
- **GRUB counts down** at each start and, once none is left, notes `back` and starts the second entry, the image before
  the update. These lines are in `/boot/grub2/custom.cfg`, which Fedora CoreOS's configuration reads. The same script
  writes the file, so it is as new as the image, and the installer has no part in it. It uses none of GRUB's modules,
  which Secure Boot could refuse.
- **The early unit of the update** sets the counter to three again at each start of its trial, once that start is
  recorded, as its kernel may fail while the snapshot is made or at a later start. The counting ends when the image has passed.
- **The early unit of the image before it**, on finding `back`, records the update as undone with the reason `start`, and
  makes the running image the default one. The state goes back only if the update had begun its trial; otherwise it was
  never touched. `back` means the second entry, which is another image once the entries have changed places. So
  whenever Andaru's script changes the default entry, it first sets a counter that is there to three: a cut then only has
  the boot loader count again. The count ends at the next start or shutdown of an image that has passed.
  When the change fails, `back` stays, and every start is into the previous image.
- **`panic=10`** in the kernel's arguments restarts a box whose kernel panics. The installer sets it, as bootc adds of an
  image's arguments only those that the running image does not have. Updates and a factory reset keep it.

Somebody who picks the previous image in the boot menu before the update began its trial changes nothing: the update
stays the default entry and is counted again. After that, the choice ends the trial, as above.

## The engine keeps trying

`andaru-engine.service` stops for good after five starts in ten seconds. It gets `StartLimitIntervalSec=0` and a delay
that grows from 1 second to 30 (`RestartSteps=`, `RestartMaxDelaySec=`). This also helps outside updates, after a
passing fault at boot. `andaru-web.service` requires the engine and is restarted with it. When the engine's program
could not be started at all, the start of the web service fails with it and is not repeated, so the engine also gets
`Wants=andaru-web.service`.

## What this does not cover

**A kernel that hangs before the early unit runs.** Nothing restarts such a box: a hardware watchdog is not running yet
that early, and a software one needs the kernel. Someone has to switch it off and on, at most three times, and then it
starts the previous image.

**Firmware on which GRUB cannot write its counter.** Each start is then as the first, as it would be without a counter,
and the previous image has to be picked in the boot menu. This is not known of any box; it could not be tried on real
arm64 firmware.

## Others' work

- **[greenboot](https://github.com/fedora-iot/greenboot-rs)** does the image half for Fedora: checks after a boot, then
  `bootc rollback`. It is not taken as a package. Its released versions had faults that matter here: up to 0.16.6 what
  arms it did not run on some installations ([#218](https://github.com/fedora-iot/greenboot-rs/issues/218)), a failed
  preparation of an update rolls back a healthy box ([#219](https://github.com/fedora-iot/greenboot-rs/issues/219)), and
  a kernel panic is not covered ([#232](https://github.com/fedora-iot/greenboot-rs/issues/232)). It also knows nothing
  of the state, and recognizes an earlier rollback by searching the journal.
- **[MicroShift](https://github.com/openshift/microshift/blob/main/pkg/admin/prerun/prerun.go)** does the state half as
  here: at the first boot of a new deployment, before anything writes, it copies its data with `cp --reflink=auto` under
  a temporary name and renames it, and the old deployment puts it back. It needs a marker that the failing image writes;
  here the record is enough, so that a crash is covered too.
- **bootc** has no health check and no list of images to skip: `bootc upgrade` would fetch the failed one again, hence
  the record of the failed version.

## Slices

1. **The engine keeps trying.** The unit's settings alone.
2. **The disk.** The installer with its question, the generator, the directories' new places, the factory reset.
3. **Snapshot and trial.** The record, the early unit, the check, the way back, `409 UPDATE_TRIAL`, the sync's wait.
4. **What the user sees.** The banner, the notification, the audit event, the failed version on the update page.
5. **A kernel that does not start.** The counter in GRUB.

## Tests

By the [VM gate's rule](2026-12-18-vm-gate-design.md), the lowest level that proves it:

- **Unit tests:** each row of the early unit's table; a snapshot and a restore cut at each step; each check, with a
  fault of its own; what was down before; no restart when the previous image fails too; the 60 seconds, with an injected
  clock; that every route and helper that changes something refuses.
- **Install gate, for the disk:** on a disk of 24 GB, its present steps install, reset and run an add-on on the new
  layout, under the enforcing policy. They also check that `/var` is the directory of the running installation, before
  and after the reset.
- **Install gate, one new step for the rollback:** the update it already builds gets a twin whose engine cannot start
  and which changes a file in the state, with a note of it outside the state. The box is updated to it and left alone.
  It must come back by itself with the previous image, the note there and the file as it was, the configuration live,
  `admin` able to sign in, and the notification shown. The gate's present step gets the other half: the good update was
  on trial, its image is on the list, its snapshot is gone, and the rollback that the administrator then asks for keeps
  a change made after the trial.
- **Install gate, for the kernel:** one more twin has an argument with which its kernel panics. The box must come back by
  itself with the previous image as the default one and the reason recorded.
- **Both file systems:** the gate takes the file system as an option. It runs with XFS wherever it runs today, and with
  btrfs as well once a day and before a release.
