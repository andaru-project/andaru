# Going back automatically after a failed update

Status: proposed on 2026-12-29. Issue: [#712](https://github.com/andaru-project/andaru/issues/712). Amends the decision
of 2026-11-23 in [#121](https://github.com/andaru-project/andaru/issues/121), that no snapshot of the stores is planned:
there is one now, for the automatic rollback only.

## Decision

The first boot into an image that this box has never run well is a **trial**:

1. Before anything of Andaru starts, the box copies its state: the **snapshot**.
2. A check outside the engine watches the new image. It has 10 minutes to be healthy.
3. **Healthy:** the snapshot is deleted. The update is done.
4. **Not healthy:** the box restarts into the previous image, and before anything of Andaru starts there, the snapshot
   takes the place of the state. The administrator is told which version failed and why.

There is one snapshot at most, and only a trial makes one. A rollback that the administrator asks for later stays as it
is today: it changes the image and not the state, and what comes of that is theirs to judge (owner, 2026-12-29).

## Why the state must go back too

The image is immutable, and `bootc rollback` brings the previous one back whole, with its own `/etc`. `/var` is shared
by both images, so what the new one wrote there stays:

| State | Can the previous Andaru read what the new one left? |
| --- | --- |
| Settings (`config.db`) | Yes: it opens the newest saved version it can read (#158) |
| Accounts, audit log (`identity.db`, `audit.db`) | No: it refuses a layout it does not know, and the engine does not start |
| Secrets, notifications, the event bus, generations | Not promised |
| pfBlockerNG's and the add-ons' data | Not promised, and not ours to promise |

Without the snapshot, a rollback could exchange an engine that does not start for another one.

## The trial

**Which boot is one.** The box keeps a list of the deployments that passed the check. A deployment that is not in it is
checked:

- If one that passed is still on the disk, the boot is a trial, with a snapshot and a way back.
- If none is, as on a new box or after a factory reset, the check runs without a snapshot and undoes nothing. It
  only puts the deployment on the list once it is healthy, which protects the next update.

It follows that a rollback to the previous image is no trial, as that image passed before, and that an update started on
the console with `bootc upgrade` is one.

A deployment is named by its stateroot, commit and serial, as the factory reset names them. The kernel's `ostree=`
argument is only a link to it, which changes when boot entries are written again, so the link is followed.

**The record** is in `/var/lib/andaru-update/`, outside everything the snapshot covers: the list; the trial, with the
image it came from, the image on trial, the number of its boots, its phase and the last result of each check; and the
last update that was undone. A factory reset starts with an empty `/var`, so neither the record nor a snapshot outlives
one.

**An early unit**, `andaru-update-state.service`, compares the record with the booted deployment before anything writes
to what the snapshot covers. The first row that fits applies:

| Finds | Does |
| --- | --- |
| A restore that was cut short | Finishes it, whichever image is booted, then goes on with this table |
| A snapshot without a trial | Deletes it: the cut came before anything of the new image ran, so a new one is as good |
| No trial, and an image that passed | Nothing |
| No trial, and one that has not passed | Takes the snapshot, then records the trial |
| A trial, and an image that passed | The new image was left without a result: puts the snapshot back, makes the booted image the default one if it is not, and records the update as undone |
| A trial, and the image on trial, at its second or third boot | Keeps the snapshot it has; never takes a new one |
| The same, at its fourth boot | Goes back at once: the image does not get as far as a result |
| A trial, and a third image that has not passed, installed on the console meanwhile | It becomes the image on trial. The snapshot stays the one of the last image that passed |

So the way back does not depend on how the box got there: through the check, through the boot menu on the console, or
through `bootc rollback` during a trial. The state is put back by an image that is known to work, while none of its
services runs. The failing image only has to restart the box.

The unit is a shell script and does not use Andaru's program, as that program may be what is broken. It runs before
`systemd-tmpfiles-setup.service`, and every unit that writes to the state requires it: `andaru-network-boot`, the
engine, pfBlockerNG's and the add-ons'. For an image that passed and has nothing to restore it does nothing that can
fail. When it does fail, none of those units starts on the good state.

**The check**, `andaru-update-trial.service`, holds the update lock from start to end. When it fails in a trial, for
whatever reason, its `OnFailure=` unit runs `bootc rollback` and restarts the box. That unit is a few lines of shell as
well: an `andaru` that cannot even start, or a check that hangs until its time is up, ends the same way. It looks at the
order of the deployments and not at the command's exit status, before and after: `bootc rollback` has failed after the
exchange was done ([bootc#2687](https://github.com/bootc-dev/bootc/issues/2687)), and a second call takes the first one
back. If no image that passed is on the disk any more, it changes nothing: the box stays up, and the notification says
so.

## What healthy means

All of these must hold together, without a break and without a restart of a unit, for 60 seconds:

| Check | Catches |
| --- | --- |
| The engine answers on its socket | The fault of #712 |
| The web interface answers over HTTPS on an address of the box and passes a request on to the engine | A broken web service or certificate |
| The running generation is the confirmed one | A new image that cannot load it: the boot falls back to an older generation, or to the bare filter, and only logs that |
| That generation passes the checks that an apply makes at its end: links, network files, DHCP's sockets, the services it turns on | A service that runs and does not work, such as Kea without its sockets |
| pfBlockerNG's lists are loaded | A boot that went on with empty lists, as it does when they do not load |

A box without a confirmed generation, before its setup, needs only the engine.

Rules for the checks:

- **The apply's own checks, not new ones.** They exist, and know that an unplugged cable or a silent VPN peer is no
  fault.
- **Only what the box controls counts.** No check needs the internet, the provider, a VPN peer or a plugged cable. The
  web interface listens on its addresses without a cable, and is asked from the box itself.
- **What was broken before does not count**, or a service that was already down would undo every update. Each minute,
  with its notifications, the engine writes down which of these checks fail, for which image and generation, and stops
  doing so when the box shuts down. A trial leaves out what that list names. If there is none for the image the box came
  from and this generation, every check counts.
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

**What is in it:** `/var/lib/andaru`, `/var/lib/andaru-kept`, `/var/lib/andaru-sync`, `/var/lib/andaru-addons` and
`/var/lib/pfblockerng`, whole. Nothing inside them is left out except `/var/lib/andaru/update`, the state of the update
itself: a list of exceptions would have to be maintained, and the copy costs next to nothing.

**What is not:**

- the logs, so that the journal of the failed boot is still there to read;
- Kea's leases and Unbound's root key. Leases given during the trial are in use by clients, and forgetting them would
  offer their addresses again. The build verifies that the older Kea reads a lease file that the newer one wrote;
- `/etc`, which belongs to each deployment: the previous image finds its own, as it was when the update restarted the
  box.

**How it is made.** `cp -a --reflink=auto`, into a directory with a temporary name in `/var/lib/andaru-update/`, on the
same file system and readable by root only. Then the file system is synced and the directory renamed. Only the renamed
one counts, so a copy that was cut short does not exist for anybody.

**How it is put back.** For each directory: move the present one aside, move the copy into its place. A directory that
the snapshot notes as absent is only moved aside. The record says that a restore runs before the first move and that it
is done after the last one, and each step is synced, directories included, before the next. A cut leaves either the copy
or the finished move, so the next boot goes on where it stopped, before any image uses the state. No data is copied, so
the time does not depend on how much there is, and the boot does not wait for the deletion: what was moved aside goes in
the background, after the services have started.

Nothing is deleted before its replacement is in place, and a rename is a single step of the file system. The renames of
all five directories together are not one step, but nobody sees the state between them: they run before the network, the
firewall's own unit and every service, and a box cut in between finishes them first. So there is no moment at which the
box is reachable without its filter or runs on half of its state.

**When it cannot be made** (no space on a file system without shared copies, a disk error), the box restarts into the
previous image at once: nothing was changed yet, and an update without a way back is what this design removes. The
notification says what was missing.

### Is a shared copy reliable?

The files of the copy share their blocks with the originals. XFS writes a changed block to a new place and leaves the
shared one to the copy; it is the file system's own guarantee, not a convention of `cp`. Measured on 2026-12-29 with the
tools of Fedora CoreOS 45:

- Five files of 100 MB each were copied, then the originals overwritten at 3,000 random places, rewritten with direct
  I/O, appended to, truncated and deleted. After unmounting and mounting again, all five copies had their old checksums,
  and `xfs_repair -n` found nothing.
- 1.5 GB in one file plus 20,000 small files took 1.2 seconds and 10 MB of space.
- `mkfs.xfs` turns shared copies on without being asked. The lab confirms it on a box installed from the ISO.

What a shared copy does not protect against is the disk: a bad block is bad in both. A backup is for that.

### Why not btrfs

A btrfs partition for Andaru's data was considered (owner, 2026-12-29). Fedora CoreOS has the kernel part and the tools.

| | Shared copy on XFS | Snapshot on btrfs |
| --- | --- | --- |
| Time for the data above | 1.2 s | 0.01 s |
| Consistent while programs write | No | Yes |
| Disk layout | As today | XFS of a fixed size for the system, btrfs on the rest for `/var`. The system's size is chosen at the install and must hold for years of images |
| Factory reset | Unchanged: it starts with an empty `/var` | Needs a step of its own to empty the partition |
| Putting the copy back | One rename for each of the five directories, finished at the next boot after a cut | One rename for the subvolume |
| Databases | As today | Files rewritten in place become fragmented |

The one thing btrfs does better, a snapshot under running programs, is not needed: at that moment of the boot none runs.
It would be needed for snapshots of a running box, for example before each add-on update. If that is wanted, this design
keeps its shape: only the way the copy is made and put back changes.

XFS cannot be made smaller, so a box moves to the other layout only by a new installation. If btrfs is wanted, the time
for it is before the first release.

## After going back

- **Notification**, critical: the update to version X was undone, with the checks that failed or that the box did not
  get that far, and that the previous version runs with the state from before the update. It names the time, by which
  the Logs page shows that boot.
- **Audit:** an event `update.reverted` in the restored audit log. Events recorded during the trial went with it; the
  journal still has what the services logged.
- **System > Software updates** shows the failed version as such, with its reason, instead of offering it as new. *Try
  again* is possible, as the cause may have been outside the image. Andaru never installs an update by itself, so there
  is no loop.
- A newer version is offered as usual.

If the previous image does not work either, the box stays up with whatever runs. It does not restart again, because that
image is no trial.

## The engine keeps trying

`andaru-engine.service` stops for good after five starts in ten seconds. It gets `StartLimitIntervalSec=0` and a delay
that grows from 1 second to 30 (`RestartSteps=`, `RestartMaxDelaySec=`). This also helps outside updates, after a
passing fault at boot. `andaru-web.service` requires the engine; the build verifies that it comes back with it.

## What this does not cover

**A kernel that panics or hangs before the early unit runs.** Nobody restarts such a box, and the boot loader would
start the same image again. Someone has to pick the previous image in the boot menu on the console; the state then goes
back by itself, as the record names a trial of another deployment.

Closing this gap takes a counter in GRUB, which starts the previous entry after so many boots without a result, and
`panic=` and a watchdog, so that the box restarts at all. The boot loader's configuration on our image has no such
counter. greenboot has one for this layout, `08_greenboot.cfg`, which the installer can write into
`/boot/grub2/custom.cfg`. Two points are open: whether GRUB can write its counter on real arm64 firmware; and races
around the restart, which greenboot is still fixing. It is a slice of its own, right after the others and part of the
same issue.

## Others' work

- **[greenboot](https://github.com/fedora-iot/greenboot-rs)** does the image half for Fedora: checks after a boot, then
  `bootc rollback`. It is not taken as a package. Its released versions had faults that matter here: up to 0.16.6 the
  unit that arms it never ran ([#218](https://github.com/fedora-iot/greenboot-rs/issues/218)), a failed preparation of
  an update rolls back a healthy box ([#219](https://github.com/fedora-iot/greenboot-rs/issues/219)), and a kernel panic
  is not covered ([#232](https://github.com/fedora-iot/greenboot-rs/issues/232)). It also knows nothing of the state,
  and recognizes an earlier rollback by searching the journal.
- **[MicroShift](https://github.com/openshift/microshift/blob/main/pkg/admin/prerun/prerun.go)** does the state half as
  here: at the first boot of a new deployment, before anything writes, it copies its data with `cp --reflink=auto` under
  a temporary name and renames it, and the old deployment puts it back. It needs a marker that the failing image writes;
  here the record is enough, so that a crash is covered too.
- **bootc** has no health check and no list of images to skip: `bootc upgrade` would fetch the failed one again, hence
  the record of the failed version.

## Slices

1. **The engine keeps trying.** The unit's settings alone.
2. **Snapshot and trial.** The record, the early unit, the check, the way back, `409 UPDATE_TRIAL`, the sync's wait.
3. **What the user sees.** The banner, the notification, the audit event, the failed version on the update page.
4. **A kernel that does not start.** The counter in GRUB, once its open points are settled.

## Tests

By the [VM gate's rule](2026-12-18-vm-gate-design.md), the lowest level that proves it:

- **Unit tests:** each row of the early unit's table; a copy and a restore cut at each step; each check, with a fault of
  its own; what was down before; the 60 seconds, with an injected clock; that every route and helper that changes
  something refuses.
- **Install gate, one new step:** the update it already builds gets a twin whose engine cannot start and which changes a
  file in the state. The box is updated to it and left alone. It must come back by itself with the previous image, the
  file as it was, the configuration live, `admin` able to sign in, and the notification shown. The gate's present step
  gets the other half: the good update was on trial, its image is on the list, its snapshot is gone, and the rollback
  that the administrator then asks for keeps a change made after the trial.
