# Going back automatically after a failed update

Status: proposed on 2026-12-29.
Issue: [#712](https://github.com/andaru-project/andaru/issues/712).
Amends the decision of 2026-11-23 in [#121](https://github.com/andaru-project/andaru/issues/121), that no snapshot of the
stores is planned: there is one now, for the automatic rollback only.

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

The image is immutable, and `bootc rollback` brings the previous one back whole, with its own `/etc`. `/var` is shared by
both images, so what the new one wrote there stays:

| State | Can the previous Andaru read what the new one left? |
| --- | --- |
| Settings (`config.db`) | Yes: it opens the newest saved version it can read (#158) |
| Accounts, audit log (`identity.db`, `audit.db`) | No: it refuses a layout it does not know, and the engine does not start |
| Secrets, notifications, the event bus, generations | Not promised |
| pfBlockerNG's and the add-ons' data | Not promised, and not ours to promise |

Without the snapshot, a rollback could exchange an engine that does not start for another one.

## The trial

**Which boot is one.** The box keeps a list of the deployments that passed. A boot is a trial when the booted deployment
is not in the list, and another one that is still on the disk is. It follows that:

- a new box, and one after a factory reset, has no trial, as there is nothing to go back to;
- a rollback to the previous image is no trial, as that image passed before;
- an update started on the console with `bootc upgrade` is a trial, as one from the web interface is;
- the update that brings this feature is not yet protected; the one after it is.

The deployment is read from the kernel's `ostree=` argument, so an early unit needs neither the network nor `bootc`.

**The record** is in `/var/lib/andaru-update/`, outside everything the snapshot covers: the list, the running trial (the
deployment, the number of its boots, whether the snapshot is complete, the last result of each check) and the last update
that was undone. A factory reset starts with an empty `/var`, so neither the record nor a snapshot outlives one.

**An early unit**, `andaru-update-state.service`, runs before `andaru-network-boot.service` and before any service that
writes to what the snapshot covers. It compares the record with the booted deployment:

| Finds | Does |
| --- | --- |
| No trial, and this deployment passed before | Nothing |
| No trial, and a new deployment | Takes the snapshot, then starts the trial |
| The trial of this deployment, for the second or third time (a power cut, a crash) | Keeps the snapshot it has; never takes a new one |
| The same, for the fourth time | Gives up at once: the image does not get as far as a result |
| A trial of another deployment | That one was left without passing: puts the snapshot back, makes the booted image the default one if it is not, and records the update as undone |

The last row makes the way back independent of how the box got there: through the check, through the boot menu on the
console, or through `bootc rollback` during a trial. It also means that the state is put back by the image that is known
to work, while none of its services runs. The failing image only has to restart the box.

The unit is a shell script and does not use Andaru's program, as that program may be what is broken.

**The check**, `andaru-update-trial.service`, starts when a trial runs. It holds the update lock from start to end, so no
update, rollback, restart or factory reset starts from the web interface meanwhile. When it fails, for whatever reason,
its `OnFailure=` unit runs `bootc rollback` and restarts the box. That unit is a few lines of shell as well: an `andaru`
that cannot even start, or a check that hangs until its time is up, ends the same way. It looks at the order of the
deployments and not at the command's exit status, before and after: `bootc rollback` has failed after the exchange was
done ([bootc#2687](https://github.com/bootc-dev/bootc/issues/2687)), and a second call takes the first one back.

## What healthy means

All of these must hold together, without a break and without a restart of a unit, for 60 seconds:

| Check | Catches |
| --- | --- |
| The engine answers on its socket | The fault of #712 |
| The web interface answers over HTTPS on an address of the box and passes a request on to the engine | A broken web service or certificate |
| The running generation is the confirmed one | A new image that cannot load it: the boot falls back to an older generation, or to the bare filter, and only logs that |
| Each service that the generation turns on is running: networkd, DHCP, DNS, VPN servers, pfBlockerNG and the others an apply already waits for | A service that the new image broke |

Rules for the checks:

- **Only what the box controls counts.** No check needs the internet, the provider, a VPN peer or a plugged cable. The
  web interface listens on its addresses without a cable, and is asked from the box itself.
- **What was broken before does not count.** Restarting for an update writes down which of these services do not run. A
  trial leaves those out; otherwise a service that was already down would undo every update.
- **Add-ons do not count.** They are other people's software and may need the internet to start. One that no longer runs
  is shown as today.
- **Settings that wait for a decision are healthy.** After an update with a breaking change, the engine serves the
  questions of *Finish the upgrade* and applies nothing until they are answered. That is the design working, and the
  snapshot goes.
- **State of a unit and answers of an API only.** The check reads no log to judge.

## What must not happen during a trial

A change made during the trial would be lost if the box goes back. Worse, a removed account, a revoked token or a changed
password would be valid again, which the [appliance image design](2026-11-18-appliance-image-design.md) forbids.

So during a trial the engine answers every request that changes something with `409 UPDATE_TRIAL`. Signing in and out and
reading work. The web interface shows a banner: Andaru is checking the update. A healthy box shows it for one or two
minutes. Together with the snapshot's moment, after the old image has stopped and before the new one starts, nothing that
an administrator removed can come back.

`andaru ctl` goes through the engine and gets the same answer.

The settings sync also waits for the end of the trial. The engine may save an automatic migration as a new version at its
start, and a repository or a standby box must not receive a version that this box then takes back.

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
- `/etc`, which belongs to each deployment: the previous image finds its own, as it was when the update restarted the box.

**How it is made.** `cp -a --reflink=auto`, into a directory with a temporary name in `/var/lib/andaru-update/`, on the
same file system and readable by root only. Then the file system is synced and the directory renamed. Only the renamed
one counts, so a copy that was cut short does not exist for anybody.

**How it is put back.** For each directory: move the present one aside, move the copy into its place. A directory that
the snapshot notes as absent is only moved aside. A cut leaves either the copy or the finished move, so the next boot goes
on where it stopped. What was moved aside is deleted at the end.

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
| Disk layout | As today | A partition of a fixed size: the system or the data can run out while the other has room |
| Factory reset | Unchanged: it starts with an empty `/var` | Needs a step of its own to empty the partition |
| Databases | As today | Files rewritten in place become fragmented |
| Installed boxes | Unchanged | Installed again |

The one thing btrfs does better, a snapshot under running programs, is not needed: at that moment of the boot none runs.
It would be needed for snapshots of a running box, for example before each add-on update. If that is wanted, this design
keeps its shape: only the way the copy is made and put back changes.

## After going back

- **Notification**, critical: the update to version X was undone, with the checks that failed or that the box did not get
  that far, and that the previous version runs with the state from before the update. It names the time, by which the Logs
  page shows that boot.
- **Audit:** an event `update.reverted` in the restored audit log. Events recorded during the trial went with it; the
  journal still has what the services logged.
- **System > Software updates** shows the failed version as such, with its reason, instead of offering it as new. *Try again* is
  possible, as the cause may have been outside the image. Andaru never installs an update by itself, so there is no loop.
- A newer version is offered as usual.

If the previous image does not work either, the box stays up with whatever runs. It does not restart again, because that
image is no trial.

## The engine keeps trying

`andaru-engine.service` stops for good after five starts in ten seconds. It gets `StartLimitIntervalSec=0` and a delay
that grows from 1 second to 30 (`RestartSteps=`, `RestartMaxDelaySec=`). This also helps outside updates, after a passing
fault at boot. `andaru-web.service` requires the engine; the build verifies that it comes back with it.

## What this does not cover

**A kernel that panics or hangs before the early unit runs.** Nobody restarts such a box, and the boot loader would start
the same image again. Someone has to pick the previous image in the boot menu on the console; the state then goes back by
itself, as the record names a trial of another deployment.

Closing this gap takes a counter in GRUB, which starts the previous entry after so many boots without a result, and
`panic=` and a watchdog, so that the box restarts at all. The boot loader's configuration on our image has no such counter.
The research found one that works on this layout, greenboot's `08_greenboot.cfg`, and three open points: how it reaches
installed boxes, as updates do not seem to rewrite `grub.cfg`; whether GRUB can write its counter on real arm64
firmware; and races around the restart, which greenboot is still fixing. It is a slice of its own, after the others.

## Others' work

- **[greenboot](https://github.com/fedora-iot/greenboot-rs)** does the image half for Fedora: checks after a boot, then
  `bootc rollback`. It is not taken as a package. Its released versions had faults that matter here: up to 0.16.6 the unit
  that arms it never ran ([#218](https://github.com/fedora-iot/greenboot-rs/issues/218)), a failed preparation of an
  update rolls back a healthy box ([#219](https://github.com/fedora-iot/greenboot-rs/issues/219)), and a kernel panic is
  not covered ([#232](https://github.com/fedora-iot/greenboot-rs/issues/232)). It also knows nothing of the state, and
  recognizes an earlier rollback by searching the journal.
- **[MicroShift](https://github.com/openshift/microshift/blob/main/pkg/admin/prerun/prerun.go)** does the state half as
  here: at the first boot of a new deployment, before anything writes, it copies its data with `cp --reflink=auto` under a
  temporary name and renames it, and the old deployment puts it back. It needs a marker that the failing image writes;
  here the record is enough, so that a crash is covered too.
- **bootc** has no health check and no list of images to skip: `bootc upgrade` would fetch the failed one again, hence the
  record of the failed version.

## Slices

1. **The engine keeps trying.** The unit's settings alone.
2. **Snapshot and trial.** The record, the early unit, the check, the way back, `409 UPDATE_TRIAL`, the sync's wait.
3. **What the user sees.** The banner, the notification, the audit event, the failed version on the update page.
4. **A kernel that does not start.** The counter in GRUB, once its open points are settled.

## Tests

By the [VM gate's rule](2026-12-18-vm-gate-design.md), the lowest level that proves it:

- **Unit tests:** the early unit's table; a copy and a move cut at each step; each check, with a fault of its own; what
  was down before; the 60 seconds, with an injected clock; that every route that changes something refuses.
- **Install gate, one new step:** the update it already builds gets a twin whose engine cannot start and which changes a
  file in the state. The box is updated to it and left alone. It must come back by itself with the previous image, the
  file as it was, the configuration live, `admin` able to sign in, and the notification shown. The gate's present step
  proves the other half: a good update passes, and its snapshot is gone.
