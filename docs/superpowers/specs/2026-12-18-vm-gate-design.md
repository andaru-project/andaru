# Testing on a booted box without the lab

Status: accepted on 2026-12-19, and built: all four slices.

## Problem

Changes that need a booted box have been tried on the owner's lab. On 2026-12-18 that lab was found broken by what
those tests left behind: a dynamic DNS entry pointing at a test listener that no longer ran, boxes tracking a
temporary registry that no longer existed (`127.0.0.1:5661`), and two spare Andaru VMs. Tests must run on a box that
is created for the run and deleted after it.

## What exists

The install gate ([`image/iso/gate/gate.sh`](../../../image/iso/gate/gate.sh), #413) already does this. It installs the
x86_64 ISO in QEMU with KVM, in a network namespace of its own that is also the LAN client, and deletes everything when
it ends. It proves that:

- the ISO installs and the box boots into Andaru;
- the configuration, the certificate and the password survive two reboots;
- `admin` signs in on the web interface and on the console;
- an add-on's script runs with SELinux enforcing, and logs no denial beyond the harmless ones of a domain transition.

In the v0.5.0-a.6 release, before the add-on step was added, it took a little over three minutes. Until this
design it ran only in the release workflow.

So this design adds no new suite. It closes two gaps in the gate and makes the gate runnable on a branch.

## Rule: the lowest level that proves it

If tests show that A works, that B works and that A can talk to B, no test runs A and B together. A check belongs in the
gate only when it needs a real boot, systemd as PID 1, an enforcing SELinux policy or an installed bootc deployment.

| Level | Proves |
| --- | --- |
| Unit and contract tests | Andaru's own logic, and the formats its parts exchange |
| Root suites in a container (`scripts/ci/root-tests.sh`) | The services' own programs accept what Andaru renders; nftables, OpenVPN, strongSwan and pppd also run |
| Image check (`scripts/ci/image-smoke.sh`) | The image's packages, units, file labels and signature policy |
| Install gate | Only what is left: install, boot, SELinux at run time, update and rollback |

A pull request that adds a step to the gate says what the step proves that the levels above it cannot.

## Gap 1: services under SELinux

The gate looks for SELinux denials only while its add-on's script runs. OpenVPN did not start at all on the appliance
(#620): the policy lacked a transition that no container test can exercise, and the lab found it. `image-smoke.sh` now
looks for that one rule, which protects against that bug and not the next one.

**New step.** The gate applies and confirms one configuration that turns on each service Andaru runs itself and that
can start without a peer: DHCPv4, DHCPv6, DNS, SSH, an OpenVPN server, IPsec, UPnP, the metrics exporter and log
forwarding. It then checks that no SELinux denial was logged.

- The apply itself already fails when most of these services do not run. The gate waits only for the two it does not
  cover, UPnP and IPsec.
- It checks that the services start, not what they do. That is tested below this level, or not yet.
  The exception is the log (#674): a packet that a logged rule refuses, and one from the WAN that no rule matches, must
  show on the Logs page and reach a syslog server, as the reader, two journals and two rsyslogs take part in that under the enforcing policy.
- Denials are read with the policy as shipped. Fedora's dontaudit rules hide harmless denials of these daemons on
  purpose; turning the rules off, as the add-on step does, is for diagnosing a failure.
- The VM gets a second network port for the WAN, with a static address. It has carrier, and one host
  on it, which is not the gateway and only sends the packet that no rule matches.
- PPPoE is left out: it needs a server to connect to, and the root suites already dial one.

## Gap 2: update and rollback

No test updates an installed box. Boxes installed from the ISO could never see an update (#534), and the lab found that
too. The [first boot design](2026-11-19-first-boot-safe-mode-resets-design.md) listed `bootc upgrade` refusing a
badly signed image as not shown.

**New step.** The gate builds one update, the tested image plus a layer that gives it another digest, and signs it with
a key of its own. It serves the update from a registry inside its network namespace, as the repository and tag the box
already tracks. Then:

1. **Refused.** The box still trusts Andaru's key. Staging the update through the web API fails with a signature error,
   and nothing is staged.
2. **Accepted.** The gate's key replaces Andaru's on the box. A new update check reports an update, the same image is
   staged, and the box reboots into it. The booted digest is the update's, the confirmed configuration is live and
   `admin` signs in.
3. **Rolled back.** A rollback through the web API and a reboot bring the first image back, with the same configuration.

Only the key differs between the first two, so the refusal can only come from the signature. One bad signature is
enough: `image-smoke.sh` already holds the image's policy to the repository's, byte for byte, and `policy-check.jq`
holds that one to its meaning. What is left to prove is that bootc obeys it.

What the step needs:

- **The image** comes from the ISO, which carries it as `/andaru.oci`, so `gate.sh ISO` stays the gate's only interface.
  The registry is fetched before the gate enters its network namespace. skopeo, which the gate needs anyway, makes the
  key and signs.
- **The signature** names the repository the box tracks, not the gate's registry: the policy requires that identity.
- **The box's registry settings** replace the whole entry for that repository, its Quay mirror included, and say that
  signatures are stored as attachments.
- **The key** is the one the policy sets for that repository: `andaru.pub`, or `andaru-nightly.pub` for a nightly. It
  is copied over the file in `/etc`, so it is still there after the reboots. The VM is deleted anyway.
- **The booted digest** is read from the web API after a new update check. Until then the API shows the state from
  before the reboot, because the update has the same version as the tested image. The API also answers 409 while the
  box's own update check runs; the gate tries again, for a limited time. Staging answers before it knows, so the gate
  stops the box's timed check before it.

Updating from the previous release is left out until Andaru has a release whose data must be kept.

## Running it on a branch

`image/iso/gate/branch.sh` runs the gate on a checkout:

1. Build the image, as CI does, and the ISO, through a registry that exists only for the run.
2. Run `gate.sh` on the ISO.
3. Delete the image, the registry, the ISO and the VM, also when a step fails. Keep the console log.

`branch.sh --keep` replaces "try it on the lab". After the gate passes, it leaves the VM running, prints how to reach
it and its password, and waits. Ending the command deletes everything. The VM is reachable only from its network
namespace on that host, so the command also forwards its web interface to the host's loopback address, for a browser
behind an SSH tunnel. Andaru accepts a sign-in only under the box's own address, so the browser must keep
`https://192.168.1.1:8443` and map that address to the tunnel; the command prints how. The VM has no internet access.

### Where it runs

On an LXC container, `andaru-box-1`, set up like the `pfb-box` containers: Debian 13, 6 cores, 8 GB of memory, with
`/dev/kvm`. Two things differ:

- It also needs `/dev/net/tun`. The gate creates a tap device, and the `pfb-box` containers do not have that device.
- It needs a 64 GB disk, not 32 GB. One branch's build files and ISO took 2.9 GB, and the image layers, the VM's disk
  and the base image come on top. The first run measures this.

One container is enough: the VM takes 4 GB, and no step needs two boxes.

## When it runs

The owner decided on 2026-12-19 that Andaru follows pfBlockerNG's rule for its live smoke suite:

| When | Where | Holds | Status |
| --- | --- | --- | --- |
| Before a stable release or a release candidate (`rc`) is published, always | GitHub runner | The release | Exists |
| Before an alpha or a beta is published, when the first-boot path, the Fedora CoreOS base, the image's package set or its commit of pfBlockerNG changed | GitHub runner | The release | Exists |
| Once a day, on `main` | GitHub runner | Nothing: a failure is reported | Exists |
| On a branch that changes boot, units, SELinux policy, the installer or updates, before it merges | `andaru-box-1` | The merge | Exists, started by hand |

pfBlockerNG skips the suite for an alpha or a beta. Andaru keeps its existing check there.

A nightly is not held: it is published whether or not that day's run passes. The daily run narrows two earlier
decisions, "No VM boots in CI" ([appliance image plan](../plans/2026-11-19-appliance-image.md)) and "No nightly ISO, and
no VM in CI" ([installer plan](../plans/2026-11-20-installer-iso.md)): CI boots a VM for releases, once a day,
and for the pull requests that move Fedora CoreOS, not for others.

## Slices

Each is its own pull request.

1. `branch.sh` with `--keep`, and `andaru-box-1`. From here on a branch can be tried on a booted box without the
   lab. `image-smoke.sh` still calls booting the image "the lab's job"; that comment changes too.
   `branch.sh` joins the files CI runs shellcheck on.
2. The services step.
3. The update and rollback step.
4. The gate for every stable release and release candidate, and once a day on `main`.

Slices 2 and 3 also update what [`core-api.md`](../../dev/core-api.md) says the gate checks, and slice 3 the first boot
design's list of what is not shown.

## Not included

- A new test framework. The gate stays a shell script until it is too slow or too hard to read.
- Tests with two Andaru boxes, or with a simulated ISP.
- aarch64, which needs a host of that architecture with KVM.
- A pool of containers, until one is too few.

## To prove in the first slices

- The gate's network namespace and tap device work inside an unprivileged container.
- The branch's ISO can track `ghcr.io/andaru-project/andaru` while its image comes from the local registry, through a
  registry setting on the build host.
- All the services of gap 1 fit in one configuration, and start without a logged denial on an image known to be good.
