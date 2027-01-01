# Local engine API and CLI

Andaru's root-local Go engine manages the appliance's versioned configuration store, named secrets, live generations, apply/confirm/rollback lifecycle, web UI/API backend, add-ons, and pfBlockerNG integration. Saving never activates networking; an explicit apply activates the new configuration immediately behind a confirmation rollback timer, and confirmation keeps it live. The contract remains provisional until Andaru 1.0. For operator-facing installation and usage docs, see [Getting Started](../getting-started.md) and [Operations & Recovery](../operations.md).

## Build

Use Go 1.27.5 on Linux with its default JSON v2 support. Dependencies are pinned in `go.mod`/`go.sum`: a pure-Go SQLite driver, a JSON Schema 2020-12 validator and Linux syscall helpers. Production binaries built with `CGO_ENABLED=0` need neither Go, a C library nor a JavaScript runtime on the appliance.

```sh
BUILD_DIR=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$BUILD_DIR/andaru" ./cmd/andaru
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$BUILD_DIR/andaru-arm64" ./cmd/andaru
go test ./...
```

Before pushing, run `git ls-files -z '*.go' | xargs -0 gofmt -l` and format any file it lists with `gofmt -w`.

CI targets native Linux amd64 on Ubuntu 24.04; arm64 is built only by the release workflow, and the appliance image is qualified separately on lab boxes. Native CI does not establish ARM appliance boot. Go selects the required patched toolchain through its normal verified toolchain mechanism if the installed compiler is older. Build in a task-owned worktree; do not write binaries into tracked source directories. Plain local Go builds fall back to `go.mod` when Andaru imports `github.com/pfBlockerNG/pfBlockerNG/go` (moved in whichever pull request needs something new from pfBlockerNG, not on a schedule), while CI, vulnerability checks, and image builds use a Go workspace pointing at `ARG PFBLOCKERNG_COMMIT` in [`image/Containerfile`](../../image/Containerfile); note that Go's workspace MVS can select newer shared dependency versions required by pfBlockerNG's `go.mod` than Andaru's `go.mod` pins.

## Installing

Andaru ships as its own operating system image, `ghcr.io/andaru-project/andaru`, built on Fedora CoreOS for x86_64 and aarch64. Design: [Andaru as an appliance image](../superpowers/specs/2026-11-18-appliance-image-design.md). The Debian package and the APT repository are no longer built.

Release and prerelease offline installer ISOs are published on GitHub Releases; see [Getting Started](../getting-started.md) for verification and installation steps, and [the installer's own document](install-seed.md). The ISO is the only install route: a stock Fedora CoreOS that is rebased onto the image by hand does not boot it, because only the installer makes the partition `andaru-var`, which holds `/var`.

**Signatures.** Every release image is signed with Andaru's cosign key. The image refuses an update that the key did not sign:

- the public key is [`image/cosign.pub`](../../image/cosign.pub), installed as `/etc/pki/containers/andaru.pub`;
- the key file's SHA-256 is `91be11def530307f6afc91290006b25ea5ddfb4c3ce0e98f4bf9e8bb1899b3b7`;
- `/etc/containers/policy.json` requires that signature for `ghcr.io/andaru-project`, except `ghcr.io/andaru-project/andaru-nightly`, which requires the nightly key instead (see Nightlies below). It requires the same keys for the Quay mirror's names (see Quay mirror below). Other registries keep Fedora CoreOS's behaviour.

To check an image by hand: `cosign verify --key image/cosign.pub ghcr.io/andaru-project/andaru:<version>`.

Images are signed with cosign 3 in its older format, a signature in a `.sig` tag, because the tools on the box cannot check the newer Sigstore bundles ([#1080](https://github.com/andaru-project/andaru/issues/1080)). The signature of a release's `SHA256SUMS` is such a bundle.

**SBOM and provenance.** For each release image, Andaru's, Netplane's and that of Netplane for Home Assistant, the release workflow attests two things before it moves a tag: a software bill of materials per architecture (CycloneDX: the distribution's packages, the Go modules, and the npm packages in the lock file of the web interface, without those for development; Netplane's pages use only some of them), and the commit and workflow that built the image. GitHub signs them with the workflow's own identity, not with Andaru's key, and keeps them by digest, so they hold for the copy on Quay too, under the name at `ghcr.io`. They do not say that a build passed the install gate, which runs at the same time. The box does not check them. To check them by hand, with `gh` signed in, and `skopeo` and `jq` for the SBOM:

```sh
version=1.2.3
image=ghcr.io/andaru-project/andaru
set -- --repo andaru-project/andaru --signer-workflow andaru-project/andaru/.github/workflows/release.yml \
  --source-ref "refs/tags/v$version" --format json

# The commit and the workflow. "image" must be the one you asked for: a digest alone does not say which image it is.
gh attestation verify "oci://$image:$version" "$@" --jq '.[0].verificationResult |
  {image: .statement.subject[0].name, commit: .signature.certificate.sourceRepositoryDigest, workflow: .signature.certificate.buildSignerURI}'

# The SBOM of one architecture; the file is empty when it is that of another image.
digest=$(skopeo inspect --raw "docker://$image:$version" | jq -r '.manifests[] | select(.platform.architecture == "amd64").digest')
gh attestation verify "oci://$image@$digest" "$@" --predicate-type https://cyclonedx.org/bom \
  --jq ".[0].verificationResult.statement | select(.subject[0].name == \"$image\").predicate" >sbom.json
```

**An update is on trial** after its restart, until the box has worked with it for a minute ([design](../superpowers/specs/2026-12-29-update-rollback-design.md)). `andaru-update-state.service` takes a snapshot of `/var/lib/andaru` before anything of Andaru starts, and `andaru-update-trial.service` checks the box for up to 10 minutes: the engine and the web interface answer, the confirmed configuration runs, its network is up, its services answer and the blocklists are not empty. What already failed before the update does not count. When the check fails, the box restarts by itself into the image before it, with the state from before the update; the same happens after three starts without a result. A kernel that does not get that far is counted by the boot loader (`/boot/grub2/custom.cfg`, Andaru's own file, written at the shutdown into an update), which starts the image before it after three attempts. Until the check has a result, every request that would change something is refused with `409 UPDATE_TRIAL`, and so are `andaru ctl`'s, the update, rollback and restart helpers and a factory reset; the settings repository waits, and a sign-in through the provider that would change an account is refused. Reading and signing in and out go on, and so do the previews of a restore and of a finished upgrade. `/var/lib/andaru-update/record.json` says which images passed, what is on trial, and which update failed last, when and why; the header of [`andaru-update-state`](../../image/files/usr/libexec/andaru-update-state) describes it. The first image on a box has nothing to go back to, so its check only notes the result; it is also what lets `andaru-install-cleanup.service` delete what the installer left.

**What the web interface knows of it.** `GET /api/v1/session/update-trial` answers `{"onTrial": bool}` to every signed-in person, whatever their role; the web interface shows its banner from it, and polls only while a trial runs or the answer cannot be read. The engine reads the last failed update from `record.json`, never from logs, and tells of it once:

- **Notification** `update/failed`, for holders of `status.read`: critical, or a warning when another image was started before the check had a result (`left`), which may have been on purpose. The file `update-failed-told` in the engine's state directory names the failure that was told, so a dismissed notification stays away; the state from before the update does not have it.
- **Audit event** `update.reverted` by `system:root` at the time of the return (of the entry, when the clock is behind it), with the version as its target. A version that could not go back has none, because nothing was undone.
- **`failed` in `GET /api/v1/system/update`**: the version, its reason and what the check found, as messages with keys, and `place`, where its image is now: `booted`, `staged`, `rollback` or `available`, or none. A failed image is left out of `available`. The answers to the actions leave `failed` out, as they do not need `status.read`. `failed` is left out while an update is on trial, and gone once one has passed. The `detail` of a snapshot that could not be made stays in the record and the logs: a command's words may name what is secret. A status saved before the return still has the failed image staged; the engine recognizes it by the boot ID saved with it and serves it without the restart it offered. `POST /api/v1/system/update/rollback` tries an image again whose `place` is `rollback`, `POST /api/v1/system/update/stage` one that is `available`; both lead to an ordinary trial.

**From source:** `podman build -f image/Containerfile --build-arg VERSION=0.0.0-dev -t andaru:dev .` builds the image for this machine's architecture, `sh scripts/ci/rechunk.sh andaru:dev` rebuilds its layers as releases are, and `sh scripts/ci/image-smoke.sh andaru:dev 0.0.0-dev` checks it.

**Licenses.** The image build collects the license texts of the third-party code it links and bundles, so nobody keeps a list. A new dependency is picked up by itself, and one without a license file fails the build:

- [`image/go-licenses.sh`](../../image/go-licenses.sh) copies those of Go and of every module that a built program's own build information (`go version -m`) names, to `/usr/share/licenses/andaru/go/` and, for pfBlockerNG's programs, `/usr/share/licenses/pfblockerng/go/`;
- `npm run build` writes those of the packages Vite bundled (its `build.license` list) with [`web/scripts/licenses.mjs`](../../web/scripts/licenses.mjs), which the image has in `/usr/share/licenses/andaru/npm/`.

The Netplane images have theirs under `/usr/share/licenses/netplane/`, which the release also carries as an archive beside each standalone binary. Each dependency has a folder `<name>@<version>`. When a package publishes no license file, look for a newer version that does. The collection does not see a notice that a Go module has only in a source file's header, a package that only a style sheet's `@import` or a web worker brings into the bundle (the web interface has neither), or a second license file of an npm package.

Fedora's packages bring their own texts, except those that Fedora CoreOS leaves out of its base with the documentation: [`image/rpm-licenses.sh`](../../image/rpm-licenses.sh) puts every license file that the package database names and the image lacks back in its place, from the same build of its package at Koji, Fedora's build system ([#771](https://github.com/andaru-project/andaru/issues/771)). It goes by file names, so it does not see a license under another name, nor a package that Fedora ships without one.

**Source notice.** [`image/sources.sh`](../../image/sources.sh) writes `/usr/share/licenses/andaru/SOURCES.txt` from the package databases of the image and of its base, whose packages are the live system of the ISO. The ISO build puts it on the ISO, and for x86_64 adds the version of `syslinux` that the file on the ISO matches, as no package database names it ([#770](https://github.com/andaru-project/andaru/issues/770), [Source Code](../source-code.md)). The build fails for a package that names no source RPM, the image check (`scripts/ci/image-smoke.sh`) for one that the notice lacks, and the ISO build without the notice or for a `syslinux` it cannot name. For a release that is not a prerelease, the release workflow also archives the source RPMs with [`scripts/ci/source-rpms.sh`](../../scripts/ci/source-rpms.sh), and moves no tag that boxes follow and publishes no release until it has all of them.

**On a booted box:** `sh image/iso/gate/branch.sh`, as root on a Debian host with KVM and `/dev/net/tun`, builds this checkout's image and ISO, runs the install gate (see Releasing below) on the ISO in a VM, and deletes everything but the console log and podman's build cache. `GATE_FS=btrfs` installs on btrfs instead of XFS. Run only a branch you trust: its scripts and its Containerfile run as root. With `--keep` the VM stays once the gate has passed, until Ctrl-C or until it powers off, for trying a change by hand; the command prints how to reach it and its password. The script's header lists what it needs and how to send a commit to the project's own host.

**Every day** the [Gate workflow](../../.github/workflows/gate.yml) runs the same on `main`, once with each file system. On a release branch it runs at each push instead. It holds neither a nightly nor a merge: a failure only shows there, and its console log is kept. Run it by hand from the Actions tab.

**Fedora CoreOS.** [`image/Containerfile`](../../image/Containerfile) names the base by version and digest: the newest of Fedora CoreOS's `stable` stream. Every day the [Fedora CoreOS workflow](../../.github/workflows/coreos.yml) looks for new versions. For a new stable one it opens a pull request to `main` and one to the newest release branch, each once, that moves the base; press "Approve workflows to run" on it to start CI, and wait for its two Gate jobs as well, which install and boot the image: merging does not wait for them. Nothing merges it by itself. When the `testing` or `next` stream has moved, it runs the gate on `main` built on that version, each day until it passes, and keeps one issue open while it does not. That holds nothing up either.

**Release branches** (maintainers): `main` keeps moving, and follows the newest commit of pfBlockerNG's `devel`. To cut version X.Y when its testing starts:

1. On GitHub, create `release/X.Y` from the commit of `main` that the nightly was good on.
2. Open a pull request to the branch that sets `PFBLOCKERNG_COMMIT` in [`image/Containerfile`](../../image/Containerfile) to the full commit that this nightly was built with (`/usr/lib/pfblockerng/COMMIT` on a box).

A pin moves in a pull request to the branch. For Fedora CoreOS the daily workflow (above) opens it; for pfBlockerNG, change the commit by hand. A fix goes to `main` first and then to the branch, as [`AGENTS.md`](../../AGENTS.md) says under "Landing". A branch gets CI on each pull request and the install gate at each push to it. The daily checks look at the newest branch only.

**Releasing** (maintainers): a version X.Y and its prereleases are released from the branch `release/X.Y`, never from `main`. There, `image/Containerfile` pins what goes into the image: `PFBLOCKERNG_COMMIT` is a full commit of pfBlockerNG's `devel`, from which Core, the Outpost and Andaru's Go engine are all built, and `BASE_IMAGE` a version of Fedora CoreOS with its digest, which for a release has to be of the `stable` stream. The workflow refuses a tag elsewhere or without these pins. To release, first merge a pull request to that branch that gives the section "Next release" of [`RELEASE-NOTES.md`](../../RELEASE-NOTES.md) the version as its heading, such as `## 1.2.3`: the workflow publishes that section, and stops before it builds anything when the section is missing or empty. When no change since the last release needed a note, the section says so in a sentence. The section of a release that is not a prerelease also takes in what its prereleases' sections say, as its users come from the release before. A pull request that was open meanwhile may leave its note in the renamed section after a merge or rebase: move it to a new "Next release". Then push a tag on that pull request's commit on the branch, as a later commit may hold a change whose note is not in the section. `v1.2.3` is a release, `v1.2.3-a.N` (alpha), `v1.2.3-b.N` (beta) and `v1.2.3-rc.N` (release candidate) are prereleases; with the dot, `rc.10` sorts after `rc.9`. Tags must be signed: `git tag -s v1.2.3`. After the release, a pull request to `main` adds the version's section there and takes its notes out of "Next release", so that the next version does not list them again. The release workflow builds both architectures, pushes them unsigned as `1.2.3-amd64` and `1.2.3-arm64`, signs the multi-architecture index in the `image-release` environment and builds the ISOs from it. For a release and a release candidate, and for an alpha or a beta when anything on the first-boot path ([`image/iso/gate/paths`](../../image/iso/gate/paths)), the Fedora CoreOS base, the image's package set (its `rpm -qa`, versions included) or its commit of pfBlockerNG changed since the last published release, the install gate ([`image/iso/gate/gate.sh`](../../image/iso/gate/gate.sh)) then installs the x86_64 ISO in QEMU by answering the installer on the serial console, taking the DHCP server it offers on the management LAN. It boots the result, checks the web interface against the URL and fingerprint the console shows and that the console shows the install settings confirmed, reboots before signing in and checks the web interface again, signs in as `admin` with the password given to the installer and checks that `admin`/`admin` is refused, checks that the install settings are the only change, confirmed and live, and that they hold the management LAN's DHCP server with the range offered, reboots and checks again, then logs in on the serial console as `admin` with the same password and checks that it is in `wheel`. Then, as root on the box, it gives the engine a catalog the gate signs with a key of its own, bind-mounted over the image's, turns SELinux's dontaudit rules off (`semodule -DB`), installs the gate's add-on ([`image/iso/gate/catalog`](../../image/iso/gate/catalog)) previews it, which runs its render script in the sandbox, and removes it, and fails unless the preview holds the file the script wrote or if any SELinux denial was logged meanwhile. Then it applies and confirms one configuration ([`image/iso/gate/services.jq`](../../image/iso/gate/services.jq)) that gives the box a WAN and turns on DHCPv6, SSH, an OpenVPN server, IPsec, UPnP, the metrics exporter and log forwarding beside the DHCPv4 and DNS of the install, waits for UPnP and IPsec, which the apply itself does not check, to run, and fails if any SELinux denial was logged since the boot, with the dontaudit rules back on ([`image/iso/gate/denials.sh`](../../image/iso/gate/denials.sh) says which do not count). It checks that the services start, not what they do, except for DNS, which must answer over UDP and TCP from the program that has the port, and for the log: each packet that a logged rule refuses the LAN client, and each from the WAN that no rule matches, is in the firewall log once, both kinds reach a syslog server on the LAN, the kernel's log holds none, a packet that a pfBlockerNG list with `log` matches is in the firewall log and reaches the syslog server too, the firewall log's journal has the configured size, and a service's line that starts with `<3>` is an error. It crashes Unbound: the crash report must reach the syslog server, and one that an ordinary user made up must not. It also adds a device on the management LAN and checks that the box reads it over the network, through `andaru-netplane`. Then it updates the box through the web API: it adds a layer to the image on the ISO, signs the result with a key of its own and serves it from a registry on the management LAN as the tag the box tracks ([`image/iso/gate/update.sh`](../../image/iso/gate/update.sh) points the box there). It checks that the box refuses it for its signature and stages nothing; that, once the gate's key has replaced Andaru's, the box stages it and reboots into it; that the update passes its trial and its snapshot is deleted; and that a rollback brings the first image back, each time with the same certificate, password and configuration, a change made after the trial included. Then it updates the box to an image whose engine cannot start, and which changes a file in the state: the box must come back by itself, with the first image and the file as it was. Last, without `--keep`, it runs a factory reset and checks that one installation, deployment and kernel is left, with no file or log entry from before it, and that the box came up without a failed unit or an SELinux denial ([`image/iso/gate/reset.sh`](../../image/iso/gate/reset.sh)); that it is back on its management LAN, live and confirmed, with the web interface at the URL and fingerprint the console shows; and that the new password signs in and the old one is refused. Only after the gate, and once the SBOMs and the provenance (above) are attested, does the workflow tag Netplane, tag the index `1.2.3` and `next`, and `stable` for a release, and, once the Quay mirror (below) has moved the tags too, publish the GitHub release: a failed gate moves no tag and publishes no release, and a failed mirror job holds the release until it is rerun. A box installed from an ISO tracks its channel's moving tag, never its version tag, which never moves: a release's ISO tracks `stable`, a prerelease's `next`, which prereleases and releases move, so a prerelease box moves on to the next prerelease or the release. A moving tag, `latest` of Netplane and GitHub's latest release included, only ever moves to a higher version: 0.6.1 after 0.7.0-a.1 moves `stable` and leaves `next`. An ISO built for nightlies (`image/iso/build.sh ghcr.io/andaru-project/andaru-nightly nightly …`) tracks `nightly`.

**Standalone Netplane.** The same workflow publishes `ghcr.io/andaru-project/netplane`, signed with the same key and tagged `1.2.3`, and `latest` for a release, and attaches a static `netplane` binary per architecture, with an archive of its licenses, to the release. Running and building it: [packaging/netplane/README.md](../../packaging/netplane/README.md). The first release that publishes it creates the GHCR package, private as GitHub makes every new package: make it public once, in the organisation's package settings, before announcing the release.

**Nightlies.** [andaru-project/andaru-nightly](https://github.com/andaru-project/andaru-nightly) builds `main` every night it moved, and publishes it as `ghcr.io/andaru-project/andaru-nightly`. Each nightly gets a version tag, `v<YYYY-MM-DD>.<N>.<commit>` (the UTC date, the day's build number and the first 7 characters of the commit), and the floating tag `nightly`. They are signed with a separate nightly key, [`image/cosign-nightly.pub`](../../image/cosign-nightly.pub) (SHA-256 of the file `81b5e2f56d50905656c43ff646728388aca76e35ddcc1cfc26ffb097053f1f9d`). The image's policy trusts that key only for the `andaru-nightly` repository, so it can never sign a release. A box follows nightlies with `bootc switch --enforce-container-sigpolicy ghcr.io/andaru-project/andaru-nightly:nightly`.

**Quay mirror.** Both workflows copy each signed image, with its signatures and digests unchanged, to `quay.io/andaru-project/andaru` and `quay.io/andaru-project/andaru-nightly` ([`scripts/ci/mirror-image.sh`](../../scripts/ci/mirror-image.sh)). In a lab test, a 933 MB image pulled about twice as fast from there as from ghcr. The image's `/etc/containers/registries.conf.d/50-andaru-mirror.conf` makes Quay a mirror of those two repositories only, so boxes keep the ghcr name and the policy above. A pull tries Quay first, tags included, and falls back to ghcr only when Quay lacks the image or does not answer; once Quay has served a manifest, its layers come from Quay too. So Quay decides which signed image `stable`, `next` and `nightly` name. It cannot make a box take an unsigned image, but a stale or altered tag there holds boxes on an older signed one, or takes them back to one, as a ghcr tag could. Until a release's mirror job succeeds, boxes may still see the previous `stable` or `next`, but not reliably: the ghcr tags have already moved and a box that cannot reach Quay falls back to them, and the job copies one tag at a time, so a failure can leave `next` moved and `stable` not. Rerun the job when it fails: the rerun completes the tag set. `/etc/containers/registries.d/andaru-mirror.yaml` enables signature attachments for the mirror, without which the pull is refused for lack of a signature. A box may also name the mirror itself, as in `bootc switch --enforce-container-sigpolicy quay.io/andaru-project/andaru-nightly:nightly`: the policy requires the same key for each Quay repository as for the ghcr repository it mirrors, and a signature made for that ghcr repository (`exactRepository`), since the mirror holds the ghcr signatures unchanged. Without those two scopes a Quay name would fall under the policy's default for other registries and pull unverified. A build with another `SIGNED_NAMESPACE`, such as a lab build, gets no mirror and no mirror scopes in its policy, nor does one with `--build-arg MIRROR_NAMESPACE=`. Each repository has its own robot, with write access to that repository only, so the nightly environment cannot retag a release: `andaru-project+andaru` in the `image-release` environment and `andaru-project+andaru-nightly` in `nightly-signing`. Its token is the environment's `QUAY_TOKEN` secret, and its name the `QUAY_USERNAME` variable.

## Run and inspect

For a trusted developer build, start the engine as root:

```sh
sudo "$BUILD_DIR/andaru" engine
```

To add devices to Netplane too, give the engine the service that connects to them, which systemd starts on an installed appliance:

```sh
sudo systemd-socket-activate --listen=/run/andaru-netplane.sock "$BUILD_DIR/andaru" netplane
```

From another terminal:

```sh
sudo "$BUILD_DIR/andaru" ctl links
sudo "$BUILD_DIR/andaru" ctl openapi
```

There is no default password ([#489](https://github.com/andaru-project/andaru/issues/489)). On an installed box, the engine creates the first administrator, `admin`, from the hash of the password the installer asked for, which the install seed carries. A development engine started on an empty state directory has no seed and so no administrator: the web interface signs nobody in until the password is set as root with `sudo "$BUILD_DIR/andaru" ctl users admin-password`. The administrator then configures everything else in the web interface's usual pages; there is no setup assistant. The installed box's console account `admin` has the same password, and follows each change of it ([#535](https://github.com/andaru-project/andaru/issues/535), [the install seed](install-seed.md)). The identity store keeps the console's crypt(3) hash beside the password it was made from, and backups with credentials and the settings repository carry it, so a restore or a standby's settings sync that brings back `admin`'s password gives the console the same one ([#538](https://github.com/andaru-project/andaru/issues/538)). The account `admin`'s password always carries that hash, and no other account's does: a restore refuses documents that break this, and an account with a password cannot take the login `admin`.

The default endpoint is `/run/andaru/engine.sock`. An explicitly selected endpoint is supported on both commands; flags precede the CLI operation:

```sh
sudo "$BUILD_DIR/andaru" engine --socket /run/andaru-dev/engine.sock
sudo "$BUILD_DIR/andaru" ctl --socket /run/andaru-dev/engine.sock links
```

The engine creates only the final parent directory when it is absent. Existing parents must be root-owned directories with mode `0700`, not symlinks. The socket is explicitly set to `0600`, independently of umask. Paths must be canonical, absolute and shorter than 108 bytes. Ancestors must also be root-controlled: root-owned, non-symlink directories, with no group/other write access unless protected by the sticky bit. Root-owned private directories directly below `/tmp` or `/var/tmp` can satisfy that rule; user-owned ancestors and aliases such as `/var/run` do not. Use `/run` directly.

A pre-existing endpoint of any kind at the root socket's path is refused, including a stale socket. Stop its owning service and investigate it; the program never blindly removes an existing path or recursively deletes a directory. The web socket is the one exception: its directory comes from tmpfiles.d, which systemd does not clear, so the engine holds a lock beside it (the socket's path with `.lock` appended, a root-owned 0600 file) and, under that lock, replaces a root-owned socket nothing listens on. Anything else at that path is refused, and a second engine on the same web socket fails on the lock. On normal shutdown it closes its listener and removes only the socket matching its ownership evidence, leaving a replacement untouched. systemd owns runtime-directory cleanup after a supervised crash.

Only kernel-verified UID 0 peers are allowed in this increment. User/UID-like HTTP headers, cookies and bearer text do not grant authority. This is local-console/administrator access, **not** the future application-user authentication model. Application authentication and permissions must be implemented before `andaru-web` or any network-facing API is enabled. Use custom sockets only when you trust the endpoint; the CLI has no arbitrary HTTP-host option and follows no redirects.

## Wire contract

The actual OpenAPI 3.1 document is embedded from [`internal/engine/openapi.json`](../../internal/engine/openapi.json) and served by the engine itself.

| Resource | Result |
| --- | --- |
| `GET /api/v1/status/links` | Complete current snapshot as `{"items":[...]}` |
| `GET /api/v1/status/lldp` | Live LLDP (802.1AB) neighbors reported by systemd-networkd (`networkctl lldp`) as `{"items":[...]}` |
| `GET /api/v1/status/offloads` | Live state of the offloads Andaru manages on each Ethernet device (`ethtool --json -k`) as `{"items":[...]}`: whether each runs, whether the device can change it, and what leaving it at Default runs on that device when known |
| `GET /api/v1/status/usage` | How hard the box is working now: processor tick counters, load, memory and swap, the room on each device and ZFS pool (one row each, however often it is mounted; FUSE, network and memory file systems are not listed), the connection-tracking table, temperatures. Read at each request; the processor counters are cumulative |
| `GET /api/v1/status/traffic` | The last hour of every network interface's cumulative counters, read every 5 seconds and kept in the engine's memory only. `?since=` with the time of the newest reading a client holds gives only what came after |
| `GET /api/v1/status/system` | What the box is, read from `/proc` and `/sys` at each request: the Andaru version, the kernel, the CPU and its features, the hardware as its firmware names it. What a machine does not report is an empty string or list, and a null boot time |
| `GET /api/v1/openapi.json` | The implemented OpenAPI contract |
| `GET /api/v1/schema` | Public declaration/write/redacted-view JSON Schema; private secret-store layout is not served |
| `GET /api/v1/config` | Latest saved snapshot, labelled `state:"saved"`, never active state |
| `GET/POST /api/v1/config/{collection}` | List/create links, segments or zones |
| `GET/PUT/DELETE /api/v1/config/{collection}/{id}` | Read, version-checked replacement or deletion |
| `POST /api/v1/config/changes` | All-or-nothing batch, including references between new objects |
| `GET /api/v1/versions` | Bounded saved history, default 50/max 100; exclusive `before` cursor |
| `GET /api/v1/versions/{id}` | Secret-free immutable saved snapshot |
| `GET /api/v1/versions/retention?keepSavedVersions=N` | `{"removes": n}`: how many saved versions saving that setting would remove, its own saved version counted (N from 10 to 100000) |
| `GET /api/v1/preview/network` | Files a saved version would hand to systemd-networkd and pppd on this host, redacted, with findings; `state:"preview"`; optional `?savedVersion=N` |
| `GET/POST /api/v1/config/aliases/{addresses\|ports}`, `…/{id}` | Address aliases and port aliases, which rules, NAT entries and the management section name |
| `GET /api/v1/aliases/addresses/status` | For each address alias of the saved head fed from a URL or from host names, the state of its saved source: `id`, `name`, `kind`, `lastSuccess` and `lastAttempt` (null when never), `entries` in its last good list, `lastError`, `failures` in a row, and for a host-name alias `names`: `{name, addresses, error, resolvedAt}` |
| `POST /api/v1/aliases/addresses/{id}/refresh` | Ask for such an alias's list now, for its saved source and its live one (`configuration.write`): 202 `{"request": "<id>"}`, the saved source's request; within 10 s of the last refresh of the alias, 202 with that refresh's request and nothing sent; 404 for an ID that is not an alias of the saved head; 503 when the request cannot be recorded, and then it is not sent |
| `GET /api/v1/pfblockerng/status` | Whether a list, or a DNS setting that blocks by itself, is on and, while one is (`crowdsec`, the state of the CrowdSec bouncer, is there while CrowdSec is on, with or without a list), whether pfBlockerNG's Core and Outpost run, the Update that runs or ended last, whether a change still waits for an Update (`waiting`: Core says so, or it has not been told yet that the running settings may take effect, as before an apply that changes them is confirmed; with `nextUpdate`, the next quarter hour, at which Core starts it, whether or not a scheduled download is due; `applyPending` while an apply awaits its confirmation), the lists that are on (`lists`), each feed with its last successful check (`feeds`), the last daily check for new country data that succeeded (`countriesCheckedAt`), and the lists and feeds that failed (`failures`: the `kind` of what failed, `list`, `combined`, `feed`, `country`, `asn`, `category` or `shared`; its `id`, `name` and `family`, which is `dns` for what the DNS lists have; `refs` with the countries, AS numbers or categories that failed alike; `since`; and the `reason` as a message) (`status.read`). Without either: `enabled` false, and `core` and `outpost` false whether they run or not |
| `GET /api/v1/pfblockerng/catalog?locale=pt-BR` | pfBlockerNG's catalog of known IPv4, IPv6 and DNSBL feeds, as its Core uses it (`GetFeedCatalog`), or, while Core does not run or answer or its catalog does not read, as the image ships it: the categories of what feeds block, each feed with its ID, its categories, what is known of it (such as its license and how often it is updated), the script it needs and the credentials it signs in with, and those credentials with where one registers (`configuration.read`). The texts are pfBlockerNG's, in `locale` where it has them, else in English. `version` is the catalog's, and `waiting` that of a newer one that Core has downloaded, if there is one. 503 `CATALOG_UNAVAILABLE` when neither reads |
| `POST /api/v1/pfblockerng/catalog` | Use the newer catalog that waits, at once and without an apply: `{"version": "v2026-12-31.3.a1f89cb"}` (`configuration.apply`), audited as `pfblockerng.catalog_accepted` with the version. Predefined feeds follow it from their next download on; feeds and versions of one's own keep their settings, but a script of pfBlockerNG's that they name is replaced or removed with the catalog. 200 with the version, also for the one in use; 400 for anything else; 409 `CATALOG_NOT_WAITING`; 503 `PFBLOCKERNG_UNAVAILABLE` while Core does not answer or cannot write its files, or `AUDIT_UNAVAILABLE` |
| `GET /api/v1/pfblockerng/countries` | The countries that a list can hold, as pfBlockerNG ships them: each two-letter code with its continent (`configuration.read`). 503 `COUNTRIES_UNAVAILABLE` when the file is missing or of another form |
| `GET /api/v1/pfblockerng/doh-servers` | The names of the DNS over HTTPS servers that `blockDoh` blocks, as pfBlockerNG ships them (`configuration.read`). A save that adds another one to `dohServers` of the DNS settings or a policy is refused, unless the file does not read. 503 `DOH_SERVERS_UNAVAILABLE` when the file is missing or names no server |
| `POST /api/v1/pfblockerng/text-check` | Which lines of a Custom List its save would refuse, without saving it: `{"id", "family", "content", "text", "lists"}`, the feed as its save would have it, with a text of at most 256 KiB, and the IDs of the saved lists that are to hold it (`configuration.write`). 200 `{"lines": [{"line": 2, "reason": {…}}]}`, at most 20 of them; 400 `INVALID_REQUEST`; 503 `PFBLOCKERNG_UNAVAILABLE` while Core cannot be asked |
| `POST /api/v1/pfblockerng/upstream-check` | Ask Core to check one ODoH pair from Network > DNS (`configuration.write`). Send `{"host", "relay"}` with the server hostname and the relay’s full HTTPS URL. 200 `{"works": true}` or `{"works": false, "reason": {…}}` when the check runs, with a reason when Core gives one. 400 `INVALID_REQUEST` for an invalid pair. 503 `PFBLOCKERNG_UNAVAILABLE` when Core does not answer. |
| `GET /api/v1/pfblockerng/unlocks` | The blocked addresses that are let through for a while, the one that ends first at the top: `address`, `expiresAt`, `remainingSeconds` and the `lists` (`id`, `name`) that held it when it was unlocked (`configuration.read`). `queued` says that the last change is not carried out yet: it takes seconds with very large lists, waits while an Update runs or the Outpost does not, and then happens by itself, unless the unlock has ended by then. pfBlockerNG's Core holds them; no configuration, history or backup does. Without a list that is on: `enabled` false. 503 `PFBLOCKERNG_UNAVAILABLE` |
| `POST /api/v1/pfblockerng/unlocks` | Let one address through without an apply, in every list that blocks and holds it: `{"address": "192.0.2.1", "duration": "5m"}`, the duration `1m`, `5m`, `15m`, `1h` or `24h` (`configuration.apply`), audited as `pfblockerng.unlocked` with both. An address that is unlocked already gets the new end. 200 `{"queued": false}`, or `true` while the change waits, as `queued` above; 400 `INVALID_ADDRESS` or `INVALID_DURATION`; 409 `NOT_BLOCKED` (no list that blocks holds it), `CUSTOM_SOURCE` (a Custom List of a list does, alone or in a network; the message names the lists to look in), `LISTS_CHANGE` (the lists have just changed, and the unlock may not be made: see whether it is, and try again in a few minutes) or `PFBLOCKERNG_OFF`; 503 `PFBLOCKERNG_UNAVAILABLE` |
| `DELETE /api/v1/pfblockerng/unlocks/{address}` | End an unlock before its time (`configuration.apply`), audited as `pfblockerng.locked`: 200 `{"queued": false}` or `true`, as above; 404 `NOT_UNLOCKED`; 409 `LISTS_CHANGE` or `PFBLOCKERNG_OFF`; 503 `PFBLOCKERNG_UNAVAILABLE` |
| `GET /api/v1/pfblockerng/addresses/{address}` | What pfBlockerNG's Core says now of one address (`configuration.read`): its `country` and network (`asn`, `asName`), in `crowdSec` the address or network by which CrowdSec bans it, if it does and Core can tell, and the `groups` of the running configuration that say something of it, each with its `state` (`held`, `unlocked` with `unlockedUntil`, `exempt`, or `unknown`), whether a newer set is `pending`, the `feeds` with their `entry`, and in `reputation` the network that Reputation blocks as a whole, if it has the address: `feeds` then names a feed only if it lists the address itself. Of several Deny groups that list an address and act in the same directions, Core usually keeps it in the first. `known` is false when Core cannot look into its sets or the engine knows no running configuration: then no group does not mean that none has it. `enabled` is false without an IP group that is on, and Core is not asked. 404 `NOT_FOUND` for what is no address; 503 `PFBLOCKERNG_UNAVAILABLE` |
| `POST /api/v1/pfblockerng/update` | Make the lists from the running configuration now, and download the feeds that are new or failed before. The body is optional: `{"forceParse": true}` reads every feed's last download again (alone, it does not try a feed that failed again if that has a download), and `forceDownload` also downloads again, whether due or not: `none` (the default), `scheduled` (every feed but one that has its list and is downloaded once or never updated), `feeds` (every feed) or `all` (the country data too); 400 for anything else (`configuration.write`), audited as `pfblockerng.update`: 202 `{"ok": true}` once the Update is admitted; 409 `PFBLOCKERNG_OFF`, `APPLY_PENDING` or `UPDATE_RUNS`; 503 `PFBLOCKERNG_UNAVAILABLE` while Core does not answer |
| `GET /api/v1/status/ddns` | Each dynamic DNS entry's run state (`status.read`): see [Dynamic DNS](#dynamic-dns) |
| `POST /api/v1/ddns/{id}/update` | Send an enabled dynamic DNS entry's addresses now (`configuration.write`), audited as `ddns.update`: 202 `{"ok": true}`; within 10 s of the entry's last one, 429 `RATE_LIMITED` with `Retry-After`; 404 for an ID that is no enabled entry |
| `GET /api/v1/config/aliases/search` | Similarity search over saved address or port aliases (`type`, optional `q`, `kind`, `family`, `excludeGroups` (for a group's member picker: it also leaves out address aliases fed from a URL or host names, which cannot be members), `exclude`, `limit`, `lists` (`true`: also pfBlockerNG's alias lists that are on)); when `q` is omitted or blank, returns eligible aliases ordered by name up to `limit`, otherwise returns ranked matches with highlight segments |
| `GET/POST /api/v1/config/rules` | The firewall rules in execution order with the list's `version`; `POST ?before=<rule id>` places a new rule |
| `GET/PUT/DELETE /api/v1/config/rules/{id}` | One rule, version-checked like any object |
| `PUT /api/v1/config/rules/order` | Reorder the rules: every rule ID once, `If-Match: "order.N"`; replies with the new `order` and its `version` |
| `GET/POST /api/v1/config/nat/{port-forwards\|one-to-one}` | An inbound NAT list in evaluation order with its `version`; `POST ?before=<entry id>` places a new entry |
| `GET/PUT/DELETE /api/v1/config/nat/{list}/{id}` | One NAT entry, version-checked like any object |
| `PUT /api/v1/config/nat/{list}/order` | Reorder a NAT list, as for the rules |
| `GET/PUT/DELETE /api/v1/config/management`, `/api/v1/config/nat/outbound` | Single objects, `If-Match: "management.N"` / `"nat.outbound.N"`, `0` while unset; a read of an unset one answers `{"value":null,"version":"0"}`, as for every singleton |
| `GET/POST /api/v1/config/pfblockerng/ipLists`, `GET/PUT/DELETE …/ipLists/{id}`, `PUT …/ipLists/order` | pfBlockerNG's IP lists in order, as the rules are. A list's rules log what they match, unless its `log` is `false`. `pfb-core` checks a save that changes what it reads |
| `GET/POST /api/v1/config/pfblockerng/ipFeeds`, `GET/PUT/DELETE …/ipFeeds/{id}` | The feeds and Custom Lists that the lists' entries name by ID, each once for any number of lists. A new one may bring its ID, a UUID: a feed of the catalog has the catalog's. One that a list has cannot be deleted |
| `GET/POST /api/v1/config/pfblockerng/dnsLists`, `GET/PUT/DELETE …/dnsLists/{id}`, `PUT …/dnsLists/order` | The lists of names that pfB-DNS blocks, in order. They work only while the DNS service is on. One with `policyOnly` blocks only for the clients of the policies that name it |
| `GET/POST /api/v1/config/pfblockerng/dnsFeeds`, `GET/PUT/DELETE …/dnsFeeds/{id}` | The feeds and Custom Lists of the DNS lists, as `ipFeeds` are those of the IP lists. No feed of one has the ID of a feed of the other |
| `GET/POST /api/v1/config/pfblockerng/users`, `GET/PUT/DELETE …/users/{id}` | The people and devices that DNS policies are for, each by its `identifiers`: addresses, networks and MAC addresses |
| `GET/POST /api/v1/config/pfblockerng/userGroups`, `GET/PUT/DELETE …/userGroups/{id}` | Whom a DNS policy is for: `users`, `networks` and address `aliases` |
| `GET/POST /api/v1/config/pfblockerng/policies`, `GET/PUT/DELETE …/policies/{id}`, `PUT …/policies/order` | The DNS policies, in order: what pfB-DNS does otherwise for the members of user groups, always or while a Schedule is active. Of their rules for a name, and those of `dnsSettings`, which come last, the strongest blocks or permits it: a list of your own text, then TLD Allow and IDN Blocking, then feeds. Between equals, and for the other settings, the first policy decides. A policy's `dohServers` are blocked besides those of `dnsSettings`; only `blockDoh` false in a policy lifts these. Nothing after a `bypass` counts |
| `GET/POST /api/v1/config/pfblockerng/scripts`, `GET/PUT/DELETE …/scripts/{id}` | The administrator's own list scripts, in Starlark |
| `GET/POST /api/v1/config/pfblockerng/hooks`, `GET/PUT/DELETE …/hooks/{id}`, `PUT …/hooks/order` | The administrator's own hooks, in Starlark, in the order they run in, each with a `timeout` in seconds and `enabled`: `hook_pre_….star` before an Update builds the lists, when it builds something, `hook_post_….star` after an apply that succeeded. Core runs them as its own user, only while a list, or a DNS setting or policy that blocks by itself, is on. A save has `pfb-core` load each, without `http` at its top level. A hook can make web requests, where a redirect is refused unless `follow_redirects = True` is given, and cannot start programs. The save sees that `hook` is defined, not its parameters. A hook's text is no place for a secret: one written into it is the administrator's own responsibility |
| `GET/POST /api/v1/config/pfblockerng/credentials`, `GET/PUT/DELETE …/credentials/{id}` | The credentials that feeds sign in with, their secrets by field |
| `GET/PUT/DELETE /api/v1/config/pfblockerng/ipSettings` | The settings of all IP lists, and of the downloads of the DNS lists too, `If-Match: "pfblockerng.ipSettings.N"`, `0` while unset |
| `GET/PUT/DELETE /api/v1/config/pfblockerng/dnsSettings` | The settings of all DNS lists, and what pfB-DNS blocks without a list, such as SafeSearch and TLD Allow, `If-Match: "pfblockerng.dnsSettings.N"`, `0` while unset |
| `GET/POST /api/v1/config/dhcp`, `GET/PUT/DELETE /api/v1/config/dhcp/{id}` | DHCP servers, one per served segment |
| `GET/PUT/DELETE /api/v1/config/dns` | The DNS service, `If-Match: "dns.N"`, `0` while unset |
| `POST /api/v1/backups` | Portable ZIP without secrets, or passphrase-encrypted age archive when secrets are explicitly selected |
| `POST /api/v1/restores/preview` | Validate an uploaded archive and report selected-store changes without saving |
| `POST /api/v1/restores` | Replace selected saved stores using the preview's saved-head precondition; never apply networking |

GET resources support HEAD without a body. Unsupported methods return `405 METHOD_NOT_ALLOWED` with the resource's `Allow` methods; unknown resources return `404 NOT_FOUND`. Missing/unverified/non-root peers get `403 FORBIDDEN` before routing/body processing. Inventory failures return `503 INVENTORY_UNAVAILABLE`, never an empty/partial success. Errors share `{"error":{"code":"...","message":"...","details":[]}}`; field details use safe request-relative JSON Pointers and conflicts may add redacted `error.current`. JSON responses are `no-store`; diagnostics never quote secret values.

`ctl` writes successful validated JSON to stdout. Transport, API, malformed-envelope and oversized-response failures exit `1` without success stdout; invalid command/arguments exit `2`. Error diagnostics are on stderr. A broken stdout pipe can of course truncate a write; the CLI reports write failure rather than returning a successful exit. Help is available with `--help`.

Each link contains `ifIndex`, `name`, `linkType`, `mtu`, `operState`, `flags`, optional `linkAddress`, optional `kind` (the kernel link kind, such as `vlan` or `bridge`; absent for a physical device), optional `permanentAddress` (the hardware address the device cannot change, which a saved Ethernet link names; a virtual link reports the one it inherits or its current address), and `addresses`. Addresses contain `family` (`ipv4`/`ipv6`), the host `address`, `prefixLength` and `scope`. Empty lists are `[]`, not `null`. Links are ordered by current kernel index; address-list order is not policy order. These are observations, **not** immutable configuration IDs; only `permanentAddress` of a link without a `kind` is the identity a saved Ethernet link matches. `operState` is the kernel's state, except that a virtual link the kernel leaves `UNKNOWN` (loopback, TUN, WireGuard, PPP, dummy) while its `flags` hold `UP` and `LOWER_UP` reads `UP`; a physical port stays `UNKNOWN`. An all-zero link-layer address is preserved when reported. An absent link-layer address is omitted, not invented.

The engine runs exactly `/usr/bin/ip -d -j address show` through an argument vector, without a shell or command override. It ignores unrelated tool JSON fields, validates required link/address data and fails the entire read on invalid data. Fixed bounds are a 2-second child deadline, 4 MiB stdout, 4 KiB retained stderr, and a 5-second/8 MiB CLI response budget. No stale snapshot cache is used.

Any stderr diagnostic from the fixed inventory command also fails the read, even
with exit status zero: iproute2 can report an interrupted, inconsistent netlink
dump that way. The API returns `503`, not a potentially incomplete snapshot.

## Saved configuration and named secrets

The engine owns `/var/lib/andaru/engine` (`0700`), with `configuration/config.db`,
`configuration/secrets.db`, their SQLite sidecars and `engine.lock` protected as
root-only files (`0600`). Active state must use a **local filesystem** supporting
WAL/shared memory and no-replace rename, not an NFS/SMB backup mount. It is one of the
directories of `/var/lib/andaru`, which holds the state that must stay together: `engine`, `sync`,
`pfblockerng`, `addons/<slug>` and `containers`, rootful Podman's storage. Outside it are
`/var/lib/andaru-update`, the record of the updates, and `/var/lib/andaru-kept`, with the
write-once first LAN, the last successful LAN, and the explicitly stored post-reset
network. `/var` is on a partition of its own, `andaru-var`, in the directory named after
the running installation (the ostree stateroot), which the image's `andaru-var-generator`
mounts. An engine-only
`--state-dir /absolute/private/path` selects isolated development state. A second
engine cannot own the same state directory, even with another socket.

```sh
sudo andaru ctl config show
sudo andaru ctl config list links
printf '%s\n' '{"name":"lan"}' | sudo andaru ctl config create zones
# Use the exact ID and version returned by your preceding read:
sudo andaru ctl config get zones "$ID"
printf '%s\n' '{"name":"trusted-lan"}' |
  sudo andaru ctl config replace --version "$VERSION" zones "$ID"
sudo andaru ctl versions list --limit 10
sudo andaru ctl versions get "$SAVED_VERSION"
sudo andaru ctl config changes < protected-changes.json
```

Network-object IDs are stable server-generated UUIDv4 identifiers; mutable names
do not break references. Secrets instead use simple scoped names such as
`WAN_PASSWORD` or `CF_DNS_TOKEN`, independently of any runtime environment binding.
The initial network API uses only the core scope. A reference is
`{"secret":"WAN_PASSWORD"}`. A create/set command adds `set` and
`expectedVersion`: `"0"` requires absence, otherwise the secret's current version.
White space around every text of a written object, a secret's new value included, is removed before any check, as it easily
comes along with what is pasted. The exceptions, each with its reason, are in `internal/config/trim.go`: the passwords of
IPsec's users, the settings of add-ons, PEM, texts of lines such as list scripts, and a few that are sent or compared exactly.
Send secret-bearing JSON through stdin from protected storage, **never argv**.
Read-back `isSet`, `updatedAt` and `version` are metadata, not write commands.
Omitting a PPPoE password on replacement retains its reference.
Cancelled stdin reads exit without sending a request. A blocked reader may remain
until the short-lived CLI process exits; the command never retries a save.

Every replace/delete requires an explicit object version. The CLI constructs the
strong `If-Match`; the server returns `428` if missing, `412` if stale and `422`
for invalid fields/references or duplicate names. No wildcard overwrite or
automatic mutation retry exists. A shared named-secret change versions all its
referrers together. Unrelated object edits do not invalidate one another.
Single-object GET/HEAD ETags cover only that object; the global snapshot version
is `Andaru-Saved-Version`, not part of the ETag-covered body. Transformed write
responses return versions but no ETag.

A change batch may carry `"expectedSavedVersion": "N"`: the batch is then refused
with `412` at `/expectedSavedVersion`, before any operation, unless N is still
the saved head, so a save from another session between a client's read and its
commit is never overwritten.

Requests are bounded to 1 MiB, depth 32 and 100 operations; each stored document
to 4 MiB and the declaration to 10,000 objects. Nulls, duplicate keys, malformed
Unicode, unknown fields and non-integer numeric wire forms are rejected.
Validation resolves topology, VLAN/PPPoE MTUs and IPv4/IPv6 references without
requiring the declared hardware to be present. It never changes host interfaces.

The configuration database's head commit publishes a complete already-durable
configuration/secret pair; attached WAL databases are not falsely treated as one
atomic transaction. Startup refuses incomplete, corrupt or foreign stores
without wiping them. Publication I/O failure fences the store, returns `503`
where possible and exits non-zero for systemd to reopen/revalidate. A lost save
response can hide a committed save: read current state before retrying.
Preparation has 3 seconds and publication a separate 2-second bound; mutation
clients allow 10 seconds, reads 5, responses 8 MiB.

All history is retained in this slice; configurable 100-version pruning awaits
live-generation protections. Failed publication can retain a root-only orphan
secret document. `secure_delete` is enabled but does not erase retained history
or promise forensic removal from WALs, snapshots, SSDs or backups.

### Notification channels

Where notifications are sent, and which: the collection `notifications.channels` (`andaru ctl config … notifications/channels`, `/api/v1/config/notifications/channels`). Design: [Notifications](../superpowers/specs/2026-11-23-notifications-design.md) ([#175](https://github.com/andaru-project/andaru/issues/175)). Channels take effect when saved, without an apply: each raise a channel's filter passes is sent to it by `andaru-outbound`.

```sh
printf '%s\n' '{"name":"ops","kind":"webhook","filter":{"minSeverity":"warning","sources":["apply"]},"webhook":{"url":{"secret":"OPS_WEBHOOK_URL","set":"https://hooks.example/T0K3N","expectedVersion":"0"},"authorization":{"secret":"OPS_WEBHOOK_AUTH","set":"Bearer TOKEN","expectedVersion":"0"}}}' \
  | sudo andaru ctl config create notifications/channels
```

- **Who:** reading them takes `configuration.read`; creating, replacing or deleting one takes `notifications.manage`, and creating or replacing one `configuration.read` as well (a channel is sent the applies and upgrade decisions that only `configuration.read` sees; the check is made when the channel is saved; disabling one is a replace, so it takes both), on these routes and in a batch on `/api/v1/config/changes` alike.
- **`kind`:** `webhook`, `ntfy`, `pushover`, `telegram` or `email`. A channel holds exactly the object of its kind's name, below.
- **`enabled`:** defaults to `true` when omitted.
- **`language`:** the locale the web UI ships (`en` today) that an e-mail, Telegram, ntfy or Pushover message is written in; English when omitted. A webhook is sent every language: each text is a message.
- **`filter`:** `minSeverity` is `info` (the default), `warning` or `critical`; `sources` names the sources to send, and an empty or absent list means all of them.
- **`webhook`:** `url` is a named secret, since webhook URLs carry tokens; its value must be an `http` or `https` URL with a host. `authorization`, optional, is a named secret sent as the `Authorization` header's value. Both are written and read like a PPPoE password; replacing a channel without `authorization` removes its reference. A channel's secrets are of the kind `notification`, a link's of the kind `password`: an object holds and sets only secrets of its own kind, whether or not another object still holds them, so neither capability reaches the other's secrets. A client cannot save a channel secret as `unresolved`, but may send back unchanged one a restore left unresolved. The URL is checked for the channels a save writes, or whose URL it sets.
- **`ntfy`:** `server`, an `http` or `https` URL with a host, such as `https://ntfy.sh`; `topic`, 1 to 64 letters, digits, `_` or `-`; and `token`, optional, a named secret sent as a bearer token. `{"kind":"ntfy","ntfy":{"server":"https://ntfy.sh","topic":"andaru-alerts","token":{"secret":"NTFY_TOKEN","set":"tk_…","expectedVersion":"0"}}}`
- **`pushover`:** `token`, the application's token, and `user`, the user or group key, both named secrets. `{"kind":"pushover","pushover":{"token":{"secret":"PUSHOVER_APP","set":"a…","expectedVersion":"0"},"user":{"secret":"PUSHOVER_USER","set":"u…","expectedVersion":"0"}}}`
- **`telegram`:** `token`, the bot's token, a named secret, and `chatId`, the chat's numeric ID (a leading `-` for a group or channel) or a public channel's `@name`. `{"kind":"telegram","telegram":{"token":{"secret":"TELEGRAM_BOT","set":"123456:ABC…","expectedVersion":"0"},"chatId":"-1001234567890"}}`
- **`email`:** `host`, the SMTP server's host name or IP address (no scheme, port or path); `port`, 1 to 65535; `security`, `tls` for implicit TLS (usually port 465) or `starttls` (usually 587), with no plaintext option, and the server's certificate is verified against `host`; `username` and `password`, a named secret, both or neither, sent with `AUTH PLAIN`, or `AUTH LOGIN` when that is all the server offers, once TLS is up; `from`, one address, a display name of up to 64 bytes allowed (as in `to`); and `to`, 1 to 20 distinct addresses, each one an SMTP command can carry as it is (no quoted local part). No field may hold a control character. A recipient the server refuses for good keeps no other from the message, which is given up only when every recipient is refused; a message sent to some recipients only counts as one of the channel's failures, so a recipient refused every time raises the channel's notification, which names it. `{"kind":"email","email":{"host":"smtp.example.com","port":465,"security":"tls","username":"alerts@example.com","password":{"secret":"SMTP_PASSWORD","set":"…","expectedVersion":"0"},"from":"Andaru <alerts@example.com>","to":["ops@example.com"]}}`
- **Sending:** for each raise the notification layer records (not a clear, nor a raise that changes nothing), the engine publishes one durable job on `delivery/<channel id>` for each enabled channel whose filter passes it, with the job ID `<event id>:<channel id>`; a raise delivered again after a crash publishes the same jobs, which `andaru-outbound` sends once. A job names the secrets of its channel's credentials and holds none of their values: `andaru-outbound` reads them, when it sends, from `/run/andaru-outbound/secrets.json`, which the engine writes for that service's group with the values of the secrets channels reference and no other secret, each with its channel's destination (its kind, its fields but the credentials, and which secret fills each credential). A job's secrets are read only while its destination is the one saved with them, and the engine removes the file when it cannot rewrite it after a save; otherwise the job is retried, so a value is never sent where its channel no longer sends. A webhook is a POST of the notification's own event, with the `Authorization` header when one is set: `{id, type, time, source, data}`, where `data` holds `key`, `severity`, `link`, `requires`, and `subject`, `detail` and `lines` as messages, `{message, key, params}`: `message` is the English, and `key` names `engine.<key>` in the web UI's catalog, whose `{placeholders}` `params` fill (a param may itself be a message). The layer writes the event again as it read it, so plain text an add-on sends arrives as the message `common.detail`, with the text as its `detail`; a message an add-on names from its own catalogs (below) arrives as `common.detail` too, with its English as `detail`, `texts`, its text in each locale the add-on ships, and `args`, the values of its `{placeholders}`: shown in a language, it is that locale's text (the closest the add-on ships, else English) filled from `args`, and its `detail` when a placeholder has no value. The web UI and the channels without one render it so.
- **Add-on notifications:** an add-on granted `notification/addon.<slug>` publishes `notification.raised.v1` and `notification.cleared.v1` events with `source` `addon.<slug>`, `requires` `addons.read`, and no `link` or one of `/system/addons` and `/system/addons/<slug>`. Its `subject`, `detail` and each of its `lines` is plain text, a JSON string read as `common.detail`, or a message of its own, written as its scripts write theirs: `{"i18n": "messages.<name>", "args": {"<name>": "<value>"}}`, each argument a string or an integer. The key names a message in the add-on's `i18n/en.json`, which its other locales may translate. The layer reads it from the catalogs of the add-on's version the live generation runs, never another add-on's, and skips the event, with an error in the engine journal, for a key not under `messages.` or missing from `en.json`, an argument its English names but the event does not give, an argument its English does not name, more than 32 arguments, or a message in the engine's form (`{"key": …}`) that does not read as plain text, `common.detail` with only its `detail` (an engine key this engine does not know, sent with its `message`, reads as that plain text). In a subject, each locale's text and each argument is one line of at most 256 bytes; in a detail or a line, each may break lines and run to 4,096 bytes; and a text filled from its arguments runs to 8,192 bytes. A translation over these limits is dropped, and that locale shows the closest text the add-on ships; English over them skips the event. When the catalogs cannot be read, such as a configuration store that fails, the event is tried again, 10 times over about 50 seconds, then skipped with an error in the engine journal: the layer reads notifications in order, and one held up would hold up every one after it. `{"id":"…","type":"notification.raised.v1","time":"…","source":"addon.tailscale","data":{"key":"login","severity":"warning","requires":"addons.read","link":"/system/addons/tailscale","subject":{"i18n":"messages.loginNeeded","args":{"node":"gw1"}}}}` An ntfy channel publishes a JSON message to the server's root: the subject as the title, the detail (or the subject) as the message, priority 3, 4 or 5 for info, warning or critical, the tag `andaru`. Pushover is sent the title, the message and priority 1 for a critical notification, 0 otherwise (never 2, emergency). Telegram's `sendMessage` is sent the subject in bold, the detail and the link, as HTML, without a link preview. An e-mail is plain text, quoted-printable UTF-8: the subject as its `Subject` (RFC 2047 encoded when needed), then the detail and its lines (or the subject), the link and the footer `Sent by Andaru`, all in the channel's language; its `Message-ID` is made from the job's ID. A server that does not offer STARTTLS when `starttls` is set is not sent the message; a 4xx answer, a timeout (30 seconds for the whole exchange) or a network failure is retried, and a 5xx answer, a failed login or a certificate that fails verification is not. A link is sent as ntfy's click action and Pushover's URL only as a full URL, which needs the web UI's origin; none is known yet, so neither sends one. Each service's answer is judged as a webhook's: a 2xx accepts it (Pushover's must say `"status":1`, Telegram's `"ok":true`), 408, 429 and 5xx are retried, any other answer is not. A channel whose secrets are unresolved is skipped, with a warning in the engine journal. A channel's own failure (`delivery`, `channel/<id>`) is not sent to it. A notification's link is sent as a full URL from the first management origin (`--web-origin`); an engine without the web sends none. Handing a raise on is not retried when it fails (the engine journal says so), since that would hold up every notification after it; and an event delivered again after a crash is handed on again even if it first changed nothing.
- **`POST /api/v1/notifications/channels/{id}/test`** (`notifications.manage`, no body) sends an info notification, source `notifications`, key `test`, to the channel, enabled or not, through the same path, without recording it among the notifications. It answers `202 {"job": "test:<event id>:<channel id>"}` once the job is published, `404` for an unknown channel, and `409 CHANNEL_SECRETS_UNRESOLVED` when the channel's secrets have no value. A failure to send shows as the channel's `delivery` notification.

### Settings across Andaru versions

On start, the engine saves a head of an older schema as a new version of the current one, and a head of a newer schema (after a rollback) opens on a copy of the newest version this Andaru reads ([settings design](../superpowers/specs/2026-11-22-settings-across-andaru-versions-design.md)). A breaking change may come with decisions; while the head needs any, the settings are held ([safe mode](../superpowers/specs/2026-11-22-settings-safe-mode-design.md)):

- Saves and applies answer `409 SETTINGS_UPGRADE_PENDING`. Reads, versions (with their `questions`), backups and restores of a backup that needs no decision still work.
- `POST /api/v1/config/upgrade/preview` with `{"choices": {…}}` returns the head's questions with the choices given so far (`configuration.read`).
- `POST /api/v1/config/upgrade` with `{"choices": {…}, "expectedSavedVersion": "…"}` answers every question and saves the result (`configuration.write`). A missing or unknown choice is `422`, a stale head `412`.

No decision record exists yet; the first comes with the first breaking change that needs one.

## Portable backups and saved-state restore

Portable backups use the running engine's validated logical configuration stores,
not copies of SQLite files:

```sh
sudo andaru ctl backup create --output andaru.zip
sudo andaru ctl backup create --output andaru-secrets.age --include-secrets
sudo andaru ctl backup inspect --input andaru.zip
sudo andaru ctl backup restore --input andaru.zip --stores configuration
sudo andaru ctl backup restore --input andaru-secrets.age --stores configuration,configurationSecrets
```

Creation never overwrites an existing output path. The default ZIP contains the
configuration declaration but no secret values. `--include-secrets` requires a
passphrase entered twice on the controlling terminal and produces a
passphrase-encrypted age file; the passphrase has no flag or environment-variable
form. Inspecting an encrypted file prompts once. The archive input limit is
16 MiB; decrypted ZIP data is limited to 12 MiB, its manifest to 64 KiB and
each document to 4 MiB. Passphrases are at most 1024 bytes. Archives contain
format/source metadata, payload sizes and SHA-256 digests, the saved version and
the observed live/pending generation relationship. The `andaruVersion` source
label is the running binary's embedded package build identity, not a later value
read from dpkg metadata. Archives do not contain database history, WAL files,
package binaries or a general filesystem backup.

Restore accepts only an uploaded archive and an explicit selection of
`configuration` and/or `configurationSecrets`. It validates every included
document before selecting stores, prints a preview, then requires `RESTORE`
typed exactly on the controlling terminal. The commit is compare-and-swap
against the saved head returned by that preview; a concurrent save refuses it
rather than retrying or overwriting the newer state. Restore records a new
saved version but never writes generation files, reloads a service, changes
firewall rules or applies networking.

Configuration-only restore deliberately marks imported secret references
unresolved, even when a destination secret has the same name. Explicitly bind
the reference with an ordinary version-checked configuration replacement, or
restore matching configuration and secrets together, before an apply can use
it. Secrets-only restore keeps the destination declaration. Compatible schema-1
documents remain schema 1 unless unresolved references require schema 2, the
import is already schema 2, or the destination declaration is already schema 2.
Supported older archive documents are validated and converted only when their
configuration store is selected.

Backing up and restoring belong to the built-in Administrator role alone: a
custom role cannot hold `backups.create`, `backups.exportSecrets` or
`backups.restore`, and saving one that does is refused
(`config.roles.administratorOnly`). A backup carries every secret and account,
and a restore replaces them, the password of `admin`, and so the console's,
included ([#538](https://github.com/andaru-project/andaru/issues/538)).

Whoever may write the configuration can also decide where stored credentials are sent
([#1114](https://github.com/andaru-project/andaru/issues/1114)).

Creating, changing or deleting a custom role (`/api/v1/config/roles`, or an operation on `roles` in
`/api/v1/config/changes`) takes root, or a signed-in session with `configuration.write` and `users.manage`; never an API
token. Whoever writes roles could otherwise give their own `users.manage`, and so make themselves an administrator.
Applying roles that differ from the live ones takes `users.manage` in the same way, since they work before the apply is
confirmed. Rolling such an apply back takes only `configuration.apply`.

Adding or changing one of `admin`'s SSH keys (`ssh.keys` in `/api/v1/config/management`) takes root, or a signed-in
session of `admin` itself: not `users.manage`, not another administrator, and never an API token
([#741](https://github.com/andaru-project/andaru/issues/741)). So does an apply, or a switch to standby, with which sshd
would take a key it does not take now, and a restore or an accepted import that brings a key the saved settings lack.
Removing a key takes root, `admin`, or a signed-in session with `users.manage`; a restore without the key removes it too
([SSH settings](../superpowers/specs/2026-12-08-ssh-settings-design.md)).

A restore, and its preview, is an administrator's whatever stores it selects:
even the configuration alone carries custom roles and settings that take effect
when saved, and its uploader chooses its passphrase. Root over the local
socket needs nothing more. An account session needs `backups.restore` and
`backups.exportSecrets`, and gives its password again (`password` in the
options) to restore. An API token is allowed only when its account has the
built-in Administrator role and its scope holds every capability; it needs no
password here. Creating such a token asks for it instead: an account session gives
its own password (`password` in `POST /api/v1/tokens`) to create a token scoped
to every capability, for itself or another account
([#642](https://github.com/andaru-project/andaru/issues/642)). Root needs none,
nor does an API token, which can pass on only a scope it holds. Every other caller is refused with `403` before the body is read; a
wrong password, after it. A restore never reactivates an API token revoked on
this appliance: it remembers the revocation of every token row it drops, so a
later restore of an older archive cannot bring the token back either. A token
this appliance never revoked keeps the archive's state. No scheduled backup, passphrase recovery,
automatic restore, automatic apply or network change is provided.

An older engine cannot open a schema-2 saved head. Going back to an older
image does not revert state.

### Qualification evidence (2026-11-15)

The candidate `0.4.0~rc3-4`
(`sha256:6196998d10af804c9823a12fac5d490d2f9542d10f3e2f37cb78af349a213ec5`)
passed the final scenario on Debian 13 netplan VM 114 and ifupdown VM 117.
Detailed per-VM logs were captured during qualification. Both fixtures exercised
plain and encrypted creation, independent age decryption,
configuration-only unresolved references, explicit rebinding and secrets-only
declaration preservation. Fixture saves advanced the saved head from 30 to 40;
schema 2 survived an engine restart.

Five default archives captured while five saves ran each matched the fixture
zones in their recorded historical source version. Concurrent secret-bearing requests
returned exactly one `200` and one `409`; the second request did not bypass single-operation admission.
Holding the real generation lock produced `503` after 3.002 seconds, then `200`
after release. Work-factor-18 encryption increased engine `VmHWM` by 261800 KiB
on netplan and 263432 KiB on ifupdown; available RAM afterwards was 3280580 KiB
and 3297288 KiB respectively on these 4 GiB guests. These measurements describe
the qualified fixtures, not a universal memory limit.

A normal explicit network apply and rollback was qualified separately. Backup
and saved-only restore changed no live generation pointer, stateless firewall
rules or network-service invocation ID; restarting the engine also left
systemd-networkd's invocation unchanged. An initial VM 114 terminal-log failure
had no retained per-command log, so it is not attributed retroactively. age
1.2.1 prints its prompt before disabling terminal echo; the independent fixture
now waits for age's echo-off state only. Andaru prompt replies remain immediate
and all secrecy assertions remain enabled; the final scenario passed on both
VMs.

Stopped disk-only snapshots named
`portable-backups-before-20261115` were taken before testing. Afterwards both
VMs were restored to those snapshots, booted with a healthy rc3-2 engine and
verified at saved version 30/schema 1 with `/root/andaru-portable-lab` absent.
Both were then shut down; Proxmox reported them stopped, matching their initial
state. This qualification does not establish physical power-loss behavior,
arm64 hardware, NFS/SMB durability or a full cryptographic audit.

A restore journal whose configuration must still be published but cannot be here, because a rollback set aside the version it expected or because its configuration needs decisions, is abandoned at start instead of blocking it; a replay of it answers `409 RESTORE_ABANDONED`. A configuration it published that a rollback then set aside counts as done. A journal of a newer format is left alone.

## Management port and address

`andaru ctl management` moves the management LAN to another port, gives it another IPv4 address, or both, without a
factory reset ([#499](https://github.com/andaru-project/andaru/issues/499)), as pfSense's and OPNsense's console
options 1 and 2 do. It is root-only and interactive, with no flags. It lists the host's Ethernet ports, marking the
management one, and asks for the port (by number or name) and the address (`address/prefix`). An empty answer keeps
the saved port or address. When the management segment has a DHCP entry and the address moves to another subnet, or
into one of the entry's ranges, it asks for the entry's range as `first-last`, or `off` to delete the entry and its
reservations, offering the range the installer derives; there an empty answer takes the offer. It refuses a range
outside the subnet, reversed or holding the box's address before anything is saved.

A new port rebinds the management link (`permanentMac`), and with it the VLANs on that link. The web interface changes
what this command refuses: a port another link holds, a management segment on a VLAN, bridge or bond, and the address
of a management segment with several static IPv4 addresses. A new address becomes the segment's one static IPv4
address; the gateway stays. The batch names the saved version the command read, so a change saved meanwhile refuses
it, and the engine validates it as any save: a gateway, a reservation or another object the new subnet no longer takes
refuses it and nothing changes. Once confirmed, the change is saved and applied, with any saved change not yet applied,
and confirmed as `factory-reset` confirms its apply: the command confirms the apply itself once the engine answers, so
only an apply that fails rolls back, not a port without a cable or an address nobody can reach. Run it on the console:
an SSH session over the management LAN drops, and the console is where a wrong answer is put right.

## Factory reset

A factory reset installs Andaru afresh: it deploys the running image a second time, into an installation of its own
with an empty `/var` and the image's `/etc`, leaves an [install seed](install-seed.md) there and restarts into it
([design](../superpowers/specs/2026-12-19-factory-reset-fresh-start-design.md),
[#688](https://github.com/andaru-project/andaru/issues/688)). Nothing of the old installation is carried over but the
management interface's settings, so nothing has to be listed to be deleted. The box comes back on the management LAN an
administrator last used, or on the one the installer set while no administrator has changed a setting since
([#685](https://github.com/andaru-project/andaru/issues/685)).

```sh
sudo andaru ctl factory-reset run
```

`run` is root-only and interactive, with no flags. The web UI starts the same reset (below). It asks for:

1. admin's new password, twice. The console account `admin` gets the same one.
2. the DHCP server the management LAN comes back with ([#541](https://github.com/andaru-project/andaru/issues/541)):
   its range as `first-last`, or `off`, offering the range `last-lan/` recorded for the management segment's DHCP
   entry, or else the one derived from its address as the installer derives it, and asking again until the kept LAN
   takes the answer. With no kept LAN to read it asks for the management port and its address first, as the installer
   does.
3. a portable backup with secrets and the Netplane devices, or none. Its file must be on a file system the reset leaves alone: a path on the root
   file system, on that of `/var` or `/boot`, also through a btrfs subvolume or a bind mount, or in memory is refused.
4. the phrase `FACTORY RESET`, after it has shown the kernel arguments that the reset drops.

**The kept LAN** is the first of these that still comes up: `/var/lib/andaru-kept/last-lan/`, `first/`, and the LAN of
the confirmed generation. `last-lan/` records the first range of the management segment's DHCP entry, when it has one,
so the next reset offers it.

**The reset** runs in the transient unit `andaru-factory-reset` (`andaru realize factory-reset`), as the engine's
sandbox can write only its state directory; the seed reaches it through a file there that only root reads. In order:

1. It takes the update lock, and checks the seed with the code that reads it after the restart, that no package is
   layered on the image, that `/var` is the running installation's directory on the partition `andaru-var`, and that
   `/boot` has room for a second kernel, where what step 2 deletes counts as free, and the root file system and `/var`
   have 200 MB each. A reset that fails up to here has changed nothing.
2. It deletes a staged update, the previous image, and what an interrupted reset left.
3. It creates the other installation (the stateroot `andaru`, or `andaru-2` when that one runs), then the directory of
   that name on `andaru-var`, its `/var`, on btrfs with the subvolume `lib/andaru`, writes the seed there,
   and deploys the running image's commit into the stateroot, with the kernel arguments that find the disk, mount
   `/var` and reach the console, and those that every installed box has (`keptArguments` in `internal/reset`). Writing the boot menu is the switch: before it the box starts the old
   installation, after it the new one.
4. It restarts the box, still under the lock.

The first boot of the new installation is that of an installed box: it applies the seed, and confirms it itself once
the LAN is up. Until the seed is confirmed nothing is deleted, and the old installation can be started from the boot
menu, where it deletes nothing either.

**The cleanup** (`andaru-factory-reset-cleanup`, `andaru realize factory-reset-cleanup`) deletes the old installation.
The engine starts it when the seed's apply is confirmed, and again at a later start as long as another installation is
left, no seed or record of one is, and a generation is confirmed. It deletes nothing unless the installation that runs
is also the default one. The directory on `andaru-var` goes first and the stateroot
last, as that one says that something is left. It removes the files; it does not overwrite the disk, and it keeps the
file system of `andaru-var`.

A power cut before the switch leaves the old installation running, and the one that the reset began goes when its engine
starts next; one after the switch starts the new installation as the restart would have. A seed that a power cut left in
`/var/lib/andaru/engine`, which only root reads, goes with the next reset.

### From the web UI

System, Backups has a **Factory reset** action. Its dialog says what is lost and asks for the caller's password, for
admin's new password, twice, and for the DHCP server on the management LAN, on or off and its range. It reads the offer
from `GET /api/v1/system/factory-reset`, authorized as the reset is but without the password:
`{"dhcp": {"enabled", "first", "last"}, "droppedKernelArguments": ["nosmt", …], "url": "https://192.168.1.1:8443"}`,
the range and the arguments `run` shows, and where the web interface answers after the reset. `dhcp` is null with no
kept LAN, when only the console can reset the box: the dialog then names the console's command instead of asking for
anything, and there is no `url`. The dialog says that only the static IPv4 settings of the management interface are
kept, names `url`, and says which access ends. `droppedKernelArguments` is null when they cannot be read; the dialog
lists them, folded, when there are some.

It sends `POST /api/v1/system/factory-reset` with `{"password", "newPassword", "dhcp"}`; a `dhcp` absent or off brings
the LAN back with no DHCP server. A `dhcp` off that carries addresses is refused with `400`; a range the kept LAN does
not take, a mistyped address included, with `422 VALIDATION_FAILED`, its details naming `/dhcp/0/ranges/0`, and the
dialog says it beside the range. The caller is authorized as for a restore: an account session needs `backups.restore`,
`backups.exportSecrets` and its password; an API token, an Administrator's token scoped to every capability; root over
the socket needs neither. The engine checks the new password against the policy, as `andaru ctl users admin-password`
does, and hashes it at once. It records the `factory_reset.started` intent in the audit store, and the new
installation's store gets the same event from the seed: who started the reset, from where and when. Neither password
reaches a log, a bus event, a notification, the audit store or an operation fingerprint; the route keeps none.

The answer comes after the switch, so it can take some minutes on a slow disk. The dialog says so, and cannot be closed
until then:

| Answer | Meaning |
| --- | --- |
| `202` | The new installation is ready, and the box restarts. The answer is `{"state": "resetting", "url": "https://192.168.1.1:8443"}`: `url` is the address of the kept management LAN the reset used, which can differ from the offer's when that LAN was kept anew in between, and is absent when it has no IPv4 address. The UI shows the sign-in page, which says to wait, open the box at that `url` (the offer's when the answer's body did not arrive), accept its new certificate there, and sign in as admin with the new password. The page that stays open cannot reach the box again: a browser asks about a certificate only for a page that is opened. The link is to an address because a browser that remembers the box's name as HTTPS-only (HSTS) refuses a new certificate there. |
| No answer, or the web proxy's `502`; a `504` from a proxy in front | The connection was lost, most likely to the restart. The UI shows the same page with the offer's `url`, which adds that the box was not reset if the previous account and password still work. |
| `409 FACTORY_RESET_BUSY` | A backup, a restore, an update or another reset is running. |
| `409 UPDATE_TRIAL` | An update is on trial. |
| `409 FACTORY_RESET_REFUSED` | The box cannot be reset as it is: no kept LAN, no room in `/boot`, packages layered on the image. The message says which. |
| `500 FACTORY_RESET_FAILED` | A step failed. The box still runs the old installation, and starts it too, unless only the restart failed: then the next restart completes the reset. |

### Qualification across the Debian deletion (2026-11-20)

Slice 3 of the appliance image deleted the takeover, the netplan and ifupdown readers and the upgrade package, but kept reading the state they left. It was qualified on a throwaway Proxmox VM (SeaBIOS, WAN `ens18` by DHCP, LAN `ens19` at `192.168.77.1/24`) with two signed nightlies: `v2026-11-19.1.2ff0c06`, built before the slice, and `v2026-11-20.1.89c8002`, built after it. The box was driven over its serial console.

| Case | Result |
| --- | --- |
| Before the slice: an administrator, two saved versions applied and confirmed | Pointers `{"confirmed":2,"lastKnownGood":1,…,"takeover":false}`, with `last-lan/` recorded |
| `bootc switch --enforce-container-sigpolicy` to the newer nightly, then reboot | The old pointers and manifests load; boot restores generation 2 byte for byte (the networkd files match the manifest, and the filter is unchanged); the pointers are rewritten without `takeover` |
| A new apply and confirm | Generation 3 confirmed, and its manifest has no `takeover` key |

Not exercised: SSH from the LAN side (the lab had no isolated bridge). On Fedora CoreOS 45 under BIOS boot, `efi.automount` fails on every boot; tracked in #83.

## Network preview

`andaru ctl preview network [--saved-version N]` shows exactly which files Andaru would give systemd-networkd and pppd for a saved version on this host, and what would stop them working. **It changes nothing**: no file is written under `/run`, nothing is reloaded or started, and no state is stored. Applying is a separate, explicit step: see [Applying](#applying).

```sh
sudo andaru ctl preview network | jq -r '.files[] | "### \(.path) \(.mode)\n\(.content)"'
sudo andaru ctl preview network | jq '.realizable, .findings'
```

The response has `state: "preview"`, the `savedVersion` rendered, `realizable` (true when no finding is an error), `resolved` (which kernel interface currently carries each declared permanent MAC), `files` and `findings`. Each file has its destination `path`, `mode`, `content` and the declaration objects it came from. A file marked `secret` shows `<redacted>` where the real file holds a secret; no command exports the real value.

What is rendered:

- **Ethernet, VLAN, bridge, bond:** `/run/systemd/network/50-andaru-<name>.netdev` and `.network`. Physical NICs are matched by `PermanentMACAddress=`, and a `.link` file keeps the name each has now across reboots: the boot service has udev apply Andaru's before networkd starts. Virtual links get a derived name: `vl`, `br`, `bo` or `pp` plus the first 12 hex digits of the link ID; a VLAN's 12 digits are a hash of its tag, its parent and its link ID, so a VLAN whose tag or parent changes is a new device and the old one is deleted. Your own `name` and `description` never appear in a rendered file.
- **PPPoE:** pppd runs the session and owns IPv4; networkd keeps IPv6 (router discovery, DHCPv6, prefix delegation) on the PPP interface. Three files: `/run/andaru-ppp/<pp-name>.options` (mode `0600`, secret), `/run/systemd/system/andaru-pppoe-<pp-name>.service`, and a `.network` with `KeepConfiguration=yes` so networkd leaves pppd's address and default route alone. The split follows [systemd#481](https://github.com/systemd/systemd/issues/481).
- Provider-offered DNS, NTP, hostname and search domains are ignored on purpose; those are later areas.

| Finding | Severity | Meaning and remedy |
| --- | --- | --- |
| `HARDWARE_MISSING` | error | No physical interface has the declared permanent MAC. Fit the card or correct `permanentMac`. |
| `HARDWARE_AMBIGUOUS` | error | Several physical interfaces report that MAC (cloned VMs). Give them distinct MACs. |
| `NAME_COLLISION` | error | A derived interface name is already used by something else. Remove or rename the foreign interface. |
| `FOREIGN_CONFIGURATION` | error | A networkd file Andaru did not write exists in `/etc/systemd/network` or `/run/systemd/network`, or a `<file>.d/*.conf` drop-in exists there. It would override or conflict: remove it. |
| `TOOL_MISSING` | error | A PPPoE link needs `pppd` and its `pppoe.so` plugin: install `ppp`. |
| `KERNEL_SUPPORT_MISSING` | error | `/dev/ppp` is absent. Try `modprobe ppp_generic`. If the module does not exist, the kernel has no PPP: Debian's cloud kernel (`linux-image-cloud-*`) omits it, so install `linux-image-amd64` or `linux-image-arm64` and boot it. |
| `INTERFACE_NAME_UNSUPPORTED` | error | A PPPoE parent NIC has a kernel name outside `[A-Za-z0-9_.:-]`. |
| `CREDENTIAL_TOO_LONG` | error | pppd truncates user names and passwords over 255 bytes. |
| `CREDENTIAL_INVALID` | error | A PPPoE password holds a control character, such as a newline, which pppd would read as the start of another option. |
| `UNSUPPORTED_COMBINATION` | error or warning | A PPPoE segment may use IPv4 `ppp`/`none` and IPv6 `none`/`slaac`/`dhcp6`, at least one of them, without RA. A PPPoE link with no segment is left out (warning). |
| `DEPENDENCY_UNAVAILABLE` | warning | Something was left out because a link it needs is missing, ambiguous or disabled. A bridge or bond keeps its remaining members. |
| `RA_PREFIX_UNSUPPORTED` | warning | Router advertisements were requested where nothing can be announced. |
| `PROXY_ARP_REQUIRED` | warning | A 1:1 external address is on an uplink's subnet but not assigned to the firewall, so nothing answers ARP for it. Add it to the segment's addresses, or answer for it with a `proxyArp` virtual address on that segment. |
| `PROXY_NDP_OFF_SUBNET` | warning | A proxy NDP entry's address is on no subnet its segment's link has, declared or at run time, so nothing on the uplink asks for it there; silent while the uplink's prefix is unknown (nothing learned, a DHCPv6 /128 alone, or only link-local and unique local prefixes). Name an address of the uplink's prefix, or check that the link has its address. |
| `PROXY_NDP_ADDRESS_HELD` | warning | The uplink's link holds a proxy NDP entry's address itself, given by DHCPv6 or SLAAC, which validation could not see: the firewall answers for it as its own and the inside host cannot have it. Name another address of the uplink's prefix. |
| `HELD_ADDRESS_ON_LEARNED_SUBNET` | warning | A held virtual address is on a subnet of one of the firewall's interfaces, or a held block overlaps one or a prefix delegated to the firewall, which validation could not see: its local route takes that traffic, the gateway's included for a block. Choose an address on no subnet the firewall is on; for a block, name one the provider routes to the firewall. |
| `ONE_TO_ONE_OWN_ADDRESS` | error | A 1:1 external range holds an address that traffic leaves the firewall from: one it learned by DHCP or PPPoE, or the static one that the outbound masquerade uses, which is the uplink's first whose subnet holds the gateway, or, behind a link-local gateway, its first that is not link-local. 1:1 NAT would take over its traffic. An address that an exclusion before the entry leaves out does not count. Checked at preview and apply; boot loads the confirmed table as it was. |
| `RA_DNS_UNAVAILABLE` | warning | The DNS service serves a delegated segment that has no static IPv6 address, so its advertisements carry no DNS server. |
| `DNS_NOT_APPLIED` | warning | A segment declares DNS servers, but this host's `/etc/resolv.conf` is not managed by systemd-resolved, so they are saved and not used. |

### PPPoE sessions

An apply starts each PPPoE session's unit after networkd has reloaded, and boot starts them after it copies the confirmed generation into `/run`. A running session is restarted only when its unit or options changed since Andaru last started it, because a redial drops every connection through it and may change the public address. `/run/andaru-ppp` carries pppd's SELinux type (`pppd_etc_t`) so pppd may read the options there.

Verification treats a session like an interface with an address: a session that was up before the apply, holding an IPv4 address or the default route, must be up again before the verification time runs out, or the apply is rolled back. A new session is not waited for, so a line that is still being provisioned does not block an apply. Moving a DHCP or static WAN to PPPoE on the same port works in one apply, including the first apply from the factory network: the port a session runs over is not expected to keep an IPv4 address of its own, unless its new file still asks for one (DHCP or a static IPv4 address). The default route must still come back, so the new session has to come up before the verification time runs out. Watch it with `journalctl -fu andaru-pppoe-<pp-name>.service` and `networkctl status <pp-name>`.

When the packet filter is on, TCP handshakes through a session have their MSS lowered to fit its MTU, both ways (MTU minus 40 for IPv4, minus 60 for IPv6).

`TestPPPoESessionInNamespaces` (in `internal/render`, run by CI's root suites) dials the rendered options against rp-pppoe's `pppoe-server` in a second network namespace: the credentials reach the server intact, the interface gets its name, MTU, address and default route, and a wrong password stays down. DHCPv6 prefix delegation over a session, reboot and reset are qualified on the lab image.

## Applying

An apply makes the saved head's network configuration live. Design and limits: [confirmed apply](../superpowers/specs/2026-11-11-network-takeover-apply-design.md).

```sh
sudo andaru ctl preview network                      # note the savedVersion and the findings
sudo andaru ctl apply network --saved-version 12
# from a NEW terminal or SSH session:
sudo andaru ctl applies confirm 1
```

What happens, in order:

1. **Checks.** `--saved-version` must be the saved head, so you apply what you previewed. The apply is refused (`APPLY_REFUSED`, with findings) if the preview has errors, if an interface that has an address now would be left unconfigured, or if it needs something not yet supported.
2. **A rollback timer is armed first**, owned by systemd, not by the engine. It is set for the timeout plus 60 seconds from the start of the apply, so it fires at most 60 seconds after the confirmation deadline, and it retries every 10 seconds if the rollback fails.
3. **The files are swapped and networkd reloaded.** Andaru then checks that every file is in use, static addresses are present (except on a port that had no carrier before the apply and still has none, whose file does not configure it without carrier: networkd sets them once a cable is plugged in), and that every interface that had an IPv4 address has one again, except a port a PPPoE session now runs over whose new file asks for no IPv4, as does the default route, except one the factory network's DHCP gave when the new configuration gives none (no DHCPv4, IPv4 gateway, IPv4 default route or PPPoE session), as the install seed's does ([#559](https://github.com/andaru-project/andaru/issues/559)). If not, it restores the previous files at once and the apply reads `failed`.
4. **You confirm from a new session** within the timeout (default 120 seconds, `--confirm-timeout 30`–`600`). A session that survived the change does not show that a new one can be opened; opening one is the test. Without confirmation the previous configuration returns, including after an engine crash or a reboot. The timeout is elapsed time, measured by the clock the rollback timer runs on, so a correction of the wall clock neither shortens nor extends it; the `deadline` shown is a wall-clock time, for display only, and is not updated after such a correction ([#645](https://github.com/andaru-project/andaru/issues/645)). While an apply awaits confirmation, every answer that carries it also has `remainingSeconds`, the whole seconds left when the answer was made, by the clock that decides (0 once the window has ended): a client counts down from that, not to `deadline`, since its clock may differ from the firewall's ([#651](https://github.com/andaru-project/andaru/issues/651)).

`andaru ctl applies list` shows every apply and four pointers: `confirmed` (what boot uses), `lastKnownGood` (the one before it), `pending`, and `live` (what runs now; `null` is no generation). The list response also carries `unapplied`: whether the saved head holds anything the live generation does not realize, so that an apply would change the network. Settings that take effect when saved, such as notification channels, leave it false, so saving one does not ask for an apply (#218). With no live generation, the factory network runs and every saved version but `0` is unapplied. A live generation that cannot be listed counts as unapplied too. Over a live generation, backups report `network` in `savedButUnappliedAreas` on the same basis; with no live generation they always report it. A live standby configuration realizes no saved version, its own included, so it always leaves `network` (#566). The manifest's `network` carries what the areas follow from (`liveStandby`, and `liveRealizesSaved` for a live generation that realizes a newer saved version, #233), and a reader recomputes them from it.

Boot needs `andaru-network-boot.service` ([unit](../../packaging/systemd/andaru-network-boot.service)) enabled, as the image leaves it: it copies the confirmed generation into `/run` before networkd starts. If that generation is damaged it uses the last-known-good one, and `live` then differs from `confirmed`. Damage to what it reads beside the generations, such as the authorization's files, does not keep the network from coming back. When it can restore no generation, it loads a filter that lets nobody in and leaves the ports down, so that only the console is left. A box never set up (no generation confirmed and no LAN kept) runs the factory network instead. One that lost `pointers.json` comes back on its kept LAN; without a kept LAN it counts as never set up.

| Finding | Meaning |
| --- | --- |
| `WOULD_UNCONFIGURE` | A physical interface with an address is not configured by the saved configuration. Declare it as an enabled Ethernet link with a segment. |
| `MANAGEMENT_REQUIRED` | Rules or outbound NAT are declared without `management.segment`, or the management segment's interface is unavailable. |
| `DHCP_WITHOUT_DNS` | (warning) A DHCP server hands out no DNS server: the DNS service does not serve its segment and `dnsServers` is empty. |
| `FOREIGN_FILTER` | `nftables.service`, `firewalld` or `ufw` is enabled and would replace or override Andaru's filter. |
| `APPLY_UNSUPPORTED` | Router advertisement modes `managed`, `assisted` and `stateless` need a `dhcp6` entry for the segment; advertisements, delegated prefixes and proxy ARP entries need the packet filter, so a management segment, since forwarding stays off without it. The DNS service cannot serve a segment whose IPv4 addresses are all link-local. In `forward` mode an upstream cannot be an address that the DNS service has itself. |
| `NETDEV_CHANGE_UNSUPPORTED` | An existing bridge or bond would change (a VLAN with another tag or parent is a new device, and a WireGuard or IPsec device is recreated). Remove it in one apply and add it again in the next. |
| `DNS_PORT_TAKEN` | In `recursive` mode SSH, WireGuard, OpenVPN or an add-on whose port includes the loopback address is set to port 10053, which Unbound has there. Give that service another port. The network preview reports it too. |
| `ADDON_PORT_TAKEN` | An enabled add-on's endpoint has a port that one of the firewall's own services has where the endpoint listens: an `internal` one on loopback, a `managed` one on any address. Ports 53 (TCP and UDP) and 67, 68, 546 and 547 (UDP) count as taken everywhere, whether or not their service runs. Give the one whose port can be set another port, or disable the add-on. The network preview reports it too. |
| `BOOT_UNIT_DISABLED` | `andaru-network-boot.service` is not enabled, so a confirmed configuration would not return after a reboot. |

### Packet filter

Andaru filters with its own nftables table, `inet andaru`, applied, confirmed and rolled back together with the network files of the same generation. Design and limits: [packet filter and outbound NAT](../superpowers/specs/2026-11-12-packet-filter-design.md), and for the rules and aliases [firewall rules as one list between zones](../superpowers/specs/2026-11-22-firewall-rule-model-design.md).

```sh
sudo andaru ctl config list rules                        # rules in execution order, and the list's version
printf '%s\n' '{"name":"web","protocol":"tcp","ports":["80","443"]}' | sudo andaru ctl config create aliases/ports
sudo andaru ctl config order rules --version 12 "$RULE_B" "$RULE_A"
sudo andaru ctl preview network                          # shows "nft:inet/andaru" beside the networkd files
```

- **The filter switches on with `management.segment`.** While it is unset there is no table and nothing forwards, as before; rules or outbound NAT without it are refused with `MANAGEMENT_REQUIRED`. SSH (22/tcp) is always accepted on the management segment, from `allowedSources` when set; no rule can remove that. With `allowedSources` set, every other source is dropped on every interface, for SSH at any of the firewall's addresses and for the web interface at its own, before any rule or port forward ([#492](https://github.com/andaru-project/andaru/issues/492)).
- **Management zones** ([#548](https://github.com/andaru-project/andaru/issues/548)): `management.zones` names up to 16 more zones whose interfaces answer SSH and the web interface as the management segment does, from `allowedSources` when set: a zone holding an add-on's tunnel, such as Tailscale's `tailscale0`. A zone that holds a segment, or an enabled OpenVPN client with `uplinkNat`, is refused, on the management zone and on the segment's or client's own `zone`. A policy-based IPsec connection bound to the zone reaches it by its reqid; the input chain tags policy-based IPsec packets before the management accepts, so a tunnel of another zone is never managed by the interface it arrives on. The configuration does not hold those interfaces' addresses, so they are learnt at runtime: whenever the filter loads, and with the prefix sync (`andaru-prefixes.path` on networkd's link changes, `andaru-prefixes.timer` every minute), `andaru realize prefixes` reads the IPv4 and IPv6 addresses of the interfaces that are administratively up, IPv6 link-local ones left out, fills them into the filter's `mgmt_zone_4`/`mgmt_zone_6` sets (where `allowedSources` drops other sources on 8443), and writes `/run/andaru-web/zones.env`: andaru-web listens on each address and accepts it as an origin, the engine trusts it too, and the built-in web certificate is renewed to name it. A change restarts andaru-web, which reports itself started only once every listener is bound; a failed restart is retried at the next sync, and until it succeeds the sets also hold every address andaru-web may have read since its last zone restart. An apply that removes every management zone stops those listeners before it loads its filter. Addresses that cannot be read keep the current listeners, unless an apply changed the management zones, which drops them. An interface that is down or holds no address gets no listener; nothing fails. An address andaru-web already listens on by `web.conf` or `recovery.env`, as a tunnel may hold the management address, is left out of `zones.env`, so it is never bound twice. The same sync starts andaru-web again (`systemctl reset-failed`, then `start`) whenever its unit is failed while `/run/andaru-web/web.conf` exists, as after binds that failed until systemd's start limit. SSH listens on the same addresses, on every address of the management segment and, in recovery, of the recovery segments, through `/run/andaru-ssh/listen.conf`, which the same sync writes ([design](../superpowers/specs/2026-12-08-ssh-settings-design.md)). `management.ssh.segments` names up to 64 more segments, a WAN one included, on whose addresses SSH listens too, up to sshd's limit of 16 addresses in all, loopback included, management's first; the filter stays as it is, so a rule must also allow SSH there, and without one SSH is not reachable on them. The web interface is reached there by IP address only: no DNS name is accepted as an origin, and a managed certificate (`management.certificate`) is not extended to these addresses.
- **Aliases:** address aliases are hosts, networks, ranges or one-level groups of those; port aliases are tcp/udp ports and ranges, icmp/icmpv6 types, or groups.
- **Aliases fed from a URL or from host names** ([design](../superpowers/specs/2026-11-26-dynamic-aliases-design.md), [#115](https://github.com/andaru-project/andaru/issues/115)): kind `url`, `{"name":"cloudflare","kind":"url","url":"https://www.cloudflare.com/ips-v4","refreshSeconds":3600}`, holds the addresses and networks a list at an `https` or `http` URL (at most 2,048 characters, with a host, no user name or password) names; kind `hostnames`, `{"name":"vpn","kind":"hostnames","names":["vpn.example.com"],"refreshSeconds":300}`, holds what 1 to 20 host names resolve to (no addresses, no trailing dot, each once whatever its case). `refreshSeconds` is from 60 to 86400. A plain `http` URL is accepted, with a warning: anyone on its path can change the list, and with it what the rules allow. Their members are not saved. Either may hold both families, so a rule, a port forward or a 1:1 destination may name it, and it renders both of its sets, `adr_<id>_4` and `adr_<id>_6`, empty until a fetch fills them: one that never fetched matches nothing. It cannot yet be a group's member nor a management source, nor be left out (a rule's `not`, a forward's negated source or destination, a negated 1:1 destination), since leaving out an empty set lets every address through. A source is an alias's URL, or its set of names; its hash, the first 16 hex digits of a SHA-256 of the kind and the URL or the sorted, lower-cased names, is in both sets' comment, `comment "feed:<hash>"`. The engine asks `andaru-outbound` for the list of every source the saved head or the live generation names, on `alias-fetch/<id>` every `refreshSeconds`, at once for a source never asked for, and on `POST /api/v1/aliases/addresses/{id}/refresh`; the answer comes back on `alias-result/<id>`, with the request's hash. The engine checks it again (addresses and networks, IPv4 or IPv6, at most 10,000) and keeps the source's last good list in `/var/lib/andaru/engine/aliases/<id>/<hash>.json`. The sets are filled from the source the loaded filter names: a saved change never touches the live filter, and an applied one finds its list already fetched. A changed live list is loaded into the sets by `andaru realize aliases`, without an apply, and every load of the filter fills them in the same transaction. A source no wanted generation names keeps its state 30 days after its last attempt, for a rollback or a boot of a kept generation. A failed fetch, or a list that is not valid, never replaces the last good list; after three in a row the engine raises `notification/alias` with the key `alias/<id>`, cleared by the next success, or once no wanted generation names the alias. A host-name alias keeps each name's last good addresses when that name fails, and fails only when every name does; a name answered with no addresses failed. `andaru-outbound` fetches a list over HTTPS with the certificate verified, or HTTP, within 30 seconds, as `User-Agent: andaru-outbound`. It follows at most 5 redirects, never from `https` to anything but `https`; `http` may go to either, and a refused redirect fails the fetch. Only a 200 is a list, of at most 1 MiB and 10,000 entries; a body that looks like HTML (`<` first, or `<html` anywhere) is not one. Each line is an address or a network; blank lines, lines starting with `#` or `;` and a comment after whitespace and `#` are skipped, and any other line fails the whole fetch with its line number. An empty 200 is an empty list. A host name is resolved for A and AAAA by Go's own resolver, within 10 seconds; no such host, no answer or no addresses fails that name. Requests for one source asked again while it is being fetched get one answer, for the newest; at most 8 are fetched at once.
- **Rules:** one list, `rules`, tried in order: `accept`, `drop` or `reject`, `from`, `to`, `ports` (port aliases; empty means any protocol and port), `log` (to the firewall log, as "The firewall log's own journal" says). A rule matches IPv4 and IPv6 alike unless its addresses are of one family. Reordering is its own version-checked operation, so two sessions cannot reorder past each other.
- **A side of a rule** (`from`, `to`) is `{"zones": […], "addresses": […], "not": true}`, and both parts must match: the zone traffic arrives in or leaves by (any of them; empty means any network), and the address aliases within it (any of them; empty means every address). `not` turns the addresses into "none of these", so "from lan, except the printers" is one rule; it takes at most 40 aliases, and so do both sides of a rule together; a group counts as one, whatever it holds.
- **The firewall is a zone,** `zon_firewall`: a rule reaches the box only by naming it in `to.zones`, alone. "Any" never means the firewall, so traffic to everywhere and to the box is two rules. It is a destination only: the firewall's own outgoing traffic is not filtered.
- **Limits:** a rule leaves out 40 aliases; the rule list holds up to 80,000 rules, and one order request about 24,000 IDs within the 1 MiB request limit.
- **Configurations saved before schema 4** (two rule lists, `objects`) load as the configuration they are now, and the first save writes the current form. An image rolled back after that save does not open the store.
- **Fixed rules, before every rule:** established and related accepted (a rule with a Schedule may end them, see "Schedules and the time zone"), invalid dropped, loopback and ICMPv6 neighbour discovery accepted, DHCPv6 replies accepted, and on each segment with a `dhcp6` entry DHCPv6 requests from link-local clients (UDP 546 to 547); everything unmatched is dropped. The firewall's own outgoing traffic is not filtered.
- **Outbound NAT** `automatic` masquerades IPv4 forwarded out of every segment with a default route (a static gateway, DHCP or PPPoE). IPv6 is routed, not translated.
- **Applying:** the filter is loaded before the networkd files, and when going back to a generation without one the table is deleted only after the files, with IPv4 and IPv6 forwarding switched off just before it; going back to no generation loads the bare filter first. Boot loads the confirmed filter before networkd starts, with each adapter's name looked up again by its MAC, so a card the kernel names differently after a reboot keeps its rules; a filter that does not load makes boot fall back to the last-known-good generation, files and filter together.
- **Refused:** `nft` missing (`TOOL_MISSING`), or `nftables.service`, `firewalld` or `ufw` enabled (`FOREIGN_FILTER`), which would replace or flush Andaru's table. A masked unit never counts. Andaru itself never touches other tables, such as Podman's or Docker's.

### DHCP and DNS

Andaru runs Kea as the LAN's DHCPv4 server. pfBlockerNG's pfB-DNS answers DNS. In `recursive` mode it asks Unbound, which listens on the loopback address only. In `forward` mode it asks the upstream servers, and Unbound does not run. pfB-DNS does not check DNSSEC itself, relying on the upstream servers for that. In `recursive` mode Unbound checks it. The firewall itself resolves through the same service. Both are configured only from the confirmed generation, applied, confirmed, rolled back and booted with the network and the filter. Design: [DHCP and DNS for the LAN](../superpowers/specs/2026-11-12-dhcp-dns-design.md).

The image ships Kea, Unbound, their settings and the lease hook.

```sh
printf '%s\n' '{"name":"lan","segment":"'"$LAN"'","ranges":[{"first":"192.168.40.128","last":"192.168.40.254"}]}' | sudo andaru ctl config create dhcp
printf '%s\n' '{"mode":"recursive","segments":["'"$LAN"'"]}' | sudo andaru ctl config replace --version 0 dns
```

- **`dhcp`**, one entry per served segment, which needs a static IPv4 address: `ranges`, `leaseTime` (seconds, default 7200), `staticLeases` (`mac`, `address`, optional `hostname`), optional `gateway` (default: the segment's address), `dnsServers`, `domainName` (default: `dns.localDomain`), `domainSearch`, `ntpServers`, `nextServer`, `bootFileName`, and custom `options` (`code`, `type`, `data`, optional `alwaysSend`). Clients get the segment's address as router unless `gateway` overrides it and, when the DNS service serves the segment, as DNS server; otherwise `DHCP_WITHOUT_DNS` warns.
- **`dns`**: `mode` `recursive` or `forward` with `upstreams`, all of one protocol: `do53`, `dot`, `doh` or `doq`. All but `do53` need the certificate's `tlsName`. Without a port in the address, the port is 53 for `do53`, 853 for `dot` and `doq`, and 443 for `doh`. Its other fields are `segments` it serves (may be empty: the firewall only), `localDomain` (default `home.arpa`), `searchDomains`, `registerLeases` (default true). While it is declared no segment may carry `addressing.dns`: the host's servers are the upstreams, and links stop taking DNS servers from DHCP. In `recursive` mode Unbound prefers name servers' IPv4 addresses, and leaves IPv6 ones alone while the box has no route to the IPv6 internet: after an outage it could otherwise ask only those, and resolve nothing for up to 15 minutes ([#791](https://github.com/andaru-project/andaru/issues/791)). `andaru realize prefixes` follows the route as it comes and goes.
- **Upstream loop refusal:** while `dns` is declared, a port 53 upstream at an address the service itself listens on is refused, since it would ask itself: `127.0.0.1`, `::1`, the unspecified address (also written as IPv4-mapped IPv6), a served segment's address (IPv4 or IPv6) and a virtual address named in `dns.virtualAddresses`. `127.0.0.53` and `127.0.0.54`, systemd-resolved's stub and proxy listeners, are refused too: Andaru points resolved at the DNS service, so an upstream there loops back. Other loopback addresses such as `127.0.2.1` are accepted, because nothing listens on them. An upstream at an address of the service and a port of `dns.encrypted` that is on is refused too, whichever protocol it names.
- **Encrypted DNS to clients** ([#1110](https://github.com/andaru-project/andaru/issues/1110)): `dns.encrypted` has pfB-DNS also answer over TLS (`dot`, TCP 853), HTTPS (`doh`, TCP `dohPort`, default 4443, at the path `/dns-query`) and QUIC (`doq`, UDP 853), each off by default, on the addresses it answers plain DNS on. Filter rules decide who reaches them, as for port 53. `dohPort` is 1024 or more: the unit of pfBlockerNG's Core opens no lower port but 53 and 853. With one of them on, `certificate` names a certificate of `pki` and `name` the host name clients connect to, which pfB-DNS answers with the firewall's own address. A port that another service of the firewall has is refused. An apply is refused (`DNS_CERTIFICATE_UNUSABLE`) while the certificate has ended or is not for `name`. The certificate, its chain and its key are `/run/pfblockerng/dns_tls.pem`, which root and Core can read. cert-sync places a renewed certificate there and tells Core, which serves it without a restart; one that has ended or is not for `name` leaves the one before in place. Plain DNS goes on either way. Clients are not told of encrypted DNS by DNS itself (DDR, RFC 9462).
- **Lease names:** a client's hostname is published as `<name>.<localDomain>`, A and PTR, for a third of its lease time. Kea's `run_script` hook only touches `/run/kea/andaru-leases-changed`; `andaru-leases.path` then runs `andaru realize leases`, which reads every lease over Kea's socket and rewrites `/run/andaru-leases/leases.conf`. Only a valid name label is published; static lease names win over lease names, and the most recently renewed lease wins a name.
- **Applying:** before anything is placed, each service's own checker judges the new files (`kea-dhcp4 -t`, `kea-dhcp6 -t`, `unbound-checkconf`, and the other services' checkers), and a refusal fails the apply with nothing changed. After networkd reloads, Kea's and Unbound's checkers judge the placed files again; a refusal there, or a daemon that does not come up, restores the previous generation. A generation without `dhcp` stops Kea; without `dns`, neither pfB-DNS nor Unbound answers, and the host's resolver is what it was. Leases stay in Kea's `/var/lib/kea`.
- **Ports plugged in late** ([#579](https://github.com/andaru-project/andaru/issues/579)): Kea binds only an interface that is up with carrier, and retries 30 times, 2 seconds apart, after it starts or reloads. The prefix sync (`andaru realize prefixes`, run by `andaru-prefixes.path` within seconds of networkd's link changes, and by `andaru-prefixes.timer` every 60 seconds as a fallback, up to 5 seconds later) keeps each link that has run since boot in `/run/andaru-kea/carrier`, with the ifindex it last ran on; when one starts running, it asks each Kea daemon for `status-get`, and sends `config-reload`, which reopens its sockets, to one whose sockets are `failed` (past its retries) with an error naming that interface. Kea logs every command, so it is asked only when a link starts running; a daemon still retrying binds the port itself (each retry reads the interfaces again). The list is saved only once both daemons answered, so a gain a daemon did not answer, or a reload it refused, is tried again at the next sync; the links that stopped running are saved as stopped still. Kea refuses a configuration that names an interface missing from the system, and a refused reload can leave the ports still present without sockets: while an interface Kea's files serve is missing, a gain is not acted on and stays a gain for a later sync. The check holds the generations' lock, so a reload never reads a Kea file an apply has not yet checked, nor one older than the prefix sync's last `config-set`.
- **Ports removed and added again** ([#619](https://github.com/andaru-project/andaru/issues/619)): a port removed and added again under its name (a USB adapter re-enumerating, a virtual machine's network adapter detached and attached) comes back on a new ifindex. Kea keeps its packet socket on the old one and still reports its sockets `ready`, so it would never answer DHCP on the port again. When a link Kea's files serve (`interfaces-config.interfaces`, an entry `name/address` counting as `name`) runs on another ifindex than the one it last ran on, also after a sync that saw it gone, the prefix sync sends `config-reload` to each running Kea daemon whatever its status. It waits until the port has what Kea binds to, an IPv4 address when DHCPv4 serves it and a link-local IPv6 address past duplicate address detection (not tentative) when DHCPv6 does, and until every interface Kea serves exists; until then the old ifindex stays saved, so a later sync (on networkd's next state change, or the timer) still sees the change. A link Kea does not serve, such as a tunnel re-created when its service restarts, only has its new ifindex saved. A carrier file from before ifindexes were kept names links only; such a link counts as unknown and triggers no reload until it has run once on a known ifindex.
- **Filter:** with the filter on, DHCP requests are accepted on served segments by a fixed rule; DNS is governed by rules.
- **The platform document:** with a DNS service, each generation also holds `/run/pfblockerng/dns_platform.json`, which tells pfBlockerNG's Core what it needs to know of the firewall: the addresses DNS is served on, who may ask (networks, and the addresses where everyone may whom the filter lets through), the local domain, whose unknown names pfB-DNS answers itself in `forward` mode (`domainLocal`) and Unbound in `recursive` mode, the static leases and the upstream servers, each with its port. `andaru realize leases` adds the names of `leases.conf`: of the DHCP clients, and of static leases in a delegated prefix. The section `firewall` holds the same names by address, for the entries of the firewall log. It and `andaru realize prefixes` have a Core that runs read it again at each sync (`PlatformChanged`, or `SettingsChanged` with pfB-DNS on, which also repairs a Core that missed its settings), and with that try the addresses it could not bind. With a DNS service, `/run/pfblockerng/settings.json` is there also without an IP list, and turns pfB-DNS on (`dns.pfbDnsEnabled`), with no public server to fall back to. Its `pfbdns.mode` is `unbound` in `recursive` mode and `standalone` in `forward` mode, where `transport` is `normal`, `dot`, `doh` or `doq`. In `recursive` mode Unbound listens on `127.0.0.1`, port 10053, which takes a PROXYv2 header that names the client.
- **An apply waits for pfB-DNS:** it tells Core of the settings and fails, and rolls back, unless `GetDNSStatus` then says that pfB-DNS follows them, serves, and listens on every address of the DNS service that the firewall has. In `recursive` mode port 10053 of the loopback address belongs to Unbound: an apply is refused while another service of the firewall has it (`DNS_PORT_TAKEN`). An apply that moves the port from such a service to Unbound, or back, stops the one that has it first. In both modes an apply is refused for a segment of the DNS service whose IPv4 addresses are all link-local, on which pfB-DNS does not serve. A segment with others too is served on the first of those. An address that is still being checked for duplicates is not waited for. Core stops before Unbound takes port 53 back, as when a generation is restored from a version of Andaru where Unbound answered in `forward` mode. The health check of an update looks at the same.
- **Leases view:** `andaru realize leases` writes `/run/andaru-leases/leases.json` alongside `leases.conf`; `andaru ctl leases` (`GET /api/v1/status/leases`) serves the DHCPv4 and DHCPv6 lease snapshot and marks past-expiry active leases as expired.

### DHCPv6 and prefix delegation

Kea's DHCPv6 server on LAN segments with a static IPv6 `/64`, including prefixes delegated to routers behind them. Design: [DHCPv6 for the LAN](../superpowers/specs/2026-11-13-dhcpv6-design.md).

```sh
printf '%s\n' '{"name":"lan6","segment":"'"$LAN"'","ranges":[{"first":"fd00:beef:1::1000","last":"fd00:beef:1::1fff"}],"prefixDelegation":{"prefix":"fd00:beef:100::/48","delegatedLength":56}}' \
  | sudo andaru ctl config create dhcp6
```

- **`dhcp6`**, one entry per segment with a static IPv6 `/64`: `ranges`, `leaseTime` (default 7200; the preferred lifetime is five-eighths of it), `dnsServers` (default: the segment's stable address when the DNS service serves it), optional `domainSearch` (default: the local domain and the DNS service's search domains), `ntpServers` (SNTP servers), custom `options` (`code`, `type`, `data`, optional `alwaysSend`), `staticLeases` by `duid` with an `address`, a `prefix` and a `hostname`, and `prefixDelegation` (`prefix`, `delegatedLength` 48–64, optional `excludedPrefix` inside the first delegated prefix). On a `delegated` segment the same entry takes suffixes, a static lease's `prefixId` instead of `prefix`, and a pool as `subnetId` and `length` instead of `prefix` (see [DHCPv6 on delegated prefixes](#dhcpv6-on-delegated-prefixes)).
- **Router advertisements:** `managed`, `assisted` and `stateless` apply on a segment with an entry. With other modes `DHCP6_UNANNOUNCED` warns that clients following the flags will not ask.
- **Delegated prefixes are routed via the router that asked for them.** Kea's hook appends the router's link-local address and interface to `/run/kea/andaru-pd-events`; `andaru realize leases` moves that file out of Kea's directory, believes a line only for a served interface, a link-local router and a prefix of that segment's pool, and installs `ip -6 route … proto 77` for each active lease. It removes every protocol 77 route nobody holds. `andaru realize prefixes` does the same once a minute, so a route whose install failed returns without waiting for the router. The next hops are kept in `/var/lib/andaru/engine/pd-next-hops.json`, so the routes return at boot. `ManageForeignRoutes=no` stops networkd deleting them on a restart or an apply.
- **The pool is unreachable** where nobody leases it (`[Route] Type=unreachable` on the segment), so it never leaks out of the WAN. That route covers the whole pool, so the pool must be a `/16` or longer inside `fc00::/7` (unique local) or a `/32` or longer inside `2000::/3` (global unicast); a wider one would blackhole real destinations. A delegation pool needs the packet filter, so a management segment.
- **Names:** DHCPv6 address leases publish AAAA and PTR records. A name static in either family is taken by no dynamic lease of either family, so no client can claim another device's static name, for A or for AAAA; a device with the same static name in both families gets both records.
- **Not offered:** DHCPv6 relays.

### DHCPv6 on delegated prefixes

Kea's DHCPv6 server, and prefix delegation onwards, on segments numbered from the prefix the WAN's DHCPv6 client receives (`delegated` segments). Andaru follows the prefix when the provider changes it, and tells clients to stop using the old one. Design: [DHCPv6 on delegated prefixes](../superpowers/specs/2026-11-13-dhcpv6-delegated-design.md).

```sh
# A /48 requested on the WAN; the LAN is subnet 1 of it, and routers behind it get /64s from the 16 at subnet 0x80.
printf '%s\n' '{"name":"lan6","segment":"'"$LAN"'","ranges":[{"first":"::1000","last":"::1fff"}],"staticLeases":[{"duid":"00:01:00:01:aa:bb:cc:dd:ee:ff","prefixId":"1","hostname":"router"}],"prefixDelegation":{"subnetId":"8","length":60,"delegatedLength":64}}' \
  | sudo andaru ctl config create dhcp6
sudo andaru ctl prefixes
```

- **Suffixes and positions:** on a delegated segment, `ranges` and static `address`es are suffixes (the first 64 bits zero), put behind the segment's current `/64`. A `prefixDelegation` is a position in the WAN's prefix: `subnetId` at `length`, handing out prefixes of `delegatedLength`. A static lease's `prefixId` is a position in that pool, so a router keeps its place whatever prefix the provider delegates. Literal prefixes and an excluded prefix are refused there.
- **What fits:** subnet IDs and pools are checked against the WAN's `requestPrefixLength` when saved (`0` to `ff` for a `/56` request), and against the prefix actually received at apply. A delegated segment saved earlier with a subnet ID wider than its WAN's request no longer validates. At apply, `kea-dhcp6 -t` judges the delegated subnets filled with `2001:db8::` at the requested length. When the provider delegates less than requested, what does not fit is reported (`DELEGATED_PREFIX_TOO_SHORT`) and not served; the rest is. To fit whichever answer the provider gives, keep subnet IDs and pools inside the first `/56`, for example a `/60` pool of `/64`s at `subnetId` `8`.
- **Following the prefix:** `andaru realize prefixes` runs when networkd's link state changes (`andaru-prefixes.path`), every minute (`andaru-prefixes.timer`), at apply and at boot; on a host without a delegated segment it skips this step (it still follows carrier for Kea, above). It reads the prefix from networkd's `unreachable … proto dhcp` route and the LAN's address, fills the delegated subnets into Kea's file, and hands it to Kea with `config-set` without restarting it (a Kea still starting, which may have read the old file, is restarted). Clients move to the new prefix when they renew; Kea returns their old lease with zero lifetimes. Leases carry `leaseTime` whatever the delegation has left, so keep `leaseTime` at or below the provider's valid lifetime: a client leased just before the provider withdraws the prefix keeps its address until it renews. When no prefix is seen (at boot, during an outage), the last one is served until its valid lifetime ends, and the routers' next hops are kept.
- **Deprecating the old prefix:** networkd stops listing a replaced prefix but never advertises it at lifetime zero, so clients keep it preferred. For ten minutes after a change, Andaru advertises each segment's old `/64` with preferred lifetime 0 (and the segment's own router lifetime and flags), so clients stop choosing addresses from it; the first goes 5 seconds after the change is seen, after networkd's own advertisement. Kea is handed the new prefix first, without waiting, and the deprecation goes out whether or not Kea takes it. RFC 4862 keeps it valid on clients for up to two hours.
- **The prefix view:** `andaru ctl prefixes` (`GET /api/v1/status/prefixes`) shows each WAN's requested length, its current prefix and lifetimes, the subnet IDs it leaves room for, each delegated segment's `/64`, each pool's range, and what does not fit.
- **Routes and names:** a delegated pool is unreachable where nobody leases it (`proto 77`, kept by the lease sync), leased prefixes are routed via the router that asked, and static names publish AAAA and PTR at the current address with a lease's TTL (a third of `leaseTime`, at most an hour). After a change, the old pool's routes stay while Kea still holds their leases and the old prefix is valid, until each router renews.

### Virtual addresses

Addresses the firewall holds on no LAN, for its own services: pfSense's IP aliases on `lo0`, such as a DNS listener every LAN is given. Design: [Virtual addresses](../superpowers/specs/2026-11-14-virtual-addresses-design.md); proxy ARP entries answer for addresses the firewall does not hold ([Proxy ARP](../superpowers/specs/2026-11-27-proxy-arp-design.md)), and a held block makes a routed block the firewall's own ([Routed blocks](../superpowers/specs/2026-11-27-routed-blocks-design.md)). Proxy NDP and CARP come later ([#43](https://github.com/andaru-project/andaru/issues/43)).

```sh
printf '%s\n' '{"name":"dns4","address":"172.16.53.53"}' | sudo andaru ctl config create virtualAddresses
printf '%s\n' '{"name":"dns6","address":"fd00:53:53:53:53:53:53:53"}' | sudo andaru ctl config create virtualAddresses
# The DNS service listens on them; DHCP, DHCPv6 and router advertisements hand them out through dnsServers.
printf '%s\n' '{"mode":"recursive","segments":["'"$LAN"'"],"virtualAddresses":["'"$VIP4"'","'"$VIP6"'"]}' | sudo andaru ctl config replace --version "$V" dns
# DNS sent to the firewall itself on the WAN goes to the IPv6 one.
printf '%s\n' '{"name":"dns6","family":"ipv6","enabled":true,"ingressZones":["'"$WAN"'"],"protocol":"tcp-udp","from":[],"to":{"self":true},"filterRule":"auto","ports":"53","target":{"address":"fd00:53:53:53:53:53:53:53"}}' \
  | sudo andaru ctl config create nat/port-forwards
```

- **`virtualAddresses`:** single IPv4 or IPv6 unicast addresses, not loopback, link-local or on any segment's subnet (an address on a LAN's subnet belongs on that segment). They live on the dummy device `andaru-vip`, which the generation creates and removes with them; no link may take that name.
- **Held blocks:** `address` may also be a prefix the provider routes to the firewall, IPv4 of length 24 to 32 or IPv6 of length 48 to 128 with its host bits zero (`198.51.100.0/29`, `2001:db8:53::/64`); every address of it is the firewall's own, as a single virtual address is. A /32 or /128 written with its length is stored bare. A block follows the rules of a single address: none of its addresses is unspecified, multicast, loopback, link-local or IPv4-mapped, it overlaps no segment's subnet and no other virtual address of either kind. A block may not hold a host the declaration names (a segment's gateway, a DHCP range or static lease, a host in `management.allowedSources`, or a whole network or range there, in either family) nor overlap a `dhcp6` delegation pool, which is refused from the pool's side too: the local route would take their traffic. A single held address keeps the rules it had, so saved versions still load. Servers the declaration names (DNS and NTP servers, DNS upstreams, DHCP options) may be services on the firewall, so they may be held addresses. `HELD_ADDRESS_ON_LEARNED_SUBNET` warns about a held address or block on a subnet the firewall learned at run time. The generation renders it as a `[Route]` on `andaru-vip` with `Destination=` and `Type=local`, a local route in the `local` table; a single address stays an `Address=` line. `dns.virtualAddresses` may name only single addresses. Every address of a block answers pings and port forwards, but Linux refuses to bind one address of an IPv6 local route (`EADDRNOTAVAIL`): a service on an IPv6 block binds `::` or sets `IPV6_FREEBIND`. IPv4 binds one address of its block as usual.
- **DNS:** `dns.virtualAddresses` names those the DNS service listens on, answering every source that reaches them. Who reaches them is the packet filter's decision, so this needs a management segment. To give clients the address, name it in `dnsServers` of `dhcp`, `dhcp6` or the router advertisements.
- **Port forwards to them:** an IPv4 forward whose target is a virtual address, or any address inside a held block, is a forward to the firewall itself, with its rule in the input chain. Reflection never takes a virtual address, so a LAN client reaches the service on it. `self` keeps meaning the arriving interface's addresses, never a virtual address.
- **IPv6 port forwards** (`"family":"ipv6"`) reach only the firewall itself: `self`, a segment's static IPv6 address, or an IPv6 virtual address, or any address inside an IPv6 held block. Forwards to inside hosts (NAT66) and reflection are refused.
- **In use:** a virtual address a port forward targets cannot be deleted or re-addressed until the forward is changed or deleted; nor can a held block a forward targets an address inside, unless the change keeps the target inside it or another held virtual address holds it.
- **Proxy ARP** (`"kind":"proxyArp"`, with `segment`): the firewall answers ARP on the segment's link for an IPv4 address, or a prefix of length 24 to 32 written with its length (`203.0.113.56/29`), without holding it, so 1:1 NAT can use extra addresses on a shared uplink subnet. The entry must lie inside a static IPv4 subnet of its segment and hold none of the firewall's static addresses, no other proxy ARP entry, and no host the declaration names: a segment's gateway or DNS server, a DHCP range, static lease or gateway option, a DNS upstream, a host in `management.allowedSources`, or its subnet's network or broadcast address. An IPv6 address is refused with a pointer to `proxyNdp`. `kind` absent means `address`; only a proxy ARP or proxy NDP entry names a segment. Port forward targets, 1:1 `internal` addresses and `dns.virtualAddresses` may not use a proxy ARP entry, and it is never one of the firewall's own addresses. The generation routes each entry to `andaru-vip` and sets `IPv4ProxyARP=yes` on the segment's link; the image's `/usr/lib/sysctl.d/50-andaru-proxy-arp.conf` sets `medium_id` so only routes on `andaru-vip` are answered. Forwarding needs the packet filter, so an apply with proxy ARP entries and no management segment is refused (`APPLY_UNSUPPORTED`).
- **Proxy NDP** (`"kind":"proxyNdp"`, with `segment` and `hostSegment`): an inside host takes an address of the uplink's IPv6 /64, for a provider that puts one /64 on the uplink and delegates no prefix. The firewall answers neighbour discovery for it on `segment`'s link and routes it to `hostSegment`, where the host is; nothing is translated, and the forward rules between the two zones govern who reaches it. `address` is one global unicast IPv6 address without a length (not unique local, link-local, multicast, loopback, unspecified or IPv4-mapped), since the kernel's proxy table holds single addresses. The two segments must exist and differ. `segment` is not on a PPPoE link, which has no neighbours to answer (a prefix the provider routes over it belongs on a held block), and `hostSegment` is an inside segment on a link other than PPPoE, its IPv6 `static` or `delegated`, and `segment` a segment whose IPv6 is neither `none` nor `delegated`. When `segment` has static IPv6 addresses the address lies on one of their subnets. It is none of a segment's static addresses or gateways, overlaps no other virtual address of any kind, is inside no static subnet of another segment (a host there already has a route) and lies in no `dhcp6` delegation pool. A DNS upstream or management source at the address is the inside host itself, and stays allowed. `dns.virtualAddresses` and port forwards may not use it: the firewall does not hold it, and it is never on `andaru-vip`. `hostSegment` is refused on any other kind. The generation adds `IPv6ProxyNDPAddress=<address>` to the segment's link `.network`, which implies `IPv6ProxyNDP=yes`, and a `[Route]` with `Destination=<address>/128` to the host segment's link `.network`. `PROXY_NDP_OFF_SUBNET` warns about an address on no subnet the segment's link has, declared or at run time, as for an uplink addressed by SLAAC or DHCPv6. The routes need forwarding, which comes with the packet filter, so an apply with proxy NDP entries and no management segment is refused (`APPLY_UNSUPPORTED`). **The host** configures the address as a /128, not a /64, with its default route via the firewall, which the router advertisements on its segment give, or set by hand: with a /64 it would look for every uplink neighbour on its own link, where nothing answers. Design: [proxy NDP](../superpowers/specs/2026-11-27-proxy-ndp-design.md).

### Static routes

`routes` are static IPv4 and IPv6 routes, each through one target interface (`/api/v1/config/routes`, IDs `rte_`):

```sh
LAN=$(sudo andaru ctl config list segments | jq -r '.items[] | select(.value.name=="lan") | .value.id')
printf '%s\n' '{"name":"office","destination":"10.20.0.0/24","target":{"kind":"segment","id":"'"$LAN"'"},"gateway":"192.0.2.254","metric":100,"enabled":true}' | sudo andaru ctl config create routes
```

- **Fields:** `destination` is an IPv4 or IPv6 prefix in CIDR notation, stored masked (`10.20.0.5/24` is saved as `10.20.0.0/24`); `0.0.0.0/0` and `::/0` are allowed, loopback (`127.0.0.0/8`, `::1/128`) and multicast (`224.0.0.0/4`, `ff00::/8`) destinations are refused. `gateway` is optional, a unicast address of the destination's family (not unspecified, loopback, multicast or `255.255.255.255`; an IPv6 link-local gateway such as `fe80::1` is allowed). `metric` is optional, 1 to 4294967295. `enabled` is required.
- **Targets:** `target.kind` is `segment`, `wireguard`, `ipsec` or `openvpn`, and `target.id` names an existing object of that kind, enabled or not; an `ipsec` target is a route-based or road-warrior connection, never a policy-based one, which has no interface, and an `openvpn` target is a client, never a server, which learns its clients' subnets from their `clientOverrides`. A route through a `wireguard`, `ipsec` or `openvpn` interface names no gateway, since they are point-to-point. A segment a route names cannot be deleted. Two routes may not share destination, target and metric.
- **Rendering:** each enabled route becomes a `[Route]` section with `Destination=`, and `Gateway=` and `Metric=` when set, in its segment's link `.network`, ordered by destination, metric, gateway and ID. A disabled route renders nothing. Renaming a route, describing it, or editing a disabled one needs no apply.

### WireGuard

`vpn.wireguard` holds WireGuard interfaces, each with its peers (`/api/v1/config/vpn/wireguard`, IDs `wg_`, peer IDs `wgp_`):

```sh
VPN=$(sudo andaru ctl config list zones | jq -r '.items[] | select(.value.name=="vpn") | .value.id')
KEY=$(wg genkey)
printf '%s\n' '{"name":"road","ifname":"wg0","enabled":true,"zone":"'"$VPN"'","listenPort":51820,"addresses":["10.200.0.1/24"],"privateKeyRef":{"secret":"WG0_KEY","set":"'"$KEY"'","expectedVersion":"0"},"peers":[{"name":"laptop","enabled":true,"publicKey":"<peer public key>","allowedIps":["10.200.0.2/32"]}]}' | sudo andaru ctl config create vpn/wireguard
```

- **Interface:** `ifname` is `wg0` to `wg99`, unique among the interfaces (add-on interfaces may not start with `wg`, `ipsec` or `ovpn`). `zone` is required when `enabled`, and must exist if set. `listenPort` is 1 to 65535, and an enabled interface's may not be another enabled interface's or a UDP port the firewall's own services hold (DNS, DHCP and DHCPv6 on 67, 68, 546 and 547, reserved whether or not a server or client runs, chrony on 323, IPsec, an OpenVPN server, UPnP, NAT-PMP); `allowListenPort` (default `true`) opens it in the input chain, from the segments `allowListenSegments` names when it names any, else from every uplink. `mtu` is 1280 to 1500, default 1420. `addresses` are the interface's own addresses with their prefix length, required when enabled.
- **Keys:** `privateKeyRef` is a `wireguard` secret holding a non-zero 32-byte key in base64; `publicKey` is derived from it on each write that sets or binds it, and a client's `publicKey` is ignored. A replace that leaves `privateKeyRef` out, or writes `{}`, keeps it. A peer's `presharedKeyRef` (optional, 32 bytes in base64) written as `{}` keeps that peer's key, matched by peer `id`; left out, it is removed. A secret holds one role: no peer's `presharedKeyRef` may name a secret an interface holds as its `privateKeyRef`, nor the reverse, on a save or a restore. A secret no reference holds any more is deleted with the write.
- **Peers:** `id` is assigned when left out and is unique across all interfaces; `name` and `publicKey` are unique within the interface, and `publicKey` is never the interface's own. `allowedIps` are stored masked, required when the peer is enabled, and no prefix goes to two enabled peers of one interface. `endpoint` is `host:port` or `[IPv6]:port`; `persistentKeepalive` is 0 to 65535 seconds. `routeAllowedIps` (default `true`) routes the peer's prefixes through the interface.
- **References:** a zone or segment an interface names, and an interface a route names, cannot be deleted, enabled or not. An apply is refused while an enabled interface's private key, or an enabled peer's pre-shared key, is unresolved after a restore without secrets; disabled ones do not block it.
- **Rendering:** each enabled interface becomes `50-andaru-<ifname>.netdev` (`Kind=wireguard`, `PrivateKeyFile=`, a `[WireGuardPeer]` per enabled peer with `PresharedKeyFile=` when it has one) and `50-andaru-<ifname>.network` (`Address=`, forwarding, a `[Route]` per routed peer prefix and the static routes through it), with its keys in `50-andaru-<ifname>.key` and `50-andaru-<ifname>-<peer id>.psk`, `0640 root:systemd-network`, redacted in the preview. The interface joins its zone's set in `table inet andaru`, so it needs a management segment (`MANAGEMENT_REQUIRED`). Renaming or describing an interface or peer, or editing a disabled one, needs no apply. Safe mode leaves the interfaces up.
- **Runtime:** `GET /api/v1/status/vpn/wireguard` (`vpn.read`) lists each saved interface with its peers' endpoint, latest handshake, bytes and `online` (a handshake within 180 seconds), from `wg show all dump` run by `andaru realize wg-status`. `POST /api/v1/vpn/wireguard/keypair` (`vpn.control`, `{"includePsk":true}` for a pre-shared key too) generates keys and saves nothing. `POST /api/v1/vpn/wireguard/{id}/peers/{peerId}/config` (`vpn.control`, `{"endpoint":"vpn.example.com","dns":["10.200.0.1"],"includePsk":false}`) returns the peer's wg-quick file with `PrivateKey = <PRIVATE_KEY>` for the client to fill in; `includePsk` adds the stored pre-shared key, is audited as `vpn.wireguard.psk_exported` with the peer as its target, and answers 409 when the peer has none or it is unresolved.

### IPsec

`vpn.ipsec` holds strongSwan IKEv2 connections (`/api/v1/config/vpn/ipsec`, IDs `ips_`):

```sh
VPN=$(sudo andaru ctl config list zones | jq -r '.items[] | select(.value.name=="vpn") | .value.id')
printf '%s\n' '{"name":"site-a","enabled":true,"mode":"route-based","ifname":"ipsec0","xfrmIfId":42,"zone":"'"$VPN"'","tunnelAddresses":["169.254.42.1/30"],"remoteAddress":"198.51.100.7","ikeVersion":2,"auth":{"localType":"psk","remoteType":"psk","localId":"gw.example.com","remoteId":"site-a.example.com","pskRef":{"secret":"IPSEC_SITE_A","set":"<pre-shared key>","expectedVersion":"0"}}}' | sudo andaru ctl config create vpn/ipsec
```

- **Modes:** `route-based` runs over its own XFRM interface, `ifname` `ipsec0` to `ipsec99` (unique; add-on interfaces may not start with `ipsec`) with `xfrmIfId` 1 to 65535 (unique among the connections); its traffic selectors are `localSubnets`/`remoteSubnets`, by default everything (`0.0.0.0/0,::/0`), and `tunnelAddresses` are the interface's own addresses. `road-warrior` also has an interface, hands clients addresses from `virtualPool` (required), accepts any remote (`remoteAddress` left out or `%any`) and only waits for clients (`startAction` `none`). `policy-based` has no interface (`ifname`, `xfrmIfId` and `tunnelAddresses` are refused) and needs `localSubnets` and `remoteSubnets`. Prefixes are stored masked; a prefix twice in one list is refused, also after masking.
- **Fields:** `zone` is required when `enabled`. `localSegment` (optional) scopes the IKE, NAT-T and ESP input rules to that segment's interface, otherwise they open on every uplink; `localAddress` is an optional unicast address to bind. `remoteAddress` is an IP address or DNS name, required but for road-warrior. `ikeVersion` is `2`. `proposals` and `espProposals` are strongSwan proposal tokens (`[a-z0-9-]+`), strongSwan's defaults when left out. `dpdDelaySeconds` is 0 to 3600 (default 30, 0 disables DPD). `startAction` is `trap`, `start` or `none` (default `trap`, `none` for road-warrior). `natTraversal` (default `true`) opens UDP 4500 beside 500.
- **Authentication:** `auth.localType` is `psk` or `cert`, `auth.remoteType` `psk`, `cert` or `eap-mschapv2`. `localId` and `remoteId` are identities without spaces, quotes, braces, `#` or backslashes. `pskRef` (an `ipsec` secret) is required when either side uses `psk` and refused otherwise; written as `{}` it keeps the stored key, left out it is removed. `localCertId` names the certificate (`pki.certificates`) the firewall authenticates with when `localType` is `cert`, `caId` the CA (`pki.cas`, a CA certificate: not a self-signed certificate added as a trust anchor) that signs the remote's certificate when `remoteType` is `cert`. `eapUsers` (required for `eap-mschapv2`) are `{ "username", "passwordRef" }`, usernames unique within the connection; a `passwordRef` written as `{}` keeps that user's password.
- **References:** a zone, segment, CA or certificate a connection names, and a connection a route names, cannot be deleted, enabled or not. An apply is refused while an enabled connection's pre-shared key, an EAP user's password or its certificate's private key is unresolved after a restore without secrets; disabled ones do not block it.
- **Rendering:** each enabled route-based or road-warrior connection becomes `50-andaru-<ifname>.netdev` (`Kind=xfrm`, `InterfaceId=`, `Independent=yes`) and `50-andaru-<ifname>.network` (`Address=`, forwarding, a `[Route]` per pool prefix and the static routes through it); the interface joins its zone's set in `table inet andaru`. A policy-based connection's CHILD_SA carries `reqid` 100 and up, in ID order, and its zone matches `meta ipsec exists ipsec in reqid N` on the way in and `ipsec out reqid N` on the way out, which also keep its traffic out of the outbound masquerade. All enabled connections go into `/run/andaru-ipsec/swanctl.conf` (`0600`; secrets base64-encoded, redacted in the preview), with CAs in `x509ca/` (an intermediate CA with each CA above it up to the root in a file of its own, `<id>-chain-<n>.pem`, while `remote.cacerts` names the intermediate alone, so peers of another CA under the same root are refused; a CA whose `parentCaId` links reach no root is refused on save), certificates with their chain in `x509/` and keys in `private/` (`0400`, redacted). Connections need a management segment (`MANAGEMENT_REQUIRED`). Renaming or describing a connection, or editing a disabled one, needs no apply.
- **Lifecycle:** an apply starts `strongswan.service` (disabled by preset; its drop-in loads `swanctl.conf`), or reloads a running one with `swanctl --load-all --clear` and ends the SAs of connections it no longer holds; a generation without enabled connections stops it and removes the credentials. A renewed certificate or CA is placed by cert-sync with its whole chain, a chain file beyond it removed, so a chain that grew or shrank is complete before an apply, and loaded with `swanctl --load-all --clear`. Boot queues strongSwan after the network; safe mode leaves it running.
- **Revocation:** each CA on a `cert` connection's `caId` path, or below that CA, that has a CRL (see OpenVPN's Revocation) is placed in `x509crl/`, and strongSwan's default policy (`relaxed`) refuses a peer one revokes. cert-sync places a renewed or new CRL the live generation already holds. A cert-sync or an apply whose CRLs revoke another certificate ends the SAs of every connection that trusts a CA, and one that only renews them ends none.
- **Runtime:** `GET /api/v1/status/vpn/ipsec` (`vpn.read`) answers `{ "serviceActive", "items": [{ "id", "name", "mode", "applied", "active", "ikeSAs": [{ "uniqueId", "state", "localHost", "remoteHost", "establishedSec", "childSAs": [{ "name", "state", "localTs", "remoteTs", "bytesIn", "bytesOut", "rekeySec" }] }] }] }` from `swanctl --list-sas` run by `andaru realize ipsec-status`. `POST /api/v1/vpn/ipsec/{id}/initiate` and `.../terminate` (`vpn.control`) answer `{"ok":true}`, 404 for an unknown connection and 409 when it is disabled, strongSwan is stopped or the running configuration does not hold it (`IPSEC_DISABLED`, `IPSEC_SERVICE_STOPPED`, `IPSEC_NOT_APPLIED`; a road-warrior connection cannot be initiated, `IPSEC_NOT_INITIATOR`); each is audited as `vpn.ipsec.initiated` or `vpn.ipsec.terminated`.

### OpenVPN

`vpn.openvpn` holds OpenVPN TLS servers and clients (`/api/v1/config/vpn/openvpn`, IDs `ovp_`):

```sh
VPN=$(sudo andaru ctl config list zones | jq -r '.items[] | select(.value.name=="vpn") | .value.id')
printf '%s\n' '{"name":"road","enabled":true,"role":"server","ifname":"ovpn0","zone":"'"$VPN"'","protocol":"udp","port":1194,"caId":"<ca id>","certId":"<server certificate id>","tlsCryptKeyId":"<tls-crypt key id>","tunnelNetwork4":"10.8.0.0/24"}' | sudo andaru ctl config create vpn/openvpn
```

- **Common fields:** `role` is `server` or `client`. `ifname` is `ovpn0` to `ovpn99`, unique (add-on interfaces may not start with `ovpn`). `zone` is required when `enabled`. `protocol` is `udp` or `tcp` and `port` 1 to 65535: a server listens on it, on IPv6 and IPv4, a client connects to it. `caId` (required) is the CA (`pki.cas`, a CA certificate: not a self-signed certificate added as a trust anchor) peers' certificates are verified against; `certId` is the certificate (`pki.certificates`) the instance presents, which must come from `caId` when Andaru signed it; `tlsCryptKeyId` an optional tls-crypt key (`pki.tlsCryptKeys`): `POST /api/v1/pki/tls-crypt-keys/generate` makes a tls-crypt-v2 server key, and `POST /api/v1/pki/tls-crypt-keys/import` (`certificates.manage`, `{"name":"HQ","key":"-----BEGIN OpenVPN Static key V1-----…"}`, audited as `certificate.imported`) stores a key another server issued: an OpenVPN static key (`tls-crypt`, the same on both sides) or a tls-crypt-v2 client key, the key block alone (a whole profile is refused, and the refusal never repeats the key). Each key's view carries its `kind` (`static`, `v2-server` or `v2-client`; absent while unresolved), never the key itself. A server renders `tls-crypt-v2` with a server key, a client with a client key, either with a static key `tls-crypt`; a tls-crypt-v2 key on the other side is refused (`TLS_CRYPT_KEY_WRONG_ROLE`). A server's certificate must name server authentication among its extended key usages and a client's client authentication, with a key usage, as OpenVPN's `remote-cert-tls` checks. `dco` (default `true`) lets OpenVPN use kernel data-channel offload; `false` renders `disable-dco`. `dataCiphers` are `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`, by default `["AES-256-GCM","CHACHA20-POLY1305"]`.
- **Server:** `certId` and `tunnelNetwork4` (an IPv4 network of /16 to /29) are required; the certificate needs a subject common name of 1 to 64 printable ASCII characters, without a space at either end, by which exported profiles pin the server; `tunnelNetwork6` is an optional IPv6 network of /64 to /112. Enabled servers' tunnel networks may not overlap each other or a segment's network. Two enabled servers may not share a port, nor may a server take a port the firewall's own services hold: DNS, DHCP and DHCPv6 (UDP 67, 68, 546 and 547, reserved whether or not a server or client runs), chrony (UDP 323) and the web interface always; SSH, WireGuard, IPsec, UPnP, NAT-PMP, metrics and the ACME HTTP-01 responder while enabled. `allowListenPort` (default `true`) opens the port on every uplink, or only on `allowListenSegments`. `pushRoutes`, `pushDns` and `redirectGateway` are pushed to clients. `clientOverrides` are `{ "commonName", "staticIp4", "remoteSubnets" }` by client certificate common name (letters, digits and `_ . @ -`, never `DEFAULT`, the file OpenVPN reads for clients without one): `staticIp4` is a fixed address in `tunnelNetwork4`, and `remoteSubnets` are the networks behind that client, routed to it: one client per network, never overlapping a segment's network or an enabled server's tunnel network. Clients without a fixed address get one above the highest fixed address, which must leave at least two of them. With `tunnelNetwork6`, a client with a fixed address gets the IPv6 address that ends in the same 16 bits: `10.8.0.10` and `fd00:8::a`. IPv6 `pushRoutes` and `remoteSubnets` need `tunnelNetwork6`; default, loopback, link-local and multicast prefixes are refused.
- **Client:** `remoteHost` (an address or DNS name) and `serverName` (1 to 64 printable ASCII characters, without a space at either end) are required. `serverName` is the common name of the server's certificate, rendered as `verify-x509-name "<serverName>" name`: `remote-cert-tls server` alone would accept any server certificate the CA issued. It authenticates with `certId`, with `username` and `passwordRef` (an `openvpn` secret on one line; written as `{}` it keeps the stored one), or both. `pullRoutes` (default `false`) accepts the routes the server pushes. `uplinkNat` (default `false`) makes the interface an uplink, so traffic leaving through it is masqueraded and the listen ports of servers and WireGuard open on it. Server settings are refused on a client and client settings on a server.
- **References:** a zone, segment, CA, certificate or tls-crypt key an instance names, and an instance a route names, cannot be deleted, enabled or not. An apply is refused while an enabled instance's password, certificate private key or tls-crypt key is unresolved after a restore without secrets.
- **Rendering:** each enabled instance gets `/run/andaru-openvpn/<ifname>/openvpn.conf` with `ca.crt` (the CA; an intermediate with each CA above it up to the root, and `verify-hash` in `openvpn.conf` pinning peers to it, since the root alone would accept a certificate of any CA under it; a CA whose `parentCaId` links reach no root is refused on save; a server with an intermediate CA and no tls-crypt-v2 server key gets a `PROFILE_ISSUER_UNPINNED` warning, see the profile below), `cert.crt` (certificate and chain), `cert.key`, `tls-crypt.key` and `auth.txt` beside it (keys and password `0400`, redacted in the preview) and a `ccd/<common name>` file per client override; `/run/systemd/system/andaru-openvpn-<ifname>.service` runs `openvpn` on it; and `50-andaru-<ifname>.network` lets the interface forward, keeps the addresses and routes OpenVPN sets, and holds the static routes through a client. A server that does not start fails the apply; a client waiting for its server does not. The interface joins its zone's set in `table inet andaru`, so instances need a management segment (`MANAGEMENT_REQUIRED`). Renaming or describing an instance, or editing a disabled one, needs no apply.
- **Lifecycle:** an apply starts each instance's unit and restarts a running one only when its files changed, since a restart drops every client; a dropped instance is stopped and its directory removed. Verification does not wait for the interface: a client makes it only once connected. A renewed certificate is placed by cert-sync and the instance restarted; a new intermediate CA certificate reaches `ca.crt` only with an apply, which rewrites the `verify-hash` pin with it, while a renewed CA above the applied intermediate does not wait. Boot starts the instances; safe mode leaves them running.
- **Revocation:** `POST /api/v1/pki/certificates/{id}/revoke` (`certificates.manage`, no body, an optional `If-Match` with the certificate's ETag, audited as `certificate.revoked`) revokes a certificate a CA with its key issued: the CA issues its CRL again, the certificate's serial added, and answers with the CA, whose `crl` records the CRL's `pem`, `nextUpdate` and `revoked` serials. Revoking is final: a replace of the CA that leaves `crl` out keeps it (unless the new certificate has another key, which the CRL no longer verifies against), and one whose `crl` is older than the CA's current CRL (a lower CRL number) is refused, unless the new certificate has another key. A CA whose certificate lacks the `cRLSign` key usage or a subject key identifier gets no CRL and cannot revoke. Each CA with its key has a CRL, valid 180 days, which the engine issues when the CA has none and again 60 days before it lapses, checking at startup, after each save and daily (a standby takes it from the active node). An instance renders `crl-verify crl.pem`, the CRLs of its CA, the CAs above it and the CAs below it that have one (OpenVPN takes a missing one as no revocation, and reads the file again at each connection); cert-sync places a new CRL where the live generation already has `crl.pem`, also while a pinned intermediate replaced with the same key waits for an apply, and restarts the instance only when the CRL revokes another certificate, which ends that client's session. An instance without `crl.pem` checks CRLs from the next apply.
- **Runtime:** `GET /api/v1/status/vpn/openvpn` (`vpn.read`) answers `{ "items": [{ "id", "name", "role", "ifname", "applied", "activeState", "state", "localAddress", "remoteAddress", "dcoEnabled", "clients": [{ "cid", "commonName", "realAddress", "virtualAddress", "virtualAddress6", "bytesReceived", "bytesSent", "connectedSince", "cipher" }] }] }` from systemd and each instance's management socket, read by `andaru realize openvpn-status`. `POST /api/v1/vpn/openvpn/{id}/clients/{cid}/disconnect` (`vpn.control`) answers `{"ok":true}`, 404 for an unknown instance or a client not connected, and 409 for a client instance or one not running (`OPENVPN_NOT_SERVER`, `OPENVPN_NOT_RUNNING`); it sends `client-kill <cid> HALT`, so the client does not reconnect at once, and is audited as `vpn.openvpn.client_disconnected`. `POST /api/v1/vpn/openvpn/{id}/client-profile` (`vpn.control`, `{"remoteHost":"vpn.example.com","certId":"<client certificate id>","includePrivateKey":false}`) returns a server's `.ovpn` with its CA and tls-crypt key inline (for a tls-crypt-v2 server key, a client key generated for this profile alone, as `<tls-crypt-v2>`; for a static key, that key as `<tls-crypt>`; an intermediate CA with the CAs above it up to the root; unlike the instance, the profile does not pin the intermediate with `verify-hash`, which OpenVPN 3 clients refuse, nor with `peer-fingerprint`, which pins the server's own certificate and would break every profile at its renewal), `verify-x509-name` pinned to the server certificate's common name (validation requires one of printable ASCII; `409 SERVER_NAME_UNSUPPORTED` should a renewal leave it without), and `certId`'s certificate, which must come from the server's CA and allow client authentication; `includePrivateKey` (which also needs `certificates.manage`) adds its key, otherwise a `<key>` placeholder stands in. Each export is audited as `vpn.openvpn.profile_exported`. With an intermediate CA, a profile therefore trusts the root and the server's name: a certificate with the same common name from another CA under that root would satisfy it. A tls-crypt-v2 key closes that: each profile's client key is wrapped with the server key, which never leaves the server, so a server without it cannot read the key and cannot answer the client, even one who holds another profile (OpenVPN 2.5 and later, OpenVPN Connect 3.2 and later). A static key does not: every exported profile carries it, so a profile holder who also has such a certificate can pose as the server. A server with an intermediate CA and no tls-crypt-v2 server key is warned (`PROFILE_ISSUER_UNPINNED`).
- **Profile import:** `POST /api/v1/vpn/openvpn/import-profile` (`certificates.manage` and `configuration.write`, at most 1 MiB, `{"profile":"<.ovpn text>","preview":true}`) reads a client profile another server exported (pfSense, OPNsense, Access Server, another Andaru) and answers what it would create: `{ "remoteHost", "port", "protocol", "serverName", "cas": [{ "subject", "notAfter", "storedName" }], "certificate": { "subject", "notAfter", "keyAlgorithm" } | null, "tlsCryptKey", "credentials" }`. Without `preview`, with `name`, `zone`, `serverName` (required when the profile has no `verify-x509-name`; it overrides the profile's), and `username` and `password` (required when the profile has `auth-user-pass`), it saves in one change the CAs that verify the server, as trust anchors (a CA already held is used as it is, and an intermediate's parent is linked), the client's certificate and key, the tls-crypt key and a client instance on the first free `ovpnN`, and answers `201` with the instance; a refusal saves nothing. Each key stored is audited as `certificate.imported`. It reads only `client`, `tls-client`, `pull`, `dev tun`, `remote` (the first; a host, port and protocol), `port`, `proto`, `verify-x509-name <name> name`, `remote-cert-tls server`, `data-ciphers` (the ciphers an instance may name), `cipher` (ignored), `auth-user-pass` without a file, `nobind`, `persist-tun`, `persist-key`, `persist-local-ip`, `persist-remote-ip`, `resolv-retry`, `verb`, `tls-version-min` (`1.0`, `1.1` or `1.2`, optionally `or-highest`, accepted and ignored: an instance requires TLS 1.2 or later; `1.3` or higher is refused as `openvpn.import.trustUnsupported`, as the client would not enforce it), and the inline blocks `<ca>`, `<cert>`, `<key>`, `<tls-crypt>` and `<tls-crypt-v2>`; a `ca`, `cert`, `key`, `tls-crypt` or `tls-crypt-v2` directive must name no file or `[inline]`, and its block must be there (`openvpn.import.blockMissing`). These directives, which pfSense, OPNsense and Access Server write, are skipped whatever they say (`ovpnIgnored`): `auth`, `data-ciphers-fallback`, `ncp-ciphers`, `key-direction`, `allow-compression`, `explicit-exit-notify`, `float`, `lport`, `setenv`, `auth-nocache`, `remote-random`, `mute-replay-warnings`, `reneg-sec` and `ignore-unknown-option`. A client certificate whose extended key usage does not allow client authentication is refused (`openvpn.import.certificateNotClient`), as is a CA of the profile already stored under another parent than the profile's CA above it (`openvpn.import.caAmbiguous`). The save expects the saved version the stored CAs were read at, so a concurrent change to them fails it (`412`) rather than storing a CA twice. Any other directive (a script, a plugin, `tls-verify`), a file reference, `tls-auth`, a `verify-x509-name` other than by name, `remote-cert-tls` other than `server`, or a profile without a CA is refused (422 on `/profile`) by line, and by directive name only when the name is one Andaru knows (one it reads, skips or refuses on purpose); any other line is refused by its number alone (`openvpn.import.lineUnsupported`): the refusal never repeats the profile, whose keys the secret store has not learned to scrub.

### Inbound NAT

Port forwards and 1:1 NAT, with pfSense's semantics, IPv4 only; IPv6 port forwards to the firewall itself are in "Virtual addresses" above. Both need the packet filter, so a management segment. Design: [inbound NAT](../superpowers/specs/2026-11-12-inbound-nat-design.md).

```sh
# WAN port 8080 to the web server's port 80, from anywhere; its filter rule comes with it.
printf '%s\n' '{"name":"web","enabled":true,"ingressZones":["'"$WAN_ZONE"'"],"protocol":"tcp","from":[],"to":{"self":true},"ports":"8080","target":{"address":"192.168.40.10"},"targetPort":80}' \
  | sudo andaru ctl config create nat/port-forwards
# A public address on the WAN segment mapped both ways to an inside host.
printf '%s\n' '{"name":"server","enabled":true,"zone":"'"$WAN_ZONE"'","external":"203.0.113.20","internal":"192.168.40.30","destination":[]}' \
  | sudo andaru ctl config create nat/one-to-one
sudo andaru ctl config order nat/port-forwards --version "$V" "$ID2" "$ID1"
```

- **`self`** names the firewall on the interface the connection arrives on: as a forward's `to` it follows a DHCP or PPPoE address without a re-render; as its `target` it redirects to the firewall itself.
- **Port forwards** are evaluated in list order, first match. `ports` is one port or a `first-last` range; `targetPort` shifts a range by the same offset. `noRedirect` exempts matching connections from the forwards after it. `from` takes address objects, with `fromNegated` (at most 40; none left out means any source). `toNegated` turns `to` into its complement among unicast destinations: not the firewall's address on the arriving interface (in the LAN zone, the firewall's WAN address is not "this firewall"), or not in the address object. Broadcasts and multicasts never match. A forward with a negated destination has no reflection; when its target is an inside host, internal clients reach it through the hairpin masquerade. A negated address object also matches the firewall's own addresses. Its target's own traffic matches too, unless `from` leaves the target out. A `target` may be an inside host or one of the firewall's own addresses; `127.0.0.0/8` is refused (Linux drops such translations from other interfaces) — use a [virtual address](#virtual-addresses) instead ([#43](https://github.com/andaru-project/andaru/issues/43) tracks CARP).
- **Associated rule:** with `filterRule: auto` (the default) each forward gets a rule placed before the policy, in `forward`, or in `input` for the firewall itself. It admits only connections the forward translated, so the inside host is not reachable directly: the forward sets the low 16 bits of the connection mark to its position, and its rule matches that mark. The high 16 bits are left to other software. `none` leaves it to the policy.
- **1:1** maps an address or a prefix in both directions within one zone, optionally only for `destination` peers, or with `destinationNegated` for every peer but those (at most 40 aliases; a group counts as one). `noBinat` exempts hosts from the entries after it; they leave through the outbound masquerade. Write the policy rule that admits the traffic yourself, as in pfSense.
- **1:1 addresses** must already reach the firewall: an extra static address on the WAN segment (never its first, which a save refuses, nor the one that the outbound masquerade uses, which an apply refuses: see `ONE_TO_ONE_OWN_ADDRESS`) or a block the provider routes to it. `PROXY_ARP_REQUIRED` warns about an address on the WAN subnet the firewall does not hold, unless a [proxy ARP entry](#virtual-addresses) on that segment covers it.
- **1:1 and virtual addresses:** a range holding a virtual address, or an address of a held block, is refused, as `external` or as `internal`: the address belongs to a service on the firewall, and 1:1 NAT would take its traffic over.
- **Reflection** (`reflection: true`, Pure NAT) lets internal clients use the outside address; the server then sees the firewall as the client. Split DNS is the alternative that keeps the client's address.

### UPnP IGD and NAT-PMP/PCP

The `upnp` singleton (`/api/v1/config/upnp`, `If-Match: "upnp.<version>"`) lets clients on the listen segments open their own IPv4 port forwards on one uplink, through miniupnpd. Design: [UPnP IGD and NAT-PMP/PCP](../superpowers/specs/2026-11-28-upnp-natpmp-design.md).

```sh
printf '%s\n' '{"enabled":true,"externalSegment":"'"$WAN"'","listenSegments":["'"$LAN"'"],"upnp":true,"natpmp":true,"acl":[{"action":"allow","address":"192.168.40.0/24","ports":"1024-65535"}]}' \
  | sudo andaru ctl config replace --version 0 upnp
```

- **Segments:** `externalSegment` is an IPv4 uplink (a static gateway, DHCPv4 or PPPoE). Each of `listenSegments` (1 to 16 when enabled) is a segment with a static IPv4 address that is not an uplink of either family, whose addresses are in one network and none public: miniupnpd takes one address of the interface and serves its network only. An uplink with a static private address needs `externalAddress`, a public IPv4 address that no enabled 1:1 NAT entry on the uplink's zone maps, as does one whose every public address such an entry maps. Instead of `externalAddress`, `externalStun` (`true`) has miniupnpd ask `stun.nextcloud.com` for the public address, which also allows a static private uplink. miniupnpd does not start until the server answers, and once a later request fails, it maps nothing until it is restarted, as clearing the mappings does. Nor does it notice a new public address on the router in front.
- **Protocols and limits:** `upnp` (IGD, SOAP on TCP 2869 and SSDP on UDP 1900) and `natpmp` (NAT-PMP and PCP on UDP 5351); at least one when enabled. `secureMode` (default `true`) lets a client map only to its own address. `downloadKbps` and `uploadKbps` are the bitrates reported to clients.
- **ACL:** `acl` is ordered, first match: `{ "action": "allow"|"deny", "address": <IPv4 network>, "ports": "N" or "N-M", "description"? }` over internal addresses and ports, at most 64. An `allow` maps external ports 1024-65535 only. Anything unmatched is denied, so an enabled service needs an `allow` for a network on a listen segment.
- **Static forwards win:** Andaru's NAT chain runs before miniupnpd's, and the rendered ACL denies the external ports an enabled IPv4 port forward on the uplink's zone takes, those an accept rule from that zone or from any network opens on the firewall, the WireGuard listeners, enabled OpenVPN servers and IPsec NAT-T, so a client asking for one gets an error. Such a port is not a conflict.
- **Rendering:** `/run/andaru-upnp/miniupnpd.conf`, run by `andaru-upnp.service`; miniupnpd keeps its mappings in its own `table inet miniupnpd`, which Andaru's generations never touch. In `table inet andaru` the NAT chain ends by setting conntrack bit `0x08000000` on a new connection from the uplink to the firewall's own address that it did not translate, and the forward chain admits a translated connection with that bit to a listen interface. miniupnpd's DNAT rules match no source, so its table's own forward-hooked chain drops a new connection with the bit that none of miniupnpd's filter rules accepts: a mapping a client restricted to a remote host admits only that host. miniupnpd's prerouting jump skips decrypted policy-based IPsec traffic, which Andaru's NAT chain tags first: no mapping translates it. `miniupnpd.conf` names each listen interface's addresses, so a changed address restarts miniupnpd, which reads it only as it starts. A disabled service keeps only its references and syntax; an apply queues miniupnpd's start or restart rather than waiting for it. Needs a management segment (`MANAGEMENT_REQUIRED`). An apply that leaves `miniupnpd.conf` unchanged keeps miniupnpd and its mappings; a changed one restarts it, and clients map again.
- **Runtime:** `GET /api/v1/status/upnp` (`status.read`) answers `{ "serviceActive", "mappings": [{ "protocol", "externalPort", "internalAddress", "internalPort", "description", "packets", "bytes" }], "waiting" }` from `andaru realize upnp-status`. `waiting`, present only while miniupnpd is stopped, says which listen interface lacks the addresses its segment gives it, or that the uplink has no IPv4 address: the unit starts miniupnpd only once each listen interface has exactly those and the uplink has one (unless `ext_ip` names the address), and the engine raises the warning `upnp/listen` (source `engine`) when one has waited 30 seconds. `POST /api/v1/upnp/mappings/clear` (`configuration.apply`) restarts miniupnpd, dropping every mapping, audited as `upnp.mappings_cleared`; 409 `UPNP_NOT_RUNNING` when it is stopped. A clear whose restart the unit holds back for addresses still dropped the mappings, and succeeds. Both fail, rather than report miniupnpd stopped, when systemd does not answer. A single mapping cannot be deleted.

### Schedules and the time zone

`schedules` are named sets of weekly times (`/api/v1/config/schedules`, IDs `sch_`), and the `clock` singleton (`/api/v1/config/clock`, `If-Match: "clock.<version>"`) holds the time zone they follow ([#697](https://github.com/andaru-project/andaru/issues/697)):

```sh
printf '%s\n' '{"timeZone":"Europe/Amsterdam"}' | sudo andaru ctl config replace --version 0 clock
printf '%s\n' '{"name":"School nights","ranges":[{"weekdays":[1,2,3,4,7],"start":"21:00","end":"07:00"}]}' | sudo andaru ctl config create schedules
```

- **Fields:** `ranges` holds 1 to 64 ranges. Each has its `weekdays`, from 1 for Monday to 7 for Sunday, and the times `start` and `end`, both `HH:MM` from `00:00` to `23:59`. A range starts on each of its weekdays. An `end` that is not after `start` is on the next day, so a range from `00:00` to `00:00` is the whole day.
- **Time zone:** `timeZone` is `UTC` or an IANA name of the form Area/Location, such as `Europe/Amsterdam`; without the singleton it is UTC. The operating system and its logs always stay in UTC, and the web interface shows times in the zone each person chose.
- **On a rule:** `schedule` is the ID of a Schedule; the rule matches only while that Schedule is active, whatever its action. A Schedule that a rule names cannot be deleted. A change of a Schedule or of the time zone needs an apply once an enabled rule or policy uses it, and one of the time zone also while pfBlockerNG is on. A change of a name or a description never does.
- **In pfBlockerNG:** `schedule` on a DNS policy has the policy apply only while that Schedule is active; pfB-DNS switches it itself. The times of pfBlockerNG's own Updates (`updateAt`, and a feed's `update.at`) are in the same time zone, which therefore needs an apply while pfBlockerNG is on, too.
- **Open connections:** when a Schedule starts or ends, it also ends connections that are open, unless the rule has `"cutConnections": false`.
  - When the Schedule of an `accept` rule is over, the connections it accepted go through the lists and rules again, as new ones do. What another rule or a pfBlockerNG list accepts goes on.
  - While the Schedule of a `drop` or `reject` rule is active, the connections that the rules accepted, also rules that are off or deleted by now, are held against the `accept` rules and against the `drop` and `reject` rules whose Schedules end connections, in order, as the rules are now. An `accept` rule above it that matches them still comes first, and one with a Schedule and `"cutConnections": false` keeps the connections it accepted even when it does not match them now. Other `drop` and `reject` rules, and pfBlockerNG's lists, are not asked again.
  - Only packets of the side that opened a connection can be held against the rules. After the end of an `accept` rule, the other side's packets are dropped until one of those is let through, so a connection on which only the other side sends may pause. A `drop` or `reject` rule works the same way: the other side's packets pass until the side that opened the connection sends one that the rule refuses, and are dropped from then on. A packet refused before the other side ever answered does not count: the answers still pass.
  - A connection that is refused is not forgotten: it goes on if the rules accept it later, and both sides still have it open. It also goes on after an apply that leaves no rule whose Schedule ends such connections (those to the firewall and those through it are apart), as the connections of any deleted rule do.
  - A connection is told by a number that stands for its rule. After a rule is deleted, another may get its number, and then counts as the one that accepted the connection.
  - Connections that no rule accepted are not ended: those of a port forward's own rule, UPnP, management access and a permit list. One that a rule accepted is judged by the rules alone, so it can end even where management access would take it now: connecting again works. With more than 2,045 rules, those past that number in the order of their IDs have no traffic counters, and the connections they accept are not ended.
  - The firewall's own answers are not filtered, so a connection to the firewall itself ends by the other side's packets being dropped.
- **How it is switched:** the filter holds one nftables set for each Schedule in use, `sch_<id>` of type `nf_proto`, which has `ipv4` and `ipv6` in it while the Schedule is active and is empty otherwise, and a `# schedule` line with its time zone and ranges. The engine looks at each full minute, and when a Schedule of the live filter started or ended it runs `andaru realize schedules`, which sets every set in one transaction. Each load of the filter, at boot too, sets them in the same transaction. While the engine does not run, a Schedule stays as it is. Schedules follow the firewall's clock, also at boot before the network gives the time.

### Saved version history

The `system` singleton (`/api/v1/config/system`, `If-Match: "system.<version>"`) holds `{"history": {"keepSavedVersions": N}}`, from 10 to 100000; while unset the history keeps 100 ([#402](https://github.com/andaru-project/andaru/issues/402)). After each save the engine removes the saved versions older than the newest N, and the generations applied from them, except the versions of the confirmed, last-known-good, pending and live generations, every version saved after the live one, which the review of the next apply reads, and the newest version of each schema, which an older Andaru falls back to. It removes nothing before the first apply nor while an apply is pending, and it keeps the newest generation. An object's version may name a removed saved version: it is the version the object last changed in. The secrets documents only removed versions named are deleted with SQLite's `secure_delete`, and the secrets WAL is checkpointed and truncated.

### Metrics export

The `metrics` singleton (`/api/v1/config/metrics`, `If-Match: "metrics.<version>"`) runs one listener that Prometheus-style scrapers reach the metrics of node_exporter, pfBlockerNG and the add-ons through. Design: [Metrics export](../superpowers/specs/2026-12-02-metrics-export-design.md).

```sh
printf '%s\n' '{"enabled":true,"nodeExporter":true,"segments":["'"$LAN"'"],"port":9100,"auth":{"method":"basic","username":"prometheus","password":{"secret":"metrics_password","set":"'"$PASSWORD"'","expectedVersion":"0"}}}' \
  | sudo andaru ctl config replace --version 0 metrics
```

- **Listening:** on the `segments` and the held single-address `virtualAddresses` named (not a block), on `port` (TCP). The listener binds those segments' addresses, followed as they change, and those virtual addresses while the box holds them, nothing else; the firewall opens the port only on those segments' interfaces and to those addresses. The port may not be 9199 (node_exporter's, on loopback) nor one the box's own services take, and an enabled add-on may not take it. Needs a management segment (`MANAGEMENT_REQUIRED`).
- **Transport:** plain HTTP, or HTTPS with `certificate`, a PKI or ACME certificate; a renewal rewrites it and restarts the listener. A request ends after about a minute, its answer included, and each address serves 128 connections at once; the next ones wait.
- **Authentication:** `auth.method` is `basic` (`username`, `password`), `bearer` (`token`) or `none`. The secrets are of kind `metrics`; `{}` keeps a stored one, and one left out goes with the method that held it. The listener holds only their SHA-256. It logs a wrong credential with the client's address, at most once a minute, and with it how many it has not logged since the line before; a request without a credential is not logged.
- **Paths:** `/` lists the paths that answer; `/metrics` is node_exporter's metrics while `nodeExporter` is on (`502` when it does not answer), and after them pfBlockerNG's, which the engine asks its Core for on each request (`GetMetrics`). When Core has not answered 8 s after the request came, node_exporter's are served alone, whose `node_systemd_unit_state` has pfBlockerNG's services, and without `nodeExporter` the answer is `502`. So a scraper's own timeout has to be over 8 s, as Prometheus's default of 10 s is. A source that Core cannot read has `pfblockerng_metrics_source_up` 0. `/addons/<slug>/metrics/<name>` is a running add-on's declared metric `<name>`, and `/addons/<slug>/metrics` its default one (named `/` in the manifest), proxied to the metric's loopback endpoint: `404` for an add-on that does not run or a metric it does not declare, `502` when it does not answer. Every declared metric is served; the manifest's `permission` applies inside Andaru only. `/addons/metrics` is the resources of every add-on the live generation runs, which the engine reads on each request from its unit's cgroup v2 files and from systemd's IP accounting (`IPAccounting=yes` on its service and the socket units that open its ports, one series per unit labelled `unit`; one `systemctl show` for all of them): `andaru_addon_up` for each, and for a running one the series of the design's "Add-on resource metrics" labelled `addon="<slug>"`; a source that cannot be read omits its series only, and the answer is `502` when the engine does not answer.
- **Lookups:** the listener asks the engine, on each request, where an add-on's metric answers, and for the add-ons' resources and pfBlockerNG's metrics, over `/run/andaru-metrics/engine.sock`, which only the user `andaru-metrics` may use. The engine reads the live generation's add-ons, their manifests and settings as it pinned them.
- **Rendering:** `/run/andaru-metrics/listener/metrics.json` (and `metrics.crt`, `metrics.key` with HTTPS), run by `andaru-metrics.service` as the user `andaru-metrics`, which loads that directory as its credentials; `/run/andaru-metrics/node-exporter.env`, node_exporter's arguments, run by `prometheus-node-exporter.service` through Andaru's drop-in. node_exporter listens on `127.0.0.1:9199`, with the systemd collector for Andaru's units and the textfile directory `/run/andaru-textfile`. An apply that leaves a unit's files unchanged leaves it running.

### OpenID Connect provider

The `oidc` singleton (`/api/v1/config/oidc`, `If-Match: "oidc.<version>"`) names the provider people sign in through and the roles its groups give. The web interface has it under System > Users, on the SSO tab. Design: [Sign-in through an OpenID Connect provider](../superpowers/specs/2026-12-15-oidc-sign-in-design.md).

```sh
printf '%s\n' '{"issuer":"https://auth.example.net/application/o/andaru/","clientId":"andaru","clientSecret":{"secret":"oidc_client","set":"'"$SECRET"'","expectedVersion":"0"},"roles":[{"group":"network-admins","role":"administrator"}]}' \
  | sudo andaru ctl config replace --version 0 oidc
```

`$SECRET` goes into the JSON as it is: escape a `"` or `\` in it with a `\` first.

- **Fields:** `issuer` (an `https` URL, kept exactly as written), `clientId`, `clientSecret` (a secret of kind `oidc`; `{}` keeps the stored one), `scopes` (default `openid`, `profile`, `groups`; `offline_access` is refused), `groupsClaim` (one top-level claim, default `groups`), `roles` (pairs of a group, compared exactly, and a role's ID; a role named here cannot be deleted) and `caCertificate` (one to ten PEM certificates, each a certificate authority's or the server's own self-signed one, trusted for the provider instead of the system's). A save never contacts the provider.
- **In effect when saved:** it never asks for an apply. Removing the section turns the feature off. Settings sync shares it between the nodes.
- **Who may change it:** root, or a signed-in session with `configuration.write` and `users.manage`, on every route; never an API token. A restore or an accepted import brings it under its own rules.
- **Reconciliation:** an account of the provider loses each role the mapping does not name, and one of another issuer, or any when the section is gone, loses all of them, which ends its sessions. It runs after each save of the section, each restore and accepted import, when a node becomes active and at the engine's start, never on a standby, and never adds a role. Each account it changes is audited as `account.updated` by the actor `system`. A save that could not finish it answers `503` with the settings saved: save the section again, or restart the engine when it was removed.
- **Back-channel logout:** `POST /api/v1/session/oidc/logout`, a form of at most 16 KiB with one `logout_token`, takes no cookie or CSRF token: the token's signature is the authentication. A request with an `Origin` header, whatever its value, comes from a browser and is refused, uncounted. It ends the sessions the token names, those with its `sid`, or with only a `sub` all of that account's, each as a revocation does and audited as `session.revoked` by the actor `system` with the reason `provider_logout`. It answers `200` when the token is valid, also when nothing matched, and `400` otherwise, both with `Cache-Control: no-store` and no body; the reason of a refusal is in the engine's log only. A refused token counts against its source in the single sign-on limits, never in the password ones. A standby ends its own sessions and writes no account.

User guide: [Single sign-on](../single-sign-on.md).

### Logs

`GET /api/v1/logs` (`logs.read`) reads the journal of one `source`, newest first: `firewall` (packets matched by rules with `log` on, and what the default policy drops if that is logged, from the journal namespace `firewall`: `andaru <action> <rule id>` and the packet; and packets matched by pfBlockerNG's lists that log, in Core's words), `dhcp` (Kea), `dns` (Unbound, and what pfB-DNS answers and blocks, from the journal namespace `dns`) or `andaru` (Andaru's own programs: its services, applies, rollbacks and upgrades, by their syslog identifiers from a writer journald names: root for those that run as root, and for a service that runs as a user of its own, that service's unit, so an unprivileged program cannot pass as one; and what systemd says about the engine and those services, such as that one failed, with the identifier `systemd`; not the add-ons' scripts, whose logs `addons.read` guards). `since` and `until` (RFC 3339) bound the time, `limit` (1 to 500, default 100) the page, and a full page's `nextCursor`, passed as `cursor`, reads the next older one. For `firewall` only, `action` (`accept`, `drop`, `reject`, `translate` or `match`), `address` (one IP address, as source or destination), `port` (the destination port) and `rule` (an ID as in an entry) filter the whole period; all that are given must match. The journal has an index of these fields: on a journal of 1 GiB, a search without a match took about a second at most. Each entry is `{ "time", "priority", "identifier", "message" }`, and one of the firewall log has its fields in `firewall` too, as far as the packet could be read: `action`, `rule` (the ID of a rule, a port forward or a pfBlockerNG list, or `policy:input` or `policy:forward`), `direction`, `interfaceIn`, `interfaceOut`, `source`, `destination`, `protocol`, `sourcePort` and `destinationPort`, or `lost`, how many packets are missing there. An entry of a list has `interface` for the one known interface and also gives it as `interfaceIn` for inbound traffic. It has `list` (the name of its set), `feed` and `entry` (the feed, and its address or network, that held the address then) and `client` (the name of the other address, if it has a static or DHCP lease that the DNS service registers), as far as they are known; these names need no `configuration.read`. Its time is that at which Core wrote it: a second or two after the packet, and later if Core was down or slow. `lost` does not count lists' packets: what was lost in a flood is in Core's own messages, in the source `andaru`, but packets that came while the Outpost did not run are counted nowhere. `ruleName` is the name the rule, port forward or list has now, only with `configuration.read` and while it exists. An entry of pfB-DNS in the source `dns` has `dns`, as far as it is known: `action` (`answer`, `fail` when no server gave an answer, `block`, `alert` for a lookalike name that is only reported, or `allow` for an answer to a name that a group would block), `name`, `type` and `client` of the query, `answer`, and what blocks the name: `group` (the name it had then, or Core's word for a setting, such as `TLD_Allow`), `feed` and `entry`. A regular expression is named in `feed` as the feed, `#` and its name, or its number in a downloaded feed, whose group is then `Regex`. `allowedBy` is the rule that allowed it, and `policy` the ID of the policy that decided, with its name now in `policyName` under the same conditions as `ruleName`. A message is scrubbed of the secret store's values and is empty when journald holds it as larger than 4 KiB. The engine runs `journalctl`; 503 `LOGS_UNAVAILABLE` when it fails, and 503 `LOGS_TOO_SLOW` when it has not looked at the whole period, or found a full page, within 10 seconds.

The `logs` singleton (`/api/v1/config/logs`, `If-Match: "logs.<version>"`) holds the log retention, the firewall log's settings, whether there is a DNS log, and the forwarding to a syslog server; the Logs screen saves each from its own panel. All are optional.

- **Retention:** `retentionDays`, 1 to 90: `/run/systemd/journald.conf.d/50-andaru.conf` with `MaxRetentionSec=<days>day`, which overrides the image's file of the same name in `/usr/lib/systemd/journald.conf.d`, 30 days. An apply that adds, changes or drops it reloads journald. It holds for the DNS log too, a journal of its own (the namespace `dns`, which keeps about 1024 MB), in `/run/systemd/journald@dns.conf.d/50-andaru.conf`; `systemd-journald@dns.service` is then restarted if it runs. To keep logs longer, forward them.
- **The firewall log's own journal:** `andaru-firewall-log.service` (`andaru firewall-log`) reads netlink group 1 and writes each packet to the journal namespace `firewall`, with fields such as `ANDARU_RULE` and `ANDARU_SOURCE`; packets that came too fast are counted there in an entry with `ANDARU_LOST`. Rules log with the action `accept`, `drop` or `reject`, and port forwards with `translate` and their own ID; the kernel log holds none of these packets ([#674](https://github.com/andaru-project/andaru/issues/674)). The rules of pfBlockerNG's lists log to group 2: its Outpost reads it, and its Core writes each packet to the same journal namespace, with the feed that has the address and fields such as `PFB_RULE` and `PFB_FEED` ([#1093](https://github.com/andaru-project/andaru/issues/1093)). So the limits and the forwarding of the firewall log hold for them too.
- **The firewall log's settings:** `firewall` holds `retentionDays`, 1 to 90 (default 30), `maxSizeMB`, 100 to 10240 (default 1024), and `defaultPolicy` (default `false`). The first two are `MaxRetentionSec=` and `SystemMaxUse=` in `/run/systemd/journald@firewall.conf.d/50-andaru.conf`, which overrides the image's file of the same name; an apply that adds, changes or drops it restarts `systemd-journald@firewall.service` if it runs, as a namespace's journald has no reload. Packets wait in its socket meanwhile. Like every journal, it also deletes its oldest files when the disk runs short.
- **The default policy's log:** with `defaultPolicy`, the last packets of the `input` and `forward` chains, those that no rule, port forward or service of the box decided on, are logged as `andaru drop policy:input` and `andaru drop policy:forward`, in both families, at most 100 a second for each chain after a burst of 500. The policy's counters count every packet, logged or not. Invalid packets and what the management access refuses are dropped before and never logged. Safe mode changes nothing here, as it keeps only the add-ons off; the filter of a box on which no generation runs logs nothing.
- **The DNS log:** pfB-DNS logs each query it answers, with the client and the answer, and each one that it blocks, with the group and the feed, unless `dns` is `{ "enabled": false }`. Both go to the journal namespace `dns`, in files of 8 MB, as small files have journald write less to the disk ([#841](https://github.com/andaru-project/andaru/issues/841)). With DNS lists on, or a DNS setting that blocks names, an Update follows an apply that turns the log on or off, as the lists that it makes say whether their blocks are logged; until one succeeds, blocks are logged as before. With the log off, pfB-DNS still logs a name that the IDN setting for confusable names reports.
- **Forwarding:** `forwarding` sends the journal's entries of some sources to one syslog server, in the RFC 5424 format: `enabled`; `host`, a host name or a unicast IP address that is not link-local (over TLS, a host name: rsyslog checks a certificate's DNS names, never its IP addresses, and with `streamDriver.PrioritizeSAN` only its subject alternative names: rsyslog 8.2604, which Fedora ships, accepts no certificate that names the host in its common name alone, as RFC 9525 asks); `transport`, `udp`, `tcp` or `tls`; `port`, by default 514 for UDP and TCP and 6514 for TLS; `sources`, at least one of the Logs screen's sources (`firewall`, `dhcp`, `dns`, `andaru`, selected as `GET /api/v1/logs` selects them); and, for TLS only, `caId`, an entry of `pki.cas` that is its own root: a root CA that signed the server's certificate, or the server's own self-signed certificate ([#490](https://github.com/andaru-project/andaru/issues/490)), without which the system trust store checks it. TLS always checks the server's certificate and that it names `host`; there is no client certificate. A renewed CA reaches rsyslog without an apply (cert-sync, which restarts it). Forwarded entries are the journal's as they are; each Andaru program scrubs its lines before they reach the journal, of the secret-store values it has learnt (the engine all of them, andaru-outbound those of its secrets file, the realize helpers the add-ons' secrets; not the keys and passwords the helpers place) and of what a log attribute's name says is one (Kea, Unbound, the kernel and the firewall log's reader hold none of the secret store's values). TCP and TLS frame messages by octet counting (RFC 6587, RFC 5425). A disabled forwarding is kept as it is and renders nothing.
- **Forwarding's rendering:** `/run/andaru-syslog/rsyslog.conf` (and `ca.crt` with a CA), which `rsyslog.service` runs on through Andaru's drop-in: `imjournal` reads the journal, without a rate limit, from where it stopped, and `omfwd` sends. rsyslog writes no local log and opens no listener; the image disables it and replaces its `/etc/rsyslog.conf` with one that loads nothing. Entries a server does not take wait in an in-memory queue that spills to `/var/lib/rsyslog` (256 MiB at most) and is kept over a restart, retried at growing intervals; over UDP a server that is down loses them, and over TCP and TLS one that goes away can lose the entry just written to its connection. Entries are sent one at a time (`queue.dequeueBatchSize`), as rsyslog loses those it is sending when it stops while the server is down. Each destination (transport, host, port) has its own queue, so an entry never goes to a server it was not queued for. An apply removes the queues of other destinations but keeps the one of the destination it replaces until it is confirmed, so a rollback finds that queue's entries; until then the two queues can hold 256 MiB each. Confirm removes the replaced queue, and a rollback or a reset keeps only the queue of the destination it runs. An apply starts rsyslog with forwarding, restarts it when its files changed or it is not running, and stops it when forwarding is disabled or removed; stopped, it forgets its journal position and queue, so forwarding enabled again starts at the journal's end.
- **The firewall log's and the DNS log's forwarding:** an rsyslog reads one journal, so `andaru-syslog@firewall.service` forwards the `firewall` source, on `/run/andaru-syslog/firewall.conf` and with its position and queue in `/var/lib/rsyslog/firewall`, and `andaru-syslog@dns.service` in the same way what pfB-DNS logs, of the `dns` source; `rsyslog.service` forwards Unbound's entries. Each of the three runs only while one of its sources is forwarded, and all of the above holds for each on its own: with a server down, the three queues together hold up to 768 MiB, and while a new destination awaits its confirmation each rsyslog keeps two queues, so up to 1.5 GiB in all.

```sh
printf '%s\n' '{"retentionDays":14}' | sudo andaru ctl config replace --version 0 logs
printf '%s\n' '{"retentionDays":14,"firewall":{"retentionDays":7,"maxSizeMB":2048,"defaultPolicy":true},"forwarding":{"enabled":true,"host":"logs.example.com","transport":"tls","sources":["firewall","andaru"]}}' |
  sudo andaru ctl config replace --version 1 logs
```

### Dynamic DNS

The collection `ddns` (`andaru ctl config … ddns`, `/api/v1/config/ddns`) keeps host names' A and AAAA records pointing at the box's addresses, or at a LAN host's, while the ISP changes them. Design: [Dynamic DNS](../superpowers/specs/2026-11-29-ddns-design.md). Entries take effect when saved, without an apply.

```sh
printf '%s\n' '{"name":"home","enabled":true,"provider":"cloudflare","hostname":"home.example.com","ipv4":{"publish":true,"source":"check","segment":"'"$WAN"'"},"ipv6":{"publish":true,"source":"host","segment":"'"$LAN"'","interfaceId":"::10"},"secrets":{"apiToken":{"secret":"DDNS_CF_TOKEN","set":"…","expectedVersion":"0"}}}' \
  | sudo andaru ctl config create ddns
```

- **Entry:** `provider` is `custom`, `rfc2136`, `duckdns`, `cloudflare`, `hetzner`, `digitalocean` or `porkbun`; `hostname` is one lowercase fully qualified name (`<name>.duckdns.org` for DuckDNS, a name in `zone` for RFC 2136); `ipv4` and `ipv6` say whether each family is published, at least one; `forceAfter`, 1 to 90 days, sends an unchanged address again after that long (none by default: no provider of this slice expires an idle name).
- **Sources:** IPv4 `interface` (the uplink's own global address) or `check` (the public address a check service sees over the uplink, below). IPv6 `interface` (the uplink's stable address: not temporary, deprecated, tentative or DAD-failed; a global address before a unique local one in `fd00::/8`, which only an RFC 2136 entry or a Custom one with `allowPrivateAddress` falls back to, and never one in `fc00::/8`; a DHCPv6 address, a /128 without `mngtmpaddr`, before a SLAAC one; the published address stays while it is still stable and no DHCPv6 address outranks it, else the oldest of the best kind), `check` (as IPv4's, over IPv6; the answer must be one global unicast IPv6 address: not link-local, unique local, IPv4-mapped or zoned) or `host` (the LAN `segment`'s /64, static or delegated, with `interfaceId`, such as `::10`, ORed in: a global /64 first, and a unique local one only where `interface` would fall back to one; `ula: true` publishes the segment's static unique local /64 instead, for a zone only the site sees). `interface` and `check` need an uplink of the family (IPv4: a gateway, DHCPv4 or PPPoE; IPv6: a gateway, DHCPv6 or SLAAC); `host` a segment that is no uplink and has a delegated prefix or a static IPv6 /64, and with `ula` a static /64 in `fd00::/8`. A family with no address yet publishes nothing and keeps its record; its status says why.
- **Check services:** each family's `check` has its own `service`, asked every 5 minutes and whenever the uplink's address changes, over that family from the uplink's address (so a dual-stack URL such as `https://api64.ipify.org` works in either). A preset over https: `ipify` (the default when `service` is left out: `https://api.ipify.org`, `https://api6.ipify.org`) or `icanhazip` (`https://ipv4.icanhazip.com`, `https://ipv6.icanhazip.com`). A preset over plain http only, so an on-path attacker can answer with another address: `dyndns` (`http://checkip.dyndns.org`, `http://checkipv6.dyndns.org`; HTML with `Current IP Address: <address>`) or `noip` (`http://ip1.dynupdate.no-ip.com`, `http://ip1.dynupdate6.no-ip.com`). Otherwise an `https` URL answering with the address alone, JSON `{"ip": …}` or dyndns's form. The answer must be one public unicast address of the family. The request leaves from the uplink's global address, never a unique local one.
- **Secrets:** `secrets` maps the provider's names to named secrets of the kind `ddns`, written as elsewhere: `apiToken` (Cloudflare, Hetzner, DigitalOcean), `apiKey` and `secretKey` (Porkbun), `token` (DuckDNS), `tsigKey` (RFC 2136, base64). Custom takes `password` with `auth: basic`, `token` with `auth: bearer`, and any other its templates name. A secret written as `{}` keeps the stored one; one left out of a replace is removed.
- **Cloudflare, Hetzner, DigitalOcean, Porkbun:** the zone is looked up from the host name, as ACME's DNS-01 does; the record of the family is updated in place, keeping its TTL, proxied flag and the rest, or created with `settings.ttl` (and Cloudflare's `settings.proxied`). A record already holding the address is left alone. 401 and 403, and a zone no account holds, are stop answers.
- **DuckDNS:** one call with `ip` and `ipv6`; an entry publishing IPv6 alone sends `ipv6` only, so DuckDNS does not set the A record from the request's source. `KO` is a stop answer.
- **RFC 2136:** `settings` `server`, `port` (53), `zone`, `keyName`, `algorithm` (`hmac-sha256` by default, or `hmac-sha512`, `hmac-sha384`, `hmac-sha224`, `hmac-sha1`), `ttl` (300). Each update, signed with TSIG, deletes the name's records of the family and adds the new one, over UDP and TCP when the answer is truncated. The server may be on a private address. NOTAUTH, REFUSED, NOTZONE and an answer that fails TSIG are stop answers; a signed NOTAUTH whose TSIG error is BADTIME is tried again, since the box's clock may be off, and one with no TSIG error is a server not authoritative for the zone.
- **Custom:** `settings` `method` (`GET` by default, `POST`, `PUT`, `PATCH`), `url` (`https`; `http` needs `allowInsecureHttp`), `headers`, `body` (not with `GET`), `auth` (`none`, `basic` with `username`, `bearer`), `requests` (`perFamily` by default: one request for each family to send, over that family and from the uplink's address; `combined`: one request carrying both, over either family), `success` (`contains` or `regex` on the trimmed body of a 2xx answer) and `allowPrivateAddress`. Placeholders `{ip}` (the request's family, `perFamily` only), `{ipv4}`, `{ipv6}` (published families only), `{hostname}` and `{secret.<name>}`; `%IP%` reads as `{ip}`. Each is path-escaped in the URL's path and query-escaped in its query, raw in a header (a line break fails the request), JSON-escaped in a body whose `Content-Type` is JSON, form-escaped in a form one, and regex-quoted in `success.regex`. Custom never stops on its own.
- **Updates:** the engine reads the links (`ip -j address`) and the prefixes every 60 seconds, after each save and apply. An entry is due when an address differs from the last one the provider accepted, its `forceAfter` passed, a failure's backoff ran out, or Update now asked. It publishes a job with the entry's settings on `ddns-update/<id>`, not durable, that names the entry's secrets and holds none of their values: `andaru-outbound` reads them from `/run/andaru-outbound/secrets.json`, as for notification channels, only while the job's provider, hostname, settings and secret names are those saved with them, and answers a failure otherwise; `andaru-outbound` runs it within 3 minutes and answers on `ddns-result/<id>`, not durable either, since a restarted engine rereads the links and its state and asks again; one unanswered within the 3 minutes, a result lost to a restart included, counts as a failure. Requests go through the public-only dial guard, except Custom with `allowPrivateAddress` and RFC 2136; TLS is always verified and no redirect is followed. A failure is tried again after 5 seconds, doubling to 5 minutes; a stop answer holds the entry until it changes or Update now asks. The engine keeps, in `/var/lib/andaru/engine/ddns-state.json`, the last accepted address and time per family, so a restart sends nothing already published. After 3 failures in a row, or a stop answer, it raises `notification/ddns` with the key `ddns/<id>`, linking to `/services/ddns` (`configuration.read`), once for each reason, and clears it at the next success, when the entry changes, or when Update now lifts a hold. Disabling or deleting an entry, or a family, leaves its records as they are.
- **Status:** `GET /api/v1/status/ddns` and `andaru ctl ddns` answer `{ "entries": [{ "id", "name", "hostname", "provider", "enabled", "updating", "held", "failures", "nextTry", "ipv4", "ipv6" }] }` (no `nextTry` while held), each published family `{ "source", "current", "waiting", "published", "publishedAt", "result", "error", "at" }` (null when not published). An error is the provider's answer, the entry's secrets redacted. `POST /api/v1/ddns/{id}/update` and `andaru ctl ddns update ID` send an entry now.

### IPv6 on the LAN

A LAN segment numbers itself from a prefix the WAN's DHCPv6 client receives, or from static addresses, and advertises itself as a router. Design: [IPv6 for the LAN](../superpowers/specs/2026-11-12-ipv6-lan-design.md).

```sh
# WAN: ask for a /56 and no address of its own.
... "ipv6":{"mode":"dhcp6","requestPrefixLength":56,"prefixOnly":true}
# LAN: subnet 0 of the delegated prefix, a stable unique local /64 for DNS, SLAAC for clients.
... "ipv6":{"mode":"delegated","from":"<wan segment>","subnetId":"0","addresses":["fd12:3456:789a:1::1/64"],"ra":{"mode":"unmanaged"}}
```

- **`ra`**: `mode` `disabled`, `router` (no prefix announced), `unmanaged` (SLAAC); `managed`, `assisted`, `stateless` send clients to the DHCPv6 server, so they are refused at apply without a `dhcp6` entry for the segment. Options: `priority` (`low`, `medium`, `high`), `routerLifetime` (0 or 4–9000 s, default 1800), `validLifetime`/`preferredLifetime` (static prefixes only, default 86400/14400; a delegated prefix keeps the lease's), `dns` (`servers`, `searchDomains`), `pref64`. Versions saved with the older `{enabled, managed, otherInfo}` still load; writing the segment stores the mode.
- **Several addresses:** a segment keeps its IPv4 and its IPv6 addresses in the order given, and the first of each family is the primary one: DHCP serves its network and hands it out, the DNS service answers on it, and 1:1 NAT may not take it over. The DNS service passes over link-local addresses, except a link-local IPv4 address that is the only one. DHCPv6 serves the first /64 that is not link-local.
- **Advertised DNS:** without `ra.dns`, a segment the DNS service serves advertises its first static IPv6 address and the local and search domains. Give a delegated segment a static unique local address (RFC 4193): the delegated prefix can change, the unique local address does not. Without one, `RA_DNS_UNAVAILABLE` warns.
- **WAN DHCPv6 client:** `requestPrefixLength`, `prefixOnly` (`UseAddress=no`), `withoutRA` (solicit without waiting for an advertisement), `sendRelease` (default false: a release makes many providers hand out a new prefix), `duid` (hex, types 1 to 4 with the length each needs; replaces the captured DHCPv6 identity). A `dhcp6` segment always solicits (`DHCPv6Client=always`), whatever flags the upstream advertisement carries.
- **DNS service:** listens on each served segment's stable IPv6 address. On a static segment it answers that subnet, as for IPv4; on a delegated one, whose prefix is unknown in advance, it answers whatever source reaches it there, and the filter (required for delegated segments) decides who may. A segment may be served by IPv6 alone.
- **Filter:** link-local multicast listener discovery is accepted on every interface. Neighbour discovery was already.
- **Prefix changes:** networkd advertises the new delegated prefix at once but does not deprecate the old one; Andaru does, for ten minutes, on each delegated segment that announces prefixes (see [DHCPv6 on delegated prefixes](#dhcpv6-on-delegated-prefixes)). The unique local address keeps DNS working throughout.
- **Not offered:** advertisement intervals (networkd has none), extra advertised subnets.

### Host DNS servers

One segment may say which DNS servers the firewall host itself asks. Design and limits: [static DNS servers for the host](../superpowers/specs/2026-11-11-static-host-dns-design.md).

```json
"addressing": {
  "ipv4": {"mode": "static", "addresses": ["192.0.2.10/24"], "gateway": "192.0.2.1"},
  "ipv6": {"mode": "none"},
  "dns": {"servers": ["192.0.2.53", "2001:db8::53"], "searchDomains": ["example.org"]}
}
```

- `servers` are tried in the order given; `searchDomains` is optional. **Only one segment may declare `dns`.**
- On that segment the declared servers replace any offered by DHCP or router advertisements. Without `dns`, the host uses the offered ones.
- An apply checks that systemd-resolved reports exactly these servers, in order, for the interface; otherwise it restores the previous files. It does not check that the servers answer, and it does not look at servers set globally in `resolved.conf` or on other interfaces, which resolved also asks.
- This is the host's own resolver only. It gives LAN clients nothing.
- It works where systemd-resolved manages `/etc/resolv.conf`. Elsewhere the preview warns with `DNS_NOT_APPLIED` and the host keeps using its `resolv.conf`.

### How it is built

The engine keeps its sandbox and writes only to `/var/lib/andaru/engine`, `/var/lib/andaru-kept`, `/var/lib/andaru-update`, the settings repository's `/var/lib/andaru/sync` and its runtime directories in `/run`. It stores each generation under `/var/lib/andaru/engine/generations/<n>/` and asks systemd to run `andaru realize activate|rollback|confirm N` in a transient unit; the timer runs `andaru realize rollback N deadline` the same way. `pointers.json` in that directory is the single commit point, and `realize` re-reads it under a lock before acting, so a timer that fires after a confirmation does nothing. Because the engine can ask systemd to run commands, it is root-equivalent; the sandbox is hardening, not a boundary.

## Supervision

The source unit is [`packaging/systemd/andaru-engine.service`](../../packaging/systemd/andaru-engine.service), shipped in the image with the binary at `/usr/bin/andaru` ([Installing](#installing)).

```sh
sudo systemctl start andaru-engine.service
sudo andaru ctl links
sudo systemctl restart andaru-engine.service
sudo journalctl -u andaru-engine.service
```

`Type=exec` is not API readiness: an automated caller should wait under one bounded overall deadline for a successful CLI read. The shipped unit runs as root with no effective/bounding/ambient capabilities, in the `andaru-web` supplementary group so it can hand its web socket to that group without `CAP_CHOWN` (with `/run/andaru-web` writable), `NoNewPrivileges`, strict filesystem/home protection, private temporary storage and kernel/control-group protections. It allows `AF_UNIX AF_NETLINK` so Debian's read-only `ip` operation can inspect the host namespace. It intentionally does not use `PrivateNetwork` or depend on `network-online.target`. It opens no TCP/UDP listener, and its stop action never flushes firewall rules.

SIGINT/SIGTERM cancels request contexts, gives HTTP shutdown up to 3 seconds, then closes held connections if necessary. systemd supplies a 5-second stop budget. This unit's current lack of network-administration capabilities is deliberate: a later realizer must request only the privileges its actual mutation path requires.

## Verification

GitHub Actions runs the native test job on `ubuntu-24.04` (amd64) for pull
requests to `main` and `release/**`, the merge queue and pushes to those branches. CI runs no arm64 job: arm64 is
built only by the release workflow.
The workflow fails when `gofmt -l` lists any tracked Go file.
The workflow verifies the native architecture, runs `go vet`, ordinary and race
suites without elevated privileges, then builds the CGO-disabled program and
executes all three integration binaries as root. The engine fault test receives
that built program through `ANDARU_TEST_BINARY`; no integration cases are skipped.
Race tests retain native CGO support. Privileged tests run only on disposable
GitHub-hosted VMs. ENOSPC phases use private mount namespaces; other cases use
disposable temporary directories.

The runner labels and passwordless `sudo` are documented in
[GitHub's hosted-runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

The ordinary suite runs without elevated privileges. Explicit kernel-credential/lifecycle tests use an integration build tag and require root; they fail clearly rather than silently skipping the proof. Build the test executable on the developer host and transfer it to the lab box, without installing a Go compiler there:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -tags=integration -o "$BUILD_DIR/config.test" ./internal/config
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -tags=integration -o "$BUILD_DIR/engine.test" ./internal/engine
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -tags=integration -o "$BUILD_DIR/ctl.test" ./cmd/andaru
```

Run that test executable as root in the lab. The UID/GID 65534 helper uses an owned traversable sandbox and deliberately relaxed **test-only** socket permissions after startup, proving `SO_PEERCRED` independently of filesystem access. Other cases cover existing files/symlinks/live/stale sockets, the web socket's lock and its replacement of a dead leftover, incorrect owners/ancestors, umask-independent modes, replacement preservation, cancellation, forced connection closure and clean restart. Production gets no permission-bypass or test-helper flag.
The store's non-root helper copies its executable into a root-owned traversable
sandbox and explicitly sets mode `0755`, so direct `go test` runs also work when
Go's build directory is private or the caller uses a restrictive umask.

The store and engine fault suites require root plus `unshare`/`mount` in the lab.
Mounts and ENOSPC are isolated in private test mount namespaces, never granted
to the production service. Set `ANDARU_TEST_BINARY` to the absolute tested
`andaru` executable when running `engine.test`: its fencing proof invokes the
actual program, reads `503`, requires exit `1`, then verifies complete reopen.
No product test-helper flag or fault-injection callback is installed.

The Debian lab qualifications below are records of what was proven on Debian. Andaru no longer runs on Debian, and their takeover steps no longer exist.

### Walking the web UI in a browser

In CI, `npm run check:browser` opens some side panels of the build in Chrome, with one made-up answer in place of an
engine, and fails when something covers their buttons. No CI job walks the web UI against an engine. After a change to it, [`web/scripts/walk.mjs`](../../web/scripts/walk.mjs)
walks a build against a running engine: `ANDARU_URL=https://<box>:8443 ANDARU_PASSWORD_FILE=<file> node scripts/walk.mjs`
in `web/`, after `npm run build`, `npm install --no-save playwright-core@1.66.1` and
`npx playwright-core install chromium`. It signs in, opens pages from each menu,
goes back and forward, reloads, checks the rows of tabs at a phone's width, signs out, and fails on a console or page error or a refused or failed request. It
only reads: besides the sign-in, the sign-out and the requests the engine knows to change nothing it sends no request
that could change the box, and a step that makes one fails, unless `--allow-changes` is given; it sends none to
another address than the box's. With `ANDARU_FINGERPRINT`, the SHA-256 fingerprint of the box's certificate, it sends the
password only to the box that has that certificate. Without it the walk checks no certificate, so it is then for a box
whose password is for tests, reached over a trusted network or tunnel. The top of the file lists its settings, among them the one for a box
behind a tunnel. The box's address, the password's file and the screenshots stay outside the repository.

### Earlier read-only Debian lab qualification

On 2026-11-10 the amd64 binary and source unit were installed on retained Proxmox VM 114 `andaru-lab` (`proxmox-4`, Debian 13.7), after snapshot `pre-core-api-20261110-000136` completed and its entry was checked. This is the [persistent Proxmox lab](../research/podman-compose-spike.md#retained-test-environment), not the separate macOS serial-only QEMU lab.

Executed proof:

- All three Go unit packages passed; the actual compiled API/Unix integration suite passed as root in the VM. Both amd64 and arm64 executables were observed as statically linked ELF files; arm64 was not run.
- `ctl links` matched the VM's independently read `ip` link names, indexes, states, MTUs, current link addresses and IPv4/IPv6 host addresses/prefixes for `lo` and `eth0`. `ctl openapi` returned version 3.1.1 with exactly the two implemented paths.
- The supervised engine was UID 0 with `CapEff=0`, `NoNewPrivs=1`, a Unix-only listener, parent `0700` and socket `0600`. A normal non-root CLI call was denied; the tagged test also proved denial for real UID/GID 65534 after filesystem access was deliberately permitted in its fixture.
- Stopping the service removed its socket; the CLI then exited `1` with empty stdout. Restart became ready within the bounded check. Unsupported command exit was `2`; a non-root engine invocation was refused without creating its endpoint.
- The original stateless nft ruleset, both forwarding sysctls and management link/address state were unchanged. No link, bridge, VLAN, forwarding or filtering configuration was applied.

That earlier qualification left the lab engine active and not boot-enabled; it did not exercise saved writes. The subsequent saved-configuration qualification below is separate evidence. Neither qualification proves a reboot, snapshot restore, encrypted backup or complete [firewall MVP](https://github.com/andaru-project/andaru/issues/1).

### Saved-configuration Debian lab qualification

On 2026-11-10 the Go 1.27.3, CGO-disabled amd64 build of code commit
`3946ba35c207f0e9f97b4c6e2f05539cd1af4e45` was installed under systemd in
VM 114 after verified snapshot `pre-saved-config-20261110-074903`.
Binary SHA-256:
`a39578271b28c4ad8900df4f64237bf219353360a355ce5bdeb195180ede1ad0`.
The installed unit SHA-256 was
`5ef41ec9e7d533a4571e6ac2dca7423bb0361b8ecf6d1801402af75d55cde61e`.
Previous owned binary/unit copies remain with the task's staged lab artifacts.

Executed evidence:

- All ordinary and race-enabled Go suites passed. The final config, engine and
  CLI integration binaries all passed as root in Debian; engine fencing invoked
  the installed `/usr/bin/andaru`, not a simulated server.
- Native installed CLI commands created a VLAN/PPPoE/delegated-IPv6 declaration,
  changed a shared named password, versioned both referrers, retained disjoint
  edits, rejected stale/A→B→A edits and an atomic stale batch, and retained saved
  state through service restart. Non-root access was denied.
- Deterministic test helpers covered six crash boundaries and ENOSPC at both
  publication stages. A separate actual-engine test read `503`, observed drain
  and exit `1`, then reopened a valid pair after space was restored.
- Eight SIGKILL samples against the unmodified installed engine, after actual
  secret-bearing HTTP request transmission at 0/1/2/5/10/20/50/100 ms, produced
  five old-complete and three new-complete outcomes. Every restart passed engine
  document/hash/reference validation. Sampling is not arbitrary power-loss proof.
- Independent pre/post observations matched exactly for stateless nft rules,
  IPv4/IPv6 forwarding and management link/address state (`lo`, `eth0`).
  The unit retained zero effective capabilities, `NoNewPrivs=1`, a Unix-only
  listener and root-only runtime/state permissions. Boot enablement stayed disabled.

The final adversarial review added regression coverage for detached publication,
cancelled preparation, consistent collection snapshots, A→B→A concurrency, batch
error precedence, secret-schema redaction and isolated topology constraints.
Storage failures journal trusted stage labels and numeric SQLite/OS error codes,
never raw driver messages, input values or hashes. Duplicate `If-Match` field
lines are rejected. An interrupted first initialization with only an empty,
root-owned private marker can restart; unmarked data is still refused.

Review fixes were requalified on the same retained VM using code commit
`880fb575a20b696f4f6047cbddae8ce11ca9e9f4` (`vcs.modified=false`),
binary SHA-256
`e7d3a7d28f73232cdc9bf0157d56f28d8f643327faae9e109fddff248ed61c4c`.
All three root integration binaries passed again, including the installed engine's
ENOSPC fence/drain/reopen test. Eight fresh SIGKILL samples again yielded five
old-complete and three new-complete pairs. The saved snapshot stayed at version 7,
and the exact host-network baseline stayed unchanged. The installed CLI also
exited `1` on SIGINT while waiting for stdin without submitting a save.

The cleanup batch left **saved version 7 with an empty topology**; the fake
`WAN_PASSWORD` test secret remains unused under the stated retention policy.
The service is active. Linux arm64 was cross-built, not run. No real network
configuration, reboot or recovery restore was performed.

`govulncheck v1.9.0` reported zero symbol-level and imported-package findings.
Two advisories exist in unimported packages of transitive `x/text v0.14.0`:
[GO-2026-6629](https://pkg.go.dev/vuln/GO-2026-6629) and
[GO-2026-5970](https://pkg.go.dev/vuln/GO-2026-5970). Neither affected package
is imported by this build. Review by 2026-12-10 or before changing text/auth/i18n
dependencies; this is a reachability-based deferral, not a clean-module claim.

### Network-preview Debian lab qualification

On 2026-11-10 the CGO-disabled amd64 build of code commit `98d163088e90ad1d7f2bb35334f0d46bf781c0bd` (`vcs.modified=false`, SHA-256 `100144bd45741b98ffd03d673ee2e408f5624267f2860d4b4edfff5ff067f7bc`) replaced the previous lab binary (`e7d3a7d2…`, kept beside the staged artifacts) on VM 114. Snapshot `pre-ppp-20261110-185944` was taken first. Because Debian's cloud kernel has no PPP support, the VM now boots `linux-image-amd64` (6.12.116); `ppp` 2.5.2 is installed.

Executed as root on that VM:

- All four tagged suites passed: store, engine (against the installed-style binary), CLI and render.
- **pppd, no link:** in a private network namespace with a dummy parent interface, `pppd file <rendered> logfd 1 dryrun` accepted the rendered options for PPPoE over a VLAN and directly on a NIC named `enx-1.2`, and reported back the interface name, MTU/MRU and a user name containing quotes, a backslash, `#`, spaces and a newline. The password printed as `??????`. An appended unknown option made it exit 2.
- **systemd:** `systemd-analyze verify` accepted each rendered unit with no output, the `BindsTo=` device name equalled `systemd-escape --path`, and an unknown key produced a warning.
- **networkd:** a private `systemd-networkd` in its own network and mount namespaces logged `Successfully loaded.` for every rendered `.netdev` and `.network` of all seven fixtures with no parse complaint, and reported an injected unknown key. Host links were identical before and after.
- **Installed path:** a synthetic topology was saved through the CLI: the VM's real `eth0` MAC as a 1508-byte WAN NIC, VLAN 6, PPPoE at 1500 with `kpn@internet`, and a LAN NIC with an absent MAC. `andaru ctl preview network` resolved the WAN NIC to `eth0`; rendered its `.network`, the VLAN `.netdev`/`.network`, the pppd options (password shown as `<redacted>`), the service unit and the PPP `.network`; reported `FOREIGN_CONFIGURATION` for both netplan files, `HARDWARE_MISSING` for the LAN NIC and `DEPENDENCY_UNAVAILABLE` for what depends on it; and raised neither `TOOL_MISSING` nor `KERNEL_SUPPORT_MISSING`. A UID 65534 caller got exit 1 and no output.
- The stateless nft ruleset, both forwarding sysctls, interface addresses, `/run/systemd/network` and the absence of `/run/andaru-ppp` and of any Andaru unit were identical before and after. The synthetic objects were deleted, leaving saved version 9 with an empty topology; two unused test secrets remain under the retention policy.

After the adversarial review, code commit `1ec0a3aa91a29fe34cba5ee6569049544abb7acf` (`vcs.modified=false`, SHA-256 `909f9822d6e1b809f14d4f775c02ec517ca5211853647608d9df50312566daa2`) replaced that binary. The tagged engine and render suites passed again on the VM, including the private networkd load of the changed SLAAC output, and the installed CLI previewed the empty saved topology with only the two netplan findings. After the bot review, code commit `5ebcebbe9f828b23f384a357db9d8755f7e4a900` (SHA-256 `6791d4927bec7fcfe984edc0413b2cc522c9b702915cdef57deea033bfda1b24`) replaced it in turn; the tagged CLI and engine suites passed on the VM and `--saved-version ""` exited 2.

The three tool proofs run on this lab, **not in CI**: the hosted runners are Ubuntu 24.04, whose pppd and systemd are not the Debian 13 versions these files target. CI then ran the golden-file, findings, redaction, API and CLI tests on amd64 and arm64. Linux arm64 was cross-built, not run on Debian. No PPPoE discovery packet was sent and no session was established; a real line remains the owner's test. The engine is active and still not boot-enabled.

### Static host DNS Debian lab qualification

On 2026-11-11 the CGO-disabled amd64 build of code commit `40affb6` (SHA-256 `aaff74d3adcff79f81759501fa40ec72a3ae2686eb2f3decb9a94d4d918cb042`) was installed on VM 114. "Servers" below is the output of `resolvectl dns` for the interface; a 5-per-second ping ran during each takeover.

| Step | Result |
| --- | --- |
| DHCP uplink (snapshot `base-netplan-20261111`), `dns` declared as the two lab servers in the opposite order to the DHCP-offered one, takeover with a 30-second timeout | 0 of 100 pings lost. Servers were the declared ones in declared order; the search domain was set; a name resolved. After the timer rollback the servers were the DHCP-offered ones and the search domain was gone. |
| VM switched to a Proxmox cloud-init static address, gateway, two name servers and a search domain; snapshotted while stopped as `base-netplan-static-20261111` | netplan's generated file carries `Address=`, `DNS=`, `Domains=` and a default route. |
| Static address and gateway declared, no `dns`, `--takeover` | Refused: `TAKEOVER_UNSUPPORTED_BASELINE` on netplan's file, telling the operator to declare `dns` on the segment of `eth0`. |
| `dns` declared with the servers in the opposite order to netplan's, takeover with a 30-second timeout | 0 of 100 pings lost. Address and static default route kept; servers were the declared ones in declared order; a name resolved. After the timer rollback netplan's files and netplan's server order were back and a name resolved. |
| Same takeover confirmed from a new session, then rebooted | Same address on `ens18`, servers as declared, a name resolved, `/etc/netplan` empty, boot in 6.0 s. |

Not run on the lab: a host where systemd-resolved does not manage `/etc/resolv.conf` (unit-tested: the check is skipped and the preview warns). The VM was reset to `base-netplan-static-20261111` afterwards. On this ZFS-backed VM only the most recent snapshot can be rolled back to, so the older DHCP base `base-netplan-20261111` is now reachable only by cloning from it.

### Packet filter Debian lab qualification

On 2026-11-12, VM 114 (Debian 13, netplan static, `eth0` WAN at `10.0.1.19/16`) gained a LAN adapter `eth1` at `192.168.40.1/24` on an isolated VLAN, with a Debian client at `192.168.40.2` behind it, and ran this branch together with [#33](https://github.com/andaru-project/andaru/pull/33) (adapter names kept after a netplan takeover):

- **Takeover with starter rules:** `sudo andaru ctl takeover --accept-detected` over SSH (plain `sudo`, which drops `SSH_CONNECTION`) put management on `eth0`, loaded `inet andaru` with SSH, ping and DNS from the LAN, LAN to any and IPv4 masquerade, and set IPv6 forwarding; the WAN's SLAAC and DHCPv6 addresses stayed. The client reached `1.1.1.1` (ping and HTTP) through NAT, a WAN-side probe of port 8080 timed out, SSH stayed up and the confirm went through.
- **Rules from the CLI:** an address object, a `drop` rule for ping to it, `config order forward` to put it first, apply and confirm: the client's ping to `1.1.1.1` was dropped while HTTP still worked. Disabling the rule (replace with `enabled: false`), apply and confirm restored the ping.
- **Unconfirmed apply:** deleting the LAN rule and applying with a 30-second timer cut the client off; nobody confirmed, the timer rolled back, the previous table (same comment hash) was loaded again and the client was back.
- **Reboot:** the boot service ran once, after the root was writable; udev renamed `ens18`/`ens19` to `eth0`/`eth1` from Andaru's `.link` files before the filter loaded (`iifname "eth0"`), and networkd started after it. The client had internet, the WAN probe was dropped and SSH worked.
- **Foreign filter:** with `nftables.service` enabled, the preview reported `FOREIGN_FILTER nftables.service` and the apply was refused with `APPLY_REFUSED`.

The lab also found that the saved declaration did not carry the filter (fixed with a test), and that before #33 a confirmed takeover lost the adapter names at the next reboot.

### DHCP and DNS Debian lab qualification

On 2026-11-12, VM 114 (Debian 13, netplan static, `eth0` WAN at `10.0.1.19/16`, `eth1` LAN at `192.168.40.1/24` on an isolated VLAN, `kea-dhcp4-server` 2.6.3, `unbound` 1.26.2, the packaged files above) with a Debian client on the LAN:

- **Takeover:** the proposal carried the DNS service forwarding to the host's two declared servers and a DHCP offer of `192.168.40.128–192.168.40.254`; `--accept-detected` took over without DHCP, and the firewall then resolved through Unbound (`DNS Servers: 127.0.0.1 ::1`). The DHCP entry was added with `andaru ctl config create dhcp`, with a static lease, and applied.
- **Client:** it got `192.168.40.128` with the firewall as router and DNS server and `home.arpa` as domain, resolved Internet names through the firewall and fetched `http://deb.debian.org/`.
- **Lease names:** the client's hostname resolved forward and reverse as `<name>.home.arpa`, from the client and from the firewall, and the static lease's name `nas.home.arpa` too. Removing the lease in Kea removed the name at the next sync.
- **DNS over TLS:** forwarding to a `dot` upstream resolved; a wrong `tlsName` failed resolution (`SERVFAIL`) while the apply itself succeeded; the right name resolved again. The lab reaches port 853 only on its own resolver, which was used.
- **Unconfirmed apply:** deleting the DHCP entry stopped Kea; nobody confirmed, the timer rolled back, and Kea served again with its file and the filter's DHCP rule.
- **Reboot:** Kea and Unbound came back with the firewall resolving through Unbound, the client got its lease again, and its name was published.

The lab found and this branch fixes: the saved declaration dropped the new sections, a netplan host with DNS servers was refused although the service resolves for it, Unbound did not bind the LAN address after a reload, Debian's AppArmor profiles blocked both daemons from Andaru's files, and resolved started before the boot unit placed its drop-in. The assistant's DHCP question is covered by tests, not driven in the lab.

### IPv6 LAN Debian lab qualification

On 2026-11-12 the CGO-disabled amd64 build of code commit `3ad4ac3` (`vcs.modified=false`, SHA-256 `96dd007dc8e1f18f3652e5e160357608d9509374af544510e2ebee3987a846d4`) was installed on VM 114 at snapshot `base-netplan-static-20261111`, set up as in the DHCP and DNS qualification (`eth0` WAN at `10.0.1.19/16`, `eth1` LAN at `192.168.40.1/24` on VLAN 4093, systemd 257.13, `unbound` 1.26.2), with a third adapter, `ens20`, on VLAN 4092. There an LXC router stands in for the provider: Kea DHCPv6 2.6.3 delegates `/56`s from `fd00:a5d::/49` (renew 300 s, preferred 900 s, valid 1800 s) and routes each to the requesting router, and radvd advertises `fd00:a5d:ffff::/64` with the M and O flags; the router is `fd00:a5d:ffff::1`. There is no IPv6 internet. The LAN client, VM 117, ran systemd-networkd with `192.168.40.2/24`, `IPv6AcceptRA=yes` and `UseDNS=yes`. The prefix change was recorded earlier the same day on the build of `c3783db` (SHA-256 `ec3800cb…`), with the same setup; the guests were reset to their snapshots in between.

- **Takeover:** `--accept-detected` took over `eth0` and `eth1`, confirmed from a new SSH session. netplan did not configure `ens20`, so it was not proposed.
- **Configuration** with `andaru ctl config`: a link for `ens20`'s MAC (named `eth2`; the adapter kept its kernel name, `Name=ens20`) and a `wan` segment with IPv4 `none` and `{"mode":"dhcp6","requestPrefixLength":56,"prefixOnly":true}`; the LAN `{"mode":"delegated","from":"<ens20 segment>","subnetId":"0","addresses":["fd00:beef:1::1/64"],"ra":{"mode":"unmanaged"}}`. The takeover's `dns.segments` already held the LAN. The preview had no findings and rendered `UseAddress=no`, `SendRelease=no`, `PrefixDelegationHint=::/56`; `UplinkInterface=ens20`, `SubnetId=0x0`, `Announce=yes`; `EmitDNS=yes`, `DNS=fd00:beef:1::1`, `Domains=home.arpa lab.example`; `Prefix=fd00:beef:1::/64`; and Unbound's `interface: fd00:beef:1::1` with `interface-action: fd00:beef:1::1 allow`.
- **Apply:** verified on its own within 3 seconds and was confirmed from a new SSH session; `resolvectl dns` still listed no server for `eth1`. On `c3783db` the same apply had failed after 30 seconds with `not verified in time: eth1 resolves through [], not the declared [fd00:beef:1::1]`.
- **Delegation:** within 3 seconds of the apply, `ens20: DHCP: received delegated prefix fd00:a5d::/56` and `eth1: DHCP-PD address fd00:a5d::be24:11ff:fe71:745/64 (valid for 29min 59s, preferred for 14min 59s)`. On `c3783db` also `unreachable fd00:a5d::/56 dev lo proto dhcp` and, on the router, `fd00:a5d::/56 via fe80::be24:11ff:fe53:9dd5 dev eth1`.
- **Client:** `fd00:a5d::be24:11ff:fe38:7137/64` with the lease's lifetimes and `fd00:beef:1:0:be24:11ff:fe38:7137/64` with valid 3600 s and preferred 1800 s (networkd's defaults: a delegated segment's stable prefix takes no lifetimes); `DNS: fd00:beef:1::1`, search domains `home.arpa` and `lab.example`. `dig AAAA debian.org @fd00:beef:1::1` returned four records, also from the delegated source address; `ping -6 fd00:a5d:ffff::1` answered 3 of 3 (`ttl=63`) through the starter rule.
- **Prefix change** (on `c3783db`): the router's pool became `fd00:a5d:100::/56` and Kea restarted. `networkctl renew ens20` sent Kea nothing, twice; at the renew timer Kea logged `DHCP6_PD_LEASE_RENEW … fd00:a5d:100::/56` and zeroed the old lease. `eth1` swapped to `fd00:a5d:100:0:be24:11ff:fe17:6841/64` at once; the client gained `fd00:a5d:100:0:be24:11ff:fe38:7137/64`, chose it as source, and `dig` against the unique local address answered. **The old prefix was not deprecated:** the next advertisement, solicited and captured, carried only `fd00:a5d:100::/64` and `fd00:beef:1::/64`, with no zero-lifetime entry for `fd00:a5d::/64`. The client kept `fd00:a5d::be24:11ff:fe38:7137/64` preferred until the lease's preferred lifetime ran out, 10 minutes after the change (`deprecated … preferred_lft 0sec`, `valid_lft 883sec`). The stand-in router kept routing the old `/56`, as its hook saw no deleted lease.
- **Reboot:** the boot unit placed generation 2 (`confirmed` and `live` 2); 4 seconds after networkd started, `ens20: DHCP: received delegated prefix fd00:a5d::/56` and `eth1: DHCP-PD address fd00:a5d::be24:11ff:fe71:745/64`, beside `fd00:beef:1::1/64`, and Unbound listened on `[fd00:beef:1::1]:53`. The client's `dig` answered and its ping went through, as after the reboot on `c3783db`, which followed the prefix change.

The lab found and this branch fixes: the apply's check read every `DNS=` line of a `.network` file, so the `[IPv6SendRA]` section's advertised server counted as the host's own, and where systemd-resolved is the resolver every apply that advertised a DNS server failed.

The lab found, not yet fixed:

- networkd 257 does not deprecate a replaced delegated prefix, as the design expects it to: clients keep the old address preferred for the rest of the lease's preferred lifetime, hours at many providers, while the provider no longer routes it.
- `networkctl renew` sends no DHCPv6 message in systemd 257, so the prefix change waited for the renew timer.

Fixed since: after the failed apply's rollback on `c3783db`, `eth1`, IPv6 `none` in generation 1, still had `fd00:a5d::be24:11ff:fe17:6841/64` (1721 s valid) when the next apply began. networkd (257 and 259) keeps a delegated address and its prefix route through `networkctl reload` and `reconfigure` once the file that asked for it is replaced, while it does remove a dropped static address. After every reload, apply and rollback alike, Andaru now removes the dynamic global IPv6 addresses and their prefix routes on each link whose new file refuses router advertisements and takes no delegation or PPP (#45).

### Delegated DHCPv6 Debian lab qualification

On 2026-11-13 the CGO-disabled amd64 builds of `a8d9c7b` and, after the review and lab fixes, `41b53ca` (SHA-256 `5203eecae5ff62d0015dc0112c5ca9c07dbc0e25bf3edd1483fffa0134cb7cbc`) were installed on VM 114, set up as in the IPv6 LAN qualification: `ens20` on VLAN 4092 behind the LXC router that delegates `/56`s from `fd00:a5d::/49` (renew 300 s, valid 1800 s), and the LAN on VLAN 4093. The WAN segment requested a `/56`; the LAN was `delegated` at subnet `1` with `ra.mode` `managed`, and its `dhcp6` entry had the ranges `::1000`–`::1fff`, a static lease `::10` for VM 117, a static lease at `prefixId` `1` for a downstream router (an LXC running networkd as a prefix-delegation client), and the pool `{"subnetId":"8","length":60,"delegatedLength":64}`.

- **Apply:** `kea-dhcp6 -t` judged the template filled with `2001:db8:0:1::/64` and the pool `2001:db8:0:80::/60`; `andaru ctl prefixes` showed `fd00:a5d::/56`, subnet IDs `0`–`ff`, the LAN at `fd00:a5d:0:1::/64` and the pool at `fd00:a5d:0:80::/60`.
- **Clients:** VM 117 took `fd00:a5d:0:1::10`, and `client117.home.arpa` answered AAAA and PTR. The router got `fd00:a5d:0:81::/64`, its fixed position, routed `via fe80::… dev eth1 proto andaru` beside `unreachable fd00:a5d:0:80::/60 proto andaru`; pings from behind it crossed the firewall.
- **Prefix change:** with the router's pool moved to `fd00:a5d:100::/56`, at the WAN's renewal Kea took the new subnet by `config-set` (same process), Andaru advertised the old `/64` with preferred lifetime 0 eleven times over ten minutes (the first 108 ms after Kea took the new prefix), VM 117's old SLAAC address became `deprecated`, and its DHCPv6 address and both delegated prefixes moved at their renewals. The old pool's routes stayed until the old prefix's valid lifetime ended. The 108 ms is not the shipped behaviour: `41b53ca` read the clock separately when recording the change and when sending, so the 5-second wait (`DeprecateAfter`) for networkd's own advertisement never ran. The shipped code reads it once and waits.
- **Reboot** with the delegating router's Kea stopped: `andaru-prefixes.path` stayed active, Kea served `fd00:a5d:100:1::/64` from the saved prefix 0.1 s after it started, VM 117 got a lease before the WAN had a prefix, and the routes came back.

The lab found and this branch fixes: the old pool's routes went a second after the change, while Kea still held its leases, so the old prefixes followed the default route; and networkd's burst of link-file rewrites at boot hit the service's start limit, which stopped the path unit.

Not run on the lab: a prefix shorter than requested, graceful renumbering, the saved prefix expiring, and a `config-set` Kea refuses; unit tests cover them.

### Virtual addresses Debian lab qualification

On 2026-11-14 the CGO-disabled amd64 build of `a972464` (SHA-256 `afb98aeb2dfe7c3fc26d02c0f0aa16e1c7e2fd68fccc98da85f5091b92b05477`) was installed on VM 114, set up as in the DHCP and DNS and IPv6 LAN qualifications, with VM 117 on the LAN and a WAN client in a namespace on the lab network. The declaration had virtual addresses `172.16.53.53` and `fd00:53:53:53:53:53:53:53`, the DNS service listening on both and on the LAN, `dhcp` and `dhcp6` handing them out as DNS servers, and port forwards from the WAN zone sending port 53 of the firewall itself to them: IPv4 (UDP and TCP) to `172.16.53.53`, IPv6 (`family: ipv6`) to `fd00:53:53:53:53:53:53:53`.

- `andaru-vip` held both addresses, `routable (configured)`, and Unbound listened on both.
- VM 117 received `172.16.53.53` by DHCP and `fd00:53:53:53:53:53:53:53` by DHCPv6; its own lease name answered through both and through the firewall's LAN addresses.
- From the WAN, `dig @10.0.1.19` and `dig @fd00:feed::19` were answered over UDP and TCP through the forwards; queries sent to either virtual address directly were not.
- Deleting or re-addressing the IPv4 virtual address while the forward targeted it was refused; removing one virtual address took it off the device, and removing all deleted `andaru-vip`.
- After a reboot all of the above held again.

The lab found, fixed in this branch on `98771b1`: the refusal named the forward only after a DNS reference to the same address was gone, and for an IPv6 virtual address it gave a generic message.

Not run on the lab: public names (the lab's upstream refuses queries from VM 114), forwards from the LAN zone, and the refusals the unit tests cover.

### Inbound NAT Debian lab qualification

On 2026-11-12 the CGO-disabled amd64 build of code commit `6443d4e` (`vcs.modified=false`, SHA-256 `4cdc5f88a44c7bc95a566d6e40b24d9e61d010d006adb8a051d9f5a68514024d`) was installed on VM 114 at snapshot `base-netplan-static-20261111` (Debian 13, systemd 257.13, nftables 1.1.3), with `eth0` WAN at `10.0.1.19/16` and `eth1` LAN at `192.168.40.1/24` on VLAN 4093; DNS servers were removed from `eth1`'s netplan before the takeover. VM 117 (`base-ifupdown-static-20261112`) sat on the LAN at `192.168.40.2/24` via `192.168.40.1`, with `python3 -m http.server` on ports 80, 8000 and 8001. The WAN client was a host on the lab network, `10.0.0.30`, instead of the PD router, whose SSH key was not at hand. `10.0.1.29` was free: no answer to ping, the neighbour entry `INCOMPLETE` from the client and from VM 114, and no ARP entry or DHCP lease on the lab gateway.

- **Takeover:** `--accept-detected`, confirmed from a new SSH session; `confirmed` and `live` 1.
- **Forward:** `10.0.1.29/16` added to the WAN segment and a forward `web` (WAN, `to` `self`, tcp 8080 to `192.168.40.2:80`) created with `andaru ctl config`; the preview had no findings. Applied and confirmed: `prerouting` held `iifname @zon_… fib daddr . iif type local tcp dport 8080 dnat ip to 192.168.40.2:80` and `forward` `iifname @zon_… ct status dnat ct original proto-dst 8080 ip daddr 192.168.40.2 tcp dport 80 accept`. `curl http://10.0.1.19:8080/` returned VM 117's page, and its log showed the client, `10.0.0.30`.
- **Direct connection:** with a route to `192.168.40.0/24` via `10.0.1.19` on the client, `curl http://192.168.40.2/` timed out; `tcpdump` on VM 114 saw five SYNs arrive on `eth0` and none leave. The route was removed.
- **Shifted range:** WAN 9000–9001 to 8000: `dnat ip to tcp dport map { 9000 : 192.168.40.2 . 8000, 9001 : 192.168.40.2 . 8001 }`; port 9000 reached the 8000 listener and 9001 the 8001 one.
- **To the firewall:** WAN `self:2222` to `self` port 22 rendered `redirect to :22` and, in `input`, `ct status dnat ct original proto-dst 2222 tcp dport 22 accept`; `ssh -p 2222` reached VM 114's sshd (`SSH_CONNECTION=10.0.0.30 … 10.0.1.19 22`). The management SSH rule comes first and also accepts port 22 on `eth0`, so `management.allowedSources` was then set to another host: port 22 timed out while `ssh -p 2222` still connected and confirmed that apply. The associated rule alone admits the forward. `allowedSources` was removed again.
- **Reflection** on `web` added `iifname @internal fib daddr type local ip daddr != @internal_4 tcp dport 8080 dnat ip to 192.168.40.2:80` and `oifname "eth1" ct status dnat ip saddr 192.168.40.0/24 masquerade`. From VM 117, `curl http://10.0.1.19:8080/` returned its own page with `192.168.40.1` as the peer; `http://192.168.40.1:8080/` was not redirected (it timed out at the input policy).
- **1:1** from `10.0.1.29` to `192.168.40.2` and a forward rule accepting the WAN zone to an address object for VM 117: `dnat ip to ip daddr map { 10.0.1.29 : 192.168.40.2 }` and `snat ip to ip saddr map { 192.168.40.2 : 10.0.1.29 }`. `curl http://10.0.1.29/` reached VM 117 (peer `10.0.0.30`); VM 117's ping and TCP connection to the client arrived as `10.0.1.29 > 10.0.0.30: ICMP echo request` and `10.0.1.29.51822 > 10.0.0.30.2223: Flags [S]`. The firewall's own traffic still left from `10.0.1.19`.
- **Reboot:** the boot unit succeeded (`confirmed` and `live` 7, boot in 6.5 s); 8080, 9000, 9001, `ssh -p 2222`, reflection (peer `192.168.40.1`) and 1:1 in both directions worked again.
- **Sources:** `web` with `from` set to another host and `fromNegated` rendered `ip saddr != @adr_…_4` in its `prerouting` and `forward` lines, and the client still reached VM 117. With `fromNegated` off it rendered `ip saddr @adr_…_4`: the client's `curl` timed out, but VM 117's reflected `curl` still reached itself.

The lab found, and this branch fixes: **reflection ignored a forward's `from`**, so every internal client was reflected; the reflection line now carries the forward's source match, as pfSense's reflection `rdr` does (`from {$srcaddr}`, `filter.inc`). Review after the lab also fixed: deleting `nat.outbound` dropped the NAT lists, a `self` forward also matched IPv6, `GET /api/v1/config` broke the served schema once NAT lists existed, and a `self` target on an unshifted range sent every port to the first. The table rendered by the final build differs from the one above by `meta nfproto ipv4` in front of `fib daddr . iif type local`.

Not run on the lab: UDP (unit-tested), logging, exclusions, 1:1 prefixes with `destination` and `noBinat` (rendered-table goldens, loaded by `nft -c`), and `PROXY_ARP_REQUIRED` (unit-tested).

### DHCPv6 Debian lab qualification

On 2026-11-13 the CGO-disabled amd64 build of code commit `6254e98` (`vcs.modified=false`, SHA-256 `d3182fc4c08d417898bd067c009c4d7d6552c51f9b0d9f330ae0ca2f6a710e1b`) was installed on VM 114 at snapshot `base-netplan-static-20261111` (Debian 13, systemd 257.13, `kea-dhcp6-server` 2.6.3, `unbound` 1.26.2, nftables 1.1.3), with `eth0` WAN at `10.0.1.19/16` and `eth1` LAN at `192.168.40.1/24` on VLAN 4093, the packaged files of both sections above, and the AppArmor fix below applied by hand. DNS servers were removed from `eth1`'s netplan before the takeover. On the LAN: VM 117 (`base-ifupdown-static-20261112`, moved to systemd-networkd: `192.168.40.2/24`, `IPv6AcceptRA=yes`) and a throwaway Debian 13 LXC router running networkd with `DHCP=ipv6`, `[DHCPv6] PrefixDelegationHint=::/56` and `SendRelease=yes` on `eth0`, and a dummy `lan0` with `DHCPPrefixDelegation=yes`.

- **Takeover:** `--accept-detected`, confirmed from a new SSH session. Its DNS service already served the LAN; its starter input rule `lan to firewall: ping and DNS` was the only input rule.
- **Configuration** with `andaru ctl config`: the LAN's IPv6 `{"mode":"static","addresses":["fd00:beef:1::1/64"],"ra":{"mode":"managed"}}` and the `dhcp6` entry of the example above. The preview had no findings and rendered `Managed=yes`, `[Route] Destination=fd00:beef:100::/48` `Type=unreachable`; a Kea subnet on `eth1` with `pd-pools` `fd00:beef:100::/48` `delegated-len` 56, `preferred-lifetime` 4500, `dns-servers` `fd00:beef:1::1` and `domain-search` `home.arpa, lab.example`; and Unbound's `access-control: fd00:beef:100::/48 allow`. Applied and confirmed: `unreachable fd00:beef:100::/48 dev lo proto static`.
- **Client:** VM 117 first got `fd00:beef:1::1000/128` (valid 2 h, preferred 1 h 15 min) with `DHCPv6 Client DUID: DUID-EN/Vendor:0000ab11220eb653c48b0cf9`. networkd's client asks for a prefix by default, so it also got `fd00:beef:100::/56` and a route to it. A static lease for `00:02:00:00:ab:11:22:0e:b6:53:c4:8b:0c:f9` (`fd00:beef:1::10`, `client117`) was added and applied; after a networkd restart the client had `fd00:beef:1::10/128`. From the client, `dig AAAA client117.home.arpa @fd00:beef:1::1` answered `fd00:beef:1::10` and `dig -x` answered `client117.home.arpa.`; the router's name was published as `pd-client.home.arpa. 2400 IN AAAA fd00:beef:1::1000`.
- **Delegation:** 4 seconds after the router's networkd started, `eth0: DHCP: received delegated prefix fd00:beef:100:100::/56` and `lan0: DHCP-PD address fd00:beef:100:100:f0dc:72ff:fe8d:42fa/64`. On the firewall `ip -6 route show proto 188` listed `fd00:beef:100:100::/56 via fe80::be24:11ff:feaa:4f25 dev eth1` beside VM 117's `/56`, and `pd-next-hops.json` held both. `ping -6 -I` from the `lan0` address to `fd00:beef:1::1` answered 3 of 3 through the starter rule; no rule was added.
- **networkd restart:** both routes stayed and the ping went through.
- **Reboot:** the boot unit finished at 11:12:42.90, networkd started at 43.57, Kea at 43.70, and `andaru-leases.service` finished at 44.99 (`confirmed` and `live` 3). Both routes were back and the ping went through; the router's last DHCPv6 exchange was at 11:11:13, before the reboot, and Kea logged no lease after it.
- **Release:** stopping the router's networkd at 11:13:29.30 sent a release: `DHCP6_RELEASE_PD … prefix fd00:beef:100:100::/56 … was released properly` at 29.35. `andaru-leases.service` finished at 30.49, the route was gone and the table held only VM 117's prefix.
- **Protocol 77:** with code commit `82654e0` (SHA-256 `54a4f3754fc8d2162af707bd7df0a2a9d14bd457bcaf9218ce0df04825128513`) and `/etc/iproute2/rt_protos.d/andaru.conf` installed, the router's next delegation showed both routes as `via … proto andaru`, with no protocol 188 route left. The ping answered 2 of 2.

The lab found and this branch fixes:

- The AppArmor rule let Kea's hook append to `/run/kea/andaru-pd-events` but not create it (`apparmor="DENIED" operation="mknod" … name="/run/kea/andaru-pd-events"`), so no route was installed. It now grants `w`.
- Protocol 188 is `RTPROT_OSPF`, and `ip route` printed it as `proto ospf`. Removing every protocol 188 route nobody holds would have deleted a routing daemon's OSPF routes. The routes now use protocol 77, which no routing protocol is assigned, and it is named `andaru`.

The lab ran on 188; only the protocol 77 check above ran on `82654e0`. When Kea started on the apply, `eth1`'s link-local address was not yet usable (`Failed to bind socket … fe80::be24:11ff:fe71:745/port=547: Cannot assign requested address`); the socket retry bound it, and the client's lease came 3 seconds later.
