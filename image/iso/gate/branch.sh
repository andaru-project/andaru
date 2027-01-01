#!/bin/sh
# Runs the install gate (gate.sh) on this checkout: builds the image as CI does and the ISO from it, installs and uses
# the ISO in a VM, then deletes all of it, whether it passed or not. What stays is podman's build cache, which makes the
# next build faster, and the console log, whose path is printed.
#   branch.sh [--keep]   (as root; needs podman, skopeo, xorriso, socat, procps and what gate.sh needs)
# --keep leaves the VM running once the gate has passed, and prints how to reach it and its password. Ctrl-C ends it, as
# does powering the VM off. Run only a branch you trust: its scripts and its Containerfile run as root.
# GATE_FS=btrfs has the gate install on btrfs instead of XFS.
# With FCOS_BASE set, the image is built on that Fedora CoreOS image, not on the one that image/Containerfile names.
# It runs on andaru-box-1 (docs/superpowers/specs/2026-12-18-vm-gate-design.md), one run at a time. To run a commit there,
# with a terminal (-t), so that Ctrl-C and a lost connection end the run:
#   d=$(ssh root@andaru-box-1 mktemp -d /var/tmp/andaru-src.XXXXXX)
#   git archive HEAD | ssh root@andaru-box-1 "tar -xC $d"
#   ssh -t root@andaru-box-1 "trap : INT HUP; sh $d/image/iso/gate/branch.sh --keep; s=\$?; rm -rf $d; exit \$s"
set -eu

repo=ghcr.io/andaru-project/andaru # what the installed box tracks; only this run resolves it to the local registry
version=0.0.0-branch
registry=docker.io/library/registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
port=5000 # the registry's, on the loopback address

fail() {
	echo "branch.sh: $*" >&2
	exit 1
}
keep=''
case ${1:-} in
--keep) keep=1 ;;
'') ;;
*) fail "unknown argument $1" ;;
esac
[ "$(id -u)" -eq 0 ] || fail "must run as root"
cd "$(dirname "$0")/../../.."

exec 9>/run/lock/andaru-branch-gate
flock -n 9 || {
	echo "branch.sh: waiting for another run to end"
	flock 9
}

# Not in /tmp, which is memory on Debian 13: the ISO and the VM's disk, which gate.sh makes in TMPDIR, do not fit there.
dir=/var/tmp/andaru-branch
# leftovers: ends and removes what a run that was killed left behind. Only for the holder of the lock: whatever it finds
# is then no live run's.
leftovers() {
	# The gate and QEMU have the work directory in their arguments.
	pkill -KILL -f "$dir\." || :
	pkill -KILL -f "TCP-LISTEN:8443,bind=127.0.0.1" || :
	podman rm -f -v -t 0 andaru-branch-registry >/dev/null 2>&1 || :
	podman manifest rm andaru:branch-index >/dev/null 2>&1 || :
	rm -rf "$dir".*
}
leftovers
work=$(mktemp -d "$dir.XXXXXX")
export TMPDIR="$work"
console=$(mktemp /var/tmp/andaru-console.XXXXXX)
gate='' forward='' digest=''
cleanup() {
	trap '' INT TERM HUP # a second Ctrl-C must not leave half of it behind
	# The forward's open connections are children of its own.
	[ -z "$forward" ] || pkill -P "$forward" || :
	# shellcheck disable=SC2086 # process IDs
	kill $forward $gate 2>/dev/null || :
	wait 2>/dev/null || :
	podman rm -f -v -t 0 andaru-branch-registry >/dev/null 2>&1 || :
	podman manifest rm andaru:branch-index >/dev/null 2>&1 || :
	podman rmi -f andaru:branch >/dev/null 2>&1 || :
	# build.sh's copy, which the remapped registry served.
	[ -z "$digest" ] || podman rmi -f "$repo@$digest" >/dev/null 2>&1 || :
	rm -rf "$work"
	echo "branch.sh: console log: $console"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

podman build --pull=newer -f image/Containerfile ${FCOS_BASE:+--build-arg "BASE_IMAGE=$FCOS_BASE"} --build-arg VERSION="$version" -t andaru:branch .
sh scripts/ci/rechunk.sh andaru:branch
sh scripts/ci/image-smoke.sh andaru:branch "$version"

# build.sh reads the image from the repository the box will track. Here that name leads to a registry of this run. It
# does so for pulls only, so the pushes name the local registry.
# The registry does not inherit the lock (9): it would hold it if it outlived this script.
pushed=127.0.0.1:$port/andaru
podman run -d --name andaru-branch-registry --network host -e OTEL_TRACES_EXPORTER=none \
	-e REGISTRY_HTTP_ADDR="127.0.0.1:$port" "$registry" >/dev/null 9>&-
# From a home directory, as skopeo does not read CONTAINERS_REGISTRIES_CONF.
mkdir -p "$work/home/.config/containers"
cat >"$work/home/.config/containers/registries.conf" <<CONF
[[registry]]
prefix = "$repo"
location = "$pushed"
insecure = true
CONF
curl -sS --retry 30 --retry-delay 1 --retry-connrefused -o /dev/null "http://127.0.0.1:$port/v2/"
podman push -q --tls-verify=false --digestfile "$work/digest" andaru:branch "docker://$pushed:branch"
digest=$(cat "$work/digest")
podman manifest create andaru:branch-index >/dev/null
podman manifest add --tls-verify=false andaru:branch-index "docker://$pushed@$digest" >/dev/null
podman manifest push -q --all --tls-verify=false --digestfile "$work/index" andaru:branch-index "docker://$pushed:branch-index"

env -u XDG_CONFIG_HOME HOME="$work/home" \
	sh image/iso/build.sh "$repo" next "$digest" x86_64 "$digest" "$(cat "$work/index")" "$work/andaru.iso"

# In the background, so that Ctrl-C reaches this script's trap, which ends the gate and waits for its cleanup.
GATE_KEEP=$keep GATE_LOG=$console sh image/iso/gate/gate.sh "$work/andaru.iso" 9>&- &
gate=$!
if [ -n "$keep" ]; then
	# The VM is reachable only from the gate's network namespace, which the gate's process ID names.
	socat "TCP-LISTEN:8443,bind=127.0.0.1,fork,reuseaddr" "EXEC:nsenter -t $gate -n socat STDIO TCP\:192.168.1.1\:8443" 9>&- &
	forward=$!
	sleep 1
	kill -0 "$forward" 2>/dev/null || fail "cannot forward 127.0.0.1:8443 to the VM"
	cat <<TEXT
branch.sh: once the gate has passed, the VM stays until Ctrl-C or until it powers off. Andaru accepts a sign-in only
under the VM's own address, so keep https://192.168.1.1:8443 in the browser and lead it here:
  ssh -N -L 8443:127.0.0.1:8443 root@$(hostname)
  chromium --user-data-dir=\$(mktemp -d) --host-resolver-rules='MAP 192.168.1.1 127.0.0.1' https://192.168.1.1:8443
The certificate is the VM's own: compare it with the fingerprint the gate prints. The VM has the configuration of the
gate's services step (image/iso/gate/services.jq), the gate's add-on catalog, and the gate's key and registry, which
ends with the gate, for updates. Any command on this host reaches the VM with:
  nsenter -t $gate -n COMMAND
TEXT
fi
wait "$gate"
