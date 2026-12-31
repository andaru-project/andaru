#!/bin/sh
# Renders the install ISO's live Ignition config: dest.bu first, with the image reference the installed box will
# track, then live.bu, which carries dest.ign and the installer. Butane runs from its container, pinned by digest.
#   render.sh IMAGE TAG CONSOLE OUT   (ENGINE=docker to use docker instead of podman)
# IMAGE is a registry repository (ghcr.io/andaru-project/andaru), CONSOLE ttyS0 or ttyAMA0. TAG is the moving tag of
# the box's channel, which its updates come from: stable (releases), next (prereleases and releases) or nightly. A
# version tag never moves, so a box tracking one would never see an update (#534).
set -eu

image=${1:?image} tag=${2:?tag} console=${3:?console} out=${4:?out}
engine=${ENGINE:-podman}
butane=quay.io/coreos/butane@sha256:143e7efd568e46e6f2bcb6f4250d01b0b49227232cc21a7150f8d39e577b9ea5
dir=$(dirname "$0")

bad() {
	echo "render.sh: bad $1: $2" >&2
	exit 1
}
# They go into sed replacements and a systemd ExecStart line: only the registry's grammar, one line.
case $image in *'
'*) bad image "a newline" ;; esac
printf '%s\n' "$image" | grep -Eqx '[A-Za-z0-9]+([.-]+[A-Za-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)+' || bad image "$image"
case $tag in stable | next | nightly) ;; *) bad tag "$tag" ;; esac
case $console in ttyS0 | ttyAMA0) ;; *) bad console "$console" ;; esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
cp "$dir/andaru-install" "$work/"
sh "$dir/../../scripts/ci/pull.sh" "$butane"
sed -e "s|@IMAGE@|$image|g" -e "s|@TAG@|$tag|g" "$dir/dest.bu" |
	"$engine" run --rm -i "$butane" --strict >"$work/dest.ign"
sed -e "s|@CONSOLE@|$console|g" "$dir/live.bu" |
	"$engine" run --rm -i -v "$work:/w:ro,z" "$butane" --strict --files-dir /w >"$work/live.ign"
cp "$work/live.ign" "$out"
