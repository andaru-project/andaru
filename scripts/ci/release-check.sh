#!/bin/sh
# Refuses to release VERSION from the commit that is checked out, unless it is on origin/release/X.Y of that version and
# image/Containerfile pins what goes into the image: pfBlockerNG by a full commit of its devel, Fedora CoreOS by version and
# digest, which for a release (PRERELEASE false) is of its stable stream. Prints the pins.
#   GH_TOKEN=… release-check.sh VERSION PRERELEASE
set -eu
version=$1 prerelease=$2
fail() {
	echo "release-check.sh: $*" >&2
	exit 1
}

core=${version%%-*}
branch=release/${core%.*}
git rev-parse -q --verify "refs/remotes/origin/$branch" >/dev/null || fail "$version is released from $branch, which does not exist"
# Every box runs a release as its operating system, so only a reviewed commit of that branch may become one.
git merge-base --is-ancestor HEAD "origin/$branch" || fail "$version is released from $branch, and this commit is not on it"

# Two lines, of which a build takes the last, become one that is no pin.
default() { sed -n "s/^ARG $1=//p" image/Containerfile | paste -sd, -; }
pfblockerng=$(default PFBLOCKERNG_COMMIT)
printf '%s\n' "$pfblockerng" | grep -Eqx '[0-9a-f]{40}' ||
	fail "PFBLOCKERNG_COMMIT in image/Containerfile is no full commit: '$pfblockerng'"
# GitHub serves the commits of forks and of pull requests nobody merged there too.
status=$(gh api "repos/pfBlockerNG/pfBlockerNG/compare/$pfblockerng...devel" --jq .status)
case $status in ahead | identical) ;; *) fail "PFBLOCKERNG_COMMIT in image/Containerfile is not on pfBlockerNG's devel: $pfblockerng" ;; esac
base=$(default BASE_IMAGE)
printf '%s\n' "$base" | grep -Eqx 'quay\.io/fedora/fedora-coreos:[0-9.]+@sha256:[0-9a-f]{64}' ||
	fail "BASE_IMAGE in image/Containerfile is no version of Fedora CoreOS with its digest: '$base'"

# Without the version: skopeo takes a tag or a digest.
config=$(skopeo inspect --retry-times 3 --config "docker://${base%%:*}@${base#*@}")
version=$(printf '%s' "$config" | jq -r '.config.Labels["org.opencontainers.image.version"] // ""')
case $base in *":$version@"*) ;; *) fail "the digest of $base is that of '$version'" ;; esac
if [ "$prerelease" = false ]; then
	stream=$(printf '%s' "$config" | jq -r '.config.Labels["com.coreos.stream"] // ""')
	[ "$stream" = stable ] || fail "a release needs Fedora CoreOS of the stable stream, and $base is of '$stream'"
fi
echo "pfBlockerNG $pfblockerng, $base"
