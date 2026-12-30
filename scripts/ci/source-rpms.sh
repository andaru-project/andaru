#!/bin/sh
# Archives the source RPMs that the notices of a release name (image/sources.sh, #770), with the notices: Fedora may
# remove old ones. GitHub refuses a release asset of 2 GiB, so the archive is in parts, OUT.00 and on:
#   cat OUT.* | tar -xf -
# Needs curl and rpm, and beside OUT twice the space of the source RPMs.
#   source-rpms.sh OUT NOTICE...
set -eu
[ $# -ge 2 ] || { echo "usage: $0 OUT NOTICE..." >&2; exit 2; }
out=$1
shift

work=$(mktemp -d "$out.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
mkdir "$work/sources"
for notice; do
	grep -o 'https://[^ ]*\.src\.rpm$' "$notice" >>"$work/urls" || { echo "source-rpms.sh: $notice names no source RPM" >&2; exit 1; }
	cp "$notice" "$work/sources/"
done
LC_ALL=C sort -u -o "$work/urls" "$work/urls"
(cd "$work/sources" && xargs -n 1 -P 4 curl -fsSO --retry 5 --retry-all-errors --speed-limit 1000 --speed-time 60) <"$work/urls"
# Their digests: Koji serves them without a signature.
rpmkeys -K --nosignature "$work/sources/"*.src.rpm >"$work/checked" || { grep -v ': digests OK$' "$work/checked" >&2; exit 1; }
tar -C "$work" --remove-files -cf "$work/tar" sources
split -b 1900M -d "$work/tar" "$out."
