#!/bin/sh
# Fedora CoreOS composes its base without documentation, and with it go the license files that a package marks as
# documentation (#771). This writes each that the package database names and the image lacks to DIR/<package>/, from the
# same version of the package. Run it in the image, as part of its build.
#   rpm-licenses.sh DIR
set -eu

out=${1:?directory}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Its own step, so that a failed query fails here rather than finding nothing.
rpm -qa --qf '[%{=NAME} %{=SOURCERPM} %{=ARCH} %{=NVRA} %{FILENAMES}\n]' >"$work/files"
# scripts/ci/image-smoke.sh looks for the same names.
grep -iE '/usr/share/(doc|licenses)/.*/([^/]*(licen[cs]e|copying|copyright)[^/]*|notice[^/]*|l?gpl[^/]*|bsd)$' "$work/files" |
	while read -r name source arch package file; do
		[ -e "$file" ] || echo "$name $source $arch $package $file"
	done >"$work/missing"
[ -s "$work/missing" ] || exit 0

# From Koji, which has every build: Fedora CoreOS ships some before Fedora's repositories do. Its path is the source
# RPM's name, version and release.
sed -E 's|^[^ ]+ (.+)-([^-]+)-([^-]+)\.src\.rpm ([^ ]+) ([^ ]+) .*|https://kojipkgs.fedoraproject.org/packages/\1/\2/\3/\4/\5.rpm|' \
	"$work/missing" | sort -u >"$work/urls"
mkdir "$work/rpms"
(cd "$work/rpms" && xargs -n 1 -P 4 curl -fsSO --retry 5 --retry-all-errors --speed-limit 1000 --speed-time 60) <"$work/urls"
# Their digests: Koji serves them without a signature.
rpmkeys -K --nosignature "$work/rpms/"*.rpm
while read -r name _ _ package file; do
	mkdir -p "$out/$name"
	rpm2cpio "$work/rpms/$package.rpm" | cpio -i --quiet --to-stdout ".$file" >"$out/$name/${file##*/}"
	[ -s "$out/$name/${file##*/}" ] || {
		echo "rpm-licenses.sh: $file of $package is missing or empty" >&2
		exit 1
	}
done <"$work/missing"
