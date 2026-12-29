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
rpm -qa --qf '[%{=NAME} %{=NVRA} %{FILENAMES}\n]' >"$work/files"
# scripts/ci/image-smoke.sh looks for the same names.
{ grep -iE '/usr/share/(doc|licenses)/.*/([^/]*(licen[cs]e|copying|copyright)[^/]*|notice[^/]*|l?gpl[^/]*|bsd)$' "$work/files" || :; } |
	while read -r name package file; do
		[ -e "$file" ] || echo "$name $package $file"
	done >"$work/missing"
[ -s "$work/missing" ] || exit 0

mkdir "$work/rpms"
# shellcheck disable=SC2046 # one argument per package
dnf -y download --destdir "$work/rpms" $(cut -d' ' -f2 "$work/missing" | sort -u)
while read -r name package file; do
	mkdir -p "$out/$name"
	rpm2cpio "$work/rpms/$package.rpm" |
		cpio -i --quiet --to-stdout ".$file" >"$out/$name/${file##*/}"
	[ -s "$out/$name/${file##*/}" ] || {
		echo "rpm-licenses.sh: $package does not hold $file" >&2
		exit 1
	}
done <"$work/missing"
