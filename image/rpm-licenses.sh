#!/bin/sh
# Fedora CoreOS composes its base without documentation, and with it go the license files that a package marks as
# documentation (#771). This puts each that the package database names and the image lacks back in its place, from the
# same build of the package. Run it in the image, as part of its build.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Its own step, so that a failed query fails here rather than finding nothing.
rpm -qa --qf '[%{=SOURCERPM} %{=ARCH} %{=NVRA} %{=SHA256HEADER} %{FILENAMES}\n]' >"$work/files"
# scripts/ci/image-smoke.sh looks for the same names.
grep -iE '/usr/share/(doc|licenses)/.*/([^/]*(licen[cs]e|copying|copyright)[^/]*|notice[^/]*|l?gpl[^/]*|bsd)$' "$work/files" |
	while read -r source arch package digest file; do
		[ -e "$file" ] || echo "$source $arch $package $digest $file"
	done >"$work/missing"
[ -s "$work/missing" ] || exit 0

# From Koji: Fedora CoreOS ships some builds before Fedora's repositories have them. Its path is the source RPM's name,
# version and release.
sed -E 's|^(.+)-([^-]+)-([^-]+)\.src\.rpm ([^ ]+) ([^ ]+) .*|https://kojipkgs.fedoraproject.org/packages/\1/\2/\3/\4/\5.rpm|' \
	"$work/missing" | sort -u >"$work/urls"
mkdir "$work/rpms"
(cd "$work/rpms" && xargs -n 1 -P 4 curl -fsSO --retry 5 --retry-all-errors --speed-limit 1000 --speed-time 60) <"$work/urls"
# Koji serves them without a signature. Their content must match their header, and the header that of the installed
# package, by the digest in the package database.
rpmkeys -K --nosignature "$work/rpms/"*.rpm
while read -r _ _ package digest file; do
	[ "$(rpm -qp --nosignature --qf '%{SHA256HEADER}' "$work/rpms/$package.rpm")" = "$digest" ] || {
		echo "rpm-licenses.sh: Koji's $package is not the installed one" >&2
		exit 1
	}
	rpm2cpio "$work/rpms/$package.rpm" | (cd / && cpio -idm --quiet ".$file")
	[ -s "$file" ] || {
		echo "rpm-licenses.sh: $file of $package is missing or empty" >&2
		exit 1
	}
done <"$work/missing"
