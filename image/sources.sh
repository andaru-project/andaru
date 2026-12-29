#!/bin/sh
# Prints the notice that says where the source of what is in the image is, and of what the install ISO made from it adds
# (#770). Run it in the image, as part of its build: its package database names the source RPM of each package. The
# live system of the ISO is Fedora CoreOS as it comes, so its packages are those of the image's base.
#   sources.sh VERSION BASE_DB   (BASE_DB: the package database of the base)
# @PFBLOCKERNG@ stands for pfBlockerNG's commit, which image/Containerfile fills in.
set -eu

version=${1:?version}
base=${2:?package database of the base}
koji=https://kojipkgs.fedoraproject.org/packages

# with_source: PACKAGE SOURCE_RPM lines as PACKAGE URL. The path at Koji is the source RPM's name, version and release.
# The keys that sign packages are in the database too, as gpg-pubkey.
with_source() {
	LC_ALL=C sort | awk -v koji="$koji" '
		!NF || $1 ~ /^gpg-pubkey-/ { next }
		!match($2, /-[^-]+-[^-]+\.src\.rpm$/) { print "sources.sh: " $1 " names no source RPM" >"/dev/stderr"; bad = 1; next }
		{
			split(substr($2, RSTART + 1, RLENGTH - 1 - length(".src.rpm")), v, "-")
			print $1, koji "/" substr($2, 1, RSTART - 1) "/" v[1] "/" v[2] "/src/" $2
			n++
		}
		END { if (!n) { print "sources.sh: no packages" >"/dev/stderr"; bad = 1 } exit bad }'
}

# As web/src/source.ts: a release has its tag, a nightly (v<date>.<N>.<commit>) its commit.
andaru=https://github.com/andaru-project/andaru
if printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-(a|b|rc)\.[0-9]+)?'; then
	andaru=$andaru/tree/v$version
elif printf '%s\n' "$version" | grep -Eqx 'v[0-9]{4}-[0-9]{2}-[0-9]{2}\.[0-9]+\.[0-9a-f]{7,40}'; then
	andaru=$andaru/tree/${version##*.}
fi

cat <<TEXT
Where the source code of Andaru $version is

This image, and the install ISO made from it, hold programs under the GNU GPL, LGPL and AGPL, the MPL and other
licenses. The license texts are in the image under /usr/share/licenses and /usr/share/doc.

Andaru: $andaru
pfBlockerNG: https://github.com/pfBlockerNG/pfBlockerNG/tree/@PFBLOCKERNG@

The Go modules and npm packages built into them are in the image, by name and version, under
/usr/share/licenses/andaru and /usr/share/licenses/pfblockerng. Their source is at
https://proxy.golang.org/<module>/@v/<version>.zip and https://registry.npmjs.org/<package>/<version>.

All other packages are Fedora's, unchanged. The source of each is the source RPM named after it, on the servers of the
Fedora project. A release that is not a prerelease has copies of them among its files:
https://github.com/andaru-project/andaru/releases

TEXT

image=$(rpm -qa --qf '%{NEVRA} %{SOURCERPM}\n')
printf '%s\n' "$image" | with_source

echo
echo "Only on the install ISO, in the live system that runs the installer and its boot loader:"
live=$(rpm --dbpath "$base" -qa --qf '%{NEVRA} %{SOURCERPM}\n')
live=$(printf '%s\n' "$live" | grep -vxF "$image" || :)
# The ISO starts from a BIOS with isolinux, which Fedora CoreOS adds from outside its package set. aarch64 has none.
if [ "$(uname -m)" = x86_64 ]; then
	# shortcut: Fedora's newest syslinux, which nothing on the ISO confirms; compare isolinux/ldlinux.c32 if it ever moves
	syslinux=$(dnf -q repoquery --latest-limit=1 --qf '%{name}-%{evr}.%{arch} %{sourcerpm}\n' syslinux-nonlinux)
	[ -n "$syslinux" ] || { echo "sources.sh: no syslinux in Fedora's repositories" >&2; exit 1; }
	live="$live
$syslinux"
fi
printf '%s\n' "$live" | with_source
