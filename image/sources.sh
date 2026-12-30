#!/bin/sh
# Prints the notice that says where the source of what is in the image is, and of what the install ISO made from it adds
# (#770). Run it in the image, as part of its build: its package database names the source RPM of each package. The
# live system of the ISO is Fedora CoreOS as it comes, so its packages are those of the image's base. The ISO build adds
# the boot loader, which is in neither database (image/iso/build.sh).
#   sources.sh VERSION BASE_DB   (BASE_DB: the package database of the base)
# @PFBLOCKERNG@ stands for pfBlockerNG's commit, which image/Containerfile fills in.
set -eu

version=${1:?version}
base=${2:?package database of the base}
koji=https://kojipkgs.fedoraproject.org/packages
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# with_source: PACKAGE SOURCE_RPM lines as PACKAGE URL. The path at Koji is the source RPM's name, version and release.
# The keys that sign packages are in the database too, as gpg-pubkey.
with_source() {
	LC_ALL=C sort | awk -v koji="$koji" '
		$1 ~ /^gpg-pubkey-/ { next }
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
/usr/share/licenses/andaru and /usr/share/licenses/pfblockerng. The source of a module is
https://proxy.golang.org/<module>/@v/<version>.zip, and that of Go itself https://go.dev/dl/<version>.src.tar.gz.
https://registry.npmjs.org/<package>/<version> names the archive of an npm package.

All other packages are Fedora's. The source of each is the source RPM at the address after its name, on the
servers of the Fedora project. A release that is not a prerelease has copies of them among its files:
https://github.com/andaru-project/andaru/releases

TEXT

rpm -qa --qf '%{NEVRA} %{SOURCERPM}\n' >"$work/image"
with_source <"$work/image" >"$work/shipped"
cat "$work/shipped"

echo
echo "Only on the install ISO, in the live system that runs the installer:"
rpm --dbpath "$base" -qa --qf '%{NEVRA} %{SOURCERPM}\n' >"$work/base"
with_source <"$work/base" >"$work/live"
# grep exits with 1 when the image has every package of the base.
grep -vxFf "$work/shipped" "$work/live" || [ $? = 1 ]
