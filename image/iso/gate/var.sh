#!/bin/sh
# The box's side of the gate's check of /var (gate.sh): it is the running installation's directory, and the only one, on
# the partition andaru-var, with the file system and the options chosen in the installer.
#   var.sh xfs|btrfs
set -eu

check() {
	[ "$2" = "$3" ] || {
		echo "$1: $2, not $3" >&2
		exit 1
	}
}
fs=$1
stateroot=$(sed -n 's|.*ostree=/ostree/boot\.[01]/\([^/]*\)/.*|\1|p' /proc/cmdline)
[ -n "$stateroot" ] || { echo "no stateroot in $(cat /proc/cmdline)" >&2; exit 1; }
# shellcheck disable=SC2046 # three words
set -- $(findmnt -nvro SOURCE,FSROOT,FSTYPE --mountpoint /var)
check "the directory of /var" "$2" "/$stateroot"
check "the file system of /var" "$3" "$fs"
check "the device in the unit of /var" "$(sed -n 's/^What=//p' /run/systemd/generator.early/var.mount)" "$1"
check "the partition of /var" "$(lsblk -nro PARTLABEL "$1")" andaru-var
check "the unit of /var" "$(systemctl show -P FragmentPath var.mount)" /run/systemd/generator.early/var.mount
check "the other installations' /var" "$(mkdir -p /run/gate-var && mount "$1" /run/gate-var && ls -A /run/gate-var && umount /run/gate-var)" "$stateroot"
# The root partition ends where andaru-var starts, which may cost it its last MiB.
size=$(($(lsblk -nbro SIZE "$(findmnt -nvo SOURCE /sysroot)") >> 20))
[ "$size" -ge 16383 ] && [ "$size" -le 16384 ] || { echo "the root partition has $size MiB" >&2; exit 1; }

# What the options say of compression, access times and defragmentation: the gate chooses lzo in place of zstd.
options=$(findmnt -nro OPTIONS --mountpoint /var | tr , '\n' | grep -E '^(compress|noatime|relatime|autodefrag)' | sort | tr '\n' ' ')
state=$(stat -c '%a %U %G' /var/lib/andaru)
if [ "$fs" = btrfs ]; then
	check "the options of /var" "$options" 'compress=lzo noatime '
	check "the inode of /var/lib/andaru, 256 for a subvolume" "$(stat -c %i /var/lib/andaru)" 256
else
	check "the options of /var" "$options" 'relatime '
fi
check "the mode of /var/lib/andaru" "$state" '711 root root'
matchpathcon -V /var /var/lib /var/lib/andaru /var/lib/andaru/engine >/run/gate/labels || {
	cat /run/gate/labels >&2
	exit 1
}
