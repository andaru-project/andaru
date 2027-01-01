#!/bin/sh
# check-files.sh DIR SUMS: fails unless DIR holds exactly the files that SUMS names, each with its SHA-256. SUMS has the
# lines of sha256sum; blank ones do not count, nor do hidden files. Every job of a run can replace another's artifact, but not its outputs: so
# a job gives the sums of its files as an output, and the job that takes the files checks them with this.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 DIR SUMS" >&2; exit 2; }
cd "$1"
# On its own line, so that an empty folder fails here.
files=$(sha256sum -- *)
files=$(printf '%s\n' "$files" | LC_ALL=C sort)
sums=$(printf '%s\n' "$2" | sed '/^$/d' | LC_ALL=C sort)
[ "$files" = "$sums" ] || {
	printf 'error: the files are not those that their jobs made\nfiles:\n%s\nreported:\n%s\n' "$files" "$sums" >&2
	exit 1
}
