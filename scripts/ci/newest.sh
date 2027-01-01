#!/bin/sh
# Prints the highest of the release versions it is given, in semver's order: 1.2.3-a.2, 1.2.3-a.10, 1.2.3-b.1, 1.2.3-rc.1, 1.2.3.
#   newest.sh VERSION...
set -eu
[ $# -gt 0 ] || { echo "usage: $0 VERSION..." >&2; exit 2; }
# sort -V has a "~" below the end of the line, as a prerelease is below its release.
printf '%s\n' "$@" | sed 's/-/~/' | LC_ALL=C sort -V | tail -n 1 | sed 's/~/-/'
