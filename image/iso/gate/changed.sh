#!/bin/sh
# Prints whether the first-boot path (paths, beside this script) changed between PREVIOUS, the tag of the last
# published release, and HEAD: true or false. With no PREVIOUS, or when git cannot tell, it changed.
#   changed.sh [PREVIOUS]   (in the repository, with its tags)
# A tag whose release failed is never PREVIOUS: what changed since the last published one has not passed the gate.
set -eu

[ -n "${1:-}" ] || {
	echo true
	exit 0
}
paths=$(grep -v '^#' "$(dirname "$0")/paths")
# shellcheck disable=SC2086 # one pathspec per line, none with spaces
if git diff --quiet "$1" HEAD -- $paths 2>/dev/null; then echo false; else echo true; fi
