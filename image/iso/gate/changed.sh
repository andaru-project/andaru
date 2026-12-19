#!/bin/sh
# Prints whether the release TAG must pass the install gate: true or false. A release and a release candidate always
# must. An alpha or a beta must when the first-boot path (paths, beside this script) changed between PREVIOUS, the tag
# of the last published release, and HEAD. With no PREVIOUS, or when git cannot tell, it changed.
#   changed.sh TAG [PREVIOUS]   (in the repository, with its tags)
# A tag whose release failed is never PREVIOUS: what changed since the last published one has not passed the gate.
set -eu

case $1 in
*-a.* | *-b.*) previous=${2:-} ;;
*) previous='' ;; # always
esac
[ -n "$previous" ] || {
	echo true
	exit 0
}
paths=$(grep -v '^#' "$(dirname "$0")/paths")
# shellcheck disable=SC2086 # one pathspec per line, none with spaces
if git diff --quiet "$previous" HEAD -- $paths 2>/dev/null; then echo false; else echo true; fi
