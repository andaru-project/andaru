#!/bin/sh
# Prints whether the first-boot path (paths, beside this script) changed between the previous numbered release and
# HEAD: true or false. With no previous numbered release, or when git cannot tell, it changed.
#   changed.sh   (in the repository, with its v* tags)
set -eu

paths=$(grep -v '^#' "$(dirname "$0")/paths")
prev=$(git describe --tags --abbrev=0 --match 'v*' HEAD^ 2>/dev/null) || {
	echo true
	exit 0
}
# shellcheck disable=SC2086 # one pathspec per line, none with spaces
if git diff --quiet "$prev" HEAD -- $paths; then echo false; else echo true; fi
