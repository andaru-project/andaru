#!/bin/sh
# Prints the section of RELEASE-NOTES.md for a release, without its heading, and fails when it is missing or empty.
#   release-notes.sh VERSION [FILE]
set -eu

version=$1 file=${2:-$(dirname "$0")/../../RELEASE-NOTES.md}
notes=$(awk -v heading="## $version" '/^## / { on = $0 == heading; next } on' "$file")
[ -n "$(printf %s "$notes" | tr -d '[:space:]')" ] || {
	echo "release-notes.sh: no notes under \"## $version\" in $file" >&2
	exit 1
}
printf '%s\n' "$notes" | sed '/./,$!d' # without the blank lines after the heading
