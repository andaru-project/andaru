#!/bin/sh
# Keeps the one issue that lists what image-holes.sh found (keep-issue.sh), and closes it for an empty list.
#   holes-issue.sh LIST
set -eu

title='Known vulnerabilities in the newest release that have a fix'
list=$1
[ -f "$list" ] || { echo "holes-issue.sh: no list $list" >&2; exit 1; }

body=$(mktemp)
trap 'rm -f "$body"' EXIT
[ ! -s "$list" ] || {
	echo 'The newest released images have these known vulnerabilities, for which a fix exists. Only high and critical'
	echo 'ones are listed, and those without a rating. This check releases nothing: a new release fixes them. It takes the'
	echo 'newest Fedora CoreOS by itself, whose stable stream may still lack a fix. Go, its modules and the base of the'
	echo 'Netplane images are pinned, so they need an update in the repository first.'
	echo
	cat "$list"
	echo "Updated daily by \`.github/workflows/vulnerabilities.yml\`, last by [this run]($RUN_URL). Edits here are overwritten."
} >"$body"

sh "$(dirname "$0")/keep-issue.sh" "$title" "$body" \
	'The daily check finds no high, critical or unrated vulnerability with a fix in the newest release any more.'
