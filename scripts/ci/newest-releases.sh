#!/bin/sh
# Prints the versions of the releases that boxes follow: the newest final one, and the newest prerelease when it is newer.
#   newest-releases.sh   (with GH_TOKEN and GH_REPO)
set -eu
newest() { sh "$(dirname "$0")/newest.sh" "$@"; }

versions=$(gh release list --exclude-drafts --limit 1000 --json tagName -q '.[].tagName | ltrimstr("v")')
[ -n "$versions" ] || { echo 'newest-releases.sh: there is no release' >&2; exit 1; }
final=$(printf '%s\n' "$versions" | sed '/-/d')
# shellcheck disable=SC2086 # one argument per version
[ -z "$final" ] || final=$(newest $final)
# shellcheck disable=SC2086
highest=$(newest $versions)
[ "$highest" = "$final" ] || echo "$highest"
[ -z "$final" ] || echo "$final"
