#!/bin/sh
# Keeps the one issue that lists what image-holes.sh found: opens, updates or reopens it, and closes it for an empty list.
#   holes-issue.sh LIST
set -eu

title='Known vulnerabilities with a fix in the newest release'
list=$1
[ -f "$list" ] || { echo "holes-issue.sh: no list $list" >&2; exit 1; }

# Anybody can open an issue with this title; only the workflow's own counts. GitHub finds none of them for --app.
issues=$(gh issue list --author 'github-actions[bot]' --state all --limit 100 --json number,title,state)
issue=$(printf '%s' "$issues" |
	jq -r --arg title "$title" '[.[] | select(.title == $title)][0] // empty | "\(.number) \(.state)"')
number=${issue% *}
state=${issue#* }

if [ ! -s "$list" ]; then
	[ "$state" != OPEN ] || gh issue close "$number" --comment 'The newest release has no known high, critical or unrated vulnerability with a fix any more.'
	exit 0
fi

body=$(mktemp)
trap 'rm -f "$body"' EXIT
{
	echo 'The newest released images have these known vulnerabilities, for which a fix exists. Only high and critical'
	echo 'ones are listed, and those without a rating. Normally a new release fixes them, as it is built on the newest'
	echo 'base; a package of Fedora CoreOS only once its stable stream has the fix. This check releases nothing.'
	echo
	cat "$list"
	echo "Updated daily by \`.github/workflows/vulnerabilities.yml\`, last by [this run]($RUN_URL). Edits here are overwritten."
} >"$body"

if [ -z "$issue" ]; then
	gh issue create --title "$title" --body-file "$body"
else
	[ "$state" = OPEN ] || gh issue reopen "$number"
	gh issue edit "$number" --body-file "$body"
fi
