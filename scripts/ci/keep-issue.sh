#!/bin/sh
# Keeps one issue of a workflow's own: opens, updates or reopens it, and closes it with COMMENT when BODY is empty.
#   keep-issue.sh TITLE BODY COMMENT   (BODY is a file; with GH_TOKEN and GH_REPO)
set -eu

title=$1 body=$2 comment=$3

# Anybody can open an issue with this title; only the workflow's own counts. GitHub finds none of them for --app.
issues=$(gh issue list --author 'github-actions[bot]' --state all --limit 100 --json number,title,state)
issue=$(printf '%s' "$issues" |
	jq -r --arg title "$title" '[.[] | select(.title == $title)][0] // empty | "\(.number) \(.state)"')
number=${issue% *}
state=${issue#* }

if [ ! -s "$body" ]; then
	[ "$state" != OPEN ] || gh issue close "$number" --comment "$comment"
elif [ -z "$issue" ]; then
	gh issue create --title "$title" --body-file "$body"
else
	[ "$state" = OPEN ] || gh issue reopen "$number"
	gh issue edit "$number" --body-file "$body"
fi
