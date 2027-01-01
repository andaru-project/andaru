#!/bin/sh
# Opens a pull request that moves the base in image/Containerfile to the newest Fedora CoreOS of the stable stream, one for
# each version. Whoever closes it without merging has refused that version: it is not opened again.
#   coreos-pin.sh   (in a clean checkout of main, with GH_TOKEN and GH_REPO)
set -eu

file=image/Containerfile
new=$(sh "$(dirname "$0")/coreos-image.sh" stable)
old=$(sed -n 's/^ARG BASE_IMAGE=//p' "$file")
[ "$new" != "$old" ] || exit 0

version=${new#*:}
version=${version%@*}
branch=ci/coreos-$version
# Anybody can open one from a branch of this name in a fork: it does not count. Nor does a merged one, as Fedora may take
# the stream back to that version.
known=$(gh pr list --head "$branch" --state all --limit 1000 --json isCrossRepository,state --jq 'map(select((.isCrossRepository or .state == "MERGED") | not)) | length')
[ "$known" = 0 ] || exit 0

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed "s|^ARG BASE_IMAGE=.*|ARG BASE_IMAGE=$new|" "$file" >"$work/file"
base64 -w0 "$work/file" >"$work/content"
title="Fedora CoreOS $version"
head=$(git rev-parse HEAD)
# The branch is there when an earlier run stopped before the pull request.
gh api "repos/$GH_REPO/git/refs" -f ref="refs/heads/$branch" -f sha="$head" >/dev/null ||
	gh api -X PATCH "repos/$GH_REPO/git/refs/heads/$branch" -f sha="$head" -F force=true >/dev/null
# Through the API, for which GitHub signs the commit.
gh api -X PUT "repos/$GH_REPO/contents/$file" -f branch="$branch" -f message="$title" \
	-f sha="$(git rev-parse "HEAD:$file")" -F content=@"$work/content" >/dev/null
cat >"$work/body" <<EOF
Moves the image's base to the newest Fedora CoreOS of the stable stream.

- from \`$old\`
- to \`$new\`

Its changes are in the [release notes](https://fedoraproject.org/coreos/release-notes?arch=x86_64&stream=stable).

CI starts once somebody presses "Approve workflows to run", as a workflow opened this pull request. Wait for the two jobs
of the workflow "Gate" too, which install and boot the image: the merge queue does not wait for them. Nothing merges this
by itself. Closed without merging, it stays closed: the next one comes with the next version.
EOF
gh pr create --head "$branch" --base main --title "$title" --body-file "$work/body"
