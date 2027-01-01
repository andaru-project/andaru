#!/bin/sh
# What of Fedora CoreOS's testing and next streams the install gate has not passed on yet. A pass is an artifact
# coreos-VERSION-FS of a run on main, which GitHub keeps for 90 days.
#   coreos-streams.sh plan       prints a JSON list of {stream, version, base, fs}, one for each gate to run
#   coreos-streams.sh left LIST  prints those of LIST that have not passed since, a line of Markdown each
# With GH_TOKEN and GH_REPO.
set -eu

passed() { # $1=version $2=fs
	# An artifact of a pull request, also from a fork, counts for nothing.
	count=$(gh api "repos/$GH_REPO/actions/artifacts?name=coreos-$1-$2&per_page=100" --jq '[.artifacts[]
		| select((.expired | not) and .workflow_run.head_branch == "main" and .workflow_run.head_repository_id == .workflow_run.repository_id)] | length') || exit 1
	[ "$count" -gt 0 ]
}

case ${1:-} in
plan)
	list=$(mktemp)
	trap 'rm -f "$list"' EXIT
	for stream in testing next; do
		base=$(sh "$(dirname "$0")/coreos-image.sh" "$stream")
		version=${base#*:}
		version=${version%@*}
		for fs in xfs btrfs; do # of /var, which the installer asks for
			passed "$version" "$fs" || jq -nc --arg stream "$stream" --arg version "$version" --arg base "$base" --arg fs "$fs" '$ARGS.named'
		done
	done >"$list" # no pipe, which would hide a failure
	jq -sc . "$list"
	;;
left)
	printf '%s' "$2" | jq -r '.[] | "\(.stream) \(.version) \(.fs)"' | while read -r stream version fs; do
		passed "$version" "$fs" || echo "- \`$stream\`: $version, with /var on $fs"
	done
	;;
*)
	echo 'usage: coreos-streams.sh plan | left LIST' >&2
	exit 2
	;;
esac
