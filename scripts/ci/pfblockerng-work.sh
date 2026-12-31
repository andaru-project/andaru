#!/bin/sh
# Resolves PFBLOCKERNG_COMMIT from image/Containerfile so Core and Andaru's Go engine always build
# from the same pfBlockerNG commit (refs/heads/devel on main; a pinned 40-hex commit on release branches).
#   pfblockerng-work.sh --commit        prints the resolved 40-hex commit SHA
#   pfblockerng-work.sh DIR             fetches that checkout into DIR and writes DIR/go.work, printing its path
set -eu

repo='https://github.com/pfBlockerNG/pfBlockerNG.git'
ref=$(awk -F= '/^ARG PFBLOCKERNG_COMMIT=/ { print $2; exit }' image/Containerfile)
if [ -z "$ref" ]; then
	echo "pfblockerng-work: PFBLOCKERNG_COMMIT not found in image/Containerfile" >&2
	exit 1
fi

case "$ref" in
	refs/*)
		commit=$(git ls-remote --exit-code "$repo" "$ref" | awk 'NR == 1 { print $1 }')
		;;
	*)
		commit=$ref
		;;
esac

if ! printf '%s' "$commit" | grep -Eqx '[0-9a-f]{40}'; then
	echo "pfblockerng-work: invalid commit '$commit' for '$ref'" >&2
	exit 1
fi

if [ "${1:-}" = "--commit" ]; then
	printf '%s\n' "$commit"
	exit 0
fi

dir=${1:?workspace directory}
rm -rf "$dir"
mkdir -p "$dir/src"
git -C "$dir/src" init -q .
git -C "$dir/src" fetch -q --depth 1 "$repo" "$commit"
git -C "$dir/src" checkout -q FETCH_HEAD
cp "$dir/src/LICENSE" "$dir/src/go/LICENSE"
GOWORK="$dir/go.work" go work init . "$dir/src/go"
printf '%s\n' "$dir/go.work"
