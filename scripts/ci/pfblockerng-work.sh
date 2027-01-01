#!/bin/sh
# Resolves PFBLOCKERNG_COMMIT from image/Containerfile so Core and Andaru's Go engine always build
# from the same pfBlockerNG commit (refs/heads/devel on main; a pinned 40-hex commit for a release).
#   pfblockerng-work.sh --commit        prints the resolved 40-hex commit SHA
#   pfblockerng-work.sh DIR             fetches that checkout into DIR and writes DIR/go.work, printing its path
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: pfblockerng-work.sh --commit | DIR" >&2
	exit 1
fi

case "$1" in
	--commit)
		mode=commit
		;;
	""|/|-*)
		echo "pfblockerng-work: invalid directory '$1'" >&2
		exit 1
		;;
	*)
		mode=work
		dir=$1
		if [ -e "$dir" ]; then
			echo "pfblockerng-work: '$dir' already exists" >&2
			exit 1
		fi
		;;
esac

repo='https://github.com/pfBlockerNG/pfBlockerNG.git'
ref=$(awk 'sub(/^ARG PFBLOCKERNG_COMMIT=/, "") { print; exit }' image/Containerfile)
if [ -z "$ref" ]; then
	echo "pfblockerng-work: PFBLOCKERNG_COMMIT not found in image/Containerfile" >&2
	exit 1
fi

case "$ref" in
	refs/*)
		out=$(git ls-remote --exit-code "$repo" "$ref" "$ref^{}")
		commit=$(printf '%s\n' "$out" | awk -v r="$ref" '$2 == r "^{}" { p = $1 } $2 == r { c = $1 } END { print (p ? p : c) }')
		;;
	*)
		commit=$ref
		;;
esac

if ! printf '%s' "$commit" | grep -Eqx '[0-9a-f]{40}'; then
	echo "pfblockerng-work: invalid commit '$commit' for '$ref'" >&2
	exit 1
fi

if [ "$mode" = "commit" ]; then
	printf '%s\n' "$commit"
	exit 0
fi

mkdir -p -- "$dir/src"
dir=$(cd -- "$dir" && pwd)
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_COMMON_DIR
git -C "$dir/src" init -q .
git -C "$dir/src" fetch -q --depth 1 "$repo" "$commit"
git -C "$dir/src" checkout -q FETCH_HEAD
GOWORK="$dir/go.work" go work init "$PWD" "$dir/src/go"
printf '%s\n' "$dir/go.work"
