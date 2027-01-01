#!/bin/sh
# Prints the newest Fedora CoreOS image of a stream, by its version and digest, as image/Containerfile names its base:
#   coreos-image.sh stable|testing|next
set -eu

stream=${1:-}
repo=quay.io/fedora/fedora-coreos

raw=$(mktemp)
trap 'rm -f "$raw"' EXIT
skopeo inspect --retry-times 3 --raw "docker://$repo:$stream" >"$raw"
digest=sha256:$(sha256sum "$raw" | cut -d' ' -f1)
# By the digest: the stream's tag may move in between.
labels=$(skopeo inspect --retry-times 3 --config "docker://$repo@$digest" | jq -c .config.Labels)
version=$(printf '%s' "$labels" | jq -r '."org.opencontainers.image.version" // ""')
of=$(printf '%s' "$labels" | jq -r '."com.coreos.stream" // ""')
# jq reads the version whole, where grep would accept a label with one good line among others.
if [ "$of" != "$stream" ] || ! jq -ne --arg v "$version" '$v | test("\\A[0-9]+([.][0-9]+){3}\\z")' >/dev/null; then
	echo "coreos-image.sh: $repo@$digest is no version of the stream '$stream': $labels" >&2
	exit 1
fi
echo "$repo:$version@$digest"
