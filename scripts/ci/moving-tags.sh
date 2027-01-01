#!/bin/sh
# Prints, of the moving TAGs of IMAGE, those that a release of VERSION may move: a tag never goes back to an older version, as
# boxes would take it for an update. The version that a tag names now is its image's label. A tag that is not there moves.
#   moving-tags.sh IMAGE VERSION TAG...
set -eu
[ $# -ge 3 ] || { echo "usage: $0 IMAGE VERSION TAG..." >&2; exit 2; }
image=$1 version=$2
shift 2
# Each on its own line, so that a failed lookup stops the release rather than moving the tag.
there=$(skopeo list-tags --retry-times 3 "docker://$image")
there=$(printf '%s' "$there" | jq -r '.Tags[]')
for tag; do
	if printf '%s\n' "$there" | grep -qxF "$tag"; then
		config=$(skopeo inspect --retry-times 3 --config "docker://$image:$tag")
		named=$(printf '%s' "$config" | jq -er '.config.Labels["org.opencontainers.image.version"]')
		newest=$(sh "$(dirname "$0")/newest.sh" "$named" "$version")
		if [ "$newest" != "$version" ]; then
			echo "$image:$tag stays at $named, which is newer than $version" >&2
			continue
		fi
	fi
	echo "$tag"
done
