#!/bin/sh
# mirror-image.sh SOURCE TARGET DIGEST TAG...: copies a signed image index from SOURCE to the mirror repository TARGET:
# first the signature attachments of the index and of each manifest in it, then the index under each TAG. So no tag on
# the mirror names an image without its signatures. Digests are preserved, so the signatures, made for SOURCE's name,
# verify when a box pulls SOURCE through the mirror (image/signing/andaru-mirror.conf). SOURCE is read anonymously, as
# boxes read it; skopeo must be logged in to TARGET. Last, TARGET must answer anonymously, as boxes pull it.
set -eu
[ $# -ge 4 ] || { echo "usage: $0 SOURCE TARGET DIGEST TAG..." >&2; exit 2; }
src=$1 dst=$2 digest=$3
shift 3
# Apart, so a failed lookup stops the copy before any tag rather than leaving the manifests unsigned on the mirror.
index=$(skopeo inspect --retry-times 3 --raw "docker://$src@$digest")
children=$(printf '%s\n' "$index" | jq -er '.manifests[].digest')
for d in "$digest" $children; do
	sig="sha256-${d#sha256:}.sig"
	skopeo copy --retry-times 3 --preserve-digests "docker://$src:$sig" "docker://$dst:$sig"
done
for tag; do
	skopeo copy --retry-times 3 --all --preserve-digests "docker://$src@$digest" "docker://$dst:$tag"
	# A repository Quay created private would make every box fall back without a word.
	skopeo inspect --no-creds --raw "docker://$dst:$tag" >/dev/null
done
