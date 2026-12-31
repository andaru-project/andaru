#!/bin/sh
# Writes the software bill of materials of one architecture's image, as CycloneDX JSON: the distribution's packages and
# Go modules that Syft finds in the image, and the npm packages of the web interface, of which the image has only the
# bundle. Those come from the lock file: run it from the repository root, at the image's commit.
#   sbom.sh IMAGE@DIGEST OUTPUT
set -eu
image=$1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# An attestation takes 16 MB. With the digest of every file and each of the kernel's modules, which its packages cover,
# Andaru's image would come near or over that.
export SYFT_FILE_METADATA_SELECTION=none
syft "registry:$image" --select-catalogers=-linux-kernel-cataloger -o "cyclonedx-json=$work/image"
syft file:web/package-lock.json -o "cyclonedx-json=$work/web"

# Syft also succeeds when it finds nothing, and then writes no components.
has() { # FILE KIND SOURCE
	jq -e --arg kind "^pkg:$2/" 'any(.components[]?; .purl // "" | test($kind))' "$work/$1" >/dev/null ||
		{ echo "sbom.sh: $3: no $2 packages" >&2; exit 1; }
}
has image '(rpm|deb)' "$image"
has image golang "$image"
has web npm web/package-lock.json
jq --slurpfile web "$work/web" \
	'.components += [$web[0].components[] | select(.purl // "" | startswith("pkg:npm/"))]' "$work/image" >"$work/sbom"
mv "$work/sbom" "$2"
