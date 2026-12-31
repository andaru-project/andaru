#!/bin/sh
# Prints, as Markdown, the known vulnerabilities of images for which a fix exists, from high severity up (or not rated);
# nothing when there are none.
#   image-holes.sh IMAGE...
# Grype also succeeds when it lacks data for an image's distribution or found no packages in the image: both fail here,
# as does data older than a week. A failure is never "nothing found".
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
	echo "image-holes.sh: $1" >&2
	exit 1
}

[ $# -gt 0 ] || fail 'name an image'
grype db update >&2
grype db providers -o json >"$work/providers"

for image; do
	grype -q "registry:$image" --only-fixed -o "json=$work/found" -o "cyclonedx-json=$work/packages"

	distro=$(jq -r '.distro.name // ""' "$work/found")
	# Alpine's data knows no patch version.
	release=$(jq -r '.distro.version // "" | split(".")[:2] | join(".")' "$work/found")
	# It fails for a distribution, or a release of it, that the data does not have.
	grype db search -q --distro "$distro@$release" --pkg openssl -o json >/dev/null ||
		fail "$image: no advisories for its distribution: ${distro:-unknown} $release"
	jq -e --arg distro "$distro" 'all($distro, "github", "govulndb"; . as $name | any($providers[0][];
			.name == $name and (.dateCaptured[:19] + "Z" | fromdateiso8601) > now - 7 * 86400))' \
		-n --slurpfile providers "$work/providers" >/dev/null ||
		fail "$image: advisories of $distro or Go are missing or older than a week"
	for kind in '(rpm|deb|apk)' golang; do
		jq -e --arg kind "^pkg:$kind/" 'any(.components[]; .purl // "" | test($kind))' "$work/packages" >/dev/null ||
			fail "$image: found no $kind packages in it"
	done

	# Go modules count in the project's own programs alone: Fedora's advisories cover those of its packages.
	jq -r --arg image "$image" '
		["Critical", "High", "Unknown"] as $severities |
		[.matches[] | .artifact as $package | .vulnerability as $hole |
			select($severities | index($hole.severity)) |
			($package.locations[0].path // "") as $path |
			select($package.type != "go-module" or
				($path | test("^/usr/(bin/(andaru|netplane)|lib/pfblockerng/)"))) |
			select($package.type | IN("rpm", "deb", "apk", "go-module")) |
			{
				package: (if $package.type == "go-module" then "`\($package.name)` in `\($path)`" else "`\($package.name)`" end),
				installed: $package.version,
				fixed: ($hole.fix.versions | join(", ")),
				advisory: (if $hole.id | startswith("GO-") then "[\($hole.id)](https://pkg.go.dev/vuln/\($hole.id))"
					else $hole.advisories[0] // {id: $hole.id, link: $hole.dataSource} | "[\(.id)](\(.link))" end),
				severity: ($severities | index($hole.severity))
			}] |
		group_by([.advisory, .installed, .fixed]) |
		map(min_by(.severity) + {package: (map(.package) | unique | join(", "))}) |
		sort_by(.severity, .package) |
		if length == 0 then empty else
			"### `\($image)`: \(length)\n",
			"| Package | Installed | Fixed in | Advisory | Severity |", "|---|---|---|---|---|",
			(.[] | "| \(.package) | `\(.installed)` | `\(.fixed)` | \(.advisory) | \($severities[.severity]) |"),
			""
		end' "$work/found"
done
