#!/bin/sh
# Opens a pull request to each BRANCH that moves the Fedora CoreOS in its image/Containerfile to the newest stable release,
# so that a release which breaks Andaru shows on that pull request. Does nothing for a branch while one is open.
#   move-fedora-coreos.sh BRANCH...   (needs skopeo, gh, jq, and a checkout with origin/BRANCH)
# Run by .github/workflows/fedora-coreos.yml.
set -eu

file=image/Containerfile image=quay.io/fedora/fedora-coreos

digest=sha256:$(skopeo inspect --retry-times 3 --raw "docker://$image:stable" | sha256sum | cut -d' ' -f1)
# By the digest, as the tag may move meanwhile. That also refuses the digest of an empty answer.
version=$(skopeo inspect --retry-times 3 --no-tags "docker://$image@$digest" | jq -r '.Labels["org.opencontainers.image.version"]')
printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]{8}\.3\.[0-9]+' ||
	{ echo "move-fedora-coreos.sh: '$version' is no stable release of Fedora CoreOS" >&2; exit 1; }
new=$image:$version@$digest

for base; do
	branch=fedora-coreos/$base
	open=$(gh pr list --head "$branch" --base "$base" --state open --json number,isCrossRepository \
		--jq '.[] | select(.isCrossRepository | not) | .number')
	if [ -n "$open" ]; then
		echo "$base: pull request #$open is open"
		continue
	fi
	was=$(git show "origin/$base:$file")
	old=$(printf '%s\n' "$was" | sed -n 's/^ARG BASE_IMAGE=//p')
	[ -n "$old" ] || { echo "move-fedora-coreos.sh: $file of $base names no BASE_IMAGE" >&2; exit 1; }
	if [ "$new" = "$old" ]; then
		echo "$base: $version is the newest"
		continue
	fi
	title="Move Fedora CoreOS to $version"
	commit=$(git rev-parse "origin/$base")
	# A branch whose pull request was closed, or never opened, may be left over.
	gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$branch" >/dev/null 2>&1 || :
	gh api -X POST "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/heads/$branch" -f "sha=$commit" >/dev/null
	# GitHub signs a commit made this way, and main takes signed ones only.
	printf '%s\n' "$was" | sed "s|^ARG BASE_IMAGE=.*|ARG BASE_IMAGE=$new|" | base64 -w0 |
		jq -R --arg repo "$GITHUB_REPOSITORY" --arg branch "$branch" --arg base "$commit" --arg title "$title" --arg file "$file" '{
			query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
			variables: {input: {
				branch: {repositoryNameWithOwner: $repo, branchName: $branch},
				expectedHeadOid: $base,
				message: {headline: $title},
				fileChanges: {additions: [{path: $file, contents: .}]}
			}}
		}' | gh api graphql --input - >/dev/null
	gh pr create --base "$base" --head "$branch" --title "$title" --body "From \`$old\` to \`$new\`. What changed: https://fedoraproject.org/coreos/release-notes/?stream=stable

First click **Approve workflows to run**: GitHub starts no checks by itself on a pull request that a workflow opened.

Then wait for the two jobs of **Gate** too. They install and boot the image; the merge queue does not wait for them. Green: add it to the merge queue. Red: Andaru has to follow, on this branch. A release to skip: leave this open until the next one is out, then close it, and the next run opens a new one."
done
