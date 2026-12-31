#!/bin/sh
# Opens a pull request that moves the commit of pfBlockerNG in image/Containerfile to the newest of its devel, so that a
# change there which breaks Andaru shows on that pull request and nowhere else (#947). Does nothing while one is open.
# Run by .github/workflows/pfblockerng.yml on a checkout of main; needs gh and jq.
set -eu

file=image/Containerfile branch=pfblockerng-pin

open=$(gh pr list --head "$branch" --base main --state open --json number,isCrossRepository \
	--jq '.[] | select(.isCrossRepository | not) | .number')
if [ -n "$open" ]; then
	echo "pull request #$open is open"
	exit 0
fi

new=$(git ls-remote https://github.com/pfBlockerNG/pfBlockerNG.git refs/heads/devel | cut -f1)
printf '%s\n' "$new" | grep -Eqx '[0-9a-f]{40}' || { echo "no commit of pfBlockerNG's devel: '$new'" >&2; exit 1; }
old=$(sed -n 's/^ARG PFBLOCKERNG_COMMIT=//p' "$file")
if [ "$new" = "$old" ]; then
	echo "$old is the newest"
	exit 0
fi

title="Move pfBlockerNG to $(printf %.12s "$new")"
base=$(git rev-parse HEAD)
# A branch whose pull request was closed, or never opened, may be left over.
gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$branch" >/dev/null 2>&1 || :
gh api -X POST "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/heads/$branch" -f "sha=$base" >/dev/null
# GitHub signs a commit made this way, and main takes signed ones only.
sed "s/^ARG PFBLOCKERNG_COMMIT=.*/ARG PFBLOCKERNG_COMMIT=$new/" "$file" | base64 -w0 |
	jq -R --arg repo "$GITHUB_REPOSITORY" --arg branch "$branch" --arg base "$base" --arg title "$title" --arg file "$file" '{
		query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
		variables: {input: {
			branch: {repositoryNameWithOwner: $repo, branchName: $branch},
			expectedHeadOid: $base,
			message: {headline: $title},
			fileChanges: {additions: [{path: $file, contents: .}]}
		}}
	}' | gh api graphql --input - >/dev/null
gh pr create --base main --head "$branch" --title "$title" --body "The changes in pfBlockerNG: https://github.com/pfBlockerNG/pfBlockerNG/compare/$old...$new

First click **Approve workflows to run**: GitHub starts no checks by itself on a pull request that a workflow opened.

Green: review it and add it to the merge queue. Red: Andaru has to follow a change in pfBlockerNG; do that on this branch or in a pull request that moves the pin itself. A fault in pfBlockerNG, or a conflict: close this one, and the next run opens a new one (\`AGENTS.md\`, \"pfBlockerNG\")."
