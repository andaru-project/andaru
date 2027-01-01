#shellcheck shell=sh
# scripts/ci/coreos-*.sh: the newest Fedora CoreOS of each stream, the pull request for a new stable one, and what the
# install gate has not passed on.

Describe 'the versions of Fedora CoreOS'
  scripts="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci"
  repo=quay.io/fedora/fedora-coreos
  # The digest of "manifest of STREAM", which the stand-in skopeo gives.
  digest() { printf 'manifest of %s' "$1" | sha256sum | cut -d' ' -f1; }

  # Stand-ins: skopeo has a version of each stream; gh lists $PULLS and $ARTIFACTS, and prints what would change GitHub.
  setup() {
    bin=$(mktemp -d)
    cat >"$bin/skopeo" <<'EOF'
#!/bin/sh
for ref; do :; done
case "$*" in
*' --raw '*:down) exit 1 ;;
*' --raw '*) printf 'manifest of %s' "${ref##*:}" ;;
*' --config '*@sha256:*)
	for s in stable testing next; do
		[ "${ref##*:}" != "$(printf 'manifest of %s' $s | sha256sum | cut -d' ' -f1)" ] || stream=$s
	done
	printf '{"config":{"Labels":{"com.coreos.stream":"%s","org.opencontainers.image.version":"%s"}}}' "${LABEL:-$stream}" "${VERSION-45.1.2.3}"
	;;
*) exit 2 ;;
esac
EOF
    cat >"$bin/gh" <<'EOF'
#!/bin/sh
case "$*" in
"pr list --head $PULLS_OF --state all "*) for last; do :; done; printf '%s' "$PULLS" | jq "$last"; exit ;;
'api repos/a/b/actions/artifacts?name='*)
	[ -z "$API_DOWN" ] || exit 1
	for last; do :; done
	name=${2#*name=}
	printf '%s' "$ARTIFACTS" | jq --arg name "${name%%&*}" '{artifacts: [.[] | select(.name == $name)]}' | jq "$last"
	exit
	;;
esac
echo "gh $*" >>"$LOG"
case "$*" in
*/git/refs\ *) [ -z "$BRANCH_EXISTS" ] || exit 1 ;;
*/contents/*) for a; do case $a in content=@*) base64 -d "${a#content=@}" >"$LOG.file" ;; esac; done ;;
esac
EOF
    chmod +x "$bin/skopeo" "$bin/gh"
    mkdir -p "$bin/repo/image"
    git -C "$bin/repo" init -q
    LOG=$bin/log GH_REPO=a/b PULLS='[]' PULLS_OF=ci/coreos-45.1.2.3 ARTIFACTS='[]' API_DOWN='' BRANCH_EXISTS=''
    export LOG GH_REPO PULLS PULLS_OF ARTIFACTS API_DOWN BRANCH_EXISTS
    : >"$LOG"
  }
  cleanup() { rm -rf "$bin"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  run_script() { script=$1; shift; env PATH="$bin:$PATH" sh "$scripts/$script" "$@"; }

  Describe 'the newest of a stream'
    It 'is named by version and digest'
      When call run_script coreos-image.sh testing
      The output should equal "$repo:45.1.2.3@sha256:$(digest testing)"
    End

    It 'is refused when it is of another stream'
      export LABEL=next
      When run run_script coreos-image.sh stable
      The status should be failure
      The error should include "no version of the stream 'stable'"
    End

    It 'is refused without a version'
      export VERSION=
      When run run_script coreos-image.sh stable
      The status should be failure
      The error should include 'no version'
    End

    Context 'with a label of several lines'
      Parameters
        'x\n45.1.2.3'
        '45.1.2.3\n|;e id'
      End
      It "is refused with more than a version: $1"
        export VERSION="$1"
        When run run_script coreos-image.sh stable
        The status should be failure
        The error should include 'no version'
        The output should equal ''
      End
    End

    It 'fails when the registry does not answer'
      When run run_script coreos-image.sh down
      The status should be failure
      The output should equal ''
    End
  End

  Describe 'the pull request for a new stable one'
    pin() { # $1=the base the file names now $2=branch
      printf 'FROM x\nARG BASE_IMAGE=%s\nFROM y\n' "$1" >"$bin/repo/image/Containerfile"
      git -C "$bin/repo" add -A
      git -C "$bin/repo" -c user.name=t -c user.email=t@example.org -c commit.gpgsign=false commit -qm t
      git -C "$bin/repo" update-ref "refs/remotes/origin/${2:-main}" HEAD
      # The branch counts, whatever is checked out.
      echo 'ARG BASE_IMAGE=other' >"$bin/repo/image/Containerfile"
      git -C "$bin/repo" -c user.name=t -c user.email=t@example.org -c commit.gpgsign=false commit -qam other
      (cd "$bin/repo" && run_script coreos-pin.sh "${2:-main}")
    }

    It 'moves the base and nothing else'
      When call pin "$repo:44.1.2.3@sha256:old"
      The status should be success
      The contents of file "$LOG" should include 'gh pr create --head ci/coreos-45.1.2.3 --base main --title Fedora CoreOS 45.1.2.3'
      The contents of file "$LOG" should not include 'PATCH'
      The contents of file "$LOG" should include "gh api -X PUT repos/a/b/contents/image/Containerfile -f branch=ci/coreos-45.1.2.3 -f message=Fedora CoreOS 45.1.2.3 -f sha=$(git -C "$bin/repo" rev-parse origin/main:image/Containerfile) "
      The contents of file "$LOG.file" should equal "FROM x
ARG BASE_IMAGE=$repo:45.1.2.3@sha256:$(digest stable)
FROM y"
    End

    It 'is not opened for the version that is there'
      When call pin "$repo:45.1.2.3@sha256:$(digest stable)"
      The status should be success
      The contents of file "$LOG" should equal ''
    End

    It 'is opened once, also when it was closed'
      export PULLS='[{"isCrossRepository":false,"state":"CLOSED"}]'
      When call pin "$repo:44.1.2.3@sha256:old"
      The status should be success
      The contents of file "$LOG" should equal ''
    End

    It "is opened whatever a fork's branch is named"
      export PULLS='[{"isCrossRepository":true,"state":"OPEN"}]'
      When call pin "$repo:44.1.2.3@sha256:old"
      The status should be success
      The contents of file "$LOG" should include 'gh pr create'
    End

    It 'is opened again for a version that Fedora goes back to'
      export PULLS='[{"isCrossRepository":false,"state":"MERGED"}]'
      When call pin "$repo:46.1.2.3@sha256:newer"
      The status should be success
      The contents of file "$LOG" should include 'gh pr create'
    End

    It 'goes to a release branch too'
      PULLS_OF=ci/coreos-45.1.2.3-release/0.6
      When call pin "$repo:44.1.2.3@sha256:old" release/0.6
      The status should be success
      The contents of file "$LOG" should include "gh api repos/a/b/git/refs -f ref=refs/heads/ci/coreos-45.1.2.3-release/0.6 -f sha=$(git -C "$bin/repo" rev-parse origin/release/0.6)"
      The contents of file "$LOG" should include 'gh pr create --head ci/coreos-45.1.2.3-release/0.6 --base release/0.6 --title Fedora CoreOS 45.1.2.3 on release/0.6 '
    End

    It 'takes over the branch of a run that did not finish'
      export BRANCH_EXISTS=1
      When call pin "$repo:44.1.2.3@sha256:old"
      The status should be success
      The contents of file "$LOG" should include 'gh api -X PATCH repos/a/b/git/refs/heads/ci/coreos-45.1.2.3 -f sha='
      The contents of file "$LOG" should include ' -F force=true'
      The contents of file "$LOG" should include 'gh pr create'
    End
  End

  Describe 'the gates to run'
    artifact() { # $1=name $2=branch $3=head repository $4=expired
      printf '{"name":"%s","expired":%s,"workflow_run":{"head_branch":"%s","head_repository_id":%s,"repository_id":1}}' "$1" "${4:-false}" "${2:-main}" "${3:-1}"
    }
    plan() { run_script coreos-streams.sh plan | jq -r '.[] | "\(.stream) \(.version) \(.fs) \(.base)"'; }

    It 'are of both streams and both file systems'
      When call plan
      The line 1 of output should equal "testing 45.1.2.3 xfs $repo:45.1.2.3@sha256:$(digest testing)"
      The line 4 of output should equal "next 45.1.2.3 btrfs $repo:45.1.2.3@sha256:$(digest next)"
      The lines of output should equal 4
    End

    It 'are none once each has passed'
      ARTIFACTS="[$(artifact coreos-45.1.2.3-xfs),$(artifact coreos-45.1.2.3-btrfs)]"
      When call run_script coreos-streams.sh plan
      The output should equal '[]'
    End

    Context 'with an artifact that does not count'
      Parameters
        'of a branch' other 1 false
        'of a fork' main 2 false
        'that has expired' main 1 true
      End
      It "still have it: $1"
        ARTIFACTS="[$(artifact coreos-45.1.2.3-xfs "$2" "$3" "$4"),$(artifact coreos-45.1.2.3-btrfs)]"
        When call plan
        The lines of output should equal 2
        The line 1 of output should include 'testing 45.1.2.3 xfs'
      End
    End

    It 'fail when GitHub does not answer'
      export API_DOWN=1
      When run run_script coreos-streams.sh plan
      The status should be failure
      The output should equal ''
    End

    It 'are named when they have not passed'
      ARTIFACTS="[$(artifact coreos-45.1.2.3-xfs)]"
      When call run_script coreos-streams.sh left '[{"stream":"next","version":"45.1.2.3","fs":"xfs"},{"stream":"next","version":"45.1.2.3","fs":"btrfs"}]'
      The output should equal '- `next`: 45.1.2.3, with /var on btrfs'
    End

    It 'leave none unnamed when GitHub does not answer'
      export API_DOWN=1
      When run run_script coreos-streams.sh left '[{"stream":"next","version":"45.1.2.3","fs":"xfs"}]'
      The status should be failure
    End
  End
End
