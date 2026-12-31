#shellcheck shell=sh
# scripts/ci/move-fedora-coreos.sh with a skopeo, a git and a gh that keep what they were asked. The commit itself is
# GitHub's work (createCommitOnBranch signs it, which main requires), so what counts here is what the script sends.

Describe 'scripts/ci/move-fedora-coreos.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  image=quay.io/fedora/fedora-coreos
  digest=sha256:$(printf index | sha256sum | cut -d' ' -f1)
  new=$image:45.20261215.3.0@$digest
  old=$image:45.20261201.3.2@sha256:1111

  setup() {
    work=$(mktemp -d) || return 1
    mkdir "$work/bin"
    cat >"$work/bin/skopeo" <<'EOF'
#!/bin/sh
case " $* " in
*" --raw docker://quay.io/fedora/fedora-coreos:stable ") printf index ;;
*" docker://quay.io/fedora/fedora-coreos@$DIGEST ") echo "{\"Labels\":{\"org.opencontainers.image.version\":\"$VERSION\"}}" ;;
*) exit 9 ;;
esac
EOF
    cat >"$work/bin/git" <<'EOF'
#!/bin/sh
case "$1 $2" in
"show origin/"*:image/Containerfile) [ -n "$BASE" ] || exit 128; printf '# base\nARG BASE_IMAGE=%s\nFROM ${BASE_IMAGE}\n' "$BASE" ;;
"rev-parse origin/"*) echo "at-${2#origin/}" ;;
*) exit 9 ;;
esac
EOF
    cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
echo "gh $*" >>"$LOG"
case "$1 $2" in
"pr list")
  case " $* " in *" --head fedora-coreos/main --base main --state open "*) open=$OPEN ;; *) open='[]' ;; esac
  while [ "$1" != --jq ]; do shift; done
  echo "$open" | jq -r "$2" ;;
"api graphql") cat >"$LOG.commit" ;;
"api -X") case $3 in # LEFT: a branch is left over, which has to go before a new one can come
  DELETE) [ "$4" = repos/o/r/git/refs/heads/fedora-coreos/main ] && [ -e "$LEFT" ] && rm "$LEFT" ;;
  POST) [ ! -e "$LEFT" ] ;;
  esac ;;
esac
EOF
    chmod +x "$work/bin/"*
    PATH=$work/bin:$PATH LOG=$work/log LEFT=$work/left OPEN='[]' BASE=$old DIGEST=$digest VERSION=45.20261215.3.0 GITHUB_REPOSITORY=o/r
    export PATH LOG LEFT OPEN BASE DIGEST VERSION GITHUB_REPOSITORY
    : >"$LOG"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  move() { sh "$root/scripts/ci/move-fedora-coreos.sh" "$@"; }

  It 'opens a pull request to each branch'
    When call move main release/0.6
    The status should be success
    The contents of file "$LOG" should include 'git/refs -f ref=refs/heads/fedora-coreos/main -f sha=at-main'
    The contents of file "$LOG" should include 'gh pr create --base main --head fedora-coreos/main --title Move Fedora CoreOS to 45.20261215.3.0'
    The contents of file "$LOG" should include 'git/refs -f ref=refs/heads/fedora-coreos/release/0.6 -f sha=at-release/0.6'
    The contents of file "$LOG" should include 'gh pr create --base release/0.6 --head fedora-coreos/release/0.6'
  End

  It 'commits the file with nothing but the base changed'
    committed() {
      move main
      jq -r '.variables.input | .expectedHeadOid, .branch.branchName, .fileChanges.additions[].path' "$LOG.commit"
      jq -r '.variables.input.fileChanges.additions[0].contents' "$LOG.commit" | base64 -d
    }
    When call committed
    The line 1 of output should equal 'at-main'
    The line 2 of output should equal 'fedora-coreos/main'
    The line 3 of output should equal 'image/Containerfile'
    The line 4 of output should equal '# base'
    The line 5 of output should equal "ARG BASE_IMAGE=$new"
    The line 6 of output should equal 'FROM ${BASE_IMAGE}'
    The lines of output should equal 6
  End

  It 'leaves a branch alone while its pull request is open, and goes on with the next'
    OPEN='[{"number":12,"isCrossRepository":false}]'
    When call move main release/0.6
    The status should be success
    The output should equal 'main: pull request #12 is open'
    The contents of file "$LOG" should not include 'heads/fedora-coreos/main'
    The contents of file "$LOG" should not include '--base main --head'
    The contents of file "$LOG" should include 'gh pr create --base release/0.6'
  End

  It 'is not stopped by a branch left over, nor by a pull request of a fork whose branch has the same name'
    : >"$LEFT"
    OPEN='[{"number":13,"isCrossRepository":true}]'
    When call move main
    The status should be success
    The contents of file "$LOG" should include 'gh pr create'
  End

  It 'does nothing when the branch has the newest'
    BASE=$new
    When call move main
    The status should be success
    The output should equal 'main: 45.20261215.3.0 is the newest'
    The contents of file "$LOG" should not include 'api'
  End

  Parameters:value '' unnamed
  It "changes nothing when the file cannot be read or names no base: '$1'"
    BASE=$1
    [ "$1" != unnamed ] || sed -i 's/ARG BASE_IMAGE/ARG OTHER/' "$work/bin/git"
    When call move main
    The status should be failure
    The error should be defined
    The contents of file "$LOG" should not include 'api'
  End

  Parameters
    45.20261215.2.0 # of the testing stream
    null            # no label
  End
  It "refuses an image that is no stable release: $1"
    VERSION=$1
    When call move main
    The status should be failure
    The error should include "'$1' is no stable release"
    The contents of file "$LOG" should equal ''
  End

  It 'finds the line that it changes in the real file, a version of the stable stream with its digest'
    When call grep -cxE 'ARG BASE_IMAGE=quay\.io/fedora/fedora-coreos:[0-9]+\.[0-9]{8}\.3\.[0-9]+@sha256:[0-9a-f]{64}' "$root/image/Containerfile"
    The output should equal 1
  End
End
