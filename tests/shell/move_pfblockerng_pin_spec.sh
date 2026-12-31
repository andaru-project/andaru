#shellcheck shell=sh
# scripts/ci/move-pfblockerng-pin.sh with a git and a gh that keep what they were asked. The commit itself is GitHub's
# work (createCommitOnBranch signs it, which main requires), so what counts here is what the script sends.

Describe 'scripts/ci/move-pfblockerng-pin.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  old=1111111111111111111111111111111111111111
  new=2222222222222222222222222222222222222222

  setup() {
    work=$(mktemp -d) || return 1
    mkdir -p "$work/bin" "$work/repo/image"
    printf 'FROM golang AS pfblockerng\nARG PFBLOCKERNG_COMMIT=%s\nWORKDIR /src\n' "$old" >"$work/repo/image/Containerfile"
    cat >"$work/bin/git" <<'EOF'
#!/bin/sh
case $1 in
ls-remote) printf '%b' "$DEVEL" ;;
rev-parse) echo base0 ;;
*) exit 9 ;;
esac
EOF
    cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
echo "gh $*" >>"$LOG"
case "$1 $2" in
"pr list") printf '%s' "$OPEN" ;;
"api graphql") cat >"$LOG.commit" ;;
"api -X") [ "$3" != DELETE ] ;; # no branch is left over
esac
EOF
    chmod +x "$work/bin/git" "$work/bin/gh"
    PATH=$work/bin:$PATH LOG=$work/log OPEN='' DEVEL="$new\trefs/heads/devel\n" GITHUB_REPOSITORY=o/r
    export PATH LOG OPEN DEVEL GITHUB_REPOSITORY
    : >"$LOG"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  last() { tail -n 1 "$LOG"; }
  move() { (cd "$work/repo" && sh "$root/scripts/ci/move-pfblockerng-pin.sh"); }

  It 'opens a pull request with the newest commit, and starts its CI'
    When call move
    The status should be success
    The contents of file "$LOG" should include 'gh api -X POST repos/o/r/git/refs -f ref=refs/heads/pfblockerng-pin -f sha=base0'
    The contents of file "$LOG" should include 'gh pr create --base main --head pfblockerng-pin --title Move pfBlockerNG to 222222222222'
    The contents of file "$LOG" should include "compare/$old...$new"
    # The last call: before the pull request exists, its page would not show the run.
    The result of function last should equal 'gh workflow run ci.yml --ref pfblockerng-pin'
  End

  It 'commits the file with nothing but the pin changed'
    committed() {
      move >/dev/null
      jq -r '.variables.input | .expectedHeadOid, .branch.branchName, .fileChanges.additions[].path' "$LOG.commit"
      jq -r '.variables.input.fileChanges.additions[0].contents' "$LOG.commit" | base64 -d
    }
    When call committed
    The line 1 of output should equal 'base0'
    The line 2 of output should equal 'pfblockerng-pin'
    The line 3 of output should equal 'image/Containerfile'
    The line 4 of output should equal 'FROM golang AS pfblockerng'
    The line 5 of output should equal "ARG PFBLOCKERNG_COMMIT=$new"
    The line 6 of output should equal 'WORKDIR /src'
    The lines of output should equal 6
  End

  It 'does nothing while its pull request is open'
    OPEN=12
    When call move
    The status should be success
    The output should include '#12 is open'
    The lines of contents of file "$LOG" should equal 1
  End

  It 'does nothing when the pin is the newest commit'
    DEVEL="$old\trefs/heads/devel\n"
    When call move
    The status should be success
    The output should include 'is the newest'
    The lines of contents of file "$LOG" should equal 1
  End

  Parameters
    ''
    'not a commit\n'
  End
  It "fails when GitHub names no commit: '$1'"
    DEVEL=$1
    When call move
    The status should be failure
    The error should include 'no commit'
    The contents of file "$LOG" should not include 'api'
  End
End
