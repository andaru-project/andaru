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
"pr list") while [ "$1" != --jq ]; do shift; done; echo "$OPEN" | jq -r "$2" ;;
"api graphql") cat >"$LOG.commit" ;;
"api -X") case $3 in # LEFT: a branch is left over, which has to go before a new one can come
  DELETE) [ -e "$LEFT" ] && rm "$LEFT" ;;
  POST) [ ! -e "$LEFT" ] ;;
  esac ;;
esac
EOF
    chmod +x "$work/bin/git" "$work/bin/gh"
    PATH=$work/bin:$PATH LOG=$work/log OPEN='[]' LEFT=$work/left DEVEL="$new\trefs/heads/devel\n" GITHUB_REPOSITORY=o/r
    export PATH LOG OPEN LEFT DEVEL GITHUB_REPOSITORY
    : >"$LOG"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  move() { (cd "$work/repo" && sh "$root/scripts/ci/move-pfblockerng-pin.sh"); }

  It 'opens a pull request with the newest commit'
    When call move
    The status should be success
    The contents of file "$LOG" should include 'gh api -X POST repos/o/r/git/refs -f ref=refs/heads/pfblockerng-pin -f sha=base0'
    The contents of file "$LOG" should include 'gh pr create --base main --head pfblockerng-pin --title Move pfBlockerNG to 222222222222'
    The contents of file "$LOG" should include "compare/$old...$new"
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
    OPEN='[{"number":12,"isCrossRepository":false}]'
    When call move
    The status should be success
    The output should include '#12 is open'
    The lines of contents of file "$LOG" should equal 1
  End

  It 'is not stopped by a branch left over, nor by a pull request of a fork whose branch has the same name'
    : >"$LEFT"
    OPEN='[{"number":13,"isCrossRepository":true}]'
    When call move
    The status should be success
    The contents of file "$LOG" should include 'gh pr create'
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
