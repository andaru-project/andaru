#shellcheck shell=sh
# scripts/ci/holes-issue.sh keeps one issue with the list of vulnerabilities.

Describe 'the issue with the list of vulnerabilities'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci/holes-issue.sh"

  # A stand-in gh: lists $ISSUES, prints every other call and, with a body, the file.
  setup() {
    bin=$(mktemp -d)
    cat >"$bin/gh" <<'EOF'
#!/bin/sh
case "$*" in
# Without --state all it would miss a closed one.
'issue list --author github-actions[bot] --state all '*) printf '%s' "$ISSUES"; exit "${LIST_STATUS:-0}" ;;
'issue list'*) exit 2 ;;
esac
echo "gh $1 $2 $3"
while [ $# -gt 0 ]; do
	[ "$1" != --body-file ] || cat "$2"
	shift
done
EOF
    chmod +x "$bin/gh"
    echo '| a hole |' >"$bin/holes"
    : >"$bin/none"
    RUN_URL=https://example.org/run ISSUES='[]'
    export RUN_URL ISSUES
  }
  cleanup() { rm -rf "$bin"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  issue() { # $1=state
    ISSUES="[{\"number\":8,\"title\":\"other\",\"state\":\"OPEN\"},{\"number\":7,\"title\":\"Known vulnerabilities in the newest release that have a fix\",\"state\":\"$1\"}]"
  }
  update() { env PATH="$bin:$PATH" sh "$script" "$bin/$1"; }

  It 'opens one with the list'
    When call update holes
    The line 1 of output should equal 'gh issue create --title'
    The output should include '| a hole |'
    The output should include 'https://example.org/run'
  End

  It 'updates the open one'
    issue OPEN
    When call update holes
    The line 1 of output should equal 'gh issue edit 7'
    The output should include '| a hole |'
  End

  It 'reopens the closed one'
    issue CLOSED
    When call update holes
    The line 1 of output should equal 'gh issue reopen 7'
    The line 2 of output should equal 'gh issue edit 7'
  End

  It 'closes it for an empty list'
    issue OPEN
    When call update none
    The output should equal 'gh issue close 7'
  End

  It 'does nothing for an empty list without an open one'
    issue CLOSED
    When call update none
    The status should equal 0
    The output should equal ''
  End

  It 'fails when the issues cannot be listed'
    ISSUES='' LIST_STATUS=1
    export LIST_STATUS
    When run update holes
    The status should equal 1
    The output should equal ''
  End

  It 'fails without the list'
    When run update nothing
    The status should equal 1
    The stderr should include 'no list'
  End
End
