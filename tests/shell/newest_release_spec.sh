#shellcheck shell=sh
# What the daily checks look at besides main: scripts/ci/release-branch.sh and scripts/ci/newest-releases.sh.

Describe 'the newest release'
  scripts="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci"
  # Stand-ins: git lists $HEADS, gh the tags $TAGS.
  setup() {
    bin=$(mktemp -d)
    cat >"$bin/git" <<'EOF'
#!/bin/sh
[ "$*" = 'ls-remote --heads origin refs/heads/release/*' ] || exit 2
[ -z "$DOWN" ] || exit 1
for h in $HEADS; do printf '0123\trefs/heads/%s\n' "$h"; done
EOF
    cat >"$bin/gh" <<'EOF'
#!/bin/sh
case "$*" in 'release list --exclude-drafts --limit 1000 '*) ;; *) exit 2 ;; esac
[ -z "$DOWN" ] || exit 1
for last; do :; done
printf '%s\n' $TAGS | jq -Rn '[inputs | select(. != "") | {tagName: .}]' | jq -r "$last"
EOF
    chmod +x "$bin/git" "$bin/gh"
    HEADS='' TAGS='' DOWN=''
    export HEADS TAGS DOWN
  }
  cleanup() { rm -rf "$bin"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  run_script() { env PATH="$bin:$PATH" sh "$scripts/$1"; }

  Describe 'branch'
    Parameters
      'release/0.6' 'release/0.6'
      'release/0.10 release/0.6 release/0.9' 'release/0.10'
      'release/0.6 release/0.6-notes release/x/0.9 release/x/refs/heads/release/0.9' 'release/0.6'
      '' ''
    End
    It "is '$2' of '$1'"
      HEADS=$1
      When call run_script release-branch.sh
      The status should be success
      The output should equal "$2"
    End
  End

  It 'branch fails when git does not answer'
    DOWN=1
    When run run_script release-branch.sh
    The status should be failure
  End

  Describe 'versions'
    Parameters
      'v0.5.0-a.5 v0.5.0-a.6' '0.5.0-a.6'
      'v0.6.0 v0.6.0-rc.1' '0.6.0'
      'v0.6.2 v0.7.0-a.1 v0.6.10' '0.7.0-a.1 0.6.10'
      'v0.6.1-rc.1 v0.7.0' '0.7.0'
    End
    It "are '$2' of '$1'"
      TAGS=$1
      When call run_script newest-releases.sh
      The status should be success
      The output should equal "$(printf '%s\n' $2)"
    End
  End

  It 'versions fail when there is no release'
    When run run_script newest-releases.sh
    The status should be failure
    The error should include 'there is no release'
  End

  It 'versions fail when GitHub does not answer'
    DOWN=1
    When run run_script newest-releases.sh
    The status should be failure
  End
End
