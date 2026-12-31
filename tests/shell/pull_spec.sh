#shellcheck shell=sh
# scripts/ci/pull.sh with an engine that fails as often as the example says: one failed download must not fail CI, and
# a registry that stays away must fail it soon.

Describe 'scripts/ci/pull.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  setup() {
    work=$(mktemp -d) || return 1
    mkdir "$work/bin"
    # FAILS: how many pulls fail before one succeeds. HAVE: the image that is there already.
    cat >"$work/bin/podman" <<'EOF'
#!/bin/sh
case "$1 $2" in
"image inspect") [ "$3" = "${HAVE:-}" ]; exit ;;
esac
echo "$*" >>"$LOG"
[ "$(wc -l <"$LOG")" -gt "${FAILS:-0}" ]
EOF
    printf '#!/bin/sh\necho "sleep $1" >>"$SLEEPS"\n' >"$work/bin/sleep"
    chmod +x "$work/bin/podman" "$work/bin/sleep"
    PATH=$work/bin:$PATH LOG=$work/log SLEEPS=$work/sleeps
    export LOG SLEEPS
    : >"$LOG"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  pull() { sh "$root/scripts/ci/pull.sh" "$@"; }

  It 'pulls once when nothing fails'
    When call pull quay.io/a/b@sha256:1
    The status should be success
    The contents of file "$LOG" should equal 'pull -q quay.io/a/b@sha256:1'
    The path "$SLEEPS" should not be exist
  End

  It 'tries again after a failed download'
    export FAILS=3
    When call pull quay.io/a/b@sha256:1
    The status should be success
    The error should include 'pull.sh: quay.io/a/b@sha256:1: try 3 of 4 failed'
    The lines of contents of file "$LOG" should equal 4
    The lines of contents of file "$SLEEPS" should equal 3
  End

  It 'gives up after four tries, and does not go on to the next image'
    export FAILS=99
    When call pull quay.io/a/b@sha256:1 quay.io/c/d
    The status should be failure
    The error should include 'try 4 of 4 failed'
    The lines of contents of file "$LOG" should equal 4
    The contents of file "$LOG" should not include 'c/d'
    The line 1 of contents of file "$SLEEPS" should equal 'sleep 10'
    The line 3 of contents of file "$SLEEPS" should equal 'sleep 30'
    The lines of contents of file "$SLEEPS" should equal 3
  End

  It 'leaves an image alone that is there'
    export HAVE=quay.io/a/b
    When call pull quay.io/a/b quay.io/c/d
    The status should be success
    The contents of file "$LOG" should equal 'pull -q quay.io/c/d'
  End

  It 'uses docker when told to'
    mv "$work/bin/podman" "$work/bin/docker"
    export ENGINE=docker
    When call pull quay.io/a/b
    The status should be success
    The contents of file "$LOG" should equal 'pull -q quay.io/a/b'
  End

  # The real files: a base that is added, or named in another way, must be counted here.
  Context 'with a Containerfile'
    Parameters
      .github/ci/Containerfile 1 docker.io/library/alpine:
      image/Containerfile 3 quay.io/fedora/fedora-coreos:stable
      packaging/netplane/Containerfile 4 gcr.io/distroless/static-debian13:nonroot@sha256:
    End
    It "pulls every base image of $1"
      When call pull "$root/$1"
      The status should be success
      The lines of contents of file "$LOG" should equal "$2"
      The contents of file "$LOG" should include "pull -q $3"
    End
  End

  It 'fails for a Containerfile that names no image'
    echo 'FROM scratch' >"$work/Containerfile"
    When call pull "$work/Containerfile"
    The status should be failure
    The error should include 'names no image'
  End
End
