# shellcheck shell=sh
Describe 'scripts/ci/pfblockerng-work.sh'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci/pfblockerng-work.sh"

  setup() {
    work=$(mktemp -d)
    mkdir -p "$work/image" "$work/bin"
  }
  cleanup() {
    rm -rf "$work"
  }
  run_script() {
    (cd "$work" && PATH="$work/bin:$PATH" sh "$script" "$@")
  }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'returns a pinned 40-hex commit without querying git'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
echo "git should not be called" >&2
exit 99
EOF
    chmod +x "$work/bin/git"
    printf '# ARG PFBLOCKERNG_COMMIT=0000000000000000000000000000000000000000\nARG PFBLOCKERNG_COMMIT=e920a58a020a1111222233334444555566667777\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be success
    The output should equal 'e920a58a020a1111222233334444555566667777'
  End

  It 'resolves a branch ref via git ls-remote'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/heads/other\n'
printf '1111222233334444555566667777888899990000\trefs/heads/devel\n'
EOF
    chmod +x "$work/bin/git"
    printf 'ARG PFBLOCKERNG_COMMIT=refs/heads/devel\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be success
    The output should equal '1111222233334444555566667777888899990000'
  End

  It 'peels an annotated tag ref to its commit SHA'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/tags/v1.0\n'
printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\trefs/tags/v1.0^{}\n'
EOF
    chmod +x "$work/bin/git"
    printf 'ARG PFBLOCKERNG_COMMIT=refs/tags/v1.0\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be success
    The output should equal 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
  End

  It 'rejects glob patterns in refs/*'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/heads/devel\n'
EOF
    chmod +x "$work/bin/git"
    printf 'ARG PFBLOCKERNG_COMMIT=refs/*\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be failure
    The stderr should include 'invalid commit'
  End

  It 'fails when git ls-remote fails'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
echo "fatal: remote unreachable" >&2
exit 128
EOF
    chmod +x "$work/bin/git"
    printf 'ARG PFBLOCKERNG_COMMIT=refs/heads/devel\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be failure
    The stderr should include 'remote unreachable'
  End

  It 'fails when PFBLOCKERNG_COMMIT is missing'
    printf 'FROM scratch\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be failure
    The stderr should include 'PFBLOCKERNG_COMMIT not found'
  End

  It 'fails when PFBLOCKERNG_COMMIT is short or non-hex'
    printf 'ARG PFBLOCKERNG_COMMIT=e920a58a020a111122223333444455556666777\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be failure
    The stderr should include 'invalid commit'
  End

  It 'fails when PFBLOCKERNG_COMMIT has 40 non-hex characters'
    printf 'ARG PFBLOCKERNG_COMMIT=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n' >"$work/image/Containerfile"
    When call run_script --commit
    The status should be failure
    The stderr should include 'invalid commit'
  End

  It 'rejects missing arguments without calling git'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
echo "git should not be called" >&2
exit 99
EOF
    chmod +x "$work/bin/git"
    printf 'ARG PFBLOCKERNG_COMMIT=refs/heads/devel\n' >"$work/image/Containerfile"
    When call run_script
    The status should be failure
    The stderr should include 'usage:'
  End

  It 'rejects flag-like arguments without calling git'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
echo "git should not be called" >&2
exit 99
EOF
    chmod +x "$work/bin/git"
    printf 'ARG PFBLOCKERNG_COMMIT=refs/heads/devel\n' >"$work/image/Containerfile"
    When call run_script --help
    The status should be failure
    The stderr should include 'invalid directory'
  End

  It 'refuses an existing DIR without deleting its contents'
    mkdir -p "$work/existing"
    printf 'keep\n' >"$work/existing/sentinel"
    printf 'ARG PFBLOCKERNG_COMMIT=e920a58a020a1111222233334444555566667777\n' >"$work/image/Containerfile"
    When call run_script "$work/existing"
    The status should be failure
    The stderr should include 'already exists'
    The contents of file "$work/existing/sentinel" should equal 'keep'
  End

  It 'canonicalizes a relative DIR, clears inherited GIT_DIR, fetches the commit, and runs go work init'
    cat <<'EOF' >"$work/bin/git"
#!/bin/sh
printf 'GIT_DIR=%s %s\n' "${GIT_DIR:-}" "$*" >>"$PWD/git.log"
EOF
    cat <<'EOF' >"$work/bin/go"
#!/bin/sh
printf 'GOWORK=%s %s\n' "$GOWORK" "$*" >"$PWD/go.log"
EOF
    chmod +x "$work/bin/git" "$work/bin/go"
    printf 'ARG PFBLOCKERNG_COMMIT=e920a58a020a1111222233334444555566667777\n' >"$work/image/Containerfile"
    run_with_git_dir() {
      GIT_DIR=/nonexistent/caller.git run_script ./rel-work
    }
    When call run_with_git_dir
    The status should be success
    The output should equal "$work/rel-work/go.work"
    The contents of file "$work/git.log" should include 'GIT_DIR= -C'
    The contents of file "$work/git.log" should include 'fetch -q --depth 1 https://github.com/pfBlockerNG/pfBlockerNG.git e920a58a020a1111222233334444555566667777'
    The contents of file "$work/git.log" should include 'checkout -q FETCH_HEAD'
    The contents of file "$work/go.log" should equal "GOWORK=$work/rel-work/go.work work init $work $work/rel-work/src/go"
  End
End
