# shellcheck shell=sh
Describe 'scripts/ci/pfblockerng-work.sh'
  setup() {
    root=$(pwd)
    script="$root/scripts/ci/pfblockerng-work.sh"
    work=$(mktemp -d)
    mkdir -p "$work/image"
  }
  cleanup() {
    rm -rf "$work"
  }
  run_commit() {
    (cd "$work" && sh "$script" --commit)
  }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'returns a pinned 40-hex commit without querying git'
    printf 'ARG PFBLOCKERNG_COMMIT=e920a58a020a1111222233334444555566667777\n' >"$work/image/Containerfile"
    When call run_commit
    The status should be success
    The output should equal 'e920a58a020a1111222233334444555566667777'
  End

  It 'fails when PFBLOCKERNG_COMMIT is missing'
    printf 'FROM scratch\n' >"$work/image/Containerfile"
    When call run_commit
    The status should be failure
    The stderr should include 'PFBLOCKERNG_COMMIT not found'
  End

  It 'fails when PFBLOCKERNG_COMMIT is neither a ref nor a 40-hex SHA'
    printf 'ARG PFBLOCKERNG_COMMIT=not-a-sha\n' >"$work/image/Containerfile"
    When call run_commit
    The status should be failure
    The stderr should include 'invalid commit'
  End
End
