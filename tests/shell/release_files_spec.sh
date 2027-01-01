#shellcheck shell=sh
# A release signs and publishes only what the job that made it reported in its outputs (#1117).

Describe 'scripts/ci/check-files.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  files() {
    dir=$(mktemp -d)
    printf one >"$dir/a.iso"
    printf two >"$dir/b.txt"
    sums=$(cd "$dir" && sha256sum -- *)
  }
  clean() { rm -rf "$dir"; }
  Before files
  After clean
  check() { sh "$root/scripts/ci/check-files.sh" "$dir" "$1"; }

  It 'takes the files that were reported, in any order and with blank lines'
    first=$(printf '%s\n' "$sums" | head -1) last=$(printf '%s\n' "$sums" | tail -1)
    When call check "$(printf '\n%s\n\n%s' "$last" "$first")"
    The status should be success
  End

  It 'refuses another content'
    printf other >"$dir/a.iso"
    When call check "$sums"
    The status should equal 1
    The error should include 'not those that their jobs made'
  End

  It 'refuses a file without a sum'
    When call check "$(printf '%s\n' "$sums" | head -1)"
    The status should equal 1
    The error should include 'not those that their jobs made'
  End

  It 'refuses a sum without its file'
    rm "$dir/b.txt"
    When call check "$sums"
    The status should equal 1
    The error should include 'not those that their jobs made'
  End

  It 'refuses when nothing was reported'
    When call check ''
    The status should equal 1
    The error should include 'not those that their jobs made'
  End

  It 'refuses an empty folder without sums'
    rm "$dir/a.iso" "$dir/b.txt"
    When call check ''
    The status should not equal 0
    The error should be present
  End
End

# The "Assemble and sign" steps of release.yml, run with programs that only write down how they were called.
Describe 'signing an image'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  sign() { # JOB [VARIABLE=DIGEST...]
    dir=$(mktemp -d) job=$1
    shift
    awk -v job="  $job:" '/^  [a-z-]+:$/ { in_job = $0 == job } in_job && /^        id: sign$/ { step = 1 } step && /^(      - name|  [a-z#])/ { exit } run { print } step && /^        run: \|$/ { run = 1 }' \
      "$root/.github/workflows/release.yml" >"$dir/run"
    # shellcheck disable=SC2016 # the stub's own
    printf '#!/bin/sh\necho "${0##*/} $*" >>"%s/calls"\ncase "$*" in *--digestfile*) echo sha256:index >digest ;; esac\n' "$dir" >"$dir/podman"
    chmod +x "$dir/podman"
    cp "$dir/podman" "$dir/cosign"
    (cd "$dir" && env "$@" PATH="$dir:$PATH" IMAGE=andaru NETPLANE_IMAGE=netplane NETPLANE_HA_IMAGE=ha VERSION=1.2.3 \
      TOKEN=t GITHUB_ACTOR=a GITHUB_OUTPUT="$dir/out" sh "$dir/run") 2>"$dir/error"
    status=$?
    grep -E 'manifest add|cosign (sign|verify)' "$dir/calls" | sed 's/ --[^ ]*\( env:[^ ]*\| image\/[^ ]*\)\{0,1\}//g'
    rm -rf "$dir"
    return "$status"
  }

  It "puts the build jobs' digests into the index, and checks their signatures"
    When call sign sign AMD64=sha256:a ARM64=sha256:b
    The output should equal "podman manifest add andaru:index docker://andaru@sha256:a
podman manifest add andaru:index docker://andaru@sha256:b
cosign sign andaru@sha256:index
cosign verify andaru@sha256:index
cosign verify andaru@sha256:a
cosign verify andaru@sha256:b"
  End

  It "does the same for Netplane's two images"
    When call sign netplane-sign NETPLANE_AMD64=sha256:a NETPLANE_ARM64=sha256:b NETPLANE_HA_AMD64=sha256:c NETPLANE_HA_ARM64=sha256:d
    The line 1 of output should equal 'podman manifest add netplane:index docker://netplane@sha256:a'
    The line 2 of output should equal 'podman manifest add netplane:index docker://netplane@sha256:b'
    The line 7 of output should equal 'podman manifest add netplane-ha:index docker://ha@sha256:c'
    The line 8 of output should equal 'podman manifest add netplane-ha:index docker://ha@sha256:d'
    The line 12 of output should equal 'cosign verify ha@sha256:d'
  End

  Describe 'without a digest'
    Parameters
      sign          AMD64
      sign          ARM64
      netplane-sign NETPLANE_AMD64
      netplane-sign NETPLANE_ARM64
      netplane-sign NETPLANE_HA_AMD64
      netplane-sign NETPLANE_HA_ARM64
    End

    It "signs nothing ($1, $2)"
      When call sign "$1" AMD64=sha256:a ARM64=sha256:b NETPLANE_AMD64=sha256:a NETPLANE_ARM64=sha256:b \
        NETPLANE_HA_AMD64=sha256:c NETPLANE_HA_ARM64=sha256:d "$2="
      The status should not equal 0
      The output should not include 'cosign sign'
    End
  End
End
