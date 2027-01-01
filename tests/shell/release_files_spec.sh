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

# Prints the script of the step of release.yml's job JOB that has the line LINE.
step() { # JOB LINE
  awk -v job="  $1:" -v line="$2" '
    /^  [a-z-]+:$/ { in_job = $0 == job }
    /^      - / || /^  [a-z#]/ { if (found) exit; text = ""; run = 0 }
    in_job && index($0, line) { found = 1 }
    run { text = text $0 "\n" }
    /^        run: \|$/ { run = 1 }
    END { if (found) printf "%s", text }
  ' "${SHELLSPEC_PROJECT_ROOT:-$PWD}/.github/workflows/release.yml"
}

# The "Assemble and sign" steps of release.yml, run with programs that only write down how they were called.
Describe 'signing an image'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  sign() { # JOB [VARIABLE=DIGEST...]
    dir=$(mktemp -d) job=$1
    shift
    step "$job" 'id: sign' >"$dir/run"
    # shellcheck disable=SC2016 # the stub's own
    printf '#!/bin/sh\necho "${0##*/} $*" >>"%s/calls"\ncase "$*" in *--digestfile*) echo sha256:index >digest ;; esac\n' "$dir" >"$dir/podman"
    chmod +x "$dir/podman"
    cp "$dir/podman" "$dir/cosign"
    (cd "$dir" && env "$@" PATH="$dir:$PATH" IMAGE=andaru NETPLANE_IMAGE=netplane NETPLANE_HA_IMAGE=ha VERSION=1.2.3 \
      TOKEN=t GITHUB_ACTOR=a GITHUB_OUTPUT="$dir/out" sh "$dir/run") 2>"$dir/error"
    status=$?
    grep -E 'manifest add|cosign (sign|verify)' "$dir/calls" | sed 's/ --[^ ]*\( env:[^ ]*\| image\/[^ ]*\)\{0,1\}//g'
    cat "$dir/out" 2>/dev/null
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
cosign verify andaru@sha256:b
digest=sha256:index"
  End

  It "does the same for Netplane's two images"
    When call sign netplane-sign NETPLANE_AMD64=sha256:a NETPLANE_ARM64=sha256:b NETPLANE_HA_AMD64=sha256:c NETPLANE_HA_ARM64=sha256:d
    The output should equal "podman manifest add netplane:index docker://netplane@sha256:a
podman manifest add netplane:index docker://netplane@sha256:b
cosign sign netplane@sha256:index
cosign verify netplane@sha256:index
cosign verify netplane@sha256:a
cosign verify netplane@sha256:b
podman manifest add netplane-ha:index docker://ha@sha256:c
podman manifest add netplane-ha:index docker://ha@sha256:d
cosign sign ha@sha256:index
cosign verify ha@sha256:index
cosign verify ha@sha256:c
cosign verify ha@sha256:d
netplane=sha256:index
netplane-ha=sha256:index"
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

# The steps that take another job's files, with stand-ins for these and for the program each runs next.
Describe "a job that takes another job's files"
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}" version=1.2.3

  taken() { # JOB LINE PROGRAM [FILE]: says whether the step gets to PROGRAM, FILE being changed after its job made it.
    dir=$(mktemp -d)
    step "$1" "$2" >"$dir/run"
    (
      cd "$dir" || exit
      mkdir bin iso files
      for arch in x86_64 aarch64; do
        mkdir -p "notices/iso-notice-$arch" "files/iso-$arch" "files/iso-notice-$arch"
        echo "iso $arch" >"files/iso-$arch/andaru-$version-$arch.iso"
        echo "notice $arch" >"files/iso-notice-$arch/andaru-$version-$arch-SOURCES.txt"
        cp "files/iso-notice-$arch"/* "notices/iso-notice-$arch"
      done
      cp files/iso-x86_64/* iso
      for arch in amd64 arm64; do
        mkdir "files/netplane-bin-$arch"
        echo "$arch" >"files/netplane-bin-$arch/netplane-$version-linux-$arch"
        echo "licenses $arch" >"files/netplane-bin-$arch/netplane-$version-linux-$arch-licenses.tar.gz"
      done
      mkdir files/sources
      echo sources >"files/sources/andaru-$version-sources.tar.00"
      # As the jobs report them: names without folders.
      sha256sum files/*/* | sed 's#files/[^/]*/##' >all
    )
    case $1 in
    gate) sums=$(grep 'x86_64\.iso$' "$dir/all") ;;
    sources) sums=$(grep 'SOURCES\.txt$' "$dir/all") ;;
    *) sums=$(cat "$dir/all") ;;
    esac
    # A prerelease has no source archives.
    [ "${prerelease:-false}" = false ] || { rm -r "$dir/files/sources"; sums=$(grep -v sources "$dir/all"); }
    [ -z "${4:-}" ] || echo changed >"$dir/$4"
    printf '#!/bin/sh\necho reached >"%s/reached"\nexit 1\n' "$dir" >"$dir/bin/$3"
    chmod +x "$dir/bin/$3"
    (cd "$root" && env PATH="$dir/bin:$PATH" RUNNER_TEMP="$dir" GITHUB_WORKSPACE="$root" VERSION=$version PRERELEASE="${prerelease:-false}" FS=xfs \
      SUMS="$sums" sh "$dir/run") >/dev/null 2>"$dir/error"
    if [ -e "$dir/reached" ]; then echo reached; else grep -o 'not those that their jobs made' "$dir/error"; fi
    rm -rf "$dir"
  }

  It 'publishes a prerelease without source archives'
    prerelease=true
    When call taken publish 'name: Sum and sign' cosign
    The output should equal reached
  End

  Parameters
    gate    'name: Install and use the ISO'  sudo   iso/andaru-1.2.3-x86_64.iso
    sources 'id: archive'                    sudo   notices/iso-notice-aarch64/andaru-1.2.3-aarch64-SOURCES.txt
    publish 'name: Sum and sign'             cosign files/iso-aarch64/andaru-1.2.3-aarch64.iso
    publish 'name: Sum and sign'             cosign files/netplane-bin-amd64/netplane-1.2.3-linux-amd64
    publish 'name: Sum and sign'             cosign files/sources/andaru-1.2.3-sources.tar.00
  End

  It "goes on with what was made ($1)"
    When call taken "$1" "$2" "$3"
    The output should equal reached
  End

  It "stops at a changed file ($1, $4)"
    When call taken "$1" "$2" "$3" "$4"
    The output should equal 'not those that their jobs made'
  End
End

Describe 'an output of a job that runs once per architecture'
  # Prints each such output that the job of another architecture can set, too.
  shared() {
    grep -E '^      [a-z-]*(amd64|arm64|x86_64|aarch64): ' "${SHELLSPEC_PROJECT_ROOT:-$PWD}/.github/workflows/release.yml" |
      sed -E "/^ *[a-z-]*(amd64|arm64|x86_64|aarch64): \\$\{\{ matrix\.(arch|iso) == '\1' && /d"
  }

  It 'is set by the job of its architecture only'
    When call shared
    The output should equal ''
  End
End
