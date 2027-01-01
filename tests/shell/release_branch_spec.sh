#shellcheck shell=sh
# What a release is built from, and which tags it moves: scripts/ci/release-check.sh, moving-tags.sh and newest.sh.

Describe 'a release'
  scripts="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci"
  digest=$(printf '%064d' 0) commit=$(printf '%040d' 0)
  base=quay.io/fedora/fedora-coreos:45.1.2.3@sha256:$digest

  Describe 'takes the highest version'
    Parameters
      0.6.0      "0.6.0-rc.2 0.6.0 0.6.0-a.3"
      0.6.0-a.10 "0.6.0-a.9 0.6.0-a.10"
      0.6.0-b.1  "0.6.0-a.10 0.6.0-b.1"
      0.6.0-rc.1 "0.6.0-rc.1 0.6.0-b.12"
      0.7.0-a.1  "0.7.0-a.1 0.6.1"
      0.10.0     "0.10.0 0.9.3"
    End

    It "$1 of $2"
      # shellcheck disable=SC2086 # one argument per version
      When run sh "$scripts/newest.sh" $2
      The output should equal "$1"
    End
  End

  Describe 'moves a tag'
    # A stand-in skopeo: $NEXT and $STABLE are the versions that an image's tags name, and none is a tag that is not there.
    setup() {
      bin=$(mktemp -d)
      cat >"$bin/skopeo" <<'EOF'
#!/bin/sh
[ -z "$DOWN" ] || exit 1
for ref; do :; done
case "$1 $ref $*" in
'list-tags docker://r/andaru '*) printf '{"Tags":["next-old"%s%s]}' "${NEXT:+,\"next\"}" "${STABLE:+,\"stable\"}" ;;
'inspect docker://r/andaru:next '*' --config '*) printf '{"config":{"Labels":{"org.opencontainers.image.version":"%s"}}}' "$NEXT" ;;
'inspect docker://r/andaru:stable '*' --config '*) printf '{"config":{"Labels":{"org.opencontainers.image.version":"%s"}}}' "$STABLE" ;;
*) exit 2 ;;
esac
EOF
      chmod +x "$bin/skopeo"
    }
    cleanup() { rm -rf "$bin"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    moved() { env PATH="$bin:$PATH" NEXT="$NEXT" STABLE="$STABLE" DOWN="${DOWN:-}" sh "$scripts/moving-tags.sh" r/andaru "$@" 2>/dev/null; }

    Parameters
      'the first release'                ''         ''    0.6.0     'next stable ' next stable
      'a newer one'                      0.6.0      0.5.0 0.6.1     'next stable ' next stable
      'the same one again'               0.6.1      0.6.1 0.6.1     'next stable ' next stable
      'a fix beside a newer prerelease'  0.7.0-a.1  0.6.0 0.6.1     'stable '      next stable
      'a fix beside a newer release'     0.7.0      0.7.0 0.6.2     ''             next stable
      'a prerelease beside a newer one'  0.7.0-a.1  0.6.0 0.6.1-rc.1 ''            next
    End

    It "only forward: $1"
      NEXT=$2 STABLE=$3 version=$4 expected=$5
      shift 5
      When call moved "$version" "$@"
      The status should be success
      The output should equal "$(printf '%s\n' $expected)"
    End

    It 'not when the registry does not say what is there'
      failing() { env PATH="$bin:$PATH" DOWN=1 sh "$scripts/moving-tags.sh" r/andaru 0.6.0 next; }
      When run failing
      The status should be failure
      The output should equal ''
    End
  End

  Describe 'is built'
    # A repository whose release/0.6 has one commit more than main, with both pins; stand-ins for skopeo and gh say the stream and where the commit is.
    setup() {
      bin=$(mktemp -d)
      # As the real one, it refuses a name with both a tag and a digest.
      printf '#!/bin/sh\n[ "$*" = "inspect --retry-times 3 --config docker://%s" ] || exit 1\nprintf %s\n' "quay.io/fedora/fedora-coreos@${base#*@}" "'{\"config\":{\"Labels\":{\"com.coreos.stream\":\"'\"\$STREAM\"'\",\"org.opencontainers.image.version\":\"'\"\$FCOS\"'\"}}}'" >"$bin/skopeo"
      printf '#!/bin/sh\n[ "$*" = "api repos/pfBlockerNG/pfBlockerNG/compare/%s...devel --jq .status" ] || exit 1\necho "$DEVEL"\n' "$commit" >"$bin/gh"
      chmod +x "$bin/skopeo" "$bin/gh"
      repo=$bin/repo
      mkdir -p "$repo/image"
      cd "$repo" || return
      git init -q -b main .
      git config user.name t && git config user.email t@example.com && git config commit.gpgsign false
      pins "$base" refs/heads/devel
      pins "$base" "$commit"
      git update-ref refs/remotes/origin/main HEAD~1
      git update-ref refs/remotes/origin/release/0.6 HEAD
    }
    pins() {
      printf 'ARG BASE_IMAGE=%s\nFROM x\nARG PFBLOCKERNG_COMMIT=%b\n' "$1" "$2" >image/Containerfile
      git add . && git commit -qm pins
    }
    cleanup() { rm -rf "$bin"; }
    BeforeEach 'setup'
    AfterEach 'cleanup'
    check() { env PATH="$bin:$PATH" STREAM="${STREAM:-stable}" FCOS="${FCOS:-45.1.2.3}" DEVEL="${DEVEL:-ahead}" sh "$scripts/release-check.sh" "$@"; }

    It 'from its branch, with its pins'
      When run check 0.6.1 false
      The output should equal "pfBlockerNG $commit, $base"
    End

    It 'as a prerelease on any stream of Fedora CoreOS'
      STREAM=testing
      When run check 0.6.0-rc.1 true
      The output should equal "pfBlockerNG $commit, $base"
    End

    It 'but not as a release on another stream than stable'
      STREAM=testing
      When run check 0.6.0 false
      The status should be failure
      The stderr should include "is of 'testing'"
    End

    It 'but not from another version'\''s branch'
      When run check 0.7.0-a.1 true
      The status should be failure
      The stderr should include 'release/0.7, which does not exist'
    End

    It 'but not from a commit beside its branch'
      beside() { git commit -q --allow-empty -m beside && check 0.6.0 false; }
      When run beside
      The status should be failure
      The stderr should include 'this commit is not on it'
    End

    It 'but not from where its branch left main, which has no pin'
      on_main() { git checkout -q HEAD~1 && check 0.6.0 false; }
      When run on_main
      The status should be failure
      The stderr should include 'no full commit'
    End

    Describe 'but not on a pin that is none:'
      Parameters
        'a base without a digest' quay.io/fedora/fedora-coreos:45.1.2.3 "$commit" 'no version of Fedora CoreOS with its digest'
        'a base without a version' "quay.io/fedora/fedora-coreos:stable@${base#*@}" "$commit" 'no version of Fedora CoreOS with its digest'
        'a base from elsewhere' "quay.io/other/fedora-coreos:${base#*:}" "$commit" 'no version of Fedora CoreOS with its digest'
        'a short commit' "$base" 0123456 'no full commit'
        'a commit before the branch' "$base" "$commit\\nARG PFBLOCKERNG_COMMIT=refs/heads/devel" 'no full commit'
      End
      It "$1"
        pinned() {
          pins "$1" "$2"
          git update-ref refs/remotes/origin/release/0.6 HEAD
          check 0.6.0-a.1 true
        }
        When run pinned "$2" "$3"
        The status should be failure
        The stderr should include "$4"
      End
    End

    It 'but not on a commit that pfBlockerNG did not merge'
      DEVEL=diverged
      When run check 0.6.0-a.1 true
      The status should be failure
      The stderr should include "is not on pfBlockerNG's devel"
    End

    It 'but not on a digest of another version than the one it names'
      FCOS=44.1.2.3
      When run check 0.6.0-a.1 true
      The status should be failure
      The stderr should include "is that of '44.1.2.3'"
    End
  End
End
