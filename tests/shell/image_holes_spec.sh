#shellcheck shell=sh
# scripts/ci/image-holes.sh lists the fixable vulnerabilities of images, and fails when it could not check one.

Describe 'the list of vulnerabilities of released images'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci/image-holes.sh"

  # A stand-in grype: a scan gives $FOUND and $PACKAGES, the data has the provider $PROVIDER as of $CAPTURED, and Fedora 45
  # and Alpine 3.24.
  setup() {
    bin=$(mktemp -d)
    cat >"$bin/grype" <<'EOF'
#!/bin/sh
case "$*" in
'db update') exit "${UPDATE:-0}" ;;
'db providers -o json')
	printf '[{"name":"%s","dateCaptured":"%s"},' "$PROVIDER" "$CAPTURED"
	echo '{"name":"github","dateCaptured":"2999-01-01T00:00:00Z"},{"name":"govulndb","dateCaptured":"2999-01-01T00:00:00.5Z"}]'
	;;
'db search -q --distro fedora@45 '* | 'db search -q --distro alpine@3.24 '*) echo '[]' ;;
'db search '*) echo 'OS not present' >&2; exit 1 ;;
'-q registry:'*)
	[ "${2#registry:}" != missing ] || exit 1
	for arg; do
		case $arg in
		json=*) printf '%s' "$FOUND" >"${arg#json=}" ;;
		cyclonedx-json=*) printf '%s' "$PACKAGES" >"${arg#cyclonedx-json=}" ;;
		esac
	done
	;;
*) exit 2 ;;
esac
EOF
    chmod +x "$bin/grype"
    PROVIDER=fedora CAPTURED=2999-01-01T00:00:00.123456Z
    PACKAGES='{"components":[{"type":"file"},{"purl":"pkg:rpm/fedora/runc@1"},{"purl":"pkg:golang/stdlib@1"}]}'
    found fedora 45
    export PROVIDER CAPTURED PACKAGES FOUND
  }
  cleanup() { rm -rf "$bin"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  found() { # $1=distribution $2=release $3...=matches
    FOUND="{\"distro\":{\"name\":\"$1\",\"version\":\"$2\"},\"matches\":["
    shift 2
    separator=
    for match; do
      FOUND="$FOUND$separator$match"
      separator=,
    done
    FOUND="$FOUND]}"
  }
  match() { # $1=type $2=package $3=path $4=severity $5=vulnerability $6=advisory, if any
    printf '{"artifact":{"type":"%s","name":"%s","version":"1","locations":[{"path":"%s"}]},' "$1" "$2" "$3"
    printf '"vulnerability":{"id":"%s","severity":"%s","dataSource":"https://example.org/%s",' "$5" "$4" "$5"
    printf '"fix":{"versions":["2"]},"advisories":[%s]}}' "${6:+{\"id\":\"$6\",\"link\":\"https://example.org/$6\"\}}"
  }
  scan() { env PATH="$bin:$PATH" sh "$script" "${1-image:1}"; }

  It 'gives an advisory one row, with all its packages and its highest severity'
    found fedora 45 "$(match rpm libs /rpmdb High CVE-1 FEDORA-1)" "$(match rpm tools /rpmdb Critical CVE-2 FEDORA-1)"
    When call scan
    The status should equal 0
    The output should include '`image:1`: 1'
    The output should include '| `libs`, `tools` | `1` | `2` | [FEDORA-1](https://example.org/FEDORA-1) | Critical |'
  End

  It 'lists Go modules of the own programs, not those of Fedora'\''s packages'
    found fedora 45 "$(match go-module stdlib /usr/bin/andaru-web High GO-1)" "$(match go-module stdlib /usr/bin/podman High GO-2)" \
      "$(match go-module stdlib /usr/lib/pfblockerng/bin/pfb-core High GO-3)"
    When call scan
    The output should include '| `stdlib` in `/usr/bin/andaru-web` |'
    The output should include '[GO-3](https://pkg.go.dev/vuln/GO-3)'
    The output should not include 'GO-2'
  End

  It 'lists what has no rating, and nothing below high'
    found fedora 45 "$(match rpm a /rpmdb Unknown CVE-1 FEDORA-1)" "$(match rpm b /rpmdb Medium CVE-2 FEDORA-2)"
    When call scan
    The output should include 'FEDORA-1'
    The output should not include 'FEDORA-2'
  End

  It 'links the source of a vulnerability without an advisory'
    found alpine 3.24.4 "$(match apk zlib /apk High CVE-1)"
    PACKAGES='{"components":[{"purl":"pkg:apk/alpine/zlib@1"},{"purl":"pkg:golang/stdlib@1"}]}' PROVIDER=alpine
    When call scan
    The output should include '[CVE-1](https://example.org/CVE-1)'
  End

  It 'prints nothing for an image without vulnerabilities'
    When call scan
    The status should equal 0
    The output should equal ''
  End

  It 'fails when the image cannot be pulled'
    When run scan missing
    The status should equal 1
  End

  It 'fails when the data cannot be fetched'
    export UPDATE=1
    When run scan
    The status should equal 1
  End

  It 'fails for a release of the distribution that the data does not have'
    found fedora 46
    When run scan
    The status should equal 1
    The stderr should include 'no advisories for its distribution: fedora 46'
  End

  It 'fails for an unknown distribution'
    FOUND='{"distro":{},"matches":[]}'
    When run scan
    The status should equal 1
    The stderr should include 'no advisories for its distribution: unknown'
  End

  It 'fails when the advisories are old'
    CAPTURED=2001-01-01T00:00:00Z
    When run scan
    The status should equal 1
    The stderr should include 'missing or older than a week'
  End

  It 'fails when the data has no advisories of the distribution'
    PROVIDER=debian
    When run scan
    The status should equal 1
    The stderr should include 'missing or older than a week'
  End

  It 'fails when it finds no package database in the image'
    PACKAGES='{"components":[{"purl":"pkg:golang/stdlib@1"}]}'
    When run scan
    The status should equal 1
    The stderr should include 'found no (rpm|deb|apk) packages'
  End

  It 'fails without an image'
    When run sh "$script"
    The status should equal 1
    The stderr should include 'name an image'
  End
End
