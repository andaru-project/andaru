#shellcheck shell=sh
# scripts/ci/sbom.sh writes an image's SBOM with the npm packages of the web interface, and fails when a kind is missing.

Describe 'the SBOM of an image'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci/sbom.sh"

  # A stand-in syft: writes $IMAGE for the image and $WEB for the lock file.
  setup() {
    bin=$(mktemp -d)
    cat >"$bin/syft" <<'EOF'
#!/bin/sh
for out; do :; done
out=${out#cyclonedx-json=}
[ "$SYFT_FILE_METADATA_SELECTION" = none ] || exit 1
case "$1 $2" in
'registry:image@sha256:1 --select-catalogers=-linux-kernel-cataloger') printf '%s' "$IMAGE" >"$out" ;;
'file:web/package-lock.json -o') printf '%s' "$WEB" >"$out" ;;
*) exit 1 ;;
esac
EOF
    chmod +x "$bin/syft"
    IMAGE='{"bomFormat":"CycloneDX","components":[{"purl":"pkg:rpm/fedora/runc@1"},{"purl":"pkg:golang/stdlib@1"}]}'
    WEB='{"components":[{"type":"file","name":"package-lock.json"},{"purl":"pkg:npm/react@1"}]}'
    export IMAGE WEB
  }
  cleanup() { rm -rf "$bin"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  sbom() { env PATH="$bin:$PATH" sh "$script" "$1" "$bin/sbom.json" && jq -r '.bomFormat, .components[].purl' "$bin/sbom.json"; }

  It 'has the packages of the distribution, the Go modules and the npm packages'
    When call sbom image@sha256:1
    The output should equal 'CycloneDX
pkg:rpm/fedora/runc@1
pkg:golang/stdlib@1
pkg:npm/react@1'
  End

  It 'fails when the image cannot be read'
    When run sbom other
    The status should equal 1
    The path "$bin/sbom.json" should not be exist
  End

  It 'fails without packages of the distribution'
    IMAGE='{"components":[{"purl":"pkg:golang/stdlib@1"}]}'
    When run sbom image@sha256:1
    The status should equal 1
    The stderr should include 'no (rpm|deb) packages'
  End

  It 'fails without Go modules'
    IMAGE='{"components":[{"purl":"pkg:deb/debian/tzdata@1"}]}'
    When run sbom image@sha256:1
    The status should equal 1
    The stderr should include 'no golang packages'
  End

  It 'fails without npm packages in the lock file, even when the image has some'
    IMAGE='{"components":[{"purl":"pkg:rpm/fedora/runc@1"},{"purl":"pkg:golang/stdlib@1"},{"purl":"pkg:npm/other@1"}]}'
    WEB='{"bomFormat":"CycloneDX"}' # as Syft writes it when it finds nothing
    When run sbom image@sha256:1
    The status should equal 1
    The stderr should include 'web/package-lock.json: no npm packages'
    The path "$bin/sbom.json" should not be exist
  End
End
