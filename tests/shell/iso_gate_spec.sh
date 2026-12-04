#shellcheck shell=sh
# The release's install gate: when it runs (image/iso/gate/changed.sh) and what it reads from the console
# (image/iso/gate/gate.sh). The install itself needs QEMU with KVM; the release runs it.

Describe 'image/iso/gate/changed.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  setup() {
    repo=$(mktemp -d)
    git_fixture init -q "$repo"
    mkdir -p "$repo/image" "$repo/docs"
    commit docs/a v1
  }
  cleanup() { rm -rf "$repo"; }
  # commit FILE TEXT: commits FILE with TEXT.
  commit() {
    echo "$2" >"$repo/$1"
    git_fixture -C "$repo" add -A
    git_fixture -C "$repo" -c user.name=t -c user.email=t@example.com commit -qm "$2"
  }
  tag() { git_fixture -C "$repo" tag "$1"; }
  changed() { cd "$repo" && sh "$root/image/iso/gate/changed.sh"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'runs the gate for the first numbered release'
    commit image/a v2
    tag v0.1.0
    When call changed
    The output should equal true
  End
  It 'runs the gate when the first-boot path changed since the previous numbered release'
    tag v0.1.0
    commit image/a v2
    commit docs/a v3
    tag v0.2.0
    When call changed
    The output should equal true
  End
  It 'skips the gate when only other paths changed, counting prereleases as numbered releases'
    tag v0.1.0
    commit image/a v2
    tag v0.2.0-rc.1
    commit docs/a v3
    tag v0.2.0
    When call changed
    The output should equal false
  End
End

Describe 'image/iso/gate/gate.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  Include "$root/image/iso/gate/gate.sh"
  fp=AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89

  setup() {
    console=$(mktemp)
    # agetty's redraws, as the serial console carries them: control sequences and carriage returns.
    printf '\033[H\033[2JWeb interface: https://192.168.1.1:8443\r\n' >"$console"
    printf '\033[H\033[2J\033[1mWeb interface: https://192.168.1.1:8443\033[0m\r\nIts certificate'"'"'s SHA-256 fingerprint: %s\r\n' "$fp" >>"$console"
    printf 'The install settings run as change 1. Confirm it from the web interface before 10:22 UTC, or the box returns to its factory network.\r\n\r\nandaru login: ' >>"$console"
  }
  cleanup() { rm -f "$console"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'reads the URL the console shows'
    When call console_url "$console"
    The output should equal https://192.168.1.1:8443
  End
  It 'reads the fingerprint the console shows'
    When call console_fingerprint "$console"
    The output should equal "$fp"
  End
  It 'reads the change the install settings run as'
    When call console_change "$console"
    The output should equal 1
  End
  It 'reads no fingerprint from a truncated one'
    printf 'Its certificate'"'"'s SHA-256 fingerprint: AB:CD\r\n' >"$console"
    When call console_fingerprint "$console"
    The output should equal ''
  End
End
