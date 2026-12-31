#shellcheck shell=sh
# The install ISO's Ignition render (image/iso/render.sh), with butane replaced by a stub that keeps the filled-in
# dest.bu: the installed box must track its channel's moving tag, never its own version tag, which never moves (#534).

Describe 'image/iso/render.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  setup() {
    work=$(mktemp -d)
    mkdir "$work/bin"
    cat >"$work/bin/podman" <<'EOF'
#!/bin/sh
case " $* " in
" image inspect "*) exit 1 ;;
" pull "*) echo "$*" >"$FAKE_PULLED"; exit ;;
*" --files-dir "*) cat >/dev/null ;;
*) cat >"$FAKE_DEST" ;;
esac
echo '{}'
EOF
    chmod +x "$work/bin/podman"
    PATH=$work/bin:$PATH
    export FAKE_DEST="$work/dest.bu" FAKE_PULLED="$work/pulled"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  render() { sh "$root/image/iso/render.sh" ghcr.io/andaru-project/andaru-nightly "$1" ttyS0 "$work/live.ign"; }

  It 'refuses a version tag, which never moves'
    When call render v2026-12-05.2.b4b3213
    The status should be failure
    The error should equal 'render.sh: bad tag: v2026-12-05.2.b4b3213'
    The path "$work/dest.bu" should not be exist
  End

  Parameters
    stable
    next
    nightly
  End
  It "targets the moving tag $1"
    When call render "$1"
    The status should be success
    The contents of file "$work/dest.bu" should include "--target-imgref ostree-image-signed:docker://ghcr.io/andaru-project/andaru-nightly:$1'"
    # Pulled on its own first, with retries: butane's download failed CI more than any other (#973).
    The contents of file "$work/pulled" should start with 'pull -q quay.io/coreos/butane@sha256:'
  End
End

Describe 'image/iso/check-ign.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  It 'refuses a version tag before it reads the config'
    When run sh "$root/image/iso/check-ign.sh" /nonexistent ghcr.io/andaru-project/andaru 1.2.3 ttyS0
    The status should be failure
    The error should equal 'check-ign: 1.2.3 is not a moving tag (stable, next or nightly)'
  End
End
