#shellcheck shell=sh
# image/sources.sh writes the notice that says where the source of each package in the image and on the ISO is.

Describe 'the notice of where the source is'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/image/sources.sh"
  koji=https://kojipkgs.fedoraproject.org/packages
  setup() {
    work=$(mktemp -d)
    mkdir "$work/bin"
    cat >"$work/image" <<'IMAGE'
kernel-7.3.6-300.fc45.x86_64 kernel-7.3.6-300.fc45.src.rpm
gpg-pubkey-1-2.(none) (none)
kea-hooks-1:3.0.2-1.fc45.x86_64 kea-3.0.2-1.fc45.src.rpm
IMAGE
    cat >"$work/base" <<'BASE'
kernel-7.3.6-300.fc45.x86_64 kernel-7.3.6-300.fc45.src.rpm
moby-engine-29.1-1.fc45.x86_64 moby-engine-29.1-1.fc45.src.rpm
BASE
    cat >"$work/bin/rpm" <<'RPM'
#!/bin/sh
db=image
[ "$1 $2" != '--dbpath /base' ] || { db=base; shift 2; }
[ "$*" = '-qa --qf %{NEVRA} %{SOURCERPM}\n' ] && cat "$WORK/$db"
RPM
    chmod +x "$work/bin/"*
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  notice() { WORK="$work" PATH="$work/bin:$PATH" sh "$script" "${1:-1.2.3}" /base; }

  It 'names the source RPM of each package of the image, and apart those only the ISO has'
    packages() { notice | grep -e "$koji" -e '^Only'; }
    When call packages
    The output should equal "kea-hooks-1:3.0.2-1.fc45.x86_64 $koji/kea/3.0.2/1.fc45/src/kea-3.0.2-1.fc45.src.rpm
kernel-7.3.6-300.fc45.x86_64 $koji/kernel/7.3.6/300.fc45/src/kernel-7.3.6-300.fc45.src.rpm
Only on the install ISO, in the live system that runs the installer:
moby-engine-29.1-1.fc45.x86_64 $koji/moby-engine/29.1/1.fc45/src/moby-engine-29.1-1.fc45.src.rpm"
  End

  Describe 'names the source of Andaru itself'
    Parameters
      1.2.3 /tree/v1.2.3
      1.2.3-rc.10 /tree/v1.2.3-rc.10
      v2026-12-29.1.c7ed67c /tree/c7ed67c
      0.0.0-dev ''
      0.0.0-pr12 ''
    End
    It "of version $1"
      andaru() { notice "$1" | grep '^Andaru: '; }
      When call andaru "$1"
      The output should equal "Andaru: https://github.com/andaru-project/andaru$2"
    End
  End

  It 'names nothing apart when the image has all of its base'
    cp "$work/image" "$work/base"
    When call notice
    The status should be success
    The output should end with 'in the live system that runs the installer:'
  End

  It 'fails for a package without a source RPM'
    echo 'odd-1-1.x86_64 (none)' >>"$work/image"
    When call notice
    The status should equal 1
    The output should be present
    The stderr should include 'odd-1-1.x86_64 names no source RPM'
  End

  Describe 'needs both databases'
    Parameters
      image
      base
    End
    It "fails without a package in the database of the $1"
      : >"$work/$1"
      When call notice
      The status should equal 1
      The output should be present
      The stderr should include 'no packages'
    End
  End
End
