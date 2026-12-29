#shellcheck shell=sh
# image/rpm-licenses.sh restores the license files that the package database names and the image lacks.

Describe 'the license files of Fedora packages'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/image/rpm-licenses.sh"
  setup() {
    work=$(mktemp -d)
    doc=$work/usr/share/doc
    mkdir -p "$work/bin" "$work/tmp" "$work/licenses" "$doc/present"
    echo 'of present' >"$doc/present/COPYING"
    cat >"$work/files" <<FILES
present present-1-1.x86_64 $doc/present/COPYING
absent absent-2-3.x86_64 $doc/absent/COPYING
absent absent-2-3.x86_64 $doc/absent/BSD_LICENSE
absent absent-2-3.x86_64 $doc/absent/README
other other-4-5.noarch $doc/other-docs/LGPL
other other-4-5.noarch $work/usr/bin/licensecheck
FILES
    # Stand-ins: a downloaded package is a file that names itself, and holds each file as "<package> <path>".
    cat >"$work/bin/rpm" <<'RPM'
#!/bin/sh
[ "$1 $2 $3" = '-qa --qf [%{=NAME} %{=NVRA} %{FILENAMES}\n]' ] && cat "$WORK/files"
RPM
    cat >"$work/bin/dnf" <<'DNF'
#!/bin/sh
[ "$1 $2 $3" = '-y download --destdir' ] || exit 1
dir=$4
shift 4
echo "$*" >"$WORK/asked"
for package; do echo "$package" >"$dir/$package.rpm"; done
DNF
    cat >"$work/bin/rpm2cpio" <<'CPIO'
#!/bin/sh
cat "$1"
CPIO
    cat >"$work/bin/cpio" <<'CPIO'
#!/bin/sh
[ "$1 $2 $3" = '-i --quiet --to-stdout' ] || exit 1
package=$(cat)
[ -n "${EMPTY:-}" ] || echo "$package $4"
CPIO
    chmod +x "$work/bin/"*
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  restore() { WORK="$work" TMPDIR="$work/tmp" PATH="$work/bin:$PATH" sh "$script" "$work/licenses"; }

  It 'writes each missing one to the folder of its package, from that version of the package'
    restored() { restore && cat "$work/asked" && cd "$work/licenses" && grep -r . | sed "s|$work||" | LC_ALL=C sort; }
    When call restored
    The output should equal "absent-2-3.x86_64 other-4-5.noarch
absent/BSD_LICENSE:absent-2-3.x86_64 ./usr/share/doc/absent/BSD_LICENSE
absent/COPYING:absent-2-3.x86_64 ./usr/share/doc/absent/COPYING
other/LGPL:other-4-5.noarch ./usr/share/doc/other-docs/LGPL"
  End

  It 'fails when a package does not hold the file'
    export EMPTY=1
    When call restore
    The status should equal 1
    The stderr should include 'absent-2-3.x86_64 does not hold'
  End

  It 'downloads nothing when no license file is missing'
    grep present "$work/files" >"$work/kept" && mv "$work/kept" "$work/files"
    When call restore
    The status should equal 0
    The path "$work/asked" should not be exist
  End
End
