#shellcheck shell=sh
# image/rpm-licenses.sh puts back the license files that the package database names and the image lacks.

Describe 'the license files of Fedora packages'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/image/rpm-licenses.sh"
  setup() {
    work=$(mktemp -d)
    doc=$work/usr/share/doc
    mkdir -p "$work/bin" "$work/tmp" "$doc/present"
    echo 'of present' >"$doc/present/COPYING"
    cat >"$work/files" <<FILES
src-present-9-8.src.rpm x86_64 present-1-1.x86_64 digest-of-present-1-1.x86_64 $doc/present/COPYING
src-absent-9-8.src.rpm x86_64 absent-2-3.x86_64 digest-of-absent-2-3.x86_64 $doc/absent/a/COPYING
src-absent-9-8.src.rpm x86_64 absent-2-3.x86_64 digest-of-absent-2-3.x86_64 $doc/absent/b/COPYING
src-absent-9-8.src.rpm x86_64 absent-2-3.x86_64 digest-of-absent-2-3.x86_64 $doc/absent/README
src-other-9-8.src.rpm noarch other-4-5.noarch digest-of-other-4-5.noarch $doc/other-docs/LGPL
src-other-9-8.src.rpm noarch other-4-5.noarch digest-of-other-4-5.noarch $doc/other-docs/BSD
src-other-9-8.src.rpm noarch other-4-5.noarch digest-of-other-4-5.noarch $doc/other-docs/NOTICE.txt
src-other-9-8.src.rpm noarch other-4-5.noarch digest-of-other-4-5.noarch $work/usr/bin/licensecheck
FILES
    # Stand-ins: a downloaded package is a file with its own name, and holds each file as "<package> <path>".
    cat >"$work/bin/rpm" <<'RPM'
#!/bin/sh
case "$*" in
'-qa --qf [%{=SOURCERPM} %{=ARCH} %{=NVRA} %{=SHA256HEADER} %{FILENAMES}\n]') cat "$WORK/files" ;;
'-qp --nosignature --qf %{SHA256HEADER} '*) echo "digest-of-$(cat "$5")${OTHER:-}" ;;
*) exit 1 ;;
esac
RPM
    cat >"$work/bin/curl" <<'CURL'
#!/bin/sh
for url; do :; done
echo "$url" >>"$WORK/asked"
name=${url##*/}
echo "${name%.rpm}" >"$name"
CURL
    cat >"$work/bin/rpmkeys" <<'KEYS'
#!/bin/sh
[ "$1 $2" = '-K --nosignature' ] && [ -z "${DAMAGED:-}" ]
KEYS
    cat >"$work/bin/rpm2cpio" <<'CPIO'
#!/bin/sh
cat "$1"
CPIO
    cat >"$work/bin/cpio" <<'CPIO'
#!/bin/sh
[ "$1 $2" = '-idm --quiet' ] || exit 1
package=$(cat)
mkdir -p "${3%/*}"
[ -n "${EMPTY:-}" ] || echo "$package" >"$3"
CPIO
    chmod +x "$work/bin/"*
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  restore() { WORK="$work" TMPDIR="$work/tmp" PATH="$work/bin:$PATH" sh "$script"; }

  It 'puts each missing one back in its place, from that build of the package'
    restored() { restore && LC_ALL=C sort "$work/asked" && cd "$work/usr" && grep -r . | LC_ALL=C sort; }
    When call restored
    The output should equal "https://kojipkgs.fedoraproject.org/packages/src-absent/9/8/x86_64/absent-2-3.x86_64.rpm
https://kojipkgs.fedoraproject.org/packages/src-other/9/8/noarch/other-4-5.noarch.rpm
share/doc/absent/a/COPYING:absent-2-3.x86_64
share/doc/absent/b/COPYING:absent-2-3.x86_64
share/doc/other-docs/BSD:other-4-5.noarch
share/doc/other-docs/LGPL:other-4-5.noarch
share/doc/other-docs/NOTICE.txt:other-4-5.noarch
share/doc/present/COPYING:of present"
  End

  It 'fails when a package does not hold the file'
    export EMPTY=1
    When call restore
    The status should equal 1
    The stderr should include 'of absent-2-3.x86_64 is missing or empty'
  End

  It 'fails for a damaged package'
    export DAMAGED=1
    When call restore
    The status should equal 1
    The path "$doc/absent" should not be exist
  End

  It 'fails for a package that is not the installed one'
    export OTHER=1
    When call restore
    The status should equal 1
    The stderr should include "Koji's absent-2-3.x86_64 is not the installed one"
    The path "$doc/absent" should not be exist
  End

  It 'downloads nothing when no license file is missing'
    grep present "$work/files" >"$work/kept" && mv "$work/kept" "$work/files"
    When call restore
    The status should equal 0
    The path "$work/asked" should not be exist
  End
End
