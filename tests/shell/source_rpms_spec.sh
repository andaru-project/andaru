#shellcheck shell=sh
# scripts/ci/source-rpms.sh archives the source RPMs that the notices of a release name.

Describe 'the archive of source RPMs'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/scripts/ci/source-rpms.sh"
  koji=https://kojipkgs.fedoraproject.org/packages
  setup() {
    work=$(mktemp -d)
    mkdir "$work/bin" "$work/out" "$work/notices"
    printf 'Andaru: https://github.com/andaru-project/andaru\na-1-1.x86_64 %s/a/1/1/src/a-1-1.src.rpm\nb-1-1.x86_64 %s/a/1/1/src/a-1-1.src.rpm\n' "$koji" "$koji" >"$work/notices/x86_64.txt"
    printf 'a-1-1.aarch64 %s/a/1/1/src/a-1-1.src.rpm\nc-1-1.aarch64 %s/c/1/1/src/c-1-1.src.rpm\n' "$koji" "$koji" >"$work/notices/aarch64.txt"
    cat >"$work/bin/curl" <<'CURL'
#!/bin/sh
for url; do :; done
echo "$url" >>"$WORK/asked"
[ "${GONE:-}" != "${url##*/}" ] || exit 22
echo "source $url" >"${url##*/}"
CURL
    cat >"$work/bin/rpmkeys" <<'KEYS'
#!/bin/sh
[ "$1 $2" = '-K --nosignature' ] && [ -z "${DAMAGED:-}" ]
KEYS
    chmod +x "$work/bin/"*
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  archive() { WORK="$work" PATH="$work/bin:$PATH" sh "$script" "$work/out/s.tar" "$work/notices/x86_64.txt" "$work/notices/aarch64.txt"; }

  It 'fetches each source RPM once and packs them with the notices'
    packed() { archive && LC_ALL=C sort "$work/asked" && ls "$work/out" && cat "$work/out/s.tar."* | tar -t | LC_ALL=C sort; }
    When call packed
    The output should equal "$koji/a/1/1/src/a-1-1.src.rpm
$koji/c/1/1/src/c-1-1.src.rpm
s.tar.00
sources/
sources/a-1-1.src.rpm
sources/aarch64.txt
sources/c-1-1.src.rpm
sources/x86_64.txt"
  End

  It 'fails when Fedora has one no longer'
    export GONE=c-1-1.src.rpm
    When call archive
    The status should not equal 0
    The path "$work/out/s.tar.00" should not be exist
  End

  It 'fails for a damaged one'
    export DAMAGED=1
    When call archive
    The status should not equal 0
    The path "$work/out/s.tar.00" should not be exist
  End

  It 'fails for a notice that names no source RPM'
    echo none >"$work/notices/aarch64.txt"
    When call archive
    The status should equal 1
    The stderr should include 'aarch64.txt names no source RPM'
  End
End
