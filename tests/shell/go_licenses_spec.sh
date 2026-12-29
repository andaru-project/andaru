#shellcheck shell=sh
# image/go-licenses.sh copies the license files of Go and of each module linked into a program.

Describe 'the licenses of Go modules'
  script="${SHELLSPEC_PROJECT_ROOT:-$PWD}/image/go-licenses.sh"
  setup() {
    work=$(mktemp -d)
    mkdir -p "$work/bin" "$work/goroot" "$work/a/json" "$work/a/testdata" "$work/b"
    echo 'of Go' >"$work/goroot/LICENSE"
    echo 'of a' >"$work/a/LICENSE.md"
    echo 'notice of a' >"$work/a/NOTICE"
    echo 'of a/json' >"$work/a/json/LICENSE"
    echo 'of a test' >"$work/a/testdata/LICENSE"
    echo 'package a' >"$work/a/license.go"
    echo 'notice of a/json' >"$work/a/json/NOTICE"
    # As the module cache has them.
    chmod 0555 "$work/a/json"
    echo 'of b' >"$work/b/COPYING"
    # A stand-in go: two programs, of which both link example.org/a and one links example.org/b, which is replaced.
    cat >"$work/bin/go" <<'GO'
#!/bin/sh
case "$1 $2" in
'env GOROOT') echo "$WORK/goroot" ;;
'env GOVERSION') echo go1.2.3 ;;
'version -m')
	shift 2
	for program; do
		[ "$program" != text ] || exit 1
		printf '%s: go1.2.3\n\tpath\texample.org/%s\n\tmod\texample.org/main\t(devel)\n' "$program" "$program"
		printf '\tdep\texample.org/a\tv1.0.0\th1:x=\n'
		[ "$program" = one ] || printf '\tdep\texample.org/b\tv2.0.0\n\t=>\texample.org/fork\tv2.0.1\th1:x=\n'
	done
	;;
'list -m')
	case "$4 $5" in
	'{{.Dir}} example.org/a') echo "$WORK/a" ;;
	'{{.Dir}} example.org/b') echo "$WORK/b" ;;
	*) exit 1 ;;
	esac
	;;
*) exit 1 ;;
esac
GO
    chmod +x "$work/bin/go"
  }
  cleanup() { chmod -R u+w "$work" && rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  collect() { WORK="$work" PATH="$work/bin:$PATH" sh "$script" "$work/out" "$@"; }

  It 'copies the license files of Go and of every module the programs link'
    copied() { collect one two && cd "$work/out" && find . -type f | LC_ALL=C sort; }
    When call copied
    The output should equal "./example.org/a@v1.0.0/LICENSE.md
./example.org/a@v1.0.0/NOTICE
./example.org/a@v1.0.0/json/LICENSE
./example.org/a@v1.0.0/json/NOTICE
./example.org/b@v2.0.0/COPYING
./go@go1.2.3/LICENSE"
  End

  It 'fails for a module without a license of its own'
    rm "$work/a/LICENSE.md"
    When call collect one
    The status should equal 1
    The stderr should include 'example.org/a@v1.0.0 has no license file'
  End

  It 'fails for a module whose license is empty'
    : >"$work/a/LICENSE.md"
    When call collect one
    The status should equal 1
    The stderr should include 'example.org/a@v1.0.0 has no license file'
  End

  It 'fails for a file that is no Go program'
    When call collect one text
    The status should equal 1
    The stderr should include 'not every file is a Go program'
  End
End
