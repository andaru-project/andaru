#!/bin/sh
# Copies the license files of what Go links into programs to DIR/NAME@VERSION/: those of Go itself, for its library and
# runtime, and of each module that the programs' build information names, with the ones in its subfolders, which cover
# parts by others. Fails for one without a license at its top. It finds files by name: a notice that is only in a source
# file's header is not collected. Run it where the programs were built: the module list gives each module's folder, and
# that of its replacement.
#   go-licenses.sh DIR PROGRAM...
set -eu

out=${1:?folder}
shift

fail() {
	echo "go-licenses: $*" >&2
	exit 1
}
copy() { # copy NAME@VERSION FOLDER [FIND OPTION...]
	name=$1 from=$2
	shift 2
	[ -d "$from" ] || fail "$name is not in the module cache"
	[ -n "$(find "$from" -maxdepth 1 -type f -size +0 \( -iname 'licen[cs]e*' -o -iname 'copying*' \) ! -name '*.go')" ] ||
		fail "$name has no license file"
	mkdir -p "$out/$name"
	(cd "$from" && find . "$@" -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'patents*' \) \
		! -name '*.go' ! -path '*/testdata/*' ! -path './.github/*' -exec cp --parents --no-preserve=mode -t "$out/$name" {} +)
}

mkdir -p "$out"
out=$(cd "$out" && pwd)
linked=$(go version -m "$@") || fail "not every file is a Go program: $*"

copy "go@$(go env GOVERSION)" "$(go env GOROOT)" -maxdepth 1
for module in $(printf '%s\n' "$linked" | awk -F '\t' '$2 == "dep" { print $3 "@" $4 }' | sort -u); do
	copy "$module" "$(go list -m -f '{{.Dir}}' "${module%@*}")"
done
