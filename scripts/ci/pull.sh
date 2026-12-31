#!/bin/sh
# Pulls images before a job uses them, and tries again when a download fails: a registry does now and then, and the
# podman of GitHub's runners gave up at the first such error (#973). What then uses an image finds it, so a build itself
# runs once and a real failure still shows at once.
#   pull.sh IMAGE|CONTAINERFILE...   (ENGINE=docker to use docker instead of podman)
# A Containerfile, named by its path, stands for the images its FROM lines and its BASE_IMAGE name.
set -eu

engine=${ENGINE:-podman}

pull() {
	"$engine" image inspect "$1" >/dev/null 2>&1 && return
	for try in 1 2 3 4; do
		"$engine" pull -q "$1" >/dev/null && return
		echo "pull.sh: $1: try $try of 4 failed" >&2
		[ "$try" = 4 ] || sleep $((try * 10))
	done
	return 1
}

for arg; do
	if [ -f "$arg" ]; then
		images=$(sed -nE 's/^(FROM |ARG BASE_IMAGE=)([^ $]+\/[^ ]+).*/\2/p' "$arg")
		[ -n "$images" ] || { echo "pull.sh: $arg names no image" >&2; exit 1; }
	else
		images=$arg
	fi
	for image in $images; do
		pull "$image" || exit
	done
done
