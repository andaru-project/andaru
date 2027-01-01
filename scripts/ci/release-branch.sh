#!/bin/sh
# Prints the newest release branch of origin, release/X.Y, or nothing when there is none. Other names there do not count.
set -eu
heads=$(git ls-remote --heads origin 'refs/heads/release/*')
printf '%s\n' "$heads" | sed -En 's|^[0-9a-f]+\trefs/heads/(release/[0-9]+\.[0-9]+)$|\1|p' | LC_ALL=C sort -V | tail -n 1
