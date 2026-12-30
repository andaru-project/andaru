#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# The Home Assistant add-on's entry point: its options in /data/options.json, its config in /config, if written yet.
set -eu

CFG="/config/netplane.yaml"
if [ -f /data/options.json ]; then
  OPT_CFG=$(sed -n 's/.*"config_file"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /data/options.json | head -n 1 || true)
  if [ -n "$OPT_CFG" ]; then
    CFG="$OPT_CFG"
  fi
fi

# Earlier versions kept what they had read from the devices here. The directory is the add-on's own, out of the user's
# reach, and goes into Home Assistant's backups. An add-on that cannot delete the files starts all the same.
rm -f /data/netplane.db /data/netplane.db-wal /data/netplane.db-shm || :

OPTS=""
if [ -f /data/options.json ]; then
  OPTS="--ha-options /data/options.json"
fi

if [ -f "$CFG" ]; then
  # shellcheck disable=SC2086
  exec /usr/bin/netplane serve $OPTS --config "$CFG" --listen :8099
fi

# shellcheck disable=SC2086
exec /usr/bin/netplane serve $OPTS --listen :8099
