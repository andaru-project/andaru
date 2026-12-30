#!/bin/sh
# The box's side of the gate's factory reset step (gate.sh), in the new installation: the old one is deleted, with what
# gate.sh left in its /var, /etc and log, and the box came up as at a first boot.
set -eu

check() {
	[ "$2" = "$3" ] || {
		echo "$1: $2, not $3" >&2
		exit 1
	}
}
# The engine starts the deletion once the install seed is confirmed; the stateroot goes last.
until [ "$(find /sysroot/ostree/deploy -mindepth 1 -maxdepth 1 | wc -l)" -eq 1 ]; do sleep 2; done
check deployments "$(ostree admin status --json | jq '.deployments | length')" 1
check kernels "$(find /boot/ostree -mindepth 1 -maxdepth 1 | wc -l)" 1
check "files of the old installation" "$(find /var /etc -xdev -name gate-old)" ''
check "log entries of the old installation" "$(journalctl --quiet --grep='^gate-old$' || :)" ''
check "failed units" "$(systemctl --failed --no-legend --plain)" ''
check "the daily update check" "$(systemctl is-enabled andaru-update-check.timer) $(systemctl is-active andaru-update-check.timer)" 'enabled active'
check "the restart after a kernel panic" "$(grep -ow 'panic=[0-9]*' /proc/cmdline)" panic=10
check SELinux "$(getenforce)" Enforcing
sh denials.sh boot
