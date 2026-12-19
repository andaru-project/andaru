#!/bin/sh
# The box's side of the gate's factory reset step (gate.sh): no log from before the reset is left, and the journals log
# again. Only a booted box runs journald, with its files open, its namespaces and the enforcing policy.
#   logs.sh old   before the reset: logs an entry in the main journal and in the firewall log's journal
#   logs.sh new   after it: no file holds those entries, new ones reach both journals, and SELinux
#                 has denied nothing since the reset emptied the audit log (denials.sh, beside it)
set -eu

entry=gate-log-$1
logger "$entry"
systemd-run --quiet --wait -p LogNamespace=firewall echo "$entry"
for namespace in '' firewall; do
	journalctl --namespace="$namespace" --sync
	journalctl --namespace="$namespace" --quiet --grep="^$entry\$" | grep "$entry"
done
if [ "$1" = new ] && grep -rlsa gate-log-old /var/log /run/log /var/lib/rsyslog; then
	echo "these files still hold the entry from before the reset"
	exit 1
fi
[ "$(getenforce)" = Enforcing ]
if [ "$1" = new ]; then sh denials.sh boot; fi
