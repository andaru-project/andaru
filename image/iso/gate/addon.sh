#!/bin/sh
# The install gate's add-on step, on the installed box (#470). gate.sh types it in as root over the serial console,
# with the gate's catalog (catalog/, beside it) and the key that catalog is signed with (gate.pub), and runs:
#   addon.sh setup   checks that SELinux is enforcing and auditd logs, makes the gate's catalog the engine's current
#                    one, trusted by the gate's key for as long as the box runs, restarts the engine on it, turns the
#                    policy's dontaudit rules off, and opens the window that check reads;
#   addon.sh check   prints every SELinux denial logged since setup opened its window, turns the dontaudit rules back
#                    on, and fails if there was one.
# Between the two, gate.sh installs the gate's add-on and previews it, which runs its render script in the sandbox.
set -eu

cd "$(dirname "$0")"
cache=/var/lib/andaru/addon-catalog
key=/usr/share/andaru/addon-catalog.pub

case ${1:-} in
setup)
	[ "$(getenforce)" = Enforcing ] || {
		echo "SELinux is $(getenforce), not enforcing" >&2
		exit 1
	}
	systemctl is-active --quiet auditd.service || {
		echo "auditd is not running: no denial would be logged" >&2
		exit 1
	}
	# Serial 1, the box's first catalog: it has never fetched one, having no network.
	rm -rf "$cache/1"
	mkdir -p "$cache"
	cp -R catalog "$cache/1"
	ln -sfn 1 "$cache/current"
	restorecon -R "$cache"
	# /usr is read-only: the gate's key takes the image's place until the box stops, labelled as the image's.
	chcon --reference="$key" gate.pub
	mount --bind gate.pub "$key"
	systemctl restart andaru-engine.service
	semodule -DB
	# ausearch reads -ts in the locale's date format.
	LC_ALL=C date '+%x %T' >since
	;;
check)
	# shellcheck disable=SC2046 # the date and the time, two arguments
	if denials=$(LC_ALL=C ausearch -i -m AVC,USER_AVC,SELINUX_ERR -ts $(cat since) 2>&1); then
		found=true
	elif [ "$denials" = '<no matches>' ]; then
		found=false
	else
		echo "ausearch failed: $denials" >&2
		found=error
	fi
	semodule -B
	umount "$key"
	case $found in
	false) ;;
	true)
		printf 'SELinux denials:\n%s\n' "$denials" >&2
		exit 1
		;;
	*) exit 1 ;;
	esac
	;;
*)
	echo "usage: addon.sh setup|check" >&2
	exit 2
	;;
esac
