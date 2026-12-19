#!/bin/sh
# Prints every SELinux denial logged since START, on the installed box, and fails if there was one that counts.
#   denials.sh START...   (as root; START as ausearch -ts takes it: boot, or a date and a time)
# These do not count:
#   - the three a domain transition logs with the dontaudit rules off: whether the new program gets a secure
#     environment, signals and resource limits, never whether it runs;
#   - those of systemd's generators, which are Fedora's and run at every daemon reload: they probe for what is there,
#     such as the console, which belongs to whoever is logged in on it;
#   - bootc's probe of whether it may set a label the policy does not know, with a made-up one, which it repeats at each
#     check for an update, by a timer too.
set -eu

if denials=$(LC_ALL=C ausearch -i -m AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR -ts "$@" 2>&1); then
	printf 'SELinux denials:\n%s\n' "$denials" >&2
	if printf '%s\n' "$denials" | grep -E 'type=(USER_)?SELINUX_ERR|denied' |
		grep -Ev 'denied +\{ ((noatsecure|siginh|rlimitinh) )+\}| scontext=[^ ]*:systemd_[a-z]+_generator_t:' |
		grep -Ev 'denied +\{ mac_admin \} .* comm=chcon |op=setxattr invalid_context=[^ ]*:invalid_bootcinstall_testlabel_t:' |
		grep -q .; then
		exit 1
	fi
elif [ "$denials" != '<no matches>' ]; then
	echo "ausearch failed: $denials" >&2
	exit 1
fi
