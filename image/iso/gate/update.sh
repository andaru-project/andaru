#!/bin/sh
# The install gate's update step, on the installed box. gate.sh runs it as root on the serial console:
#   update.sh registry REPO ADDRESS   pulls of REPO, the repository the box tracks, go to the gate's registry at ADDRESS,
#                                     over HTTP, with the signatures beside the images; and the box checks for updates
#                                     only when asked, until its next boot
#   update.sh trust REPO              REPO's images must be signed with the gate's key (gate-update.pub, beside this
#                                     script), in place of Andaru's
# Both write to /etc, so that they hold after the update. What verifies an image, /etc/containers/policy.json, stays the
# image's own.
set -eu

cd "$(dirname "$0")"
repo=$2
case $1 in
registry)
	# A check of its own, up to 16 minutes after the boot, holds the lock that staging an update needs. The API refuses
	# to stage during one, but one that starts just after the API's 202 still fails the staging.
	systemctl stop andaru-update-check.timer andaru-update-check.service
	# In place of the file that names the Quay mirror: a second entry for REPO would not take its mirror away.
	cat >/etc/containers/registries.conf.d/50-andaru-mirror.conf <<CONF
[[registry]]
prefix = "$repo"
location = "$3/${repo##*/}"
insecure = true
CONF
	printf 'docker:\n  %s:\n    use-sigstore-attachments: true\n' "$3" >/etc/containers/registries.d/andaru-gate.yaml
	;;
trust)
	# The key that the policy names for REPO, or for the namespace it is in.
	key=$(jq -er --arg repo "$repo" '.transports.docker | (.[$repo] // .[$repo | sub("/[^/]*$"; "")])[0].keyPath' \
		/etc/containers/policy.json)
	[ -f "$key" ]
	cat gate-update.pub >"$key"
	;;
*)
	echo "usage: update.sh registry REPO ADDRESS | trust REPO" >&2
	exit 2
	;;
esac
