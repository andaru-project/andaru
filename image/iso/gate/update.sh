#!/bin/sh
# The install gate's update step, on the installed box. gate.sh runs it as root on the serial console:
#   update.sh registry REPO ADDRESS   pulls of REPO, the repository the box tracks, go to the gate's registry at ADDRESS,
#                                     over HTTP, with the signatures beside the images; and the box checks for updates
#                                     only when asked, until its next boot
#   update.sh trust REPO              REPO's images must be signed with the gate's key (gate-update.pub, beside this
#                                     script), in place of Andaru's
#   update.sh passed COUNT            waits until the running image has passed its check, the COUNTth to do so, and what
#                                     its trial needed is gone
#   update.sh trial                   writes down as a trial what the box runs, once the engine has noted a service that
#                                     does not run, as it does for the trial of the next update
#   update.sh over                    ends that trial
#   update.sh before FS               leaves in the state what the failed update must not change
#   update.sh undone FS               the box came back from an update whose engine did not start: the update ran, and the
#                                     state is the one from before it
#   update.sh unstarted               the box came back from an update whose kernel panicked
# The first two write to /etc, so that they hold after the update. What verifies an image,
# /etc/containers/policy.json, stays the image's own.
set -eu

cd "$(dirname "$0")"
repo=${2:-}
updates=/var/lib/andaru-update
# settled: waits until the snapshots that no trial names are deleted.
settled() {
	while [ -n "$(find $updates -mindepth 1 -maxdepth 1 \( -name 'snapshot*' -o -name 'gone.*' \))" ]; do sleep 2; done
}
uncounted() {
	counter=$(grub2-editenv /boot/grub2/grubenv list) # not into a pipe, which would hide a failure
	echo "$counter"
	case $counter in *andaru_starts*) return 1 ;; esac
}
# The box's own check for updates, up to 16 minutes after a boot, holds the lock that staging an update needs. The API
# refuses to stage during one, but one that starts just after the API's 202 still fails the staging.
no_check() { systemctl stop andaru-update-check.timer andaru-update-check.service; }
case $1 in
registry)
	no_check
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
passed)
	until /usr/libexec/andaru-update-state passed; do sleep 2; done
	settled
	cat $updates/record.json
	# An image that cannot end the boot loader's count would be sent back by it after some starts.
	uncounted
	jq -e --argjson count "$2" '(.passed | length) == $count and .trial == null and .failed == null' $updates/record.json
	;;
trial)
	# A real trial of a healthy box ends too soon to be looked at.
	systemctl stop prometheus-node-exporter
	until jq -e 'any(.faults[]; .check == "service" and .target == "prometheus-node-exporter.service")' $updates/baseline.json; do sleep 2; done
	systemctl start prometheus-node-exporter
	cp $updates/record.json $updates/record.gate
	jq '.trial = {from: .passed[0], image: .passed[1], snapshot: "gate", boots: 1}' $updates/record.gate >$updates/record.json
	;;
over)
	mv $updates/record.gate $updates/record.json
	;;
before)
	no_check
	echo before >/var/lib/andaru/gate
	# On btrfs, what a process of an add-on may make in its storage.
	if [ "$2" = btrfs ]; then
		btrfs subvolume create /var/lib/andaru/gate-subvolume
		echo before >/var/lib/andaru/gate-subvolume/file
		btrfs property set -ts /var/lib/andaru/gate-subvolume ro true
	fi
	;;
undone)
	settled
	no_check # for the update after this one
	cat $updates/record.json
	jq -e '.trial == null and .failed.why == "checks" and .failed.reverted and any(.failed.checks[]; .check == "engine")' $updates/record.json
	[ -e /var/gate-broken ]
	[ "$(cat /var/lib/andaru/gate)" = before ]
	[ "$2" != btrfs ] || [ "$(cat /var/lib/andaru/gate-subvolume/file)" = before ]
	;;
unstarted)
	no_check # it could take the lock from the factory reset too
	cat $updates/record.json
	jq -e '.trial == null and .failed.why == "start" and .failed.reverted' $updates/record.json
	# The box's own arguments, by which it restarted, and the image that runs as the first entry.
	grep -qw panic=10 /proc/cmdline
	ostree admin status --json | jq -e '.deployments[0].booted'
	uncounted
	;;
*)
	echo "usage: update.sh registry REPO ADDRESS | trust REPO | passed COUNT | trial | over | before FS | undone FS | unstarted" >&2
	exit 2
	;;
esac
