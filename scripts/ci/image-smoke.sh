#!/bin/sh
# Checks a built Andaru image as a container, without booting it: its version, its packages, its unit states,
# its SELinux labels, its os-release and its signature policy. Booting it is the install gate's job
# (image/iso/gate/gate.sh). Run it from the repository root; SIGNED_NAMESPACE, COSIGN_PUB and MIRROR_NAMESPACE name a
# lab build's overrides.
#   image-smoke.sh IMAGE VERSION   (ENGINE=docker to use docker instead of podman)
set -eu

image=${1:?image}
version=${2:?version}
engine=${ENGINE:-podman}

fail() {
	echo "image-smoke: $*" >&2
	exit 1
}
# The signature policy and both keys, byte for byte as the repository has them: which key a scope trusts is the whole
# of the image's update security. tests/shell/policy_check_spec.sh holds the repository's policy to its meaning.
check_file() {
	"$engine" run --rm "$image" cat "$1" | cmp -s - "$2" || fail "$1 differs from $2"
}
rendered=$(mktemp)
trap 'rm -f "$rendered"' EXIT
mirror=${MIRROR_NAMESPACE-quay.io/andaru-project}
[ "${SIGNED_NAMESPACE:-ghcr.io/andaru-project}" = ghcr.io/andaru-project ] || mirror=
sed "s|@NAMESPACE@|${SIGNED_NAMESPACE:-ghcr.io/andaru-project}|" image/signing/policy.json >"$rendered"
if [ -n "$mirror" ]; then
	sed -i "s|@MIRROR@|$mirror|" "$rendered"
else
	# Without the mirror its scopes go, as the Containerfile drops them.
	policy=$(jq --indent 4 '.transports.docker |= with_entries(select(.key | startswith("@MIRROR@") | not))' "$rendered")
	printf '%s\n' "$policy" >"$rendered"
fi
check_file /etc/containers/policy.json "$rendered"
check_file /etc/pki/containers/andaru.pub "${COSIGN_PUB:-image/cosign.pub}"
# The mirror of the andaru and andaru-nightly repositories: only for ghcr.io/andaru-project, and absent when
# MIRROR_NAMESPACE is set empty.
if [ -n "$mirror" ]; then
	sed -e "s|@NAMESPACE@|ghcr.io/andaru-project|" -e "s|@MIRROR@|$mirror|" image/signing/andaru-mirror.conf >"$rendered"
	check_file /etc/containers/registries.conf.d/50-andaru-mirror.conf "$rendered"
	sed "s|@MIRROR@|$mirror|" image/signing/andaru-mirror.yaml >"$rendered"
	check_file /etc/containers/registries.d/andaru-mirror.yaml "$rendered"
else
	left=$("$engine" run --rm "$image" sh -c 'ls /etc/containers/registries.conf.d/50-andaru-mirror.conf \
		/etc/containers/registries.d/andaru-mirror.yaml 2>/dev/null; true') || fail "the image does not run"
	[ -z "$left" ] || fail "a mirror is configured: $left"
fi
check_file /etc/pki/containers/andaru-nightly.pub image/cosign-nightly.pub

# pfBlockerNG's Core takes the settings that Andaru makes (the golden file of internal/pfblockerng), asked as the engine
# asks it: as root without capabilities, with the settings in force on descriptor 3. It exits with 1 when it refuses them.
jq '.projections | map_values(.values)' internal/pfblockerng/testdata/settings.json >"$rendered"
checked=$("$engine" run --rm -i --cap-drop=all "$image" sh -c '
	echo "{}" >/tmp/none
	exec /usr/lib/pfblockerng/bin/pfb-core --check-settings --current-settings /dev/fd/3 3</tmp/none
' <"$rendered") || fail "pfBlockerNG's Core refuses Andaru's settings: $checked"
for set in pfB_Abuse_v4 pfB_Abuse_v6 pfB_Deny_Aggregated_v4 pfB_Deny_Aggregated_v6; do
	printf '%s' "$checked" | jq -e --arg set "$set" 'any(.sets[]; .name == $set)' >/dev/null || fail "pfBlockerNG's Core names no set $set"
done

# The image says which commit of pfBlockerNG it holds, as its label does, and Core was built from that one.
# shellcheck disable=SC2016 # this script runs inside the image
commit=$("$engine" run --rm --cap-drop=all "$image" sh -c '
	commit=$(cat /usr/lib/pfblockerng/COMMIT) && [ ${#commit} = 40 ] && grep -aqF "$commit" /usr/lib/pfblockerng/bin/pfb-core && echo "$commit"
') || fail "the image does not name the commit that pfBlockerNG's Core was built from"
label=$("$engine" image inspect --format '{{index .Config.Labels "andaru.pfblockerng"}}' "$image")
[ "$label" = "$commit" ] || fail "the label of pfBlockerNG's commit is '$label', not '$commit'"

label=$("$engine" image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")
[ "$label" = "$version" ] || fail "version label is '$label', not '$version'"

# Podman reads its storage only where it may mount: a run of its own, privileged.
storage=$("$engine" run --rm --privileged "$image" podman info --format '{{.Store.GraphRoot}} {{.Store.GraphDriverName}}') || fail "podman info failed"
[ "$storage" = "/var/lib/andaru/containers/storage overlay" ] || fail "the storage of Podman is $storage"

# shellcheck disable=SC2016 # this script runs inside the image, with VERSION from its environment
"$engine" run --rm -e VERSION="$version" "$image" sh -eu -c '
fail() { echo "image-smoke: $*" >&2; exit 1; }
grep -aqF "$VERSION" /usr/bin/andaru || fail "andaru was not built as $VERSION"
for p in systemd-networkd kea kea-hooks unbound ppp openvpn qemu-guest-agent iputils traceroute git-core openssh-clients; do
	rpm -q --quiet "$p" || fail "$p is not installed"
done
# The checkers an apply runs on its files before it places them (internal/generation/preflight.go).
for t in /usr/sbin/nft /usr/sbin/kea-dhcp4 /usr/sbin/kea-dhcp6 /usr/sbin/unbound-checkconf /usr/sbin/sshd /usr/sbin/rsyslogd \
	/usr/bin/systemd-analyze /usr/libexec/podman/quadlet; do
	[ -x "$t" ] || fail "$t, which checks a configuration before an apply places it, is missing"
done
grep -qxF "net.ipv4.conf.all.ignore_routes_with_linkdown = 1" /usr/lib/sysctl.d/50-andaru-carrier.conf ||
	fail "routes through a link without carrier are used"
grep -q "^u andaru-diag " /usr/lib/sysusers.d/andaru.conf || fail "andaru-diag, the user diagnostics run as, is not declared"
grep -q "^g andaru-services " /usr/lib/sysusers.d/andaru.conf || fail "andaru-services, the group of the services bus socket, is not declared"
grep -q "^m andaru-outbound andaru-services" /usr/lib/sysusers.d/andaru.conf || fail "andaru-outbound is not in andaru-services"
# The console account admin (#535): sysusers makes it, in wheel, which sudo lets administer; andaru realize
# console-password gives it a password with chpasswd, the hash on standard input: the installer fixture hash.
systemd-sysusers >/dev/null 2>&1 || fail "systemd-sysusers failed"
id -u andaru-netplane >/dev/null || fail "andaru-netplane, the user that reads other devices, is missing"
id -u andaru-firewall-log >/dev/null || fail "andaru-firewall-log, the user that writes the firewall log, is missing"
# The directory of the relay socket: the engine, root without capabilities, reaches it only through the group.
systemd-tmpfiles --create --prefix=/run/andaru-relay || fail "systemd-tmpfiles failed for /run/andaru-relay"
[ "$(stat -c "%a %U %G" /run/andaru-relay)" = "2750 andaru-outbound root" ] ||
	fail "/run/andaru-relay is $(stat -c "%a %U %G" /run/andaru-relay)"
id -nG admin | grep -qw wheel || fail "admin is not in wheel"
sudo -l -U admin | grep -qF "(ALL) ALL" || fail "wheel cannot administer with sudo"
echo "\$6\$rounds=500000\$qTzkW4jn36Xn2mkG\$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/" |
	/usr/bin/andaru realize console-password || fail "andaru realize console-password failed"
getent shadow admin | grep -q "^admin:\\\$6\\\$rounds=500000\\\$qTzkW4jn36Xn2mkG\\\$" || fail "admin has not the console password given"
getent shadow root | grep -q "^root:[!*]" || fail "root is not locked"
for p in moby-engine containerd; do
	! rpm -q --quiet "$p" || fail "$p is installed"
done
# Files Fedora CoreOS removes from systemd and grub2-tools; an upgrade of either brings them back. The efi.automount
# of systemd-gpt-auto-generator then fails on every boot (#83).
for f in /usr/lib/systemd/system-generators/systemd-gpt-auto-generator \
	/usr/lib/systemd/system/sysinit.target.wants/systemd-firstboot.service /etc/grub.d/08_fallback_counting; do
	[ ! -e "$f" ] || fail "$f is back: systemd or grub2-tools was upgraded"
done
# File capabilities, which rechunk.sh writes anew with every layer: shadow-utils gives these two theirs.
getcap /usr/bin/newuidmap | grep -q "cap_setuid=ep" || fail "/usr/bin/newuidmap lost its file capabilities"
getcap /usr/bin/newgidmap | grep -q "cap_setgid=ep" || fail "/usr/bin/newgidmap lost its file capabilities"
# os-release names Andaru and keeps what Fedora CoreOS tools and the ISO build read. OSTREE_VERSION is read by sourcing
# the file in a subshell: the base quotes it, and its VERSION would replace ours.
for l in NAME=\"Andaru\" VARIANT=\"Andaru\" ID=fedora VARIANT_ID=coreos; do
	grep -qxF "$l" /usr/lib/os-release || fail "os-release lacks $l"
done
build=$(. /usr/lib/os-release && echo "${OSTREE_VERSION:-}")
# The third field names the stream the ISO build fetches the live ISO from: 3 stable, 2 testing, 1 next.
echo "$build" | grep -Eqx "[0-9]+\.[0-9]{8}\.[1-3]\.[0-9]+" || fail "os-release OSTREE_VERSION is \"$build\""
grep -qxF "PRETTY_NAME=\"Andaru $VERSION (Fedora CoreOS $build)\"" /usr/lib/os-release ||
	fail "os-release $(grep ^PRETTY_NAME= /usr/lib/os-release)"
state() {
	got=$(systemctl is-enabled "$1" 2>/dev/null || true)
	[ "$got" = "$2" ] || fail "$1 is $got, not $2"
}
for u in systemd-networkd.service andaru-engine.service andaru-outbound.service andaru-netplane.socket andaru-firewall-log.service andaru-network-boot.service andaru-update-state.service andaru-update-trial.service andaru-update-arm.service andaru-rule-counters-shutdown.service andaru-rule-counters.timer \
	andaru-web.service andaru-leases.path andaru-prefixes.path andaru-prefixes.timer andaru-update-check.timer kea-dhcp4.service kea-dhcp6.service unbound.service \
	pfblockerng-core.service pfblockerng-outpost.service; do
	state "$u" enabled
done
# Nothing downloads or installs image updates automatically; andaru-update-check.timer checks metadata only.
for u in sshd.service zincati.service bootc-fetch-apply-updates.timer rpm-ostreed-automatic.timer; do
	state "$u" disabled
done
for u in NetworkManager.service NetworkManager-wait-online.service systemd-networkd-wait-online.service unbound-keygen.service; do
	state "$u" masked
done
command -v bootc >/dev/null && command -v jq >/dev/null || fail "the install cleanup needs bootc and jq"
# First boot applies presets to every unit; the states above must survive that.
systemctl preset-all --preset-mode=enable-only >/dev/null 2>&1 || fail "presets do not apply"
for u in sshd.service zincati.service bootc-fetch-apply-updates.timer rpm-ostreed-automatic.timer; do
	state "$u" disabled
done
for u in systemd-networkd-wait-online.service unbound-keygen.service; do
	state "$u" masked
done
# The way back from a failed update is a shell script, which must not fail for a missing tool.
u=/usr/libexec/andaru-update-state
matchpathcon "$u" | grep -q ":bin_t:" || fail "$u is $(matchpathcon "$u")"
command -v btrfs >/dev/null && command -v flock >/dev/null && command -v ostree >/dev/null && command -v grub2-editenv >/dev/null ||
	fail "$u lacks btrfs, flock, ostree or grub2-editenv"
grub2-script-check /usr/share/andaru/grub-custom.cfg || fail "GRUB cannot read the counter of the starts"
grep -q custom.cfg /usr/lib/bootupd/grub2-static/configs.d/41_custom.cfg || fail "GRUB reads no custom.cfg"
mv --help | grep -q -e --exchange || fail "mv has no --exchange"
# /var is mounted by the generator, before the var.mount that ostree writes.
g=/usr/lib/systemd/system-generators/andaru-var-generator
mkdir /tmp/early
echo "ostree=/ostree/boot.0/andaru-2/0123abcd/0" >/tmp/cmdline
ANDARU_CMDLINE=/tmp/cmdline "$g" /tmp/normal /tmp/early /tmp/late || fail "$g failed"
grep -qx "Options=X-mount.subdir=andaru-2" /tmp/early/var.mount || fail "$g mounts no /var"
matchpathcon "$g" | grep -q ":systemd_generic_generator_exec_t:" || fail "$g is $(matchpathcon "$g")"
# All state is in /var/lib/andaru, through which other users pass and which they cannot list: the storage of rootful Podman
# too, with the labels of its usual place.
systemd-tmpfiles --create --prefix=/var/lib/andaru || fail "systemd-tmpfiles failed for /var/lib/andaru"
[ "$(stat -c "%a %U %G" /var/lib/andaru)" = "711 root root" ] || fail "/var/lib/andaru is $(stat -c "%a %U %G" /var/lib/andaru)"
# As Podman makes its storage itself: its database and the files of the containers are for root alone.
for d in /var/lib/andaru/containers /var/lib/andaru/containers/storage; do
	[ "$(stat -c "%a %U %G" "$d")" = "700 root root" ] || fail "$d is $(stat -c "%a %U %G" "$d")"
done
for f in "" /storage/overlay/x /storage/overlay-images/x; do
	[ "$(matchpathcon -n "/var/lib/andaru/containers$f")" = "$(matchpathcon -n "/var/lib/containers$f")" ] ||
		fail "/var/lib/andaru/containers$f is $(matchpathcon -n "/var/lib/andaru/containers$f")"
done
for f in /run/andaru-unbound/andaru.conf /run/andaru-leases/leases.conf; do
	matchpathcon "$f" | grep -q ":named_conf_t:" || fail "$f would not be readable by Unbound: $(matchpathcon "$f")"
done
# sshd (sshd_t) reads its configuration and the admin keys as etc_t.
for f in /run/andaru-ssh/sshd_config /run/andaru-ssh/authorized_keys; do
	matchpathcon "$f" | grep -q ":etc_t:" || fail "$f would not be readable by sshd: $(matchpathcon "$f")"
done
systemctl cat sshd.service | grep -qxF "ExecStart=/usr/sbin/sshd -D -f /run/andaru-ssh/sshd_config \$OPTIONS" ||
	fail "sshd.service does not run on the configuration Andaru renders"
# A restart for a changed address keeps the open sessions.
systemctl cat sshd.service | grep -qxF "KillMode=process" || fail "a restart of sshd.service ends its sessions"
matchpathcon /run/andaru-ppp/pp0.options | grep -q ":pppd_etc_t:" ||
	fail "PPPoE options would not be readable by pppd: $(matchpathcon /run/andaru-ppp/pp0.options)"
# Kea runs confined as dhcpd_t (#544): systemd enters it by the label of its binaries, and Kea reads and writes only
# paths with these labels.
for l in /usr/sbin/kea-dhcp4:dhcpd_exec_t /usr/sbin/kea-dhcp6:dhcpd_exec_t /usr/bin/kea-lfc:dhcpd_exec_t \
	/run/andaru-kea:dhcp_etc_t /run/andaru-kea/kea-dhcp4.conf:dhcp_etc_t /var/lib/kea/kea-leases4.csv:dhcpd_state_t \
	/run/kea/kea4-ctrl-socket:dhcpd_var_run_t; do
	matchpathcon "${l%%:*}" | grep -q ":${l#*:}:" || fail "Kea would not run confined: $(matchpathcon "${l%%:*}")"
done
# The rules that let systemd enter dhcpd_t under NoNewPrivileges and Kea create its control sockets: the build fails
# without the types, but not without these.
(cd /tmp && semodule -c -E dhcp -E andaru >/dev/null 2>&1) || fail "the dhcp or andaru policy module is not installed"
for r in "(typetransition initrc_domain dhcpd_exec_t process dhcpd_t)" "(allow init_t dhcpd_t (process2 (nnp_transition)))" \
	"(allow dhcpd_t dhcpd_var_run_t (sock_file (create getattr unlink)))"; do
	cat /tmp/dhcp.cil /tmp/andaru.cil | grep -qF "$r" || fail "the policy lacks $r: Kea would not run confined"
done
# The OpenVPN units set NoNewPrivileges too (#620): without this openvpn runs as init_t and cannot open its TUN device.
grep -qF "(allow init_t openvpn_t (process2 (nnp_transition)))" /tmp/andaru.cil ||
	fail "the policy lacks the nnp_transition into openvpn_t: OpenVPN would not start"
# The daemons facing the LAN run sandboxed (#543): their units load, and each scores at most 3.0 in
# systemd-analyze security, where the Fedora units alone score over 9.
# --recursive-errors=no fails on a misspelled directive too, which plain verify only warns about.
systemd-analyze verify --man=no --recursive-errors=no unbound.service kea-dhcp4.service kea-dhcp6.service ||
	fail "the Unbound or Kea units do not load cleanly"
scores=$(systemd-analyze security --offline=yes --threshold=30 --no-pager unbound.service kea-dhcp4.service kea-dhcp6.service 2>&1) ||
	fail "Unbound or Kea is not sandboxed: $(echo "$scores" | grep Overall)"
# The score leaves room to lose a setting or two; these each unit must keep.
hardened="[\"NoNewPrivileges\", \"ProtectSystem\", \"ProtectHome\", \"PrivateTmp\", \"PrivateDevices\", \"MemoryDenyWriteExecute\",
	\"LockPersonality\", \"RestrictNamespaces_user\"]"
for u in unbound kea-dhcp4 kea-dhcp6 pfblockerng-core pfblockerng-outpost; do
	missing=$(systemd-analyze security --offline=yes --json=short "$u.service" |
		jq -c --argjson want "$hardened" "\$want - [.[] | select(.set) | .json_field]")
	[ "$missing" = "[]" ] || fail "$u.service lacks $missing"
done
# pfBlockerNG. sysusers takes another number for a user when its own is taken, and the two programs would then refuse each
# other: the units name the numbers the users have.
core=$(systemctl cat pfblockerng-core.service)
outpost=$(systemctl cat pfblockerng-outpost.service)
echo "$core" | grep -qF -- "--allow-uid 0 --allow-uid $(id -u pfb-outpost) " || fail "Core does not admit pfb-outpost, $(id -u pfb-outpost)"
echo "$outpost" | grep -qF -- "--core-uid $(id -u pfb-core) " || fail "the Outpost does not admit pfb-core, $(id -u pfb-core)"
# Both take the arguments of their units: they end with 2 on one they do not know, and here with 1, as Core has no settings
# file and the Outpost no folder for its socket.
for u in core outpost; do
	command=$(systemctl cat "pfblockerng-$u.service" | sed -n "/^ExecStart=/,/[^\\\\]\$/{s/^ExecStart=//;s/\\\\\$//;p}")
	code=0
	# shellcheck disable=SC2086 # the words of the command
	out=$(timeout 60 $command 2>&1) || code=$?
	[ "$code" = 1 ] || fail "the command of pfblockerng-$u.service ends with $code: $out"
done
systemd-tmpfiles --create --prefix=/run/pfblockerng --prefix=/run/pfblockerng-outpost --prefix=/run/pfblockerng-spoa \
	--prefix=/var/lib/andaru/pfblockerng || fail "systemd-tmpfiles failed for pfBlockerNG"
for d in "/run/pfblockerng 2750 root pfb-core" "/run/pfblockerng-outpost 2750 pfb-outpost pfb-core" \
	"/run/pfblockerng-spoa 750 pfb-core pfb-spoa" \
	"/var/lib/andaru/pfblockerng/feeds 755 root root"; do
	[ "$(stat -c "%n %a %U %G" "${d%% *}")" = "$d" ] || fail "$(stat -c "%n %a %U %G" "${d%% *}"), not $d"
done
# The container of an add-on mounts this folder as it is, so the policy must give it the type a container may use.
matchpathcon /run/pfblockerng-spoa | grep -q ":container_file_t:" || fail "$(matchpathcon /run/pfblockerng-spoa): an add-on could not reach the SPOA socket of pfBlockerNG"
for f in /usr/lib/pfblockerng/share/dnsbl_psl /usr/lib/pfblockerng/share/feeds.bundle /usr/share/licenses/pfblockerng/LICENSE \
	/usr/bin/rsync /usr/share/zoneinfo/Europe/Amsterdam; do
	[ -e "$f" ] || fail "$f, which pfBlockerNG needs, is missing"
done
# The licenses that the build collected (#701).
for d in andaru/go andaru/npm pfblockerng/go; do
	[ -n "$(ls "/usr/share/licenses/$d")" ] || fail "/usr/share/licenses/$d is empty"
done
# The license files of each package, by the names image/rpm-licenses.sh looks for (#771).
rpm -qa --qf "[%{FILENAMES}\n]" >/tmp/files
missing=$(grep -iE "/usr/share/(doc|licenses)/.*/([^/]*(licen[cs]e|copying|copyright)[^/]*|notice[^/]*|l?gpl[^/]*|bsd)\$" /tmp/files |
	while read -r f; do [ -e "$f" ] || echo "$f"; done)
[ -z "$missing" ] || fail "license files are missing: $missing"
# The notice of where the source is (#770) names the source RPM of each package, and the commit of pfBlockerNG.
notice=/usr/share/licenses/andaru/SOURCES.txt
rpm -qa --qf "%{NEVRA} %{SOURCERPM}\n" >/tmp/all
grep -v "^gpg-pubkey-" /tmp/all >/tmp/packages || fail "the image has no packages"
sed -n "s| https://.*/| |p" "$notice" >/tmp/named
left=$(grep -vxFf /tmp/named /tmp/packages) || :
[ -z "$left" ] || fail "$notice does not say where the source is of: $left"
grep -qxF "pfBlockerNG: https://github.com/pfBlockerNG/pfBlockerNG/tree/$(cat /usr/lib/pfblockerng/COMMIT)" "$notice" ||
	fail "$notice does not name the commit of pfBlockerNG"
for p in pfb-core pfb_nft_outpost; do
	matchpathcon "/usr/lib/pfblockerng/bin/$p" | grep -q ":bin_t:" || fail "$p would run as init_t"
done
# Nothing of pfBlockerNG runs before Andaru has placed its settings.
for u in core outpost; do
	systemctl cat "pfblockerng-$u.service" | grep -qxF "ConditionPathExists=/run/pfblockerng/settings.json" ||
		fail "pfblockerng-$u.service starts without a settings file"
done
systemd-analyze verify --man=no --recursive-errors=no pfblockerng-core.service pfblockerng-outpost.service ||
	fail "the pfBlockerNG units do not load cleanly"
scores=$(systemd-analyze security --offline=yes --threshold=20 --no-pager pfblockerng-core.service pfblockerng-outpost.service 2>&1) ||
	fail "pfBlockerNG is not sandboxed: $(echo "$scores" | grep Overall)"
f=/usr/share/licenses/andaru/web/qr-code-generator/LICENSE
grep -q "Copyright (c) Project Nayuki" "$f" || fail "$f, the notice of the QR code encoder, is missing"
echo "image-smoke: $VERSION ok"
'
