#!/bin/sh
# The release gate for first boot (#413). It installs the x86_64 ISO in QEMU as an operator would, answering the real
# installer on the serial console, taking its defaults (a DHCP server on the management LAN with the range offered),
# boots the installed disk, and checks from a client on the management LAN:
#   - the console shows the web interface's URL and certificate fingerprint before the login prompt;
#   - the web interface answers there on 8443 with that certificate;
#   - the install settings are the first configuration, live and confirmed with no action (#465), with the management
#     LAN's DHCP server (#541);
#   - a reboot right after first boot, before anyone signs in, keeps the web interface reachable;
#   - admin signs in with the password typed into the installer, and admin/admin is refused (#489);
#   - after a reboot, the configuration and the web interface come back, with the same password;
#   - admin logs in on the serial console with that password, as a member of wheel (#535);
#   - with SELinux enforcing and its dontaudit rules off, an add-on's render script runs and writes its file, and no
#     denial is logged meanwhile (#470): the gate's add-on (catalog/), from a catalog the gate signs (addon.sh);
#   - one configuration (services.jq) that turns on every service Andaru runs itself and that starts without a peer
#     applies and is confirmed, the services run, and no SELinux denial was logged since the boot (denials.sh);
#   - pfB-DNS answers a client's DNS question over UDP and TCP with what Unbound, behind it, says (#803);
#   - a packet that a rule logs, and one from the WAN that no rule matches and one of pfBlockerNG's lists logs, with the
#     feed that has its source (#1093), are in the firewall log that the web interface reads; they reach a syslog server,
#     and are not in the kernel's log; that log's journal has the size the configuration sets, and a line that a service
#     starts with <3> is logged as an error (#674);
#   - the report of a crash of Unbound reaches the syslog server, and one that an ordinary user makes up does not (#832);
#   - the box reads another device, on the management LAN, over the network, with the credentials it was given (#749);
#   - an update, the ISO's own image with one layer more, is refused while its signature is not by the key the box
#     trusts; once it is, the box updates to it, and then rolls back, each time with the same configuration, a change
#     made on the update included (update.sh);
#   - while an update is on trial, a change is refused; what fails on the box is noted for the trial of the next one;
#   - after an update whose engine cannot start, the box comes back by itself with the image and the state from before it,
#     and a notification says so (#712);
#   - after an update whose kernel panics, the boot loader starts the image before it, which stays the default one;
#   - /var is the running installation's directory on the partition andaru-var, with the file system and the options
#     chosen, on the box installed, updated and reset (var.sh);
#   - a factory reset leaves one installation, with nothing of the old one, that came up as at a first boot, on the
#     management LAN and with the new password (#688, reset.sh); not with GATE_KEEP set, as the VM that stays has the
#     services' configuration.
#   gate.sh ISO   (as root; needs qemu-system-x86_64 with KVM, OVMF, curl, dig, openssl, jq, tar, skopeo, xorriso, socat
#   and procps, and Docker Hub, for a registry)
# GATE_FS names the file system the installer is told to use: xfs, the default, or btrfs, with lzo as its compression.
# GATE_LOG keeps the console log there. With GATE_KEEP set, the VM stays after the gate has passed, until it powers off
# or the gate is stopped (branch.sh --keep).
# It runs in a network namespace of its own: the box's management port is a tap device there, and the namespace is
# the LAN client. The box's second port, the services' WAN, is a tap device with one host on it,
# which sends the packet that no rule matches.
# shellcheck disable=SC2016 # $id in the jq filters is jq's
set -eu

MGMT=192.168.1.1 # the installer's default management address, /24
CONFIRMED='The install settings are live and confirmed\.' # what the console shows once they are
CLIENT=192.168.1.2/24 # outside the DHCP range the installer offers, 192.168.1.100 to 192.168.1.199
WAN_CLIENT=198.51.100.4/24 WAN=198.51.100.2 # a host on the WAN, which is not the gateway, and the box there (services.jq)
WAN_MAC=52:54:00:41:4e:02 # the second port, which the installer lists after the management port
UNMATCHED=8098 # a port of the box's that no rule opens to the WAN
REFUSED=8099 # the port services.jq's logged rule refuses the LAN client
DISK=vda # the only disk the installer is offered
DEVICE=$(echo "$CLIENT" | cut -d / -f 1):8097 # the other device, as the box reaches it
REGISTRY=$(echo "$CLIENT" | cut -d / -f 1):5000 # the gate's registry, as the box reaches it
REGISTRY_IMAGE=docker.io/library/registry@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586 # registry:3
FS=${GATE_FS:-xfs}
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}

fail() {
	echo "gate.sh: $*" >&2
	exit 1
}
log() {
	echo "gate.sh: $*"
}

# plain: the console's output without terminal control sequences and carriage returns.
plain() {
	LC_ALL=C sed 's/\x1b\[[0-9;?]*[A-Za-z@]//g; s/\x1b[()][0-9A-Za-z]//g; s/\x1b[78=>]//g; s/\r//g'
}
# console_url and console_fingerprint read console output and print the last web URL and certificate fingerprint it
# shows.
console_url() {
	plain | sed -n 's/.*Web interface: \(https:\/\/[^ ]*\).*/\1/p' | tail -n 1
}
console_fingerprint() {
	plain | sed -n "s/.*SHA-256 fingerprint: \\([0-9A-F][0-9A-F]\\(:[0-9A-F][0-9A-F]\\)\\{31\\}\\).*/\\1/p" | tail -n 1
}
# as_root NAME SECONDS COMMAND: runs COMMAND in the box's root shell, on the console, within SECONDS. Leaves what it
# printed in $out; false when it failed. The status is read from the console itself: dash's echo of $out would end at a
# backslash and "c", which a redraw can show.
as_root() {
	answer 'root@' "$3\recho gate-$1=\$?\r" 60 # its own line, as COMMAND may end in a here-document
	expect "gate-$1=[0-9]+" "$2"
	out=$(since | plain)
	since | plain | grep -q "gate-$1=0"
}

# fetch_registry FILE: writes the registry's program, a static one, to FILE.
fetch_registry() {
	skopeo copy -q --retry-times 3 "docker://$REGISTRY_IMAGE" "dir:$1.image" || return
	jq -r '.layers[].digest | sub("^sha256:"; "")' "$1.image/manifest.json" | while read -r layer; do
		tar -xzOf "$1.image/$layer" bin/registry 2>/dev/null || :
	done >"$1"
	rm -r "$1.image"
	[ -s "$1" ] && chmod +x "$1"
}
# blob LAYOUT FILE: moves FILE into the OCI layout LAYOUT, and prints its descriptor's digest and size.
blob() {
	set -- "$1" "$2" "$(sha256sum "$2" | cut -d ' ' -f 1)" "$(wc -c <"$2")"
	mv "$2" "$1/blobs/sha256/$3"
	echo "{\"digest\": \"sha256:$3\", \"size\": $4}"
}
# add_layer LAYOUT [FILE TEXT]: gives the one image in the OCI layout LAYOUT a layer more, with one small file, and so
# another digest, which it prints. FILE, below /usr/lib, gets the text TEXT.
add_layer() {
	tmp=$1/new
	mkdir -p "$tmp/usr/share/andaru"
	echo "The install gate's update" >"$tmp/usr/share/andaru/gate-update"
	if [ -n "${2:-}" ]; then
		mkdir -p "$(dirname "$tmp/usr/lib/$2")"
		echo "$3" >"$tmp/usr/lib/$2"
	fi
	tar -C "$tmp" --owner=0 --group=0 --mode=u=rwX,go=rX -cf "$tmp/layer" usr
	diff=sha256:$(sha256sum "$tmp/layer" | cut -d ' ' -f 1)
	gzip -n "$tmp/layer"
	layer=$(blob "$1" "$tmp/layer.gz")
	manifest=$1/blobs/$(jq -er '.manifests | select(length == 1) | .[0].digest | sub(":"; "/")' "$1/index.json")
	jq -c --arg diff "$diff" '.rootfs.diff_ids += [$diff] | .history += [{created_by: "gate.sh"}]' \
		"$1/blobs/$(jq -r '.config.digest | sub(":"; "/")' "$manifest")" >"$tmp/config"
	config=$(blob "$1" "$tmp/config")
	jq -c --argjson config "$config" --argjson layer "$layer" \
		'.config += $config | .layers += [.layers[-1] + $layer | del(.annotations)]' "$manifest" >"$tmp/manifest"
	image=$(blob "$1" "$tmp/manifest")
	jq -c --argjson image "$image" '.manifests[0] += $image' "$1/index.json" >"$tmp/index"
	mv "$tmp/index" "$1/index.json"
	rm -r "$tmp"
	echo "$image" | jq -r .digest
}

# box_payload GATE DIR: builds in DIR (new) the files the gate runs on the box, from GATE (this directory): denials.sh,
# reset.sh, update.sh, var.sh, and for the add-on step addon.sh, the gate's catalog of its add-on under serial 1 in the layout of the
# engine's cache, and gate.pub, the new key that catalog is signed with; then prints them as a gzipped tar in base64.
box_payload() {
	here=$1 dir=$2
	mkdir "$dir" "$dir/catalog"
	cp "$here/addon.sh" "$here/denials.sh" "$here/reset.sh" "$here/update.sh" "$here/var.sh" "$dir/"
	cp -R "$here/catalog/gate" "$dir/catalog/"
	openssl genpkey -algorithm ed25519 -out "$dir.key"
	openssl pkey -in "$dir.key" -pubout -out "$dir/gate.pub"
	# The index (internal/addon/remote.go): every file with its size and SHA-256, sorted by path.
	(cd "$dir/catalog" && find gate -type f | LC_ALL=C sort | while read -r f; do
		jq -nc --arg path "$f" --argjson size "$(wc -c <"$f")" --arg sha256 "$(sha256sum "$f" | cut -d ' ' -f 1)" \
			'{path: $path, size: $size, sha256: $sha256}'
	done) | jq -sc '{formatVersion: 1, serial: 1, files: .}' >"$dir/catalog/catalog.json"
	openssl pkeyutl -sign -rawin -inkey "$dir.key" -in "$dir/catalog/catalog.json" -out "$dir/catalog/catalog.json.sig"
	rm "$dir.key"
	tar -C "$dir" --owner=0 --group=0 -cz . | base64 -w 76
}

${__SOURCED__:+return}

iso=${1:?iso}
case $FS in xfs | btrfs) ;; *) fail "GATE_FS is $FS, not xfs or btrfs" ;; esac
[ -f "$iso" ] || fail "no ISO at $iso"
[ "$(id -u)" -eq 0 ] || fail "must run as root"
# exec keeps the process ID, so a GATE_PID from anywhere else does not match, and its GATE_WORK is never used or deleted.
if [ "${GATE_PID:-}" != $$ ]; then
	# The registry is fetched first: the namespace has no way out.
	GATE_PID=$$ GATE_WORK=$(mktemp -d)
	export GATE_PID GATE_WORK
	trap 'rm -rf "$GATE_WORK"' EXIT
	trap 'exit 1' INT TERM
	fetch_registry "$GATE_WORK/registry" || fail "cannot fetch $REGISTRY_IMAGE"
	exec unshare --net -- sh "$0" "$@"
fi

work=$GATE_WORK
# The console log is what a failure is read from.
console=${GATE_LOG:-$work/console.log}
qemu='' readers='' registry='' syslog='' device=''
jar=$work/jar csrf='' # the web session: its cookie and CSRF token
cleanup() {
	# A connection's process is a child of the syslog server, or of the device.
	[ -z "$syslog" ] || pkill -P "$syslog" || :
	[ -z "$device" ] || pkill -P "$device" || :
	# shellcheck disable=SC2086 # process IDs
	kill $qemu $readers $registry $syslog $device 2>/dev/null || :
	wait 2>/dev/null || :
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
: >"$console"
mark=0

ip link set lo up
ip tuntap add lan mode tap
ip addr add "$CLIENT" dev lan
ip link set lan up
ip tuntap add wan mode tap
ip addr add "$WAN_CLIENT" dev wan
ip link set wan up
qemu-img create -q -f qcow2 "$work/disk.qcow2" 24000000000 # the smallest the installer takes
cp "$OVMF_VARS" "$work/vars.fd"

# boot QEMU-ARGS...: starts the VM; its serial console is appended to the console log and takes input from keys.
boot() {
	rm -f "$work/ser.in" "$work/ser.out" "$work/mon.in" "$work/mon.out"
	mkfifo "$work/ser.in" "$work/ser.out" "$work/mon.in" "$work/mon.out"
	qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 4096 -display none -no-user-config -nodefaults \
		-drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" -drive "if=pflash,format=raw,file=$work/vars.fd" \
		-drive "if=virtio,format=qcow2,file=$work/disk.qcow2" "$@" \
		-netdev tap,id=lan,ifname=lan,script=no,downscript=no -device virtio-net-pci,netdev=lan,mac=52:54:00:41:4e:01 \
		-netdev tap,id=wan,ifname=wan,script=no,downscript=no -device "virtio-net-pci,netdev=wan,mac=$WAN_MAC" \
		-chardev "pipe,id=ser,path=$work/ser" -serial chardev:ser \
		-chardev "pipe,id=mon,path=$work/mon" -mon chardev=mon &
	qemu=$!
	# Each blocks opening its pipe until QEMU does; cleanup kills them if QEMU never does.
	cat "$work/ser.out" >>"$console" &
	readers="$readers $!"
	cat "$work/mon.out" >/dev/null &
	readers="$readers $!"
}
# keys PIPE KEYS: writes KEYS (printf format: \r is Enter) to the VM's serial console (ser) or monitor (mon). Opened
# read-write, so it never waits for a QEMU that has gone.
keys() {
	# shellcheck disable=SC2059 # KEYS is a format
	printf "$2" 1<>"$work/$1.in"
}
# halted SECONDS: waits for the VM to power off.
halted() {
	end=$(($(date +%s) + $1))
	while kill -0 "$qemu" 2>/dev/null; do
		[ "$(date +%s)" -lt "$end" ] || fail "the VM did not power off within $1 s"
		sleep 2
	done
	wait "$qemu" || fail "QEMU failed"
	# shellcheck disable=SC2086 # process IDs
	wait $readers || : # the console's last bytes, before the next boot's mark
	qemu='' readers=''
	mark=$(wc -c <"$console")
}
# since: the console's output since the last answer.
since() {
	tail -c +"$((mark + 1))" "$console"
}
# expect PATTERN SECONDS: waits until the console, since the last answer, shows text matching the extended regular
# expression PATTERN.
expect() {
	end=$(($(date +%s) + $2))
	until since | plain | grep -Eq "$1"; do
		kill -0 "$qemu" 2>/dev/null || fail "the VM stopped before the console showed: $1"
		[ "$(date +%s)" -lt "$end" ] || fail "the console did not show within $2 s: $1"
		sleep 2
	done
}
# answer PATTERN KEYS [SECONDS]: waits for PATTERN (300 s by default), then types KEYS on the serial console.
answer() {
	expect "$1" "${3:-300}"
	sleep 1 # the screen is drawn in more than one write
	mark=$(wc -c <"$console")
	keys ser "$2"
}

# root_shell: logs in on the serial console as admin, opens the root shell as_root needs, and unpacks the gate's files,
# $payload, in its directory, /run/gate.
root_shell() {
	keys ser '\r' # a fresh prompt
	answer 'login:' 'admin\r' 60
	answer 'Password:' "$password\\r" 60
	answer 'admin@' 'id -nG\r' 60
	expect 'admin wheel' 60
	answer 'admin@' 'sudo -i\r' 60
	answer 'password for admin' "$password\\r" 60
	as_root files 60 "mkdir /run/gate && cd /run/gate && base64 -d <<'EOF' | tar -xz\r$payload\rEOF" ||
		fail "the gate's files did not unpack on the box: $(echo "$out" | tail -n 20)"
}

# api METHOD PATH [BODY]: calls the web API as the web interface does, with the session in the cookie jar $jar. The
# reply's body is in $work/body; its status is printed, 000 when nothing answered.
api() {
	printf '%s' "${3:-}" >"$work/request"
	set -- -X "$1" "$url$2"
	[ ! -s "$work/request" ] || set -- "$@" -H 'Content-Type: application/json' --data-binary "@$work/request"
	: >"$work/body"
	curl -sS --max-time 300 --cacert "$work/served.pem" -b "$jar" -c "$jar" -o "$work/body" -w '%{http_code}' \
		-H "Origin: $url" -H "X-Andaru-CSRF: $csrf" -H "Idempotency-Key: $(cat /proc/sys/kernel/random/uuid)" "$@" || :
}
# check WHAT STATUS FILTER METHOD PATH [BODY]: the API answers STATUS, with a body the jq FILTER holds for, or the gate
# fails, saying WHAT it expected.
check() {
	what=$1 want=$2 filter=$3
	shift 3
	got=$(api "$@")
	if [ "$got" = "$want" ] && jq -e --arg id "${change:-}" "$filter" "$work/body" >/dev/null; then
		return 0
	fi
	fail "$what: $1 $2 answers $got: $(cat "$work/body")"
}
# until_check WHAT FILTER PATH: waits up to 300 s for GET PATH to answer 200 with a body the jq FILTER holds for.
until_check() {
	end=$(($(date +%s) + 300))
	until [ "$(api GET "$3")" = 200 ] && jq -e "$2" "$work/body" >/dev/null; do
		[ "$(date +%s)" -lt "$end" ] || fail "$1 within 300 s: GET $3 answers $(cat "$work/body")"
		sleep 2
	done
}
# told REASON: waits for the notification that an update was undone, for the reason of this message key.
told() {
	until_check "no notification tells of the update" \
		".items | any(.link == \"/system/updates\" and any(.lines[]; .key == \"$1\"))" /api/v1/notifications
}
# generate KIND BODY: generates a PKI object and prints its ID.
generate() {
	check "generates one of the PKI's $1" 201 '.value.id' POST "/api/v1/pki/$1/generate" "$2"
	jq -r .value.id "$work/body"
}
# apply WHAT CHANGES: saves the batch CHANGES, applies it and confirms it.
apply() {
	check "$1 saves" 200 '.savedVersion' POST /api/v1/config/changes "$2"
	# The apply fails when one of the services it checks does not run (internal/generation/metrics.go, notRunning).
	check "$1 applies" 200 '.state == "awaiting_confirmation"' POST /api/v1/applies \
		"$(jq -c '{savedVersion, confirmTimeoutSeconds: 300}' "$work/body")"
	check "$1 is confirmed" 200 '.state == "confirmed"' POST "/api/v1/applies/$(jq -r .id "$work/body")/confirmation"
}
# services: applies and confirms services.jq's configuration, and waits for what the apply does not check to run.
services() {
	sign_in "$password"
	ca=$(generate cas '{"name": "gate", "commonName": "Gate CA", "keyAlgorithm": "ecdsa-p256", "validDays": 30}') || exit 1
	cert=$(generate certificates "$(jq -nc --arg ca "$ca" \
		'{name: "gate", caId: $ca, commonName: "gate.example.com", usage: "server", keyAlgorithm: "ecdsa-p256", validDays: 30}')") || exit 1
	tls_crypt=$(generate tls-crypt-keys '{"name": "gate"}') || exit 1
	check "reads the management settings" 200 '.value.segment' GET /api/v1/config/management
	management=$(cat "$work/body")
	check "reads the rules" 200 '.items[0].value.id' GET /api/v1/config/rules
	rule=$(jq -r '.items[0].value.id' "$work/body")
	check "the management segment is the only one" 200 '.items | length == 1' GET /api/v1/config/segments
	changes=$(jq -c --arg wan_mac "$WAN_MAC" --arg ca "$ca" --arg cert "$cert" --arg tls_crypt "$tls_crypt" \
		--arg psk "$(openssl rand -hex 16)" --arg rule "$rule" --arg refused "$REFUSED" --arg wan_client "${WAN_CLIENT%/*}" --argjson management "$management" -f "$(dirname "$0")/services.jq" "$work/body") || exit 1
	apply "the services' configuration" "$changes"
	until_check "UPnP does not run" .serviceActive /api/v1/status/upnp
	until_check "IPsec does not run with its connection" '.serviceActive and [.items[].applied] == [true]' /api/v1/status/vpn/ipsec
	# No server on the internet is reached here. Unbound has a zone of its own that says that no name under invalid exists;
	# pfB-DNS has none, and answers SERVFAIL without Unbound.
	for transport in +notcp +tcp; do
		dns=$(dig "$transport" +ignore +tries=3 +time=5 "@$MGMT" gate.invalid 2>&1) || :
		case $dns in
		*'status: NXDOMAIN'*) ;;
		*) fail "the box does not answer DNS from Unbound ($transport): $dns" ;;
		esac
	done
	# The Update that fills the list's set, which Core would start at the next quarter hour. It may run already.
	case $(api POST /api/v1/pfblockerng/update) in
	202 | 409) ;;
	*) fail "pfBlockerNG starts no Update: $(cat "$work/body")" ;;
	esac
	until_check "pfBlockerNG's list is not made" '(.updating or .waiting | not) and .update.result == "success" and .failures == []' /api/v1/pfblockerng/status
	# The firewall log's forwarding starts at the end of its journal, so packets are sent until one was forwarded. Each is
	# in the log once, as a try sends one of each kind: the reset ends the refused connection at once, and nothing sends a
	# datagram again, where a connection that gets no answer would send its SYN again.
	# The installer's rule lets the LAN reach every port of the box, so what no rule matches comes from the WAN.
	end=$(($(date +%s) + 300))
	sent=0
	until [ "$(api GET '/api/v1/logs?source=firewall&limit=500')" = 200 ] &&
		jq -e --argjson sent "$sent" --arg refused " DST=$MGMT PROTO=TCP .* DPT=$REFUSED\$" --arg unmatched " DST=$WAN PROTO=UDP .* DPT=$UNMATCHED\$" \
			--argjson port "$UNMATCHED" --arg source "${WAN_CLIENT%/*}" \
			'[(.items | map(.message) | (map(select(startswith("andaru reject rul_") and test($refused))),
				map(select(startswith("andaru drop policy:input ") and test($unmatched))))),
				(.items | map(.firewall | select(.action == "match" and .ruleName == "gate" and .list == "pfB_gate_v4" and .entry == $source and
					(.feed | startswith("gate")) and .source == $source and .destinationPort == $port))) | length] == [$sent, $sent, $sent]' "$work/body" >/dev/null &&
		grep -aqs " pfblockerng .* list pfB_gate_v4, feed gate" "$work/syslog" &&
		grep -aqs " andaru-firewall .*andaru reject rul_.* DPT=$REFUSED" "$work/syslog" &&
		grep -aqs " andaru-firewall .*andaru drop policy:input .* DPT=$UNMATCHED" "$work/syslog"; do
		[ "$(date +%s)" -lt "$end" ] ||
			fail "the $sent refused packets and the $sent unmatched ones are not in the firewall log once each, the latter for the list too, or none of a kind is at the syslog server: $(tail -c 2000 "$work/body" "$work/syslog" 2>&1)"
		curl -s --max-time 0.9 -o /dev/null "http://$MGMT:$REFUSED" || :
		echo gate | socat -u - "UDP4-SENDTO:$WAN:$UNMATCHED"
		sent=$((sent + 1))
		sleep 2
	done
}
# device.sh LOG: answers one HTTP request as another Andaru firewall with one port does, and adds the request's lines to
# LOG.
cat >"$work/device.sh" <<'SH'
while read -r line && line=${line%?} && [ -n "$line" ]; do echo "$line" >>"$1"; done
body='{"items":[{"name":"gate0","linkType":"ether","linkAddress":"02:00:5e:00:53:01"}]}'
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %s\r\n\r\n%s' "${#body}" "$body"
SH
# other_device: adds the device to the box and has the box read it. The engine cannot open a connection itself, so this
# shows that andaru-netplane.socket starts the service, and that the service may do what it is for.
other_device() {
	token=$(openssl rand -hex 16)
	check "another device is added" 200 '.id == "gate-device"' POST /api/v1/fleet/targets "$(jq -nc --arg endpoint "http://$DEVICE" --arg token "$token" \
		'{id: "gate-device", name: "Gate device", driver: "andaru", endpoint: $endpoint, settings: {allow_insecure_http: true}, secrets: {api_token: $token}, expected_version: "0"}')"
	check "the box reads the other device" 200 '.consecutive_failures == 0 and .last_success' POST /api/v1/fleet/targets/gate-device/poll
	check "the other device is shown" 200 '[.devices[] | select(.target_id == "gate-device") | .online] == [true]' GET /api/v1/fleet/state
	grep -qx "Authorization: Bearer $token" "$work/device.log" || fail "the device was not given its credentials: $(cat "$work/device.log")"
}
# update VERB STATUS FILTER: asks the box for the update operation VERB, again for up to 900 s while another operation
# runs or an update is on trial, which ends within 11 minutes, and checks the answer as check does.
update() {
	end=$(($(date +%s) + 900))
	while got=$(api POST "/api/v1/system/update/$1") && [ "$got" = 409 ]; do
		[ "$(date +%s)" -lt "$end" ] || break
		sleep 5
	done
	if [ "$got" != "$2" ] || ! jq -e "$3" "$work/body" >/dev/null; then
		fail "the update's $1 answers $got: $(cat "$work/body")"
	fi
}
# same_box: after a reboot, the box comes back with the web interface's certificate $first, the password and the change
# $change confirmed and live.
same_box() {
	web
	[ "$fingerprint" = "$first" ] || fail "after the reboot the certificate is $fingerprint, not $first"
	sign_in "$password"
	check "the configuration confirmed and live after the reboot" 200 '.pointers.confirmed == $id and .pointers.live == $id' GET /api/v1/applies
}
# rebooted DIGEST [SECONDS [TIMES]]: reboots the box through the web API, and checks that it is the same box on the image DIGEST;
# with SECONDS, once it has restarted by itself TIMES times, once unless given, within that time each.
rebooted() {
	mark=$(wc -c <"$console")
	update reboot 202 .
	expect 'BdsDxe: starting' 300 # the firmware: the login screen shows the fingerprint too, before the reboot
	mark=$(wc -c <"$console")
	[ -z "${2:-}" ] || for _ in $(seq "${3:-1}"); do
		expect 'BdsDxe: starting' "$2"
		mark=$(wc -c <"$console")
	done
	started=$mark
	same_box
	[ -z "${2:-}" ] || ! tail -c "+$((started + 1))" "$console" | grep -aq 'BdsDxe: starting' || fail "the box restarted once more"
	# Until a check, the API shows what it knew before the reboot, as both images have the same version.
	update check 200 ".booted.digest == \"$1\" and .staged == null"
}
# serve_update: makes an update from the image on the ISO, $work/image, signs it with a new key ($work/update.pub), and
# serves it under the name the box tracks. Sets the digests installed and new, and repo, the repository the box tracks.
serve_update() {
	mkdir "$work/image"
	xorriso -osirrox on -indev "$iso" -extract /andaru.oci "$work/andaru.oci" 2>/dev/null || fail "cannot read the image on $iso"
	tar -C "$work/image" -xf "$work/andaru.oci"
	rm "$work/andaru.oci"
	installed=$(jq -er '.manifests[0].digest' "$work/image/index.json")
	new=$(add_layer "$work/image")
	# The box's check finds no registry yet, but its answer says what the box runs and tracks.
	api POST /api/v1/system/update/check >/dev/null
	until_check "the box does not say it runs the ISO's image" ".booted.digest == \"$installed\"" /api/v1/system/update
	tracked=$(jq -er .booted.image "$work/body")
	repo=${tracked%:*}
	cat >"$work/registry.yml" <<CONF
version: 0.1
storage: {filesystem: {rootdirectory: $work/registry.data}}
http: {addr: "$REGISTRY"}
CONF
	OTEL_TRACES_EXPORTER=none "$work/registry" serve "$work/registry.yml" >"$work/registry.log" 2>&1 &
	registry=$!
	curl -sS --retry 30 --retry-delay 1 --retry-connrefused -o /dev/null "http://$REGISTRY/v2/" || fail "the registry does not start: $(cat "$work/registry.log")"
	echo gate >"$work/passphrase" # skopeo wants one
	skopeo generate-sigstore-key --output-prefix "$work/update" --passphrase-file "$work/passphrase" >/dev/null
	mkdir "$work/registries.d"
	printf 'docker:\n  %s:\n    use-sigstore-attachments: true\n' "$REGISTRY" >"$work/registries.d/gate.yaml"
	push_update
}
# push_update: signs the image in $work/image and gives it the name the box tracks in the gate's registry.
push_update() {
	skopeo --insecure-policy --registries.d "$work/registries.d" copy -q --preserve-digests --dest-tls-verify=false \
		--sign-by-sigstore-private-key "$work/update.private" --sign-passphrase-file "$work/passphrase" --sign-identity "$tracked" \
		"oci:$work/image" "docker://$REGISTRY/${repo##*/}:${tracked##*:}" || fail "cannot push the update"
}
# session PASSWORD: asks for a new session as admin, and prints the status. It runs in a subshell, so it leaves the
# CSRF token to sign_in.
session() {
	rm -f "$jar"
	csrf=''
	api POST /api/v1/session "$(jq -nc --arg p "$1" '{login: "admin", password: $p}')"
}
# sign_in PASSWORD: a new session as admin; sets csrf and account.
sign_in() {
	csrf=''
	end=$(($(date +%s) + 300))
	# The engine may still be starting.
	until [ "$(session "$1")" = 200 ]; do
		[ "$(date +%s)" -lt "$end" ] || fail "admin cannot sign in: $(cat "$work/body")"
		sleep 5
	done
	csrf=$(jq -er .csrfToken "$work/body")
	account=$(jq -er .account.id "$work/body")
}
# web: waits for the console's URL and fingerprint, then checks that the web interface answers there with that
# certificate. Sets url and fingerprint.
web() {
	expect 'SHA-256 fingerprint: [0-9A-F]{2}(:[0-9A-F]{2}){31}' 1800
	url=$(since | console_url)
	fingerprint=$(since | console_fingerprint)
	[ "$url" = "https://$MGMT:8443" ] || fail "the console shows the web interface at '$url', not https://$MGMT:8443"
	log "console: $url, $fingerprint"
	end=$(($(date +%s) + 300))
	until timeout 30 openssl s_client -connect "$MGMT:8443" </dev/null 2>/dev/null | openssl x509 -out "$work/served.pem" 2>/dev/null; do
		[ "$(date +%s)" -lt "$end" ] || fail "nothing answers on $MGMT:8443"
		sleep 5
	done
	served=$(openssl x509 -in "$work/served.pem" -noout -fingerprint -sha256 | sed 's/.*=//')
	[ "$served" = "$fingerprint" ] || fail "$MGMT:8443 serves a certificate with fingerprint $served, not the console's"
	# The certificate also names the address, so curl verifies it against itself from here on.
	[ "$(api GET /)" = 200 ] || fail "the web interface answers / with $(cat "$work/body")"
}

# The admin password the installer is given: hex, so it is the same keys on the serial line.
password=$(openssl rand -hex 16)
log "installing from $iso on $FS"
boot -cdrom "$iso"
answer 'Press Enter to install' '\r'
answer 'will be erased' '\r'
if [ "$FS" = btrfs ]; then
	answer 'The file system of' '\033[B\r'
	answer 'btrfs options' '\033[B\r'
	answer 'Compression +lzo' '\r'
else
	answer 'The file system of' '\r'
fi
answer 'manage Andaru from' '\r'
answer 'Management IPv4 address' '\r'
answer 'Run a DHCP server' '\r'
answer 'DHCP range' '\r'
answer 'Password for admin' "$password\\r"
answer 'The same password again' "$password\\r"
answer 'Install\?' '\r'
answer "Type $DISK to erase" "$DISK\\r"
expect 'Press Enter to power off|The install failed' 1200
! since | plain | grep -q 'The install failed' || fail "the install failed"
answer 'Press Enter to power off' '\r'
halted 300

log "first boot"
boot
web
# The engine confirms the install settings itself, which can be just after the web interface.
expect "$CONFIRMED" 300
first=$fingerprint

log "reboot before signing in"
# The ACPI power button: a clean shutdown, as an operator's.
keys mon 'system_powerdown\n'
halted 300
boot
web
[ "$fingerprint" = "$first" ] || fail "after the reboot before signing in the certificate is $fingerprint, not $first"
sign_in "$password"
check "admin reads its account" 200 '.revision' GET "/api/v1/users/$account"
[ "$(session admin)" = 401 ] || fail "admin/admin is not refused: $(cat "$work/body")"
sign_in "$password"
check "the install settings as the only change, confirmed and live" 200 \
	'[.items[] | .state] == ["confirmed"] and .pointers.confirmed == .items[0].id and .pointers.live == .items[0].id' GET /api/v1/applies
change=$(jq -er '.items[0].id' "$work/body")
check "the management LAN's DHCP server, with the range the installer offered" 200 \
	'[.items[] | .. | objects | select(has("ranges")) | .ranges] == [[{first: "192.168.1.100", last: "192.168.1.199"}]]' GET /api/v1/config/dhcp
log "change $change confirmed"

log "reboot"
keys mon 'system_powerdown\n'
halted 300
boot
same_box

log "console login"
payload=$(box_payload "$(dirname "$0")" "$work/payload")
root_shell
as_root var 60 "sh var.sh $FS" || fail "the box's /var: $(echo "$out" | tail -n 20)"

log "an add-on's script with SELinux enforcing"
as_root setup 600 'sh addon.sh setup' || fail "the add-on step's setup failed on the box: $(echo "$out" | tail -n 20)"
# The box's denials are read, and its dontaudit rules restored, whatever the API answers: a failure here is likely
# the one they explain.
api_failed=''
(
	sign_in "$password"
	check "the engine's catalog is the gate's" 200 '.serial == 1' GET /api/v1/addons/catalog
	word=$(openssl rand -hex 8)
	check "the gate's add-on installs" 201 '.value.id == "org.andaru.gate"' POST /api/v1/config/addons \
		"$(jq -nc --arg w "$word" '{id: "org.andaru.gate", enabled: true, settings: {word: $w}}')"
	version=$(jq -r .version "$work/body")
	# The preview runs the render script; the box has no network, so its image is never staged.
	check "the add-on's render script runs and writes its file" 200 \
		"[.files[] | select(.path == \"/run/andaru-addons/gate/settings/gate.txt\") | .content] == [\"$word\\n\"]
		and all(.findings[] | select(.path | startswith(\"/addons/\")); .code == \"ADDON_IMAGE_NOT_STAGED\")" GET /api/v1/preview/network
	check "the gate's add-on uninstalls" 200 '.savedVersion' POST /api/v1/config/changes \
		"$(jq -nc --arg v "$version" '{operations: [{op: "delete", collection: "addons", id: "org.andaru.gate", expectedVersion: $v}]}')"
) || api_failed=true
denied=''
as_root check 600 'sh addon.sh check' || denied=true
[ -z "$api_failed" ] || fail "the add-on step failed (above); the box's denials since its setup: $(echo "$out" | tail -n 40)"
[ -z "$denied" ] || fail "the box's check found SELinux denials while the add-on's script ran, or failed: $(echo "$out" | tail -n 40)"

log "the services with SELinux enforcing"
# After the add-on step, which reads denials with the dontaudit rules off: these rules hide harmless ones of the
# services' daemons.
# The denials are read whatever the API answers: a failure there is likely the one they explain.
api_failed=''
socat -u TCP-LISTEN:514,fork,reuseaddr "OPEN:$work/syslog,creat,append" &
syslog=$!
socat "TCP-LISTEN:${DEVICE##*:},fork,reuseaddr" "SYSTEM:sh $work/device.sh $work/device.log" &
device=$!
(services && other_device) || api_failed=true
as_root denials 120 'sh denials.sh boot' || fail "the box's check found SELinux denials with the services on, or failed: $(echo "$out" | tail -n 40)"
[ -z "$api_failed" ] || fail "the services step failed (above); the box's denials since the boot: $(echo "$out" | tail -n 40)"

as_root dns 60 "ss -Hlnptu 'sport = :53' | grep pfb-core && ! ss -Hlnptu 'sport = :53' | grep unbound && ss -Hlnptu 'sport = :10053' | grep unbound" ||
	fail "pfB-DNS is not alone on port 53, or Unbound is not on port 10053: $(echo "$out" | tail -n 20)"

as_root logs 60 "systemd-run -q --wait -u gate-error sh -c 'echo \"<3>gate\" >&2' && journalctl --sync &&
	journalctl -q -u gate-error -p err..err | grep 'gate$' && journalctl -q -k -o cat >kernel && [ -s kernel ] && ! grep '^andaru ' kernel &&
	journalctl --namespace=firewall -q -o cat | grep 'max 512M'" ||
	fail "a service's <3> line is not an error, the kernel's log holds logged packets, or the firewall log's journal does not have the size that services.jq sets: $(echo "$out" | tail -n 20)"

# An update is on trial only when there is an image that passed to go back to. Before the first staging, which would fail
# after its 202 if the check wrote its result just then, and before the crash below, which would hold the check up.
as_root installed 700 'sh update.sh passed 1' || fail "the installed image has not passed its check: $(echo "$out" | tail -n 20)"

log "a service's crash report at the syslog server"
# The made-up report is written first, and rsyslog sends in the journal's order: once the crash's has arrived, the
# other one would have too. The server's file is emptied for that: no earlier crash is taken for this one.
: >"$work/syslog"
as_root crash 60 "runuser -u nobody -- logger --journald <<'EOF' && journalctl --sync && journalctl -q -o cat COREDUMP_UNIT=unbound.service | grep -x gate-made-up && systemctl kill --kill-whom=main -s SEGV unbound\rMESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1\rCOREDUMP_UNIT=unbound.service\rMESSAGE=gate-made-up\rEOF" ||
	fail "the made-up crash report is not in the journal, or Unbound does not crash: $(echo "$out" | tail -n 20)"
end=$(($(date +%s) + 120))
until grep -aqs 'Process [0-9]* (unbound) of user [0-9]* .*dumped core' "$work/syslog"; do
	[ "$(date +%s)" -lt "$end" ] || fail "the report of Unbound's crash is not at the syslog server: $(tail -c 2000 "$work/syslog")"
	sleep 2
done
! grep -aq gate-made-up "$work/syslog" || fail "a crash report that an ordinary user made up is at the syslog server"

log "an update signed with a key the box does not trust"
sign_in "$password" # the steps above signed in in subshells, which kept their CSRF tokens
check "the services' configuration is live" 200 '.pointers.confirmed == .pointers.live' GET /api/v1/applies
change=$(jq -er .pointers.live "$work/body")
serve_update
as_root registry 60 "sh update.sh registry $repo $REGISTRY" || fail "the box's registry settings: $(echo "$out" | tail -n 20)"
update stage 202 .
until_check "the update is not refused for its signature" \
	'.state == "error" and .staged == null and (.error | tostring | test("signature verification failed"))' /api/v1/system/update

log "the same update, with its key trusted"
as_root trust 60 "cat >gate-update.pub <<'EOF' && sh update.sh trust $repo\r$(cat "$work/update.pub")\rEOF" || fail "the box's key: $(echo "$out" | tail -n 20)"
update check 200 ".state == \"available\" and .available.digest == \"$new\""
update stage 202 .
until_check "the update is not staged" ".staged.digest == \"$new\"" /api/v1/system/update
rebooted "$new"
root_shell
as_root updated 700 'sh update.sh passed 2' || fail "the update's trial: $(echo "$out" | tail -n 20)"
as_root var 60 "sh var.sh $FS" || fail "the box's /var after the update: $(echo "$out" | tail -n 20)"

log "a change during a trial"
as_root trial 300 'sh update.sh trial' || fail "the box is not on trial: $(echo "$out" | tail -n 20)"
check "a change during a trial is refused" 409 '.error.code == "UPDATE_TRIAL"' POST /api/v1/config/changes '{"operations": []}'
as_root over 60 'sh update.sh over' || fail "the trial does not end: $(echo "$out" | tail -n 20)"

log "rollback"
apply "a change after the trial" '{"operations": [{"op": "create", "collection": "aliases.ports", "localId": "later",
	"value": {"name": "gate-later", "protocol": "tcp", "ports": ["8097"]}}]}'
change=$(jq -er .id "$work/body")
update rollback 200 .rollbackQueued
rebooted "$installed"

log "an update whose engine cannot start"
cp "$work/image/index.json" "$work/healthy.json"
broken=$(add_layer "$work/image" systemd/system/andaru-engine.service.d/gate.conf '[Service]
ExecStartPre=+/bin/sh -c "echo after >/var/lib/andaru/gate; touch /var/gate-broken; exit 1"')
push_update
root_shell
as_root before 60 "sh update.sh before $FS" || fail "the box takes no file: $(echo "$out" | tail -n 20)"
# Not checked for first: after a rollback, bootc goes on naming the update that it knew before as the available one.
update stage 202 .
until_check "the update is not staged" ".staged.digest == \"$broken\"" /api/v1/system/update
rebooted "$installed" 1200
root_shell
as_root undone 300 "sh update.sh undone $FS" || fail "the box after the failed update: $(echo "$out" | tail -n 20)"
told update.why.checks
as_root var 60 "sh var.sh $FS" || fail "the box's /var after the failed update: $(echo "$out" | tail -n 20)"

log "an update whose kernel panics"
mv "$work/healthy.json" "$work/image/index.json"
broken=$(add_layer "$work/image" bootc/kargs.d/90-gate.toml 'kargs = ["rdinit=/nonexistent"]')
push_update
rm -r "$work/image"
update stage 202 .
until_check "the update is not staged" ".staged.digest == \"$broken\"" /api/v1/system/update
rebooted "$installed" 300 3
root_shell
as_root unstarted 60 'sh update.sh unstarted' || fail "the box after the update that did not start: $(echo "$out" | tail -n 20)"
told update.why.start

if [ -z "${GATE_KEEP:-}" ]; then
	log "a factory reset"
	as_root old 60 'touch /var/gate-old /etc/gate-old && logger gate-old' || fail "the box takes no files: $(echo "$out" | tail -n 20)"
	old_password=$password password=$(openssl rand -hex 16)
	answer 'root@' 'andaru ctl factory-reset run\r' 60
	answer 'New password for admin' "$password\\r" 60
	answer 'Repeat the new password' "$password\\r" 60
	answer 'DHCP server on the management LAN' '\r' 60
	answer 'Write a portable backup' '\r' 60
	answer 'Type FACTORY RESET' 'FACTORY RESET\r' 60
	expect 'BdsDxe: starting' 600
	mark=$(wc -c <"$console")
	web
	[ "$fingerprint" != "$first" ] || fail "the certificate is still the one from before the factory reset"
	root_shell
	as_root reset 600 'sh reset.sh' || fail "the box after the factory reset: $(echo "$out" | tail -n 20)"
	as_root var 60 "sh var.sh $FS" || fail "the box's /var after the factory reset: $(echo "$out" | tail -n 20)"
	sign_in "$password"
	check "the management LAN is live and confirmed after the factory reset" 200 \
		'.pointers.confirmed != null and .pointers.confirmed == .pointers.live' GET /api/v1/applies
	[ "$(session "$old_password")" = 401 ] || fail "the password from before the factory reset is not refused: $(cat "$work/body")"
fi
log "passed"
if [ -n "${GATE_KEEP:-}" ]; then
	log "the VM stays: $url, login admin, password $password"
	wait "$qemu"
fi
