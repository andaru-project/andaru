#!/bin/sh
# Runs the root integration suites in $1 inside a Fedora container, against the Fedora packages the image ships.
# A test that would skip for a missing tool fails here instead.
set -eu

art=${1:?directory of test binaries}
dnf -yq install openvpn nftables kea kea-hooks unbound iproute iputils traceroute procps-ng python3 ppp rp-pppoe systemd git-core openssh openssh-server rsyslog strongswan podman >/dev/null
# Fedora's Unbound configuration names a trust anchor that unbound-checkconf requires.
unbound-anchor -a /var/lib/unbound/root.key || test -s /var/lib/unbound/root.key
export ANDARU_TEST_REQUIRE_TOOLS=1
"$art/config.test" -test.v -test.timeout=120s
# The timeout only stops a hang: the suite takes about 4 minutes on a runner, more on a slow one.
ANDARU_TEST_BINARY="$art/andaru" "$art/engine.test" -test.v -test.timeout=600s
"$art/generation.test" -test.v -test.timeout=300s
"$art/identity.test" -test.v -test.timeout=120s
"$art/audit.test" -test.v -test.timeout=120s
"$art/firewalllog.test" -test.v -test.timeout=120s
"$art/ctl.test" -test.v -test.timeout=120s
"$art/reset.test" -test.v -test.timeout=120s
# The networkd and systemd tool proofs in this binary are lab proofs, and its goldens need the source tree. CI runs
# the namespace probes and every filter load (named so, each new one included) and dials PPPoE between namespaces,
# which needs the host's ppp_generic and pppoe modules. The proxy ARP probe applies the image's sysctl.d file, which
# the workflow puts beside the binaries. The routed block probe applies the rendered local routes, and the proxy NDP
# probe the rendered proxy entries and routes. The UPnP probe loads miniupnpd's table from the image's file.
# The OpenVPN handshakes run on the loopback, the fixed addresses' in a namespace with a tunnel device.
ANDARU_TEST_PROXY_ARP_SYSCTL="$art/50-andaru-proxy-arp.conf" ANDARU_TEST_UPNP_NFT="$art/upnp.nft" "$art/render.test" -test.v -test.timeout=180s \
  -test.run "InNamespace|FilterLoads|LeftOutCapLoads|InlineLiteralsLoad|ForwardRuleAdmitsOnlyItsOwnTranslations|NftScriptIsValid|ServiceGoldensPassTheirTools|DHCPv6GoldensPassKea|OpenVPNHandshake"
