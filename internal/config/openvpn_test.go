package config

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
)

const (
	ovpA   = "ovp_00000001-0000-4000-8000-000000000001"
	ovpB   = "ovp_00000002-0000-4000-8000-000000000002"
	ovpTCK = "tck_00000001-0000-4000-8000-000000000001"
	ovpCli = "crt_00000002-0000-4000-8000-000000000002"
)

// openvpnFixture holds the instances beside the CA and certificate ipsecPKI adds, and a tls-crypt key.
func openvpnFixture(t *testing.T, instances ...map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	ca := testCA(t)
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf := func(id, name, usage string) map[string]any {
		l, err := pki.NewLeaf(pki.LeafRequest{CommonName: name, Usage: usage, KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
		if err != nil {
			t.Fatal(err)
		}
		return stored(t, id, name, l, map[string]any{"caId": ipsCA, "sans": l.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": map[string]any{"secret": "pki_" + id[4:12]}})
	}
	d["pki"] = map[string]any{
		"cas":          []any{stored(t, ipsCA, "root", ca, nil), stored(t, ipsAnchor, "nas", selfSignedLeaf(t), nil)},
		"certificates": []any{leaf(ipsCrt, "vpn.example.com", "server"), leaf(ovpCli, "branch", "client")},
		"tlsCryptKeys": []any{map[string]any{"id": ovpTCK, "name": "tc", "keyRef": map[string]any{"secret": "pki_tc"}}},
	}
	list := []any{}
	for _, o := range instances {
		list = append(list, o)
	}
	d["vpn"] = map[string]any{"openvpn": list}
	return d
}

// stored is a PKI object as the configuration holds it, under id.
func stored(t *testing.T, id, name string, issued pki.Issued, extra map[string]any) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(pkiBody(t, name, issued, extra), &v); err != nil {
		t.Fatal(err)
	}
	v["id"] = id
	return v
}

func testCA(t *testing.T) pki.Issued {
	t.Helper()
	ca, err := pki.NewCA(pki.CARequest{CommonName: "OpenVPN CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// without drops the fields set to nil.
func without(m map[string]any) map[string]any {
	for k, v := range m {
		if v == nil {
			delete(m, k)
		}
	}
	return m
}

func ovpnServer(fields map[string]any) map[string]any {
	return without(merge(map[string]any{"id": ovpA, "name": "road", "enabled": true, "role": "server", "ifname": "ovpn0", "zone": lanZone,
		"protocol": "udp", "port": 1194, "caId": ipsCA, "certId": ipsCrt, "tunnelNetwork4": "10.8.0.0/24"}, fields))
}

func ovpnClient(fields map[string]any) map[string]any {
	return without(merge(map[string]any{"id": ovpB, "name": "hq", "enabled": true, "role": "client", "ifname": "ovpn1", "zone": lanZone,
		"protocol": "udp", "port": 1194, "caId": ipsCA, "remoteHost": "vpn.example.com", "serverName": "vpn.example.com", "username": "branch", "passwordRef": map[string]any{"secret": "OVPN_B"}}, fields))
}

func TestOpenVPNCanonicalForm(t *testing.T) {
	got := accepted(t, openvpnFixture(t, ovpnServer(map[string]any{"tunnelNetwork4": "10.8.0.9/24", "tunnelNetwork6": "FD00:8::1/64", "pushDns": []any{"2001:DB8::53"},
		"clientOverrides": []any{map[string]any{"commonName": "zed", "staticIp4": "10.8.0.20", "remoteSubnets": []any{"10.20.0.1/24"}}, map[string]any{"commonName": "amy"}}}),
		ovpnClient(map[string]any{"remoteHost": "2001:DB8::1", "tlsCryptKeyId": ovpTCK})))
	s, c := got.VPN.OpenVPN[0], got.VPN.OpenVPN[1]
	if !*s.DCO || !*s.AllowListenPort || s.TunnelNetwork4 != "10.8.0.0/24" || s.TunnelNetwork6 != "fd00:8::/64" || s.PushDNS[0] != "2001:db8::53" ||
		len(s.DataCiphers) != 2 || s.ClientOverrides[0].CommonName != "amy" || s.ClientOverrides[1].RemoteSubnets[0] != "10.20.0.0/24" {
		t.Fatalf("server: %+v", s)
	}
	if c.RemoteHost != "2001:db8::1" || c.AllowListenPort != nil {
		t.Fatalf("client: %+v", c)
	}
	// A disabled instance may leave out its zone, and a client may authenticate with its certificate alone.
	accepted(t, openvpnFixture(t, ovpnServer(map[string]any{"enabled": false, "zone": nil}), ovpnClient(map[string]any{"username": nil, "passwordRef": nil, "certId": ovpCli})))
}

func TestOpenVPNValidation(t *testing.T) {
	const p = "/vpn/openvpn/0"
	for name, c := range map[string]struct {
		instance map[string]any
		path     string
	}{
		"role":                  {ovpnServer(map[string]any{"role": "peer"}), p + "/role"},
		"ifname":                {ovpnServer(map[string]any{"ifname": "tun0"}), p + "/ifname"},
		"protocol":              {ovpnServer(map[string]any{"protocol": "sctp"}), p + "/protocol"},
		"port":                  {ovpnServer(map[string]any{"port": 0}), p + "/port"},
		"cipher":                {ovpnServer(map[string]any{"dataCiphers": []any{"BF-CBC"}}), p + "/dataCiphers/0"},
		"no zone":               {ovpnServer(map[string]any{"zone": nil}), p + "/zone"},
		"unknown ca":            {ovpnServer(map[string]any{"caId": "ca_00000000-0000-4000-8000-0000000000ff"}), p + "/caId"},
		"trust anchor ca":       {ovpnServer(map[string]any{"caId": ipsAnchor}), p + "/caId"},
		"no ca":                 {ovpnServer(map[string]any{"caId": nil}), p},
		"no cert":               {ovpnServer(map[string]any{"certId": nil}), p + "/certId"},
		"unknown cert":          {ovpnServer(map[string]any{"certId": "crt_00000000-0000-4000-8000-0000000000ff"}), p + "/certId"},
		"unknown tls-crypt":     {ovpnServer(map[string]any{"tlsCryptKeyId": "tck_00000000-0000-4000-8000-0000000000ff"}), p + "/tlsCryptKeyId"},
		"no tunnel":             {ovpnServer(map[string]any{"tunnelNetwork4": nil}), p + "/tunnelNetwork4"},
		"tunnel too small":      {ovpnServer(map[string]any{"tunnelNetwork4": "10.8.0.0/30"}), p + "/tunnelNetwork4"},
		"tunnel too large":      {ovpnServer(map[string]any{"tunnelNetwork4": "10.8.0.0/15"}), p + "/tunnelNetwork4"},
		"tunnel v6 as v4":       {ovpnServer(map[string]any{"tunnelNetwork4": "fd00::/64"}), p + "/tunnelNetwork4"},
		"tunnel reserved":       {ovpnServer(map[string]any{"tunnelNetwork4": "127.0.0.0/24"}), p + "/tunnelNetwork4"},
		"tunnel6 length":        {ovpnServer(map[string]any{"tunnelNetwork6": "fd00::/48"}), p + "/tunnelNetwork6"},
		"push route":            {ovpnServer(map[string]any{"pushRoutes": []any{"10.0.0.0"}}), p + "/pushRoutes/0"},
		"push route dup":        {ovpnServer(map[string]any{"pushRoutes": []any{"10.0.0.1/8", "10.0.0.2/8"}}), p + "/pushRoutes/1"},
		"push dns":              {ovpnServer(map[string]any{"pushDns": []any{"dns.example.com"}}), p + "/pushDns/0"},
		"unknown segment":       {ovpnServer(map[string]any{"allowListenSegments": []any{"seg_00000000-0000-4000-8000-0000000000ff"}}), p + "/allowListenSegments/0"},
		"cn path":               {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "../x"}}}), p + "/clientOverrides/0/commonName"},
		"cn dot":                {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": ".."}}}), p + "/clientOverrides/0/commonName"},
		"cn DEFAULT":            {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "DEFAULT"}}}), p + "/clientOverrides/0/commonName"},
		"cn dup":                {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a"}, map[string]any{"commonName": "a"}}}), p + "/clientOverrides/1/commonName"},
		"static outside":        {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.9.0.5"}}}), p + "/clientOverrides/0/staticIp4"},
		"static server":         {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.8.0.1"}}}), p + "/clientOverrides/0/staticIp4"},
		"static broadcast":      {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.8.0.255"}}}), p + "/clientOverrides/0/staticIp4"},
		"static dup":            {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.8.0.5"}, map[string]any{"commonName": "b", "staticIp4": "10.8.0.5"}}}), p + "/clientOverrides/1/staticIp4"},
		"remote subnet":         {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "remoteSubnets": []any{"x"}}}}), p + "/clientOverrides/0/remoteSubnets/0"},
		"v6 route no pool":      {ovpnServer(map[string]any{"pushRoutes": []any{"2001:db8::/48"}}), p + "/pushRoutes/0"},
		"v6 subnet no pool":     {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "remoteSubnets": []any{"2001:db8::/48"}}}}), p + "/clientOverrides/0/remoteSubnets/0"},
		"subnet twice":          {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "remoteSubnets": []any{"10.50.0.0/24"}}, map[string]any{"commonName": "b", "remoteSubnets": []any{"10.50.0.0/16"}}}}), p + "/clientOverrides/1/remoteSubnets/0"},
		"subnet in tunnel":      {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "remoteSubnets": []any{"10.8.0.0/25"}}}}), p + "/clientOverrides/0/remoteSubnets/0"},
		"no pool left":          {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.8.0.254"}}}), p + "/clientOverrides"},
		"pool of one":           {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.8.0.253"}}}), p + "/clientOverrides"},
		"server remote host":    {ovpnServer(map[string]any{"remoteHost": "a.example.com"}), p + "/remoteHost"},
		"server uplink nat":     {ovpnServer(map[string]any{"uplinkNat": true}), p + "/uplinkNat"},
		"server password":       {ovpnServer(map[string]any{"passwordRef": map[string]any{"secret": "OVPN_B"}}), p + "/passwordRef"},
		"client tunnel":         {ovpnClient(map[string]any{"tunnelNetwork4": "10.8.0.0/24"}), p + "/tunnelNetwork4"},
		"client listen":         {ovpnClient(map[string]any{"allowListenPort": true}), p + "/allowListenPort"},
		"client no remote":      {ovpnClient(map[string]any{"remoteHost": nil}), p + "/remoteHost"},
		"client remote port":    {ovpnClient(map[string]any{"remoteHost": "vpn.example.com:1194"}), p + "/remoteHost"},
		"client remote mcast":   {ovpnClient(map[string]any{"remoteHost": "224.0.0.1"}), p + "/remoteHost"},
		"client no password":    {ovpnClient(map[string]any{"passwordRef": nil}), p + "/username"},
		"client no username":    {ovpnClient(map[string]any{"username": nil}), p + "/username"},
		"client no auth":        {ovpnClient(map[string]any{"username": nil, "passwordRef": nil}), p + "/certId"},
		"server cert as client": {ovpnClient(map[string]any{"certId": ipsCrt}), p + "/certId"},
		"client cert as server": {ovpnServer(map[string]any{"certId": ovpCli}), p + "/certId"},
		"subnet is a segment":   {ovpnServer(map[string]any{"clientOverrides": []any{map[string]any{"commonName": "a", "remoteSubnets": []any{"192.0.2.0/24"}}}}), p + "/clientOverrides/0/remoteSubnets/0"},
		"tunnel is a segment":   {ovpnServer(map[string]any{"tunnelNetwork4": "192.0.2.0/25"}), p + "/tunnelNetwork4"},
		"default route":         {ovpnServer(map[string]any{"pushRoutes": []any{"0.0.0.0/0"}}), p + "/pushRoutes/0"},
		"multicast route":       {ovpnServer(map[string]any{"pushRoutes": []any{"224.0.0.0/4"}}), p + "/pushRoutes/0"},
		"dns twice":             {ovpnServer(map[string]any{"pushDns": []any{"2001:DB8::53", "2001:db8::53"}}), p + "/pushDns/1"},
		"dns port":              {ovpnServer(map[string]any{"protocol": "tcp", "port": 53}), p + "/port"},
		"client username nl":    {ovpnClient(map[string]any{"username": "a\nb"}), p + "/username"},
		"server name control":   {ovpnClient(map[string]any{"serverName": "vpn\x01"}), p + "/serverName"},
		"server name non-ASCII": {ovpnClient(map[string]any{"serverName": "vpn-ü"}), p + "/serverName"},
		"server name spaced":    {ovpnClient(map[string]any{"serverName": "vpn.example.com "}), p + "/serverName"},
		"server name too long":  {ovpnClient(map[string]any{"serverName": strings.Repeat("a", 65)}), p + "/serverName"},
		"server name on server": {ovpnServer(map[string]any{"serverName": "vpn.example.com"}), p + "/serverName"},
		"unknown field":         {ovpnServer(map[string]any{"script-security": 2}), p},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, openvpnFixture(t, c.instance), c.path) })
	}
	// The certificate a server presents must come from the CA its clients verify it against.
	d := openvpnFixture(t, ovpnServer(nil))
	cas := d["pki"].(map[string]any)["cas"].([]any)
	other := merge(cas[0].(map[string]any), map[string]any{"id": "ca_00000002-0000-4000-8000-000000000002", "name": "other"})
	d["pki"].(map[string]any)["cas"] = append(cas, other)
	d["vpn"].(map[string]any)["openvpn"].([]any)[0].(map[string]any)["caId"] = "ca_00000002-0000-4000-8000-000000000002"
	refusedWith(t, d, p+"/certId", "not signed by the instance's CA")

	refusedWith(t, openvpnFixture(t, ovpnClient(map[string]any{"serverName": nil})), p+"/serverName", "A client needs the common name")

	// Exported profiles pin the server by its certificate's common name (#505): it needs one they can quote.
	ca := testCA(t)
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	for cn, ok := range map[string]bool{"vpn.example.com": true, strings.Repeat("a", 64): true, strings.Repeat("a", 65): false, "": false, "vpn-ü.example.com": false} {
		d = openvpnFixture(t, ovpnServer(nil))
		leaf := serverLeaf(t, issuer, cn)
		d["pki"].(map[string]any)["cas"].([]any)[0] = stored(t, ipsCA, "root", ca, nil)
		d["pki"].(map[string]any)["certificates"] = []any{stored(t, ipsCrt, "server", leaf,
			map[string]any{"caId": ipsCA, "sans": leaf.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": map[string]any{"secret": "pki_srv"}})}
		if ok {
			accepted(t, d)
		} else {
			refusedWith(t, d, p+"/certId", "exported profiles pin the server by it")
		}
	}

	// An intermediate CA needs the CAs above it up to a root, which peers verify it with (#485).
	root := fixedCA(t, "root", nil)
	rootIssuer, _ := pki.ParseIssuer(root.CertPEM, root.KeyPEM)
	inter := fixedCA(t, "intermediate", &rootIssuer)
	const interID = "ca_00000004-0000-4000-8000-000000000004"
	for parent, ok := range map[string]bool{"": false, ipsCA: true} {
		d = openvpnFixture(t, ovpnClient(map[string]any{"caId": interID}))
		d["pki"] = map[string]any{"cas": []any{stored(t, ipsCA, "root", root, nil), stored(t, interID, "intermediate", inter, nil)}}
		if parent != "" {
			d["pki"].(map[string]any)["cas"].([]any)[1].(map[string]any)["parentCaId"] = parent
		}
		if ok {
			accepted(t, d)
		} else {
			refusedWith(t, d, p+"/caId", "reach a root CA")
		}
	}

	second := ovpnServer(map[string]any{"id": ovpB, "name": "road2", "ifname": "ovpn1", "port": 1195, "tunnelNetwork4": "10.9.0.0/24"})
	accepted(t, openvpnFixture(t, ovpnServer(nil), second))
	refusedWith(t, openvpnFixture(t, ovpnServer(nil), merge(second, map[string]any{"ifname": "ovpn0"})), "/vpn/openvpn/1/ifname", "Another interface")
	refusedWith(t, openvpnFixture(t, ovpnServer(nil), merge(second, map[string]any{"port": 1194})), "/vpn/openvpn/1/port", "listens on this port")
	refusedWith(t, openvpnFixture(t, ovpnServer(nil), merge(second, map[string]any{"tunnelNetwork4": "10.8.0.0/16"})), "/vpn/openvpn/1/tunnelNetwork4", "overlaps")
	// One client per network, across servers too.
	behind := func(cn string, subnet string) []any {
		return []any{map[string]any{"commonName": cn, "remoteSubnets": []any{subnet}}}
	}
	refusedAt(t, openvpnFixture(t, ovpnServer(map[string]any{"clientOverrides": behind("a", "10.50.0.0/24")}),
		merge(second, map[string]any{"clientOverrides": behind("b", "10.50.0.0/16")})), "/vpn/openvpn/1/clientOverrides/0/remoteSubnets/0")
	// A network behind one server's client may not overlap another enabled server's tunnel network, in either order.
	refusedAt(t, openvpnFixture(t, ovpnServer(map[string]any{"clientOverrides": behind("a", "10.9.0.0/25")}), second), "/vpn/openvpn/1/tunnelNetwork4")
	refusedAt(t, openvpnFixture(t, second, ovpnServer(map[string]any{"clientOverrides": behind("a", "10.9.0.0/25")})), "/vpn/openvpn/1/clientOverrides/0/remoteSubnets/0")
	// A disabled server's networks route nowhere, whichever comes first.
	accepted(t, openvpnFixture(t, ovpnServer(map[string]any{"clientOverrides": behind("a", "10.50.0.0/24")}),
		merge(second, map[string]any{"enabled": false, "clientOverrides": behind("b", "10.50.0.0/16")})))
	// The same port over the other protocol, or on a disabled server, does not collide.
	accepted(t, openvpnFixture(t, ovpnServer(nil), merge(second, map[string]any{"port": 1194, "protocol": "tcp"})))
	accepted(t, openvpnFixture(t, ovpnServer(nil), merge(second, map[string]any{"port": 1194, "enabled": false, "tunnelNetwork4": "10.8.0.0/24"})))
	// A WireGuard interface's UDP port is taken.
	d = openvpnFixture(t, ovpnServer(map[string]any{"port": 51820}))
	d["vpn"].(map[string]any)["wireguard"] = []any{wgIface(nil)}
	refusedWith(t, d, p+"/port", "listens on this port")
	// IPv6 prefixes need the IPv6 tunnel network; with it they are fine.
	accepted(t, openvpnFixture(t, ovpnServer(map[string]any{"tunnelNetwork6": "fd00:8::/64", "pushRoutes": []any{"2001:db8::/48"}})))
	// strongSwan's ports are taken while IPsec runs.
	d = openvpnFixture(t, ovpnServer(map[string]any{"port": 4500}))
	d["vpn"].(map[string]any)["ipsec"] = []any{ipsecConn(nil)}
	refusedWith(t, d, p+"/port", "listens on this port")
	// So are the firewall's other services' ports (#610), the web interface's too though it listens on some addresses only.
	for name, fields := range map[string]map[string]any{
		"web interface": {"protocol": "tcp", "port": 8443}, "SSH": {"protocol": "tcp", "port": 2222},
		"DHCP client": {"port": 68}, "DHCPv6 client": {"port": 546}, "chrony": {"port": 323}, "UPnP": {"port": 1900}, "NAT-PMP": {"port": 5351},
	} {
		t.Run(name, func(t *testing.T) {
			d, vpn := withSSH(upnpFixture(t, nil), true, 2222), openvpnFixture(t, ovpnServer(fields))
			d["pki"], d["vpn"] = vpn["pki"], vpn["vpn"]
			refusedWith(t, d, p+"/port", "listens on this port")
		})
	}
	// Services that can be off take their ports only while on.
	for name, c := range map[string]struct {
		fields map[string]any
		set    func(d map[string]any, on bool)
	}{
		"metrics": {map[string]any{"protocol": "tcp", "port": 9100}, func(d map[string]any, on bool) { d["metrics"] = metricsMap(map[string]any{"enabled": on}) }},
		"ACME HTTP-01": {map[string]any{"protocol": "tcp", "port": 8480}, func(d map[string]any, on bool) {
			const account = "aca_00000000-0000-4000-8000-000000000001"
			d["acme"] = map[string]any{
				"accounts": []any{map[string]any{"id": account, "name": "le", "directoryUrl": "https://acme.example/directory", "email": "admin@example.com", "accountKeyRef": map[string]any{"secret": "acme_le"}}},
				"orders":   []any{merge(httpOrder(account, lanSeg, "fw.example.com"), map[string]any{"id": "aco_00000000-0000-4000-8000-000000000001", "enabled": on})},
			}
		}},
		"UPnP beside NAT-PMP": {map[string]any{"port": 1900}, func(d map[string]any, on bool) { d["upnp"] = upnpFixture(t, map[string]any{"upnp": on})["upnp"] }},
	} {
		t.Run(name, func(t *testing.T) {
			d := openvpnFixture(t, ovpnServer(c.fields))
			c.set(d, true)
			refusedWith(t, d, p+"/port", "listens on this port")
			c.set(d, false)
			accepted(t, d)
		})
	}
	// The largest network, and the smallest pool: two addresses above the highest fixed one (#615).
	accepted(t, openvpnFixture(t, ovpnServer(map[string]any{"tunnelNetwork4": "10.8.0.0/16"})))
	accepted(t, openvpnFixture(t, ovpnServer(map[string]any{"tunnelNetwork4": "10.8.0.0/29", "clientOverrides": []any{map[string]any{"commonName": "a", "staticIp4": "10.8.0.4"}}})))
	// Routes go through a client, without a gateway; a server learns its clients' subnets from their overrides.
	d = openvpnFixture(t, ovpnServer(nil), ovpnClient(nil))
	d["routes"] = []any{routeTo(map[string]any{"target": map[string]any{"kind": "openvpn", "id": ovpB}, "gateway": nil})}
	accepted(t, d)
	d["routes"] = []any{routeTo(map[string]any{"target": map[string]any{"kind": "openvpn", "id": ovpB}})}
	refusedAt(t, d, "/routes/0/gateway")
	d["routes"] = []any{routeTo(map[string]any{"target": map[string]any{"kind": "openvpn", "id": ovpA}, "gateway": nil})}
	refusedAt(t, d, "/routes/0/target/id")
}

func ovpnCreate(local, extra string) string {
	return `{"op":"create","collection":"vpn.openvpn","localId":"` + local + `","value":{"name":"hq","enabled":true,"role":"client","ifname":"ovpn1","zone":"` + lanZone +
		`","protocol":"udp","port":1194,"caId":"@ca","remoteHost":"vpn.example.com","serverName":"vpn.example.com"` + extra + `}}`
}

func ovpnReplace(s savedState, id, value string) string {
	return `{"operations":[{"op":"replace","collection":"vpn.openvpn","id":"` + id + `","expectedVersion":"` + string(s.Versions[objectKey{"vpn.openvpn", id}].Version) + `","value":` + value + `}]}`
}

func TestOpenVPNSecrets(t *testing.T) {
	s := seededState(t)
	ca := `{"op":"create","collection":"pki.cas","localId":"ca","value":` + string(pkiBody(t, "root", testCA(t), nil)) + `}`
	p := mustRun(t, &s, `{"operations":[`+ca+`,`+ovpnCreate("a", `,"username":"branch","passwordRef":{"secret":"OVPN_A","set":"s3cret pw","expectedVersion":"0"}`)+`]}`)
	id := p.Created["a"]
	if !strings.HasPrefix(id, "ovp_") || s.Secrets.Scopes["core"]["OVPN_A"].Kind != "openvpn" || bytes.Contains(p.ConfigBody, []byte("s3cret")) {
		t.Fatalf("created %q: %+v", id, s.Secrets.Scopes["core"])
	}
	caID := s.Config.VPN.OpenVPN[0].CAID
	view, err := viewObject(&s.Config.VPN.OpenVPN[0], "1", s.Secrets)
	if err != nil || bytes.Contains(view.Value, []byte("s3cret")) || !bytes.Contains(view.Value, []byte(`"passwordRef":{"secret":"OVPN_A","isSet":true`)) {
		t.Fatalf("view %s %v", view.Value, err)
	}
	if snap, err := publicSnapshot(s); err != nil || !bytes.Contains(snap.Value, []byte(`"openvpn":[`)) || bytes.Contains(snap.Value, []byte("s3cret")) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	value := func(extra string) string {
		return `{"name":"hq","enabled":true,"role":"client","ifname":"ovpn1","zone":"` + lanZone + `","protocol":"udp","port":1194,"caId":"` + caID + `","remoteHost":"vpn.example.com","serverName":"vpn.example.com"` + extra + `}`
	}
	// {} keeps the password.
	mustRun(t, &s, ovpnReplace(s, id, value(`,"username":"other","passwordRef":{}`)))
	if o := s.Config.VPN.OpenVPN[0]; o.PasswordRef == nil || o.PasswordRef.Secret != "OVPN_A" || o.Username != "other" {
		t.Fatalf("kept: %+v", o)
	}
	version := string(s.Secrets.Scopes["core"]["OVPN_A"].Version)
	for name, c := range map[string]string{
		"empty":     value(`,"username":"b","passwordRef":{"secret":"OVPN_A","set":"","expectedVersion":"` + version + `"}`),
		"two lines": value(`,"username":"b","passwordRef":{"secret":"OVPN_A","set":"a\nb","expectedVersion":"` + version + `"}`),
		"other":     value(`,"username":"b","passwordRef":{"secret":"WAN_PASSWORD"}`),
	} {
		t.Run(name, func(t *testing.T) {
			c2 := s
			c2.Secrets = cloneSecrets(s.Secrets)
			_, e := run(t, &c2, ovpnReplace(s, id, c))
			if f := requireFault(t, e, "VALIDATION_FAILED"); len(f.Details) == 0 || f.Details[0].Path != "/operations/0/value/passwordRef" {
				t.Fatalf("refusal %+v", f.Details)
			}
		})
	}
	// Bound to another secret, the old password goes.
	mustRun(t, &s, ovpnReplace(s, id, value(`,"username":"x","passwordRef":{"secret":"OVPN_C","set":"pw","expectedVersion":"0"}`)))
	if _, ok := s.Secrets.Scopes["core"]["OVPN_A"]; ok {
		t.Fatal("a replaced password stays in secrets.db")
	}
	mustRun(t, &s, `{"operations":[{"op":"delete","collection":"vpn.openvpn","id":"`+id+`","expectedVersion":"`+string(s.Versions[objectKey{"vpn.openvpn", id}].Version)+`"}]}`)
	if _, ok := s.Secrets.Scopes["core"]["OVPN_C"]; ok || s.Config.VPN.OpenVPN != nil {
		t.Fatal("a deleted instance leaves its password")
	}
	_, e := run(t, &s, `{"operations":[`+ovpnCreate("b", `,"username":"x","passwordRef":{}`)+`]}`)
	if f := requireFault(t, e, "VALIDATION_FAILED"); f.Details[0].Path != "/operations/0/value/passwordRef" {
		t.Fatalf("create keeping nothing: %+v", f.Details)
	}
}

func TestOpenVPNUnresolvedApply(t *testing.T) {
	d := &declaration{
		PKI: pkiSettings{Certificates: []pkiCertificate{{identity: identity{ID: ipsCrt, Name: "gw"}, KeyRef: secretReference{Secret: "K", Unresolved: true}}},
			TLSCryptKeys: []tlsCryptKey{{identity: identity{ID: ovpTCK, Name: "tc"}, KeyRef: secretReference{Secret: "T", Unresolved: true}}}},
		VPN: vpnSettings{OpenVPN: []openvpnInstance{{identity: identity{ID: ovpA}, Enabled: true, Role: "client", CertID: ipsCrt, TLSCryptKeyID: ovpTCK,
			PasswordRef: &secretReference{Secret: "P", Unresolved: true}}}},
	}
	got := unresolvedOpenVPN(d)
	if len(got) != 3 || got[0].Path != "/vpn/openvpn/0/passwordRef" || got[1].Path != "/vpn/openvpn/0/certId" || got[2].Path != "/vpn/openvpn/0/tlsCryptKeyId" {
		t.Fatalf("%+v", got)
	}
	d.VPN.OpenVPN[0].Enabled = false
	if got := unresolvedOpenVPN(d); len(got) != 0 {
		t.Fatalf("disabled: %+v", got)
	}
}

func TestOpenVPNSameRealization(t *testing.T) {
	in := func(vpn string) RealizationInput {
		return RealizationInput{Value: json.RawMessage(`{"links":[],"vpn":{"openvpn":` + vpn + `}}`)}
	}
	const on = `{"id":"o1","name":"a","enabled":true,"role":"client","ifname":"ovpn0","protocol":"udp","port":1194,"caId":"c","remoteHost":"h","serverName":"h","username":"u","passwordRef":{"secret":"P","isSet":true,"version":"3","updatedAt":"x"}}`
	const off = `{"id":"o2","name":"b","enabled":false,"role":"server","ifname":"ovpn1","protocol":"udp","port":1195,"caId":"c"}`
	base := in(`[` + on + `,` + off + `]`)
	for _, c := range []struct {
		name  string
		other RealizationInput
		same  bool
	}{
		{"renamed", in(`[` + strings.Replace(on, `"name":"a"`, `"name":"z","description":"d"`, 1) + `,` + off + `]`), true},
		{"secret rewritten", in(`[` + strings.Replace(on, `"version":"3","updatedAt":"x"`, `"version":"4","updatedAt":"y"`, 1) + `,` + off + `]`), true},
		{"disabled removed", in(`[` + on + `]`), true},
		{"rebound", in(`[` + strings.Replace(on, `"secret":"P"`, `"secret":"R"`, 1) + `,` + off + `]`), false},
		{"port", in(`[` + strings.Replace(on, `"port":1194`, `"port":1196`, 1) + `,` + off + `]`), false},
	} {
		if got := SameRealization(base, c.other); got != c.same {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestOpenVPNRebasedCollisions(t *testing.T) {
	s := seededState(t)
	ca := `{"op":"create","collection":"pki.cas","localId":"ca","value":` + string(pkiBody(t, "root", testCA(t), nil)) + `}`
	mustRun(t, &s, `{"operations":[`+ca+`,`+ovpnCreate("a", `,"username":"u","passwordRef":{"secret":"OVPN_A","set":"pw","expectedVersion":"0"}`)+`]}`)
	caID := s.Config.VPN.OpenVPN[0].CAID
	// The second instance's ID may sort before the first's; the refusal still names the submitted operation.
	_, e := run(t, &s, `{"operations":[{"op":"create","collection":"vpn.openvpn","value":{"name":"two","enabled":true,"role":"client","ifname":"ovpn1","zone":"`+lanZone+
		`","protocol":"udp","port":1194,"caId":"`+caID+`","remoteHost":"vpn.example.com","serverName":"vpn.example.com","username":"u","passwordRef":{"secret":"OVPN_B","set":"pw","expectedVersion":"0"}}}]}`)
	if f := requireFault(t, e, "VALIDATION_FAILED"); f.Details[0].Path != "/operations/0/value/ifname" {
		t.Fatalf("%+v", f.Details)
	}
}

// A WireGuard interface written onto the UDP port of a server no operation touched is refused at its own listenPort.
func TestOpenVPNPortTakenByWireGuard(t *testing.T) {
	s := seededState(t)
	ca := testCA(t)
	caID, p, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "root", ca, nil), "8")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, _ := pki.NewLeaf(pki.LeafRequest{CommonName: "vpn.example.com", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	crtID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "vpn", leaf, map[string]any{"caId": caID, "sans": leaf.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": keyWrite("pki_vpn", leaf.KeyPEM)}), "9")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	mustRun(t, &s, `{"operations":[{"op":"create","collection":"vpn.openvpn","value":{"name":"road","enabled":true,"role":"server","ifname":"ovpn0","zone":"`+lanZone+
		`","protocol":"udp","port":51820,"caId":"`+caID+`","certId":"`+crtID+`","tunnelNetwork4":"10.8.0.0/24"}}]}`)
	_, e := run(t, &s, `{"operations":[`+wgCreate("w", wgKey(1), "")+`]}`)
	if f := requireFault(t, e, "VALIDATION_FAILED"); f.Details[0].Path != "/operations/0/value/listenPort" {
		t.Fatalf("%+v", f.Details)
	}
}

// serverLeaf is a server certificate issuer signed for vpn.example.com, with cn as its common name ("" for none).
func serverLeaf(t *testing.T, issuer pki.Issuer, cn string) pki.Issued {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{"vpn.example.com"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.Cert, key.Public(), issuer.Key)
	if err != nil {
		t.Fatal(err)
	}
	out := pki.Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	if out.Info, _, err = pki.Inspect(out.CertPEM); err != nil {
		t.Fatal(err)
	}
	return out
}

// A tls-crypt-v2 server key is refused on a client and a client key on a server; a static key serves either.
func TestOpenVPNTLSCryptKeyRole(t *testing.T) {
	server, err := pki.TLSCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	client, err := pki.TLSCryptV2ClientKey(server)
	if err != nil {
		t.Fatal(err)
	}
	static := "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) + "-----END OpenVPN Static key V1-----\n"
	for name, c := range map[string]struct {
		key, role string
		refused   bool
	}{
		"server key, server": {string(server), "server", false},
		"server key, client": {string(server), "client", true},
		"client key, client": {string(client), "client", false},
		"client key, server": {string(client), "server", true},
		"static key, server": {static, "server", false},
		"static key, client": {static, "client", false},
	} {
		d := &declaration{
			PKI: pkiSettings{TLSCryptKeys: []tlsCryptKey{{identity: identity{ID: ovpTCK, Name: "tc"}, KeyRef: secretReference{Secret: "T"}}}},
			VPN: vpnSettings{OpenVPN: []openvpnInstance{{identity: identity{ID: ovpA}, Role: c.role, TLSCryptKeyID: ovpTCK}}},
		}
		got := checkPKIKeys(d, secretDocument{Scopes: map[string]map[string]secretEntry{"core": {"T": {Value: c.key}}}}, nil, nil)
		if refused := len(got) == 1 && got[0].Path == "/vpn/openvpn/0/tlsCryptKeyId"; refused != c.refused || (!c.refused && len(got) != 0) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// An OpenVPN client masqueraded as an uplink keeps its zone out of management; a server does not.
func TestManagementZoneRefusesAnOpenVPNUplink(t *testing.T) {
	for _, tc := range []struct {
		instance map[string]any
		refused  bool
	}{{ovpnClient(map[string]any{"uplinkNat": true}), true}, {ovpnServer(nil), false}} {
		d := openvpnFixture(t, tc.instance)
		tailnet := withTailnet(d)
		tc.instance["zone"] = tailnet
		d["management"] = map[string]any{"segment": item(segmentsOf(d), 1)["id"], "zones": []any{tailnet}}
		if tc.refused {
			refusedAt(t, d, "/management/zones/0")
			refusedAt(t, d, "/vpn/openvpn/0/zone")
		} else {
			accepted(t, d)
		}
	}
}

// Saving an OpenVPN client used as an uplink into a management zone is refused on its own zone field.
func TestOpenVPNUplinkIntoAManagementZoneRefusedOnItsZone(t *testing.T) {
	s := seededState(t)
	seg := s.Config.Segments[1].ID
	ca := `{"op":"create","collection":"pki.cas","localId":"ca","value":` + string(pkiBody(t, "root", testCA(t), nil)) + `}`
	mustRun(t, &s, `{"operations":[`+ca+`,{"op":"create","collection":"zones","localId":"z","value":{"name":"tailnet"}},`+
		`{"op":"replace","collection":"management","expectedVersion":"0","value":{"segment":"`+seg+`","zones":["@z"]}}]}`)
	tailnet := s.Config.Management.Zones[0]
	batch := strings.Replace(ovpnCreate("a", `,"uplinkNat":true,"username":"branch"`), lanZone, tailnet, 1)
	batch = strings.Replace(batch, `"caId":"@ca"`, `"caId":"`+s.Config.PKI.CAs[0].ID+`"`, 1)
	_, e := run(t, &s, `{"operations":[`+batch+`]}`)
	var f *Fault
	if !errors.As(e, &f) || !slices.ContainsFunc(f.Details, func(d FieldError) bool { return d.Path == "/operations/0/value/zone" }) {
		t.Fatalf("refusal %v %+v", e, f)
	}
}
