package config

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/pki"
)

// Logs are kept from 1 to 90 days.
func TestLogRetention(t *testing.T) {
	with := func(days any) map[string]any {
		d := fixtureMap(t)
		d["logs"] = map[string]any{"retentionDays": days}
		return d
	}
	for _, days := range []int{1, 30, 90} {
		if got := accepted(t, with(days)); got.Logs == nil || got.Logs.RetentionDays != days {
			t.Fatalf("%d days: %+v", days, got.Logs)
		}
	}
	for _, days := range []any{0, 91, "30"} {
		refusedAt(t, with(days), "/logs/retentionDays")
	}
}

// The firewall log keeps 100 to 10240 MB for 1 to 90 days; a setting left out keeps the default.
func TestFirewallLogSettings(t *testing.T) {
	with := func(f any) map[string]any {
		d := fixtureMap(t)
		d["logs"] = map[string]any{"firewall": f}
		return d
	}
	for _, c := range []struct {
		settings map[string]any
		want     firewallLog
	}{
		{map[string]any{}, firewallLog{}},
		{map[string]any{"defaultPolicy": true}, firewallLog{DefaultPolicy: true}},
		{map[string]any{"retentionDays": 1, "maxSizeMB": 100, "defaultPolicy": false}, firewallLog{RetentionDays: 1, MaxSizeMB: 100}},
		{map[string]any{"retentionDays": 90, "maxSizeMB": 10240}, firewallLog{RetentionDays: 90, MaxSizeMB: 10240}},
	} {
		if got := accepted(t, with(c.settings)); got.Logs == nil || got.Logs.Firewall == nil || *got.Logs.Firewall != c.want {
			t.Errorf("%v: %+v", c.settings, got.Logs)
		}
	}
	for field, values := range map[string][]any{
		"retentionDays": {0, 91, "30"}, "maxSizeMB": {0, 99, 10241, "1024"}, "defaultPolicy": {"true", 1},
	} {
		for _, v := range values {
			refusedAt(t, with(map[string]any{field: v}), "/logs/firewall/"+field)
		}
	}
}

// The DNS log is on until a setting says otherwise.
func TestDNSLogSettings(t *testing.T) {
	with := func(v any) map[string]any {
		d := fixtureMap(t)
		d["logs"] = map[string]any{"dns": v}
		return d
	}
	for _, on := range []bool{true, false} {
		if got := accepted(t, with(map[string]any{"enabled": on})); got.Logs == nil || got.Logs.DNS == nil || got.Logs.DNS.Enabled != on {
			t.Errorf("%v: %+v", on, got.Logs)
		}
	}
	refusedAt(t, with(map[string]any{"enabled": "no"}), "/logs/dns/enabled")
	refusedAt(t, with(map[string]any{}), "/logs/dns")
}

// Forwarding names a server, a transport and at least one source; a CA is a TLS forwarding's, and of this
// configuration. A disabled one keeps its syntax.
func TestLogForwarding(t *testing.T) {
	with := func(f map[string]any) map[string]any {
		d := openvpnFixture(t)
		base := map[string]any{"enabled": true, "host": "logs.example.com", "transport": "udp", "sources": []any{"firewall", "andaru"}}
		for k, v := range f {
			if v == nil {
				delete(base, k)
			} else {
				base[k] = v
			}
		}
		d["logs"] = map[string]any{"forwarding": base}
		return d
	}
	for name, f := range map[string]map[string]any{
		"udp by name":     {},
		"tcp by address":  {"host": "192.0.2.10", "transport": "tcp", "port": 1514},
		"udp by IPv6":     {"host": "2001:db8::1"},
		"tls with its CA": {"transport": "tls", "caId": ipsCA},
		// A server's own self-signed certificate, added as a trust anchor (#490).
		"tls with the server's self-signed certificate": {"transport": "tls", "caId": ipsAnchor},
		"disabled": {"enabled": false},
	} {
		got := accepted(t, with(f))
		if got.Logs == nil || got.Logs.Forwarding == nil || got.Logs.RetentionDays != 0 {
			t.Fatalf("%s: %+v", name, got.Logs)
		}
	}
	const p = "/logs/forwarding"
	for name, c := range map[string]struct {
		f    map[string]any
		path string
	}{
		"no host":          {map[string]any{"host": nil}, p},
		"URL host":         {map[string]any{"host": "udp://logs.example.com"}, p + "/host"},
		"host and port":    {map[string]any{"host": "logs.example.com:514"}, p + "/host"},
		"quoted host":      {map[string]any{"host": `a" b`}, p + "/host"},
		"numeric name":     {map[string]any{"host": "10.1"}, p + "/host"},
		"zoned address":    {map[string]any{"host": "fe80::1%eth0"}, p + "/host"},
		"unspecified":      {map[string]any{"host": "0.0.0.0"}, p + "/host"},
		"multicast":        {map[string]any{"host": "ff02::1"}, p + "/host"},
		"link-local":       {map[string]any{"host": "fe80::1"}, p + "/host"},
		"IPv4 link-local":  {map[string]any{"host": "169.254.10.5"}, p + "/host"},
		"mapped broadcast": {map[string]any{"host": "::ffff:255.255.255.255"}, p + "/host"},
		"TLS to address":   {map[string]any{"host": "192.0.2.10", "transport": "tls"}, p + "/host"},
		"port 0":           {map[string]any{"port": 0}, p + "/port"},
		"transport":        {map[string]any{"transport": "relp"}, p + "/transport"},
		"no source":        {map[string]any{"sources": []any{}}, p + "/sources"},
		"unknown source":   {map[string]any{"sources": []any{"kernel"}}, p + "/sources/0"},
		"source twice":     {map[string]any{"sources": []any{"dns", "dns"}}, p + "/sources/1"},
		"CA over UDP":      {map[string]any{"caId": ipsCA}, p + "/caId"},
		"unknown CA":       {map[string]any{"transport": "tls", "caId": "ca_00000000-0000-4000-8000-0000000000ff"}, p + "/caId"},
		"disabled, bad":    {map[string]any{"enabled": false, "host": "a b"}, p + "/host"},
		"unknown setting":  {map[string]any{"clientCertificate": "x"}, p},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, with(c.f), c.path) })
	}
	t.Run("intermediate CA", func(t *testing.T) {
		root := fixedCA(t, "Root", nil)
		issuer, err := pki.ParseIssuer(root.CertPEM, root.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		sub := fixedCA(t, "Intermediate", &issuer)
		const subID, rootID = "ca_00000001-0000-4000-8000-0000000000aa", "ca_00000001-0000-4000-8000-0000000000ab"
		var v, r map[string]any
		if err := json.Unmarshal(pkiBody(t, "intermediate", sub, map[string]any{"parentCaId": rootID}), &v); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(pkiBody(t, "log root", root, nil), &r); err != nil {
			t.Fatal(err)
		}
		v["id"], r["id"] = subID, rootID
		d := with(map[string]any{"transport": "tls", "caId": subID})
		cas := d["pki"].(map[string]any)
		cas["cas"] = append(cas["cas"].([]any), r, v)
		_, e := decodeMap(t, d)
		ve, _ := e.(validationError)
		if !slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == p+"/caId" && f.Key == string(logsForwardingCaNotRoot) }) || len(ve) != 1 {
			t.Fatalf("error %v; fields %+v", e, []FieldError(ve))
		}
	})
}
