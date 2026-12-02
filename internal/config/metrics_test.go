package config

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func metricsMap(fields map[string]any) map[string]any {
	m := map[string]any{
		"enabled": true, "nodeExporter": true, "segments": []any{lanSeg}, "port": 9100,
		"auth": map[string]any{"method": "basic", "username": "prometheus", "password": map[string]any{"secret": "metrics_pw"}},
	}
	for k, v := range fields {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

func metricsFixture(t *testing.T, fields map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	d["metrics"] = metricsMap(fields)
	return d
}

func TestMetricsAccepted(t *testing.T) {
	got := accepted(t, metricsFixture(t, nil))
	if m := got.Metrics; m == nil || m.Port != 9100 || m.Auth.Password == nil || m.Auth.Password.Secret != "metrics_pw" {
		t.Fatalf("metrics %+v", got.Metrics)
	}
	accepted(t, metricsFixture(t, map[string]any{"auth": map[string]any{"method": "bearer", "token": map[string]any{"secret": "metrics_tok"}}}))
	accepted(t, metricsFixture(t, map[string]any{"auth": map[string]any{"method": "none"}}))
	// Disabled, it keeps only its references: nothing to listen on is fine.
	accepted(t, metricsFixture(t, map[string]any{"enabled": false, "segments": []any{}, "port": 9199}))
}

func TestMetricsValidation(t *testing.T) {
	const p = "/metrics"
	missing := "seg_00000000-0000-4000-8000-0000000000ff"
	for name, c := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"segment missing":         {map[string]any{"segments": []any{missing}}, p + "/segments/0"},
		"segment twice":           {map[string]any{"segments": []any{lanSeg, lanSeg}}, p + "/segments/1"},
		"virtual address missing": {map[string]any{"virtualAddresses": []any{"vip_00000000-0000-4000-8000-0000000000ff"}}, p + "/virtualAddresses/0"},
		"nothing to listen on":    {map[string]any{"segments": []any{}}, p + "/segments"},
		"node_exporter's port":    {map[string]any{"port": 9199}, p + "/port"},
		"SSH's port":              {map[string]any{"port": 22}, p + "/port"},
		"the web interface's":     {map[string]any{"port": 8443}, p + "/port"},
		"port zero":               {map[string]any{"port": 0}, p + "/port"},
		"unknown certificate":     {map[string]any{"certificate": "crt_00000000-0000-4000-8000-0000000000ff"}, p + "/certificate"},
		"basic without password":  {map[string]any{"auth": map[string]any{"method": "basic", "username": "prometheus"}}, p + "/auth"},
		"basic with a token":      {map[string]any{"auth": map[string]any{"method": "basic", "username": "u", "password": map[string]any{"secret": "a"}, "token": map[string]any{"secret": "b"}}}, p + "/auth/token"},
		"username with a colon":   {map[string]any{"auth": map[string]any{"method": "basic", "username": "a:b", "password": map[string]any{"secret": "a"}}}, p + "/auth/username"},
		"bearer without token":    {map[string]any{"auth": map[string]any{"method": "bearer"}}, p + "/auth"},
		"none with a username":    {map[string]any{"auth": map[string]any{"method": "none", "username": "u"}}, p + "/auth/username"},
		"unknown method":          {map[string]any{"auth": map[string]any{"method": "digest"}}, p + "/auth/method"},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, metricsFixture(t, c.fields), c.path) })
	}
}

// The listener takes its port on every address, and node_exporter 9199 on loopback, so an add-on may take neither.
func TestMetricsPortIsAHostListener(t *testing.T) {
	d := metricsFixture(t, nil)
	listeners := hostListeners(func() *declaration { got := accepted(t, d); return &got }())
	found, exporter := false, false
	for _, l := range listeners {
		found = found || l.what == metricsListener && l.port == 9100 && l.protocol == "tcp" && l.addrs == nil
		exporter = exporter || l.what == nodeExporterListener && l.port == MetricsNodeExporterPort && l.protocol == "tcp"
	}
	if !found || !exporter {
		t.Fatalf("listeners %+v", listeners)
	}
	off := accepted(t, metricsFixture(t, map[string]any{"nodeExporter": false}))
	for _, l := range hostListeners(&off) {
		if l.what == nodeExporterListener {
			t.Fatalf("node_exporter off, yet %+v", l)
		}
	}
}

func TestMetricsSecrets(t *testing.T) {
	s := seededState(t)
	write := func(auth map[string]any) []byte {
		raw, _ := json.Marshal(metricsMap(map[string]any{"auth": auth}))
		return raw
	}
	replace := func(s savedState, body []byte, next Version) (savedState, error) {
		t.Helper()
		v := versionOf(&s, listKey("metrics")).Version
		c, err := ObjectChange("replace", "metrics", "metrics", &v, body)
		if err != nil {
			t.Fatal(err)
		}
		p, err := prepareChanges(&s, c, next, fixedTime)
		return p.State, err
	}
	if _, err := replace(s, write(map[string]any{"method": "basic", "username": "prometheus", "password": map[string]any{}}), "8"); !strings.Contains(faultText(err), "No secret is stored to keep") {
		t.Fatalf("keeping nothing: %s", faultText(err))
	}
	s, err := replace(s, write(map[string]any{"method": "basic", "username": "prometheus", "password": secretSet("metrics_pw", "s3cret")}), "8")
	if err != nil {
		t.Fatalf("create: %s", faultText(err))
	}
	if e := s.Secrets.Scopes["core"]["metrics_pw"]; e.Kind != "metrics" || e.Value != "s3cret" {
		t.Fatalf("secret %+v", e)
	}
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("s3cret")) || !bytes.Contains(snap.Value, []byte(`"password":{"secret":"metrics_pw","isSet":true`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	view, err := viewObject(s.Config.Metrics, "8", s.Secrets)
	if err != nil || bytes.Contains(view.Value, []byte("s3cret")) || !bytes.Contains(view.Value, []byte(`"isSet":true`)) {
		t.Fatalf("view %s %v", view.Value, err)
	}
	s, err = replace(s, write(map[string]any{"method": "basic", "username": "scraper", "password": map[string]any{}}), "9")
	if err != nil {
		t.Fatalf("keeping the password: %s", faultText(err))
	}
	if s.Config.Metrics.Auth.Password.Secret != "metrics_pw" || s.Secrets.Scopes["core"]["metrics_pw"].Value != "s3cret" {
		t.Fatalf("kept %+v", s.Config.Metrics.Auth)
	}
	// Moving to no authentication drops the password with the reference that held it.
	s, err = replace(s, write(map[string]any{"method": "none"}), "10")
	if err != nil {
		t.Fatalf("none: %s", faultText(err))
	}
	if _, ok := s.Secrets.Scopes["core"]["metrics_pw"]; ok {
		t.Fatal("the password outlived its reference")
	}
}

func TestMetricsUnresolvedSecretBlocksApply(t *testing.T) {
	d := accepted(t, metricsFixture(t, nil))
	d.Metrics.Auth.Password.Unresolved = true
	if err := checkResolvedReferences(&d); err == nil || !strings.Contains(faultText(err), "/metrics/auth/password") {
		t.Fatalf("enabled: %v", err)
	}
	d.Metrics.Enabled = false
	if err := checkResolvedReferences(&d); err != nil {
		t.Fatalf("disabled: %v", err)
	}
}

// A proxy ARP address is not the firewall's to listen on; a disabled listener that names one still saves.
func TestMetricsVirtualAddressHeld(t *testing.T) {
	d := &declaration{
		VirtualAddresses: []virtualAddress{{identity: identity{ID: "vip_1"}, Kind: "proxyArp", Address: "203.0.113.10"}},
		Metrics:          &metricsService{Enabled: true, VirtualAddresses: []string{"vip_1"}, Port: 9100},
	}
	if got := validateMetrics(d); len(got) != 1 || got[0].Path != "/metrics/virtualAddresses/0" {
		t.Fatalf("enabled: %+v", got)
	}
	d.Metrics.Enabled = false
	if got := validateMetrics(d); len(got) != 0 {
		t.Fatalf("disabled: %+v", got)
	}
}

// The listener listens on single addresses: a held block of addresses is refused while it is enabled.
func TestMetricsVirtualAddressSingle(t *testing.T) {
	d := &declaration{
		VirtualAddresses: []virtualAddress{
			{identity: identity{ID: "vip_1"}, Address: "203.0.113.8/29"}, {identity: identity{ID: "vip_2"}, Address: "203.0.113.20/32"},
			{identity: identity{ID: "vip_3"}, Address: "203.0.113.21"}, {identity: identity{ID: "vip_4"}, Address: "2001:db8:1::/64"},
		},
		Metrics: &metricsService{Enabled: true, VirtualAddresses: []string{"vip_2", "vip_1", "vip_3", "vip_4"}, Port: 9100},
	}
	if got := validateMetrics(d); len(got) != 2 || got[0].Path != "/metrics/virtualAddresses/1" || got[0].Key != string(metricsVirtualNotSingle) ||
		got[1].Path != "/metrics/virtualAddresses/3" || got[1].Key != string(metricsVirtualNotSingle) {
		t.Fatalf("enabled: %+v", got)
	}
	d.Metrics.Enabled = false
	if got := validateMetrics(d); len(got) != 0 {
		t.Fatalf("disabled: %+v", got)
	}
}

// The recovery copy is stored from the public view, which shows the listener's password with its state and names a
// certificate the copy does not hold; it drops the listener, as it drops notification channels.
func TestKeptRecoveryDropsMetrics(t *testing.T) {
	d := metricsFixture(t, map[string]any{"certificate": "crt_00000000-0000-4000-8000-0000000000ff",
		"auth": map[string]any{"method": "basic", "username": "prometheus", "password": map[string]any{"secret": "metrics_pw", "isSet": true}}})
	d["roles"] = []any{} // the public view always lists roles, the built-in ones at least
	raw, err := json.Marshal(map[string]any{"declaration": d, "secrets": map[string]string{"WAN_PASSWORD": "TEST_ONLY_SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	docs, err := KeptDeclaration(raw)
	if err != nil {
		t.Fatal(faultText(err))
	}
	if err = ValidateBackupDocuments(docs); err != nil {
		t.Fatalf("%s: %s", faultText(err), docs.Configuration)
	}
	if bytes.Contains(docs.Configuration, []byte("metrics_pw")) {
		t.Fatalf("the listener is kept: %s", docs.Configuration)
	}
}

// node_exporter's port is held against the box's other services too: an OpenVPN server on it is refused.
func TestMetricsNodeExporterPortTaken(t *testing.T) {
	d := openvpnFixture(t, ovpnServer(map[string]any{"protocol": "tcp", "port": MetricsNodeExporterPort}))
	d["metrics"] = metricsMap(nil)
	refusedAt(t, d, "/metrics/nodeExporter")
	d["metrics"] = metricsMap(map[string]any{"nodeExporter": false})
	accepted(t, d)
}
