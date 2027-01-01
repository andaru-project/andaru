package render

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the metrics listener.
const (
	metricsSecretUnresolved    msg.Key = "render.metrics.secretUnresolved"
	metricsSegmentsUnavailable msg.Key = "render.metrics.segmentsUnavailable"
)

const (
	// MetricsDir holds the listener's files; andaru-metrics.service loads them as its credentials.
	MetricsDir         = "/run/andaru-metrics/listener/"
	MetricsConf        = MetricsDir + "metrics.json"
	MetricsCertificate = MetricsDir + "metrics.crt"
	metricsKey         = MetricsDir + "metrics.key"
	// NodeExporterEnv holds node_exporter's arguments; its unit runs while it exists.
	NodeExporterEnv = "/run/andaru-metrics/node-exporter.env"
)

// nodeExporterArgs are node_exporter's fixed arguments: loopback only, Andaru's units in the systemd collector, and a
// textfile directory for Andaru's own series. The listener's port may never be node_exporter's (config's check).
const nodeExporterArgs = "--web.listen-address=127.0.0.1:9199" +
	" --collector.systemd --collector.systemd.unit-include=(andaru-.+|systemd-networkd|kea-dhcp[46]|unbound|pfblockerng-core|pfblockerng-outpost|strongswan)[.]service" +
	" --collector.systemd.enable-start-time-metrics --collector.systemd.enable-restarts-metrics --collector.systemd.enable-task-metrics" +
	" --collector.textfile.directory=/run/andaru-textfile"

type metricsService struct {
	Enabled          bool     `json:"enabled"`
	NodeExporter     bool     `json:"nodeExporter"`
	Segments         []string `json:"segments"`
	VirtualAddresses []string `json:"virtualAddresses"`
	Port             int      `json:"port"`
	Certificate      string   `json:"certificate"`
	Auth             struct {
		Method   string     `json:"method"`
		Username string     `json:"username"`
		Password *secretRef `json:"password"`
		Token    *secretRef `json:"token"`
	} `json:"auth"`
}

// metricsListen are where an enabled listener takes scrapes: its segments' interfaces and its virtual addresses the
// firewall holds; ok is false when it renders nothing.
func (r *renderer) metricsListen() (ifaces []string, addrs []netip.Prefix, ok bool) {
	m := r.d.Metrics
	if m == nil || !m.Enabled || !r.d.filtered() {
		return nil, nil, false
	}
	for _, id := range m.Segments {
		if s, found := r.segmentByID(id); found && r.usable[s.Link] {
			ifaces = append(ifaces, r.name[s.Link])
		}
	}
	slices.Sort(ifaces)
	ifaces = slices.Compact(ifaces)
	for _, id := range m.VirtualAddresses {
		i := slices.IndexFunc(r.d.VirtualAddresses, func(v virtualAddress) bool { return v.ID == id })
		if i < 0 || !r.d.VirtualAddresses[i].held() {
			continue
		}
		if p := prefixOf(r.d.VirtualAddresses[i].Address); p.IsValid() { // a single address: validation refuses blocks
			addrs = append(addrs, p)
		}
	}
	return ifaces, addrs, len(ifaces)+len(addrs) > 0
}

// metricsFilter opens the listener's port on its interfaces, and to its virtual addresses from anywhere but an uplink.
func (r *renderer) metricsFilter() []string {
	ifaces, addrs, ok := r.metricsListen()
	if !ok {
		return nil
	}
	port := r.d.Metrics.Port
	var out []string
	if len(ifaces) > 0 {
		out = append(out, fmt.Sprintf("iifname { %s } tcp dport %d accept comment \"metrics\"", strings.Join(quoted(ifaces), ", "), port))
	}
	for _, p := range addrs {
		out = append(out, fmt.Sprintf("iifname != @uplinks %s daddr %s tcp dport %d accept comment \"metrics\"", ipKey(familyOf(p.Addr())), p, port))
	}
	return out
}

// metricsConfig is the listener's metrics.json: what it serves, and the digest of the one credential it accepts.
type metricsConfig struct {
	// Interfaces and Addresses are where it listens: each address the interfaces hold, followed at runtime, and the
	// virtual addresses while this box holds them.
	Interfaces   []string     `json:"interfaces"`
	Addresses    []netip.Addr `json:"addresses"`
	Port         int          `json:"port"`
	TLS          bool         `json:"tls"`
	NodeExporter bool         `json:"nodeExporter"`
	Auth         struct {
		Method   string `json:"method"`
		Username string `json:"username,omitempty"`
		Digest   string `json:"digest,omitempty"`
	} `json:"auth"`
}

// metrics renders the listener's files and node_exporter's arguments for an enabled listener.
func (r *renderer) metrics() {
	m := r.d.Metrics
	if m == nil || !m.Enabled {
		return
	}
	ifaces, virtual, ok := r.metricsListen()
	if !ok {
		if r.d.filtered() {
			r.find("warning", "DEPENDENCY_UNAVAILABLE", "/metrics", msg.New(metricsSegmentsUnavailable))
		}
		return
	}
	sources := []string{"/metrics"}
	c := metricsConfig{Interfaces: ifaces, Port: m.Port, TLS: m.Certificate != "", NodeExporter: m.NodeExporter}
	for _, p := range virtual {
		c.Addresses = append(c.Addresses, p.Addr())
	}
	c.Auth.Method, c.Auth.Username = m.Auth.Method, m.Auth.Username
	ref, path := m.Auth.Password, "/metrics/auth/password"
	if ref == nil {
		ref, path = m.Auth.Token, "/metrics/auth/token"
	}
	if ref != nil {
		value, ok := r.In.Secrets[ref.Secret]
		if ref.Unresolved || !ok || value == "" {
			r.find("error", "SECRET_UNRESOLVED", path, msg.New(metricsSecretUnresolved))
		}
		c.Auth.Digest = passwordDigest(value)
	}
	encode := func(v metricsConfig) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false) // the redacted digest shows as <redacted>
		_ = e.Encode(v)
		return b.String()
	}
	shown := c
	if shown.Auth.Digest != "" {
		shown.Auth.Digest = redacted
	}
	r.result.Files = append(r.result.Files, File{Path: MetricsConf, Mode: "0600", Secret: true, Content: encode(shown), real: encode(c), Sources: sources})
	if m.Certificate != "" {
		sources := []string{"/metrics", "/pki"}
		if i := slices.IndexFunc(r.d.PKI.Certificates, func(c certificate) bool { return c.ID == m.Certificate }); i >= 0 {
			c := r.d.PKI.Certificates[i]
			r.file(MetricsCertificate, "0644", OpenVPNCertificate(c.CertPEM, c.ChainPEM), sources)
		} else {
			r.find("error", "CERTIFICATE_UNAVAILABLE", "/metrics/certificate", msg.New(certificatesNotFound).With(map[string]any{"id": m.Certificate}))
		}
		key, ok := r.In.CertificateKeys[m.Certificate]
		if !ok {
			r.find("error", "SECRET_UNAVAILABLE", "/metrics/certificate", msg.New(certificatesKeyUnavailable).With(map[string]any{"id": m.Certificate}))
		}
		r.secret(metricsKey, key, sources)
	}
	if m.NodeExporter {
		r.file(NodeExporterEnv, "0644", "# Rendered by Andaru from the metrics settings. prometheus-node-exporter.service runs on this file.\nARGS="+nodeExporterArgs+"\n", sources)
	}
}

// passwordDigest is the hex SHA-256 of the metrics password or token, which the exporter compares requests against.
// Trimmed, as one written today is: an older one may have white space around it.
func passwordDigest(value secret.SecretValue) string {
	sum := sha256.Sum256(bytes.TrimSpace([]byte(value)))
	return hex.EncodeToString(sum[:])
}
