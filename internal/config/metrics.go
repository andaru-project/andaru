package config

import (
	"fmt"
	"slices"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the metrics listener.
const (
	metricsListenRequired   msg.Key = "config.metrics.listenRequired"
	metricsPortNodeExporter msg.Key = "config.metrics.portNodeExporter"
	metricsSecretNotStored  msg.Key = "config.metrics.secretNotStored"
	metricsVirtualNotHeld   msg.Key = "config.metrics.virtualNotHeld"
	metricsVirtualNotSingle msg.Key = "config.metrics.virtualNotSingle"
)

// MetricsNodeExporterPort is node_exporter's own port, on loopback; the listener may not take it.
const MetricsNodeExporterPort = 9199

// metricsListener and nodeExporterListener name the listener and node_exporter in hostListeners.
const (
	metricsListener      = "the metrics listener"
	nodeExporterListener = "node_exporter"
)

// metricsService is the listener scrapers reach the metrics of node_exporter, pfBlockerNG and the add-ons through, on
// the segments and virtual addresses it names.
type metricsService struct {
	Enabled          bool        `json:"enabled"`
	NodeExporter     bool        `json:"nodeExporter"`
	Segments         []string    `json:"segments"`
	VirtualAddresses []string    `json:"virtualAddresses,omitempty"`
	Port             int         `json:"port"`
	Certificate      string      `json:"certificate,omitempty"`
	Auth             metricsAuth `json:"auth"`
}

// metricsAuth is how scrapers authenticate: basic (Username and Password), bearer (Token) or none.
type metricsAuth struct {
	Method   string           `json:"method"`
	Username string           `json:"username,omitempty"`
	Password *secretReference `json:"password,omitempty"`
	Token    *secretReference `json:"token,omitempty"`
}

// secrets are m's secret references; the method's one, as only it may be set.
func (m *metricsService) secrets() []channelSecret {
	var out []channelSecret
	if m.Auth.Password != nil {
		out = append(out, channelSecret{"/auth/password", m.Auth.Password})
	}
	if m.Auth.Token != nil {
		out = append(out, channelSecret{"/auth/token", m.Auth.Token})
	}
	return out
}

func metricsSecretFields(value map[string]any) []secretField {
	auth, ok := value["auth"].(map[string]any)
	if !ok {
		return nil
	}
	return []secretField{{"/auth/password", auth, "password"}, {"/auth/token", auth, "token"}}
}

// prepareKept keeps old's stored secret in each of fields, of the metrics listener or the sign-in provider, that a
// client writes as {}.
func prepareKept(fields []secretField, old any) (string, error) {
	for _, s := range fields {
		if m, ok := s.parent[s.name].(map[string]any); !ok || len(m) > 0 {
			continue
		}
		ref := acmeRefAt(old, s.path)
		if ref == nil {
			return s.path, msg.New(metricsSecretNotStored)
		}
		s.parent[s.name] = secretRefMap(ref)
	}
	return "", nil
}

// segmentRefs refuses the ids, at path, that are listed twice or name no segment.
func segmentRefs(d *declaration, path string, ids []string) (out []FieldError) {
	for j, id := range ids {
		p := fmt.Sprintf("%s/%d", path, j)
		if slices.Contains(ids[:j], id) {
			out = append(out, fieldError(p, msg.New(objectSegmentListedTwice)))
		} else if !slices.ContainsFunc(d.Segments, func(s segment) bool { return s.ID == id }) {
			out = append(out, fieldError(p, msg.New(objectSegmentMissing)))
		}
	}
	return out
}

// validateMetrics refuses a listener that cannot work. A disabled one renders nothing, so it keeps only its references
// and its own syntax, and never blocks other saves.
func validateMetrics(d *declaration) []FieldError {
	m := d.Metrics
	if m == nil {
		return nil
	}
	var out []FieldError
	bad := func(path string, e *msg.Error) { out = append(out, fieldError(path, e)) }
	out = append(out, segmentRefs(d, "/metrics/segments", m.Segments)...)
	for j, id := range m.VirtualAddresses {
		p := fmt.Sprintf("/metrics/virtualAddresses/%d", j)
		i := slices.IndexFunc(d.VirtualAddresses, func(v virtualAddress) bool { return v.ID == id })
		switch {
		case slices.Contains(m.VirtualAddresses[:j], id):
			bad(p, msg.New(virtualDnsListedTwice))
		case i < 0:
			bad(p, msg.New(virtualDnsMissing))
		case m.Enabled && !d.VirtualAddresses[i].held():
			// The firewall does not hold an address answered by proxy ARP or NDP: it forwards its traffic.
			bad(p, msg.New(metricsVirtualNotHeld))
		case m.Enabled:
			// The listener's rule names one address; a block's others would not answer, and no scrape URL names them.
			if x, ok := vipPrefix(d.VirtualAddresses[i]); ok && !x.IsSingleIP() {
				bad(p, msg.New(metricsVirtualNotSingle))
			}
		}
	}
	if m.Certificate != "" && !slices.ContainsFunc(d.PKI.Certificates, func(c pkiCertificate) bool { return c.ID == m.Certificate }) {
		bad("/metrics/certificate", msg.New(objectCertificateUnknown))
	}
	if !m.Enabled {
		return out
	}
	if len(m.Segments)+len(m.VirtualAddresses) == 0 {
		bad("/metrics/segments", msg.New(metricsListenRequired))
	}
	if m.Port == MetricsNodeExporterPort {
		bad("/metrics/port", msg.New(metricsPortNodeExporter).With(map[string]any{"port": m.Port}))
	}
	for _, l := range hostListeners(d) {
		switch {
		case l.protocol != "tcp" || l.what == metricsListener || l.what == nodeExporterListener:
		case l.port == m.Port:
			bad("/metrics/port", portTaken(l, "tcp"))
		case l.port == MetricsNodeExporterPort && m.NodeExporter:
			bad("/metrics/nodeExporter", portTaken(l, "tcp"))
		}
	}
	return out
}
