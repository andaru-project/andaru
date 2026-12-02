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
)

// MetricsNodeExporterPort is node_exporter's own port, on loopback; the listener may not take it.
const MetricsNodeExporterPort = 9199

// metricsListener names the listener in hostListeners.
const metricsListener = "the metrics listener"

// metricsService is the listener scrapers reach node_exporter and the add-ons' metrics through, on the segments and
// virtual addresses it names.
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

func (m *metricsService) secrets() []channelSecret {
	return []channelSecret{{"/auth/password", m.Auth.Password}, {"/auth/token", m.Auth.Token}}
}

func metricsSecretFields(value map[string]any) []secretField {
	auth, ok := value["auth"].(map[string]any)
	if !ok {
		return nil
	}
	return []secretField{{"/auth/password", auth, "password"}, {"/auth/token", auth, "token"}}
}

// prepareMetrics keeps a stored secret a client writes as {}.
func prepareMetrics(value map[string]any, old any) (string, error) {
	auth, _ := value["auth"].(map[string]any)
	before, _ := old.(*metricsService)
	for _, s := range metricsSecretFields(value) {
		if m, ok := auth[s.name].(map[string]any); !ok || len(m) > 0 {
			continue
		}
		var ref *secretReference
		if before != nil {
			ref = map[string]*secretReference{"password": before.Auth.Password, "token": before.Auth.Token}[s.name]
		}
		if ref == nil {
			return s.path, msg.New(metricsSecretNotStored)
		}
		auth[s.name] = secretRefMap(ref)
	}
	return "", nil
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
	for j, id := range m.Segments {
		p := fmt.Sprintf("/metrics/segments/%d", j)
		if slices.Contains(m.Segments[:j], id) {
			bad(p, msg.New(objectSegmentListedTwice))
		} else if !slices.ContainsFunc(d.Segments, func(s segment) bool { return s.ID == id }) {
			bad(p, msg.New(objectSegmentMissing))
		}
	}
	for j, id := range m.VirtualAddresses {
		p := fmt.Sprintf("/metrics/virtualAddresses/%d", j)
		i := slices.IndexFunc(d.VirtualAddresses, func(v virtualAddress) bool { return v.ID == id })
		switch {
		case slices.Contains(m.VirtualAddresses[:j], id):
			bad(p, msg.New(virtualDnsListedTwice))
		case i < 0:
			bad(p, msg.New(virtualDnsMissing))
		case !d.VirtualAddresses[i].held():
			// The firewall does not hold an address answered by proxy ARP or NDP: it forwards its traffic.
			bad(p, msg.New(metricsVirtualNotHeld))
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
	} else {
		for _, l := range hostListeners(d) {
			if l.protocol != "tcp" || l.port != m.Port || l.what == metricsListener {
				continue
			}
			params := map[string]any{"port": l.port, "protocol": "tcp"}
			switch l.what {
			case webListener:
				bad("/metrics/port", msg.New(addonPortsPortTakenByWeb).With(params))
			case acmeListener:
				bad("/metrics/port", msg.New(addonPortsPortTakenByACME).With(params))
			default:
				params["service"] = l.what
				bad("/metrics/port", msg.New(addonPortsPortTakenByService).With(params))
			}
			break
		}
	}
	return out
}
