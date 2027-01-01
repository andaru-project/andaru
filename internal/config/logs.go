package config

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
)

// Message keys of the log settings.
const (
	logsForwardingHostInvalid msg.Key = "config.logs.forwardingHostInvalid"
	logsForwardingSourceTwice msg.Key = "config.logs.forwardingSourceTwice"
	logsForwardingCaNotTLS    msg.Key = "config.logs.forwardingCaNotTls"
	logsForwardingCaNotRoot   msg.Key = "config.logs.forwardingCaNotRoot"
	logsForwardingTLSAddress  msg.Key = "config.logs.forwardingTlsAddress"
)

// logSettings is how long the journal keeps logs, and where it forwards them. Without a retention the image's default
// applies, 30 days. Firewall is the firewall log's, which has a journal of its own, and DNS says whether there is a DNS log.
type logSettings struct {
	RetentionDays int            `json:"retentionDays,omitempty"`
	Firewall      *firewallLog   `json:"firewall,omitempty"`
	DNS           *dnsLog        `json:"dns,omitempty"`
	Forwarding    *logForwarding `json:"forwarding,omitempty"`
}

// firewallLog is how long the firewall log keeps packets, how large it grows, and whether it holds what the default
// policy drops. Without a value the image's default applies, 30 days and 1024 MB.
type firewallLog struct {
	RetentionDays int  `json:"retentionDays,omitempty"`
	MaxSizeMB     int  `json:"maxSizeMB,omitempty"`
	DefaultPolicy bool `json:"defaultPolicy,omitempty"`
}

// dnsLog says whether what pfB-DNS answers and blocks is logged. Without it, it is.
type dnsLog struct {
	Enabled bool `json:"enabled"`
}

// logForwarding sends the journal's entries of Sources to one syslog server, in RFC 5424. Port 0 is the transport's
// default; CAID, for TLS only, names the CA that signs the server's certificate, and without it the system trust store
// checks it.
type logForwarding struct {
	Enabled   bool     `json:"enabled"`
	Host      string   `json:"host"`
	Port      int      `json:"port,omitempty"`
	Transport string   `json:"transport"`
	Sources   []string `json:"sources"`
	CAID      string   `json:"caId,omitempty"`
}

// validateLogs checks the forwarding server and the references the schema cannot. A disabled forwarding renders
// nothing, but it keeps its own syntax so it can be enabled as it is.
func validateLogs(d *declaration) []FieldError {
	if d.Logs == nil || d.Logs.Forwarding == nil {
		return nil
	}
	f := d.Logs.Forwarding
	var out []FieldError
	bad := func(path string, e *msg.Error) { out = append(out, fieldError(path, e)) }
	a, e := netip.ParseAddr(f.Host)
	a = a.Unmap() // an IPv4-mapped address is judged as the IPv4 address it carries
	switch {
	case !validHost(f.Host) || e == nil && (!validUnicast(a) || a.IsLinkLocalUnicast()):
		bad("/logs/forwarding/host", msg.New(logsForwardingHostInvalid))
	case e == nil && f.Transport == "tls":
		// rsyslog checks a certificate's DNS names, and perhaps its common name, never its IP addresses.
		bad("/logs/forwarding/host", msg.New(logsForwardingTLSAddress))
	}
	for j, s := range f.Sources {
		if slices.Contains(f.Sources[:j], s) {
			bad(fmt.Sprintf("/logs/forwarding/sources/%d", j), msg.New(logsForwardingSourceTwice))
		}
	}
	switch {
	case f.CAID == "":
	case f.Transport != "tls":
		bad("/logs/forwarding/caId", msg.New(logsForwardingCaNotTLS))
	case !slices.ContainsFunc(d.PKI.CAs, func(c pkiCA) bool { return c.ID == f.CAID }):
		bad("/logs/forwarding/caId", msg.New(fieldCaUnknown))
	case !slices.ContainsFunc(d.PKI.CAs, func(c pkiCA) bool {
		_, cert, err := pki.Inspect([]byte(c.CertPEM))
		return c.ID == f.CAID && (err != nil || pki.SelfSigned(cert)) // validatePKI reports a PEM that does not parse
	}):
		// rsyslog's OpenSSL trusts no chain through an intermediate alone (#482): a root CA is self-signed.
		bad("/logs/forwarding/caId", msg.New(logsForwardingCaNotRoot))
	}
	return out
}
