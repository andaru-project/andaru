package render

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	// SyslogConf is rsyslog's configuration; rsyslog.service runs on it, through Andaru's drop-in, while it exists.
	SyslogConf = "/run/andaru-syslog/rsyslog.conf"
	// SyslogCA is the CA a TLS forwarding checks its server against; without one rsyslog uses the system trust store.
	SyslogCA         = "/run/andaru-syslog/ca.crt"
	systemTrustStore = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
)

// syslogSources select a log source's journal entries as the Logs screen's sources do (logSources in
// internal/engine/logs_api.go), in rsyslog's script over imjournal's fields.
var syslogSources = map[string]string{
	"firewall": `($!_TRANSPORT == "kernel" and $msg startswith "andaru ")`,
	"dhcp":     `$!_SYSTEMD_UNIT == "kea-dhcp4.service" or $!_SYSTEMD_UNIT == "kea-dhcp6.service"`,
	"dns":      `$!_SYSTEMD_UNIT == "unbound.service"`,
	"andaru": `$!SYSLOG_IDENTIFIER == "andaru" or $!SYSLOG_IDENTIFIER == "andaru-engine" or $!SYSLOG_IDENTIFIER == "andaru-web"` +
		` or $!SYSLOG_IDENTIFIER == "andaru-outbound" or $!SYSLOG_IDENTIFIER == "andaru-metrics" or $!SYSLOG_IDENTIFIER == "andaru-update-check"`,
}

// syslogDefaultPorts are the syslog ports of each transport: RFC 5426 and 6587 for UDP and TCP, RFC 5425 for TLS.
var syslogDefaultPorts = map[string]int{"udp": 514, "tcp": 514, "tls": 6514}

// syslog renders rsyslog's configuration for an enabled forwarding: imjournal reads the journal from where it stopped,
// and omfwd sends the sources' entries in RFC 5424. A server that is down holds them in a queue that spills to disk,
// retried until it answers. rsyslog writes no local log and listens nowhere.
func (r *renderer) syslog() {
	if r.d.Logs == nil || r.d.Logs.Forwarding == nil || !r.d.Logs.Forwarding.Enabled {
		return
	}
	f := r.d.Logs.Forwarding
	port := f.Port
	if port == 0 {
		port = syslogDefaultPorts[f.Transport]
	}
	var match []string
	for _, s := range []string{"firewall", "dhcp", "dns", "andaru"} {
		if slices.Contains(f.Sources, s) {
			match = append(match, syslogSources[s])
		}
	}
	// The host is a name or an address (config's validation), so it needs no quoting.
	action := []string{`type="omfwd"`, fmt.Sprintf("target=%q", f.Host), `port="` + strconv.Itoa(port) + `"`, `template="RSYSLOG_SyslogProtocol23Format"`}
	sources := []string{"/logs"}
	if f.Transport == "udp" {
		action = append(action, `protocol="udp"`)
	} else {
		// RFC 6587's octet counting, which RFC 5425 requires over TLS, keeps a message's line breaks.
		action = append(action, `protocol="tcp"`, `tcp_framing="octet-counted"`)
	}
	if f.Transport == "tls" {
		ca := systemTrustStore
		if f.CAID != "" {
			ca, sources = SyslogCA, []string{"/logs", "/pki"}
			if i := slices.IndexFunc(r.d.PKI.CAs, func(c certificate) bool { return c.ID == f.CAID }); i >= 0 {
				r.file(SyslogCA, "0644", strings.TrimRight(r.d.PKI.CAs[i].CertPEM, "\n")+"\n", sources)
			} else {
				r.find("error", "CERTIFICATE_UNAVAILABLE", "/logs/forwarding/caId", msg.New(certificatesCaNotFound).With(map[string]any{"id": f.CAID}))
			}
		}
		// x509/name checks the certificate's chain and that it names the host.
		action = append(action, `streamDriver="ossl"`, `streamDriverMode="1"`, `streamDriverAuthMode="x509/name"`,
			fmt.Sprintf("streamDriverPermittedPeers=%q", f.Host), fmt.Sprintf("streamDriver.CAFile=%q", ca))
	}
	action = append(action, `queue.type="LinkedList"`, `queue.filename="forward"`, `queue.maxDiskSpace="256m"`,
		`queue.saveOnShutdown="on"`, `action.resumeRetryCount="-1"`, `action.resumeInterval="10"`)
	conf := "# Rendered by Andaru from the log settings. rsyslog.service runs on this file while it exists.\n" +
		"global(workDirectory=\"/var/lib/rsyslog\")\n" +
		// Enabled for the first time, it starts at the journal's end rather than sending everything the journal holds.
		"module(load=\"imjournal\" StateFile=\"imjournal.state\" IgnorePreviousMessages=\"on\")\n" +
		"if " + strings.Join(match, "\n  or ") + " then {\n" +
		"  action(" + strings.Join(action, "\n    ") + ")\n}\n"
	r.file(SyslogConf, "0644", conf, sources)
}
