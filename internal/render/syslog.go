package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	// SyslogConf is rsyslog's configuration; rsyslog.service runs on it, through Andaru's drop-in, while it exists.
	SyslogConf = "/run/andaru-syslog/rsyslog.conf"
	// SyslogFirewallConf is the firewall log's, which andaru-syslog@firewall.service runs on while it exists: an rsyslog
	// reads one journal, and that log has its own.
	SyslogFirewallConf = "/run/andaru-syslog/firewall.conf"
	// SyslogDNSConf is the same for the DNS log, for andaru-syslog@dns.service.
	SyslogDNSConf = "/run/andaru-syslog/dns.conf"
	// SyslogCA is the CA a TLS forwarding checks its server against; without one rsyslog uses the system trust store.
	SyslogCA         = "/run/andaru-syslog/ca.crt"
	systemTrustStore = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
)

// CoredumpMessageID is the message ID of systemd-coredump's report of a crash.
const CoredumpMessageID = "fc2e22bc6ee647b6b90729ab34a250b1"

// syslogUnit selects a unit's own entries, and systemd's and systemd-coredump's reports about it. A crash report names
// the unit and has its message ID in fields any program can send, so its writer must be systemd-coredump. That gives up
// root before it writes, and may have exited when journald looks up its unit; its SELinux label comes with the entry.
func syslogUnit(units ...string) string {
	var out []string
	for _, u := range units {
		out = append(out, fmt.Sprintf(`$!_SYSTEMD_UNIT == %[1]q or ($!_PID == "1" and $!UNIT == %[1]q)`+
			` or ($!_UID == "0" and $!OBJECT_SYSTEMD_UNIT == %[1]q)`+
			` or ($!COREDUMP_UNIT == %[1]q and $!MESSAGE_ID == %[2]q and $!_SELINUX_CONTEXT startswith "system_u:system_r:systemd_coredump_t:")`, u, CoredumpMessageID))
	}
	return strings.Join(out, "\n  or ")
}

// Andaru's journal entries are its programs' identifiers, which any program can claim, from a writer journald itself
// names (systemd.journal-fields(7): a field whose name starts with "_" is trusted): root, as the engine and its
// helpers run, or the unit of the service that runs as a user of its own under that identifier. Not the executable or
// the slice: journald reads those from /proc when it takes a line, and a helper that has exited by then has neither.
// The writer's user comes with its socket, and journald keeps a stream's unit for a writer that is gone.
var (
	// AndaruRootIdentifiers are the identifiers of Andaru's programs that run as root: not andaru-addon-script, the
	// add-ons' script messages that the helpers log for them and addons.read guards.
	AndaruRootIdentifiers = []string{"andaru", "andaru-engine", "andaru-update-check", "andaru-update-state", "andaru-update-trial"}
	// AndaruServices are Andaru's services that run as users of their own, each under its name from <name>.service:
	// pfBlockerNG's Core and Outpost are among them.
	AndaruServices = []string{"andaru-firewall-log", "andaru-metrics", "andaru-netplane", "andaru-outbound", "andaru-web", "pfblockerng-core", "pfblockerng-outpost"}
	// CoreBouncerIdentifier is the name under which pfBlockerNG's Core writes what its CrowdSec bouncer says, such as why
	// a read from the server failed.
	CoreBouncerIdentifier = "pfb_crowdsec"
	// AndaruReported are the services whose systemd messages are Andaru's too, as one that is killed says nothing itself:
	// the engine and AndaruServices. Andaru's other root programs run once or by a timer, and would add lines at every
	// run.
	AndaruReported = append([]string{"andaru-engine"}, AndaruServices...)
)

// syslogAndaru selects Andaru's entries, as AndaruRootIdentifiers and AndaruServices say, and systemd's about
// AndaruReported. Any program can send UNIT, so its writer must be PID 1. systemd writes to the main journal even about
// a service that logs to one of its own.
func syslogAndaru() string {
	var ids []string
	for _, id := range AndaruRootIdentifiers {
		ids = append(ids, fmt.Sprintf("$!SYSLOG_IDENTIFIER == %q", id))
	}
	out := []string{`($!_UID == "0" and (` + strings.Join(ids, " or ") + "))"}
	for _, s := range AndaruServices {
		out = append(out, fmt.Sprintf("($!_SYSTEMD_UNIT == %q and $!SYSLOG_IDENTIFIER == %q)", s+".service", s))
	}
	out = append(out, fmt.Sprintf("($!_SYSTEMD_UNIT == %q and $!SYSLOG_IDENTIFIER == %q)", "pfblockerng-core.service", CoreBouncerIdentifier))
	var units []string
	for _, s := range AndaruReported {
		units = append(units, fmt.Sprintf("$!UNIT == %q", s+".service"))
	}
	out = append(out, `($!_PID == "1" and (`+strings.Join(units, " or ")+"))")
	return "(" + strings.Join(out, " or ") + ")"
}

// syslogSources select a log source's journal entries as the Logs screen's sources do (logSources in
// internal/engine/logs_api.go), in rsyslog's script over imjournal's fields, in the screen's order. The entries are in
// the journal that the rsyslog of conf reads; the DNS source has some in two.
var syslogSources = []struct{ name, conf, match string }{
	{"firewall", SyslogFirewallConf, syslogUnit("andaru-firewall-log.service", "pfblockerng-core.service")},
	{"dhcp", SyslogConf, syslogUnit("kea-dhcp4.service", "kea-dhcp6.service")},
	{"dns", SyslogConf, syslogUnit("unbound.service")},
	{"dns", SyslogDNSConf, syslogUnit("pfblockerng-core.service")},
	{"andaru", SyslogConf, syslogAndaru()},
}

// syslogDefaultPorts are the syslog ports of each transport: RFC 5426 and 6587 for UDP and TCP, RFC 5425 for TLS.
var syslogDefaultPorts = map[string]int{"udp": 514, "tcp": 514, "tls": 6514}

// syslog renders rsyslog's configuration for an enabled forwarding: imjournal reads the journal from where it stopped,
// and omfwd sends the sources' entries in RFC 5424. A server that is down holds them in a queue that spills to disk,
// retried until it answers; each destination has its own queue, so entries never go to a server they were not queued
// for. rsyslog writes no local log and listens nowhere. The firewall log and the DNS log, journals of their own, have an
// rsyslog each, with its own position and queue.
func (r *renderer) syslog() {
	if r.d.Logs == nil || r.d.Logs.Forwarding == nil || !r.d.Logs.Forwarding.Enabled {
		return
	}
	f := r.d.Logs.Forwarding
	port := f.Port
	if port == 0 {
		port = syslogDefaultPorts[f.Transport]
	}
	// The host is a name or an address (config's validation), so it needs no quoting.
	action := []string{`type="omfwd"`, fmt.Sprintf("target=%q", f.Host), fmt.Sprintf(`port="%d"`, port), `template="RSYSLOG_SyslogProtocol23Format"`}
	sources := []string{"/logs"}
	if f.Transport == "udp" {
		action = append(action, `protocol="udp"`)
	} else {
		// RFC 6587's octet counting, which RFC 5425 requires over TLS.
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
		// x509/name checks the certificate's chain and that it names the host; with PrioritizeSAN only by its subject
		// alternative names (RFC 9525): rsyslog 8.2604 accepts no certificate naming the host in its common name alone.
		action = append(action, `streamDriver="ossl"`, `streamDriverMode="1"`, `streamDriverAuthMode="x509/name"`,
			fmt.Sprintf("streamDriverPermittedPeers=%q", f.Host), `streamDriver.PrioritizeSAN="on"`, fmt.Sprintf("streamDriver.CAFile=%q", ca))
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s %s %d", f.Transport, f.Host, port)))
	// rsyslog 8.2604 loses the entries it is sending if it stops while the server is down, so it sends one at a time.
	action = append(action, `queue.type="LinkedList"`, `queue.dequeueBatchSize="1"`, fmt.Sprintf(`queue.filename="forward-%s"`, hex.EncodeToString(sum[:4])),
		`queue.maxDiskSpace="256m"`, `queue.saveOnShutdown="on"`, `action.resumeRetryCount="-1"`, `action.resumeInterval="10"`)
	for _, c := range []struct{ path, unit, state string }{
		{SyslogConf, "rsyslog.service", "/var/lib/rsyslog"},
		{SyslogFirewallConf, "andaru-syslog@firewall.service", "/var/lib/rsyslog/firewall"},
		{SyslogDNSConf, "andaru-syslog@dns.service", "/var/lib/rsyslog/dns"},
	} {
		var match []string
		for _, s := range syslogSources {
			if slices.Contains(f.Sources, s.name) && s.conf == c.path {
				match = append(match, s.match)
			}
		}
		if len(match) == 0 {
			continue
		}
		conf := "# Rendered by Andaru from the log settings. " + c.unit + " runs on this file while it exists.\n" +
			"global(workDirectory=\"" + c.state + "\")\n" +
			// Without a position (the first time, or after forwarding was disabled) it starts at the journal's end rather
			// than sending everything the journal holds; no rate limit drops an entry before the sources select it.
			"module(load=\"imjournal\" StateFile=\"imjournal.state\" IgnorePreviousMessages=\"on\" Ratelimit.Interval=\"0\")\n" +
			"if " + strings.Join(match, "\n  or ") + " then {\n" +
			"  action(" + strings.Join(action, "\n    ") + ")\n}\n"
		r.file(c.path, "0644", conf, sources)
	}
}
