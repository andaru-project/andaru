package generation

import "context"

const (
	// rsyslog's configuration, which forwards the journal to a syslog server, and the CA that checks it over TLS; its
	// unit's Andaru drop-in runs it on this file only while it exists.
	syslogConf = "/run/andaru-syslog/rsyslog.conf"
	syslogCA   = "/run/andaru-syslog/ca.crt"
	syslogUnit = "rsyslog.service"
)

// syslog runs rsyslog on the generation's configuration as metrics runs its units: restarted when a file changed or it
// is not active, stopped when forwarding is off.
func (r Realizer) syslog(ctx context.Context, from, to []placed) error {
	return r.runOn(ctx, syslogUnit, from, to, syslogConf, syslogCA)
}
