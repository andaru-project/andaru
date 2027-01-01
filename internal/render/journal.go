package render

import (
	"cmp"
	"fmt"
)

// These override the image's journald drop-ins of the same names: the first keeps logs for 30 days, the others, the
// firewall log's and the DNS log's, 1024 MB of them for 30 days.
const (
	JournaldDropIn         = "/run/systemd/journald.conf.d/50-andaru.conf"
	JournaldFirewallDropIn = "/run/systemd/journald@firewall.conf.d/50-andaru.conf"
	JournaldDNSDropIn      = "/run/systemd/journald@dns.conf.d/50-andaru.conf"
)

// journal renders the limits of the journals a configuration sets; without them the image's defaults apply.
func (r *renderer) journal() {
	l := r.d.Logs
	if l == nil {
		return
	}
	retention := func(days int) string { return fmt.Sprintf("MaxRetentionSec=%dday", days) }
	if l.RetentionDays > 0 {
		r.file(JournaldDropIn, "0644", ini(section{"Journal", []string{retention(l.RetentionDays)}}), []string{"/logs"})
		// The DNS log keeps the same days in a journal of its own. It replaces the image's file whole, so it holds the
		// image's other limits too.
		r.file(JournaldDNSDropIn, "0644", ini(section{"Journal", []string{
			"SystemMaxUse=1024M", "SystemMaxFileSize=8M", "SystemMaxFiles=128", "RateLimitBurst=100000", retention(l.RetentionDays),
		}}), []string{"/logs"})
	}
	if f := l.Firewall; f != nil {
		// It replaces the image's file whole, so it holds both.
		r.file(JournaldFirewallDropIn, "0644", ini(section{"Journal", []string{
			fmt.Sprintf("SystemMaxUse=%dM", cmp.Or(f.MaxSizeMB, 1024)), retention(cmp.Or(f.RetentionDays, 30)),
		}}), []string{"/logs"})
	}
}
