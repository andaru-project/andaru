package render

import (
	"cmp"
	"fmt"
)

// JournaldDropIn and JournaldFirewallDropIn override the image's journald drop-ins of the same names: the first keeps
// logs for 30 days, the second, the firewall log's, 1024 MB of them for 30 days.
const (
	JournaldDropIn         = "/run/systemd/journald.conf.d/50-andaru.conf"
	JournaldFirewallDropIn = "/run/systemd/journald@firewall.conf.d/50-andaru.conf"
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
	}
	if f := l.Firewall; f != nil {
		// It replaces the image's file whole, so it holds both.
		r.file(JournaldFirewallDropIn, "0644", ini(section{"Journal", []string{
			fmt.Sprintf("SystemMaxUse=%dM", cmp.Or(f.MaxSizeMB, 1024)), retention(cmp.Or(f.RetentionDays, 30)),
		}}), []string{"/logs"})
	}
}
