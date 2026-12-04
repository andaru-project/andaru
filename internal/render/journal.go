package render

import "strconv"

// JournaldDropIn overrides the image's journald drop-in of the same name, which keeps logs for 30 days.
const JournaldDropIn = "/run/systemd/journald.conf.d/50-andaru.conf"

// journal renders the log retention a configuration sets; without one the image's default applies.
func (r *renderer) journal() {
	if l := r.d.Logs; l != nil && l.RetentionDays > 0 {
		r.file(JournaldDropIn, "0644", ini(section{"Journal", []string{"MaxRetentionSec=" + strconv.Itoa(l.RetentionDays) + "day"}}), []string{"/logs"})
	}
}
