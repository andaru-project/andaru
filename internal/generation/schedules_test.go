package generation

import (
	"strings"
	"testing"
	"time"
)

const scheduled = "# schedule sch_night Europe/Amsterdam 57@22:00-06:00 1@09:00-17:00\n" +
	"# schedule sch_sunday Europe/Amsterdam 7@00:00-00:00\n" +
	"table inet andaru {\n\tset sch_night { type nf_proto; }\n\tset sch_sunday { type nf_proto; }\n}\n"

// The times are UTC and the Schedules follow Amsterdam, an hour ahead of it in winter and two in summer. Weekday 5 is Friday.
func TestScheduleStates(t *testing.T) {
	for at, want := range map[string]string{
		"2026-12-18T20:59:59Z": "",                     // Friday 21:59:59
		"2026-12-18T21:00:00Z": "sch_night",            // Friday 22:00
		"2026-12-19T04:59:59Z": "sch_night",            // Saturday 05:59:59, the night that began on Friday
		"2026-12-19T05:00:00Z": "",                     // Saturday 06:00
		"2026-12-19T22:30:00Z": "",                     // Saturday 23:30, still Saturday in Amsterdam
		"2026-12-19T23:00:00Z": "sch_sunday",           // Sunday 00:00
		"2026-12-20T21:00:00Z": "sch_night sch_sunday", // Sunday 22:00
		"2026-12-20T23:30:00Z": "sch_night",            // Monday 00:30, the night that began on Sunday
		"2026-12-21T08:00:00Z": "sch_night",            // Monday 09:00
		"2026-07-03T20:00:00Z": "sch_night",            // Friday 22:00 in summer
		"2026-07-03T19:59:59Z": "",
	} {
		now, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(activeSchedules([]byte(scheduled), now), " "); got != want {
			t.Errorf("at %s active are %q, want %q", at, got, want)
		}
	}
}

// Every set is emptied first, so a Schedule that is over is off; one whose line does not read stays off.
func TestScheduleFill(t *testing.T) {
	now := time.Date(2026, 12, 18, 21, 0, 0, 0, time.UTC)
	want := "flush set inet andaru sch_night\nadd element inet andaru sch_night { ipv4, ipv6 }\nflush set inet andaru sch_sunday\n"
	if got := string(scheduleFill([]byte(scheduled), now)); got != want {
		t.Fatalf("fill\n%s", got)
	}
	if got := string(scheduleFill([]byte(strings.ReplaceAll(scheduled, "Europe/Amsterdam", "Europe/Atlantis")), now)); strings.Contains(got, "add") {
		t.Fatalf("an unknown zone is active:\n%s", got)
	}
	if got := scheduleFill([]byte("table inet andaru {\n}\n"), now); got != nil {
		t.Fatalf("no Schedule: %s", got)
	}
}
