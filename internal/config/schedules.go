package config

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"
	_ "time/tzdata" // without zones, a rule that refuses at set times would never do so

	"github.com/andaru-project/andaru/internal/msg"
)

// clockZoneUnknown is the message key of a time zone that does not exist.
const clockZoneUnknown msg.Key = "config.clock.zoneUnknown"

// zoneName is the form of an IANA zone's name, Area/Location, or UTC. The host's zone database holds other files that Go would
// load too, such as localtime.
var zoneName = regexp.MustCompile(`^(UTC|[A-Z][A-Za-z]+(/[A-Z][A-Za-z0-9_+-]*)+)$`)

// clockSettings are the box's time zone, by its IANA name, which Schedules follow; UTC without them. The operating system and
// its logs stay in UTC.
type clockSettings struct {
	TimeZone string `json:"timeZone"`
}

// schedule is a named set of weekly times.
type schedule struct {
	identity
	Ranges []scheduleRange `json:"ranges"`
}

// scheduleRange is from Start to End, "HH:MM", on each of Weekdays, 1 for Monday to 7 for Sunday. An End that is not after Start
// is on the next day, so equal ones are 24 hours.
type scheduleRange struct {
	Weekdays []int  `json:"weekdays"`
	Start    string `json:"start"`
	End      string `json:"end"`
}

// validateSchedules checks the Schedules and the time zone; the schema holds the form of the times and the weekdays.
func validateSchedules(d *declaration) []FieldError {
	var out []FieldError
	seen := map[string]bool{}
	for i, s := range d.Schedules {
		p := fmt.Sprintf("/schedules/%d", i)
		if seen[s.ID] {
			out = append(out, fieldError(p+"/id", msg.New(objectDuplicateId)))
		}
		if invalidText(s.Name, true) {
			out = append(out, fieldError(p+"/name", msg.New(objectControlOrFormat)))
		}
		if seen["name:"+s.Name] {
			out = append(out, fieldError(p+"/name", msg.New(objectNameExists)))
		}
		seen[s.ID], seen["name:"+s.Name] = true, true
	}
	if d.Clock != nil {
		if _, err := time.LoadLocation(d.Clock.TimeZone); err != nil || !zoneName.MatchString(d.Clock.TimeZone) {
			out = append(out, fieldError("/clock/timeZone", msg.New(clockZoneUnknown)))
		}
	}
	return out
}

// realizeSchedules leaves in d, a declaration, the Schedules that an enabled rule or policy of pfBlockerNG names, without their names and
// descriptions, and the time zone beside them or pfBlockerNG: nothing else of them is rendered.
func realizeSchedules(d map[string]json.RawMessage) {
	var rules []rule
	var schedules []struct {
		ID     string          `json:"id"`
		Ranges json.RawMessage `json:"ranges"`
	}
	var pfb struct{ Policies []pfbPolicy }
	_, _, _ = json.Unmarshal(d["rules"], &rules), json.Unmarshal(d["pfblockerng"], &pfb), json.Unmarshal(d["schedules"], &schedules)
	used := schedules[:0]
	for _, s := range schedules {
		if slices.ContainsFunc(rules, func(r rule) bool { return r.Enabled && r.Schedule == s.ID }) ||
			slices.ContainsFunc(pfb.Policies, func(p pfbPolicy) bool { return p.Enabled && p.Schedule == s.ID }) {
			used = append(used, s)
		}
	}
	if len(used) == 0 {
		delete(d, "schedules")
		if _, on := d["pfblockerng"]; !on { // which counts the times of its own Updates in the zone
			delete(d, "clock")
		}
		return
	}
	d["schedules"], _ = json.Marshal(used)
}
