package generation

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
)

// scheduleLine is a Schedule in a filter: its set, its time zone and its ranges, as internal/render's
// schedulePrefix says.
var scheduleLine = regexp.MustCompile(`(?m)^# schedule (sch_[0-9a-z_]+) (\S+) (\S.*)$`)

// activeSchedules returns the sets of the Schedules in script that are active now. One that does not read is not.
func activeSchedules(script []byte, now time.Time) []string {
	var out []string
	for _, m := range scheduleLine.FindAllSubmatch(script, -1) {
		set := string(m[1])
		loc, err := time.LoadLocation(string(m[2]))
		if err != nil {
			slog.Warn("a Schedule is not active: its time zone does not read", "schedule", set, "error", err)
			continue
		}
		if clientpolicy.ScheduleActive(platformRanges(string(m[3])), now, loc) {
			out = append(out, set)
		}
	}
	return out
}

// platformRanges reads ranges such as "57@22:00-06:00" into pfBlockerNG's, which end on the day they start: one that
// goes past midnight becomes two.
func platformRanges(ranges string) []clientpolicy.PlatformRange {
	var out []clientpolicy.PlatformRange
	for field := range strings.FieldsSeq(ranges) {
		days, hours, _ := strings.Cut(field, "@")
		start, end, _ := strings.Cut(hours, "-")
		var on, next []string
		for _, day := range days {
			n := int(day - '0')
			on, next = append(on, strconv.Itoa(n)), append(next, strconv.Itoa(n%7+1))
		}
		if end > start {
			out = append(out, clientpolicy.PlatformRange{Position: strings.Join(on, ","), Hour: hours})
			continue
		}
		out = append(out, clientpolicy.PlatformRange{Position: strings.Join(on, ","), Hour: start + "-24:00"},
			clientpolicy.PlatformRange{Position: strings.Join(next, ","), Hour: "0:00-" + end})
	}
	return out
}

// scheduleFill returns the nft commands that put the sets of script's Schedules as they are to be now.
func scheduleFill(script []byte, now time.Time) []byte {
	active := map[string]bool{}
	for _, set := range activeSchedules(script, now) {
		active[set] = true
	}
	var out bytes.Buffer
	for _, m := range scheduleLine.FindAllSubmatch(script, -1) {
		set := string(m[1])
		fmt.Fprintf(&out, "flush set inet andaru %s\n", set)
		if active[set] {
			fmt.Fprintf(&out, "add element inet andaru %s { ipv4, ipv6 }\n", set)
		}
	}
	return out.Bytes()
}

// ScheduleState names the live generation and the Schedules of its filter that are active now; "" without a Schedule.
func ScheduleState(stateDir string, now time.Time) (string, error) {
	dir := Dir(stateDir)
	p, err := readPointers(dir)
	if err != nil || p.Live == nil {
		return "", err
	}
	g, err := read(dir, *p.Live, p)
	if err != nil {
		return "", err
	}
	for _, f := range g.Files {
		if f.Path != filterEntry {
			continue
		}
		data, err := g.content(dir, f)
		if err != nil || !scheduleLine.Match(data) {
			return "", err
		}
		return strings.Join(append([]string{strconv.Itoa(g.ID)}, activeSchedules(data, now)...), " "), nil
	}
	return "", nil
}

// FillSchedules puts the sets of the Schedules in the live filter as they are to be now, in one transaction.
func (r Realizer) FillSchedules(ctx context.Context) error {
	return r.fillLive(ctx, func(script []byte) []byte { return scheduleFill(script, r.Now()) })
}
