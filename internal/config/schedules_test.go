package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	schA = "sch_00000001-0000-4000-8000-000000000001"
	schB = "sch_00000002-0000-4000-8000-000000000002"
)

func scheduleFixture(t *testing.T, schedules ...any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	d["schedules"] = append([]any{}, schedules...)
	return d
}

func weekly(id, name string, ranges ...any) map[string]any {
	return map[string]any{"id": id, "name": name, "ranges": ranges}
}

func hours(start, end string, weekdays ...any) map[string]any {
	if weekdays == nil {
		weekdays = []any{}
	}
	return map[string]any{"weekdays": weekdays, "start": start, "end": end}
}

func TestScheduleCanonicalForm(t *testing.T) {
	got := accepted(t, scheduleFixture(t, weekly(schB, "Night", hours("22:00", "06:00", 7, 1)), weekly(schA, "Work", hours("09:00", "17:00", 1), hours("00:00", "00:00", 6))))
	if len(got.Schedules) != 2 || got.Schedules[0].ID != schA || got.Schedules[1].ID != schB {
		t.Fatalf("schedules %+v", got.Schedules)
	}
	if r := got.Schedules[1].Ranges[0]; !slices.Equal(r.Weekdays, []int{1, 7}) || r.Start != "22:00" || r.End != "06:00" {
		t.Fatalf("range %+v", r)
	}
	if got := accepted(t, scheduleFixture(t)); got.Schedules != nil {
		t.Fatalf("an empty list stays absent: %+v", got.Schedules)
	}
}

func TestScheduleValidation(t *testing.T) {
	const p = "/schedules/0"
	for name, c := range map[string]struct {
		ranges []any
		path   string
	}{
		"no range":          {[]any{}, p + "/ranges"},
		"no weekday":        {[]any{hours("09:00", "17:00")}, p + "/ranges/0/weekdays"},
		"weekday 0":         {[]any{hours("09:00", "17:00", 0)}, p + "/ranges/0/weekdays/0"},
		"weekday 8":         {[]any{hours("09:00", "17:00", 8)}, p + "/ranges/0/weekdays/0"},
		"a weekday twice":   {[]any{hours("09:00", "17:00", 1, 1)}, p + "/ranges/0/weekdays"},
		"24:00":             {[]any{hours("09:00", "24:00", 1)}, p + "/ranges/0/end"},
		"no leading zero":   {[]any{hours("9:00", "17:00", 1)}, p + "/ranges/0/start"},
		"minute 60":         {[]any{hours("09:60", "17:00", 1)}, p + "/ranges/0/start"},
		"the second as bad": {[]any{hours("09:00", "17:00", 1), hours("09:00", "x", 1)}, p + "/ranges/1/end"},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, scheduleFixture(t, weekly(schA, "Work", c.ranges...)), c.path) })
	}
	work := hours("09:00", "17:00", 1)
	t.Run("duplicate name", func(t *testing.T) {
		refusedWith(t, scheduleFixture(t, weekly(schA, "Work", work), weekly(schB, "Work", work)), "/schedules/1/name", "Name already exists")
	})
	t.Run("duplicate ID", func(t *testing.T) {
		refusedAt(t, scheduleFixture(t, weekly(schA, "Work", work), weekly(schA, "Other", work)), "/schedules/1/id")
	})
	t.Run("name control", func(t *testing.T) {
		refusedAt(t, scheduleFixture(t, weekly(schA, "a\nb", work)), p+"/name")
	})
}

func TestScheduleCollection(t *testing.T) {
	s := seededState(t)
	p := mustRun(t, &s, `{"operations":[{"op":"create","collection":"schedules","localId":"night","value":{"name":"Night","ranges":[{"weekdays":[7,1],"start":"22:00","end":"06:00"}]}}]}`)
	id := p.Created["night"]
	if !strings.HasPrefix(id, "sch_") || len(s.Config.Schedules) != 1 || s.Config.Schedules[0].Name != "Night" {
		t.Fatalf("created %q: %+v", id, s.Config.Schedules)
	}
	mustRun(t, &s, `{"operations":[{"op":"replace","collection":"schedules","id":"`+id+`","expectedVersion":"`+string(s.Version)+`","value":{"name":"Late","ranges":[{"weekdays":[1],"start":"23:00","end":"05:00"}]}}]}`)
	if got := s.Config.Schedules[0]; got.ID != id || got.Name != "Late" || got.Ranges[0].Start != "23:00" {
		t.Fatalf("replaced %+v", got)
	}
	mustRun(t, &s, `{"operations":[{"op":"delete","collection":"schedules","id":"`+id+`","expectedVersion":"`+string(s.Version)+`"}]}`)
	if s.Config.Schedules != nil {
		t.Fatalf("schedules left: %+v", s.Config.Schedules)
	}
}

// A rename to a taken name is refused at the name the change gives, whichever of the two Schedules comes first.
func TestScheduleRenamedToATakenName(t *testing.T) {
	s := seededState(t)
	value := func(name string) string {
		return `{"name":"` + name + `","ranges":[{"weekdays":[1],"start":"09:00","end":"17:00"}]}`
	}
	p := mustRun(t, &s, `{"operations":[{"op":"create","collection":"schedules","localId":"a","value":`+value("A")+`},{"op":"create","collection":"schedules","localId":"b","value":`+value("B")+`}]}`)
	for local, taken := range map[string]string{"a": "B", "b": "A"} {
		_, err := run(t, &s, `{"operations":[{"op":"replace","collection":"schedules","id":"`+p.Created[local]+`","expectedVersion":"`+string(s.Version)+`","value":`+value(taken)+`}]}`)
		f := requireFault(t, err, "VALIDATION_FAILED")
		if len(f.Details) != 1 || f.Details[0].Path != "/operations/0/value/name" || f.Details[0].Key != string(objectNameExists) {
			t.Errorf("%s renamed %s: %+v", local, taken, f.Details)
		}
	}
}

func TestClock(t *testing.T) {
	s := seededState(t)
	mustRun(t, &s, `{"operations":[{"op":"replace","collection":"clock","expectedVersion":"0","value":{"timeZone":"Europe/Amsterdam"}}]}`)
	if s.Config.Clock == nil || s.Config.Clock.TimeZone != "Europe/Amsterdam" {
		t.Fatalf("clock %+v", s.Config.Clock)
	}
	mustRun(t, &s, `{"operations":[{"op":"delete","collection":"clock","expectedVersion":"`+string(s.Version)+`"}]}`)
	if s.Config.Clock != nil {
		t.Fatalf("clock left: %+v", s.Config.Clock)
	}
	for _, zone := range []string{"UTC", "America/Argentina/Buenos_Aires", "Etc/GMT+5"} {
		d := fixtureMap(t)
		d["clock"] = map[string]any{"timeZone": zone}
		accepted(t, d)
	}
	// Go takes the empty name for UTC and Local for the host's own zone: neither names one.
	// Nor does a file that only the host's own zone database holds, and a path that is no name.
	for _, zone := range []string{"", "Local", "localtime", "posixrules", "Factory", "./UTC", "Europe//Amsterdam", "Europe/Atlantis", "../etc/passwd", "Europe/Amsterdam\n"} {
		d := fixtureMap(t)
		d["clock"] = map[string]any{"timeZone": zone}
		refusedAt(t, d, "/clock/timeZone")
	}
}

// Only a Schedule that an enabled rule names, and the time zone with it, are part of a generation.
func TestScheduleSameRealization(t *testing.T) {
	doc := func(rule, zone, used, unused string, times ...string) RealizationInput {
		return RealizationInput{Value: json.RawMessage(`{"links":[],"rules":[` + rule + `],"schedules":[{"id":"a","name":"` + used + `","ranges":[` + strings.Join(times, ",") + `]},{"id":"b","name":"x","ranges":[` + unused + `]}],"clock":{"timeZone":"` + zone + `"}}`)}
	}
	const on, off, always = `{"id":"r","enabled":true,"schedule":"a"}`, `{"id":"r","enabled":false,"schedule":"a"}`, `{"id":"r","enabled":true}`
	for _, c := range []struct {
		name string
		a, b RealizationInput
		same bool
	}{
		{"the zone of a Schedule in use", doc(on, "UTC", "x", ""), doc(on, "Europe/Amsterdam", "x", ""), false},
		{"the zone for a rule that is off", doc(off, "UTC", "x", ""), doc(off, "Europe/Amsterdam", "x", ""), true},
		{"the zone without a Schedule", doc(always, "UTC", "x", ""), doc(always, "Europe/Amsterdam", "x", ""), true},
		{"a Schedule's name", doc(on, "UTC", "x", ""), doc(on, "UTC", "y", ""), true},
		{"the times of a Schedule in use", doc(on, "UTC", "x", "", `{"end":"17:00"}`), doc(on, "UTC", "x", "", `{"end":"18:00"}`), false},
		{"a Schedule no rule names", doc(on, "UTC", "x", ""), doc(on, "UTC", "x", "1"), true},
	} {
		if got := SameRealization(c.a, c.b); got != c.same {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestRuleSchedule(t *testing.T) {
	s := seededState(t)
	p := mustRun(t, &s, `{"operations":[{"op":"create","collection":"schedules","localId":"s","value":{"name":"Work","ranges":[{"weekdays":[1],"start":"09:00","end":"17:00"}]}},`+
		`{"op":"create","collection":"rules","localId":"r","value":{"name":"timed","enabled":false,"action":"accept","from":{"zones":[],"addresses":[]},"to":{"zones":[],"addresses":[]},"ports":[],"log":false,"schedule":"@s","cutConnections":false}}]}`)
	id := p.Created["s"]
	r := s.Config.Rules[slices.IndexFunc(s.Config.Rules, func(r rule) bool { return r.ID == p.Created["r"] })]
	if r.Schedule != id || r.CutConnections == nil || *r.CutConnections {
		t.Fatalf("rule %+v", r)
	}
	_, err := run(t, &s, `{"operations":[{"op":"delete","collection":"schedules","id":"`+id+`","expectedVersion":"`+string(s.Version)+`"}]}`)
	if f := requireFault(t, err, "VALIDATION_FAILED"); len(f.Details) != 1 || f.Details[0].Key != string(changesObjectStillReferenced) {
		t.Fatalf("a Schedule in use was deleted: %+v", f.Details)
	}
}
