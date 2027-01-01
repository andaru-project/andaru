package render

import (
	"strings"
	"testing"
)

const (
	nightID   = "sch_00000001-0000-4000-8000-000000000001"
	sundayID  = "sch_00000002-0000-4000-8000-000000000002"
	nightSet  = "sch_00000001_0000_4000_8000_000000000001"
	sundaySet = "sch_00000002_0000_4000_8000_000000000002"
)

// scheduledFilter renders three forward rules, a (accept), b (reject) and c (accept), after the change edit makes to them.
func scheduledFilter(t *testing.T, edit func(d map[string]any, a, b, c map[string]any)) string {
	t.Helper()
	side := func() map[string]any { return map[string]any{"zones": []any{}, "addresses": []any{}} }
	rule := func(n, action string) map[string]any {
		return map[string]any{"id": "rul_0000000" + n + "-0000-4000-8000-00000000000" + n, "name": n, "enabled": true, "action": action, "from": side(), "to": side(),
			"ports": []any{"tcp/443"}, "log": false}
	}
	f, ok := nftFile(t, render(t, change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		a, b, c := rule("1", "accept"), rule("2", "reject"), rule("3", "accept")
		d["rules"] = []any{a, b, c}
		d["schedules"] = []any{
			map[string]any{"id": nightID, "name": "Night", "ranges": []any{map[string]any{"weekdays": []any{5, 7}, "start": "22:00", "end": "06:00"}}},
			map[string]any{"id": sundayID, "name": "Sunday", "ranges": []any{map[string]any{"weekdays": []any{7}, "start": "00:00", "end": "00:00"}}},
		}
		edit(d, a, b, c)
	})))
	if !ok {
		t.Fatal("no filter")
	}
	return f.Content
}

func lineWith(script, part string) string {
	for line := range strings.Lines(script) {
		if strings.Contains(line, part) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func TestScheduledRules(t *testing.T) {
	plain := scheduledFilter(t, func(map[string]any, map[string]any, map[string]any, map[string]any) {})
	if strings.Contains(plain, "sch_") || strings.Contains(plain, "chain established") {
		t.Fatalf("a Schedule no rule names is rendered:\n%s", plain)
	}
	got := scheduledFilter(t, func(d, a, b, c map[string]any) {
		a["schedule"], b["schedule"] = nightID, sundayID
		d["clock"] = map[string]any{"timeZone": "Europe/Amsterdam"}
	})
	for _, want := range []string{
		"# schedule " + nightSet + " Europe/Amsterdam 57@22:00-06:00\n",
		"# schedule " + sundaySet + " Europe/Amsterdam 7@00:00-00:00\n",
		"\tset " + nightSet + " { type nf_proto; }\n",
		"ct state established,related jump established_forward\n",
		"\tchain ended {\n\t\tct direction original return\n\t\tdrop\n\t}\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// The Schedule is the rule's last match: nft takes no "tcp dport" after it.
	slots := ruleSlotsOf([]rule{{ID: "rul_00000001-0000-4000-8000-000000000001"}, {ID: "rul_00000002-0000-4000-8000-000000000002"}, {ID: "rul_00000003-0000-4000-8000-000000000003"}})
	first, third := slotMark(slots["rul_00000001-0000-4000-8000-000000000001"]), slotMark(slots["rul_00000003-0000-4000-8000-000000000003"])
	if line := lineWith(got, "| "+first+" accept"); !strings.HasPrefix(line, "tcp dport { 443 } meta nfproto @"+nightSet+" counter ") {
		t.Errorf("rule a: %s", line)
	}
	// What a rule accepted is judged again once its Schedule is over.
	if want := "meta nfproto != @" + nightSet + " ct mark & 0x07ff0000 { " + first + " } goto ended"; !strings.Contains(got, want) {
		t.Errorf("no %q in\n%s", want, got)
	}
	// A rule that refuses ends what the rules after it accepted, never what one before it did.
	if line := lineWith(got, "ct direction original ct mark"); !strings.HasPrefix(line, "ct direction original ct mark & 0x07ff0000 { "+third+" } tcp dport { 443 } meta nfproto @"+sundaySet+" counter ") || !strings.Contains(line, "goto block_reset") {
		t.Errorf("rule b: %s", line)
	}
	// With UTC, the zone of a firewall that names none, and without cutting, only the rules themselves follow the Schedule.
	keep := scheduledFilter(t, func(_, a, b, _ map[string]any) {
		a["schedule"], b["schedule"], a["cutConnections"], b["cutConnections"] = nightID, sundayID, false, false
	})
	if !strings.Contains(keep, "# schedule "+nightSet+" UTC ") || !strings.Contains(keep, "@"+nightSet+" counter") || strings.Contains(keep, "chain established") || strings.Contains(keep, "chain ended") {
		t.Errorf("without cutting:\n%s", keep)
	}
	off := scheduledFilter(t, func(_, a, _, _ map[string]any) { a["schedule"], a["enabled"] = nightID, false })
	if strings.Contains(off, "sch_") {
		t.Errorf("the Schedule of a rule that is off is rendered:\n%s", off)
	}
}
