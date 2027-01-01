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
		"\t\tct mark & 0x80000000 == 0x80000000 ct state established ct direction original meta mark set meta mark | 0x80000000 return\n\t\tct mark & 0x80000000 == 0x80000000 drop\n",
		"\t\ttype filter hook forward priority filter + 1; policy accept;\n\t\tmeta mark & 0x80000000 == 0x80000000 ct mark set ct mark & 0x7fffffff meta mark set meta mark & 0x7fffffff\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// The Schedule is the rule's last match: nft takes no "tcp dport" after it.
	slots := ruleSlotsOf([]rule{{ID: "rul_00000001-0000-4000-8000-000000000001"}, {ID: "rul_00000002-0000-4000-8000-000000000002"}, {ID: "rul_00000003-0000-4000-8000-000000000003"}})
	first := slotMark(slots["rul_00000001-0000-4000-8000-000000000001"])
	if line := lineWith(got, "| "+first+" accept"); !strings.HasPrefix(line, "tcp dport { 443 } meta nfproto @"+nightSet+" counter ") {
		t.Errorf("rule a: %s", line)
	}
	// What a rule accepted is held once its Schedule is over, and what a rule after one that refuses accepted is judged
	// while that one's Schedule is active: by the rules in order, where one that accepts only ends the judging. So is what
	// any other rule accepted, as it may have been changed, turned off or deleted since.
	held := "ct mark set ct mark & 0xf800ffff | 0x80000000"
	for _, want := range []string{
		"\t\tmeta nfproto != @" + nightSet + " ct state established ct mark & 0x07ff0000 { " + first + " } " + held + "\n",
		"\t\tmeta nfproto @" + sundaySet + " ct state established ct direction original ct mark & 0x07ff0000 != 0x00000000 jump judge_forward\n",
		"\tchain judge_forward {\n\t\ttcp dport { 443 } meta nfproto @" + nightSet + " return\n\t\ttcp dport { 443 } meta nfproto @" + sundaySet + " counter " + held + " ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "meta nfproto != @"+sundaySet) {
		t.Errorf("the end of a Schedule holds what a rule that refuses accepted before:\n%s", got)
	}
	// A rule that keeps its connections keeps them from a later one that refuses, active or not.
	kept := scheduledFilter(t, func(_, a, b, _ map[string]any) {
		a["schedule"], b["schedule"], a["cutConnections"] = nightID, sundayID, false
	})
	if want := "chain judge_forward {\n\t\tct mark & 0x07ff0000 { " + first + " } return\n"; !strings.Contains(kept, want) {
		t.Errorf("no %q in\n%s", want, kept)
	}
	// One that refuses, and keeps connections, keeps none from the next that ends them.
	kept = scheduledFilter(t, func(_, a, b, _ map[string]any) {
		a["action"], a["schedule"], b["schedule"], a["cutConnections"] = "drop", nightID, sundayID, false
	})
	if want := "chain judge_forward {\n\t\ttcp dport { 443 } meta nfproto @" + sundaySet + " counter "; !strings.Contains(kept, want) {
		t.Errorf("no %q in\n%s", want, kept)
	}
	// With UTC, the zone of a firewall that names none, and without cutting, only the rules themselves follow the Schedule.
	keep := scheduledFilter(t, func(_, a, b, _ map[string]any) {
		a["schedule"], b["schedule"], a["cutConnections"], b["cutConnections"] = nightID, sundayID, false, false
	})
	if !strings.Contains(keep, "# schedule "+nightSet+" UTC ") || !strings.Contains(keep, "@"+nightSet+" counter") || strings.Contains(keep, "chain established") {
		t.Errorf("without cutting:\n%s", keep)
	}
	off := scheduledFilter(t, func(_, a, _, _ map[string]any) { a["schedule"], a["enabled"] = nightID, false })
	if strings.Contains(off, "sch_") {
		t.Errorf("the Schedule of a rule that is off is rendered:\n%s", off)
	}
}

// The chain that judges open connections tags policy-based IPsec first, as the base chain does, and each packet of an open
// connection is counted once.
func TestScheduledRulesKeepTagsAndCounters(t *testing.T) {
	f, ok := nftFile(t, render(t, change(t, fixture(t, "ipsec"), func(d map[string]any) {
		all := map[string]any{"zones": []any{}, "addresses": []any{}}
		rule := func(n, action string, to map[string]any) map[string]any {
			return map[string]any{"id": "rul_0000000" + n + "-0000-4000-8000-00000000000" + n, "name": n, "enabled": true, "action": action, "from": all, "to": to,
				"ports": []any{"tcp/443"}, "log": false, "schedule": nightID}
		}
		self := map[string]any{"zones": []any{"zon_firewall"}, "addresses": []any{}}
		d["rules"] = []any{rule("1", "drop", all), rule("2", "accept", all), rule("3", "drop", self), rule("4", "accept", self)}
		d["schedules"] = []any{map[string]any{"id": nightID, "name": "Night", "ranges": []any{map[string]any{"weekdays": []any{5}, "start": "22:00", "end": "06:00"}}}}
	})))
	if !ok {
		t.Fatal("no filter")
	}
	for name, tags := range map[string]int{"input": 1, "forward": 2} {
		established, base := chainOf(t, f.Content, "established_"+name), chainOf(t, f.Content, name)
		head, _, _ := strings.Cut(established, "nfproto")
		if got := strings.Count(head, "meta mark set meta mark | "); got != tags {
			t.Errorf("%s: %d tags before the judging, want %d\n%s", name, got, tags, established)
		}
		if strings.Count(established, connectionCount) != 1 || strings.Contains(base, connectionCount) {
			t.Errorf("%s: an open connection's packet is not counted once\n%s%s", name, established, base)
		}
	}
}
