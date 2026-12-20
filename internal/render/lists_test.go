package render

import (
	"strings"
	"testing"
)

// testLists has each action, direction and family.
func testLists(place ListPlace) *Lists {
	return &Lists{Place: place, Sets: []List{
		{Name: "pfB_Abuse_v4", Family: 4, Action: ListDeny, Inbound: true, Outbound: true},
		{Name: "pfB_Abuse_v6", Family: 6, Action: ListDeny, Inbound: true, Outbound: true},
		{Name: "pfB_Office_v4", Family: 4, Action: ListPermit, Inbound: true},
		{Name: "pfB_Office_v6", Family: 6, Action: ListPermit, Outbound: true},
		{Name: "pfB_Seen_v4", Family: 4, Action: ListMatch, Inbound: true, Outbound: true},
		{Name: "pfB_Mine_v6", Family: 6, Action: ListAlias, Inbound: true, Outbound: true},
		{Name: "crowdsec_v4", Family: 4, Action: ListDeny, Inbound: true},
	}}
}

func listsScript(t *testing.T, name string, lists *Lists) string {
	t.Helper()
	in := fixture(t, name)
	in.Lists = lists
	f, ok := nftFile(t, render(t, in))
	if !ok {
		t.Fatalf("%s rendered no filter", name)
	}
	return f.Content
}

func TestListsGolden(t *testing.T) {
	for golden, c := range map[string]struct {
		fixture string
		place   ListPlace
	}{
		"lists-first":           {"nat-port-forwards", ListsFirst},
		"lists-own-before-deny": {"nat-port-forwards", ListsOwnBeforeDeny},
		"lists-own-first":       {"nat-port-forwards", ListsOwnFirst},
		// Policy-based IPsec: what a tunnel carries does not arrive from the uplink, nor leave by it.
		"lists-ipsec": {"ipsec", ListsFirst},
	} {
		t.Run(golden, func(t *testing.T) {
			matchGolden(t, golden+".nft.golden", listsScript(t, c.fixture, testLists(c.place)))
		})
	}
}

// chainLines are the lines of one chain of a script.
func chainLines(t *testing.T, script, name string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(script, "\tchain "+name+" {\n")
	body, _, ended := strings.Cut(rest, "\n\t}\n")
	if !ok || !ended {
		t.Fatalf("no chain %s in\n%s", name, script)
	}
	return strings.Split(body, "\n")
}

// at is the place of the first line that holds part.
func at(t *testing.T, lines []string, part string) int {
	t.Helper()
	for i, line := range lines {
		if strings.Contains(line, part) {
			return i
		}
	}
	t.Fatalf("no line with %q in\n%s", part, strings.Join(lines, "\n"))
	return 0
}

// The answer to an ACME challenge is accepted ahead of the lists in each place: its servers may be in any country.
func TestListsLeaveACMEOpen(t *testing.T) {
	for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
		input := chainLines(t, listsScript(t, "filter-acme-http01", testLists(place)), "input")
		if strings.Count(strings.Join(input, "\n"), "tcp dport 8480 accept") != 1 ||
			at(t, input, "tcp dport 8480 accept") > at(t, input, "@pfB_") {
			t.Errorf("%s: the challenge comes after the lists:\n%s", place, strings.Join(input, "\n"))
		}
	}
}

// No list comes before a line that decides about management, its allowed sources and recovery included, and each comes
// after the marks of policy-based IPsec that its own match reads.
func TestListsComeAfterManagement(t *testing.T) {
	for _, name := range []string{"filter-two-zones", "filter-management-sources", "filter-management-everywhere", "filter-management-ipsec",
		"filter-management-zones", "filter-management-zones-ipsec", "filter-management-zones-open", "filter-recovery"} {
		for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
			script := listsScript(t, name, testLists(place))
			input := chainLines(t, script, "input")
			first := at(t, input, "@pfB_")
			for i, line := range input {
				if i > first && (strings.Contains(line, "8443") || strings.Contains(line, "@recovery") || strings.Contains(line, "@mgmt_zone")) {
					t.Errorf("%s, %s: a list comes before management's %q", name, place, line)
				}
			}
			if !strings.Contains(script, "0x20000000") {
				continue
			}
			for _, chain := range []string{"input", "forward", "output"} {
				lines := chainLines(t, script, chain)
				list := at(t, lines, "@pfB_")
				for i, line := range lines {
					if i > list && strings.Contains(line, "meta mark set meta mark |") {
						t.Errorf("%s, %s: %s reads the IPsec marks before %q sets them", name, place, chain, line)
					}
				}
			}
		}
	}
}

// Without lists the filter is the one it was, and an empty choice of them adds nothing.
func TestNoLists(t *testing.T) {
	for _, name := range []string{"filter-acme-http01", "ipsec"} {
		if listsScript(t, name, &Lists{Place: ListsOwnFirst}) != listsScript(t, name, nil) {
			t.Errorf("%s: lists without a set changed the filter", name)
		}
	}
}

func TestListsRefused(t *testing.T) {
	ok := List{Name: "pfB_Abuse_v4", Family: 4, Action: ListDeny}
	named := func(name string, family int) Lists {
		return Lists{Place: ListsFirst, Sets: []List{{Name: name, Family: family, Action: ListDeny}}}
	}
	for name, lists := range map[string]Lists{
		"no place":              {Sets: []List{ok}},
		"no action":             {Place: ListsFirst, Sets: []List{{Name: ok.Name, Family: 4}}},
		"twice":                 {Place: ListsFirst, Sets: []List{ok, ok}},
		"another family":        named("pfB_Abuse_v4", 6),
		"no family in it":       named("pfB_Abuse", 4),
		"no name":               named("pfB__v", 4),
		"only its family":       named("pfB_v4", 4),
		"too long":              named("pfB_"+strings.Repeat("a", 25)+"_v4", 4),
		"another letter":        named("pfB_Abusé_v4", 4),
		"a script":              named("pfB_a { }; flush ruleset; _v4", 4),
		"a line after":          named("pfB_Abuse_v4\n", 4),
		"one of Andaru's":       named("uplinks", 4),
		"CrowdSec of no family": named("crowdsec", 4),
	} {
		in := fixture(t, "filter-two-zones")
		in.Lists = &lists
		if _, err := Network(in); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	longest := named("pfB_"+strings.Repeat("a", 24)+"_v6", 6)
	listsScript(t, "filter-two-zones", &longest)
}
