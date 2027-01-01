package render

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// schedulePrefix starts the comment line that tells the loader when a Schedule is active: its set, its time zone and
// its ranges, each with its weekdays, 1 for Monday, and its times.
const schedulePrefix = "# schedule "

// schedules declares a set for each Schedule an enabled rule names, and returns their comment lines. The set holds both
// families while the Schedule is active and nothing otherwise; generation fills it, at each load and as time passes.
func (f *filter) schedules() string {
	d := f.R.d
	zone := cmp.Or(d.Clock.TimeZone, "UTC")
	var lines strings.Builder
	for _, s := range d.Schedules {
		if !slices.ContainsFunc(d.Rules, func(r rule) bool { return r.Enabled && r.Schedule == s.ID }) {
			continue
		}
		f.set(setName(s.ID), "nf_proto", "", nil, "")
		lines.WriteString(schedulePrefix + setName(s.ID) + " " + zone)
		for _, r := range s.Ranges {
			lines.WriteString(" ")
			for _, day := range r.Weekdays {
				lines.WriteString(strconv.Itoa(day))
			}
			lines.WriteString("@" + r.Start + "-" + r.End)
		}
		lines.WriteString("\n")
	}
	return lines.String()
}

// heldBit is the conntrack bit of a connection that a Schedule ended: only what the side that opened it sends goes on, to
// the rules, and once they let that through the bit goes.
const heldBit = 0x80000000

var heldMark, heldKeep = fmt.Sprintf("0x%08x", heldBit), fmt.Sprintf("0x%08x", ^uint32(heldBit))

// hold gives up the slot of the rule that accepted the connection and holds it.
var hold = "ct mark set ct mark & " + ruleSlotKeep + " | " + heldMark

// namedChain is a chain of the table; hook is its type line, "" for one that is jumped to.
type namedChain struct {
	name, hook string
	lines      []string
}

// establishedLines are the lines at the start of the chain named name that let open connections through. chains are those
// beside it that judge them, each a name and its lines, where a Schedule may end them. tags are the lines that tag
// policy-based IPsec. A connection's mark names the rule that accepted it; a rule past ruleSlots has none to name.
func (f *filter) establishedLines(name string, tags []string) (lines []string, chains []namedChain) {
	var rules []rule
	for _, r := range f.R.d.Rules {
		if r.Enabled && slices.Contains(r.To.Zones, firewallZone) == (name == "input") {
			rules = append(rules, r)
		}
	}
	marked := func(rules []rule) string {
		var marks []string
		for _, r := range rules {
			if slot := f.slots[r.ID]; slot > 0 {
				marks = append(marks, slotMark(slot))
			}
		}
		if len(marks) == 0 {
			return ""
		}
		return "ct mark & " + ruleSlotMask + " { " + strings.Join(marks, ", ") + " }"
	}
	var judge []string
	// What a rule accepted is held once its Schedule is over.
	for _, s := range f.R.d.Schedules {
		if over := marked(slices.DeleteFunc(slices.Clone(rules), func(r rule) bool { return r.Action != "accept" || r.Schedule != s.ID || !r.cuts() })); over != "" {
			judge = append(judge, "meta nfproto != @"+setName(s.ID)+" "+over+" "+hold)
		}
	}
	// A rule that refuses ends what the rules after it accepted, and what it accepted itself before it was changed, unless one
	// before it accepts that now: from the first such rule's connections on, the rules are gone through again, up to the last
	// that refuses. They count and log no packet again. An ICMP error is no packet of the connection that the rules judge.
	refuses := func(r rule) bool { return r.Action != "accept" && r.cuts() }
	if first := slices.IndexFunc(rules, refuses); first >= 0 {
		if later := marked(rules[first:]); later != "" {
			for _, sch := range f.R.d.Schedules {
				if slices.ContainsFunc(rules, func(r rule) bool { return refuses(r) && r.Schedule == sch.ID }) {
					judge = append(judge, "meta nfproto @"+setName(sch.ID)+" ct state established ct direction original "+later+" jump judge_"+name)
				}
			}
			last := len(rules) - 1
			for !refuses(rules[last]) {
				last--
			}
			var again []string
			for _, r := range rules[:last+1] {
				switch {
				case refuses(r):
					again = append(again, f.ruleLines(r, hold)...)
				case r.Action == "accept" && r.Schedule != "" && !r.cuts():
					// It keeps its connections, active or not.
					if own := marked([]rule{r}); own != "" {
						again = append(again, own+" return")
					}
					fallthrough
				case r.Action == "accept", r.Schedule != "" && !r.cuts():
					r.Action = "accept" // also one that refuses new connections only: what it matches stays open
					again = append(again, f.ruleLines(r, "return")...)
				}
			}
			chains = append(chains, namedChain{"judge_" + name, "", again})
		}
	}
	if len(judge) == 0 {
		return []string{connectionCount, "ct state established,related accept"}, nil
	}
	held := "ct mark & " + heldMark + " == " + heldMark + " "
	// An ICMP error about a held connection bears its mark, so a rule that lets it through would release the connection.
	return []string{"ct state established,related jump established_" + name}, append(chains,
		namedChain{"established_" + name, "", slices.Concat(tags, judge, []string{held + "ct state established ct direction original meta mark set meta mark | " + heldMark + " return", held + "drop", connectionCount, "accept"})},
		// A packet gets here once the filter let it through, whichever of its lines did. Its own mark says that it was held: the
		// connection's may have come since, by another packet.
		namedChain{"released_" + name, "type filter hook " + name + " priority filter + 1; policy accept;", []string{"meta mark & " + heldMark + " == " + heldMark + " ct mark set ct mark & " + heldKeep + " meta mark set meta mark & " + heldKeep}})
}
