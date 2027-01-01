package render

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// acceptEstablished is the line of a base chain that lets open connections through.
const acceptEstablished = "ct state established,related accept"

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

// endConnections has the chain named name judge open connections where a Schedule may end them, in a chain of its own
// whose lines it returns; without such a rule, lines stays as it is. A connection's mark names the rule that accepted it.
//
// A rule that refuses ends the connections that rules after it accepted. Of a rule that accepts and is over, the
// connections go back to the rules, where another may accept them, and mark them, from then on. Only what the side that
// opened the connection sends can be judged by rules, so the other side's packets are dropped until one does.
//
// A rule without a slot, past ruleSlots, ends none.
func (f *filter) endConnections(name string, rules []rule, lines []string) (chain, ends []string) {
	inChain := func(r rule) bool { return slices.Contains(r.To.Zones, firewallZone) == (name == "input") }
	connections := "ct mark & " + ruleSlotMask + " { %s }"
	over := map[string][]string{}
	var accepted []string // by the rules after the one the loop is at
	for _, r := range slices.Backward(rules) {
		if !inChain(r) || !r.Enabled {
			continue
		}
		mark := slotMark(f.slots[r.ID])
		switch {
		case r.Action == "accept" && f.slots[r.ID] > 0:
			accepted = append(accepted, mark)
			if r.cuts() {
				over[r.Schedule] = append(over[r.Schedule], mark)
			}
		case r.Action != "accept" && r.cuts() && len(accepted) > 0:
			ends = slices.Concat(f.ruleLines(r, fmt.Sprintf("ct direction original "+connections, strings.Join(accepted, ", "))), ends)
		}
	}
	for _, s := range f.R.d.Schedules {
		if marks := over[s.ID]; len(marks) > 0 {
			ends = append(ends, fmt.Sprintf("meta nfproto != @%s "+connections+" goto ended", setName(s.ID), strings.Join(marks, ", ")))
		}
	}
	if len(ends) == 0 {
		return lines, nil
	}
	// Packets of policy-based IPsec connections are told apart by a tag, which the chain itself sets only after this.
	var tags []string
	for _, line := range lines {
		if strings.Contains(line, "ipsec ") && strings.Contains(line, " meta mark set meta mark | ") {
			tags = append(tags, line)
		}
	}
	// The traffic counter moves too, so it counts only what is let through.
	at := slices.Index(lines, acceptEstablished)
	chain = slices.Concat(lines[:at-1], []string{"ct state established,related jump established_" + name}, lines[at+1:])
	return chain, slices.Concat(tags, ends, []string{connectionCount, "accept"})
}
