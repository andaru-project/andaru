package render

import (
	"fmt"
	"regexp"
	"strconv"
)

// ListAction is what the rules of one of pfBlockerNG's sets do with a packet that matches it.
type ListAction string

// The actions pfBlockerNG gives a list.
const (
	ListDeny   ListAction = "deny"
	ListPermit ListAction = "permit"
	// ListMatch counts only, and ListAlias has no rule: the set is there for the administrator's own rules.
	ListMatch ListAction = "match"
	ListAlias ListAction = "alias"
)

// ListPlace is where the lists' rules stand among the others. Match rules decide nothing and come first in each.
type ListPlace string

const (
	ListsFirst         ListPlace = "listsFirst"
	ListsOwnBeforeDeny ListPlace = "ownBeforeDeny"
	ListsOwnFirst      ListPlace = "ownFirst"
)

// Lists are pfBlockerNG's sets, which the filter declares empty for its loader to fill, and the place of their rules.
type Lists struct {
	Place ListPlace
	Sets  []List
}

// List is one set: its rules match what arrives from an uplink with a source in it (Inbound), what leaves by one with a
// destination in it (Outbound), or both.
type List struct {
	Name              string
	Family            int // 4 or 6, as the name ends
	Action            ListAction
	Inbound, Outbound bool
}

// listName is a name pfBlockerNG gives a set. Only such a name goes into the script, which root loads; the loader
// (internal/generation) knows the sets it fills by it.
var listName = regexp.MustCompile(`^(?:pfB_[0-9A-Za-z_]{1,24}|crowdsec)_v([46])$`)

// check refuses lists the filter cannot hold.
func (l *Lists) check() error {
	if l == nil {
		return nil
	}
	switch l.Place {
	case ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst:
	default:
		return fmt.Errorf("unknown place %q of the lists' rules", l.Place)
	}
	seen := map[string]bool{}
	for _, s := range l.Sets {
		m := listName.FindStringSubmatch(s.Name)
		switch {
		case m == nil:
			return fmt.Errorf("%q is not the name of a list's set", s.Name)
		case m[1] != strconv.Itoa(s.Family):
			return fmt.Errorf("the set %s is not of family %d", s.Name, s.Family)
		case seen[s.Name]:
			return fmt.Errorf("the set %s is there twice", s.Name)
		}
		seen[s.Name] = true
		switch s.Action {
		case ListDeny, ListPermit, ListMatch, ListAlias:
		default:
			return fmt.Errorf("unknown action %q of the set %s", s.Action, s.Name)
		}
	}
	return nil
}

// declareLists declares each list's set, and the counter with its name that pfBlockerNG's Outpost reads.
func (f *filter) declareLists() {
	if f.R.In.Lists == nil {
		return
	}
	for _, s := range f.R.In.Lists.Sets {
		f.set(s.Name, fmt.Sprintf("ipv%d_addr", s.Family), "interval", nil, "")
		f.counters = append(f.counters, "counter "+s.Name+" { }")
	}
}

// listRules are a chain's lines for the lists, by what they do.
type listRules struct{ match, permit, deny []string }

// listRules renders the lists' lines of a chain that sees what arrives (inbound), what leaves (outbound) or both; only
// is a match every line starts with. A line counts in the set's own counter, and one that decides also in its own, whose
// totals are kept by the comment as a rule's are; a match rule has no comment, as it neither blocks nor allows.
func (f *filter) listRules(inbound, outbound bool, only string) (out listRules) {
	if f.R.In.Lists == nil {
		return out
	}
	for _, s := range f.R.In.Lists.Sets {
		for _, side := range []struct {
			on            bool
			iface, dir    string
			others, reset string // the chains a denied packet goes to; TCP apart when it is told
		}{
			{inbound && s.Inbound, "iifname", "saddr", "block_drop", ""},
			{outbound && s.Outbound, "oifname", "daddr", "block_reject", "block_reset"},
		} {
			if !side.on {
				continue
			}
			match := fmt.Sprintf("%s%s %s %s @%s", only, f.zoneMatches("uplinks", side.iface)[0], ipKey(family(s.Family)), side.dir, s.Name)
			count, id := fmt.Sprintf("counter name %q", s.Name), fmt.Sprintf("comment %q", "list:"+s.Name)
			switch s.Action {
			case ListMatch:
				out.match = append(out.match, match+" "+count)
			case ListPermit:
				out.permit = append(out.permit, match+" "+count+" counter accept "+id)
			case ListDeny:
				if side.reset != "" {
					out.deny = append(out.deny, match+" meta l4proto tcp "+count+" counter goto "+side.reset+" "+id)
				}
				out.deny = append(out.deny, match+" "+count+" counter goto "+side.others+" "+id)
			}
		}
	}
	return out
}

// placed splits a chain's lines into those before the port forwards, UPnP and own rules and those after them.
func (l listRules) placed(place ListPlace) (before, after []string) {
	before = append(before, l.match...)
	switch place {
	case ListsOwnBeforeDeny:
		return append(before, l.permit...), l.deny
	case ListsOwnFirst:
		return before, append(l.permit, l.deny...)
	}
	return append(append(before, l.permit...), l.deny...), nil
}

// listsOutput renders the output chain's lines for the lists. They match new connections only: the replies to a client
// an input rule let in are the firewall's own traffic too. What keeps the uplink itself working stays possible whatever
// a list holds, as one of reserved networks holds just these addresses. tag marks what policy-based IPsec takes, "" when
// there is none.
func (f *filter) listsOutput(tag string) []string {
	before, _ := f.listRules(false, true, "ct state new ").placed(ListsFirst)
	if len(before) == 0 {
		return nil
	}
	out := []string{
		"udp sport 68 udp dport 67 accept",
		"udp sport 546 udp dport 547 accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept",
	}
	if tag != "" {
		out = append(out, tag)
	}
	return append(out, before...)
}
