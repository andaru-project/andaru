package render

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	listsNamesUnblocked   msg.Key = "render.lists.namesUnblocked"
	listsSecretUnresolved msg.Key = "render.lists.secretUnresolved"
	listsUnchecked        msg.Key = "render.lists.unchecked"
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
	// Problems are why pfBlockerNG's Core cannot run with the configuration: each fails the render.
	Problems []pfblockerng.Problem
}

// List is one set: its rules match what arrives from an uplink with a source in it (Inbound), what leaves by one with a
// destination in it (Outbound), or both.
type List struct {
	Name   string
	Family int // 4 or 6, as the name ends
	Action ListAction
	// Inbound and Outbound hold the zones, the other side's addresses and the ports of each direction's rule; nil is none.
	// Without zones it is for the uplinks.
	Inbound, Outbound *pfblockerng.ListRule
	// ID is what the administrator's rules name the set by: the list's ID, or combined:<class>.
	ID string
	// Log has the set's rules log what they match.
	Log bool
}

// ListsOf are the lists of a declaration with the sets that Core's check of it named, or the reason the check was not made;
// nil when pfBlockerNG does not run.
func ListsOf(declaration json.RawMessage, report *pfblockerng.Report, failed error) *Lists {
	const section = "/pfblockerng"
	s, err := pfblockerng.Read(declaration)
	if s == nil && err == nil {
		return nil
	}
	if err == nil {
		err = failed
	}
	if err != nil {
		return &Lists{Place: ListsFirst, Problems: []pfblockerng.Problem{{Path: section, Message: msg.Keep(msg.Detail, err)}}}
	}
	out := &Lists{Place: ListPlace(s.IPSettings.Place), Problems: report.Problems}
	if len(report.Problems) > 0 {
		return out
	}
	// Core's check does not name CrowdSec's sets. They are blocked in both directions, ahead of the Deny groups: Match and
	// Permit lines come before every Deny line.
	if s.CrowdSec() {
		for _, family := range []int{4, 6} {
			out.Sets = append(out.Sets, List{Name: pfblockerng.CrowdSecTable(family), Family: family, Action: ListDeny,
				Inbound: &pfblockerng.ListRule{}, Outbound: &pfblockerng.ListRule{}, ID: pfblockerng.CrowdSecID, Log: s.IPSettings.CrowdSec.Log})
		}
	}
	for _, set := range report.Sets {
		l := List{Name: set.Name, Family: set.Family, Action: ListAlias, ID: set.List}
		if i := slices.IndexFunc(s.IPLists, func(l pfblockerng.IPList) bool { return l.ID == set.List }); i >= 0 {
			l.Action, l.Inbound, l.Outbound, l.Log = ListAction(s.IPLists[i].Action), s.IPLists[i].Inbound, s.IPLists[i].Outbound, s.IPLists[i].Log == nil || *s.IPLists[i].Log
		}
		out.Sets = append(out.Sets, l)
	}
	return out
}

// pfblockerng renders the settings file of pfBlockerNG's Core while a list or CrowdSec is on or Core answers DNS, and says why Core cannot
// run with it.
func (r *renderer) pfblockerng() error {
	s, err := pfblockerng.Read(r.In.Declaration)
	if err != nil || s == nil && r.pfbDNS() == pfblockerng.DNSOff {
		return err
	}
	var sources []string
	if s != nil {
		sources = append(sources, "/pfblockerng")
	}
	if r.pfbDNS() != pfblockerng.DNSOff {
		sources = append(sources, "/dns")
	}
	if s == nil {
		s = pfblockerng.ForDNS()
	} else if r.In.Lists == nil {
		r.find("error", "LISTS_UNCHECKED", "/pfblockerng", msg.New(listsUnchecked))
	} else {
		for _, p := range r.In.Lists.Problems {
			r.find("error", "LISTS_REFUSED", p.Path, p.Message)
		}
	}
	if r.pfbDNS() == pfblockerng.DNSOff {
		if i := slices.IndexFunc(s.DNSLists, func(l pfblockerng.DNSList) bool { return l.Enabled }); i >= 0 {
			r.find("warning", "DNS_LISTS_WITHOUT_DNS", fmt.Sprintf("/pfblockerng/dnsLists/%d", i), msg.New(listsNamesUnblocked))
		} else if s.DNSSettings.Blocks() {
			r.find("warning", "DNS_LISTS_WITHOUT_DNS", "/pfblockerng/dnsSettings", msg.New(listsNamesUnblocked))
		} else if i := slices.IndexFunc(s.Policies, func(p pfblockerng.Policy) bool { return p.Blocks() }); i >= 0 {
			r.find("warning", "DNS_LISTS_WITHOUT_DNS", fmt.Sprintf("/pfblockerng/policies/%d", i), msg.New(listsNamesUnblocked))
		}
	}
	refs := s.Refs()
	for _, path := range slices.Sorted(maps.Keys(refs)) {
		if r.In.Secrets[refs[path].Secret] == "" {
			r.find("error", "SECRET_UNRESOLVED", path, msg.New(listsSecretUnresolved))
		}
	}
	s.Encrypted = r.encryptedDNS()
	if l := r.d.Logs; l != nil && l.DNS != nil {
		s.Unlogged = !l.DNS.Enabled
		sources = append(sources, "/logs")
	}
	content, shown := s.File(r.In.Secrets, r.pfbDNS())
	r.result.Files = append(r.result.Files, File{Path: pfblockerng.SettingsFile, Mode: "0640", Owner: "root:pfb-core", Secret: true,
		Content: shown, real: content, Sources: sources})
	r.result.Files = append(r.result.Files, File{Path: pfblockerng.ZoneFile, Mode: "0640", Owner: "root:pfb-core",
		Content: r.zone() + "\n", Sources: []string{"/clock"}})
	// Root's, so that Core reads them and changes none. Each runs as Core's user.
	for i, h := range s.Hooks {
		r.result.Files = append(r.result.Files, File{Path: pfblockerng.HookDir + "/" + h.Name, Mode: "0640", Owner: "root:pfb-core", Content: h.Content,
			Sources: []string{fmt.Sprintf("/pfblockerng/hooks/%d", i)}})
	}
	return nil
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

// declareLists declares each list's set, its comment the ID of its list, and the counter with its name that pfBlockerNG's
// Outpost reads.
func (f *filter) declareLists() {
	if f.R.In.Lists == nil {
		return
	}
	f.lists = map[string]map[family]string{}
	for _, s := range f.R.In.Lists.Sets {
		if f.lists[s.ID] == nil {
			f.lists[s.ID] = map[family]string{}
		}
		f.lists[s.ID][family(s.Family)] = s.Name
		f.set(s.Name, fmt.Sprintf("ipv%d_addr", s.Family), "interval", nil, s.ID)
		f.counters = append(f.counters, "counter "+s.Name+" { }")
	}
}

// listRules are a chain's lines for the lists, by what they do.
type listRules struct{ match, permit, deny []string }

// listRules renders the lists' lines of a chain that sees what arrives (inbound), what leaves (outbound) or both; only
// is a match every line starts with. A line counts in the set's own counter, and one that decides also in its own, whose
// totals are kept by the comment, list:<the list's ID>, as a rule's are, so a list renamed keeps them; a match rule has no
// comment, as it neither blocks nor allows. The line that decides on a packet logs it too, when the list's log is on.
func (f *filter) listRules(inbound, outbound bool, only string) (out listRules) {
	if f.R.In.Lists == nil {
		return out
	}
	for _, s := range f.R.In.Lists.Sets {
		for _, side := range []struct {
			on                bool
			rule              *pfblockerng.ListRule
			iface, dir, other string
			others, reset     string // the chains a denied packet goes to; TCP apart when it is told
		}{
			{inbound, s.Inbound, "iifname", "saddr", "daddr", "block_drop", ""},
			{outbound, s.Outbound, "oifname", "daddr", "saddr", "block_reject", "block_reset"},
		} {
			if !side.on || side.rule == nil {
				continue
			}
			record, id := fmt.Sprintf("counter name %q", s.Name), fmt.Sprintf("comment %q", "list:"+s.ID)
			if s.Log {
				record = fmt.Sprintf("log prefix %q group 2 ", listPrefix(s, side.dir)) + record
			}
			for _, m := range f.listMatches(s, side.rule, side.iface, side.dir, side.other) {
				line := only + m.expr
				switch s.Action {
				case ListMatch:
					// shortcut: a packet that two lines of one rule match, as its addresses or ports overlap, counts and logs twice; make
					// them one line should the count of such a rule matter.
					out.match = append(out.match, line+" "+record)
				case ListPermit:
					out.permit = append(out.permit, line+" "+record+" counter accept "+id)
				case ListDeny:
					if side.reset == "" || m.protocol != "tcp" && m.protocol != "" {
						out.deny = append(out.deny, line+" "+record+" counter goto "+side.others+" "+id)
						continue
					}
					tcp := ""
					if m.protocol == "" {
						tcp = " meta l4proto tcp"
					}
					out.deny = append(out.deny, line+tcp+" "+record+" counter goto "+side.reset+" "+id)
					if m.protocol == "" {
						out.deny = append(out.deny, line+" "+record+" counter goto "+side.others+" "+id)
					}
				}
			}
		}
	}
	return out
}

// listPrefix is the log prefix by which pfBlockerNG's Outpost, the only reader of netlink group 2, knows a list's rule: what
// it does, the set, the packet's address at dir that the set is matched against, and the list's ID. Andaru's own rules log to
// group 1 (logPacket).
func listPrefix(s List, dir string) string {
	action, side := string(s.Action), "source"
	if s.Action == ListDeny {
		action = "block"
	}
	if dir == "daddr" {
		side = "destination"
	}
	return strings.Join([]string{"pfB", action, s.Name, side, s.ID}, " ")
}

// listMatch is what one line of a list's rule matches, and the one protocol it is for, if any.
type listMatch struct{ expr, protocol string }

// listMatches are the matches of a list's rule in one direction: its interfaces, the set at dir, and the other side's
// addresses and ports.
func (f *filter) listMatches(s List, r *pfblockerng.ListRule, iface, dir, other string) []listMatch {
	zones := []match{{expr: f.zoneMatches("uplinks", iface)[0]}}
	if len(r.Zones) > 0 {
		zones = f.side(ruleSide{Zones: r.Zones}, iface, dir)
	}
	fam := family(s.Family)
	var out []listMatch
	for _, z := range zones {
		for _, o := range f.side(ruleSide{Addresses: r.Addresses, Not: r.Not}, "", other) {
			if o.fam != 0 && o.fam != fam {
				continue
			}
			for _, service := range f.servicesOf(r.Ports) {
				ports, ok := serviceMatch(service, fam)
				if !ok {
					continue
				}
				parts := []string{z.expr, fmt.Sprintf("%s %s @%s", ipKey(fam), dir, s.Name), o.expr, ports}
				out = append(out, listMatch{strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), " "), service.Protocol})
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
// a list holds, as one of reserved networks holds just these addresses. IPv6's neighbour discovery and multicast listener
// reports need no line: conntrack leaves them untracked, never new. tag marks what policy-based IPsec takes, "" when
// there is none.
func (f *filter) listsOutput(tag string) []string {
	before, _ := f.listRules(false, true, "ct state new ").placed(ListsFirst)
	if len(before) == 0 {
		return nil
	}
	out := []string{
		"udp sport 68 udp dport 67 accept",
		"udp sport 546 udp dport 547 accept",
		"ip protocol igmp accept",
	}
	if tag != "" {
		out = append(out, tag)
	}
	return append(out, before...)
}

// policyRefs gives p the address aliases and the Schedules, which the policies for DNS clients refer to. They are all there, in use or
// not: until the next Update is done Core goes by the policies it has, and leaves one out whose alias or Schedule is missing.
func (r *renderer) policyRefs(p *pfblockerng.Platform) {
	if s, err := pfblockerng.Read(r.In.Declaration); err != nil || s == nil || len(s.Policies) == 0 {
		return // pfblockerng has said why it does not read
	}
	p.Aliases, p.Schedules = map[string]pfblockerng.Alias{}, map[string][]pfblockerng.PlatformRange{}
	for _, a := range r.d.Aliases.Addresses {
		elements := r.aliasElements(a)
		p.Aliases[a.ID] = pfblockerng.Alias{Networks: pfblockerng.Networks(slices.Concat(elements[4], elements[6])), Feed: a.source()}
	}
	for _, x := range r.d.Schedules {
		for _, t := range x.Ranges {
			p.Schedules[x.ID] = append(p.Schedules[x.ID], pfblockerng.ScheduleRanges(t.Weekdays, t.Start, t.End)...)
		}
	}
}
