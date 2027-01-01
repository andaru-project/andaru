package pfblockerng

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// SetState is what a pfBlockerNG set says of an address.
type SetState string

const (
	SetHeld     SetState = "held"
	SetUnlocked SetState = "unlocked"
	SetExempt   SetState = "exempt"
	SetUnknown  SetState = "unknown"
)

// SetReason is why Core cannot tell whether a set holds an address.
type SetReason string

const (
	SetReasonNone       SetReason = ""
	SetReasonNotApplied SetReason = "not_applied"
	SetReasonUnreadable SetReason = "unreadable"
	SetReasonNotLoaded  SetReason = "not_loaded"
	SetReasonUnknown    SetReason = "unknown"
)

// ListedFeed is one feed that supplied an address to a set.
type ListedFeed struct {
	Feed  string `json:"feed"`
	Entry string `json:"entry,omitempty"`
}

// ListedSet is what one applied set says of an address.
type ListedSet struct {
	Table   string
	State   SetState
	Reason  SetReason
	Entry   string
	Pending bool
	// Expires is when the unlock ends, in Unix seconds.
	Expires int64
	Feeds   []ListedFeed
	// Reputation is set when the set has the address by a whole network that Reputation blocks.
	Reputation Reputed
}

// Reputed is a network that Reputation blocks as a whole, and the feed that lists the address itself with its entry, or
// ReputationFeed and the network when none does.
type Reputed struct {
	Network string `json:"network"`
	Feed    string `json:"feed"`
	Entry   string `json:"entry"`
}

// ReputationFeed is what Core names in place of a feed for an address that Reputation alone blocks.
const ReputationFeed = "Reputation"

// ListedAddress is what Core's applied IP sets say of one address.
type ListedAddress struct {
	Address netip.Addr
	Sets    []ListedSet
	Country string
	// ASN is the number of its network, such as AS64496, and ASName that network's name.
	ASN, ASName string
	SetsUnknown bool
}

// CombinedTable is the firewall set name of a combined class ("deny", "permit", "match", "native") for family 4 or 6.
func CombinedTable(class string, family int) string {
	c, ok := classes[class]
	if !ok || (family != 4 && family != 6) {
		return ""
	}
	return "pfB_" + c + "_Aggregated_v" + strconv.Itoa(family)
}

// UnchangedTables returns the firewall table names whose Core-defining inputs are identical
// between s (saved) and live. Any difference in global ingest/policy/extras/hooks/scripts/secrets
// invalidates all tables but CrowdSec's, so the simulator never treats stale live sets as authoritative.
func (s *Settings) UnchangedTables(live *Settings) map[string]bool {
	out := map[string]bool{}
	if s == nil || live == nil {
		return out
	}
	// Only the LAPI server and its credential determine the IP tables while CrowdSec is on.
	if s.CrowdSec() && live.CrowdSec() {
		saved, running := s.IPSettings.CrowdSec, live.IPSettings.CrowdSec
		if saved.URL == running.URL && saved.Key == running.Key {
			out[CrowdSecTable(4)], out[CrowdSecTable(6)] = true, true
		}
	}
	if globalSetKey(s) != globalSetKey(live) {
		return out
	}

	reputationOn := s.IPSettings.Reputation.Max || s.IPSettings.Reputation.PMax || s.IPSettings.Reputation.DMax
	for _, fam := range []string{"ipv4", "ipv6"} {
		famNum := 4
		if fam == "ipv6" {
			famNum = 6
		}
		savedLists := enabledFamilyLists(s, fam)
		liveLists := enabledFamilyLists(live, fam)

		// Any change to exempt lists in a family can alter set membership across that family.
		if !slices.Equal(exemptKeys(s, savedLists), exemptKeys(live, liveLists)) {
			continue
		}
		// Reputation aggregates /24s across IPv4 lists, so any IPv4 list change can alter IPv4 sets.
		if fam == "ipv4" && reputationOn && !slices.Equal(allListKeys(s, savedLists), allListKeys(live, liveLists)) {
			continue
		}

		// Index live non-exempt lists by name and track per-class ordered non-alias sequences.
		liveByName := make(map[string]string, len(liveLists))
		liveNonAlias := map[string][]string{}
		liveByClass := map[string][]string{}
		for i := range liveLists {
			l := &liveLists[i]
			if !l.HasSet() {
				continue
			}
			k := listSetKey(live, l)
			liveByName[l.Name] = k
			cls := l.class()
			liveByClass[cls] = append(liveByClass[cls], k)
			if !strings.HasPrefix(l.action(), "Alias_") {
				liveNonAlias[cls] = append(liveNonAlias[cls], k)
			}
		}

		savedNonAliasIdx := map[string]int{}
		classDirty := map[string]bool{}
		savedByClass := map[string][]string{}
		for i := range savedLists {
			l := &savedLists[i]
			if !l.HasSet() {
				continue
			}
			k := listSetKey(s, l)
			cls := l.class()
			savedByClass[cls] = append(savedByClass[cls], k)
			if strings.HasPrefix(l.action(), "Alias_") {
				if lk, ok := liveByName[l.Name]; ok && lk == k {
					out[l.Table()] = true
				}
				continue
			}
			idx := savedNonAliasIdx[cls]
			savedNonAliasIdx[cls] = idx + 1
			liveSeq := liveNonAlias[cls]
			if !classDirty[cls] && idx < len(liveSeq) && liveSeq[idx] == k {
				out[l.Table()] = true
			} else {
				classDirty[cls] = true
			}
		}

		for _, cls := range s.IPSettings.Combined {
			if slices.Equal(savedByClass[cls], liveByClass[cls]) {
				if tbl := CombinedTable(cls, famNum); tbl != "" {
					out[tbl] = true
				}
			}
		}
	}
	return out
}

func globalSetKey(s *Settings) string {
	const redacted = "<redacted>"
	hide := func(string) string { return redacted }
	used := s.inUse()
	doc := used.document(hide, DNSOff)

	// killStates does not affect set membership.
	policyIP := make(map[string]any, len(doc["policy/ip"]))
	for k, v := range doc["policy/ip"] {
		if k != "killStates" {
			policyIP[k] = v
		}
	}

	scripts := map[string]string{}
	for _, own := range used.Scripts {
		scripts[own.Name] = own.Content
	}

	var enabledHooks []Hook
	for _, h := range s.Hooks {
		if h.Enabled {
			enabledHooks = append(enabledHooks, h)
		}
	}

	// Global secret versions (the proxy's password, and the access of the sources).
	globalRefs := map[string]Secret{}
	for path, ref := range used.Refs() {
		if strings.HasPrefix(path, "/pfblockerng/ipSettings/") {
			globalRefs[path] = ref
		}
	}

	return encode([]any{
		doc["ingest"],
		policyIP,
		doc["extras"],
		scripts,
		enabledHooks,
		globalRefs,
	})
}

func enabledFamilyLists(s *Settings, fam string) []IPList {
	var out []IPList
	for _, l := range s.IPLists {
		if l.Enabled && l.Family == fam {
			out = append(out, l)
		}
	}
	return out
}

func exemptKeys(s *Settings, lists []IPList) []string {
	var out []string
	for i := range lists {
		if lists[i].Action == "exempt" {
			out = append(out, listSetKey(s, &lists[i]))
		}
	}
	return out
}

func allListKeys(s *Settings, lists []IPList) []string {
	out := make([]string, len(lists))
	for i := range lists {
		out[i] = listSetKey(s, &lists[i])
	}
	return out
}

// listSetKey hashes every Core-visible input of one enabled list (entries, Core action/class,
// per-list cidrLimit, referenced feeds via s.feed, and referenced credential secret versions).
func listSetKey(s *Settings, l *IPList) string {
	const redacted = "<redacted>"
	hide := func(string) string { return redacted }

	lCopy := *l
	lCopy.Entries = slices.DeleteFunc(slices.Clone(l.Entries), func(e Entry) bool { return !e.Enabled })

	type feedProjection struct {
		Feed    map[string]any    `json:"feed"`
		Secrets map[string]Secret `json:"secrets,omitempty"`
	}
	feeds := map[string]feedProjection{}
	for _, e := range lCopy.Entries {
		if e.Kind != "feed" {
			continue
		}
		if _, done := feeds[e.Ref]; done {
			continue
		}
		for _, f := range s.IPFeeds {
			if f.ID != e.Ref {
				continue
			}
			var sec map[string]Secret
			if f.Credential != "" {
				sec = s.set(f.Credential).Secrets
			}
			feeds[e.Ref] = feedProjection{
				Feed:    s.feed(f, hide),
				Secrets: sec,
			}
			break
		}
	}

	cidrLimit := 0
	if l.Family == "ipv4" {
		cidrLimit = l.CIDRLimit
	}
	return encode([]any{
		l.Name,
		l.Family,
		l.action(),
		l.class(),
		cidrLimit,
		s.entries(&lCopy),
		feeds,
	})
}

type rawListedFeed struct {
	Feed  string `json:"feed"`
	Entry string `json:"entry"`
}

type rawListedSet struct {
	Table      string          `json:"table"`
	State      string          `json:"state"`
	Why        string          `json:"reason"`
	Entry      string          `json:"entry"`
	Pending    bool            `json:"pending"`
	Expires    int64           `json:"expires"`
	Feeds      []rawListedFeed `json:"feeds"`
	Reputation Reputed         `json:"reputation"`
}

type rawListedAddress struct {
	Address string         `json:"address"`
	Sets    []rawListedSet `json:"sets"`
	Country string         `json:"country"`
	ASN     string         `json:"asn"`
	Unknown []string       `json:"unknown"`
}

func mapSetState(raw string) SetState {
	switch raw {
	case "held":
		return SetHeld
	case "unlocked":
		return SetUnlocked
	case "exempt":
		return SetExempt
	default:
		return SetUnknown
	}
}

func mapSetReason(raw string) SetReason {
	switch raw {
	case "":
		return SetReasonNone
	case "not_applied":
		return SetReasonNotApplied
	case "unreadable":
		return SetReasonUnreadable
	case "not_loaded":
		return SetReasonNotLoaded
	default:
		return SetReasonUnknown
	}
}

func mapListedAddress(raw rawListedAddress) (ListedAddress, error) {
	addr, err := netip.ParseAddr(raw.Address)
	if err != nil {
		return ListedAddress{}, errors.New("LookupListed: an address does not read")
	}
	out := ListedAddress{
		Address:     addr.Unmap(),
		Country:     raw.Country,
		SetsUnknown: slices.Contains(raw.Unknown, "sets"),
	}
	// Core writes the number as pfSense shows it: " ASN:  AS64496 | domain:  example.com | name:  Example |".
	for part := range strings.SplitSeq(raw.ASN, "|") {
		switch label, value, _ := strings.Cut(strings.TrimSpace(part), ":"); label {
		case "ASN":
			out.ASN = strings.TrimSpace(value)
		case "name":
			out.ASName = strings.TrimSpace(value)
		}
	}
	for _, rs := range raw.Sets {
		state := mapSetState(rs.State)
		reason := mapSetReason(rs.Why)
		if state == SetUnknown && reason == SetReasonNone {
			reason = SetReasonUnknown
		}
		ls := ListedSet{
			Table:      rs.Table,
			State:      state,
			Reason:     reason,
			Entry:      rs.Entry,
			Pending:    rs.Pending,
			Expires:    rs.Expires,
			Reputation: rs.Reputation,
		}
		for _, rf := range rs.Feeds {
			ls.Feeds = append(ls.Feeds, ListedFeed{Feed: rf.Feed, Entry: rf.Entry})
		}
		out.Sets = append(out.Sets, ls)
	}
	return out, nil
}

// LookupListed asks Core which applied sets hold each address.
func (c Client) LookupListed(ctx context.Context, addresses []netip.Addr) ([]ListedAddress, error) {
	if len(addresses) == 0 {
		return nil, nil
	}
	ask := make([]string, len(addresses))
	for i, a := range addresses {
		ask[i] = a.Unmap().String()
	}
	var answer struct {
		Addresses []rawListedAddress `json:"addresses"`
	}
	if err := c.call(ctx, "LookupListed", map[string]any{"addresses": ask}, &answer); err != nil {
		return nil, err
	}
	if len(answer.Addresses) != len(addresses) {
		return nil, errors.New("LookupListed: the answer does not match the addresses asked")
	}
	out := make([]ListedAddress, len(answer.Addresses))
	for i, raw := range answer.Addresses {
		mapped, err := mapListedAddress(raw)
		if err != nil {
			return nil, err
		}
		out[i] = mapped
	}
	return out, nil
}

// DNSStepStatus is how a pfB-DNS trace step ended, in Andaru's own vocabulary.
type DNSStepStatus string

const (
	DNSPass    DNSStepStatus = "pass"
	DNSAlert   DNSStepStatus = "alert"
	DNSBlocked DNSStepStatus = "blocked"
	DNSSkipped DNSStepStatus = "skipped"
	DNSUnknown DNSStepStatus = "unknown"
	DNSError   DNSStepStatus = "error"
)

// Andaru's mapped DNS trace step IDs.
const (
	DNSStepAccess     = "dns_access"
	DNSStepOwnAnswer  = "dns_own_answer"
	DNSStepClients    = "dns_clients"
	DNSStepLayers     = "dns_layers"
	DNSStepResolution = "dns_resolution"
	DNSStepCNAME      = "dns_cname"
	DNSStepAnswer     = "dns_answer"
	DNSStepUnknown    = "dns_unknown"
)

// DNSCodeUnknown is returned for any Core segment or code Andaru does not recognize.
const DNSCodeUnknown = "dns.unknown"

// DNSSimulateRequest asks Core's pfB-DNS what it would answer for Target.
type DNSSimulateRequest struct {
	Target          string
	Client          netip.Addr
	Qtype           string // "A" or "AAAA"
	Transport       string // "UDP", "TCP", ...; "" defaults to "UDP"
	Listener        netip.Addr
	ResolveUpstream bool
}

// DNSStep is one mapped step of pfB-DNS's trace.
type DNSStep struct {
	ID     string
	Status DNSStepStatus
	Code   string
	Params map[string]any
}

// DNSSimulateResult is Andaru's mapped result of Core's SimulateTraffic for a domain or URL.
type DNSSimulateResult struct {
	Target         string
	Qtype          string
	Steps          []DNSStep
	Blocked        bool
	Rcode          string
	Addresses      []netip.Addr
	AddressesKnown bool
	Listed         []ListedAddress
	Changes        []Change
}

// ChangeLayer is what a change works on: the answer to a name, or what the lists say of an address.
type ChangeLayer string

const (
	ChangeDNS ChangeLayer = "dns"
	ChangeIP  ChangeLayer = "ip"
)

// ChangeCode is what a change does.
type ChangeCode string

const (
	ChangeAdd     ChangeCode = "add_entry"
	ChangeRemove  ChangeCode = "remove_entry"
	ChangeTurnOff ChangeCode = "turn_off"
)

// ChangeAction is the action of the group that ChangeAdd adds an entry to.
type ChangeAction string

const (
	ChangePermit ChangeAction = "permit"
	ChangeDeny   ChangeAction = "deny"
	ChangeExempt ChangeAction = "exempt"
)

// Change is one change of the settings that turns around what Core says of a target, as SimulateTraffic names it.
type Change struct {
	Layer    ChangeLayer  `json:"layer"`
	Code     ChangeCode   `json:"code"`
	Action   ChangeAction `json:"action"`
	List     string       `json:"list"`     // the ID of the Custom List; "" when one has to be made
	Group    string       `json:"group"`    // the name of its group; "" when that has to be made too
	Policy   string       `json:"policy"`   // of ChangeTurnOff: its ID, "" for the settings of all clients
	Feature  string       `json:"feature"`  // of ChangeTurnOff
	Entry    string       `json:"entry"`    // what to add or remove
	Policies []string     `json:"policies"` // the IDs of those whose clients it affects; none is every client
}

// AddressChanges asks Core which changes of the settings let client reach target, which the lists block, or block it.
func (c Client) AddressChanges(ctx context.Context, client, target netip.Addr) ([]Change, error) {
	var answer struct {
		Changes []Change `json:"changes"`
	}
	err := c.call(ctx, "SimulateTraffic", map[string]any{"target": target.String(), "client": client.String(), "direction": "egress"}, &answer)
	return answer.Changes, err
}

// SimulateDNS asks Core's SimulateTraffic for a domain/URL and maps Core's codes into Andaru's own vocabulary.
// Core's ip_lists verdict is not used as a firewall verdict; only its resolved addresses and set memberships are extracted.
func (c Client) SimulateDNS(ctx context.Context, req DNSSimulateRequest) (DNSSimulateResult, error) {
	qtype := req.Qtype
	if qtype == "" {
		qtype = "A"
	}
	transport := req.Transport
	if transport == "" {
		transport = "UDP"
	}
	params := map[string]any{
		"target":          req.Target,
		"direction":       "egress",
		"qtype":           qtype,
		"transport":       transport,
		"resolveUpstream": req.ResolveUpstream,
	}
	if req.Client.IsValid() {
		params["client"] = req.Client.Unmap().String()
	}
	if req.Listener.IsValid() {
		params["listener"] = req.Listener.Unmap().String()
	}

	var raw struct {
		Input struct {
			Kind   string `json:"kind"`
			Target string `json:"target"`
			Qtype  string `json:"qtype"`
		} `json:"input"`
		Segments []struct {
			ID      string            `json:"id"`
			Status  string            `json:"status"`
			Code    string            `json:"code"`
			Params  map[string]string `json:"params"`
			Details json.RawMessage   `json:"details"`
		} `json:"segments"`
		Changes []Change `json:"changes"`
	}
	if err := c.call(ctx, "SimulateTraffic", params, &raw); err != nil {
		return DNSSimulateResult{}, err
	}
	if len(raw.Segments) == 0 {
		return DNSSimulateResult{}, errors.New("SimulateTraffic: the answer has no steps")
	}

	out := DNSSimulateResult{
		Target:  raw.Input.Target,
		Qtype:   raw.Input.Qtype,
		Changes: raw.Changes,
	}
	if out.Target == "" {
		out.Target = req.Target
	}
	if out.Qtype == "" {
		out.Qtype = qtype
	}

	var answerAddrs []netip.Addr
	sawIPLists := false

	for _, seg := range raw.Segments {
		switch seg.ID {
		case "firewall":
			// Andaru evaluates the firewall itself with fwsim.
			continue
		case "ip_lists":
			// ip_lists is authoritative for resolved/withheld addresses and their set memberships.
			// Core's ip_lists verdict is never used as a firewall verdict, but unrecognized statuses
			// or codes fail closed to unknown so partial/unknown answers can never yield accept.
			sawIPLists = true
			out.Addresses = nil
			out.Listed = nil
			status, knownStatus := mapDNSStatus(seg.Status)
			if !knownStatus || status == DNSError || !knownIPListsCode(seg.Code) || (status == DNSUnknown && seg.Code == "no_address") {
				out.AddressesKnown = false
				out.Steps = append(out.Steps, DNSStep{
					ID:     DNSStepUnknown,
					Status: DNSUnknown,
					Code:   DNSCodeUnknown,
				})
				continue
			}
			switch seg.Code {
			case "not_resolved":
				out.AddressesKnown = false
			case "no_address":
				out.AddressesKnown = true
			default:
				if len(seg.Details) == 0 {
					out.AddressesKnown = false
					continue
				}
				var addrs []rawListedAddress
				if err := json.Unmarshal(seg.Details, &addrs); err != nil {
					return DNSSimulateResult{}, errors.New("SimulateTraffic: ip_lists details do not read")
				}
				out.AddressesKnown = len(addrs) > 0
				for _, ra := range addrs {
					mapped, err := mapListedAddress(ra)
					if err != nil {
						return DNSSimulateResult{}, err
					}
					out.Listed = append(out.Listed, mapped)
					out.Addresses = append(out.Addresses, mapped.Address)
				}
			}
			continue
		}

		step := mapDNSSegment(seg.ID, seg.Status, seg.Code, seg.Params, seg.Details)
		if seg.ID == "answer" {
			if step.Status == DNSBlocked {
				out.Blocked = true
			}
			var ans struct {
				Rcode     string   `json:"rcode"`
				Addresses []string `json:"addresses"`
				Policy    string   `json:"policy"`
				Rule      string   `json:"rule"`
			}
			if len(seg.Details) > 0 && json.Unmarshal(seg.Details, &ans) == nil {
				out.Rcode = ans.Rcode
				if ans.Rcode != "" {
					if step.Params == nil {
						step.Params = map[string]any{}
					}
					step.Params["rcode"] = ans.Rcode
				}
				if ans.Policy != "" {
					if step.Params == nil {
						step.Params = map[string]any{}
					}
					step.Params["policy"] = ans.Policy
				}
				if ans.Rule != "" {
					if step.Params == nil {
						step.Params = map[string]any{}
					}
					step.Params["rule"] = ans.Rule
				}
				if len(ans.Addresses) > 0 {
					if step.Params == nil {
						step.Params = map[string]any{}
					}
					step.Params["addresses"] = strings.Join(ans.Addresses, ", ")
					step.Params["count"] = len(ans.Addresses)
					for _, s := range ans.Addresses {
						if a, err := netip.ParseAddr(s); err == nil {
							answerAddrs = append(answerAddrs, a.Unmap())
						}
					}
				}
			}
		}
		out.Steps = append(out.Steps, step)
	}

	// Fall back to answer addresses only when Core sent no ip_lists segment.
	if !sawIPLists && len(answerAddrs) > 0 {
		out.Addresses = answerAddrs
		out.AddressesKnown = true
	}
	return out, nil
}

func knownIPListsCode(code string) bool {
	switch code {
	case "not_resolved", "no_address", "some_blocked", "firewall_decides", "blocked", "unknown", "listed", "no_match":
		return true
	default:
		return false
	}
}

func mapDNSStatus(raw string) (DNSStepStatus, bool) {
	switch raw {
	case "pass":
		return DNSPass, true
	case "alert":
		return DNSAlert, true
	case "blocked":
		return DNSBlocked, true
	case "skipped":
		return DNSSkipped, true
	case "error":
		return DNSError, true
	case "unknown":
		return DNSUnknown, true
	default:
		return DNSUnknown, false
	}
}

var dnsSegmentCodes = map[string]struct {
	id    string
	codes map[string]string
}{
	"access": {
		id: DNSStepAccess,
		codes: map[string]string{
			"allowed":         "dns.access.allowed",
			"denied":          "dns.access.denied",
			"refused":         "dns.access.refused",
			"no_client":       "dns.access.noClient",
			"listener_needed": "dns.access.listenerNeeded",
			"not_serving":     "dns.access.notServing",
		},
	},
	"own_answer": {
		id: DNSStepOwnAnswer,
		codes: map[string]string{
			"answered":        "dns.ownAnswer.answered",
			"none":            "dns.ownAnswer.none",
			"listener_needed": "dns.ownAnswer.listenerNeeded",
		},
	},
	"clients": {
		id: DNSStepClients,
		codes: map[string]string{
			"policies":     "dns.clients.policies",
			"bypassed":     "dns.clients.bypassed",
			"mac_unknown":  "dns.clients.macUnknown",
			"blocking_off": "dns.clients.blockingOff",
			"no_client":    "dns.clients.noClient",
			"no_snapshot":  "dns.clients.noSnapshot",
			"dnsbl_off":    "dns.clients.dnsblOff",
		},
	},
	"layers": {
		id: DNSStepLayers,
		codes: map[string]string{
			"no_match":        "dns.layers.noMatch",
			"block":           "dns.layers.block",
			"noaaaa":          "dns.layers.noaaaa",
			"safesearch":      "dns.layers.safesearch",
			"permit":          "dns.layers.permit",
			"bypass":          "dns.layers.bypass",
			"listed":          "dns.layers.listed",
			"idn_alert":       "dns.layers.idnAlert",
			"blocking_off":    "dns.layers.blockingOff",
			"bypassed":        "dns.layers.bypassed",
			"dnsbl_off":       "dns.layers.dnsblOff",
			"no_snapshot":     "dns.layers.noSnapshot",
			"control_command": "dns.layers.controlCommand",
		},
	},
	"resolution": {
		id: DNSStepResolution,
		codes: map[string]string{
			"answered":    "dns.resolution.answered",
			"local":       "dns.resolution.local",
			"not_needed":  "dns.resolution.notNeeded",
			"resolve_off": "dns.resolution.resolveOff",
			"timeout":     "dns.resolution.timeout",
			"no_answer":   "dns.resolution.noAnswer",
			"rcode":       "dns.resolution.rcode",
		},
	},
	"cname": {
		id: DNSStepCNAME,
		codes: map[string]string{
			"no_match":       "dns.cname.noMatch",
			"block":          "dns.cname.block",
			"noaaaa":         "dns.cname.noaaaa",
			"safesearch":     "dns.cname.safesearch",
			"permit":         "dns.cname.permit",
			"listed":         "dns.cname.listed",
			"idn_alert":      "dns.cname.idnAlert",
			"loop":           "dns.cname.loop",
			"too_long":       "dns.cname.tooLong",
			"no_cname":       "dns.cname.noCname",
			"not_resolved":   "dns.cname.notResolved",
			"decided_before": "dns.cname.decidedBefore",
			"validation_off": "dns.cname.validationOff",
			"not_judged":     "dns.cname.notJudged",
			"dnsbl_off":      "dns.cname.dnsblOff",
			"no_snapshot":    "dns.cname.noSnapshot",
		},
	},
	"answer": {
		id: DNSStepAnswer,
		codes: map[string]string{
			"answered":   "dns.answer.answered",
			"blocked":    "dns.answer.blocked",
			"nxdomain":   "dns.answer.nxdomain",
			"nodata":     "dns.answer.nodata",
			"redirected": "dns.answer.redirected",
			"refused":    "dns.answer.refused",
			"no_reply":   "dns.answer.noReply",
			"rcode":      "dns.answer.rcode",
			"unknown":    "dns.answer.unknown",
		},
	},
}

// allowedDNSParams bounds which Core segment parameters are forwarded to callers.
var allowedDNSParams = map[string]bool{
	"policy":  true,
	"rule":    true,
	"rcode":   true,
	"route":   true,
	"match":   true,
	"feed":    true,
	"permit":  true,
	"by":      true,
	"because": true,
	"state":   true,
}

func mapDNSSegment(rawID, rawStatus, rawCode string, rawParams map[string]string, rawDetails json.RawMessage) DNSStep {
	spec, knownSeg := dnsSegmentCodes[rawID]
	status, knownStatus := mapDNSStatus(rawStatus)
	if !knownSeg || !knownStatus {
		return DNSStep{ID: DNSStepUnknown, Status: DNSUnknown, Code: DNSCodeUnknown}
	}
	code, knownCode := spec.codes[rawCode]
	if !knownCode {
		return DNSStep{ID: spec.id, Status: DNSUnknown, Code: DNSCodeUnknown}
	}
	var params map[string]any
	for k, v := range rawParams {
		if allowedDNSParams[k] && v != "" {
			if params == nil {
				params = map[string]any{}
			}
			params[k] = v
		}
	}
	if rawID == "resolution" && len(rawDetails) > 0 {
		var res struct {
			Chain []string `json:"chain"`
		}
		if json.Unmarshal(rawDetails, &res) == nil && len(res.Chain) > 0 {
			if params == nil {
				params = map[string]any{}
			}
			params["chain"] = strings.Join(res.Chain, " -> ")
		}
	}
	return DNSStep{ID: spec.id, Status: status, Code: code, Params: params}
}
