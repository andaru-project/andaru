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

// FeedKind is how a feed in a set supplied an address.
type FeedKind string

const (
	FeedKindFeed     FeedKind = "feed"
	FeedKindGeoIP    FeedKind = "geoip"
	FeedKindCustom   FeedKind = "custom"
	FeedKindResolved FeedKind = "resolved"
	FeedKindDNSBL    FeedKind = "dnsbl"
	FeedKindUnknown  FeedKind = "unknown"
)

// ListedFeed is one feed that supplied an address to a set.
type ListedFeed struct {
	Feed  string   `json:"feed"`
	Kind  FeedKind `json:"kind"`
	Entry string   `json:"entry,omitempty"`
}

// ListedReputation is the Reputation /24 match on an address, when present.
type ListedReputation struct {
	Network string `json:"network"`
	Feed    string `json:"feed,omitempty"`
	Entry   string `json:"entry,omitempty"`
}

// ListedSet is what one applied set says of an address.
type ListedSet struct {
	Table      string
	Class      string
	State      SetState
	Reason     SetReason
	Entry      string
	Expires    int64
	Generation string
	Pending    bool
	Feeds      []ListedFeed
	Reputation *ListedReputation
}

// ListedAddress is what Core's applied IP sets say of one address.
type ListedAddress struct {
	Address     netip.Addr
	Sets        []ListedSet
	Country     string
	ASN         string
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

type rawListedFeed struct {
	Feed  string `json:"feed"`
	Kind  string `json:"kind"`
	Entry string `json:"entry"`
}

type rawListedSet struct {
	Table      string            `json:"table"`
	Class      string            `json:"class"`
	State      string            `json:"state"`
	Why        string            `json:"reason"`
	Entry      string            `json:"entry"`
	Expires    int64             `json:"expires"`
	Generation string            `json:"generation"`
	Pending    bool              `json:"pending"`
	Feeds      []rawListedFeed   `json:"feeds"`
	Reputation *ListedReputation `json:"reputation"`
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

func mapFeedKind(raw string) FeedKind {
	switch raw {
	case "feed":
		return FeedKindFeed
	case "geoip":
		return FeedKindGeoIP
	case "custom":
		return FeedKindCustom
	case "resolved":
		return FeedKindResolved
	case "dnsbl":
		return FeedKindDNSBL
	default:
		return FeedKindUnknown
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
		ASN:         raw.ASN,
		SetsUnknown: slices.Contains(raw.Unknown, "sets"),
	}
	for _, rs := range raw.Sets {
		state := mapSetState(rs.State)
		reason := mapSetReason(rs.Why)
		if state == SetUnknown && reason == SetReasonNone {
			reason = SetReasonUnknown
		}
		ls := ListedSet{
			Table:      rs.Table,
			Class:      rs.Class,
			State:      state,
			Reason:     reason,
			Entry:      rs.Entry,
			Expires:    rs.Expires,
			Generation: rs.Generation,
			Pending:    rs.Pending,
			Reputation: rs.Reputation,
		}
		for _, rf := range rs.Feeds {
			ls.Feeds = append(ls.Feeds, ListedFeed{Feed: rf.Feed, Kind: mapFeedKind(rf.Kind), Entry: rf.Entry})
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
	}
	if err := c.call(ctx, "SimulateTraffic", params, &raw); err != nil {
		return DNSSimulateResult{}, err
	}
	if len(raw.Segments) == 0 {
		return DNSSimulateResult{}, errors.New("SimulateTraffic: the answer has no steps")
	}

	out := DNSSimulateResult{
		Target: raw.Input.Target,
		Qtype:  raw.Input.Qtype,
	}
	if out.Target == "" {
		out.Target = req.Target
	}
	if out.Qtype == "" {
		out.Qtype = qtype
	}

	for _, seg := range raw.Segments {
		switch seg.ID {
		case "firewall":
			// Andaru evaluates the firewall itself with fwsim.
			continue
		case "ip_lists":
			// Extract resolved/withheld addresses and their set memberships only; never take Core's ip_lists verdict.
			switch seg.Code {
			case "not_resolved":
				out.AddressesKnown = false
			case "no_address":
				out.AddressesKnown = true
			default:
				var addrs []rawListedAddress
				if len(seg.Details) > 0 && json.Unmarshal(seg.Details, &addrs) == nil {
					out.AddressesKnown = true
					for _, ra := range addrs {
						mapped, err := mapListedAddress(ra)
						if err != nil {
							return DNSSimulateResult{}, err
						}
						out.Listed = append(out.Listed, mapped)
						out.Addresses = append(out.Addresses, mapped.Address)
					}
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
				}
				if !out.AddressesKnown && len(ans.Addresses) > 0 {
					for _, s := range ans.Addresses {
						if a, err := netip.ParseAddr(s); err == nil {
							out.Addresses = append(out.Addresses, a.Unmap())
						}
					}
					if len(out.Addresses) > 0 {
						out.AddressesKnown = true
					}
				}
			}
		}
		out.Steps = append(out.Steps, step)
	}
	return out, nil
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
	"policy": true,
	"rule":   true,
	"rcode":  true,
	"route":  true,
	"match":  true,
	"feed":   true,
	"permit": true,
	"by":     true,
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
