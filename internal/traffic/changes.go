package traffic

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// The firewall's own rules are a layer beside Core's, and a new rule is the one change there.
const (
	changeRules   pfblockerng.ChangeLayer = "rules"
	changeAddRule pfblockerng.ChangeCode  = "add_rule"
)

// The actions of a rule that a change adds.
const (
	ruleAccept pfblockerng.ChangeAction = "accept"
	ruleDrop   pfblockerng.ChangeAction = "drop"
)

// dnsFamily is the kind of a reference to a feed of domain names, as the web UI names it.
const dnsFamily = "dns"

// Change is one change of the configuration that turns the result around.
type Change struct {
	Layer  pfblockerng.ChangeLayer  `json:"layer"`
	Code   pfblockerng.ChangeCode   `json:"code"`
	Action pfblockerng.ChangeAction `json:"action,omitempty"`
	// Entry is what to add to a Custom List or to take out of it, or the client that a new rule is for.
	Entry string `json:"entry,omitempty"`
	// Destination restricts a rule to the address it was tested against.
	Destination string `json:"destination,omitempty"`
	// Feed is the Custom List; without it one has to be made, in Group where there is one.
	Feed  *ObjectRef `json:"feed,omitempty"`
	Group *ObjectRef `json:"group,omitempty"`
	// Policy is where Feature is turned off; without it, in the settings of all clients.
	Policy  *ObjectRef `json:"policy,omitempty"`
	Feature string     `json:"feature,omitempty"`
	// Policies are those whose clients it affects; none is every client.
	Policies []ObjectRef `json:"policies,omitempty"`
	// Above is the rule that a new rule goes above; without it, the new rule can be the last.
	Above *ObjectRef `json:"above,omitempty"`
}

func (c changer) canAdvise() bool {
	if !c.in.SuggestChanges || c.mode != ModeSaved {
		return false
	}
	for _, segment := range c.d.Segments {
		if segment.ID != c.req.IngressSegmentID {
			continue
		}
		for _, link := range c.d.Links {
			if link.ID == segment.Link {
				return !isUplink(segment, link) && !isIPv6Uplink(segment)
			}
		}
	}
	return false
}

// changer finds the changes for the traffic of a request.
type changer struct {
	ctx                context.Context
	mode               Mode
	d                  *declaration
	in                 Input
	targetPfb, livePfb *pfblockerng.Settings
	req                Request
	src                netip.Addr
}

// ofAddress are the changes for the traffic to one address. Each was tried out: the traffic that is blocked gets through with
// it, and the other way round. listed are those that Core has for the address; nil asks it.
func (c changer) ofAddress(trace TargetTrace, listed []pfblockerng.Change) ([]Change, error) {
	if !c.canAdvise() || trace.Chain != ChainForward || trace.DecidedBy == nil || trace.Verdict == VerdictUnknown || trace.Verdict == VerdictNoRoute ||
		destinationNAT(trace) {
		return nil, nil
	}
	accepted := trace.Verdict == VerdictAccept
	var out []Change
	if at := trace.DecidedBy.Collection; at == ReferenceCollection(config.CollectionRules) || at == refDefaultPolicy {
		rule := Change{Layer: changeRules, Code: changeAddRule, Action: ruleAccept, Entry: c.src.String(), Destination: trace.Address}
		place := len(c.d.Rules)
		if at == ReferenceCollection(config.CollectionRules) {
			place, rule.Above = trace.DecidedBy.Number-1, trace.DecidedBy
		}
		if accepted {
			rule.Action = ruleDrop
		}
		d := *c.d
		added := firewallRule{Enabled: true, Action: string(rule.Action), From: ruleSide{Addresses: []string{rule.Entry}}, To: ruleSide{Addresses: []string{rule.Destination}}}
		d.Rules = slices.Insert(slices.Clone(d.Rules), place, added)
		if ok, err := c.turns(trace, &d, c.in); err != nil {
			return nil, err
		} else if ok {
			out = append(out, rule)
		}
	}
	dst, err := netip.ParseAddr(trace.Address)
	if err != nil || !c.coreKnows() || !accepted && trace.DecidedBy.Collection != ReferenceCollection(config.CollectionPfBlockerNGIPLists) {
		return out, nil
	}
	if listed == nil {
		if listed, err = c.in.Core.AddressChanges(c.ctx, c.src, dst); err != nil {
			return out, nil // the result stands without them
		}
	}
	for _, l := range listed {
		in := c.in
		in.heldAddr, in.held = dst, c.heldAfter(l, dst)
		if l.Layer != pfblockerng.ChangeIP || in.held == nil {
			continue
		}
		if ok, err := c.turns(trace, c.d, in); err != nil {
			return nil, err
		} else if ok {
			out = append(out, c.named(l, dst))
		}
	}
	return out, nil
}

func destinationNAT(trace TargetTrace) bool {
	return (trace.DecidedBy != nil && strings.HasPrefix(string(trace.DecidedBy.Collection), "nat.")) || slices.ContainsFunc(trace.Steps, func(step Step) bool {
		return step.Stage == StagePrerouting && step.Status == StatusTransform
	})
}

// ofDomain are the changes for the traffic to a domain, whose addresses have these traces. There are none when its addresses
// do not all end alike, and none when one of two layers that block it has no change.
func (c changer) ofDomain(verdict Verdict, dns pfblockerng.DNSSimulateResult, traces []TargetTrace) ([]Change, error) {
	if !c.canAdvise() || verdict == VerdictUnknown || slices.ContainsFunc(traces, func(trace TargetTrace) bool {
		return trace.Chain == ChainInput || destinationNAT(trace)
	}) {
		return nil, nil
	}
	reached := !slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict != VerdictAccept })
	var out []Change
	if (dns.Blocked || reached) && c.coreKnows() && c.d.DNS != nil && slices.Contains(c.d.DNS.Segments, c.req.IngressSegmentID) {
		for _, l := range dns.Changes {
			if l.Layer == pfblockerng.ChangeDNS {
				out = append(out, c.named(l, netip.Addr{}))
			}
		}
	}
	if dns.Blocked && len(out) == 0 {
		return nil, nil
	}
	if reached {
		return out, nil
	}
	if len(traces) != 1 {
		return nil, nil
	}
	more, err := c.ofAddress(traces[0], append([]pfblockerng.Change{}, dns.Changes...))
	if err != nil || len(more) == 0 {
		return nil, err
	}
	return append(out, more...), nil
}

// coreKnows says whether Core answers by the pfBlockerNG settings that are simulated.
func (c changer) coreKnows() bool {
	return c.in.Core != nil && !c.in.PfbWaiting && c.targetPfb != nil && reflect.DeepEqual(c.targetPfb, c.livePfb)
}

// turns says whether the traffic of trace is blocked instead of accepted with another declaration or other sets, or the
// other way round.
func (c changer) turns(trace TargetTrace, d *declaration, in Input) (bool, error) {
	dst, err := netip.ParseAddr(trace.Address)
	if err != nil {
		return false, err
	}
	after, err := simulateAddress(c.ctx, c.mode, d, in, c.targetPfb, c.req, c.src, dst, nil)
	if trace.Verdict == VerdictAccept {
		return after.Verdict == VerdictDrop || after.Verdict == VerdictReject, err
	}
	return after.Verdict == VerdictAccept, err
}

// heldAfter says which sets hold the address dst after a change of the lists, for those whose answer it changes; nil for a
// change that names a group Andaru does not have.
func (c changer) heldAfter(l pfblockerng.Change, dst netip.Addr) map[string]bool {
	family := ipFamily(dst)
	held := map[string]bool{}
	for i := range c.targetPfb.IPLists {
		list := &c.targetPfb.IPLists[i]
		if list.Family != family || !list.HasSet() || list.Action != string(render.ListDeny) {
			continue
		}
		affected := list.Name == l.Group
		if l.Action == pfblockerng.ChangeExempt {
			// Core treats narrowed Deny groups as aliases and excludes them from its outbound advice.
			affected = list.Outbound != nil && !list.Narrowed()
		}
		if affected {
			held[list.Table()] = l.Action == pfblockerng.ChangeDeny
		}
	}
	if len(held) == 0 {
		return nil
	}
	// Unions can include typed entries from groups Core's advice did not evaluate. Keep their live membership.
	return held
}

func ipFamily(a netip.Addr) string {
	if a.Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// named is Core's change with Andaru's objects: dst is the address that it is about, or none for a domain.
func (c changer) named(l pfblockerng.Change, dst netip.Addr) Change {
	out := Change{Layer: l.Layer, Code: l.Code, Action: l.Action, Entry: l.Entry, Feature: l.Feature}
	feeds, kind := c.targetPfb.DNSFeeds, dnsFamily
	feedCollection := ReferenceCollection(config.CollectionPfBlockerNGDNSFeeds)
	if l.Layer == pfblockerng.ChangeIP {
		feeds, kind = c.targetPfb.IPFeeds, ipFamily(dst)
		feedCollection = ReferenceCollection(config.CollectionPfBlockerNGIPFeeds)
		for _, g := range c.targetPfb.IPLists {
			if g.Name == l.Group && g.Family == kind {
				out.Group = &ObjectRef{Collection: ReferenceCollection(config.CollectionPfBlockerNGIPLists), ID: g.ID, Name: g.Name, Kind: kind}
			}
		}
	} else {
		for _, g := range c.targetPfb.DNSLists {
			if g.Name == l.Group {
				out.Group = &ObjectRef{Collection: ReferenceCollection(config.CollectionPfBlockerNGDNSLists), ID: g.ID, Name: g.Name}
			}
		}
	}
	for _, f := range feeds {
		if f.ID == l.List {
			out.Feed = &ObjectRef{Collection: feedCollection, ID: f.ID, Name: f.Name, Kind: kind}
		}
	}
	for _, p := range c.targetPfb.Policies {
		ref := ObjectRef{Collection: ReferenceCollection(config.CollectionPfBlockerNGPolicies), ID: p.ID, Name: p.Name}
		if p.ID == l.Policy {
			out.Policy = &ref
		}
		if slices.Contains(l.Policies, p.ID) {
			out.Policies = append(out.Policies, ref)
		}
	}
	return out
}
