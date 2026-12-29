package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/delegation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of delegated DHCPv6.
const (
	dhcp6DelegatedDelegatedLength msg.Key = "config.dhcp6.delegatedDelegatedLength"
	dhcp6DelegatedLeaseEmpty      msg.Key = "config.dhcp6.delegatedLeaseEmpty"
	dhcp6DelegatedLeasePrefix     msg.Key = "config.dhcp6.delegatedLeasePrefix"
	dhcp6DelegatedNeedsRequest    msg.Key = "config.dhcp6.delegatedNeedsRequest"
	dhcp6DelegatedNoExcluded      msg.Key = "config.dhcp6.delegatedNoExcluded"
	dhcp6DelegatedPoolLength      msg.Key = "config.dhcp6.delegatedPoolLength"
	dhcp6DelegatedPoolPosition    msg.Key = "config.dhcp6.delegatedPoolPosition"
	dhcp6NotSuffix                msg.Key = "config.dhcp6.notSuffix"
	dhcp6PoolOverlapsDelegated    msg.Key = "config.dhcp6.poolOverlapsDelegated"
	dhcp6PrefixIdNoPool           msg.Key = "config.dhcp6.prefixIdNoPool"
	dhcp6PrefixIdRange            msg.Key = "config.dhcp6.prefixIdRange"
	dhcp6PrefixIdTaken            msg.Key = "config.dhcp6.prefixIdTaken"
	dhcp6SubnetIdBits             msg.Key = "config.dhcp6.subnetIdBits"
)

// subnetBits is how many bits a DHCPv6 segment's requested prefix leaves for subnet IDs; false without a request.
func subnetBits(wan *segment) (int, bool) {
	if wan == nil {
		return 0, false
	}
	if l := wan.Addressing.IPv6.RequestPrefixLength; l != nil && *l <= 64 {
		return 64 - *l, true
	}
	return 0, false
}

// delegatedFrom returns the DHCPv6 segment a delegated segment takes its prefix from.
func delegatedFrom(d *declaration, id string) (segment, bool) {
	i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
	if i < 0 || d.Segments[i].Addressing.IPv6.Mode != render.IPv6Delegated {
		return segment{}, false
	}
	j := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == d.Segments[i].Addressing.IPv6.From })
	if j < 0 {
		return segment{}, false
	}
	return d.Segments[j], true
}

// delegatedForm says whether a DHCPv6 entry is written for a delegated segment: a pool placed by subnet ID, a lease
// by prefix ID, or a range or lease address as an interface identifier.
func delegatedForm(e dhcp6Entry) bool {
	isSuffix := func(raw string) bool { _, ok := suffix(raw); return ok }
	return e.PrefixDelegation != nil && e.PrefixDelegation.Prefix == "" ||
		slices.ContainsFunc(e.Ranges, func(r dhcpRange) bool { return isSuffix(r.First) || isSuffix(r.Last) }) ||
		slices.ContainsFunc(e.StaticLeases, func(l staticLease6) bool { return l.PrefixID != "" || l.Address != "" && isSuffix(l.Address) })
}

// suffix parses an interface identifier: an IPv6 address whose first 64 bits are zero.
func suffix(raw string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(raw)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return a, false
	}
	b := a.As16()
	return a, b == [16]byte{} || [8]byte(b[:8]) == [8]byte{}
}

// validateDelegatedDHCP6 checks an entry on a delegated segment. Positions are judged under the WAN's requested
// length, the only size known before the provider answers; the prefix actually delegated is judged at apply.
func validateDelegatedDHCP6(d *declaration, wan segment, e dhcp6Entry, p string, names map[string]bool, wanPools map[string][]netip.Prefix, bad func(string, *msg.Error)) {
	hint := 64
	if l := wan.Addressing.IPv6.RequestPrefixLength; l != nil {
		hint = *l
	}
	base := netip.PrefixFrom(netip.IPv6Unspecified(), hint)
	// The /64s of the delegated segments on this WAN, at their subnet IDs.
	var lans []netip.Prefix
	for _, s := range d.Segments {
		if a6 := s.Addressing.IPv6; a6.Mode == render.IPv6Delegated && a6.From == wan.ID {
			if n, err := strconv.ParseUint(a6.SubnetID, 16, 16); err == nil {
				if lan, ok := delegation.Place(base, n, 64); ok {
					lans = append(lans, lan)
				}
			}
		}
	}
	if e.LeaseTime != 0 && (e.LeaseTime < 300 || e.LeaseTime > 604800) {
		bad(p+"/leaseTime", msg.New(dhcpLeaseTimeRange))
	}
	var taken []addressRange
	for j, r := range e.Ranges {
		rp := fmt.Sprintf("%s/ranges/%d", p, j)
		first, ok1 := suffix(r.First)
		last, ok2 := suffix(r.Last)
		switch {
		case !ok1:
			bad(rp+"/first", msg.New(dhcp6NotSuffix))
		case !ok2:
			bad(rp+"/last", msg.New(dhcp6NotSuffix))
		case last.Less(first):
			bad(rp, msg.New(dhcpRangeReversed))
		case slices.ContainsFunc(taken, func(t addressRange) bool { return !last.Less(t.first) && !t.last.Less(first) }):
			bad(rp, msg.New(dhcpRangeOverlaps))
		default:
			taken = append(taken, addressRange{first, last})
		}
	}
	for j, raw := range e.DNSServers {
		if a, err := netip.ParseAddr(raw); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !validUnicast(a) {
			bad(fmt.Sprintf("%s/dnsServers/%d", p, j), msg.New(dhcp6UnicastNotLinkLocal))
		}
	}
	validateDHCP6Options(e.DomainSearch, e.NTPServers, e.Options, p, bad)
	idBits := -1 // the bits a prefixId has in the pool; -1 without a pool
	if pd := e.PrefixDelegation; pd != nil {
		pp := p + "/prefixDelegation"
		if pd.Prefix != "" {
			bad(pp+"/prefix", msg.New(dhcp6DelegatedPoolPosition))
		}
		if pd.ExcludedPrefix != "" {
			bad(pp+"/excludedPrefix", msg.New(dhcp6DelegatedNoExcluded))
		}
		switch {
		case hint >= 64:
			bad(pp+"/length", msg.New(dhcp6DelegatedNeedsRequest))
		case pd.Length <= hint || pd.Length > 64:
			bad(pp+"/length", msg.New(dhcp6DelegatedPoolLength).With(map[string]any{"min": hint + 1, "request": hint}))
		case pd.DelegatedLength < pd.Length || pd.DelegatedLength > 64:
			bad(pp+"/delegatedLength", msg.New(dhcp6DelegatedDelegatedLength).With(map[string]any{"min": pd.Length}))
		default:
			n, err := strconv.ParseUint(pd.SubnetID, 16, 16)
			pool, ok := delegation.Place(base, n, pd.Length)
			switch {
			case err != nil || !ok:
				bad(pp+"/subnetId", msg.New(dhcp6SubnetIdBits).With(map[string]any{"bits": pd.Length - hint}))
			case slices.ContainsFunc(lans, pool.Overlaps):
				bad(pp+"/subnetId", msg.New(dhcp6PoolOverlapsDelegated))
			case slices.ContainsFunc(wanPools[wan.ID], pool.Overlaps):
				bad(pp+"/subnetId", msg.New(dhcp6PoolOverlapsPool))
			default:
				wanPools[wan.ID] = append(wanPools[wan.ID], pool)
				idBits = pd.DelegatedLength - pd.Length
				pd.SubnetID = strconv.FormatUint(n, 16)
			}
		}
	}
	duids, addresses, ids := map[string]bool{}, map[netip.Addr]bool{}, map[uint64]bool{}
	for j, l := range e.StaticLeases {
		lp := fmt.Sprintf("%s/staticLeases/%d", p, j)
		duid := strings.ToLower(l.DUID)
		switch {
		case !validDUID(duid):
			bad(lp+"/duid", msg.New(dhcp6DuidInvalid))
		case duids[duid]:
			bad(lp+"/duid", msg.New(dhcp6DuidTaken))
		default:
			duids[duid] = true
			e.StaticLeases[j].DUID = duid
		}
		if l.Prefix != "" {
			bad(lp+"/prefix", msg.New(dhcp6DelegatedLeasePrefix))
		}
		if l.Address == "" && l.PrefixID == "" {
			bad(lp, msg.New(dhcp6DelegatedLeaseEmpty))
		}
		if l.Address != "" {
			a, ok := suffix(l.Address)
			switch {
			case !ok:
				bad(lp+"/address", msg.New(dhcp6NotSuffix))
			case slices.ContainsFunc(taken, func(t addressRange) bool { return !a.Less(t.first) && !t.last.Less(a) }):
				bad(lp+"/address", msg.New(dhcp6LeaseInRange))
			case addresses[a]:
				bad(lp+"/address", msg.New(dhcpLeaseAddressTaken))
			default:
				addresses[a] = true
			}
		}
		if l.PrefixID != "" {
			n, err := strconv.ParseUint(l.PrefixID, 16, 16)
			switch {
			case idBits < 0:
				bad(lp+"/prefixId", msg.New(dhcp6PrefixIdNoPool))
			case err != nil || (idBits < 16 && n>>idBits != 0):
				bad(lp+"/prefixId", msg.New(dhcp6PrefixIdRange).With(map[string]any{"max": fmt.Sprintf("%x", uint64(1)<<idBits-1)}))
			case ids[n]:
				bad(lp+"/prefixId", msg.New(dhcp6PrefixIdTaken))
			default:
				ids[n] = true
				e.StaticLeases[j].PrefixID = strconv.FormatUint(n, 16)
			}
		}
		if l.Hostname != "" && !dnsLabel.MatchString(l.Hostname) {
			bad(lp+"/hostname", msg.New(dhcpHostnameInvalid))
		} else if name := strings.ToLower(l.Hostname); name != "" && names[name] {
			bad(lp+"/hostname", msg.New(dhcp6HostnameTaken))
		} else {
			names[name] = true
		}
	}
}
