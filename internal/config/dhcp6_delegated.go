package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/delegation"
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
	if i < 0 || d.Segments[i].Addressing.IPv6.Mode != "delegated" {
		return segment{}, false
	}
	j := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == d.Segments[i].Addressing.IPv6.From })
	if j < 0 {
		return segment{}, false
	}
	return d.Segments[j], true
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
func validateDelegatedDHCP6(d *declaration, wan segment, e dhcp6Entry, p string, names map[string]bool, wanPools map[string][]netip.Prefix, bad func(path, key, msg string, params map[string]any)) {
	hint := 64
	if l := wan.Addressing.IPv6.RequestPrefixLength; l != nil {
		hint = *l
	}
	base := netip.PrefixFrom(netip.IPv6Unspecified(), hint)
	// The /64s of the delegated segments on this WAN, at their subnet IDs.
	var lans []netip.Prefix
	for _, s := range d.Segments {
		if a6 := s.Addressing.IPv6; a6.Mode == "delegated" && a6.From == wan.ID {
			if n, err := strconv.ParseUint(a6.SubnetID, 16, 16); err == nil {
				if lan, ok := delegation.Place(base, n, 64); ok {
					lans = append(lans, lan)
				}
			}
		}
	}
	if e.LeaseTime != 0 && (e.LeaseTime < 300 || e.LeaseTime > 604800) {
		bad(p+"/leaseTime", "config.dhcp.leaseTimeRange", "Expected 300 to 604800 seconds.", nil)
	}
	const notSuffix = "Expected a suffix: an IPv6 address whose first 64 bits are zero."
	var taken [][2]netip.Addr
	for j, r := range e.Ranges {
		rp := fmt.Sprintf("%s/ranges/%d", p, j)
		first, ok1 := suffix(r.First)
		last, ok2 := suffix(r.Last)
		switch {
		case !ok1:
			bad(rp+"/first", "config.dhcp6.notSuffix", notSuffix, nil)
		case !ok2:
			bad(rp+"/last", "config.dhcp6.notSuffix", notSuffix, nil)
		case last.Less(first):
			bad(rp, "config.dhcp.rangeReversed", "The first address comes after the last.", nil)
		case slices.ContainsFunc(taken, func(t [2]netip.Addr) bool { return !last.Less(t[0]) && !t[1].Less(first) }):
			bad(rp, "config.dhcp.rangeOverlaps", "The range overlaps another range.", nil)
		default:
			taken = append(taken, [2]netip.Addr{first, last})
		}
	}
	for j, raw := range e.DNSServers {
		if a, err := netip.ParseAddr(raw); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !validUnicast(a) {
			bad(fmt.Sprintf("%s/dnsServers/%d", p, j), "config.dhcp6.unicastNotLinkLocal", "Expected a unicast IPv6 address that is not link-local.", nil)
		}
	}
	validateDHCP6Options(e.DomainSearch, e.NTPServers, e.Options, p, bad)
	idBits := -1 // the bits a prefixId has in the pool; -1 without a pool
	if pd := e.PrefixDelegation; pd != nil {
		pp := p + "/prefixDelegation"
		if pd.Prefix != "" {
			bad(pp+"/prefix", "config.dhcp6.delegatedPoolPosition", "A delegated segment's pool is a position in the WAN's prefix: set subnetId and length.", nil)
		}
		if pd.ExcludedPrefix != "" {
			bad(pp+"/excludedPrefix", "config.dhcp6.delegatedNoExcluded", "An excluded prefix is not offered on a delegated segment.", nil)
		}
		switch {
		case hint >= 64:
			bad(pp+"/length", "config.dhcp6.delegatedNeedsRequest", "A pool needs the WAN to request a prefix of 63 or shorter (requestPrefixLength).", nil)
		case pd.Length <= hint || pd.Length > 64:
			bad(pp+"/length", "config.dhcp6.delegatedPoolLength", fmt.Sprintf("Expected %d to 64: longer than the WAN's /%d request.", hint+1, hint), map[string]any{"min": hint + 1, "request": hint})
		case pd.DelegatedLength < pd.Length || pd.DelegatedLength > 64:
			bad(pp+"/delegatedLength", "config.dhcp6.delegatedDelegatedLength", fmt.Sprintf("Expected %d to 64: the pool's length or longer.", pd.Length), map[string]any{"min": pd.Length})
		default:
			n, err := strconv.ParseUint(pd.SubnetID, 16, 16)
			pool, ok := delegation.Place(base, n, pd.Length)
			switch {
			case err != nil || !ok:
				bad(pp+"/subnetId", "config.dhcp6.subnetIdBits", fmt.Sprintf("Expected a hexadecimal position of %d bits.", pd.Length-hint), map[string]any{"bits": pd.Length - hint})
			case slices.ContainsFunc(lans, pool.Overlaps):
				bad(pp+"/subnetId", "config.dhcp6.poolOverlapsDelegated", "The pool overlaps a delegated segment's /64.", nil)
			case slices.ContainsFunc(wanPools[wan.ID], pool.Overlaps):
				bad(pp+"/subnetId", "config.dhcp6.poolOverlapsPool", "The pool overlaps another DHCPv6 entry's pool.", nil)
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
			bad(lp+"/duid", "config.dhcp6.duidInvalid", "Expected a DUID of type 1 to 4 with the length its type needs (RFC 8415).", nil)
		case duids[duid]:
			bad(lp+"/duid", "config.dhcp6.duidTaken", "This DUID already has a static lease.", nil)
		default:
			duids[duid] = true
			e.StaticLeases[j].DUID = duid
		}
		if l.Prefix != "" {
			bad(lp+"/prefix", "config.dhcp6.delegatedLeasePrefix", "A delegated segment's prefix changes with the provider's; name a position in the pool with prefixId.", nil)
		}
		if l.Address == "" && l.PrefixID == "" {
			bad(lp, "config.dhcp6.delegatedLeaseEmpty", "Expected an address, a prefixId or both.", nil)
		}
		if l.Address != "" {
			a, ok := suffix(l.Address)
			switch {
			case !ok:
				bad(lp+"/address", "config.dhcp6.notSuffix", notSuffix, nil)
			case slices.ContainsFunc(taken, func(t [2]netip.Addr) bool { return !a.Less(t[0]) && !t[1].Less(a) }):
				bad(lp+"/address", "config.dhcp6.leaseInRange", "This address is inside a range; reserve one outside them.", nil)
			case addresses[a]:
				bad(lp+"/address", "config.dhcp.leaseAddressTaken", "This address already has a static lease.", nil)
			default:
				addresses[a] = true
			}
		}
		if l.PrefixID != "" {
			n, err := strconv.ParseUint(l.PrefixID, 16, 16)
			switch {
			case idBits < 0:
				bad(lp+"/prefixId", "config.dhcp6.prefixIdNoPool", "Expected a pool on this entry (prefixDelegation).", nil)
			case err != nil || (idBits < 16 && n>>idBits != 0):
				bad(lp+"/prefixId", "config.dhcp6.prefixIdRange", fmt.Sprintf("Expected 0 to %x: a position in the pool.", uint64(1)<<idBits-1), map[string]any{"max": fmt.Sprintf("%x", uint64(1)<<idBits-1)})
			case ids[n]:
				bad(lp+"/prefixId", "config.dhcp6.prefixIdTaken", "This position already has a static lease.", nil)
			default:
				ids[n] = true
				e.StaticLeases[j].PrefixID = strconv.FormatUint(n, 16)
			}
		}
		if l.Hostname != "" && !dnsLabel.MatchString(l.Hostname) {
			bad(lp+"/hostname", "config.dhcp.hostnameInvalid", "Expected one name label: letters, digits and inner hyphens.", nil)
		} else if name := strings.ToLower(l.Hostname); name != "" && names[name] {
			bad(lp+"/hostname", "config.dhcp6.hostnameTaken", "Another DHCPv6 static lease already has this name.", nil)
		} else {
			names[name] = true
		}
	}
}
