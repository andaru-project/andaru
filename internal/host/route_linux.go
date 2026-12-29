package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
)

// Route is the routing table entry the kernel matches for a destination.
type Route struct {
	// PrefixLength is that of the destinations the entry is for: 0 for a default route.
	PrefixLength int
	// Interfaces are those it leaves by: more than one for a multipath route.
	Interfaces []string
	// Table is the number of the routing table that holds it.
	Table string
}

// ReadRoute asks the kernel which route a new connection to addr takes, policy rules and every routing table included.
// It is an error when there is none.
func ReadRoute(ctx context.Context, addr netip.Addr) (Route, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	data, err := readCommand(ctx, "/usr/bin/ip", routeArgs(addr)...)
	if err != nil {
		return Route{}, fmt.Errorf("look up the route: %w", err)
	}
	return ParseRoute(data)
}

// routeArgs asks for the entry itself (fibmatch), not for the /32 the kernel makes of it for one destination, and for
// the table by number, as a name can be given to any.
func routeArgs(addr netip.Addr) []string {
	args := []string{"-N", "-j", "route", "get", "fibmatch", addr.WithZone("").String()}
	if zone := addr.Zone(); zone != "" {
		args = append(args, "oif", zone)
	}
	return args
}

// ParseRoute decodes `ip -N -j route get fibmatch`.
func ParseRoute(data []byte) (Route, error) {
	type hop struct {
		Interface string `json:"dev"`
	}
	var raw []struct {
		hop
		Destination string `json:"dst"`
		Table       string `json:"table"`
		NextHops    []hop  `json:"nexthops"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Route{}, fmt.Errorf("decode the route: %w", err)
	}
	if len(raw) != 1 {
		return Route{}, fmt.Errorf("the route lookup gave %d routes", len(raw))
	}
	r := Route{Table: raw[0].Table}
	if dst := raw[0].Destination; dst != "default" {
		if addr, err := netip.ParseAddr(dst); err == nil {
			r.PrefixLength = addr.BitLen() // a single address is written without its length
		} else if prefix, err := netip.ParsePrefix(dst); err == nil {
			r.PrefixLength = prefix.Bits()
		} else {
			return Route{}, fmt.Errorf("decode the route's destination: %w", err)
		}
	}
	for _, h := range append(raw[0].NextHops, raw[0].hop) {
		if h.Interface != "" {
			r.Interfaces = append(r.Interfaces, h.Interface)
		}
	}
	if len(r.Interfaces) == 0 {
		return Route{}, errors.New("the route names no interface")
	}
	return r, nil
}
