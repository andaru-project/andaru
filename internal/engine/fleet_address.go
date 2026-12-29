// SPDX-License-Identifier: AGPL-3.0-or-later
package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
)

// Why the fleet does not connect to an address.
const (
	fleetAddressDefaultRoute msg.Key = "api.fleet.addressDefaultRoute"
	fleetAddressLoopback     msg.Key = "api.fleet.addressLoopback"
	fleetAddressUnchecked    msg.Key = "api.fleet.addressUnchecked"
	fleetAddressUplink       msg.Key = "api.fleet.addressUplink"
)

// ipsecRouteTable is where strongSwan puts the routes of policy-based connections, and only while their policies
// stand. They name the uplink the encrypted packets leave by, but what takes them goes through the tunnel.
const ipsecRouteTable = "220"

// deviceLookupWait bounds how long a save waits for a device's name to resolve.
const deviceLookupWait = 3 * time.Second

// deviceAddresses keeps the fleet, and the credentials it sends, on the operator's own networks (#743). dialControl is
// what holds: it judges the address each connection goes to, never a name.
type deviceAddresses struct {
	local  localHostSource
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// widestDefault is the longest prefix that still stands for "everything": VPN clients (OpenVPN's redirect-gateway
// def1) write IPv4's default route as two halves, 0.0.0.0/1 and 128.0.0.0/1, and IPv6's in prefixes of up to 4 bits.
const widestDefault = 4

// routeRefused is the rule: why a device reached by route is refused, nil when it is not. It must not be on the
// internet, so neither beyond an uplink nor only on a default route, whatever carries that: a full-tunnel VPN has one
// too. A gateway on an inner network, and a VPN with a route of its own to the device, are fine.
func routeRefused(address string, route host.Route, uplinks []string) *msg.Error {
	leavesByUplink := slices.ContainsFunc(route.Interfaces, func(name string) bool { return slices.Contains(uplinks, name) })
	switch {
	case leavesByUplink && route.Table != ipsecRouteTable:
		return msg.New(fleetAddressUplink).With(map[string]any{"address": address, "interface": strings.Join(route.Interfaces, ", ")})
	case route.PrefixLength <= widestDefault:
		return msg.New(fleetAddressDefaultRoute).With(map[string]any{"address": address})
	}
	return nil
}

// refuse says why the fleet does not connect to addr, nil when it does. certain is false when Andaru could not find
// out where addr leads.
func (d deviceAddresses) refuse(ctx context.Context, addr netip.Addr) (why *msg.Error, certain bool) {
	addr = addr.Unmap()
	name := addr.String()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return msg.New(fleetAddressLoopback).With(map[string]any{"address": name}), true
	}
	unchecked := func(err error) (*msg.Error, bool) {
		return msg.New(fleetAddressUnchecked).With(map[string]any{"address": name, "detail": strings.TrimSpace(err.Error())}), false
	}
	if d.local.ReadRoute == nil || d.local.ReadUplinks == nil {
		return unchecked(errors.New("no routing table"))
	}
	route, err := d.local.ReadRoute(ctx, addr)
	if err != nil {
		return unchecked(err)
	}
	uplinks, err := d.local.ReadUplinks(ctx)
	if err != nil {
		return unchecked(err)
	}
	return routeRefused(name, route, uplinks), true
}

// dialControl is the net.Dialer.Control of every connection to a device: the socket exists, and nothing was sent yet.
func (d deviceAddresses) dialControl(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil { // a Unix socket's path
		return msg.New(fleetUnixSocketForbidden)
	}
	if why, _ := d.refuse(context.Background(), to.Addr()); why != nil {
		return why
	}
	return nil
}

// refuseEndpoint tells an operator who saves endpoint that no connection to it would be made, nil when one may be: a
// name that does not resolve yet, or an address without a route while a link is down, is for dialControl to judge.
func (d deviceAddresses) refuseEndpoint(ctx context.Context, endpoint string) *msg.Error {
	name := endpointHost(endpoint)
	addrs := []netip.Addr{}
	if addr, err := netip.ParseAddr(name); err == nil {
		addrs = append(addrs, addr)
	} else {
		ctx, cancel := context.WithTimeout(ctx, deviceLookupWait)
		defer cancel()
		addrs, _ = d.lookup(ctx, "ip", name)
	}
	var first *msg.Error
	for _, addr := range addrs {
		why, certain := d.refuse(ctx, addr)
		if why == nil || !certain {
			return nil
		}
		if first == nil {
			first = why
		}
	}
	return first
}

// endpointHost is the host of a target's endpoint: a URL's, or SNMP's host[:port].
func endpointHost(endpoint string) string {
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		return h
	}
	return strings.Trim(endpoint, "[]")
}
