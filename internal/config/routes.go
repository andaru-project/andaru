package config

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of static routes.
const (
	objectCidrPrefix          msg.Key = "config.object.cidrPrefix"
	routesDestinationScope    msg.Key = "config.routes.destinationScope"
	routesDuplicate           msg.Key = "config.routes.duplicate"
	routesGatewayFamily       msg.Key = "config.routes.gatewayFamily"
	routesGatewayInvalid      msg.Key = "config.routes.gatewayInvalid"
	routesGatewayPointToPoint msg.Key = "config.routes.gatewayPointToPoint"
	routesGatewayUnicast      msg.Key = "config.routes.gatewayUnicast"
	routesTargetMissing       msg.Key = "config.routes.targetMissing"
)

// route is a static route to destination through a target interface, by way of gateway when one is named.
type route struct {
	identity
	Destination string      `json:"destination"`
	Target      routeTarget `json:"target"`
	Gateway     string      `json:"gateway,omitempty"`
	Metric      uint32      `json:"metric,omitempty"`
	Enabled     bool        `json:"enabled"`
}

// routeTarget is the interface a route leaves by: a segment's link, or a VPN interface.
type routeTarget struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// routeTargets says, by target kind, whether a declaration holds a target. A kind without an entry has no
// targets.
var routeTargets = map[string]func(d *declaration, id string) bool{
	"segment": func(d *declaration, id string) bool {
		return slices.ContainsFunc(d.Segments, func(s segment) bool { return s.ID == id })
	},
	"wireguard": func(d *declaration, id string) bool {
		return slices.ContainsFunc(d.VPN.WireGuard, func(w wireguardInterface) bool { return w.ID == id })
	},
	// A policy-based connection has no interface, so only its kernel policies decide what it carries.
	"ipsec": func(d *declaration, id string) bool {
		return slices.ContainsFunc(d.VPN.IPsec, func(c ipsecConnection) bool { return c.ID == id && c.xfrm() })
	},
	// A server needs an iroute to know which client a subnet is behind: its clients' remoteSubnets say that.
	"openvpn": func(d *declaration, id string) bool {
		return slices.ContainsFunc(d.VPN.OpenVPN, func(o openvpnInstance) bool { return o.ID == id && o.Role == "client" })
	},
}

// pointToPoint target kinds have no next hop on their link, so a route through one names no gateway.
func pointToPoint(kind string) bool {
	return kind == "wireguard" || kind == "ipsec" || kind == "openvpn"
}

// ipv6DefaultMetric is the Linux kernel's IP6_RT_PRIO_USER default substituted when an IPv6 route omits Metric=.
const ipv6DefaultMetric uint32 = 1024

// routeTupleKey identifies a route's kernel uniqueness tuple (masked destination, target, effective metric).
func routeTupleKey(r *route) string {
	dest, err := netip.ParsePrefix(r.Destination)
	if err != nil {
		return ""
	}
	metric := r.Metric
	if metric == 0 && dest.Addr().Is6() && !dest.Addr().Is4In6() {
		metric = ipv6DefaultMetric
	}
	return fmt.Sprintf("route:%s %s %s %d", dest.Masked(), r.Target.Kind, r.Target.ID, metric)
}

func validateRoutes(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldMessage(path, m))
		}
	}
	seen := map[string]bool{}
	for i := range d.Routes {
		r := &d.Routes[i]
		p := fmt.Sprintf("/routes/%d", i)
		if seen[r.ID] {
			bad(p+"/id", msg.New(objectDuplicateId, "Duplicate object identity."))
		}
		if invalidText(r.Name, true) {
			bad(p+"/name", msg.New(objectControlOrFormat, "Control or format characters are not allowed."))
		}
		if seen["name:"+r.Name] {
			bad(p+"/name", msg.New(objectNameExists, "Name already exists in this collection."))
		}
		seen[r.ID], seen["name:"+r.Name] = true, true
		if found, known := routeTargets[r.Target.Kind]; !known || !found(d, r.Target.ID) {
			bad(p+"/target/id", msg.New(routesTargetMissing, "Expected an existing target of this kind."))
		}
		dest, err := netip.ParsePrefix(r.Destination)
		if err != nil || dest.Addr().Is4In6() {
			bad(p+"/destination", msg.New(objectCidrPrefix, "Expected an IPv4 or IPv6 prefix in CIDR notation."))
			continue
		}
		dest = dest.Masked()
		if dest.Addr().IsLoopback() || dest.Addr().IsMulticast() {
			bad(p+"/destination", msg.New(routesDestinationScope, "Loopback and multicast destinations cannot be routed."))
		}
		if r.Gateway != "" {
			gw, err := netip.ParseAddr(r.Gateway)
			switch {
			case pointToPoint(r.Target.Kind):
				bad(p+"/gateway", msg.New(routesGatewayPointToPoint, "A route through a point-to-point interface names no gateway."))
			case err != nil || gw.Zone() != "" || gw.Is4In6():
				bad(p+"/gateway", msg.New(routesGatewayInvalid, "Expected an IPv4 or IPv6 address."))
			case gw.Is4() != dest.Addr().Is4():
				bad(p+"/gateway", msg.New(routesGatewayFamily, "Expected a gateway of the destination's address family."))
			case !validUnicast(gw):
				bad(p+"/gateway", msg.New(routesGatewayUnicast, "Expected a unicast gateway address."))
			}
		}
		// One route per destination, target and metric: the kernel would refuse the second.
		key := routeTupleKey(r)
		if seen[key] {
			bad(p+"/destination", msg.New(routesDuplicate, "Another route has this destination, target and metric."))
		}
		seen[key] = true
	}
	return out
}

// canonicalizeRoute stores one spelling of a validated route's prefix and gateway: the prefix masked.
func canonicalizeRoute(r *route) {
	if x, err := netip.ParsePrefix(r.Destination); err == nil {
		r.Destination = x.Masked().String()
	}
	if a, err := netip.ParseAddr(r.Gateway); err == nil {
		r.Gateway = a.String()
	}
}
