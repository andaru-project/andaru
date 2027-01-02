package engine

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of the apply gates.
const (
	applyBootUnitDisabled              msg.Key = "api.apply.bootUnitDisabled"
	applyDelegatedPrefixNeedsFilter    msg.Key = "api.apply.delegatedPrefixNeedsFilter"
	applyDnsVirtualAddressesNeedFilter msg.Key = "api.apply.dnsVirtualAddressesNeedFilter"
	applyNetdevChangeUnsupported       msg.Key = "api.apply.netdevChangeUnsupported"
	applyPrefixDelegationNeedsFilter   msg.Key = "api.apply.prefixDelegationNeedsFilter"
	applyProxyARPNeedsFilter           msg.Key = "api.apply.proxyARPNeedsFilter"
	applyProxyNDPNeedsFilter           msg.Key = "api.apply.proxyNDPNeedsFilter"
	applyRaNeedsDHCP6                  msg.Key = "api.apply.raNeedsDHCP6"
	applyRaNeedsFilter                 msg.Key = "api.apply.raNeedsFilter"
	applyWouldUnconfigure              msg.Key = "api.apply.wouldUnconfigure"
)

const networkDir = "/run/systemd/network/"

// factoryFile is the image's DHCP on every en* link before setup; a link it configures can carry the session too.
const factoryFile = generation.FactoryNetwork

// gateInput is everything that decides whether a rendered generation may go live.
type gateInput struct {
	Declaration json.RawMessage
	// Catalog has the manifests that the declaration's add-ons render with.
	Catalog *addon.Catalog
	Result  render.Result
	Links   []host.LinkStatus
	Managed []host.Managed
	// BootUnit reports andaru-network-boot.service enabled.
	BootUnit bool
	// LiveFiles is the content of the generation in /run now, by path; empty when none runs.
	LiveFiles map[string][]byte
	// Seed is the install seed's own apply, made by the engine at first boot: no operator session runs over a link
	// yet, and the seed replaces the factory network on every port it leaves out (#454).
	Seed bool
	// Standby is a standby configuration's apply, which leaves every port but the management segment's out on
	// purpose: the operator's session runs over that one.
	Standby bool
}

// applyFindings returns the findings that refuse this apply; none means it may proceed.
func applyFindings(in gateInput) []render.Finding {
	var out []render.Finding
	refuse := func(code, path string, m *msg.Error) {
		out = append(out, render.Finding{Severity: "error", Code: code, Path: path, Key: string(m.Key), Message: m.Error(), Params: m.Params})
	}
	if !in.BootUnit {
		// Without it a confirmed generation is not restored at boot.
		refuse("BOOT_UNIT_DISABLED", "andaru-network-boot.service", msg.New(applyBootUnitDisabled))
	}
	for _, f := range in.Result.Findings {
		if f.Severity == "error" {
			out = append(out, f)
		}
	}

	var declared struct {
		Segments []struct {
			ID         string `json:"id"`
			Addressing struct {
				IPv6 struct {
					Mode render.IPv6Mode `json:"mode"`
					RA   *struct {
						Mode                        render.RAMode `json:"mode"`
						Enabled, Managed, OtherInfo bool          // the form saved before modes
					} `json:"ra"`
				} `json:"ipv6"`
			} `json:"addressing"`
		} `json:"segments"`
		DNS        json.RawMessage `json:"dns"`
		DHCP6      []dhcp6Gate     `json:"dhcp6"`
		Management struct {
			Segment string `json:"segment"`
		} `json:"management"`
		VirtualAddresses []struct {
			Kind string `json:"kind"`
		} `json:"virtualAddresses"`
	}
	// The renderer decoded the same bytes already; an undecodable declaration never gets here.
	_ = json.Unmarshal(in.Declaration, &declared)
	for i, s := range declared.Segments {
		ra := s.Addressing.IPv6.RA
		advertised := ra != nil && ra.Mode != render.RADisabled && (ra.Mode != "" || ra.Enabled)
		served := slices.IndexFunc(declared.DHCP6, func(e dhcp6Gate) bool { return e.Segment == s.ID }) >= 0
		if ra != nil && !served && (slices.Contains([]render.RAMode{render.RAManaged, render.RAAssisted, render.RAStateless}, ra.Mode) || ra.Mode == "" && ra.Enabled && (ra.Managed || ra.OtherInfo)) {
			refuse("APPLY_UNSUPPORTED", fmt.Sprintf("/segments/%d/addressing/ipv6/ra/mode", i), msg.New(applyRaNeedsDHCP6))
		} else if declared.Management.Segment == "" && advertised {
			// IPv6 forwarding stays off without the filter: clients would send everything to a router that drops it.
			refuse("APPLY_UNSUPPORTED", fmt.Sprintf("/segments/%d/addressing/ipv6/ra/mode", i), msg.New(applyRaNeedsFilter))
		}
		if declared.Management.Segment == "" && s.Addressing.IPv6.Mode == render.IPv6Delegated && !advertised {
			refuse("APPLY_UNSUPPORTED", fmt.Sprintf("/segments/%d/addressing/ipv6/mode", i), msg.New(applyDelegatedPrefixNeedsFilter))
		}
	}

	var dns struct {
		VirtualAddresses []string `json:"virtualAddresses"`
		ResolverVIP      *struct {
			IPv4 any `json:"ipv4"`
			IPv6 any `json:"ipv6"`
		} `json:"resolverVip"`
	}
	_ = json.Unmarshal(declared.DNS, &dns)
	if declared.Management.Segment == "" && len(dns.VirtualAddresses) > 0 {
		// A virtual address is on no segment: only the filter decides who may ask the DNS service there.
		refuse("APPLY_UNSUPPORTED", "/dns/virtualAddresses", msg.New(applyDnsVirtualAddressesNeedFilter))
	}
	if declared.Management.Segment == "" && dns.ResolverVIP != nil && (dns.ResolverVIP.IPv4 != nil || dns.ResolverVIP.IPv6 != nil) {
		refuse("APPLY_UNSUPPORTED", "/dns/resolverVip", msg.New(applyDnsVirtualAddressesNeedFilter))
	}
	for i, v := range declared.VirtualAddresses {
		if declared.Management.Segment == "" && v.Kind == "proxyArp" {
			// The kernel proxies ARP only for routes it forwards to, and forwarding stays off without the filter.
			refuse("APPLY_UNSUPPORTED", fmt.Sprintf("/virtualAddresses/%d/kind", i), msg.New(applyProxyARPNeedsFilter))
		}
		if declared.Management.Segment == "" && v.Kind == "proxyNdp" {
			// The routes to the hosts' segments need forwarding, which stays off without the filter.
			refuse("APPLY_UNSUPPORTED", fmt.Sprintf("/virtualAddresses/%d/kind", i), msg.New(applyProxyNDPNeedsFilter))
		}
	}
	for i, e := range declared.DHCP6 {
		if declared.Management.Segment == "" && len(e.PrefixDelegation) > 0 && string(e.PrefixDelegation) != "null" {
			refuse("APPLY_UNSUPPORTED", fmt.Sprintf("/dhcp6/%d/prefixDelegation", i), msg.New(applyPrefixDelegationNeedsFilter))
		}
	}

	rendered := func(path string) (render.File, bool) {
		i := slices.IndexFunc(in.Result.Files, func(f render.File) bool { return f.Path == path })
		if i < 0 {
			return render.File{}, false
		}
		return in.Result.Files[i], true
	}
	out = append(out, savedFindings(in.Declaration, in.Catalog)...)
	for _, m := range in.Managed {
		if in.Standby || in.Seed && m.NetworkFile == factoryFile {
			continue
		}
		i := slices.IndexFunc(in.Links, func(l host.LinkStatus) bool { return l.Name == m.Name })
		// Virtual devices come and go with generations; only a physical interface can carry the operator's session away.
		if i < 0 || in.Links[i].Kind != "" || !strings.HasPrefix(m.NetworkFile, networkDir) && m.NetworkFile != factoryFile {
			continue
		}
		connected := slices.ContainsFunc(in.Links[i].Addresses, func(a host.AddressStatus) bool { return a.Scope == "global" })
		if _, ok := rendered(networkDir + "50-andaru-" + m.Name + ".network"); connected && !ok {
			refuse("WOULD_UNCONFIGURE", m.Name, msg.New(applyWouldUnconfigure))
		}
	}
	for _, path := range slices.Sorted(maps.Keys(in.LiveFiles)) {
		f, ok := rendered(path)
		if ok && strings.HasSuffix(path, ".netdev") && !generation.Recreated(path) && f.Real() != string(in.LiveFiles[path]) {
			refuse("NETDEV_CHANGE_UNSUPPORTED", path, msg.New(applyNetdevChangeUnsupported))
		}
	}
	return out
}

// savedFindings are what a save lets through and an apply does not: a certificate that the DNS service cannot serve,
// services on the port that Unbound has behind pfB-DNS, and the add-ons' endpoints on a port of the
// firewall's own services. The preview shows them too.
func savedFindings(declaration json.RawMessage, catalog *addon.Catalog) (out []render.Finding) {
	add := func(code string, taken []config.FieldError) {
		for _, e := range taken {
			out = append(out, render.Finding{Severity: "error", Code: code, Path: e.Path, Key: e.Key, Message: e.Message, Params: e.Params})
		}
	}
	add("DNS_PORT_TAKEN", config.UnboundPortTaken(declaration))
	add("DNS_CERTIFICATE_UNUSABLE", config.EncryptedDNSUnusable(declaration, time.Now()))
	add("ADDON_PORT_TAKEN", config.AddonEndpointPortsTaken(declaration, catalog))
	return out
}

// dhcp6Gate is what the gates read of a DHCPv6 entry.
type dhcp6Gate struct {
	Segment          string          `json:"segment"`
	PrefixDelegation json.RawMessage `json:"prefixDelegation"`
}
