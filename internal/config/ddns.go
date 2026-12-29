package config

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of dynamic DNS entries.
const (
	ddnsCheckServiceExpected   msg.Key = "config.ddns.checkServiceExpected"
	ddnsDNSNameExpected        msg.Key = "config.ddns.dnsNameExpected"
	ddnsDuckDnsNameExpected    msg.Key = "config.ddns.duckDnsNameExpected"
	ddnsFamilyRequired         msg.Key = "config.ddns.familyRequired"
	ddnsFamilyUnsupported      msg.Key = "config.ddns.familyUnsupported"
	ddnsFqdnExpected           msg.Key = "config.ddns.fqdnExpected"
	ddnsInterfaceIdExpected    msg.Key = "config.ddns.interfaceIdExpected"
	ddnsInterfaceIdOnlyForHost msg.Key = "config.ddns.interfaceIdOnlyForHost"
	ddnsLanSegmentExpected     msg.Key = "config.ddns.lanSegmentExpected"
	ddnsNameOutsideZone        msg.Key = "config.ddns.nameOutsideZone"
	ddnsSecretNotStored        msg.Key = "config.ddns.secretNotStored"
	ddnsSecretRequired         msg.Key = "config.ddns.secretRequired"
	ddnsSecretUnknown          msg.Key = "config.ddns.secretUnknown"
	ddnsSegment64Expected      msg.Key = "config.ddns.segment64Expected"
	ddnsSegmentUlaExpected     msg.Key = "config.ddns.segmentUlaExpected"
	ddnsServerExpected         msg.Key = "config.ddns.serverExpected"
	ddnsServiceOnlyForCheck    msg.Key = "config.ddns.serviceOnlyForCheck"
	ddnsTsigKeyInvalid         msg.Key = "config.ddns.tsigKeyInvalid"
	ddnsTsigNameExpected       msg.Key = "config.ddns.tsigNameExpected"
	ddnsUlaOnlyForHost         msg.Key = "config.ddns.ulaOnlyForHost"
	ddnsUplink4Expected        msg.Key = "config.ddns.uplink4Expected"
	ddnsUplink6Expected        msg.Key = "config.ddns.uplink6Expected"
	fieldNameTaken             msg.Key = "config.field.nameTaken"
	fieldSecretEmpty           msg.Key = "config.field.secretEmpty"
	fieldSegmentUnknown        msg.Key = "config.field.segmentUnknown"
)

// ddnsEntry keeps one host name's A and AAAA records at a provider pointing at the box's addresses, or at a LAN
// host's. It takes effect when saved: what changes as it runs (the addresses published, the last answer) is kept by
// the engine beside the store.
type ddnsEntry struct {
	identity
	Enabled  bool       `json:"enabled"`
	Provider string     `json:"provider"`
	Hostname string     `json:"hostname"`
	IPv4     ddnsFamily `json:"ipv4"`
	IPv6     ddnsFamily `json:"ipv6"`
	// Settings are the provider's own, in the form its ddns settings type reads.
	Settings json.RawMessage `json:"settings,omitempty"`
	// Secrets are the provider's credentials, by the name the provider (or a Custom template) knows them by.
	Secrets    map[string]*secretReference `json:"secrets,omitempty"`
	ForceAfter int                         `json:"forceAfter,omitempty"`
}

// ddnsFamily says whether a family is published and where its address comes from: an uplink's own address
// (interface), the address a check service sees over it (check), or a LAN segment's prefix and InterfaceID (host).
type ddnsFamily struct {
	Publish     bool   `json:"publish"`
	Source      string `json:"source,omitempty"`
	Segment     string `json:"segment,omitempty"`
	Service     string `json:"service,omitempty"`
	InterfaceID string `json:"interfaceId,omitempty"`
	// ULA asks a host source for the segment's unique local /64 instead of a global one, for a split-horizon zone.
	ULA bool `json:"ula,omitempty"`
}

// ddnsSecretsOf are each provider's required secrets; Custom's depend on its authentication.
var ddnsSecretsOf = map[string][]string{
	"cloudflare": {"apiToken"}, "hetzner": {"apiToken"}, "digitalocean": {"apiToken"},
	"porkbun": {"apiKey", "secretKey"}, "duckdns": {"token"}, "rfc2136": {"tsigKey"},
}

func (e *ddnsEntry) secrets() []channelSecret { return namedSecrets(e.Secrets) }

// namedSecrets are the references of an object's secrets, which it holds by name.
func namedSecrets(secrets map[string]*secretReference) []channelSecret {
	var out []channelSecret
	for _, name := range slices.Sorted(maps.Keys(secrets)) {
		out = append(out, channelSecret{"/secrets/" + name, secrets[name]})
	}
	return out
}

func ddnsSecretFields(value map[string]any) []secretField {
	secrets, _ := value["secrets"].(map[string]any)
	var out []secretField
	for _, name := range slices.Sorted(maps.Keys(secrets)) {
		out = append(out, secretField{"/secrets/" + name, secrets, name})
	}
	return out
}

// prepareDDNS keeps a stored secret a client writes as {}.
func prepareDDNS(value map[string]any, old any) (string, error) {
	if e, ok := old.(*ddnsEntry); ok {
		return keepSecrets(value, e.Secrets)
	}
	return keepSecrets(value, nil)
}

// keepSecrets keeps the secret of before, an object's stored secrets by name, for each that value writes as {}.
func keepSecrets(value map[string]any, before map[string]*secretReference) (string, error) {
	secrets, _ := value["secrets"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(secrets)) {
		if m, ok := secrets[name].(map[string]any); !ok || len(m) > 0 {
			continue
		}
		if before[name] == nil {
			return "/secrets/" + name, msg.New(ddnsSecretNotStored)
		}
		secrets[name] = secretRefMap(before[name])
	}
	return "", nil
}

var ddnsHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ipv6Uplink says whether a segment reaches out over IPv6: a static gateway, DHCPv6 or SLAAC.
func ipv6Uplink(s segment) bool {
	v6 := s.Addressing.IPv6
	return v6.Gateway != "" || v6.Mode == render.IPv6DHCP6 || v6.Mode == render.IPv6SLAAC
}

// ddnsStatic64 are a segment's static IPv6 /64 networks, of static addressing or beside a delegated prefix.
func ddnsStatic64(s segment) []netip.Prefix {
	var out []netip.Prefix
	if m := s.Addressing.IPv6.Mode; m != render.IPv6Static && m != render.IPv6Delegated {
		return nil
	}
	for _, a := range s.Addressing.IPv6.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Bits() == 64 {
			out = append(out, p.Masked())
		}
	}
	return out
}

// ddnsInterfaceID reads a host source's interface ID: an IPv6 address whose upper 64 bits are zero, not zero itself.
func ddnsInterfaceID(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() {
		return netip.Addr{}, false
	}
	b := a.As16()
	return a, !slices.ContainsFunc(b[:8], func(x byte) bool { return x != 0 })
}

// validateDDNS checks each entry and what it names: its segments, which must suit its sources, its provider's
// families and secrets, and its provider's settings.
func validateDDNS(d *declaration) []FieldError {
	var out []FieldError
	keep := func(fe FieldError) {
		if len(out) < 100 {
			out = append(out, fe)
		}
	}
	bad := func(path string, m *msg.Error) {
		keep(fieldError(path, m))
	}
	segments := map[string]segment{}
	for _, s := range d.Segments {
		segments[s.ID] = s
	}
	seen := map[string]bool{}
	for i := range d.DDNS {
		e := &d.DDNS[i]
		p := fmt.Sprintf("/ddns/%d", i)
		if seen[e.ID] {
			bad(p+"/id", msg.New(fieldIDDuplicate))
		}
		if invalidText(e.Name, true) {
			bad(p+"/name", msg.New(fieldControlCharacters))
		}
		if seen["name:"+e.Name] {
			bad(p+"/name", msg.New(fieldNameTaken))
		}
		seen[e.ID], seen["name:"+e.Name] = true, true
		if len(e.Hostname) > 253 || !ddnsHostname.MatchString(e.Hostname) {
			bad(p+"/hostname", msg.New(ddnsFqdnExpected))
		} else if sub, ok := strings.CutSuffix(e.Hostname, ddns.DuckDNSDomain); e.Provider == "duckdns" && (!ok || strings.Contains(sub, ".")) {
			bad(p+"/hostname", msg.New(ddnsDuckDnsNameExpected))
		}
		v4, v6 := ddns.Families(e.Provider)
		if !e.IPv4.Publish && !e.IPv6.Publish {
			bad(p+"/ipv4/publish", msg.New(ddnsFamilyRequired))
		}
		for _, f := range []struct {
			name      string
			family    ddnsFamily
			supported bool
		}{{"ipv4", e.IPv4, v4}, {"ipv6", e.IPv6, v6}} {
			fp := p + "/" + f.name
			if f.family.Segment != "" {
				if _, ok := segments[f.family.Segment]; !ok {
					bad(fp+"/segment", msg.New(fieldSegmentUnknown))
					continue
				}
			}
			if !f.family.Publish {
				continue
			}
			s := segments[f.family.Segment]
			// An unbound segment has no addresses on this node to publish, nor any to check.
			unboundSegment := f.family.Segment != "" && s.Link == ""
			switch {
			case !f.supported:
				bad(fp+"/publish", msg.New(ddnsFamilyUnsupported))
			case f.family.Source == "check" && f.family.Service != "" && ddns.CheckPresets[f.family.Service] == nil && !httpsURL(f.family.Service):
				bad(fp+"/service", msg.New(ddnsCheckServiceExpected))
			case f.family.Source != "check" && f.family.Service != "":
				bad(fp+"/service", msg.New(ddnsServiceOnlyForCheck))
			case f.family.Source != "host" && f.family.InterfaceID != "":
				bad(fp+"/interfaceId", msg.New(ddnsInterfaceIdOnlyForHost))
			case f.family.Source != "host" && f.family.ULA:
				bad(fp+"/ula", msg.New(ddnsUlaOnlyForHost))
			case f.family.Source == "host":
				if _, ok := ddnsInterfaceID(f.family.InterfaceID); !ok {
					bad(fp+"/interfaceId", msg.New(ddnsInterfaceIdExpected))
				}
				switch {
				case unboundSegment:
				case anyUplink(d, s):
					bad(fp+"/segment", msg.New(ddnsLanSegmentExpected))
				case s.Addressing.IPv6.Mode != render.IPv6Delegated && len(ddnsStatic64(s)) == 0:
					bad(fp+"/segment", msg.New(ddnsSegment64Expected))
				case f.family.ULA && !slices.ContainsFunc(ddnsStatic64(s), func(p netip.Prefix) bool { return ddns.ULA.Contains(p.Addr()) }):
					bad(fp+"/ula", msg.New(ddnsSegmentUlaExpected))
				}
			case unboundSegment:
			case f.name == "ipv4" && !ipv4Uplink(d, s):
				bad(fp+"/segment", msg.New(ddnsUplink4Expected))
			case f.name == "ipv6" && !ipv6Uplink(s):
				bad(fp+"/segment", msg.New(ddnsUplink6Expected))
			}
		}
		names := slices.Collect(maps.Keys(e.Secrets))
		required := ddnsSecretsOf[e.Provider]
		if e.Provider == "custom" {
			var s ddns.CustomSettings
			_ = json.Unmarshal(e.Settings, &s) // the schema checked the settings' fields and types
			problems := ddns.CheckCustom(s, e.IPv4.Publish, e.IPv6.Publish, names)
			for _, k := range slices.Sorted(maps.Keys(problems)) {
				keep(fieldError(p+"/settings"+k, problems[k]))
			}
		} else {
			for _, name := range required {
				if e.Secrets[name] == nil {
					bad(p+"/secrets/"+name, msg.New(ddnsSecretRequired))
				}
			}
			for _, name := range slices.Sorted(slices.Values(names)) {
				if !slices.Contains(required, name) {
					bad(p+"/secrets/"+name, msg.New(ddnsSecretUnknown))
				}
			}
		}
		if e.Provider == "rfc2136" {
			var s ddns.RFC2136Settings
			_ = json.Unmarshal(e.Settings, &s) // the schema checked the settings' fields and types
			if _, err := netip.ParseAddr(s.Server); err != nil && !searchDomain.MatchString(s.Server) {
				bad(p+"/settings/server", msg.New(ddnsServerExpected))
			}
			zone := strings.TrimSuffix(s.Zone, ".")
			if !searchDomain.MatchString(zone) {
				bad(p+"/settings/zone", msg.New(ddnsDNSNameExpected))
			} else if e.Hostname != zone && !strings.HasSuffix(e.Hostname, "."+zone) {
				bad(p+"/hostname", msg.New(ddnsNameOutsideZone).With(map[string]any{"zone": zone}))
			}
			if !searchDomain.MatchString(strings.TrimSuffix(strings.ToLower(s.KeyName), ".")) {
				bad(p+"/settings/keyName", msg.New(ddnsTsigNameExpected))
			}
		}
	}
	return out
}

// checkDDNSSecrets refuses an empty secret on an entry written in this batch (every entry when written is nil, as
// during a restore), and an RFC 2136 TSIG key that is not base64.
func checkDDNSSecrets(d *declaration, secrets secretDocument, written map[objectKey][]byte, changed map[string]bool) []FieldError {
	var out []FieldError
	for i := range d.DDNS {
		e := &d.DDNS[i]
		if written != nil {
			_, ok := written[objectKey{CollectionDDNS, e.ID}]
			// An entry left alone is checked too when another object changed one of its secrets.
			if !ok && !slices.ContainsFunc(e.secrets(), func(s channelSecret) bool { return s.ref != nil && changed["core\x00"+s.ref.Secret] }) {
				continue
			}
		}
		for _, s := range e.secrets() {
			if s.ref.Unresolved {
				continue
			}
			v, path := secrets.Scopes["core"][s.ref.Secret].Value, fmt.Sprintf("/ddns/%d%s", i, s.path)
			if v == "" {
				out = append(out, fieldError(path, msg.New(fieldSecretEmpty)))
			} else if _, err := base64.StdEncoding.DecodeString(v); e.Provider == "rfc2136" && s.path == "/secrets/tsigKey" && err != nil {
				out = append(out, fieldError(path, msg.New(ddnsTsigKeyInvalid)))
			}
		}
	}
	return out
}

// DDNSEntry is one saved entry, for the engine's updates. It names its secrets, never their values: andaru-outbound
// reads the values from OutboundSecrets when it sends.
type DDNSEntry struct {
	ID, Name, Provider, Hostname string
	Enabled                      bool
	IPv4, IPv6                   DDNSFamily
	Settings                     json.RawMessage
	// Secrets names the secret of each credential, by the name the provider (or a Custom template) knows it by.
	Secrets        map[string]string
	ForceAfterDays int
	// Hash changes whenever the entry or a secret's value does.
	Hash string
	// Unresolved are the paths of secrets a restore left unresolved.
	Unresolved []string
}

// DDNSFamily is a family's source, with the segment's link (a virtual one by the kernel name the renderer gives it)
// and, for a host source, the segment's addressing.
type DDNSFamily struct {
	Publish                      bool
	Source, Service, InterfaceID string
	ULA                          bool
	Segment                      string
	LinkName, PermanentMAC       string
	LinkKind                     render.LinkKind
	Delegated                    bool
	Static64                     []netip.Prefix
}

// DDNS returns the saved head's dynamic DNS entries, their segments as the head holds them. A family's link is named as
// the saved version live (the applied one) names it when live binds the same segment to the same link: a VLAN tag or
// parent saved but not applied is not the device the box runs. A segment live binds elsewhere or not at all, no live
// version, or one that does not read, is named as the head names it; a read that fails is logged, not returned.
func (s *Store) DDNS(ctx context.Context, live Version) (result []DDNSEntry, err error) {
	var running map[string]ddnsBound
	if live != "" {
		if e := s.read(ctx, live, nil, func(state savedState, _ VersionInfo) error {
			running = ddnsBindings(&state.Config)
			return nil
		}); e != nil {
			slog.Warn("dynamic DNS names links as saved: the live version does not read", "component", "ddns", "version", live, "error", e)
		}
	}
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		result = ddnsEntriesOf(&state, running)
		return nil
	})
	return
}

// ddnsLink is a link's identity on the box: the kernel name the renderer gives it, its kind and its permanent MAC.
type ddnsLink struct {
	name, mac string
	kind      render.LinkKind
}

func ddnsLinks(d *declaration) map[string]ddnsLink {
	var named []render.NamedLink
	for _, l := range d.Links {
		named = append(named, render.NamedLink{ID: l.ID, Kind: l.Kind, PermanentMAC: l.PermanentMAC, Parent: l.Parent, VLANID: l.VLANID})
	}
	names := render.KernelNames(named)
	out := map[string]ddnsLink{}
	for _, l := range d.Links {
		out[l.ID] = ddnsLink{name: names[l.ID], kind: l.Kind, mac: l.PermanentMAC}
	}
	return out
}

// ddnsBound is the link a segment is bound to, by ID, and that link's identity.
type ddnsBound struct {
	link string
	ddnsLink
}

// ddnsBindings are d's segments, by ID, with the links they are bound to.
func ddnsBindings(d *declaration) map[string]ddnsBound {
	links := ddnsLinks(d)
	out := map[string]ddnsBound{}
	for _, s := range d.Segments {
		if l, ok := links[s.Link]; ok {
			out[s.ID] = ddnsBound{s.Link, l}
		}
	}
	return out
}

// ddnsEntriesOf are state's entries; a segment running binds to the same link is named as running names that link.
func ddnsEntriesOf(state *savedState, running map[string]ddnsBound) []DDNSEntry {
	d := &state.Config
	core := state.Secrets.Scopes["core"]
	segments := map[string]segment{}
	for _, s := range d.Segments {
		segments[s.ID] = s
	}
	links := ddnsLinks(d)
	family := func(f ddnsFamily) DDNSFamily {
		out := DDNSFamily{Publish: f.Publish, Source: f.Source, Service: f.Service, InterfaceID: f.InterfaceID, ULA: f.ULA, Segment: f.Segment}
		if s, ok := segments[f.Segment]; ok {
			l := links[s.Link]
			if r, ok := running[s.ID]; ok && r.link == s.Link {
				l = r.ddnsLink
			}
			out.LinkName, out.LinkKind, out.PermanentMAC = l.name, l.kind, l.mac
			out.Delegated, out.Static64 = s.Addressing.IPv6.Mode == render.IPv6Delegated, ddnsStatic64(s)
		}
		return out
	}
	var out []DDNSEntry
	for i := range d.DDNS {
		e := &d.DDNS[i]
		r := DDNSEntry{ID: e.ID, Name: e.Name, Provider: e.Provider, Hostname: e.Hostname, Enabled: e.Enabled,
			IPv4: family(e.IPv4), IPv6: family(e.IPv6), Settings: e.Settings, Secrets: map[string]string{}, ForceAfterDays: e.ForceAfter}
		h := sha256.New()
		raw, _ := json.Marshal(e)
		h.Write(raw)
		for _, s := range e.secrets() {
			if s.ref.Unresolved {
				r.Unresolved = append(r.Unresolved, "/ddns/"+e.ID+s.path)
				continue
			}
			r.Secrets[strings.TrimPrefix(s.path, "/secrets/")] = s.ref.Secret
			fmt.Fprintf(h, "\x00%s\x00%s", s.ref.Secret, core[s.ref.Secret].Version) // the version, never the value, names a change
		}
		r.Hash = hex.EncodeToString(h.Sum(nil)[:8])
		out = append(out, r)
	}
	return out
}
