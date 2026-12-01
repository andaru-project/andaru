package config

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/ddns"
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

func (e *ddnsEntry) secrets() []channelSecret {
	var out []channelSecret
	for _, name := range slices.Sorted(maps.Keys(e.Secrets)) {
		out = append(out, channelSecret{"/secrets/" + name, e.Secrets[name]})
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
	secrets, _ := value["secrets"].(map[string]any)
	before, _ := old.(*ddnsEntry)
	for _, name := range slices.Sorted(maps.Keys(secrets)) {
		if m, ok := secrets[name].(map[string]any); !ok || len(m) > 0 {
			continue
		}
		if before == nil || before.Secrets[name] == nil {
			return "/secrets/" + name, errors.New("No secret is stored to keep; set one.")
		}
		secrets[name] = secretRefMap(before.Secrets[name])
	}
	return "", nil
}

var ddnsHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ipv6Uplink says whether a segment reaches out over IPv6: a static gateway, DHCPv6 or SLAAC.
func ipv6Uplink(s segment) bool {
	v6 := s.Addressing.IPv6
	return v6.Gateway != "" || v6.Mode == "dhcp6" || v6.Mode == "slaac"
}

// ddnsStatic64 are a segment's static IPv6 /64 networks, of static addressing or beside a delegated prefix.
func ddnsStatic64(s segment) []netip.Prefix {
	var out []netip.Prefix
	if m := s.Addressing.IPv6.Mode; m != "static" && m != "delegated" {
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
	bad := func(path, key, msg string, params map[string]any) {
		keep(FieldError{Path: path, Message: msg, Key: key, Params: params})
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
			bad(p+"/id", "config.field.idDuplicate", "Duplicate object identity.", nil)
		}
		if invalidText(e.Name, true) {
			bad(p+"/name", "config.field.controlCharacters", "Control or format characters are not allowed.", nil)
		}
		if seen["name:"+e.Name] {
			bad(p+"/name", "config.field.nameTaken", "Name already exists in this collection.", nil)
		}
		seen[e.ID], seen["name:"+e.Name] = true, true
		if len(e.Hostname) > 253 || !ddnsHostname.MatchString(e.Hostname) {
			bad(p+"/hostname", "config.ddns.fqdnExpected", "Expected a lowercase fully qualified DNS name.", nil)
		} else if sub, ok := strings.CutSuffix(e.Hostname, ddns.DuckDNSDomain); e.Provider == "duckdns" && (!ok || strings.Contains(sub, ".")) {
			bad(p+"/hostname", "config.ddns.duckDnsNameExpected", "Expected a DuckDNS name, such as home.duckdns.org.", nil)
		}
		v4, v6 := ddns.Families(e.Provider)
		if !e.IPv4.Publish && !e.IPv6.Publish {
			bad(p+"/ipv4/publish", "config.ddns.familyRequired", "Publish IPv4, IPv6 or both.", nil)
		}
		for _, f := range []struct {
			name      string
			family    ddnsFamily
			supported bool
		}{{"ipv4", e.IPv4, v4}, {"ipv6", e.IPv6, v6}} {
			fp := p + "/" + f.name
			if f.family.Segment != "" {
				if _, ok := segments[f.family.Segment]; !ok {
					bad(fp+"/segment", "config.field.segmentUnknown", "Expected a segment of this configuration.", nil)
					continue
				}
			}
			if !f.family.Publish {
				continue
			}
			s := segments[f.family.Segment]
			switch {
			case !f.supported:
				bad(fp+"/publish", "config.ddns.familyUnsupported", "This provider cannot update this family's records.", nil)
			case f.family.Source == "check" && f.family.Service != "" && ddns.CheckPresets[f.family.Service] == nil && !httpsURL(f.family.Service):
				bad(fp+"/service", "config.ddns.checkServiceExpected", "Expected ipify, icanhazip, dyndns, noip, or an https URL with a host.", nil)
			case f.family.Source != "check" && f.family.Service != "":
				bad(fp+"/service", "config.ddns.serviceOnlyForCheck", "Only a check source asks a service.", nil)
			case f.family.Source != "host" && f.family.InterfaceID != "":
				bad(fp+"/interfaceId", "config.ddns.interfaceIdOnlyForHost", "Only a host source has an interface ID.", nil)
			case f.family.Source != "host" && f.family.ULA:
				bad(fp+"/ula", "config.ddns.ulaOnlyForHost", "Only a host source publishes a segment's unique local /64.", nil)
			case f.family.Source == "host":
				if _, ok := ddnsInterfaceID(f.family.InterfaceID); !ok {
					bad(fp+"/interfaceId", "config.ddns.interfaceIdExpected", "Expected a 64-bit interface ID, such as ::10.", nil)
				}
				if anyUplink(d, s) {
					bad(fp+"/segment", "config.ddns.lanSegmentExpected", "Expected a LAN segment: a host source names a host behind the box.", nil)
				} else if s.Addressing.IPv6.Mode != "delegated" && len(ddnsStatic64(s)) == 0 {
					bad(fp+"/segment", "config.ddns.segment64Expected", "Expected a segment with a /64: a delegated prefix, or a static IPv6 /64.", nil)
				} else if f.family.ULA && !slices.ContainsFunc(ddnsStatic64(s), func(p netip.Prefix) bool { return ddns.ULA.Contains(p.Addr()) }) {
					bad(fp+"/ula", "config.ddns.segmentUlaExpected", "Expected a segment with a static unique local /64, in fd00::/8.", nil)
				}
			case f.name == "ipv4" && !ipv4Uplink(d, s):
				bad(fp+"/segment", "config.ddns.uplink4Expected", "Expected an IPv4 uplink: a segment with an IPv4 gateway, DHCPv4 or a PPPoE link.", nil)
			case f.name == "ipv6" && !ipv6Uplink(s):
				bad(fp+"/segment", "config.ddns.uplink6Expected", "Expected an IPv6 uplink: a segment with an IPv6 gateway, DHCPv6 or SLAAC.", nil)
			}
		}
		names := slices.Collect(maps.Keys(e.Secrets))
		required := ddnsSecretsOf[e.Provider]
		if e.Provider == "custom" {
			var s ddns.CustomSettings
			_ = json.Unmarshal(e.Settings, &s) // the schema checked the settings' fields and types
			problems := ddns.CheckCustom(s, e.IPv4.Publish, e.IPv6.Publish, names)
			for _, k := range slices.Sorted(maps.Keys(problems)) {
				keep(FieldError{Path: p + "/settings" + k, Message: problems[k].Log, Key: string(problems[k].Key), Params: problems[k].Params})
			}
		} else {
			for _, name := range required {
				if e.Secrets[name] == nil {
					bad(p+"/secrets/"+name, "config.ddns.secretRequired", "This secret is required.", nil)
				}
			}
			for _, name := range slices.Sorted(slices.Values(names)) {
				if !slices.Contains(required, name) {
					bad(p+"/secrets/"+name, "config.ddns.secretUnknown", "This provider takes no secret of this name.", nil)
				}
			}
		}
		if e.Provider == "rfc2136" {
			var s ddns.RFC2136Settings
			_ = json.Unmarshal(e.Settings, &s) // the schema checked the settings' fields and types
			if _, err := netip.ParseAddr(s.Server); err != nil && !searchDomain.MatchString(s.Server) {
				bad(p+"/settings/server", "config.ddns.serverExpected", "Expected an address or a host name.", nil)
			}
			zone := strings.TrimSuffix(s.Zone, ".")
			if !searchDomain.MatchString(zone) {
				bad(p+"/settings/zone", "config.ddns.dnsNameExpected", "Expected a lowercase DNS name.", nil)
			} else if e.Hostname != zone && !strings.HasSuffix(e.Hostname, "."+zone) {
				bad(p+"/hostname", "config.ddns.nameOutsideZone", "Expected a name in the zone "+zone+".", map[string]any{"zone": zone})
			}
			if !searchDomain.MatchString(strings.TrimSuffix(strings.ToLower(s.KeyName), ".")) {
				bad(p+"/settings/keyName", "config.ddns.tsigNameExpected", "Expected the TSIG key's name.", nil)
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
			_, ok := written[objectKey{"ddns", e.ID}]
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
				out = append(out, FieldError{Path: path, Message: "Expected a non-empty secret.", Key: "config.field.secretEmpty"})
			} else if _, err := base64.StdEncoding.DecodeString(v); e.Provider == "rfc2136" && s.path == "/secrets/tsigKey" && err != nil {
				out = append(out, FieldError{Path: path, Message: "Expected the TSIG key in base64, as tsig-keygen prints it.", Key: "config.ddns.tsigKeyInvalid"})
			}
		}
	}
	return out
}

// DDNSEntry is one saved entry, its credentials resolved, for the engine's updates. Its secrets must never be logged
// or sent anywhere but andaru-outbound.
type DDNSEntry struct {
	ID, Name, Provider, Hostname string
	Enabled                      bool
	IPv4, IPv6                   DDNSFamily
	Settings                     json.RawMessage
	Secrets                      map[string]string
	ForceAfterDays               int
	// Hash changes whenever the entry or a secret's value does.
	Hash string
	// Unresolved are the paths of secrets a restore left unresolved.
	Unresolved []string
}

// DDNSFamily is a family's source, with the segment's link and, for a host source, the segment's addressing.
type DDNSFamily struct {
	Publish                        bool
	Source, Service, InterfaceID   string
	ULA                            bool
	Segment                        string
	LinkID, LinkKind, PermanentMAC string
	Delegated                      bool
	Static64                       []netip.Prefix
}

// DDNS returns the saved head's dynamic DNS entries.
func (s *Store) DDNS(ctx context.Context) (result []DDNSEntry, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		result = ddnsEntriesOf(&state)
		return nil
	})
	return
}

func ddnsEntriesOf(state *savedState) []DDNSEntry {
	d := &state.Config
	core := state.Secrets.Scopes["core"]
	segments := map[string]segment{}
	for _, s := range d.Segments {
		segments[s.ID] = s
	}
	links := map[string]link{}
	for _, l := range d.Links {
		links[l.ID] = l
	}
	family := func(f ddnsFamily) DDNSFamily {
		out := DDNSFamily{Publish: f.Publish, Source: f.Source, Service: f.Service, InterfaceID: f.InterfaceID, ULA: f.ULA, Segment: f.Segment}
		if s, ok := segments[f.Segment]; ok {
			l := links[s.Link]
			out.LinkID, out.LinkKind, out.PermanentMAC = l.ID, l.Kind, l.PermanentMAC
			out.Delegated, out.Static64 = s.Addressing.IPv6.Mode == "delegated", ddnsStatic64(s)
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
			v := core[s.ref.Secret]
			r.Secrets[strings.TrimPrefix(s.path, "/secrets/")] = v.Value
			fmt.Fprintf(h, "\x00%s\x00%s", s.ref.Secret, v.Version) // the version, never the value, names a change
		}
		r.Hash = hex.EncodeToString(h.Sum(nil)[:8])
		out = append(out, r)
	}
	return out
}
