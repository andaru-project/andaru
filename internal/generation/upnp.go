package generation

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	upnpConf  = "/run/andaru-upnp/miniupnpd.conf"
	upnpUnit  = "andaru-upnp.service"
	upnpChain = "prerouting_upnp"
)

// upnp starts miniupnpd on the generation's file, restarts it only when the file changed, so an unrelated apply keeps
// its mappings, and stops it when the file goes; its unit removes miniupnpd's table as it stops.
func (r Realizer) upnp(ctx context.Context, from, to []placed) error {
	next, want := find(to, upnpConf)
	prev, had := find(from, upnpConf)
	var action string
	switch {
	case !want && !had:
		return nil
	case !want:
		action = "stop"
	case !r.active(ctx, upnpUnit):
		action = "start"
	case !had || placedDigest(prev) == "" || placedDigest(prev) != placedDigest(next):
		action = "restart"
	default:
		return nil
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", action, upnpUnit); err != nil {
		return fmt.Errorf("%s miniupnpd: %w", action, err)
	}
	return nil
}

// bootUPnP queues miniupnpd behind the boot that placed its file.
func (r Realizer) bootUPnP(ctx context.Context, set []placed) error {
	if _, ok := find(set, upnpConf); !ok {
		return nil
	}
	_, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", upnpUnit)
	return err
}

// UPnPStatus is whether miniupnpd runs and the port mappings its table holds.
type UPnPStatus struct {
	ServiceActive bool          `json:"serviceActive"`
	Mappings      []UPnPMapping `json:"mappings"`
}

// UPnPMapping is one mapping: an external port on the uplink translated to an internal client.
type UPnPMapping struct {
	Protocol        string `json:"protocol"`
	ExternalPort    int    `json:"externalPort"`
	InternalAddress string `json:"internalAddress"`
	InternalPort    int    `json:"internalPort"`
	Description     string `json:"description"`
	Packets         uint64 `json:"packets"`
	Bytes           uint64 `json:"bytes"`
}

// ReadUPnPStatus asks systemd whether miniupnpd runs and, when it does, nft for its mappings. It takes no lock: it
// changes nothing.
func ReadUPnPStatus(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (UPnPStatus, error) {
	status := UPnPStatus{Mappings: []UPnPMapping{}}
	if _, err := run(ctx, "/usr/bin/systemctl", "is-active", "--quiet", upnpUnit); err != nil {
		return status, nil
	}
	status.ServiceActive = true
	rules, err := run(ctx, "/usr/sbin/nft", "-j", "list", "chain", "inet", "miniupnpd", upnpChain)
	if err != nil {
		return status, fmt.Errorf("list miniupnpd's mappings: %w", err)
	}
	// miniupnpd keeps each mapping's description in its rule's user data, which only the netlink debug output shows.
	debug, err := run(ctx, "/usr/sbin/nft", "--debug=netlink", "list", "chain", "inet", "miniupnpd", upnpChain)
	if err != nil {
		return status, fmt.Errorf("list miniupnpd's mapping descriptions: %w", err)
	}
	status.Mappings, err = ParseUPnPMappings(rules, debug)
	return status, err
}

// ParseUPnPMappings reads miniupnpd's DNAT rules from nft's JSON listing and their descriptions from its netlink
// debug listing, matched by rule handle. A rule that is not a mapping is skipped.
func ParseUPnPMappings(rules, debug []byte) ([]UPnPMapping, error) {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Handle int               `json:"handle"`
				Expr   []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(rules, &doc); err != nil {
		return nil, fmt.Errorf("read miniupnpd's mappings: %w", err)
	}
	descriptions := upnpDescriptions(debug)
	out := []UPnPMapping{}
	for _, item := range doc.Nftables {
		if item.Rule == nil {
			continue
		}
		var m UPnPMapping
		for _, raw := range item.Rule.Expr {
			var e struct {
				Match *struct {
					Left struct {
						Payload *struct {
							Base     string `json:"base"`
							Offset   int    `json:"offset"`
							Protocol string `json:"protocol"`
							Field    string `json:"field"`
						} `json:"payload"`
					} `json:"left"`
					Right json.RawMessage `json:"right"`
				} `json:"match"`
				Counter *struct {
					Packets uint64 `json:"packets"`
					Bytes   uint64 `json:"bytes"`
				} `json:"counter"`
				DNAT *struct {
					Addr string `json:"addr"`
					Port int    `json:"port"`
				} `json:"dnat"`
			}
			if json.Unmarshal(raw, &e) != nil {
				continue
			}
			switch {
			case e.Match != nil && e.Match.Left.Payload != nil:
				p := e.Match.Left.Payload
				var n int
				if json.Unmarshal(e.Match.Right, &n) != nil {
					continue
				}
				switch {
				case p.Base == "nh" && p.Offset == 72: // the IPv4 protocol field, as miniupnpd matches it
					m.Protocol = map[int]string{6: "tcp", 17: "udp"}[n]
				case p.Protocol == "th" && p.Field == "dport":
					m.ExternalPort = n
				}
			case e.Counter != nil:
				m.Packets, m.Bytes = e.Counter.Packets, e.Counter.Bytes
			case e.DNAT != nil:
				m.InternalAddress, m.InternalPort = e.DNAT.Addr, e.DNAT.Port
			}
		}
		if m.Protocol == "" || m.ExternalPort == 0 || m.InternalAddress == "" {
			continue
		}
		if m.InternalPort == 0 {
			m.InternalPort = m.ExternalPort
		}
		m.Description = descriptions[item.Rule.Handle]
		out = append(out, m)
	}
	return out, nil
}

// upnpDescriptions maps rule handles to the user data nft's netlink debug listing prints under each rule's header,
// "inet miniupnpd prerouting_upnp <handle> [<position>]", as "  userdata = { <text> }".
func upnpDescriptions(debug []byte) map[int]string {
	out := map[int]string{}
	handle := -1
	for line := range strings.SplitSeq(string(debug), "\n") {
		if rest, ok := strings.CutPrefix(line, "inet miniupnpd "+upnpChain+" "); ok {
			handle = -1
			if n, err := strconv.Atoi(strings.Fields(rest + " ")[0]); err == nil {
				handle = n
			}
			continue
		}
		if text, ok := strings.CutPrefix(line, "  userdata = { "); ok && handle >= 0 {
			out[handle] = strings.TrimSuffix(text, " }")
			handle = -1
		}
	}
	return out
}

// ClearUPnP restarts a running miniupnpd, which drops every mapping; its clients ask again.
func ClearUPnP(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) error {
	if _, err := run(ctx, "/usr/bin/systemctl", "is-active", "--quiet", upnpUnit); err != nil {
		return fmt.Errorf("miniupnpd is not running")
	}
	if _, err := run(ctx, "/usr/bin/systemctl", "restart", upnpUnit); err != nil {
		return fmt.Errorf("restart miniupnpd: %w", err)
	}
	return nil
}
