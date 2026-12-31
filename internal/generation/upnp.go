package generation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	upnpConf  = "/run/andaru-upnp/miniupnpd.conf"
	upnpUnit  = "andaru-upnp.service"
	upnpChain = "prerouting_upnp"
)

// upnp starts miniupnpd on the generation's file, restarts it only when the file changed, so an unrelated apply keeps
// its mappings, and stops it when the file goes; its unit removes miniupnpd's table as it stops. A start or restart is
// queued, not waited for: networkd may not have put a listen segment's new address up yet, so the unit refuses to start
// miniupnpd until every listen interface has its addresses (UPnPListenWait) and tries again, instead of failing the apply.
func (r Realizer) upnp(ctx context.Context, from, to []placed) error {
	next, want := find(to, upnpConf)
	prev, had := find(from, upnpConf)
	var action string
	switch {
	case !want && !had:
		return nil
	case !want:
		action = "stop"
	case !had || placedDigest(prev) == "" || placedDigest(prev) != placedDigest(next) || !r.runs(ctx, upnpUnit):
		// restart, never start: start merges into a queued or retrying start that may have read the old file.
		action = "restart"
	default:
		return nil
	}
	args := []string{action, upnpUnit}
	if action != "stop" {
		args = []string{action, "--no-block", upnpUnit}
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", args...); err != nil {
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
	// Waiting is what keeps a stopped miniupnpd from starting, from UPnPListenWait.
	Waiting []*msg.Error `json:"waiting,omitempty"`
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
	active, err := upnpActive(ctx, run)
	if err != nil {
		return status, err
	}
	if !active {
		status.Waiting, err = UPnPListenWait()
		return status, err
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
						Meta *struct {
							Key string `json:"key"`
						} `json:"meta"`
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
			case e.Match != nil && e.Match.Left.Meta != nil && e.Match.Left.Meta.Key == "l4proto":
				// The form nft prints should miniupnpd ever match the protocol by name.
				var name string
				if json.Unmarshal(e.Match.Right, &name) == nil && (name == "tcp" || name == "udp") {
					m.Protocol = name
				}
			case e.Match != nil && e.Match.Left.Payload != nil:
				p := e.Match.Left.Payload
				var n int
				if json.Unmarshal(e.Match.Right, &n) != nil {
					continue
				}
				switch {
				case p.Base == "nh" && p.Offset == 72: // the IPv4 protocol field, as miniupnpd matches it
					m.Protocol = map[int]string{6: "tcp", 17: "udp"}[n]
				case p.Field == "dport":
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
			if f := strings.Fields(rest); len(f) > 0 {
				if n, err := strconv.Atoi(f[0]); err == nil {
					handle = n
				}
			}
			continue
		}
		if text, ok := strings.CutPrefix(line, "  userdata = { "); ok && handle >= 0 {
			out[handle] = unescapeUserdata(strings.TrimSuffix(text, " }"))
			handle = -1
		}
	}
	return out
}

// unescapeUserdata turns the \xNN escapes libnftnl prints for bytes it does not show back into those bytes, so a UTF-8
// description reads as written; the result is valid UTF-8 without control or format characters, whatever the client
// sent.
func unescapeUserdata(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b = append(b, byte(n))
				i += 3
				continue
			}
		}
		b = append(b, s[i])
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) { // as a saved description may not hold them either
			return '\uFFFD'
		}
		return r
	}, strings.ToValidUTF8(string(b), "\uFFFD"))
}

// upnpActive says whether miniupnpd runs. is-active exits non-zero for anything but active, and prints the state it
// found; with no state printed, systemd did not answer.
func upnpActive(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (bool, error) {
	out, err := run(ctx, "/usr/bin/systemctl", "is-active", upnpUnit)
	if err != nil && strings.TrimSpace(string(out)) == "" {
		return false, fmt.Errorf("ask systemd whether miniupnpd runs: %w", err)
	}
	return err == nil, nil
}

// ClearUPnP restarts a running miniupnpd, which drops every mapping; its clients ask again. The restart is queued, not
// waited for: a start that fails, or that its unit holds back for listen addresses (UPnPListenWait), shows in the
// status.
func ClearUPnP(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) error {
	if active, err := upnpActive(ctx, run); err != nil {
		return err
	} else if !active {
		return errors.New("miniupnpd is not running")
	}
	// Queued, systemd sees the restart through whatever becomes of the caller, and a start its unit holds back for listen
	// addresses is tried again by the unit itself.
	if _, err := run(ctx, "/usr/bin/systemctl", "restart", "--no-block", upnpUnit); err != nil {
		return fmt.Errorf("restart miniupnpd: %w", err)
	}
	return nil
}

// upnpConfFile is the file UPnPListenWait reads; tests point it elsewhere.
var upnpConfFile = upnpConf

// UPnPListenWait says what miniupnpd waits for before it may start, or nothing, also when no file is placed:
// the uplink must have an IPv4 address, unless the file names the one to offer: a miniupnpd that starts without one maps
// nothing, also once it is there. And each listen interface must have exactly the IPv4 addresses its "# <ifname> serves <addresses>" line names. miniupnpd
// reads an interface's address once, as it starts, so one started too early keeps serving an address that is gone.
func UPnPListenWait() ([]*msg.Error, error) {
	conf, err := os.ReadFile(upnpConfFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read miniupnpd's file: %w", err)
	}
	return upnpListenWait(conf, interfaceIPv4), nil
}

// UPnPWaiting is UPnPListenWait while miniupnpd is stopped, and nothing while it runs; systemd is asked only when it waits.
func UPnPWaiting(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) ([]*msg.Error, error) {
	wait, err := UPnPListenWait()
	if err != nil || len(wait) == 0 {
		return nil, err
	}
	if active, err := upnpActive(ctx, run); err != nil || active {
		return nil, err
	}
	return wait, nil
}

var errNoInterface = errors.New("no such interface")

// What miniupnpd waits for, by interface.
const (
	upnpNoValidAddress msg.Key = "generation.upnp.noValidAddress"
	upnpMissing        msg.Key = "generation.upnp.missing"
	upnpUnreadable     msg.Key = "generation.upnp.unreadable"
	upnpNoAddress      msg.Key = "generation.upnp.noAddress"
	upnpOtherAddresses msg.Key = "generation.upnp.otherAddresses"
	upnpUplinkAddress  msg.Key = "generation.upnp.uplinkNoAddress"
)

// upnpUplink is the interface whose address miniupnpd offers, or empty when its file names the address.
func upnpUplink(conf []byte) (name string) {
	for line := range strings.SplitSeq(string(conf), "\n") {
		if strings.HasPrefix(line, "ext_ip=") {
			return ""
		}
		if v, ok := strings.CutPrefix(line, "ext_ifname="); ok {
			name = v
		}
	}
	return name
}

func upnpListenWait(conf []byte, have func(name string) ([]netip.Prefix, error)) []*msg.Error {
	var waits []*msg.Error
	if name := upnpUplink(conf); name != "" {
		got, err := have(name)
		switch {
		case err != nil && !errors.Is(err, errNoInterface):
			waits = append(waits, msg.New(upnpUnreadable).With(map[string]any{"interface": name, "detail": err.Error()}))
		case len(got) == 0:
			waits = append(waits, msg.New(upnpUplinkAddress).With(map[string]any{"interface": name}))
		}
	}
	for line := range strings.SplitSeq(string(conf), "\n") {
		// The serves lines follow the listening_ip ones; the comments of the ACL, which a user writes, come later.
		if strings.HasPrefix(line, "enable_upnp=") {
			break
		}
		rest, ok := strings.CutPrefix(line, "# ")
		if !ok {
			continue
		}
		name, list, ok := strings.Cut(rest, " serves ")
		if !ok {
			continue
		}
		var want []netip.Prefix
		for _, a := range strings.Fields(list) {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				want = nil
				break
			}
			want = append(want, p)
		}
		got, err := have(name)
		switch {
		case len(want) == 0:
			waits = append(waits, msg.New(upnpNoValidAddress).With(map[string]any{"interface": name}))
		case errors.Is(err, errNoInterface):
			waits = append(waits, msg.New(upnpMissing).With(map[string]any{"interface": name, "expected": prefixList(want)}))
		case err != nil:
			waits = append(waits, msg.New(upnpUnreadable).With(map[string]any{"interface": name, "detail": err.Error()}))
		case len(got) == 0:
			waits = append(waits, msg.New(upnpNoAddress).With(map[string]any{"interface": name, "expected": prefixList(want)}))
		case !slices.Equal(slices.SortedFunc(slices.Values(got), netip.Prefix.Compare), slices.SortedFunc(slices.Values(want), netip.Prefix.Compare)):
			waits = append(waits, msg.New(upnpOtherAddresses).With(map[string]any{"interface": name, "addresses": prefixList(got), "expected": prefixList(want)}))
		}
	}
	return waits
}

// interfaceIPv4 lists the IPv4 addresses an interface has, with their prefix lengths.
func interfaceIPv4(name string) ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ifaces, func(f net.Interface) bool { return f.Name == name })
	if i < 0 {
		return nil, errNoInterface
	}
	addrs, err := ifaces[i].Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ip, ok := netip.AddrFromSlice(n.IP)
			ip = ip.Unmap()
			ones, _ := n.Mask.Size()
			if ok && ip.Is4() {
				out = append(out, netip.PrefixFrom(ip, ones))
			}
		}
	}
	return out, nil
}

func prefixList(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}
