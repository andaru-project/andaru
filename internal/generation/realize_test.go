package generation

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
)

// fakeNetworkd models what the real tools report: a reload binds each
// interface to the first matching file on disk, after a settable number of polls.
type fakeNetworkd struct {
	root string

	mu          sync.Mutex
	argv        []string
	delay       int // list calls before a reload takes effect; negative: never
	waiting     int // 0: nothing scheduled
	bound       map[string]string
	address     map[string][]string
	devices     map[string]bool
	noLease     bool                // DHCP servers stay silent
	dynamic     map[string][]string // dynamic global IPv6 addresses per interface, as a delegation leaves them
	staleRoutes []string            // "<interface> <prefix>" of each IPv6 route removed
	state       string
	fail        string // commands starting with this fail
	exit        error  // how they fail, as runTool wraps it; nil: exit status 1
	failWith    string // the failure's text, "injected failure" when empty
	chowns      []string
	onRun       func(command string) // called with every command, the lock held
	held        map[string][]string  // the addresses each interface outside networkd holds, as a tunnel's
	down        map[string]bool      // interfaces administratively down, without the UP flag

	noAddress, noRoute bool
	factory            bool // the image's factory network runs every link no file binds, with a DHCP lease
	leaseRoute         bool // eth0 has the default route only from a DHCP lease, not from a static address
	stopped            bool // networkd is not running: networkctl fails
	// table is the comment of the loaded inet andaru table, "" when none is loaded; tableComment overrides what nft reports.
	table, tableComment string
	script              string                  // what nft -f last loaded
	scripts             []string                // everything nft -f loaded, in order
	zoneSets            map[string][]string     // what mgmt_zone_4 and mgmt_zone_6 hold, by what nft -f loaded
	noNft               bool                    // nft is not installed
	keaDead             bool                    // Kea starts but never answers on its socket
	keaSockets          string                  // what Kea reports of its DHCP sockets; "ready" when empty
	keaErrors           []string                // the socket errors Kea reports with them
	keaCommands         []string                // "<socket> <command>" of every command Kea was sent
	keaRefuse           string                  // a command Kea answers with result 1
	noCarrier           map[string]bool         // devices without carrier: no LOWER_UP, operstate UNKNOWN
	ifindex             map[string]int          // ip addr's ifindex of a device; 2 when unset
	addrInfo            map[string][]any        // ip addr's addr_info of a device; an IPv4 and a link-local address when unset
	firstRoute          string                  // a device whose default route ip lists before eth0's
	tunnelRoute         string                  // a device that holds the only default route while a file binds it
	multipath           bool                    // eth0's default route is a multipath one over eth0 and eth1
	networkdState       string                  // what systemctl is-active says of a networkd neither active nor stopped
	keaBy               map[string]net.Listener // by control socket name
	routes              map[string]string       // protocol 77 routes: prefix to "via dev"
	pd                  []string                // networkd's unreachable routes for the prefixes the WAN holds
	addr6               []map[string]any        // the delegated LAN's global addresses, as ip -j reports them

	dns     map[string][]string     // what resolved reports per interface
	editDNS func([]string) []string // distorts that report
	offered map[string][]string     // servers resolved has from DHCP, for links whose file declares none
	ppp     map[string]string       // PPPoE interfaces and the address pppd holds on each, which networkd keeps
	// pppLoaded makes systemd report the PPPoE session units loaded; otherwise they are not found.
	pppLoaded bool
	// offloads are the features every device asks for, which ethtool -K changes; each -K call joins offloadSets.
	offloads    map[string]bool
	offloadSets []string
	// strongswan says strongswan.service runs; sas is what swanctl --list-sas --pretty prints.
	strongswan bool
	// strongswanState is what is-active says of a strongswan.service neither running nor stopped.
	strongswanState string
	sas             string
	sasErr          error // fails swanctl --list-sas
	// upnp says andaru-upnp.service runs.
	upnp bool
	// unboundState is what systemctl is-active says of an unbound.service that is not active; empty when it is.
	unboundState string
	// unboundMute makes unbound-control status exit 0 without an answer.
	unboundMute bool
	// noIPv6Route leaves the box without a route to the IPv6 internet.
	noIPv6Route bool
	// metrics says which of andaru-metrics.service and prometheus-node-exporter.service run.
	metrics map[string]bool
	// failed are the units systemd left failed at their start limit: they start only after reset-failed.
	failed map[string]bool
	// crashes are the units that start and exit at once, as sshd on a port another service holds (#605).
	crashes map[string]bool
	// queued are the units whose restart systemd has queued but not yet run: the old instance still reads active.
	queued map[string]bool
	// sshBound are the addresses the running sshd listens on: those its configuration names and held had when it started.
	sshBound []string
	// tentative are the addresses of held that IPv6 still checks for a duplicate, which nothing can bind.
	tentative map[string]bool
	// preparing are the OpenVPN units that read active but have not yet bound their port.
	preparing map[string]bool
}

// exited makes an injected failure read as a tool that ran and exited 1, as runTool reports one.
type exited struct{}

func (exited) Error() string { return "" }

var exitTwo = sync.OnceValue(func() error { return exec.Command("/bin/sh", "-c", "exit 2").Run() })

var exitOne = sync.OnceValue(func() error { return exec.Command("/bin/sh", "-c", "exit 1").Run() })

func (exited) As(target any) bool {
	p, ok := target.(**exec.ExitError)
	if ok {
		*p = exitOne().(*exec.ExitError)
	}
	return ok
}

func (f *fakeNetworkd) netFiles() map[string]string {
	out := map[string]string{}
	paths, _ := filepath.Glob(filepath.Join(f.root, netDir, "*"))
	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil {
			out[filepath.Base(p)] = string(data)
		}
	}
	return out
}

// apply is networkd finishing a reload.
func (f *fakeNetworkd) apply() {
	files := f.netFiles()
	f.bound, f.address = map[string]string{}, map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if device, ok := strings.CutSuffix(name, ".netdev"); ok {
			f.devices[strings.TrimPrefix(device, "50-andaru-")] = true
		}
	}
	for device, a := range f.ppp {
		f.address[device] = []string{a}
	}
	defer func() {
		for device := range f.devices {
			if f.factory && f.bound[device] == "" && f.ppp[device] == "" {
				f.bound[device], f.address[device] = FactoryNetwork, []string{"10.0.1.19/20"}
			}
		}
	}()
	f.dns = map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasSuffix(name, ".network") {
			continue
		}
		for _, line := range strings.Split(files[name], "\n") {
			iface, ok := strings.CutPrefix(line, "Name=")
			if !ok || f.bound[iface] != "" || !f.devices[iface] {
				continue
			}
			f.bound[iface] = netDir + name
			for _, l := range strings.Split(files[name], "\n") {
				if a, ok := strings.CutPrefix(l, "Address="); ok {
					f.address[iface] = append(f.address[iface], a)
				}
				if strings.HasPrefix(l, "DHCP=") && !f.noLease {
					f.address[iface] = append(f.address[iface], "10.0.1.19/20")
				}
				if server, ok := strings.CutPrefix(l, "DNS="); ok {
					f.dns[iface] = append(f.dns[iface], server)
				}
			}
		}
	}
}

// bindSSH is a start of sshd: it listens on each address its files name that the box holds, and leaves out the others.
func (f *fakeNetworkd) bindSSH() {
	f.sshBound = nil
	if f.crashes[sshUnit] {
		return
	}
	conf, _ := os.ReadFile(f.root + sshConf)
	listen, _ := os.ReadFile(f.root + "/run/andaru-ssh/listen.conf")
	for line := range strings.Lines(string(conf) + string(listen)) {
		a, ok := strings.CutPrefix(strings.TrimSpace(line), "ListenAddress ")
		held := a == "127.0.0.1"
		for _, addresses := range f.held {
			held = held || slices.Contains(addresses, a) && !f.tentative[a]
		}
		if ok && held {
			f.sshBound = append(f.sshBound, a)
		}
	}
	if len(f.sshBound) > 16 { // MAX_LISTEN_SOCKS: sshd ends
		f.sshBound = nil
	}
}

func (f *fakeNetworkd) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	command := filepath.Base(name) + " " + strings.Join(args, " ")
	f.argv = append(f.argv, command)
	if f.noNft && filepath.Base(name) == "nft" {
		return nil, &fs.PathError{Op: "fork/exec", Path: name, Err: syscall.ENOENT}
	}
	if f.onRun != nil {
		f.onRun(command)
	}
	if f.fail != "" && strings.HasPrefix(command, f.fail) {
		return nil, fmt.Errorf("%s: %s%w", command, cmp.Or(f.failWith, "injected failure"), cmp.Or[error](f.exit, exited{}))
	}
	switch {
	case filepath.Base(name) == "ethtool" && len(args) == 3 && args[0] == "--json":
		entry := map[string]any{"ifname": args[2]}
		for feature, on := range f.offloads {
			entry[feature] = map[string]any{"active": on, "fixed": false, "requested": on}
		}
		return json.Marshal([]any{entry})
	case filepath.Base(name) == "ethtool" && len(args) > 2 && args[0] == "-K":
		f.offloadSets = append(f.offloadSets, strings.Join(args[1:], " "))
		for i := 2; i+1 < len(args); i += 2 {
			f.offloads[args[i]] = args[i+1] == "on"
		}
	case strings.HasPrefix(command, "ip -6 route replace ") && len(args) == 10:
		if f.routes == nil {
			f.routes = map[string]string{}
		}
		f.routes[args[3]] = args[5] + " dev " + args[7]
	case strings.HasPrefix(command, "ip -6 route replace unreachable ") && len(args) == 7:
		if f.routes == nil {
			f.routes = map[string]string{}
		}
		f.routes[args[4]] = "unreachable"
	case strings.HasPrefix(command, "ip -6 route del ") && len(args) == 6 && args[4] == "dev":
		f.staleRoutes = append(f.staleRoutes, args[5]+" "+args[3])
	case strings.HasPrefix(command, "ip -6 route del unreachable ") && len(args) >= 5:
		delete(f.routes, args[4])
	case strings.HasPrefix(command, "ip -6 route del ") && len(args) >= 4:
		delete(f.routes, args[3])
	case strings.HasPrefix(command, "ip -6 route get ") && f.noIPv6Route:
		return nil, fmt.Errorf("RTNETLINK answers: Network is unreachable: %w", exitTwo())
	case command == "ip -j -6 route show type unreachable proto dhcp":
		routes := []map[string]any{}
		for _, p := range f.pd {
			routes = append(routes, map[string]any{"type": "unreachable", "dst": p, "dev": "lo", "protocol": "dhcp", "metric": 1024})
		}
		return json.Marshal(routes)
	case command == "ip -j -6 address show scope global dynamic":
		links := []map[string]any{}
		for _, device := range slices.Sorted(maps.Keys(f.dynamic)) {
			var addresses []map[string]any
			for _, a := range f.dynamic[device] {
				p := netip.MustParsePrefix(a)
				addresses = append(addresses, map[string]any{"family": "inet6", "local": p.Addr().String(), "prefixlen": p.Bits(), "scope": "global", "dynamic": true}, map[string]any{})
			}
			links = append(links, map[string]any{"ifname": device, "addr_info": addresses})
		}
		return json.Marshal(links)
	case strings.HasPrefix(command, "ip -6 address del ") && len(args) == 6:
		f.dynamic[args[5]] = slices.DeleteFunc(f.dynamic[args[5]], func(a string) bool { return a == args[3] })
	case command == "ip -j -6 addr show scope global":
		return json.Marshal([]map[string]any{{"ifname": "ens19", "addr_info": append([]map[string]any{}, f.addr6...)}})
	case command == "ip -6 route show proto 77":
		var out strings.Builder
		for _, p := range slices.Sorted(maps.Keys(f.routes)) {
			if f.routes[p] == "unreachable" {
				out.WriteString("unreachable " + p + " dev lo proto 77 metric 1024 pref medium\n")
				continue
			}
			out.WriteString(p + " via " + f.routes[p] + " metric 1024 pref medium\n")
		}
		return []byte(out.String()), nil
	case strings.HasPrefix(command, "systemctl show -p LoadState --value andaru-pppoe-"):
		return []byte(map[bool]string{false: "not-found\n", true: "loaded\n"}[f.pppLoaded]), nil
	case command == "systemctl is-active strongswan.service":
		if f.strongswanState != "" {
			return []byte(f.strongswanState + "\n"), errors.New("exit status 3")
		}
		if !f.strongswan {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
		return []byte("active\n"), nil
	case command == "systemctl start strongswan.service":
		f.strongswan = true
	case command == "systemctl stop strongswan.service":
		f.strongswan, f.sas = false, ""
	case command == "systemctl is-active andaru-upnp.service":
		if !f.upnp {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
	case command == "unbound-control status":
		if f.unboundMute {
			return nil, nil // Unbound closed the connection before it answered
		}
		return []byte("version: 1.24.2\nunbound (pid 1) is running...\n"), nil
	case command == "systemctl is-active unbound.service":
		if f.unboundState != "" {
			return []byte(f.unboundState + "\n"), errors.New("exit status 3")
		}
	case command == "systemctl start --no-block andaru-upnp.service" || command == "systemctl restart --no-block andaru-upnp.service":
		f.upnp = true
	case command == "systemctl stop andaru-upnp.service":
		f.upnp = false
	case len(args) >= 2 && (args[len(args)-1] == metricsUnit || args[len(args)-1] == nodeExporterUnit || args[len(args)-1] == syslogUnit || args[len(args)-1] == syslogFirewallUnit || args[len(args)-1] == syslogDNSUnit || args[len(args)-1] == webUnit || args[len(args)-1] == sshUnit || strings.HasPrefix(args[len(args)-1], "andaru-openvpn-")):
		unit := args[len(args)-1]
		if f.metrics == nil {
			f.metrics = map[string]bool{}
		}
		switch args[0] {
		case "is-active":
			if !f.metrics[unit] {
				return []byte("inactive\n"), errors.New("exit status 3")
			}
		case "show":
			state, job := map[bool]string{false: "inactive", true: "active"}[f.metrics[unit] || f.queued[unit]], ""
			if f.queued[unit] {
				job = "7"
			}
			out := "ActiveState=" + state + "\nJob=" + job + "\n"
			switch {
			case !slices.Contains(args, "StatusText"):
			case f.preparing[unit]:
				out += "StatusText=Pre-connection initialization successful\n"
			default:
				out += "StatusText=Initialization Sequence Completed\n"
			}
			return []byte(out), nil
		case "is-failed":
			if !f.failed[unit] {
				return nil, errors.New("active")
			}
		case "reset-failed":
			delete(f.failed, unit)
		case "start", "restart":
			if f.failed[unit] {
				return nil, errors.New("start-limit-hit")
			}
			f.metrics[unit] = !f.crashes[unit]
			if unit == sshUnit {
				f.bindSSH()
			}
		case "stop":
			f.metrics[unit] = false
			if unit == sshUnit {
				f.sshBound = nil
			}
		}
	case strings.HasPrefix(command, "ss -Hltn sport = :"):
		var out strings.Builder
		for _, a := range f.sshBound {
			out.WriteString("LISTEN 0      128    " + net.JoinHostPort(a, strings.TrimPrefix(args[1], "sport = :")) + " 0.0.0.0:*\n")
		}
		return []byte(out.String()), nil
	case command == "swanctl --list-sas --pretty":
		return []byte(f.sas), f.sasErr
	case command == "systemctl is-active systemd-networkd.service":
		if f.networkdState != "" {
			return []byte(f.networkdState + "\n"), errors.New("exit status 3")
		}
		if f.stopped {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
		return []byte("active\n"), nil
	case strings.HasPrefix(command, "nft -f "):
		data, err := os.ReadFile(args[1])
		if err != nil {
			return nil, err
		}
		f.script = string(data)
		f.scripts = append(f.scripts, f.script)
		if m := regexp.MustCompile(`comment "([^"]+)"`).FindSubmatch(data); m != nil {
			f.table = string(m[1])
			f.zoneSets = nil // a new table, whose sets hold what this script adds
		}
		for _, m := range regexp.MustCompile(`(?m)^(flush set inet andaru|table inet andaru \{ set) (mgmt_zone_[46])(?: \{ type ipv[46]_addr; elements = \{ (.*) \}; \}; \})?$`).FindAllStringSubmatch(f.script, -1) {
			if f.zoneSets == nil {
				f.zoneSets = map[string][]string{}
			}
			if m[1] == "flush set inet andaru" {
				f.zoneSets[m[2]] = nil
			} else {
				f.zoneSets[m[2]] = append(f.zoneSets[m[2]], strings.Split(m[3], ", ")...)
			}
		}
	case command == "nft -j list table inet andaru":
		return nil, errors.New("this lists every element of every set, which takes seconds for a large one")
	case command == "nft -t -j list table inet andaru":
		if f.table == "" {
			return nil, errors.New("nft [-t -j list table inet andaru]: exit status 1: Error: No such file or directory")
		}
		comment := f.table
		if f.tableComment != "" {
			comment = f.tableComment
		}
		listing := `{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"andaru","comment":"` + comment + `"}}`
		for _, name := range slices.Sorted(maps.Keys(f.zoneSets)) {
			listing += `,{"set":{"family":"inet","name":"` + name + `","table":"andaru"}}`
		}
		return []byte(listing + `]}`), nil
	case strings.HasPrefix(command, "nft -j list set inet andaru "):
		elems, ok := f.zoneSets[args[5]]
		if !ok {
			return nil, fmt.Errorf("nft %q: exit status 1: Error: No such file or directory", args)
		}
		elem := "" // nft leaves the key out of an empty set
		if len(elems) > 0 {
			list, _ := json.Marshal(elems)
			elem = `,"elem":` + string(list)
		}
		return []byte(`{"nftables":[{"metainfo":{}},{"set":{"family":"inet","name":"` + args[5] + `","table":"andaru"` + elem + `}}]}`), nil
	case command == "nft delete table inet andaru":
		if f.table == "" {
			return nil, errors.New("nft [delete table inet andaru]: exit status 1: Error: No such file or directory")
		}
		f.table, f.zoneSets = "", nil
	case command == "systemctl restart kea-dhcp4.service" || command == "systemctl restart kea-dhcp6.service":
		_ = os.MkdirAll(filepath.Join(f.root, "run/kea"), 0o750)
		socket := map[bool]string{false: "kea4-ctrl-socket", true: "kea6-ctrl-socket"}[strings.Contains(command, "dhcp6")]
		if f.keaBy == nil {
			f.keaBy = map[string]net.Listener{}
		}
		if l := f.keaBy[socket]; l != nil {
			l.Close()
		}
		path := filepath.Join(f.root, "run/kea", socket)
		_ = os.Remove(path)
		if !f.keaDead {
			if l, err := net.Listen("unix", path); err == nil {
				f.keaBy[socket] = l
				go func() {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						var req struct{ Command string }
						_ = json.NewDecoder(c).Decode(&req)
						f.mu.Lock()
						f.keaCommands = append(f.keaCommands, socket+" "+req.Command)
						errs, _ := json.Marshal(f.keaErrors)
						status, result := cmp.Or(f.keaSockets, "ready"), map[bool]string{true: "1", false: "0"}[req.Command == f.keaRefuse]
						f.mu.Unlock()
						c.Write([]byte(`{"result":` + result + `,"arguments":{"sockets":{"status":"` + status + `","errors":` + string(errs) + `}}}`))
						c.Close()
					}
				}()
			}
		}
	case strings.HasPrefix(command, "networkctl") && f.stopped:
		return nil, errors.New("systemd-networkd is not running")
	case command == "networkctl reload":
		if f.delay == 0 {
			f.apply()
		} else {
			f.waiting = f.delay
		}
	case strings.HasPrefix(command, "networkctl delete "):
		delete(f.devices, args[1])
		delete(f.bound, args[1])
	case command == "networkctl list --json=short":
		if f.waiting > 0 {
			if f.waiting--; f.waiting == 0 {
				f.apply()
			}
		}
		type iface struct{ Name, AdministrativeState, NetworkFile string }
		reply := struct{ Interfaces []iface }{[]iface{{Name: "lo", AdministrativeState: "unmanaged"}}}
		for _, device := range slices.Sorted(maps.Keys(f.devices)) {
			reply.Interfaces = append(reply.Interfaces, iface{device, f.state, f.bound[device]})
		}
		return json.Marshal(reply)
	case command == "ip -j address show":
		var links []map[string]any
		for _, name := range slices.Sorted(maps.Keys(f.held)) {
			var addresses []map[string]any
			for _, a := range f.held[name] {
				addresses = append(addresses, map[string]any{"local": a, "tentative": f.tentative[a]})
			}
			flags := []string{"POINTOPOINT", "NOARP", "UP", "LOWER_UP"}
			if f.down[name] {
				flags = []string{"POINTOPOINT", "NOARP"}
			}
			links = append(links, map[string]any{"ifname": name, "flags": flags, "operstate": "UNKNOWN", "addr_info": addresses})
		}
		return json.Marshal(links)
	case command == "ip -d -j address show":
		var links []map[string]any
		for i, device := range slices.Sorted(maps.Keys(f.devices)) {
			link := map[string]any{"ifindex": i + 2, "ifname": device, "link_type": "ether", "operstate": "UP", "mtu": 1500, "flags": []string{"UP", "LOWER_UP"}, "address": "02:00:00:00:00:01", "permaddr": "02:00:00:00:00:01"}
			if f.noCarrier[device] {
				link["flags"] = []string{"NO-CARRIER", "UP"}
			}
			if _, ok := f.ppp[device]; ok {
				link["link_type"], link["linkinfo"] = "ppp", map[string]string{"info_kind": "ppp"}
			} else if device != "eth0" && device != "eth1" {
				link["linkinfo"] = map[string]string{"info_kind": "vlan"}
			}
			addresses := []map[string]any{}
			for _, a := range f.address[device] {
				if f.noAddress {
					break
				}
				ip, bits, _ := strings.Cut(a, "/")
				var n int
				_ = json.Unmarshal([]byte(bits), &n)
				family := "inet"
				if strings.Contains(ip, ":") {
					family = "inet6"
				}
				addresses = append(addresses, map[string]any{"family": family, "local": ip, "prefixlen": n, "scope": "global"})
			}
			link["addr_info"] = addresses
			links = append(links, link)
		}
		return json.Marshal(links)
	case command == "resolvectl dns":
		out := "Global:\n"
		for i, device := range slices.Sorted(maps.Keys(f.devices)) {
			servers := append(slices.Clone(f.dns[device]), f.offered[device]...)
			if f.editDNS != nil && len(servers) > 0 {
				servers = f.editDNS(slices.Clone(servers))
			}
			out += fmt.Sprintf("Link %d (%s): %s\n", i+2, device, strings.Join(servers, " "))
		}
		return []byte(out), nil
	case command == "ip -j addr show":
		var links []map[string]any
		for _, device := range slices.Sorted(maps.Keys(f.devices)) {
			addresses, ok := f.addrInfo[device]
			if !ok {
				addresses = []any{map[string]any{"family": "inet", "local": "192.0.2.1", "scope": "global"}, map[string]any{"family": "inet6", "local": "fe80::1", "scope": "link"}}
			}
			link := map[string]any{"ifindex": cmp.Or(f.ifindex[device], 2), "ifname": device, "flags": []string{"BROADCAST", "UP", "LOWER_UP"}, "operstate": "UP", "addr_info": addresses}
			if f.noCarrier[device] {
				link["flags"], link["operstate"] = []string{"NO-CARRIER", "BROADCAST", "UP"}, "UNKNOWN" // as a virtual link without carrier reports it
			}
			links = append(links, link)
		}
		return json.Marshal(links)
	case command == "ip -j route show default":
		if f.noRoute || f.noAddress {
			return []byte("[]"), nil
		}
		if f.tunnelRoute != "" {
			if f.bound[f.tunnelRoute] == "" {
				return []byte("[]"), nil
			}
			return []byte(`[{"dst":"default","dev":"` + f.tunnelRoute + `"}]`), nil
		}
		if len(f.address["eth0"]) > 0 && (!f.leaseRoute || slices.Contains(f.address["eth0"], "10.0.1.19/20")) {
			if f.multipath {
				return []byte(`[{"dst":"default","flags":[],"nexthops":[{"gateway":"10.0.0.1","dev":"eth0","weight":1,"flags":[]},{"gateway":"10.0.2.1","dev":"eth1","weight":1,"flags":[]}]}]`), nil
			}
			if f.firstRoute != "" {
				return []byte(`[{"dst":"default","dev":"` + f.firstRoute + `"},{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`), nil
			}
			return []byte(`[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`), nil
		}
		for _, device := range slices.Sorted(maps.Keys(f.ppp)) {
			if len(f.address[device]) > 0 {
				return []byte(`[{"dst":"default","dev":"` + device + `"}]`), nil
			}
		}
		return []byte("[]"), nil
	}
	return nil, nil
}

func (f *fakeNetworkd) ran(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.argv {
		if strings.HasPrefix(a, prefix) {
			n++
		}
	}
	return n
}

type bench struct {
	t   *testing.T
	r   Realizer
	net *fakeNetworkd
	dir string
	// now is the wall clock, uptime the monotonic one.
	now    time.Time
	uptime Instant
	// keaRefuse makes the DHCPv6 fake refuse config-set while set.
	keaRefuse *atomic.Bool
}

const (
	uplinkDHCP   = "[Match]\nName=eth0\n\n[Network]\nDHCP=ipv4\n"
	uplinkStatic = "[Match]\nName=eth0\n\n[Network]\nDHCP=ipv4\nAddress=192.0.2.1/24\n"
	vlanDevice   = "[NetDev]\nName=vl0\nKind=vlan\n"
	vlanNetwork  = "[Match]\nName=vl0\n\n[Network]\nAddress=198.51.100.1/24\n"
)

func newBench(t *testing.T) *bench {
	t.Helper()
	state, root := t.TempDir(), t.TempDir()
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, dir: Dir(state), now: time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC), uptime: Instant{Boot: "boot-1", Since: time.Minute}}
	b.net = &fakeNetworkd{root: root, devices: map[string]bool{"eth0": true}, state: "configured"}
	if err := os.MkdirAll(filepath.Join(root, netDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, ipv6Forwarding), "0\n")
	writeFile(t, filepath.Join(root, unboundAnchor), ". DNSKEY 257 3 8 test\n")
	writeFile(t, filepath.Join(root, ipv4Forwarding), "1\n") // as the filtered generation's networkd files left it
	// As on a Debian cloud image: resolv.conf is systemd-resolved's stub.
	writeFile(t, filepath.Join(root, "run/systemd/resolve/stub-resolv.conf"), "nameserver 127.0.0.53\n")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	b.r = Realizer{
		StateDir: state, Root: root, Run: b.net.run, Now: func() time.Time { return b.now },
		Uptime: func() (Instant, error) { return b.uptime, nil },
		Chown: func(path string, uid, gid int) error {
			b.net.chowns = append(b.net.chowns, strings.TrimPrefix(path, root)+" "+strings.Join([]string{itoa(uid), itoa(gid)}, ":"))
			return nil
		},
		VerifyWait: 2 * time.Second, LockWait: 2 * time.Second, Poll: 5 * time.Millisecond,
	}
	return b
}

func itoa(n int) string { data, _ := json.Marshal(n); return string(data) }

func (b *bench) gen(files map[string]string) int {
	b.t.Helper()
	return create(b.t, b.dir, Manifest{SavedVersion: "7", ConfirmTimeoutSeconds: 120}, files)
}

// live makes generation 1 the confirmed, running configuration.
func (b *bench) live(files map[string]string) {
	b.t.Helper()
	id := b.gen(files)
	for name, body := range files {
		if name == filterEntry {
			continue
		}
		if !filepath.IsAbs(name) {
			name = filepath.Join(netDir, name)
		}
		writeFile(b.t, filepath.Join(b.net.root, name), body)
	}
	writeFile(b.t, filepath.Join(b.dir, itoa(id), "state.json"), `{"state":"confirmed","previous":null}`)
	if err := writeJSON(filepath.Join(b.dir, "pointers.json"), Pointers{Confirmed: &id, Live: &id}); err != nil {
		b.t.Fatal(err)
	}
	b.net.apply()
}

func (b *bench) pointers() Pointers {
	b.t.Helper()
	p, err := readPointers(b.dir)
	if err != nil {
		b.t.Fatal(err)
	}
	return p
}

func (b *bench) read(id int) Generation {
	b.t.Helper()
	g, err := Read(b.dir, id)
	if err != nil {
		b.t.Fatal(err)
	}
	return g
}

func (b *bench) wantDisk(want map[string]string) {
	b.t.Helper()
	if got := b.net.netFiles(); !maps.Equal(got, want) {
		b.t.Fatalf("/run/systemd/network = %q\nwant %q", got, want)
	}
}

func (b *bench) wantPointers(confirmed, lastKnownGood, pending, live int) {
	b.t.Helper()
	p := b.pointers()
	if got := [4]int{deref(p.Confirmed), deref(p.LastKnownGood), deref(p.Pending), deref(p.Live)}; got != [4]int{confirmed, lastKnownGood, pending, live} {
		b.t.Fatalf("pointers (confirmed, lastKnownGood, pending, live) = %v, want %v", got, [4]int{confirmed, lastKnownGood, pending, live})
	}
}

var (
	one = map[string]string{"50-andaru-eth0.network": uplinkDHCP}
	two = map[string]string{"50-andaru-eth0.network": uplinkStatic, "50-andaru-vl0.netdev": vlanDevice, "50-andaru-vl0.network": vlanNetwork}
)

func TestActivateSwapsAndAwaits(t *testing.T) {
	b := newBench(t)
	b.live(one)
	writeFile(t, filepath.Join(b.net.root, netDir, "10-other.network"), "[Match]\nName=eth9\n")
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	want := maps.Clone(two)
	want["10-other.network"] = "[Match]\nName=eth9\n"
	b.wantDisk(want)
	b.wantPointers(1, 0, 2, 2)
	g := b.read(id)
	if g.State.State != Awaiting || g.Deadline == nil || !g.Deadline.Equal(b.now.Add(120*time.Second)) || deref(g.Previous) != 1 {
		t.Fatalf("state = %+v", g.State)
	}
	if b.net.ran("networkctl reload") != 1 {
		t.Fatalf("argv = %q", b.net.argv)
	}
	info, _ := os.Stat(filepath.Join(b.net.root, netDir, "50-andaru-vl0.network"))
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v; networkd runs unprivileged and must read it", info.Mode())
	}
}

func TestActivateWaitsForReload(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.net.delay = 3
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	// One list call is the snapshot before the swap; the reload lands on the third after it.
	if n := b.net.ran("networkctl list"); n < 4 {
		t.Fatalf("verified after %d list calls, before networkd applied the new address", n)
	}

	b = newBench(t)
	b.live(one)
	b.net.delay = -1
	b.r.VerifyWait = 100 * time.Millisecond
	id = b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("activation succeeded although networkd never applied the file")
	}
	b.wantDisk(one)
	if g := b.read(id); g.State.State != Failed {
		t.Fatalf("state = %+v", g.State)
	}
}

// Without carrier networkd holds a link configuring (#576, #580). A link there passes when it is up without carrier and
// had none before the change, and not with carrier, link down, link missing, a link that lost carrier, or a failed
// link. Its static addresses must be in place when its file configures it without carrier, as networkd sets them then,
// or when it has a global address or is configured; otherwise networkd sets no address and no DNS server before
// carrier. An uplink that had IPv4 or the default route before still fails. A pure
// check of one observation: nothing here waits for a deadline.
func TestUnmetAcceptsAnUnpluggedLink(t *testing.T) {
	const file = "/run/systemd/network/50-andaru-eth0.network"
	const flagged = "[Match]\nName=eth0\n\n[Network]\nAddress=198.51.100.1/24\nConfigureWithoutCarrier=yes\nIgnoreCarrierLoss=no\n"
	const static = "[Match]\nName=eth0\n\n[Network]\nAddress=192.0.2.1/24\nGateway=192.0.2.254\n"
	const withDNS = "[Match]\nName=eth0\n\n[Network]\nDHCP=ipv4\nDNS=192.0.2.53\n"
	unplugged := []string{"NO-CARRIER", "UP"}
	address := []host.AddressStatus{{Address: "198.51.100.1", PrefixLength: 24}}
	bare := []host.LinkStatus{{Name: "eth0", Flags: unplugged}}
	leftover := []host.LinkStatus{{Name: "eth0", Flags: unplugged, Addresses: []host.AddressStatus{{Family: "ipv4", Address: "203.0.113.7", PrefixLength: 24, Scope: "global"}}}}
	for _, c := range []struct {
		name    string
		data    string
		state   string
		links   []host.LinkStatus
		names   []string
		route   bool
		carried []string
		want    msg.Key // empty: verified
	}{
		{"configured without carrier", flagged, "configuring", []host.LinkStatus{{Name: "eth0", Flags: unplugged, Addresses: address}}, nil, false, nil, ""},
		{"configured without carrier, address missing", flagged, "configuring", bare, nil, false, nil, verifyAddressMissing},
		{"static uplink already unplugged", static, "configuring", bare, nil, false, nil, ""},
		{"DHCP uplink already unplugged", uplinkDHCP, "configuring", bare, nil, false, nil, ""},
		{"DNS uplink already unplugged", withDNS, "configuring", bare, nil, false, nil, ""},
		{"static uplink with a leftover address", static, "configuring", leftover, nil, false, nil, verifyAddressMissing},
		{"static uplink configured without its address", static, "configured", bare, nil, false, nil, verifyAddressMissing},
		{"IPv4 lost", uplinkDHCP, "configuring", bare, []string{"eth0"}, false, nil, verifyLostIPv4},
		{"default route lost", uplinkDHCP, "configuring", bare, nil, true, nil, verifyRouteGone},
		// An address kept on a link that lost carrier reaches nothing (#596).
		{"IPv4 kept without carrier", uplinkDHCP, "configured", leftover, []string{"eth0"}, false, nil, verifyLostIPv4},
		{"carrier lost", flagged, "configuring", []host.LinkStatus{{Name: "eth0", Flags: unplugged, Addresses: address}}, nil, false, []string{"eth0"}, verifyLinkState},
		{"failed", uplinkDHCP, "failed", bare, nil, false, nil, verifyLinkState},
		{"carrier", flagged, "configuring", []host.LinkStatus{{Name: "eth0", Flags: []string{"UP", "LOWER_UP"}, Addresses: address}}, nil, false, nil, verifyLinkState},
		{"down", flagged, "configuring", []host.LinkStatus{{Name: "eth0", Flags: []string{"NO-CARRIER"}, Addresses: address}}, nil, false, nil, verifyLinkState},
		{"missing", flagged, "configuring", nil, nil, false, nil, verifyUnbound},
		// A DHCP uplink has no address, DNS, IPv4 or route to hold it to: only its link proves it runs (#592).
		{"configured but missing", uplinkDHCP, "configured", nil, nil, false, nil, verifyUnbound},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := observation{links: c.links, managed: []host.Managed{{Name: "eth0", NetworkFile: file, State: c.state}}, dns: map[string][]netip.Addr{}}
			reason := o.unmet([]placed{{path: file, data: []byte(c.data)}}, c.names, c.route, c.carried)
			if (reason == nil) != (c.want == "") || (reason != nil && reason.Key != c.want) {
				t.Fatalf("unmet = %v, want %q", reason, c.want)
			}
		})
	}
}

// An apply verifies while an uplink that had no carrier before stays configuring without its address (#580).
func TestActivateWithAnUnpluggedUplink(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.net.state, b.net.noCarrier, b.net.noAddress = "configuring", map[string]bool{"eth0": true}, true
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

// A link without carrier before the apply holds its address only by ConfigureWithoutCarrier: an apply that drops the
// flag leaves it waiting for a cable, and verifies, since nothing was reachable over it (#592).
func TestActivateWithAnUnpluggedAddressedLink(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.net.noCarrier = map[string]bool{"eth0": true}
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	b.r.failAt = func(step string) error {
		if step == "activate:pointers-pending" {
			b.net.state, b.net.noAddress = "configuring", true
		}
		return nil
	}
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func TestActivateFailsVerificationAndRestores(t *testing.T) {
	for name, breakIt := range map[string]func(*bench){
		"address gone": func(b *bench) { b.net.noAddress = true },
		"route gone":   func(b *bench) { b.net.noRoute = true },
		"configuring":  func(b *bench) { b.net.state = "configuring" },
		"carrier lost": func(b *bench) {
			b.net.state, b.net.noCarrier = "configuring", map[string]bool{"eth0": true, "vl0": true}
		},
		"reload fails":   func(b *bench) { b.net.fail = "networkctl reload" },
		"file not bound": nil,
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			b.r.VerifyWait = 60 * time.Millisecond
			files := two
			if breakIt == nil {
				// A second file for eth0 sorts after the first and never binds.
				files = map[string]string{"50-andaru-eth0.network": uplinkDHCP, "50-andaru-zz.network": uplinkDHCP}
			}
			id := b.gen(files)
			// The world breaks only once the new files are in place.
			if breakIt != nil {
				b.r.failAt = func(step string) error {
					if step == "activate:pointers-pending" {
						breakIt(b)
					}
					return nil
				}
			}
			if err := b.r.Activate(t.Context(), id); err == nil {
				t.Fatal("activation succeeded")
			}
			b.wantDisk(one)
			if name == "reload fails" {
				// networkd may still run the new files, so the generation stays pending for the timer.
				if b.pointers().Pending == nil {
					t.Fatal("activation gave the generation up although networkd was never reloaded with the old files")
				}
				b.net.fail = ""
				if err := b.timerFires(id); err != nil {
					t.Fatal(err)
				}
				b.wantPointers(1, 0, 0, 1)
				// The rollback that completes it records why the apply failed, not a missed confirmation (#604).
				if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(activateFailed) {
					t.Fatalf("state = %+v", g.State)
				}
				return
			}
			b.wantPointers(1, 0, 0, 1)
			if g := b.read(id); g.State.State != Failed || g.Reason == nil {
				t.Fatalf("state = %+v", g.State)
			}
		})
	}
}

// Only the timer's rollback of an activation that could not restore what ran before takes its reason: one asked for
// says it was asked for (#604).
func TestAskedRollbackOfAnUnrestoredActivationKeepsItsReason(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.r.VerifyWait = 60 * time.Millisecond
	id := b.gen(two)
	b.r.failAt = func(step string) error {
		if step == "activate:pointers-pending" {
			b.net.fail = "networkctl reload"
		}
		return nil
	}
	if err := b.r.Activate(t.Context(), id); err == nil || b.pointers().Pending == nil {
		t.Fatalf("activate = %v, pointers %+v", err, b.pointers())
	}
	b.net.fail = ""
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(ReasonRequested) {
		t.Fatalf("state = %+v", g.State)
	}
}

func TestActivateRefusals(t *testing.T) {
	b := newBench(t)
	b.live(one)
	first, second := b.gen(two), b.gen(one)
	if err := b.r.Activate(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	before := len(b.net.argv)
	if err := b.r.Activate(t.Context(), second); !errors.Is(err, ErrWrongState) {
		t.Fatalf("second pending: %v", err)
	}
	if err := b.r.Rollback(t.Context(), first, "requested"); err != nil {
		t.Fatal(err)
	}
	before = len(b.net.argv)
	if err := b.r.Activate(t.Context(), first); !errors.Is(err, ErrWrongState) {
		t.Fatalf("reuse: %v", err)
	}
	if len(b.net.argv) != before {
		t.Fatalf("a refused activation ran %q", b.net.argv[before:])
	}
	b.wantDisk(one)

	corrupt := b.gen(two)
	writeFile(t, filepath.Join(b.dir, itoa(corrupt), "files", storedName(netDir+"50-andaru-vl0.network")), "evil")
	if err := b.r.Activate(t.Context(), corrupt); err == nil || errors.Is(err, ErrWrongState) {
		t.Fatalf("corrupt generation: %v", err)
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
}

func TestRollbackRestoresPreviousAndDeletesDevices(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
	if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(ReasonDeadline) {
		t.Fatalf("state = %+v", g.State)
	}
	if b.net.ran("networkctl delete vl0") != 1 || b.net.ran("networkctl delete eth0") != 0 {
		t.Fatalf("argv = %q", b.net.argv)
	}
}

// A parent port holds one VLAN device per tag, so a device the new generation drops goes before networkd reads the
// files of the one that takes its tag over, on the way there and back (#614).
func TestADroppedDeviceGoesBeforeTheReload(t *testing.T) {
	b := newBench(t)
	b.live(two)
	renamed := strings.NewReplacer("vl0", "vl1")
	id := b.gen(map[string]string{"50-andaru-eth0.network": renamed.Replace(uplinkStatic), "50-andaru-vl1.netdev": renamed.Replace(vlanDevice), "50-andaru-vl1.network": renamed.Replace(vlanNetwork)})
	b.net.argv = nil
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if del, reload := b.index("networkctl delete vl0"), b.index("networkctl reload"); del < 0 || del > reload || b.net.devices["vl0"] || !b.net.devices["vl1"] {
		t.Fatalf("devices %v, argv = %q", b.net.devices, b.net.argv)
	}
	b.net.argv = nil
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	if del, reload := b.index("networkctl delete vl1"), b.index("networkctl reload"); del < 0 || del > reload || b.net.devices["vl1"] || !b.net.devices["vl0"] {
		t.Fatalf("rolled back: devices %v, argv = %q", b.net.devices, b.net.argv)
	}
}

func TestRollbackStaysPendingUntilNetworkdReloads(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	// Files on disk are not what networkd runs: until the reload succeeds the unconfirmed configuration is still live.
	b.net.fail = "networkctl reload"
	if err := b.timerFires(id); err == nil {
		t.Fatal("rollback reported success although networkd still runs the unconfirmed configuration")
	}
	b.wantDisk(one)
	if b.pointers().Pending == nil {
		t.Fatal("the rollback gave up; the timer's retry would find nothing to do")
	}
	b.net.fail = ""
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
	if g := b.read(id); g.State.State != RolledBack {
		t.Fatalf("state = %+v", g.State)
	}
}

func TestRollbackIsNoOpUnlessPending(t *testing.T) {
	b := newBench(t)
	b.live(one)
	rolled := b.gen(two)
	if err := b.r.Activate(t.Context(), rolled); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Rollback(t.Context(), rolled, "requested"); err != nil {
		t.Fatal(err)
	}
	never := b.gen(two)
	before := len(b.net.argv)
	for _, id := range []int{1, rolled, never, 99} {
		if err := b.timerFires(id); !errors.Is(err, ErrWrongState) {
			t.Fatalf("rollback %d: %v", id, err)
		}
	}
	if len(b.net.argv) != before {
		t.Fatalf("a refused rollback ran %q", b.net.argv[before:])
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
}

func TestRollbackFallsBack(t *testing.T) {
	b := newBench(t)
	b.live(one)
	lkg := b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	p := b.pointers()
	p.LastKnownGood = &lkg
	if err := writeJSON(filepath.Join(b.dir, "pointers.json"), p); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.dir, "1", "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(ReasonDeadlineLastKnownGood) {
		t.Fatalf("state = %+v", g.State)
	}
	if p := b.pointers(); deref(p.Live) != lkg || p.Pending != nil {
		t.Fatalf("pointers = %+v", p)
	}
}

// An apply killed before it went live leaves the live pointer on the previous generation: when that record cannot be
// read, the rollback still reaches last-known-good (#592).
func TestRollbackPastAnUnreadableLiveRecord(t *testing.T) {
	b := newBench(t)
	b.live(one)
	root := os.Geteuid() == 0 // only root holds the authorization store
	var initial authz.State
	if root {
		initial = initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
	}
	other := strings.Repeat("c", 64)
	lkg := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: other, ConfirmTimeoutSeconds: 120}, map[string]string{"50-andaru-eth0.network": uplinkStatic})
	id := b.gen(two)
	killed := errors.New("killed")
	step := "activate:state-awaiting"
	b.r.failAt = func(at string) error {
		if at == step {
			return killed
		}
		return nil
	}
	if err := b.r.Activate(t.Context(), id); !errors.Is(err, killed) {
		t.Fatalf("activate = %v", err)
	}
	p := b.pointers()
	p.LastKnownGood = &lkg
	if err := writeJSON(filepath.Join(b.dir, "pointers.json"), p); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.dir, "1", "manifest.json"), "{")
	// A kill before the pointers move leaves the authorization on what was restored: the live digest is unknown.
	step = "rollback:pointers"
	if err := b.timerFires(id); !errors.Is(err, killed) {
		t.Fatalf("rollback = %v", err)
	}
	if root {
		if state := authorizationState(t, b.r.StateDir); state.LiveDigest != other || state.AuthorizationEpoch != initial.AuthorizationEpoch+1 {
			t.Fatalf("killed rollback's authorization state = %+v", state)
		}
	}
	b.r.failAt = nil
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	if p := b.pointers(); deref(p.Live) != lkg || p.Pending != nil {
		t.Fatalf("pointers = %+v", p)
	}
	if root {
		if state := authorizationState(t, b.r.StateDir); state.LiveDigest != other || state.AuthorizationEpoch != initial.AuthorizationEpoch+1 {
			t.Fatalf("rolled-back authorization state = %+v", state)
		}
	}
}

func TestRollbackWithNothingUsableLeavesFiles(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.dir, "1", "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
	if err := b.timerFires(id); err == nil {
		t.Fatal("rollback reported success with nothing to restore")
	}
	// Removing the files would take the host off the network; what runs now at least works.
	b.wantDisk(two)
	if g := b.read(id); g.State.State != Failed || b.pointers().Pending != nil {
		t.Fatalf("state = %+v, pointers = %+v", g.State, b.pointers())
	}
}

// A rollback with nothing to restore whose Failed state cannot be written never reads as rolled back: the generation
// stays pending, so the endpoint and the timer see that nothing was undone.
func TestRollbackWithNothingUsableNeverReadsRolledBack(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.dir, "1", "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
	killed := errors.New("killed")
	b.r.failAt = func(at string) error {
		if at == "rollback:state-failed" {
			return killed
		}
		return nil
	}
	if err := b.r.Rollback(t.Context(), id, "requested"); !errors.Is(err, killed) {
		t.Fatalf("rollback = %v", err)
	}
	if g := b.read(id); g.State.State == RolledBack || b.pointers().Pending == nil {
		t.Fatalf("state = %+v, pointers = %+v", g.State, b.pointers())
	}
	b.r.failAt = nil
	if err := b.timerFires(id); err == nil {
		t.Fatal("rollback reported success with nothing to restore")
	}
	if g := b.read(id); g.State.State != Failed || b.pointers().Pending != nil {
		t.Fatalf("state = %+v, pointers = %+v", g.State, b.pointers())
	}
}

func TestFirstApplyWithoutBaselineRollsBackToNothing(t *testing.T) {
	b := newBench(t)
	writeFile(t, filepath.Join(b.net.root, netDir, "10-other.network"), "[Match]\nName=eth9\n")
	b.net.apply()
	id := b.gen(one)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(map[string]string{"10-other.network": "[Match]\nName=eth9\n"})
	b.wantPointers(0, 0, 0, 0)
	if g := b.read(id); g.State.State != RolledBack {
		t.Fatalf("state = %+v", g.State)
	}
}

func TestKillPoints(t *testing.T) {
	for _, step := range []string{
		"activate:state-activating", "activate:pointers-pending", "activate:state-awaiting", "activate:pointers-live",
		"rollback:pointers", "rollback:state",
	} {
		t.Run(step, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			id := b.gen(two)
			killed := errors.New("killed")
			b.r.failAt = func(at string) error {
				if at == step {
					return killed
				}
				return nil
			}
			err := b.r.Activate(t.Context(), id)
			if err == nil {
				err = b.r.Rollback(t.Context(), id, "requested")
			}
			if !errors.Is(err, killed) {
				t.Fatalf("the kill point was never reached: %v", err)
			}
			// The timer fires later, with nothing left of the killed process.
			b.r.failAt = nil
			if err := b.timerFires(id); err != nil && !errors.Is(err, ErrWrongState) {
				t.Fatal(err)
			}
			b.wantDisk(one)
			b.wantPointers(1, 0, 0, 1)
			if g := b.read(id); g.State.State != Failed && g.State.State != RolledBack {
				t.Fatalf("state = %+v", g.State)
			}
		})
	}
}

func authorizationState(t *testing.T, stateDir string) authz.State {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("authorization state requires root")
	}
	lock, err := authz.Acquire(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	state, err := lock.Read()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func initializeAuthorization(t *testing.T, stateDir, digest string) authz.State {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("authorization state requires root")
	}
	lock, err := authz.Acquire(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	state, err := lock.Advance(digest)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestAuthorizationEpochAdvancesAcrossActivationRollback(t *testing.T) {
	b := newBench(t)
	b.live(one)
	live := b.read(1).AuthorizationDigest
	initial := initializeAuthorization(t, b.r.StateDir, live)
	changed := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	id := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: changed, ConfirmTimeoutSeconds: 120}, two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if state := authorizationState(t, b.r.StateDir); state.LiveDigest != changed || state.AuthorizationEpoch != initial.AuthorizationEpoch+1 {
		t.Fatalf("activated authorization state = %+v", state)
	}
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if state := authorizationState(t, b.r.StateDir); state.LiveDigest != live || state.AuthorizationEpoch != initial.AuthorizationEpoch+2 {
		t.Fatalf("rolled-back authorization state = %+v", state)
	}
}

func TestUnchangedAuthorizationDigestDoesNotAdvanceEpoch(t *testing.T) {
	b := newBench(t)
	b.live(one)
	live := b.read(1).AuthorizationDigest
	initial := initializeAuthorization(t, b.r.StateDir, live)
	id := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: live, ConfirmTimeoutSeconds: 120}, two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if state := authorizationState(t, b.r.StateDir); state != initial {
		t.Fatalf("unchanged digest churned authorization state: got %+v want %+v", state, initial)
	}
}

func TestFailedAuthorizationPublicationRestoresPriorDigest(t *testing.T) {
	b := newBench(t)
	b.live(one)
	live := b.read(1).AuthorizationDigest
	initial := initializeAuthorization(t, b.r.StateDir, live)
	changed := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	id := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: changed, ConfirmTimeoutSeconds: 120}, two)
	b.r.failAt = func(step string) error {
		if step == "activate:pointers-live" {
			return errors.New("killed after authorization publication")
		}
		return nil
	}
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("activation survived live-pointer failure")
	}
	if state := authorizationState(t, b.r.StateDir); state.LiveDigest != live || state.AuthorizationEpoch != initial.AuthorizationEpoch+2 {
		t.Fatalf("failed activation state = %+v", state)
	}
}

// A directory sync that fails after the live pointer's rename leaves the generation live: its digest stays (#596).
func TestLivePointerSyncFailureKeepsTheNewDigest(t *testing.T) {
	b := newBench(t)
	b.live(one)
	live := b.read(1).AuthorizationDigest
	initializeAuthorization(t, b.r.StateDir, live)
	changed := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	id := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: changed, ConfirmTimeoutSeconds: 120}, two)
	b.r.failAt = func(step string) error {
		if step != "activate:pointers-live" {
			return nil
		}
		p := b.pointers()
		p.Live = &id
		if err := writeJSON(filepath.Join(b.dir, "pointers.json"), p); err != nil {
			t.Fatal(err)
		}
		return errors.New("sync the directory: input/output error")
	}
	// It runs live, awaiting confirmation: the apply did not fail.
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.wantPointers(1, 0, id, id)
	if state := authorizationState(t, b.r.StateDir); state.LiveDigest != changed {
		t.Fatalf("authorization state = %+v, want the live generation's digest", state)
	}
}

// The same holds for a rollback: pointers that landed name what was restored, whose digest stays (#596).
func TestRollbackPointerSyncFailureKeepsTheRestoredDigest(t *testing.T) {
	b := newBench(t)
	b.live(one)
	live := b.read(1).AuthorizationDigest
	initializeAuthorization(t, b.r.StateDir, live)
	changed := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	id := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: changed, ConfirmTimeoutSeconds: 120}, two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.r.failAt = func(step string) error {
		if step != "rollback:pointers" {
			return nil
		}
		p := b.pointers()
		p.Pending, p.Live = nil, p.Confirmed
		if err := writeJSON(filepath.Join(b.dir, "pointers.json"), p); err != nil {
			t.Fatal(err)
		}
		return errors.New("sync the directory: input/output error")
	}
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	if g := b.read(id); g.State.State != RolledBack {
		t.Fatalf("state = %+v", g.State)
	}
	b.wantPointers(1, 0, 0, 1)
	if state := authorizationState(t, b.r.StateDir); state.LiveDigest != live {
		t.Fatalf("authorization state = %+v, want the restored generation's digest", state)
	}
}

// A pointers file the failed write left missing is no landed rollback to no generation, whose pointers are all empty.
func TestMissingPointersAreNotALandedRollback(t *testing.T) {
	b := newBench(t)
	b.net.apply()
	id := b.gen(one)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.r.failAt = func(step string) error {
		if step != "rollback:pointers" {
			return nil
		}
		if err := os.Remove(filepath.Join(b.dir, "pointers.json")); err != nil {
			t.Fatal(err)
		}
		return errors.New("sync the directory: input/output error")
	}
	if err := b.timerFires(id); err == nil {
		t.Fatal("a missing pointers file passed for a landed rollback")
	}
	// Read synthesizes a rollback for a generation no longer pending: the record itself must not claim one.
	if data, _ := os.ReadFile(filepath.Join(b.dir, itoa(id), "state.json")); strings.Contains(string(data), string(RolledBack)) {
		t.Fatalf("state.json = %s", data)
	}
}

func TestLockSerialises(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	held, err := os.OpenFile(filepath.Join(b.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	b.r.LockWait = 150 * time.Millisecond
	if err := b.r.Activate(t.Context(), id); err == nil || errors.Is(err, ErrWrongState) {
		t.Fatalf("activation ran while another verb held the lock: %v", err)
	}
	b.wantDisk(one)
	if len(b.net.argv) != 0 {
		t.Fatalf("argv = %q", b.net.argv)
	}
}

func TestPlaceWritesBeforeItRemoves(t *testing.T) {
	b := newBench(t)
	b.live(one)
	renamed := map[string]string{"50-andaru-ens18.network": uplinkDHCP}
	id := b.gen(renamed)
	killed := errors.New("killed")
	b.r.failAt = func(step string) error {
		if step == "place:remove" {
			return killed
		}
		return nil
	}
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("the kill point was never reached")
	}
	// A networkd restart at this instant must still find a complete configuration.
	if got := b.net.netFiles(); got["50-andaru-eth0.network"] == "" {
		t.Fatalf("the old file was removed before the new set was complete: %v", got)
	}
}

func TestConfirmRepairsLivePointer(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	b.r.failAt = func(step string) error {
		if step == "activate:pointers-live" {
			return errors.New("killed")
		}
		return nil
	}
	_ = b.r.Activate(t.Context(), id)
	b.r.failAt = nil
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	// A stale live pointer would make the next apply replace the wrong files.
	b.wantPointers(id, 1, 0, id)
}

// timerFires is the rollback timer running after the confirmation deadline.
func (b *bench) timerFires(id int) error {
	b.pass(10 * time.Minute)
	return b.r.Rollback(b.t.Context(), id, "deadline")
}

// fixedUptime is a monotonic clock on which no time passes: a confirmation window never ends by it.
func fixedUptime() (Instant, error) { return Instant{Boot: "boot-1", Since: time.Minute}, nil }

// pass lets d go by on both clocks; a step of the wall clock moves b.now alone.
func (b *bench) pass(d time.Duration) {
	b.now = b.now.Add(d)
	b.uptime.Since += d
}

const uplinkDNS = uplinkStatic + "DNS=192.0.2.53\nDNS=2001:db8::53\n"

func TestActivateVerifiesDNS(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDNS})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("resolvectl dns") == 0 {
		t.Fatalf("the declared servers were never checked: %q", b.net.argv)
	}
}

func TestActivateFailsOnWrongDNS(t *testing.T) {
	for name, breakIt := range map[string]func(*fakeNetworkd){
		// Leftover DHCP servers mean the change did not take effect.
		"superset":        func(f *fakeNetworkd) { f.editDNS = func(s []string) []string { return append(s, "10.0.0.1") } },
		"subset":          func(f *fakeNetworkd) { f.editDNS = func(s []string) []string { return s[:1] } },
		"other order":     func(f *fakeNetworkd) { f.editDNS = func(s []string) []string { return []string{s[1], s[0]} } },
		"resolved silent": func(f *fakeNetworkd) { f.fail = "resolvectl" },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			b.r.VerifyWait = 60 * time.Millisecond
			breakIt(b.net)
			id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDNS})
			if err := b.r.Activate(t.Context(), id); err == nil {
				t.Fatal("activation succeeded although resolved does not have the declared servers")
			}
			b.wantDisk(one)
			b.wantPointers(1, 0, 0, 1)
		})
	}
}

func TestDNSCheckSkipped(t *testing.T) {
	b := newBench(t)
	b.live(one)
	// A default Debian install: resolv.conf is a plain file nobody rewrites.
	resolv := filepath.Join(b.net.root, "etc/resolv.conf")
	if err := os.Remove(resolv); err != nil {
		t.Fatal(err)
	}
	writeFile(t, resolv, "nameserver 192.0.2.53\n")
	b.net.fail = "resolvectl"
	if err := b.r.Activate(t.Context(), b.gen(map[string]string{"50-andaru-eth0.network": uplinkDNS})); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("resolvectl") != 0 {
		t.Fatalf("resolved was asked although it does not manage resolv.conf: %q", b.net.argv)
	}

	b = newBench(t)
	b.live(one)
	b.net.fail = "resolvectl"
	if err := b.r.Activate(t.Context(), b.gen(two)); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("resolvectl") != 0 {
		t.Fatalf("resolved was asked about a generation that declares no DNS: %q", b.net.argv)
	}
}

func TestDNSCheckIgnoresFilesThatDeclareNone(t *testing.T) {
	b := newBench(t)
	b.net.devices["eth1"] = true
	b.live(one)
	// eth1 keeps DHCP-offered servers; only the file that declares DNS is held to its list.
	b.net.editDNS = nil
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDNS, "50-andaru-eth1.network": "[Match]\nName=eth1\n\n[Network]\nDHCP=ipv4\n"})
	b.net.offered = map[string][]string{"eth1": {"10.0.0.53"}}
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func TestObserveWithoutNetworkd(t *testing.T) {
	b := newBench(t)
	b.net.stopped = true
	o, err := b.r.observe(context.Background(), false)
	if err != nil || len(o.managed) != 0 {
		t.Fatalf("observation %+v, %v", o, err)
	}
	// systemd that does not answer says nothing of networkd: no links managed would drop every IPv4 obligation (#592).
	b.net.stopped, b.net.fail = false, "systemctl is-active systemd-networkd.service"
	if o, err = b.r.observe(context.Background(), false); err == nil {
		t.Fatalf("observation %+v without systemd's answer", o)
	}
}

// A default route on a link without carrier reaches nothing: the one a link with carrier holds is the apply's to keep,
// wherever ip lists it (#592).
func TestObservePrefersARouteWithCarrier(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.net.devices["eth1"], b.net.noCarrier, b.net.firstRoute = true, map[string]bool{"eth1": true}, "eth1"
	o, err := b.r.observe(t.Context(), false)
	if err != nil || !slices.Equal(o.routes, []string{"eth1", "eth0"}) {
		t.Fatalf("routes %q, %v", o.routes, err)
	}
	if _, routes := o.connected(); !slices.Equal(routes, []string{"eth0"}) {
		t.Fatalf("routes held = %q, want the one over eth0", routes)
	}
	// Only a route over a link with carrier meets the obligation after a change (#596).
	o.routes = []string{"eth1"}
	if o.routed() {
		t.Fatal("a route over the unplugged eth1 counted")
	}
}

// Only a default route over a link with carrier meets the route obligation (#596).
func TestUnmetRefusesARouteWithoutCarrier(t *testing.T) {
	o := observation{links: []host.LinkStatus{{Name: "eth0", Flags: []string{"NO-CARRIER", "UP"}}}, routes: []string{"eth0"}}
	if reason := o.unmet(nil, nil, true, nil); reason == nil || reason.Key != verifyRouteGone {
		t.Fatalf("unmet = %v, want %q", reason, verifyRouteGone)
	}
}

// A multipath default route lists its links under nexthops, without a dev of its own (#596).
func TestObserveReadsMultipathRoutes(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.net.multipath = true
	o, err := b.r.observe(t.Context(), false)
	if err != nil || !slices.Equal(o.routes, []string{"eth0", "eth1"}) {
		t.Fatalf("routes %q, %v", o.routes, err)
	}
}

// A networkd starting or stopping is not stopped: its links are not unmanaged, and observe says it cannot tell (#596).
func TestObserveWhileNetworkdRestarts(t *testing.T) {
	for _, state := range []string{"activating", "deactivating"} {
		b := newBench(t)
		b.net.networkdState = state
		if o, err := b.r.observe(t.Context(), false); err == nil {
			t.Fatalf("observation %+v while networkd is %s", o, state)
		}
	}
	// An apply is refused before it changes anything.
	b := newBench(t)
	b.live(one)
	b.net.networkdState = "activating"
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("an apply took networkd starting for a baseline")
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
}

// Every default route on a link with carrier the apply keeps holds it to one: a first route on a link the new set
// leaves out does not drop the obligation the second one, over eth0, gives (#596).
func TestActivateHoldsASecondDefaultRoute(t *testing.T) {
	b := newBench(t)
	b.net.devices["eth1"], b.net.factory, b.net.leaseRoute, b.net.firstRoute = true, true, true, "eth1"
	b.live(one)
	id := b.gen(map[string]string{"50-andaru-eth0.network": "[Match]\nName=eth0\n\n[Network]\nAddress=192.168.1.1/24\n"})
	if err := b.r.Activate(t.Context(), id); err == nil || !strings.Contains(err.Error(), "the IPv4 default route is gone") {
		t.Fatalf("activate = %v", err)
	}
}

// A tunnel that holds the only default route may be removed when the new set gives none: the route goes with it
// (#603). A set that gives one must still bring it, as an OpenVPN client that takes its server's routes may.
func TestRemovedTunnelTakesItsDefaultRoute(t *testing.T) {
	static := "[Match]\nName=eth0\n\n[Network]\nAddress=192.168.1.1/24\n"
	client := func(conf string) map[string]string {
		return map[string]string{
			"50-andaru-eth0.network": static, ovpnConf: conf,
			ovpnUnitPath:              "[Service]\nExecStart=/usr/sbin/openvpn --config " + ovpnConf + "\n",
			"50-andaru-ovpn0.network": "[Match]\nName=ovpn0\n\n[Network]\nKeepConfiguration=yes\n",
		}
	}
	for name, c := range map[string]struct {
		next map[string]string
		want string
	}{
		"no route next":                 {map[string]string{"50-andaru-eth0.network": static}, ""},
		"a gateway next":                {map[string]string{"50-andaru-eth0.network": static + "Gateway=192.168.1.254\n"}, "the IPv4 default route is gone"},
		"a client taking routes next":   {client("client\ndev ovpn0\n"), "the IPv4 default route is gone"},
		"a client refusing routes next": {client("client\ndev ovpn0\nroute-nopull\n"), ""},
	} {
		// In a bubble, so the failing case's route wait passes on the fake clock.
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t)
				b.r.networkGID = func() (int, error) { return 998, nil }
				b.net.tunnelRoute = "wg0"
				files := maps.Clone(withWireGuard)
				files["50-andaru-eth0.network"] = static
				b.live(files)
				if got, err := b.r.observe(t.Context(), false); err != nil || !slices.Equal(got.routes, []string{"wg0"}) {
					t.Fatalf("routes before = %v %v", got.routes, err)
				}
				id := b.gen(c.next)
				err := b.r.Activate(t.Context(), id)
				if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Fatalf("activate = %v, want %q", err, c.want)
				}
			})
		})
	}
}

// An advertised DNS server is the clients' resolver, not the host's: only [Network] DNS= lines bind the host.
func TestDeclaredDNSReadsOnlyTheHostsServers(t *testing.T) {
	got := DeclaredDNS([]byte("[Network]\nDNS=192.0.2.53\nIPv6SendRA=yes\n\n[IPv6SendRA]\nEmitDNS=yes\nDNS=fd00:beef:1::1\n"))
	if len(got) != 1 || got[0].String() != "192.0.2.53" {
		t.Fatalf("declared = %v", got)
	}
}

// The install seed's first apply leaves the WAN, which the factory network gave a lease and the default route, to the
// catch-all: it goes down on purpose and the apply awaits confirmation (#454). Any other link that loses its address
// still fails the apply: one with a file of its own in the new set, or one a generation ran before.
func TestActivateSeedLeavesFactoryLinkOut(t *testing.T) {
	lan := "[Match]\nName=eth1\n\n[Network]\nAddress=192.168.1.1/24\n"
	down := "[Match]\nName=eth0\n\n[Link]\nActivationPolicy=down\n"
	for name, c := range map[string]struct {
		live  bool // eth0 runs on a generation's file rather than the factory network
		files map[string]string
		want  string // the failure, or "" for an apply that awaits confirmation
	}{
		"factory link left out": {false, map[string]string{"50-andaru-eth1.network": lan, "51-andaru-unclassified.network": down}, ""},
		// A kept LAN on a bridge, a bond or a VLAN, whose port had a lease of another DHCP server there (#688).
		"factory link into a bridge":          {false, map[string]string{"50-andaru-eth0.network": "[Match]\nName=eth0\n\n[Network]\nBridge=br0\n", "50-andaru-eth1.network": lan}, ""},
		"factory link into a bond":            {false, map[string]string{"50-andaru-eth0.network": "[Match]\nName=eth0\n\n[Network]\nBond=bond0\n", "50-andaru-eth1.network": lan}, ""},
		"factory link under a VLAN":           {false, map[string]string{"50-andaru-eth0.network": "[Match]\nName=eth0\n\n[Network]\nVLAN=vl0\n", "50-andaru-eth1.network": lan}, ""},
		"factory link with DHCP over a VLAN":  {false, map[string]string{"50-andaru-eth0.network": "[Match]\nName=eth0\n\n[Network]\nVLAN=vl0\nDHCP=ipv4\n", "50-andaru-eth1.network": lan}, "eth0 lost its IPv4 address"},
		"generation's link into a bridge":     {true, map[string]string{"50-andaru-eth0.network": "[Match]\nName=eth0\n\n[Network]\nBridge=br0\n", "50-andaru-eth1.network": lan}, "eth0 lost its IPv4 address"},
		"factory link with a file of its own": {false, map[string]string{"50-andaru-eth0.network": down, "50-andaru-eth1.network": lan}, "eth0 lost its IPv4 address"},
		"generation's link left out":          {true, map[string]string{"50-andaru-eth1.network": lan, "51-andaru-unclassified.network": down}, "eth0 lost its IPv4 address"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.net.devices["eth1"], b.net.factory = true, !c.live
			if c.live {
				b.live(one)
			} else {
				b.net.apply()
			}
			b.net.noLease = true // the lease eth0 had does not come back
			id := b.gen(c.files)
			err := b.r.Activate(t.Context(), id)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if g := b.read(id); g.State.State != Awaiting {
					t.Fatalf("state = %+v", g.State)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("activate = %v, want %q", err, c.want)
			}
		})
	}
}

// The default route of a link left out on purpose is not waited for either, though the new set asks for one elsewhere:
// its uplink may have no cable yet.
func TestActivateSeedLeavesFactoryLinksRouteOut(t *testing.T) {
	b := newBench(t)
	b.net.devices["eth1"], b.net.devices["eth2"], b.net.factory, b.net.noLease = true, true, true, true
	b.net.noCarrier = map[string]bool{"eth2": true}
	b.net.apply()
	id := b.gen(map[string]string{
		"50-andaru-eth1.network":         "[Match]\nName=eth1\n\n[Network]\nAddress=192.168.1.1/24\n",
		"50-andaru-eth2.network":         "[Match]\nName=eth2\n\n[Network]\nDHCP=ipv4\n",
		"51-andaru-unclassified.network": "[Match]\nName=eth0\n\n[Link]\nActivationPolicy=down\n",
	})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

// The install seed's first apply makes the management port static, with no gateway, where the factory network had taken
// a lease and the default route: the route goes on purpose and the apply awaits confirmation (#559). The route is
// still waited for when the new set gives one, or when a generation ran the link before.
func TestActivateSeedDropsFactoryDefaultRoute(t *testing.T) {
	static := "[Match]\nName=eth0\n\n[Network]\nAddress=192.168.1.1/24\n"
	for name, c := range map[string]struct {
		live  bool // eth0 runs on a generation's file rather than the factory network
		files map[string]string
		want  string
	}{
		"factory route":                 {false, map[string]string{"50-andaru-eth0.network": static}, ""},
		"factory route, a gateway next": {false, map[string]string{"50-andaru-eth0.network": static + "Gateway=192.168.1.254\n"}, "the IPv4 default route is gone"},
		"factory route, a route next":   {false, map[string]string{"50-andaru-eth0.network": static + "\n[Route]\nDestination=0.0.0.0/0\nGateway=192.168.1.254\n"}, "the IPv4 default route is gone"},
		"factory route, a lease next":   {false, map[string]string{"50-andaru-eth0.network": static, "50-andaru-eth1.network": "[Match]\nName=eth1\n\n[Network]\nDHCP=ipv4\n"}, "the IPv4 default route is gone"},
		"generation's route":            {true, map[string]string{"50-andaru-eth0.network": static}, "the IPv4 default route is gone"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.net.devices["eth1"], b.net.factory, b.net.leaseRoute = true, !c.live, true
			if c.live {
				b.live(one)
			} else {
				b.net.apply()
			}
			id := b.gen(c.files)
			err := b.r.Activate(t.Context(), id)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if g := b.read(id); g.State.State != Awaiting {
					t.Fatalf("state = %+v", g.State)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("activate = %v, want %q", err, c.want)
			}
		})
	}
}
