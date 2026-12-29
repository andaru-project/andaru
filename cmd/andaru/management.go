package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/render"
)

// managementState is what management reads through the engine: the saved version it read, the management segment,
// its link, every link (no two hold the same port) and the segment's DHCP entry, each with the version a replace must
// name.
type managementState struct {
	Saved   config.Version
	Segment config.ObjectView
	Link    *config.ObjectView // nil for an unbound segment
	Links   []config.ObjectView
	DHCP    *config.ObjectView
}

func objectMap(v config.ObjectView) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(v.Value, &m) // the engine's envelope check accepted it as an object
	return m
}

// mac is the port the management link is bound to.
func (s managementState) mac() string {
	if s.Link == nil {
		return ""
	}
	mac, _ := objectMap(*s.Link)["permanentMac"].(string)
	return mac
}

// ipv4 is the management segment's IPv4 addressing.
func (s managementState) ipv4() map[string]any {
	addressing, _ := objectMap(s.Segment)["addressing"].(map[string]any)
	ipv4, _ := addressing["ipv4"].(map[string]any)
	return ipv4
}

// address is the management segment's static IPv4 address, the one the box is reached on; none when it has none or
// several, which the web interface changes.
func (s managementState) address() netip.Prefix {
	ipv4 := s.ipv4()
	addresses, _ := ipv4["addresses"].([]any)
	if ipv4["mode"] != string(render.IPv4Static) || len(addresses) != 1 {
		return netip.Prefix{}
	}
	first, _ := addresses[0].(string)
	p, _ := netip.ParsePrefix(first)
	return p
}

// managementChanges is the batch that binds the management link to the port mac and gives the segment address as its
// one static IPv4 address; dhcp, when not nil, becomes the segment's DHCP entry's one range, or deletes the entry when
// off. It is refused if anything was saved since s was read. The engine validates the result as any save.
func managementChanges(s managementState, mac string, address netip.Prefix, dhcp *config.ManagementDHCP) (config.Changes, error) {
	var ops []config.Operation
	replace := func(collection config.Collection, v config.ObjectView, value map[string]any) {
		raw, _ := json.Marshal(value) // decoded from JSON, so it encodes
		id, _ := value["id"].(string)
		version := v.Version
		ops = append(ops, config.Operation{Op: config.OpReplace, Collection: collection, ID: id, ExpectedVersion: &version, Value: raw})
	}
	if !strings.EqualFold(mac, s.mac()) {
		if s.Link == nil {
			return config.Changes{}, errors.New("the management segment has no link here; change its port in the web interface")
		}
		link := objectMap(*s.Link)
		if link["kind"] != string(render.LinkEthernet) {
			return config.Changes{}, fmt.Errorf("the management segment is on a %v link; change its ports in the web interface", link["kind"])
		}
		for _, other := range s.Links {
			if m, _ := objectMap(other)["permanentMac"].(string); strings.EqualFold(m, mac) {
				return config.Changes{}, fmt.Errorf("that port is the link %v; change it in the web interface", objectMap(other)["name"])
			}
		}
		link["permanentMac"] = mac
		replace(config.CollectionLinks, *s.Link, link)
	}
	if address != s.address() {
		if addresses, _ := s.ipv4()["addresses"].([]any); s.ipv4()["mode"] == string(render.IPv4Static) && len(addresses) > 1 {
			return config.Changes{}, errors.New("the management segment has several addresses; change them in the web interface")
		}
		segment := objectMap(s.Segment)
		addressing, _ := segment["addressing"].(map[string]any)
		ipv4 := map[string]any{"mode": string(render.IPv4Static)}
		if old := s.ipv4(); old["mode"] == string(render.IPv4Static) {
			ipv4 = old // the gateway stays: the engine refuses one the new subnet no longer takes
		}
		ipv4["addresses"] = []any{address.String()}
		if addressing == nil {
			addressing = map[string]any{"ipv6": map[string]any{"mode": string(render.IPv6None)}}
		}
		addressing["ipv4"] = ipv4
		segment["addressing"] = addressing
		replace(config.CollectionSegments, s.Segment, segment)
	}
	if dhcp != nil && s.DHCP != nil {
		entry := objectMap(*s.DHCP)
		if !dhcp.Enabled {
			version := s.DHCP.Version
			id, _ := entry["id"].(string)
			ops = append(ops, config.Operation{Op: config.OpDelete, Collection: config.CollectionDHCP, ID: id, ExpectedVersion: &version})
		} else {
			entry["ranges"] = []any{map[string]any{"first": dhcp.First, "last": dhcp.Last}}
			replace(config.CollectionDHCP, *s.DHCP, entry)
		}
	}
	if len(ops) == 0 {
		return config.Changes{}, nil
	}
	saved := s.Saved
	return config.Changes{ExpectedSavedVersion: &saved, Operations: ops}, nil
}

// asksDHCP reports whether the DHCP entry's range must follow address: into another subnet, or off an address one of
// its ranges now holds.
func asksDHCP(s managementState, address netip.Prefix) bool {
	if s.DHCP == nil || address == s.address() {
		return false
	}
	if address.Masked() != s.address().Masked() {
		return true
	}
	ranges, _ := objectMap(*s.DHCP)["ranges"].([]any)
	for _, r := range ranges {
		m, _ := r.(map[string]any)
		first, _ := m["first"].(string)
		last, _ := m["last"].(string)
		f, e1 := netip.ParseAddr(first)
		l, e2 := netip.ParseAddr(last)
		if e1 == nil && e2 == nil && f.Compare(address.Addr()) <= 0 && address.Addr().Compare(l) <= 0 {
			return true
		}
	}
	return false
}

// checkDHCP refuses a range the engine would: outside address's subnet, reversed, holding address, or starting or
// ending on the subnet's network or broadcast address.
func checkDHCP(address netip.Prefix, dhcp config.ManagementDHCP) error {
	if !dhcp.WellFormed() {
		return errors.New("answer a range of IPv4 addresses as first-last, or off")
	}
	if !dhcp.Enabled {
		return nil
	}
	first, last, own, subnet := netip.MustParseAddr(dhcp.First), netip.MustParseAddr(dhcp.Last), address.Addr(), address.Masked()
	edge := func(a netip.Addr) bool {
		return subnet.Bits() <= 30 && (a == subnet.Addr() || !subnet.Contains(a.Next()))
	}
	switch {
	case !subnet.Contains(first) || !subnet.Contains(last):
		return fmt.Errorf("the range must lie inside %s", subnet)
	case first.Compare(last) > 0:
		return errors.New("the range's first address must not come after its last")
	case first.Compare(own) <= 0 && own.Compare(last) <= 0:
		return fmt.Errorf("the range must not hold %s, the box's own address", own)
	case edge(first) || edge(last):
		return errors.New("the range must not start or end on the subnet's network or broadcast address")
	}
	return nil
}

// choosePort reads an answer to the port question: empty keeps current, a port in the list or not (a management
// segment on a VLAN, bridge or bond, or on no link), otherwise a port's number in the list or its name.
func choosePort(ports []host.LinkStatus, current, answer string) (host.LinkStatus, error) {
	answer = strings.TrimSpace(answer)
	for i, p := range ports {
		if answer == "" && strings.EqualFold(p.PermanentAddress, current) || answer != "" && (answer == strconv.Itoa(i+1) || answer == p.Name) {
			return p, nil
		}
	}
	if answer == "" {
		return host.LinkStatus{PermanentAddress: current}, nil
	}
	return host.LinkStatus{}, errors.New("answer a port's number or name")
}

// chooseAddress reads an answer to the address question: empty keeps current, otherwise an IPv4 address with its
// prefix length.
func chooseAddress(current netip.Prefix, answer string) (netip.Prefix, error) {
	if answer = strings.TrimSpace(answer); answer == "" && current.IsValid() {
		return current, nil
	}
	p, err := netip.ParsePrefix(answer)
	if err != nil || !p.Addr().Is4() || p.Bits() < 1 {
		return netip.Prefix{}, errors.New("answer an IPv4 address with its prefix length, such as 192.168.1.1/24")
	}
	return p, nil
}

// ctlRead runs an andaru ctl read and decodes what it prints.
func ctlRead(ctx context.Context, socket string, out any, args ...string) error {
	var body, errs bytes.Buffer
	if runCtl(ctx, socket, args, nil, &body, &errs) != 0 {
		return fmt.Errorf("andaru ctl %s: %s", strings.Join(args, " "), strings.TrimSpace(errs.String()))
	}
	return json.Unmarshal(body.Bytes(), out)
}

// readManagementState reads the management segment, its link and DHCP entry, every link and the host's ports.
func readManagementState(ctx context.Context, socket string) (managementState, []host.LinkStatus, error) {
	var s managementState
	// First, so the saved version it names guards every read after it.
	var links, dhcp config.CollectionView
	if err := ctlRead(ctx, socket, &links, "config", "list", "links"); err != nil {
		return s, nil, err
	}
	s.Saved = links.SavedVersion
	var management struct {
		Value struct {
			Segment string `json:"segment"`
		} `json:"value"`
	}
	if err := ctlRead(ctx, socket, &management, "config", "get", "management"); err != nil {
		return s, nil, err
	}
	if management.Value.Segment == "" {
		return s, nil, errors.New("no management segment is saved")
	}
	if err := ctlRead(ctx, socket, &s.Segment, "config", "get", "segments", management.Value.Segment); err != nil {
		return s, nil, err
	}
	if err := ctlRead(ctx, socket, &dhcp, "config", "list", "dhcp"); err != nil {
		return s, nil, err
	}
	link, _ := objectMap(s.Segment)["link"].(string)
	for i, l := range links.Items {
		if objectMap(l)["id"] == link {
			s.Link = &links.Items[i]
		} else {
			s.Links = append(s.Links, l)
		}
	}
	for i, d := range dhcp.Items {
		if objectMap(d)["segment"] == management.Value.Segment {
			s.DHCP = &dhcp.Items[i]
		}
	}
	var status struct {
		Items []host.LinkStatus `json:"items"`
	}
	if err := ctlRead(ctx, socket, &status, "links"); err != nil {
		return s, nil, err
	}
	var ports []host.LinkStatus
	for _, p := range status.Items {
		if host.Physical(p) {
			ports = append(ports, p)
		}
	}
	return s, ports, nil
}

// runManagement is andaru ctl management: it moves the management segment to another port, gives it another
// IPv4 address, or both, without a factory reset (#499), then saves and applies the change as factory-reset does.
func runManagement(ctx context.Context, socket string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return ctlUsageError(stderr, "management")
	}
	if resetEUID() != 0 {
		fmt.Fprintln(stderr, "andaru ctl management requires root")
		return 1
	}
	cancelled := func(err error) int {
		fmt.Fprintln(stderr, "nothing changed:", err)
		return 1
	}
	s, ports, err := readManagementState(ctx, socket)
	if err != nil {
		return cancelled(err)
	}
	current := s.mac()
	listPorts(stdout, ports, current)
	port, err := ask(ctx, stderr, "Management port, by number or name (empty keeps it): ", func(answer string) (host.LinkStatus, error) {
		return choosePort(ports, current, answer)
	})
	if err != nil {
		return cancelled(err)
	}
	address := s.address()
	if !address.IsValid() && s.ipv4()["mode"] == string(render.IPv4Static) {
		fmt.Fprintln(stdout, "The management segment has several addresses: change them in the web interface.")
	} else if address, err = askAddress(ctx, stderr, address); err != nil {
		return cancelled(err)
	}
	var dhcp *config.ManagementDHCP
	if asksDHCP(s, address) {
		chosen, err := askDHCP(ctx, stderr, config.DefaultDHCP(address), func(chosen config.ManagementDHCP) error { return checkDHCP(address, chosen) })
		if err != nil {
			return cancelled(err)
		}
		dhcp = &chosen
	}
	changes, err := managementChanges(s, port.PermanentAddress, address, dhcp)
	if err != nil {
		return cancelled(err)
	}
	if len(changes.Operations) == 0 {
		fmt.Fprintln(stdout, "nothing to change")
		return 0
	}
	where := portName(port, s)
	if address.IsValid() {
		where += " at " + address.String()
	}
	fmt.Fprintf(stdout, "The management LAN moves to %s.\n", where)
	switch {
	case dhcp != nil && dhcp.Enabled:
		fmt.Fprintf(stdout, "Its DHCP server hands out %s-%s.\n", dhcp.First, dhcp.Last)
	case dhcp != nil:
		fmt.Fprintln(stdout, "Its DHCP server is deleted, with its reservations and options.")
	}
	if err := confirmApply(ctx); err != nil {
		return cancelled(err)
	}
	if !saveAndApply(ctx, socket, changes, stderr) {
		return 1
	}
	fmt.Fprintf(stdout, "applied: the management LAN is on %s\n", where)
	return 0
}

// ask asks prompt until read takes the answer. Why read refused one goes to stderr.
func ask[T any](ctx context.Context, stderr io.Writer, prompt string, read func(answer string) (T, error)) (T, error) {
	for {
		answer, err := readTerminalLine(ctx, prompt, false)
		if err != nil {
			var none T
			return none, err
		}
		value, err := read(answer)
		if err == nil {
			return value, nil
		}
		fmt.Fprintln(stderr, err)
	}
}

// listPorts lists the ports choosePort reads an answer on, and marks the one at the address current.
func listPorts(stdout io.Writer, ports []host.LinkStatus, current string) {
	fmt.Fprintln(stdout, "Ports:")
	for i, p := range ports {
		mark := ""
		if strings.EqualFold(p.PermanentAddress, current) {
			mark = "  (management)"
		}
		fmt.Fprintf(stdout, "  %d  %-16s %s  %s%s\n", i+1, p.Name, p.PermanentAddress, p.OperState, mark)
	}
}

// askAddress asks for the management address, offering current when it is valid.
func askAddress(ctx context.Context, stderr io.Writer, current netip.Prefix) (netip.Prefix, error) {
	shown := ""
	if current.IsValid() {
		shown = " [" + current.String() + "]"
	}
	return ask(ctx, stderr, "Management address as address/prefix"+shown+": ", func(answer string) (netip.Prefix, error) {
		return chooseAddress(current, answer)
	})
}

// askDHCP asks for the management LAN's DHCP server, offering offered, until check takes the answer.
func askDHCP(ctx context.Context, stderr io.Writer, offered config.ManagementDHCP, check func(config.ManagementDHCP) error) (config.ManagementDHCP, error) {
	shown := "off"
	if offered.Enabled {
		shown = offered.First + "-" + offered.Last
	}
	return ask(ctx, stderr, "DHCP server on the management LAN: its range as first-last, or off ["+shown+"]: ", func(answer string) (config.ManagementDHCP, error) {
		chosen, err := parseDHCPAnswer(offered, answer)
		if err == nil {
			err = check(chosen)
		}
		return chosen, err
	})
}

// parseDHCPAnswer reads an answer to askDHCP's question: empty takes offered, off turns the server off, and
// first-last is a range.
func parseDHCPAnswer(offered config.ManagementDHCP, answer string) (config.ManagementDHCP, error) {
	if answer = strings.TrimSpace(answer); strings.EqualFold(answer, "off") {
		return config.ManagementDHCP{}, nil
	} else if answer == "" {
		return offered, nil
	}
	first, last, ok := strings.Cut(answer, "-")
	if !ok {
		return config.ManagementDHCP{}, errors.New("answer a range as first-last, or off")
	}
	return config.ManagementDHCP{Enabled: true, First: strings.TrimSpace(first), Last: strings.TrimSpace(last)}, nil
}

// confirmApply asks whether to save and apply.
func confirmApply(ctx context.Context) error {
	answer, err := readTerminalLine(ctx, "Save and apply? Saved changes not yet applied go live too. [y/N]: ", false)
	if err != nil {
		return err
	}
	if a := strings.TrimSpace(answer); a != "y" && a != "Y" {
		return errors.New("not confirmed")
	}
	return nil
}

// saveAndApply saves changes as one batch and applies the version saved. It says on stderr what failed, and returns
// false then.
func saveAndApply(ctx context.Context, socket string, changes config.Changes, stderr io.Writer) bool {
	failed := func(err error) bool {
		fmt.Fprintln(stderr, "nothing changed:", err)
		return false
	}
	batch, err := json.Marshal(changes)
	if err != nil {
		return failed(err)
	}
	var saved, errs bytes.Buffer
	if runCtl(ctx, socket, []string{"config", "changes"}, bytes.NewReader(batch), &saved, &errs) != 0 {
		return failed(errors.New(strings.TrimSpace(errs.String())))
	}
	var result config.SaveResult
	if err := json.Unmarshal(saved.Bytes(), &result); err != nil {
		return failed(err)
	}
	if _, err := engineApply(ctx, socket, string(result.SavedVersion)); err != nil {
		fmt.Fprintf(stderr, "saved as version %s, but its apply was not confirmed: %v\n", result.SavedVersion, err)
		return false
	}
	return true
}

// portName names the chosen port: the kernel's name and address, or the management link's name when it is kept and
// is not one of the listed ports.
func portName(p host.LinkStatus, s managementState) string {
	if p.Name != "" {
		return p.Name + " (" + p.PermanentAddress + ")"
	}
	if s.Link != nil {
		if name, _ := objectMap(*s.Link)["name"].(string); name != "" {
			return name
		}
	}
	return "its link"
}
