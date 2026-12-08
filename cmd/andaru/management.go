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
)

// managementState is what management reads through the engine: the management segment, its link, every link (no
// two hold the same port) and the segment's DHCP entry, each with the version a replace must name.
type managementState struct {
	Segment config.ObjectView
	Link    *config.ObjectView // nil for an unbound segment
	Links   []config.ObjectView
	DHCP    *config.ObjectView
}

// hostPort is a network port the kernel reports (andaru ctl links).
type hostPort struct {
	Name             string `json:"name"`
	LinkType         string `json:"linkType"`
	Kind             string `json:"kind"`
	OperState        string `json:"operState"`
	PermanentAddress string `json:"permanentAddress"`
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

// address is the management segment's first static IPv4 address, the one the box is reached on.
func (s managementState) address() netip.Prefix {
	ipv4 := s.ipv4()
	addresses, _ := ipv4["addresses"].([]any)
	if ipv4["mode"] != "static" || len(addresses) == 0 {
		return netip.Prefix{}
	}
	first, _ := addresses[0].(string)
	p, _ := netip.ParsePrefix(first)
	return p
}

// managementChanges is the batch that binds the management link to the port mac and gives the segment address as its
// first static IPv4 address, keeping the rest; dhcp, when not nil, becomes the segment's DHCP entry's one range, or
// deletes the entry when off. The engine validates the result as any save.
func managementChanges(s managementState, mac string, address netip.Prefix, dhcp *config.ManagementDHCP) (config.Changes, error) {
	var ops []config.Operation
	replace := func(collection string, v config.ObjectView, value map[string]any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		id, _ := value["id"].(string)
		version := v.Version
		ops = append(ops, config.Operation{Op: "replace", Collection: collection, ID: id, ExpectedVersion: &version, Value: raw})
		return nil
	}
	if mac != s.mac() {
		if s.Link == nil {
			return config.Changes{}, errors.New("the management segment has no link here; change its port in the web interface")
		}
		link := objectMap(*s.Link)
		if link["kind"] != "ethernet" {
			return config.Changes{}, fmt.Errorf("the management segment is on a %v link; change its ports in the web interface", link["kind"])
		}
		for _, other := range s.Links {
			if m := objectMap(other); m["permanentMac"] == mac {
				return config.Changes{}, fmt.Errorf("that port is the link %v; change it in the web interface", m["name"])
			}
		}
		link["permanentMac"] = mac
		if err := replace("links", *s.Link, link); err != nil {
			return config.Changes{}, err
		}
	}
	if address != s.address() {
		segment := objectMap(s.Segment)
		addressing, _ := segment["addressing"].(map[string]any)
		ipv4 := map[string]any{"mode": "static", "addresses": []any{address.String()}}
		if old := s.ipv4(); old["mode"] == "static" {
			// The other addresses and the gateway stay: the engine refuses what the new subnet no longer takes.
			ipv4 = old
			rest, _ := old["addresses"].([]any)
			ipv4["addresses"] = append([]any{address.String()}, rest[min(1, len(rest)):]...)
		}
		if addressing == nil {
			addressing = map[string]any{"ipv6": map[string]any{"mode": "none"}}
		}
		addressing["ipv4"] = ipv4
		segment["addressing"] = addressing
		if err := replace("segments", s.Segment, segment); err != nil {
			return config.Changes{}, err
		}
	}
	if dhcp != nil && s.DHCP != nil {
		entry := objectMap(*s.DHCP)
		if !dhcp.Enabled {
			version := s.DHCP.Version
			id, _ := entry["id"].(string)
			ops = append(ops, config.Operation{Op: "delete", Collection: "dhcp", ID: id, ExpectedVersion: &version})
		} else {
			entry["ranges"] = []any{map[string]any{"first": dhcp.First, "last": dhcp.Last}}
			if err := replace("dhcp", *s.DHCP, entry); err != nil {
				return config.Changes{}, err
			}
		}
	}
	return config.Changes{Operations: ops}, nil
}

// choosePort reads an answer to the port question: empty keeps current, otherwise a port's number in the list or its
// name.
func choosePort(ports []hostPort, current, answer string) (hostPort, error) {
	answer = strings.TrimSpace(answer)
	for i, p := range ports {
		if answer == "" && p.PermanentAddress == current || answer != "" && (answer == strconv.Itoa(i+1) || answer == p.Name) {
			return p, nil
		}
	}
	return hostPort{}, errors.New("answer a port's number or name")
}

// chooseAddress reads an answer to the address question: empty keeps current, otherwise an IPv4 address with its
// prefix length.
func chooseAddress(current netip.Prefix, answer string) (netip.Prefix, error) {
	if answer = strings.TrimSpace(answer); answer == "" && current.IsValid() {
		return current, nil
	}
	p, err := netip.ParsePrefix(answer)
	if err != nil || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() > 30 {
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
func readManagementState(ctx context.Context, socket string) (managementState, []hostPort, error) {
	var s managementState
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
	var links, dhcp config.CollectionView
	if err := ctlRead(ctx, socket, &links, "config", "list", "links"); err != nil {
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
		Items []hostPort `json:"items"`
	}
	if err := ctlRead(ctx, socket, &status, "links"); err != nil {
		return s, nil, err
	}
	var ports []hostPort
	for _, p := range status.Items {
		// Ethernet devices only, as host.Physical tells them from the links the kernel or Andaru made.
		if p.LinkType == "ether" && p.Kind == "" && p.PermanentAddress != "" {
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
	cancelled := func(err error) int {
		fmt.Fprintln(stderr, "nothing changed:", err)
		return 1
	}
	s, ports, err := readManagementState(ctx, socket)
	if err != nil {
		return cancelled(err)
	}
	current := s.mac()
	fmt.Fprintln(stdout, "Ports:")
	for i, p := range ports {
		mark := ""
		if p.PermanentAddress == current {
			mark = "  (management)"
		}
		fmt.Fprintf(stdout, "  %d  %-16s %s  %s%s\n", i+1, p.Name, p.PermanentAddress, p.OperState, mark)
	}
	var port hostPort
	for {
		answer, err := readTerminalLine(ctx, "Management port, by number or name (empty keeps it): ", false)
		if err != nil {
			return cancelled(err)
		}
		if port, err = choosePort(ports, current, answer); err == nil {
			break
		}
		fmt.Fprintln(stderr, err)
	}
	shown := ""
	if a := s.address(); a.IsValid() {
		shown = " [" + a.String() + "]"
	}
	var address netip.Prefix
	for {
		answer, err := readTerminalLine(ctx, "Management address as address/prefix"+shown+": ", false)
		if err != nil {
			return cancelled(err)
		}
		if address, err = chooseAddress(s.address(), answer); err == nil {
			break
		}
		fmt.Fprintln(stderr, err)
	}
	// The DHCP server's range follows the address into a new subnet: its old one would be outside it.
	var dhcp *config.ManagementDHCP
	if s.DHCP != nil && address.Masked() != s.address().Masked() {
		offered := config.DefaultDHCP(address)
		shown := "off"
		if offered.Enabled {
			shown = offered.First + "-" + offered.Last
		}
		for {
			answer, err := readTerminalLine(ctx, "DHCP server on the management LAN: its range as first-last, or off ["+shown+"]: ", false)
			if err != nil {
				return cancelled(err)
			}
			chosen, err := parseDHCPAnswer(offered, answer)
			if err == nil && chosen.WellFormed() {
				dhcp = &chosen
				break
			}
			fmt.Fprintln(stderr, "answer a range of IPv4 addresses as first-last, or off")
		}
	}
	changes, err := managementChanges(s, port.PermanentAddress, address, dhcp)
	if err != nil {
		return cancelled(err)
	}
	if len(changes.Operations) == 0 {
		fmt.Fprintln(stdout, "nothing to change")
		return 0
	}
	fmt.Fprintf(stdout, "The management LAN moves to %s (%s) at %s.\n", port.Name, port.PermanentAddress, address)
	answer, err := readTerminalLine(ctx, "Save and apply? Saved changes not yet applied go live too. [y/N]: ", false)
	if err != nil || answer != "y" && answer != "Y" {
		return cancelled(errors.New("not confirmed"))
	}
	batch, err := json.Marshal(changes)
	if err != nil {
		return cancelled(err)
	}
	var saved, errs bytes.Buffer
	if runCtl(ctx, socket, []string{"config", "changes"}, bytes.NewReader(batch), &saved, &errs) != 0 {
		return cancelled(errors.New(strings.TrimSpace(errs.String())))
	}
	var result config.SaveResult
	if err := json.Unmarshal(saved.Bytes(), &result); err != nil {
		return cancelled(err)
	}
	if _, err := engineApply(ctx, socket, string(result.SavedVersion)); err != nil {
		fmt.Fprintf(stderr, "saved as version %s but not applied: %v\n", result.SavedVersion, err)
		return 1
	}
	fmt.Fprintf(stdout, "applied: the management LAN is on %s at %s\n", port.Name, address)
	return 0
}
