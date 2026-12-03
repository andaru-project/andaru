package host

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// connectionsShown bounds the connections ReadConnections returns; the rest are only counted.
const connectionsShown = 1000

// Connection is one entry of the kernel's connection-tracking table, as its first packet went: from Source to
// Destination.
type Connection struct {
	Family   string `json:"family"`
	Protocol string `json:"protocol"`
	// State is the protocol's own (TCP's, SCTP's, DCCP's); "" for the others.
	State           string `json:"state"`
	Source          string `json:"source"`
	SourcePort      int    `json:"sourcePort,omitempty"`
	Destination     string `json:"destination"`
	DestinationPort int    `json:"destinationPort,omitempty"`
	// SentBytes went from Source, ReceivedBytes came back to it; nil while the kernel's accounting is off.
	SentBytes     *uint64 `json:"sentBytes"`
	ReceivedBytes *uint64 `json:"receivedBytes"`
}

// ConnectionList is the part of the table a reader is shown.
type ConnectionList struct {
	// Matched counts the connections the filter matched, Items holds the first connectionsShown of them.
	Matched int          `json:"matched"`
	Items   []Connection `json:"items"`
}

// ReadConnections reads the kernel's connection-tracking table under root ("" on a real host) and keeps the
// connections whose text holds every word of filter, ignoring case. The engine has no capability, which netlink's
// conntrack dump needs (CAP_NET_ADMIN); /proc/net/nf_conntrack is readable by its owner, root, without one. A kernel
// without the table (no nf_conntrack loaded) has no connections.
func ReadConnections(root, filter string) (ConnectionList, error) {
	list := ConnectionList{Items: []Connection{}}
	file, err := os.Open(filepath.Join(root, "/proc/net/nf_conntrack"))
	if errors.Is(err, fs.ErrNotExist) {
		return list, nil
	}
	if err != nil {
		return list, err
	}
	defer file.Close()
	words := strings.Fields(strings.ToLower(filter))
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		// Unfiltered, a full list only counts the rest: a busy table holds hundreds of thousands.
		if len(words) == 0 && len(list.Items) == connectionsShown {
			list.Matched++
			continue
		}
		c, ok := parseConnection(lines.Text())
		if !ok || !c.matches(words) {
			continue
		}
		list.Matched++
		if len(list.Items) < connectionsShown {
			list.Items = append(list.Items, c)
		}
	}
	return list, lines.Err()
}

// parseConnection reads one line of /proc/net/nf_conntrack:
//
//	ipv4 2 tcp 6 431999 ESTABLISHED src=A dst=B sport=1 dport=2 [packets=3 bytes=4] src=B dst=A sport=2 dport=1 ...
//
// The timeout (431999) is left out for a flow offloaded to a flowtable. The first src= starts the original
// direction's tuple, the second the reply's.
func parseConnection(line string) (Connection, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return Connection{}, false
	}
	c := Connection{Family: fields[0], Protocol: fields[2]}
	if c.Protocol == "unknown" {
		c.Protocol = fields[3]
	}
	rest := fields[4:]
	if _, err := strconv.ParseUint(rest[0], 10, 64); err == nil {
		rest = rest[1:]
	}
	if len(rest) > 0 && !strings.ContainsAny(rest[0], "=[") {
		c.State, rest = rest[0], rest[1:]
	}
	tuple := -1 // 0 while in the original direction's tuple, 1 in the reply's
	for _, field := range rest {
		key, value, _ := strings.Cut(field, "=")
		if key == "src" {
			tuple++
		}
		if tuple > 1 {
			break
		}
		if key == "bytes" {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return Connection{}, false
			}
			if tuple == 0 {
				c.SentBytes = &n
			} else {
				c.ReceivedBytes = &n
			}
		}
		if tuple != 0 {
			continue
		}
		switch key {
		case "src", "dst":
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return Connection{}, false
			}
			if key == "src" {
				c.Source = addr.String()
			} else {
				c.Destination = addr.String()
			}
		case "sport":
			c.SourcePort, _ = strconv.Atoi(value)
		case "dport":
			c.DestinationPort, _ = strconv.Atoi(value)
		}
	}
	return c, c.Source != "" && c.Destination != ""
}

func (c Connection) matches(words []string) bool {
	if len(words) == 0 {
		return true
	}
	text := strings.ToLower(strings.Join([]string{c.Protocol, c.State, endpoint(c.Source, c.SourcePort), endpoint(c.Destination, c.DestinationPort)}, " "))
	for _, word := range words {
		if !strings.Contains(text, word) {
			return false
		}
	}
	return true
}

// endpoint is an address with its port, when it has one: [2001:db8::1]:443.
func endpoint(addr string, port int) string {
	if port == 0 {
		return addr
	}
	return net.JoinHostPort(addr, strconv.Itoa(port))
}
