// SPDX-License-Identifier: AGPL-3.0-or-later
package driver

import (
	"errors"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/netplane/model"
)

// text is m's English, "" for none.
func text(m *msg.Error) string {
	if m == nil {
		return ""
	}
	return m.Error()
}

func TestDiagnosticHost(t *testing.T) {
	for in, want := range map[string]string{
		" 192.0.2.1 ":        "192.0.2.1",
		"2001:0db8::1":       "2001:db8::1",
		"nas.lan":            "nas.lan",
		"_sip.example.com":   "_sip.example.com",
		"-c1":                "",
		"--help":             "",
		"a b":                "",
		"host;reboot":        "",
		"fe80::1%eth0":       "",
		"":                   "",
		"192.0.2.1\n-f":      "",
		"$(id)":              "",
		"example.com/../etc": "",
	} {
		got, err := DiagnosticHost(model.DiagnosticRequest{Target: in})
		if want == "" {
			// The same text for each: a caller must not see what became of the target in it.
			if !errors.Is(err, ErrDiagnosticRequest) || err.Error() != "invalid diagnostic request: the target is not an IP address or hostname" {
				t.Errorf("DiagnosticHost(%q) = %q, %v; want ErrDiagnosticRequest", in, got, err)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("DiagnosticHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestDiagnosticCount(t *testing.T) {
	for in, want := range map[string]int{"": 3, "1": 1, "10": 10, "0": 0, "11": 0, "x": 0, "-1": 0} {
		req := model.DiagnosticRequest{}
		if in != "" {
			req.Params = map[string]string{"count": in}
		}
		got, err := DiagnosticCount(req)
		if (want == 0) != errors.Is(err, ErrDiagnosticRequest) || got != want {
			t.Errorf("DiagnosticCount(%q) = %d, %v; want %d", in, got, err, want)
		}
		if err != nil && err.Error() != "invalid diagnostic request: count must be 1 to 10" {
			t.Errorf("DiagnosticCount(%q): %v", in, err)
		}
	}
}

func TestPingResult(t *testing.T) {
	for name, tc := range map[string]struct {
		out     string
		ok      bool
		summary string
	}{
		"busybox": {"PING 192.0.2.1 (192.0.2.1): 56 data bytes\n64 bytes from 192.0.2.1: seq=0 ttl=64 time=0.512 ms\n\n--- 192.0.2.1 ping statistics ---\n3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 0.401/0.512/0.700 ms",
			true, "3/3 replies from 192.0.2.1 (0% loss), avg 0.5 ms"},
		"freebsd partial": {"--- 192.0.2.1 ping statistics ---\n4 packets transmitted, 3 packets received, 25.0% packet loss\nround-trip min/avg/max/stddev = 1.000/2.000/3.000/0.816 ms",
			true, "3/4 replies from 192.0.2.1 (25% loss), avg 2 ms"},
		"iputils": {"--- 192.0.2.1 ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 0.1/0.2/0.3/0.1 ms",
			true, "3/3 replies from 192.0.2.1 (0% loss), avg 0.2 ms"},
		"no replies": {"--- 192.0.2.1 ping statistics ---\n3 packets transmitted, 0 packets received, 100% packet loss",
			false, "0/3 replies from 192.0.2.1 (100% loss)"},
		"bad address": {"ping: bad address 'nope.lan'\n", false, "Ping 192.0.2.1 failed"},
	} {
		res := PingResult(model.DiagnosticRequest{Kind: model.DiagPing, DeviceID: "d1"}, "192.0.2.1", tc.out)
		if res.OK != tc.ok || text(res.Summary) != tc.summary || res.DeviceID != "d1" || res.RawOutput != tc.out {
			t.Errorf("%s: got ok=%v summary=%q", name, res.OK, text(res.Summary))
		}
	}
	// The summary is a key with numbers: loss rounded to a whole percent, the average to a tenth.
	out := "4 packets transmitted, 3 packets received\nround-trip min/avg/max = 1.0/2.04/3.0 ms"
	if s := PingResult(model.DiagnosticRequest{}, "h", out).Summary; s.Key != diagnosticPingRepliesAvg || s.Params["loss"] != 25 || s.Params["avg"] != 2.0 || s.Params["received"] != 3 {
		t.Errorf("summary = %+v", s)
	}
	if res := PingResult(model.DiagnosticRequest{}, "x", "ping: bad address 'x'\n"); res.Error.Key != msg.Detail || text(res.Error) != "ping: bad address 'x'" || res.Structured != nil {
		t.Errorf("failed run: error=%+v structured=%v", res.Error, res.Structured)
	}
	for out, want := range map[string]string{
		"ping: sendto: Network unreachable\n3 packets transmitted, 0 packets received, 100% packet loss": "ping: sendto: Network unreachable",
		"3 packets transmitted, 0 packets received, 100% packet loss":                                    "No replies",
		"3 packets transmitted, 1 packets received, 66% packet loss":                                     "",
	} {
		if res := PingResult(model.DiagnosticRequest{}, "x", out); text(res.Error) != want {
			t.Errorf("error for %q = %q, want %q", out, text(res.Error), want)
		}
	}
}

// BusyBox traceroute -n -q 1: a run that stops short, or fails.
func TestTracerouteResultNotReachedOrFailed(t *testing.T) {
	req := model.DiagnosticRequest{Kind: model.DiagTraceroute}
	partial := "traceroute to example.com (93.184.215.14), 20 hops max, 46 byte packets\n 1  192.0.2.1  0.512 ms\n 2  *"
	if res := TracerouteResult(req, "example.com", 0, partial); res.OK || text(res.Summary) != "example.com (93.184.215.14) not reached within 2 hops" {
		t.Errorf("partial: %+v", res)
	}
	if res := TracerouteResult(req, "nope.lan", 1, "traceroute: bad address 'nope.lan'"); res.OK || text(res.Error) != "traceroute: bad address 'nope.lan'" {
		t.Errorf("failed: %+v", res)
	}
	// A run that exits non-zero after its header fails even when hops were printed.
	broken := partial + "\ntraceroute: sendto: Network unreachable"
	if res := TracerouteResult(req, "example.com", 1, broken); res.OK || res.Structured != nil || text(res.Error) != "traceroute: sendto: Network unreachable" {
		t.Errorf("non-zero exit: %+v", res)
	}
}

// Linux traceroute 2.x (Fedora's traceroute package) with -n -q 1: unreachable marks follow
// the time, and an IPv6 run names the address twice.
func TestTracerouteResultLinux(t *testing.T) {
	req := model.DiagnosticRequest{Kind: model.DiagTraceroute}
	out := "traceroute to 2001:db8::1 (2001:db8::1), 20 hops max, 80 byte packets\n 1  2001:db8:1::1  0.512 ms\n 2  *\n 3  2001:db8::1  4.100 ms"
	res := TracerouteResult(req, "2001:db8::1", 0, out)
	hops := res.Structured.(map[string]any)["hops"].([]TracerouteHop)
	if !res.OK || text(res.Summary) != "2001:db8::1 (2001:db8::1) reached in 3 hops" || len(hops) != 3 || hops[1].Address != "" || *hops[2].RTTMs != 4.1 {
		t.Errorf("reached: %+v %+v", res, hops)
	}
	if res := TracerouteResult(req, "2001:db8::1", 0, "traceroute to 2001:db8::1 (2001:db8::1), 20 hops max\n 1  2001:db8::1  0.5 ms"); text(res.Summary) != "2001:db8::1 (2001:db8::1) reached in 1 hop" {
		t.Errorf("one hop: %q", text(res.Summary))
	}
	out = "traceroute to 192.0.2.9 (192.0.2.9), 20 hops max, 60 byte packets\n 1  192.0.2.1  0.4 ms\n 2  192.0.2.1  3001.2 ms !H"
	if res := TracerouteResult(req, "192.0.2.9", 0, out); res.OK || text(res.Summary) != "192.0.2.9 (192.0.2.9) not reached within 2 hops" {
		t.Errorf("host unreachable: %+v", res)
	}
	out = "name.invalid: Name or service not known\nCannot handle \"host\" cmdline arg `name.invalid' on position 1 (argc 9)"
	if res := TracerouteResult(req, "name.invalid", 2, out); res.OK || res.Structured != nil || !strings.HasPrefix(text(res.Error), "Cannot handle") {
		t.Errorf("unresolvable: %+v", res)
	}
}
