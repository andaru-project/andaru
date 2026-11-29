package ddns

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// updateServer is a DNS UPDATE server on loopback that checks TSIG with key, answers rcode, and keeps what it got.
func updateServer(t *testing.T, key, secret string, rcode int) (host string, port int, got func() []*dns.Msg) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var msgs []*dns.Msg
	srv := &dns.Server{PacketConn: pc, TsigSecret: map[string]string{key: secret}, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(m)
		if m.IsTsig() != nil && w.TsigStatus() != nil {
			reply.Rcode = dns.RcodeNotAuth
		} else {
			mu.Lock()
			msgs = append(msgs, m)
			mu.Unlock()
			reply.Rcode = rcode
		}
		if tsig := m.IsTsig(); tsig != nil && w.TsigStatus() == nil {
			reply.SetTsig(key, tsig.Algorithm, 300, int64(tsig.TimeSigned))
		}
		_ = w.WriteMsg(reply)
	})}
	// The default refuses UPDATE as not implemented.
	srv.MsgAcceptFunc = func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	h, p, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ = strconv.Atoi(p)
	return h, port, func() []*dns.Msg {
		mu.Lock()
		defer mu.Unlock()
		return msgs
	}
}

const tsigSecret = "c2VjcmV0LXRzaWcta2V5LWZvci10ZXN0cw=="

func TestRFC2136ReplacesTheFamilysRecords(t *testing.T) {
	host, port, got := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess)
	s := RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key", Algorithm: "hmac-sha512", TTL: 60}
	r := Run(context.Background(), nil, Job{Provider: "rfc2136", Hostname: "home.example.com", Settings: settings(t, s),
		Secrets: map[string]string{"tsigKey": tsigSecret}, IPv6: &Target{Address: "2001:db8::10", Due: true}})
	if o := outcome(t, r, IPv6); !o.OK || o.Address != "2001:db8::10" {
		t.Fatalf("outcome %+v", o)
	}
	msgs := got()
	if len(msgs) != 1 {
		t.Fatalf("%d updates", len(msgs))
	}
	m := msgs[0]
	if m.Opcode != dns.OpcodeUpdate || len(m.Question) != 1 || m.Question[0].Name != "example.com." || m.Question[0].Qtype != dns.TypeSOA {
		t.Fatalf("zone section %v", m.Question)
	}
	if m.IsTsig() == nil || m.IsTsig().Algorithm != dns.HmacSHA512 {
		t.Fatalf("not signed with hmac-sha512: %v", m.Extra)
	}
	var lines []string
	for _, rr := range m.Ns {
		lines = append(lines, strings.Join(strings.Fields(rr.String()), " "))
	}
	want := []string{"home.example.com. 0 CLASS255 AAAA", "home.example.com. 60 IN AAAA 2001:db8::10"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("update section %q, want %q", lines, want)
	}
}

func TestRFC2136StopsOnAKeyTheServerRefuses(t *testing.T) {
	host, port, got := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess)
	s := RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key"}
	r := Run(context.Background(), nil, Job{Provider: "rfc2136", Hostname: "example.com", Settings: settings(t, s),
		Secrets: map[string]string{"tsigKey": "d3Jvbmc="}, IPv4: &Target{Address: "192.0.2.1", Due: true}})
	o := outcome(t, r, IPv4)
	if o.OK || !o.Stop || strings.Contains(o.Error, "d3Jvbmc") {
		t.Fatalf("outcome %+v", o)
	}
	if len(got()) != 0 {
		t.Fatal("an unsigned update was taken")
	}
}

func TestRFC2136RetriesAServerFailure(t *testing.T) {
	host, port, _ := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeServerFailure)
	s := RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key"}
	r := Run(context.Background(), nil, Job{Provider: "rfc2136", Hostname: "example.com", Settings: settings(t, s),
		Secrets: map[string]string{"tsigKey": tsigSecret}, IPv4: &Target{Address: "192.0.2.1", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || o.Stop || o.Error != "rfc2136: the server answered SERVFAIL" {
		t.Fatalf("outcome %+v", o)
	}
}
