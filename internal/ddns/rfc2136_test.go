package ddns

import (
	"cmp"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/andaru-project/andaru/internal/msg"
)

// serverOpts change how updateServer answers: truncated over UDP, so the client asks again over TCP; unsigned;
// signed an hour off; NOTAUTH signed with a TSIG error, as a server that refuses the key or the time answers; or
// signed with another key.
type serverOpts struct {
	truncate, unsigned, skewed bool
	tsigError                  uint16
	replyKey                   string
}

// updateServer is a DNS UPDATE server on loopback, over UDP and TCP, that checks TSIG with key, answers rcode, and
// keeps what it got and over which network.
func updateServer(t *testing.T, key, secret string, rcode int, opts ...serverOpts) (host string, port int, got func() []*dns.Msg) {
	t.Helper()
	var o serverOpts
	if len(opts) > 0 {
		o = opts[0]
	}
	pc, l := listenPair(t)
	var mu sync.Mutex
	var msgs []*dns.Msg
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(m)
		_, udp := w.RemoteAddr().(*net.UDPAddr)
		switch {
		case m.IsTsig() != nil && w.TsigStatus() != nil:
			reply.Rcode = dns.RcodeNotAuth
		case o.tsigError != 0:
			reply.Rcode = dns.RcodeNotAuth
		case o.truncate && udp:
			reply.Truncated = true
		default:
			mu.Lock()
			msgs = append(msgs, m)
			mu.Unlock()
			reply.Rcode = rcode
		}
		if tsig := m.IsTsig(); tsig != nil && w.TsigStatus() == nil && !o.unsigned {
			at := int64(tsig.TimeSigned)
			if o.skewed {
				at -= 3600
			}
			reply.SetTsig(cmp.Or(o.replyKey, key), tsig.Algorithm, 300, at)
			reply.IsTsig().Error = o.tsigError
		}
		_ = w.WriteMsg(reply)
	})
	// The default refuses UPDATE as not implemented.
	accept := func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }
	for _, srv := range []*dns.Server{{PacketConn: pc}, {Listener: l}} {
		srv.TsigSecret, srv.Handler, srv.MsgAcceptFunc = map[string]string{key: secret, "other.": "b3RoZXI="}, handler, accept
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = srv.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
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
		Secrets: revealed(map[string]string{"tsigKey": tsigSecret}), IPv6: &Target{Address: "2001:db8::10", Due: true}})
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
		Secrets: revealed(map[string]string{"tsigKey": "d3Jvbmc="}), IPv4: &Target{Address: "192.0.2.1", Due: true}})
	o := outcome(t, r, IPv4)
	if o.OK || !o.Stop || strings.Contains(text(o.Error), "d3Jvbmc") {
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
		Secrets: revealed(map[string]string{"tsigKey": tsigSecret}), IPv4: &Target{Address: "192.0.2.1", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || o.Stop || text(o.Error) != "The server answered SERVFAIL." {
		t.Fatalf("outcome %+v", o)
	}
}

// rfc2136Run sends one IPv4 update with key through settings s, and returns its outcome.
func rfc2136Run(t *testing.T, s RFC2136Settings, key string) Outcome {
	t.Helper()
	r := Run(context.Background(), nil, Job{Provider: "rfc2136", Hostname: "example.com", Settings: settings(t, s),
		Secrets: revealed(map[string]string{"tsigKey": key}), IPv4: &Target{Address: "192.0.2.1", Due: true}})
	return outcome(t, r, IPv4)
}

func TestRFC2136TakesAMixedCaseKeyName(t *testing.T) {
	host, port, _ := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess)
	if o := rfc2136Run(t, RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "DDNS-Key"}, tsigSecret); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestRFC2136SignsTheTCPRetry(t *testing.T) {
	host, port, got := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess, serverOpts{truncate: true})
	if o := rfc2136Run(t, RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key"}, tsigSecret); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
	if msgs := got(); len(msgs) != 1 || msgs[0].IsTsig() == nil {
		t.Fatalf("updates over TCP: %v", msgs)
	}
}

func TestRFC2136RefusesAnUnsignedSuccess(t *testing.T) {
	host, port, _ := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess, serverOpts{unsigned: true})
	if o := rfc2136Run(t, RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key"}, tsigSecret); o.OK || o.Stop {
		t.Fatalf("outcome %+v", o)
	}
}

func TestRFC2136RetriesAClockSkew(t *testing.T) {
	host, port, _ := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess, serverOpts{skewed: true})
	if o := rfc2136Run(t, RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key"}, tsigSecret); o.OK || o.Stop || !strings.Contains(text(o.Error), "clock") {
		t.Fatalf("outcome %+v", o)
	}
}

func TestRFC2136StopsOnAKeyNotInBase64(t *testing.T) {
	if o := rfc2136Run(t, RFC2136Settings{Server: "127.0.0.1", Port: 1, Zone: "example.com", KeyName: "ddns-key"}, "not base64!"); o.OK || !o.Stop || text(o.Error) != "The TSIG key is not in base64." {
		t.Fatalf("outcome %+v", o)
	}
}

// listenPair binds UDP and TCP on one free port, as a DNS server does. The port UDP gets may be taken for TCP by
// another test, so a collision tries another port.
func listenPair(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, l
		}
		pc.Close()
	}
	t.Fatal("no port free for both UDP and TCP")
	return nil, nil
}

// What a stop answer is, and what a retry may fix.
func TestRFC2136Answers(t *testing.T) {
	for _, c := range []struct {
		name  string
		rcode int
		opts  serverOpts
		stop  bool
		key   msg.Key
	}{
		{"refused", dns.RcodeRefused, serverOpts{}, true, outcomeRFC2136Rcode},
		{"not in the zone", dns.RcodeNotZone, serverOpts{}, true, outcomeRFC2136Rcode},
		{"signed NOTAUTH", dns.RcodeNotAuth, serverOpts{}, true, outcomeRFC2136Rcode},
		{"signed BADSIG", dns.RcodeSuccess, serverOpts{tsigError: dns.RcodeBadSig}, true, outcomeRFC2136WrongKey},
		{"signed BADKEY", dns.RcodeSuccess, serverOpts{tsigError: dns.RcodeBadKey}, true, outcomeRFC2136WrongKey},
		{"signed BADTIME", dns.RcodeSuccess, serverOpts{tsigError: dns.RcodeBadTime}, false, outcomeRFC2136Clock},
		{"signed with another key", dns.RcodeSuccess, serverOpts{replyKey: "other."}, true, outcomeRFC2136WrongKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			host, port, _ := updateServer(t, "ddns-key.", tsigSecret, c.rcode, c.opts)
			s := RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key"}
			r := Run(context.Background(), nil, Job{Provider: "rfc2136", Hostname: "home.example.com", Settings: settings(t, s),
				Secrets: revealed(map[string]string{"tsigKey": tsigSecret}), IPv4: &Target{Address: "192.0.2.1", Due: true}})
			if o := outcome(t, r, IPv4); o.OK || o.Stop != c.stop || o.Error.Key != c.key {
				t.Fatalf("outcome %+v, want stop %v and %s", o, c.stop, c.key)
			}
		})
	}
}

// Each algorithm signs, and a TTL left out is 300.
func TestRFC2136Algorithms(t *testing.T) {
	for _, alg := range []string{"hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512"} {
		host, port, got := updateServer(t, "ddns-key.", tsigSecret, dns.RcodeSuccess)
		s := RFC2136Settings{Server: host, Port: port, Zone: "example.com", KeyName: "ddns-key", Algorithm: alg}
		r := Run(context.Background(), nil, Job{Provider: "rfc2136", Hostname: "home.example.com", Settings: settings(t, s),
			Secrets: revealed(map[string]string{"tsigKey": tsigSecret}), IPv4: &Target{Address: "192.0.2.1", Due: true}})
		if o := outcome(t, r, IPv4); !o.OK {
			t.Fatalf("%s: outcome %+v", alg, o)
		}
		m := got()[0]
		if m.IsTsig().Algorithm != alg+"." || m.Ns[1].Header().Ttl != 300 {
			t.Fatalf("%s: signed %s, ttl %d", alg, m.IsTsig().Algorithm, m.Ns[1].Header().Ttl)
		}
	}
}
