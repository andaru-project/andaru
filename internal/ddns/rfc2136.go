package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"
)

// RFC2136Settings are the settings of a DNS UPDATE (RFC 2136) server, signed with TSIG under the secret "tsigKey".
type RFC2136Settings struct {
	Server    string `json:"server"`
	Port      int    `json:"port,omitempty"` // 53
	Zone      string `json:"zone"`
	KeyName   string `json:"keyName"`
	Algorithm string `json:"algorithm,omitempty"` // hmac-sha256
	TTL       int    `json:"ttl,omitempty"`       // 300
}

// TSIGAlgorithms are the algorithms a TSIG key may use, by their settings name.
var TSIGAlgorithms = map[string]string{
	"hmac-sha256": dns.HmacSHA256, "hmac-sha512": dns.HmacSHA512, "hmac-sha384": dns.HmacSHA384,
	"hmac-sha224": dns.HmacSHA224, "hmac-sha1": dns.HmacSHA1,
}

type rfc2136 struct{}

func (rfc2136) Families() (bool, bool) { return true, true }

// Update replaces the name's records of each due family, one signed UPDATE each. The server is usually on the LAN,
// so it is reached at whatever address it has.
func (rfc2136) Update(ctx context.Context, _ *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	var s RFC2136Settings
	if err := json.Unmarshal(job.Settings, &s); err != nil {
		return each(due, func(string, netip.Addr) Outcome { return failed(errors.New("rfc2136: unreadable settings"), false) })
	}
	return each(due, func(family string, a netip.Addr) Outcome { return rfc2136Send(ctx, s, job, family, a) })
}

func rfc2136Send(ctx context.Context, s RFC2136Settings, job Job, family string, a netip.Addr) Outcome {
	alg := TSIGAlgorithms[s.Algorithm]
	if s.Algorithm == "" {
		alg = dns.HmacSHA256
	}
	if alg == "" {
		return failed(fmt.Errorf("rfc2136: unknown algorithm %q", s.Algorithm), true)
	}
	port, ttl := s.Port, s.TTL
	if port == 0 {
		port = 53
	}
	if ttl == 0 {
		ttl = 300
	}
	name, key := dns.Fqdn(job.Hostname), dns.Fqdn(s.KeyName)
	hdr := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: uint32(ttl)}
	var rr dns.RR
	if family == IPv4 {
		hdr.Rrtype = dns.TypeA
		rr = &dns.A{Hdr: hdr, A: net.IP(a.AsSlice())}
	} else {
		hdr.Rrtype = dns.TypeAAAA
		rr = &dns.AAAA{Hdr: hdr, AAAA: net.IP(a.AsSlice())}
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(s.Zone))
	m.RemoveRRset([]dns.RR{rr})
	m.Insert([]dns.RR{rr})
	m.SetTsig(key, alg, 300, time.Now().Unix())
	server := net.JoinHostPort(s.Server, strconv.Itoa(port))
	secrets := map[string]string{key: job.Secrets["tsigKey"]}
	c := &dns.Client{Net: "udp", TsigSecret: secrets, Timeout: 10 * time.Second}
	reply, _, err := c.ExchangeContext(ctx, m, server)
	if err == nil && reply.Truncated {
		c = &dns.Client{Net: "tcp", TsigSecret: secrets, Timeout: 10 * time.Second}
		reply, _, err = c.ExchangeContext(ctx, m, server)
	}
	switch {
	case errors.Is(err, dns.ErrSig), errors.Is(err, dns.ErrSecret), errors.Is(err, dns.ErrKeyAlg), errors.Is(err, dns.ErrTime):
		return failed(fmt.Errorf("rfc2136: the server's answer is not signed with the key: %w", err), true)
	case err != nil:
		return failed(fmt.Errorf("rfc2136: %w", err), false)
	case reply.Rcode == dns.RcodeSuccess:
		return Outcome{OK: true}
	}
	// NOTAUTH is a key the server does not take, REFUSED one it does not allow this name, NOTZONE a name outside the
	// zone: no retry changes any of them.
	stop := reply.Rcode == dns.RcodeNotAuth || reply.Rcode == dns.RcodeRefused || reply.Rcode == dns.RcodeNotZone
	return failed(fmt.Errorf("rfc2136: the server answered %s", dns.RcodeToString[reply.Rcode]), stop)
}
