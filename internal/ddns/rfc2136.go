package ddns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"github.com/andaru-project/andaru/internal/msg"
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

// tsigAlgorithms are the algorithms a TSIG key may use, by their settings name.
var tsigAlgorithms = map[string]string{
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
		return each(due, func(string, netip.Addr) Outcome { return failed(msg.New(outcomeSettingsUnreadable), false) })
	}
	return each(due, func(family string, a netip.Addr) Outcome { return rfc2136Send(ctx, s, job, family, a) })
}

func rfc2136Send(ctx context.Context, s RFC2136Settings, job Job, family string, a netip.Addr) Outcome {
	alg := tsigAlgorithms[s.Algorithm]
	if s.Algorithm == "" {
		alg = dns.HmacSHA256
	}
	if alg == "" {
		return failed(msg.New(outcomeRFC2136Algorithm).With(map[string]any{"algorithm": s.Algorithm}), true)
	}
	port, ttl := s.Port, s.TTL
	if port == 0 {
		port = 53
	}
	if ttl == 0 {
		ttl = 300
	}
	secret := string(job.Secrets["tsigKey"])
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		return failed(msg.New(outcomeRFC2136KeyNotBase64), true)
	}
	// The reply's TSIG names the key in lowercase, as the library looks it up.
	name, key := dns.Fqdn(job.Hostname), dns.CanonicalName(s.KeyName)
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
	server := net.JoinHostPort(s.Server, strconv.Itoa(port))
	secrets := map[string]string{key: secret}
	exchange := func(network string) (*dns.Msg, error) {
		// Signing takes the TSIG stub out of m, so each exchange signs it again.
		m.SetTsig(key, alg, 300, time.Now().Unix())
		c := &dns.Client{Net: network, TsigSecret: secrets, Timeout: 10 * time.Second}
		reply, _, err := c.ExchangeContext(ctx, m, server)
		return reply, err
	}
	reply, err := exchange("udp")
	if err == nil && reply.Truncated {
		reply, err = exchange("tcp")
	}
	switch {
	case errors.Is(err, dns.ErrAuth):
		// A signed NOTAUTH: its TSIG's error says why. BADTIME is the clock, none a server not authoritative for the
		// zone, anything else the key.
		var tsigError uint16 = dns.RcodeBadSig
		if reply != nil && reply.IsTsig() != nil {
			tsigError = reply.IsTsig().Error
		}
		switch tsigError {
		case dns.RcodeBadTime:
			return failed(msg.Wrap(outcomeRFC2136Clock, err), false)
		case dns.RcodeSuccess:
			return failed(msg.New(outcomeRFC2136Rcode).With(map[string]any{"rcode": "NOTAUTH"}), true)
		}
		return failed(msg.Wrap(outcomeRFC2136WrongKey, err), true)
	case errors.Is(err, dns.ErrTime):
		// The box's clock may be off until NTP sets it: a retry may succeed.
		return failed(msg.Wrap(outcomeRFC2136Clock, err), false)
	case errors.Is(err, dns.ErrSig), errors.Is(err, dns.ErrSecret), errors.Is(err, dns.ErrKeyAlg):
		return failed(msg.Wrap(outcomeRFC2136WrongKey, err), true)
	case err != nil:
		return failed(msg.Wrap(outcomeRFC2136Failed, err), false)
	case reply.Rcode == dns.RcodeSuccess && reply.IsTsig() == nil:
		// The library verifies a reply's TSIG only when it has one: an unsigned success proves nothing. A refusal
		// is unsigned when the server cannot verify the key.
		return failed(msg.New(outcomeRFC2136NotSigned), false)
	case reply.Rcode == dns.RcodeSuccess:
		return Outcome{OK: true}
	}
	// NOTAUTH is a key the server does not take, REFUSED one it does not allow this name, NOTZONE a name outside the
	// zone: no retry changes any of them.
	stop := reply.Rcode == dns.RcodeNotAuth || reply.Rcode == dns.RcodeRefused || reply.Rcode == dns.RcodeNotZone
	return failed(msg.New(outcomeRFC2136Rcode).With(map[string]any{"rcode": dns.RcodeToString[reply.Rcode]}), stop)
}
