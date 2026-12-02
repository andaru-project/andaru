package ddns

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// DuckDNSDomain is the domain DuckDNS's names are in.
const DuckDNSDomain = ".duckdns.org"

type duckdns struct{}

func (duckdns) Families() (bool, bool) { return true, true }

// Update sends every published address in one call, ip and ipv6. With ipv6 set, DuckDNS does not detect an IPv4
// address from the request's source, so an entry that publishes IPv6 alone leaves the A record as it is.
func (duckdns) Update(ctx context.Context, n *Net, job Job, _, all map[string]netip.Addr) map[string]Outcome {
	q := url.Values{"domains": {strings.TrimSuffix(job.Hostname, DuckDNSDomain)}, "token": {string(job.Secrets["token"].Value())}}
	if a, ok := all[IPv4]; ok {
		q.Set("ip", a.String())
	}
	if a, ok := all[IPv6]; ok {
		q.Set("ipv6", a.String())
	}
	o := duckdnsSend(ctx, n.HTTP("", "", false), n.endpoint("duckdns")+"/update?"+q.Encode())
	out := map[string]Outcome{}
	for family, a := range all {
		o.Address = a.String()
		out[family] = o
	}
	return out
}

func duckdnsSend(ctx context.Context, client *http.Client, target string) Outcome {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return failed(msg.New(outcomeURLInvalid), false)
	}
	status, answer, err := send(client, req, 1024)
	switch {
	case err != nil:
		return failed(msg.Wrap(outcomeRequestFailed, err), false)
	case status != http.StatusOK:
		return failed(msg.New(outcomeStatus).With(map[string]any{"status": status}), false)
	case answer == "OK":
		return Outcome{OK: true}
	case answer == "KO":
		return failed(msg.New(outcomeDuckDNSRefused), true)
	}
	return failed(msg.New(outcomeUnexpectedAnswer).With(map[string]any{"detail": snippet(answer)}), false)
}
