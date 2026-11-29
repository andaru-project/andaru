package ddns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// DuckDNSDomain is the domain DuckDNS's names are in.
const DuckDNSDomain = ".duckdns.org"

type duckdns struct{}

func (duckdns) Families() (bool, bool) { return true, true }

// Update sends every published address in one call, ip and ipv6. With ipv6 set, DuckDNS does not detect an IPv4
// address from the request's source, so an entry that publishes IPv6 alone leaves the A record as it is.
func (duckdns) Update(ctx context.Context, n *Net, job Job, _, all map[string]netip.Addr) map[string]Outcome {
	q := url.Values{"domains": {strings.TrimSuffix(job.Hostname, DuckDNSDomain)}, "token": {job.Secrets["token"]}}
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
		return failed(errors.New("duckdns: invalid URL"), false)
	}
	req.Header.Set("User-Agent", "andaru-outbound")
	resp, err := client.Do(req)
	if err != nil {
		return failed(fmt.Errorf("duckdns: %w", unwrapURL(err)), false)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return failed(fmt.Errorf("duckdns: %w", unwrapURL(err)), false)
	}
	answer := strings.TrimSpace(string(body))
	switch {
	case resp.StatusCode != http.StatusOK:
		return failed(fmt.Errorf("duckdns: status %d", resp.StatusCode), false)
	case answer == "OK":
		return Outcome{OK: true}
	case answer == "KO":
		return failed(errors.New("duckdns: refused (KO): the token or the domain is not valid"), true)
	}
	return failed(fmt.Errorf("duckdns: unexpected answer %q", snippet(answer)), false)
}
