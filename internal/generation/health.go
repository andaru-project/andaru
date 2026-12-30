package generation

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/update"
)

const (
	// The faults of pointers and of a confirmed generation that cannot be read.
	generationPointers = "pointers"
	generationFiles    = "files"
	engineSocket       = "/run/andaru/engine.sock"
	networkdUnit       = "systemd-networkd.service"
	unboundUnit        = "unbound.service"
	// answerTime is how long a service has for its answer.
	answerTime = 10 * time.Second
	sessionURL = "/api/v1/session"
)

// Health is what does not work on the box, each by its check and what it looked at, and the units that it depends on with
// the ID of their present run, which is another one after a restart. It changes nothing, takes no lock and asks nothing
// outside the box: a cable, the provider and a peer say nothing about an image. Add-ons are left out, as other people's
// software. A box without a confirmed generation, before its setup, needs only the engine.
func (r Realizer) Health(ctx context.Context) ([]update.Fault, map[string]string) {
	var faults []update.Fault
	fault := func(check update.Check, target string, err error) {
		slog.Debug("a health check fails", "check", check, "target", target, "error", err)
		faults = append(faults, update.Fault{Check: check, Target: target})
	}
	check := func(name update.Check, target string, err error) {
		if err != nil {
			fault(name, target, err)
		}
	}
	units := []string{engineUnit}
	check(update.CheckEngine, engineUnit, r.engineAnswers(ctx))

	p, err := readPointers(r.dir())
	if err != nil {
		fault(update.CheckGeneration, generationPointers, err)
	} else if p.Confirmed != nil {
		if p.Live == nil || *p.Live != *p.Confirmed {
			fault(update.CheckGeneration, "", fmt.Errorf("generation %d is confirmed and does not run", *p.Confirmed))
		}
		if ListsEmpty(r.Root) {
			fault(update.CheckLists, "", nil)
		}
		set, err := r.confirmedFiles(p)
		if err != nil {
			fault(update.CheckGeneration, generationFiles, err)
		}
		// Without a management segment there is no web interface.
		if _, ok := find(set, webConf); ok || err != nil {
			units = append(units, webUnit)
			running, err := unitRunning(ctx, r.Run, webUnit)
			if !running {
				fault(update.CheckService, webUnit, err)
				fault(update.CheckWeb, webUnit, err)
			} else {
				check(update.CheckWeb, webUnit, r.webAnswers(ctx))
			}
		}
		units = append(units, r.generationHealth(ctx, set, fault)...)
	}
	runs := map[string]string{}
	for _, unit := range units {
		out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "-P", "InvocationID", unit)
		runs[unit] = strings.TrimSpace(string(out))
		if err != nil {
			slog.Warn("which run of a unit this is cannot be read", "unit", unit, "error", err)
			runs[unit] = update.UnknownRun + rand.Text() // the next look differs from it
		}
	}
	return faults, runs
}

func (r Realizer) confirmedFiles(p Pointers) ([]placed, error) {
	g, err := read(r.dir(), *p.Confirmed, p)
	if err != nil {
		return nil, err
	}
	return r.files(g)
}

// generationHealth makes the observations with which an apply of set ends, all of them, and names the units they are of.
func (r Realizer) generationHealth(ctx context.Context, set []placed, fault func(check update.Check, target string, err error)) []string {
	units := []string{networkdUnit}
	withDNS := host.ResolvedInCharge(r.Root) && slices.ContainsFunc(set, func(f placed) bool { return len(DeclaredDNS(f.data)) > 0 })
	if o, err := r.observe(ctx, withDNS); err != nil {
		fault(update.CheckNetwork, networkdUnit, err)
	} else {
		for _, f := range o.unmetFiles(set, nil, true) {
			fault(update.CheckNetwork, f.target, f.why)
		}
	}
	// One that does not run does not answer either: a fault that was there before must excuse no worse one.
	service := func(unit string, answer func() error) {
		ok, err := unitRunning(ctx, r.Run, unit)
		if !ok {
			fault(update.CheckService, unit, err)
			fault(update.CheckAnswer, unit, err)
		} else if err = answer(); err != nil {
			fault(update.CheckAnswer, unit, err)
		}
	}
	for _, s := range []struct {
		file, unit string
		status     func() error
	}{
		{keaFile, "kea-dhcp4.service", func() error { return r.keaStatus(ctx, keaSocket) }},
		{kea6File, "kea-dhcp6.service", func() error { return r.keaStatus(ctx, kea6Socket) }},
		{unboundFile, unboundUnit, func() error { return r.unboundStatus(ctx) }},
	} {
		if _, ok := find(set, s.file); ok {
			units = append(units, s.unit)
			service(s.unit, s.status)
		}
	}
	running := serviceUnits(set)
	if _, ok := find(set, pfblockerng.SettingsFile); ok {
		running = append(running, coreUnit, OutpostUnit)
	}
	for _, unit := range running {
		service(unit, func() error {
			switch unit {
			case coreUnit:
				core := pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}
				if err := core.Version(ctx); err != nil || !servesDNS(set) {
					return err
				}
				return r.dnsServes(ctx, core, pfblockerng.DNSChange{})
			case OutpostUnit:
				return r.outpostListens()
			}
			return nil
		})
	}
	return append(units, running...)
}

// engineAnswers asks the engine on its socket. Any answer of its API will do.
func (r Realizer) engineAnswers(ctx context.Context) error {
	return answers(ctx, "http://engine/api/v1/capabilities", &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", r.Root+engineSocket)
		},
	}, http.StatusOK)
}

// webAnswers asks the web interface, on an address of the box, for something that only the engine can answer, and
// compares its certificate with the one that it should serve.
func (r Realizer) webAnswers(ctx context.Context) error {
	listen := RecoveryListen(r.Root)
	if listen == "" {
		conf, err := os.ReadFile(r.Root + webConf)
		if err != nil {
			return err
		}
		addrs := webListenAddresses(conf)
		if len(addrs) == 0 {
			return fmt.Errorf("%s names no address", webConf)
		}
		listen = netip.AddrPortFrom(addrs[0], webPort).String()
	}
	want := WebCertificateSHA256(r.Root)
	var connected atomic.Bool
	err := answers(ctx, "https://"+listen+sessionURL, &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, address)
			connected.Store(err == nil)
			return c, err
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // the certificate itself is compared
			VerifyConnection: func(s tls.ConnectionState) error {
				got := fingerprint(s.PeerCertificates[0].Raw)
				if got != want {
					return fmt.Errorf("the web interface serves the certificate %s, not %s", got, want)
				}
				return nil
			},
		},
	}, http.StatusOK, http.StatusUnauthorized) // nobody is signed in; andaru-web itself never says that
	if err != nil && !connected.Load() && r.unplugged(ctx, listen) {
		return nil
	}
	return err
}

// unplugged reports that a link has no carrier and that none with carrier has the address of listen: an address goes with
// the cable, or cannot be reached from the box itself without it. A missing address with every cable plugged in is no such
// case.
func (r Realizer) unplugged(ctx context.Context, listen string) bool {
	address, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	data, err := r.Run(ctx, "/usr/bin/ip", "-d", "-j", "address", "show")
	if err != nil {
		return false
	}
	links, err := host.ParseLinks(data)
	if err != nil {
		return false
	}
	without := false
	for _, l := range links {
		if !slices.Contains(l.Flags, "LOWER_UP") {
			without = without || slices.Contains(l.Flags, "UP")
		} else if slices.ContainsFunc(l.Addresses, func(a host.AddressStatus) bool { return a.Address == address }) {
			return false
		}
	}
	return without
}

func answers(ctx context.Context, url string, transport *http.Transport, want ...int) error {
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
		return err
	}
	if !slices.Contains(want, resp.StatusCode) {
		return fmt.Errorf("%s answers %d", url, resp.StatusCode)
	}
	return nil
}
