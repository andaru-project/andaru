package generation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/update"
)

const (
	engineSocket = "/run/andaru/engine.sock"
	networkdUnit = "systemd-networkd.service"
	unboundUnit  = "unbound.service"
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
	fault := func(check, target string, err error) {
		slog.Debug("a health check fails", "check", check, "target", target, "error", err)
		faults = append(faults, update.Fault{Check: check, Target: target})
	}
	check := func(name, target string, err error) {
		if err != nil {
			fault(name, target, err)
		}
	}
	units := []string{engineUnit}
	check("engine", engineUnit, r.engineAnswers(ctx))

	p, err := readPointers(r.dir())
	if err != nil {
		fault("generation", "", err)
	} else if p.Confirmed != nil {
		if p.Live == nil || *p.Live != *p.Confirmed {
			fault("generation", "", fmt.Errorf("generation %d is confirmed and does not run", *p.Confirmed))
		}
		units = append(units, webUnit)
		check("web", webUnit, r.webAnswers(ctx))
		if ListsEmpty(r.Root) {
			fault("lists", "", nil)
		}
		set, err := r.confirmedFiles(p)
		if err != nil {
			fault("generation", "", err)
		}
		units = append(units, r.generationHealth(ctx, set, fault)...)
	}
	runs := map[string]string{}
	for _, unit := range units {
		// One that systemd does not answer for is a run of its own: the next look differs from it.
		out, _ := r.Run(ctx, "/usr/bin/systemctl", "show", "-P", "InvocationID", unit)
		runs[unit] = strings.TrimSpace(string(out))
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
func (r Realizer) generationHealth(ctx context.Context, set []placed, fault func(check, target string, err error)) []string {
	units := []string{networkdUnit}
	withDNS := host.ResolvedInCharge(r.Root) && slices.ContainsFunc(set, func(f placed) bool { return len(DeclaredDNS(f.data)) > 0 })
	if o, err := r.observe(ctx, withDNS); err != nil {
		fault("network", networkdUnit, err)
	} else {
		for _, f := range o.unmetFiles(set, nil, true) {
			fault("network", f.target, f.why)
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
			if err := s.status(); err != nil {
				fault("service", s.unit, err)
			}
		}
	}
	running := serviceUnits(set)
	if _, ok := find(set, pfblockerng.SettingsFile); ok {
		running = append(running, coreUnit, OutpostUnit)
	}
	for _, unit := range running {
		ok, err := unitRunning(ctx, r.Run, unit)
		if ok && unit == coreUnit {
			err = pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}.Version(ctx)
		} else if ok && unit == OutpostUnit {
			err = r.outpostListens()
		}
		if !ok || err != nil {
			fault("service", unit, err)
		}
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
	return answers(ctx, "https://"+listen+sessionURL, &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // the certificate itself is compared
			VerifyConnection: func(s tls.ConnectionState) error {
				got := strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(s.PeerCertificates[0].Raw)), " ", ":")
				if got != want {
					return fmt.Errorf("the web interface serves the certificate %s, not %s", got, want)
				}
				return nil
			},
		},
	}, http.StatusOK, http.StatusUnauthorized) // nobody is signed in; andaru-web itself never says that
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
		return fmt.Errorf("%s answers %s", url, strconv.Itoa(resp.StatusCode))
	}
	return nil
}
