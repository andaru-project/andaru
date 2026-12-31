package generation

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/update"
)

// healthyBench is a box whose confirmed generation runs all that Health looks at.
type healthyBench struct {
	*bench
	engine, web *http.Server
	session     int // what the engine answers through the web interface
	pfb         *fakePfBlockerNG
	runs        map[string]string // the unit's InvocationID
	stopped     map[string]bool   // of DNS, DHCP and the web interface
}

func newHealthyBench(t *testing.T) *healthyBench {
	b := &healthyBench{bench: newBench(t), session: http.StatusUnauthorized, runs: map[string]string{}, stopped: map[string]bool{}}
	root := b.net.root
	b.net.metrics = map[string]bool{nodeExporterUnit: true}
	b.pfb = newFakePfBlockerNG(b.bench)
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		unit := args[len(args)-1]
		switch {
		case len(args) > 2 && args[0] == "show" && args[2] == "InvocationID":
			if b.runs[unit] == "unread" {
				return nil, errors.New("no answer")
			}
			return []byte(b.runs[unit] + "\n"), nil
		case args[0] == "show" && (unit == unboundUnit || unit == webUnit || strings.HasPrefix(unit, "kea-")):
			if b.stopped[unit] {
				return []byte("ActiveState=failed\nJob=\n"), nil
			}
			return []byte("ActiveState=active\nJob=\n"), nil
		case args[0] == "show" && (unit == coreUnit || unit == OutpostUnit):
			b.pfb.mu.Lock()
			defer b.pfb.mu.Unlock()
			if b.pfb.outpost {
				return []byte("ActiveState=active\nJob=\n"), nil
			}
			return []byte("ActiveState=failed\nJob=\n"), nil
		}
		return run(ctx, name, args...)
	}
	settings, _ := pfblockerng.ForDNS().File(nil, pfblockerng.DNSRecursive)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkStatic, "50-andaru-vl0.netdev": vlanDevice, "50-andaru-vl0.network": vlanNetwork,
		unboundFile: "server:\n", nodeExporterEnv: "ARGS=a", pfblockerng.SettingsFile: settings, pfblockerng.PlatformFile: withDNS()[pfblockerng.PlatformFile],
		webConf: "ANDARU_WEB_TLS_CERT=" + webTLSCertificate + "\n"})
	b.pfb.start(coreUnit, OutpostUnit)

	listen := func(path string) net.Listener {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	b.engine = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })}
	go b.engine.Serve(listen(root + engineSocket))
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sessionURL {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(b.session)
	}))
	b.web = web.Config
	t.Cleanup(func() { b.engine.Close(); web.Close() })
	writeFile(t, root+RecoveryEnv, "ANDARU_WEB_LISTEN="+web.Listener.Addr().String()+"\n")
	writeFile(t, root+webTLSCertificate, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw})))
	return b
}

func TestHealthNamesEachFault(t *testing.T) {
	mute := func(unit string) []update.Fault { return []update.Fault{{Check: update.CheckAnswer, Target: unit}} }
	stopped := func(unit string) []update.Fault {
		return append([]update.Fault{{Check: update.CheckService, Target: unit}}, mute(unit)...)
	}
	for name, c := range map[string]struct {
		fault func(b *healthyBench)
		want  []update.Fault
	}{
		"nothing":           {func(*healthyBench) {}, nil},
		"the engine":        {func(b *healthyBench) { b.engine.Close() }, []update.Fault{{Check: "engine", Target: engineUnit}}},
		"the web interface": {func(b *healthyBench) { b.web.Close() }, []update.Fault{{Check: "web", Target: webUnit}}},
		"the web interface's unit": {func(b *healthyBench) { b.stopped[webUnit] = true },
			[]update.Fault{{Check: update.CheckService, Target: webUnit}, {Check: update.CheckWeb, Target: webUnit}}},
		"the pointers": {func(b *healthyBench) { writeFile(b.t, filepath.Join(b.dir, "pointers.json"), "{") },
			[]update.Fault{{Check: update.CheckGeneration, Target: generationPointers}}},
		"the web proxy": {func(b *healthyBench) { b.session = http.StatusBadGateway },
			[]update.Fault{{Check: "web", Target: webUnit}}},
		"the certificate": {func(b *healthyBench) {
			writeFile(b.t, b.net.root+webTLSCertificate, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("another")})))
		}, []update.Fault{{Check: "web", Target: webUnit}}},
		"the generation": {func(b *healthyBench) {
			p := b.pointers()
			p.Live = nil
			if err := writeJSON(filepath.Join(b.dir, "pointers.json"), p); err != nil {
				b.t.Fatal(err)
			}
		}, []update.Fault{{Check: "generation"}}},
		"the lists": {func(b *healthyBench) { writeFile(b.t, b.net.root+listsEmpty, "") }, []update.Fault{{Check: "lists"}}},
		"networkd":  {func(b *healthyBench) { b.net.networkdState = "activating" }, []update.Fault{{Check: "network", Target: networkdUnit}}},
		"each link": {func(b *healthyBench) {
			b.net.address["eth0"] = nil
			b.net.bound["vl0"] = ""
		}, []update.Fault{{Check: "network", Target: "eth0"}, {Check: "network", Target: netDir + "50-andaru-vl0.network"}}},
		"DNS":                  {func(b *healthyBench) { b.net.unboundMute = true }, mute(unboundUnit)},
		"DNS's unit":           {func(b *healthyBench) { b.stopped[unboundUnit] = true }, stopped(unboundUnit)},
		"a service":            {func(b *healthyBench) { b.net.metrics[nodeExporterUnit] = false }, stopped(nodeExporterUnit)},
		"the Outpost's socket": {func(b *healthyBench) { writeFile(b.t, b.net.root+"/proc/net/unix", connected) }, mute(OutpostUnit)},
		"Core's answer":        {func(b *healthyBench) { b.pfb.refuses = "GetVersion" }, mute(coreUnit)},
		"pfB-DNS":              {func(b *healthyBench) { b.pfb.dns = []dnsState{{state: pfblockerng.DNSFailed}} }, mute(coreUnit)},
		"pfB-DNS on the LAN": {func(b *healthyBench) {
			b.pfb.dns = []dnsState{{state: pfblockerng.DNSServing, refused: []string{dnsOn}}}
		}, mute(coreUnit)},
	} {
		t.Run(name, func(t *testing.T) {
			b := newHealthyBench(t)
			c.fault(b)
			b.net.argv = nil
			got, _ := b.r.Health(t.Context())
			slices.SortStableFunc(got, func(a, b update.Fault) int { return strings.Compare(b.Target, a.Target) })
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("fails: %v, want %v", got, c.want)
			}
			// It only looks.
			if i := slices.IndexFunc(b.net.argv, func(a string) bool {
				return strings.Contains(a, "start") || strings.Contains(a, "reload") || strings.HasPrefix(a, "nft -f")
			}); i >= 0 {
				t.Errorf("a check ran %q", b.net.argv[i])
			}
		})
	}
}

func TestHealthLooksAtKeasSockets(t *testing.T) {
	b := newHealthyBench(t)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkStatic, keaFile: "{}", kea6File: "{}"})
	want := []update.Fault{{Check: update.CheckAnswer, Target: "kea-dhcp4.service"}, {Check: update.CheckAnswer, Target: "kea-dhcp6.service"}}
	if got, _ := b.r.Health(t.Context()); !reflect.DeepEqual(got, want) { // nobody listens there
		t.Errorf("fails: %v, want %v", got, want)
	}
}

func TestHealthWithoutAWebInterface(t *testing.T) {
	b := newHealthyBench(t)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	b.web.Close()
	b.stopped[webUnit] = true
	if got, _ := b.r.Health(t.Context()); got != nil {
		t.Errorf("fails: %v", got)
	}
}

// The provider's lease is not the image's doing, nor is a cable.
func TestHealthDoesNotCountWhatOthersDo(t *testing.T) {
	for name, c := range map[string]struct {
		file, state string
		noCarrier   bool
		fails       bool
	}{
		"waits for a lease": {uplinkDHCP, "configuring", false, false},
		"lacks its address": {uplinkStatic, "configuring", false, true},
		"waits for a cable": {uplinkDHCP, "configuring", true, false},
		"waits for nobody":  {"[Match]\nName=eth0\n\n[Network]\nIPv6AcceptRA=no\nAddress=192.0.2.1/24\n", "configuring", false, true},
		"failed":            {uplinkDHCP, "failed", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newHealthyBench(t)
			b.live(map[string]string{"50-andaru-eth0.network": c.file})
			b.net.state, b.net.address["eth0"] = c.state, nil
			b.net.noCarrier = map[string]bool{"eth0": c.noCarrier}
			got, _ := b.r.Health(t.Context())
			if want := []update.Fault{{Check: "network", Target: "eth0"}}; c.fails && !reflect.DeepEqual(got, want) || !c.fails && got != nil {
				t.Errorf("fails: %v", got)
			}
		})
	}
}

// A cable of the management link that is pulled takes the address of the web interface with it.
func TestHealthWithoutACable(t *testing.T) {
	const refused = "192.0.2.1:1" // the address of eth0; nothing here answers there
	for name, c := range map[string]struct {
		noCarrier string
		answers   bool
		fails     bool
	}{
		"pulled":                     {"eth0", false, false},
		"pulled, and a wrong answer": {"eth0", true, true},
		"another one is pulled":      {"vl0", false, true},
		"plugged in":                 {"", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newHealthyBench(t)
			b.net.address["eth0"] = []string{"192.0.2.1/24"}
			b.net.noCarrier = map[string]bool{c.noCarrier: true}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if c.answers {
				b.session = http.StatusBadGateway
			} else {
				writeFile(t, b.net.root+RecoveryEnv, "ANDARU_WEB_LISTEN="+refused+"\n")
				cancel() // no packet leaves the test
			}
			if err := b.r.webAnswers(ctx); (err != nil) != c.fails {
				t.Errorf("webAnswers: %v", err)
			}
		})
	}
}

func TestHealthTellsAnotherRunOfAUnit(t *testing.T) {
	b := newHealthyBench(t)
	_, before := b.r.Health(t.Context())
	for _, unit := range []string{engineUnit, webUnit, networkdUnit, unboundUnit, nodeExporterUnit, coreUnit, OutpostUnit} {
		if _, ok := before[unit]; !ok {
			t.Errorf("%s is not looked at", unit)
		}
		b.runs[unit] = "another"
		if _, after := b.r.Health(t.Context()); after[unit] == before[unit] {
			t.Errorf("a restart of %s is not seen", unit)
		}
	}
	b.runs[webUnit] = "unread"
	_, one := b.r.Health(t.Context())
	_, two := b.r.Health(t.Context())
	if !strings.HasPrefix(one[webUnit], update.UnknownRun) || one[webUnit] == two[webUnit] {
		t.Errorf("runs that cannot be read are %q and %q", one[webUnit], two[webUnit])
	}
}

// Before its setup a box needs only the engine, whatever else is not there.
func TestHealthBeforeTheSetup(t *testing.T) {
	b := newHealthyBench(t)
	b.web.Close()
	if err := writeJSON(filepath.Join(b.dir, "pointers.json"), Pointers{}); err != nil {
		t.Fatal(err)
	}
	if got, units := b.r.Health(t.Context()); got != nil || len(units) != 1 {
		t.Errorf("fails: %v, of the units %v", got, units)
	}
	b.engine.Close()
	if got, _ := b.r.Health(t.Context()); !reflect.DeepEqual(got, []update.Fault{{Check: "engine", Target: engineUnit}}) {
		t.Errorf("fails: %v", got)
	}
}
