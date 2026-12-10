package generation

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// target is a stored generation's files, as a converge takes them.
func (b *bench) target(files map[string]string) []placed {
	b.t.Helper()
	g, err := read(b.dir, b.gen(files), b.pointers())
	if err != nil {
		b.t.Fatal(err)
	}
	set, err := b.r.files(g)
	if err != nil {
		b.t.Fatal(err)
	}
	return set
}

// heldPaths are the paths of Andaru's files the box holds.
func (b *bench) heldPaths() []string {
	b.t.Helper()
	held, err := b.r.held()
	if err != nil {
		b.t.Fatal(err)
	}
	var paths []string
	for _, f := range held {
		paths = append(paths, f.path)
	}
	slices.Sort(paths)
	return paths
}

func paths(set []placed) []string {
	var out []string
	for _, f := range set {
		out = append(out, f.path)
	}
	slices.Sort(out)
	return out
}

// A box a rejected apply left half-way (some of its files placed, some of what ran before removed, and a file no
// generation names) converges to exactly the target's files, whatever the pointers say.
func TestConvergeLeavesExactlyTheTargetsFiles(t *testing.T) {
	b := newBench(t)
	b.live(one)
	target := b.target(withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n"))
	// The rejected generation's: a second link, metrics, and a device; the target's UPnP file is not there yet.
	for path, body := range map[string]string{
		netDir + "50-andaru-eth1.network": "[Match]\nName=eth1\n", netDir + "50-andaru-br9.netdev": "[NetDev]\nName=br9\nKind=bridge\n",
		metricsConf: "{}\n", sshConf: "Port 22\n",
	} {
		writeFile(t, filepath.Join(b.net.root, path), body)
	}
	if err := b.r.converge(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	if got, want := b.heldPaths(), paths(target); !slices.Equal(got, want) {
		t.Fatalf("held %q, want %q", got, want)
	}
	for _, f := range target {
		if data, _ := os.ReadFile(filepath.Join(b.net.root, f.path)); string(data) != string(f.data) {
			t.Fatalf("%s holds %q", f.path, data)
		}
	}
	for _, want := range []string{"networkctl delete br9", "systemctl stop andaru-metrics.service", "systemctl stop sshd.service",
		"systemctl restart --no-block andaru-upnp.service"} {
		if b.net.ran(want) != 1 {
			t.Fatalf("%s did not run: %q", want, b.net.argv)
		}
	}
	if b.exists(unsettledPath[1:]) {
		t.Fatal("a converge that settled kept its unsettled record")
	}
}

// A converge that stops before its services settle records what it changed, so the next one, to any target, tells
// those services again: stopping what only the rejected generation ran though its file is gone, and restarting what
// runs a file now back as it was.
func TestConvergeAfterAnUnfinishedOneSettlesWhatItChanged(t *testing.T) {
	b := newBench(t)
	b.live(one)
	base := b.target(one)
	rejected := b.target(withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n"))
	if err := b.r.converge(t.Context(), rejected); err != nil {
		t.Fatal(err)
	}
	b.net.fail = "networkctl reload"
	if err := b.r.converge(t.Context(), base); err == nil {
		t.Fatal("a converge whose reload failed succeeded")
	}
	if b.exists(upnpConf[1:]) || !b.exists(unsettledPath[1:]) {
		t.Fatalf("upnp file there %v, unsettled record there %v", b.exists(upnpConf[1:]), b.exists(unsettledPath[1:]))
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.r.converge(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	if b.net.upnp || b.net.ran("systemctl stop andaru-upnp.service") != 1 {
		t.Fatalf("miniupnpd kept running the rejected file: %q", b.net.argv)
	}
	if b.exists(unsettledPath[1:]) {
		t.Fatal("the unsettled record stayed")
	}
}
