//go:build integration

package generation

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

// The loader against a real nft, in a namespace: a load fills the lists, again over a table that has them; it waits for
// another process that holds the Outpost's lock; a file that is refused leaves the loaded table as it is; and what
// changes a small set beside large ones leaves those alone.
func TestListsLoadInNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("namespaces need root")
	}
	for _, tool := range []string{"nft", "ip", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("ANDARU_TEST_REQUIRE_TOOLS") == "1" {
				t.Fatalf("%s is required", tool)
			}
			t.Skipf("%s not installed", tool)
		}
	}
	ns := "andaru-lists-" + fmt.Sprint(os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
		t.Fatalf("netns add: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	b := listBench(t)
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if filepath.Base(name) != "nft" {
			return b.net.run(ctx, name, args...)
		}
		out, err := exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", ns, "nft"}, args...)...).CombinedOutput()
		if err != nil {
			return out, fmt.Errorf("nft %q: %w: %s", args, err, out)
		}
		return out, nil
	}
	elements := func(set string) string {
		t.Helper()
		out, err := b.r.Run(t.Context(), "/usr/sbin/nft", "list", "set", "inet", "andaru", set)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(string(out), "elements = { ")
		members, _, _ := strings.Cut(rest, " }")
		return members
	}
	want := func(when, set, members string) {
		t.Helper()
		if got := elements(set); got != members {
			t.Errorf("%s: %s holds %q, want %q", when, set, got, members)
		}
	}
	filter := func(sum string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "filter.nft")
		writeFile(t, path, strings.Replace(listing(sum), "\tcomment", "\tset mgmt_zone_4 { type ipv4_addr; }\n\tset mgmt_zone_6 { type ipv6_addr; }\n"+
			"\tset "+ACMESet+" { type ifname; }\n\tset adr_1_4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.0.0/8 }; }\n\tcomment", 1))
		return path
	}
	load := func(sum string) error { t.Helper(); return b.r.loadFilter(t.Context(), filter(sum), "sha256:"+sum) }

	for _, sum := range []string{"11", "22"} {
		if err := load(sum); err != nil {
			t.Fatal(err)
		}
		want(sum, "pfB_Abuse_v4", "192.0.2.1, 198.51.100.0/24")
		want(sum, "pfB_Abuse_v6", "2001:db8::1")
		want(sum, "crowdsec_v4", "")
		want(sum, "adr_1_4", "10.0.0.0/8")
	}
	if flush := string(b.r.flushRanges(t.Context())); strings.Count(flush, "flush set") != 4 || !strings.Contains(flush, "flush set inet andaru adr_1_4\n") {
		t.Errorf("the sets of ranges are %q", flush)
	}

	// The small sets change beside them.
	if err := b.r.loadScript(t.Context(), zoneSets([]netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd00::1")})); err != nil {
		t.Fatal(err)
	}
	if err := b.r.ACMEHTTP01(t.Context(), []string{"ens18", "br0.10"}); err != nil {
		t.Fatal(err)
	}
	want("after a zone's change", "mgmt_zone_4", "100.64.0.1")
	want("after a zone's change", "mgmt_zone_6", "fd00::1")
	if got := elements(ACMESet); !strings.Contains(got, `"ens18"`) || !strings.Contains(got, `"br0.10"`) {
		t.Errorf("the ACME set holds %q", got)
	}
	if err := b.r.loadScript(t.Context(), zoneSets(nil)); err != nil {
		t.Fatal(err)
	}
	want("after a zone lost its addresses", "mgmt_zone_4", "")
	want("after a zone's change", "pfB_Abuse_v4", "192.0.2.1, 198.51.100.0/24")

	// A refill by another process: it holds the lock before the load starts, and changes the file before it lets go.
	refill := exec.Command("python3", "-c", `
import fcntl, sys
lock = open(sys.argv[1]); fcntl.flock(lock, fcntl.LOCK_EX); print("ready", flush=True)
sys.stdin.readline(); open(sys.argv[2], "w").write("203.0.113.0/24\n")`, b.listPath("lock"), b.listPath("pfB_Abuse_v4"))
	out, err := refill.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := refill.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := refill.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = refill.Process.Kill(); _ = refill.Wait() })
	if line := readyLine(out); line != "ready\n" {
		t.Fatalf("the refill did not start: %q", line)
	}
	loaded, third := make(chan error, 1), filter("33")
	go func() { loaded <- b.r.loadFilter(t.Context(), third, "sha256:33") }()
	if _, err := in.Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	if err := <-loaded; err != nil {
		t.Fatal(err)
	}
	want("after the refill", "pfB_Abuse_v4", "203.0.113.0/24")

	// A refused file: the table stays, its lists too.
	b.listFile("pfB_Abuse_v6", "2001:db8::2\n192.0.2.1\n")
	if err := load("44"); err == nil {
		t.Fatal("a file with the other family's address loaded")
	} else if _, ok := errors.AsType[*msg.Error](err); !ok {
		t.Fatalf("not a message for the user: %v", err)
	}
	if comment, err := b.r.loadedComment(t.Context()); err != nil || comment != "sha256:33" {
		t.Fatalf("loaded %q: %v", comment, err)
	}
	want("after a refusal", "pfB_Abuse_v4", "203.0.113.0/24")
	want("after a refusal", "pfB_Abuse_v6", "2001:db8::1")
}
