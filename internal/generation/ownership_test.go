package generation

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andaru-project/andaru/internal/kept"
)

// setUp gives the box a kept copy, as a box set up before has: no generation running then means deny-all.
func (b *bench) setUp() {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Join(b.net.root, kept.Root, "first"), 0o700); err != nil {
		b.t.Fatal(err)
	}
}

// setUpBench is a box that was set up and runs no generation: deny-all loaded, eth1 present.
func setUpBench(t *testing.T) *bench {
	t.Helper()
	b := newBench(t)
	b.setUp()
	if err := b.r.DenyAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.net.devices["eth1"] = true
	return b
}

const lanFilter = "table inet andaru {\n\tcomment \"generation lan\"\n}\n"

func TestFailedApplyOfABoxSetUpKeepsDenyAll(t *testing.T) {
	b := setUpBench(t)
	// Its link is missing: verification fails and the files go back to none.
	id := b.gen(map[string]string{"50-andaru-eth9.network": "[Match]\nName=eth9\n\n[Network]\nAddress=192.0.2.1/24\n", filterEntry: lanFilter})
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("activated a generation whose link is missing")
	}
	if b.net.table != denyAllComment {
		t.Fatalf("filter after the failed apply = %q", b.net.table)
	}
}

func TestRollbackOfABoxSetUpKeepsDenyAll(t *testing.T) {
	b := setUpBench(t)
	id := b.gen(map[string]string{"50-andaru-eth1.network": "[Match]\nName=eth1\n\n[Network]\nAddress=192.0.2.1/24\n", filterEntry: lanFilter})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	if b.net.table != denyAllComment {
		t.Fatalf("filter after the rollback = %q", b.net.table)
	}
	if b.exists("run/systemd/network/50-andaru-eth1.network") {
		t.Fatal("the rolled-back files stayed")
	}
}
