package generation

import (
	"os"
	"testing"
)

// journals are the drop-ins of the journals, and what makes each journald read its own.
var journals = []struct{ dropIn, reread string }{
	{journaldDropIn, "systemctl reload systemd-journald.service"},
	{journaldFirewallDropIn, "systemctl try-restart systemd-journald@firewall.service"},
	{journaldDNSDropIn, "systemctl try-restart systemd-journald@dns.service"},
}

// A journald reads its settings again when its drop-in comes, changes or goes, and is left alone otherwise, also when
// another's changes.
func TestJournalSettings(t *testing.T) {
	for i, j := range journals {
		if !allowed(j.dropIn) || modeFor(j.dropIn) != "0644" {
			t.Fatalf("%s is not a generation file", j.dropIn)
		}
		b := newBench(t)
		b.live(one)
		for k, s := range []struct {
			dropIn string
			reads  int
		}{{"[Journal]\nMaxRetentionSec=7day\n", 1}, {"[Journal]\nMaxRetentionSec=7day\n", 0}, {"[Journal]\nMaxRetentionSec=90day\n", 1}, {"", 1}, {"", 0}} {
			set := map[string]string{"50-andaru-eth0.network": uplinkDHCP}
			if k%2 == 1 {
				set["50-andaru-eth0.network"] = uplinkStatic // every apply changes something
			}
			if s.dropIn != "" {
				set[j.dropIn] = s.dropIn
			}
			b.net.argv = nil
			id := b.gen(set)
			if err := b.r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			if err := b.r.Confirm(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			for l, other := range journals {
				want := 0
				if l == i {
					want = s.reads
				}
				if got := b.net.ran(other.reread); got != want {
					t.Errorf("%s, step %d: %q ran %d times: %q", j.dropIn, k, other.reread, got, b.net.argv)
				}
			}
		}
	}
}

// A rollback puts the settings from before back, and the journald reads them.
func TestJournalSettingsRollback(t *testing.T) {
	for _, j := range journals {
		b := newBench(t)
		b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, j.dropIn: "[Journal]\nMaxRetentionSec=7day\n"})
		id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, j.dropIn: "[Journal]\nMaxRetentionSec=90day\n"})
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		b.net.argv = nil
		if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(b.r.Root + j.dropIn); err != nil || string(got) != "[Journal]\nMaxRetentionSec=7day\n" || b.net.ran(j.reread) != 1 {
			t.Errorf("%s holds %q after the rollback: %q", j.dropIn, got, b.net.argv)
		}
	}
}

// After a reboot each journald may have started on the image's settings: boot makes it read the placed drop-in.
func TestJournalSettingsBoot(t *testing.T) {
	for _, j := range journals {
		b := newBench(t)
		b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, j.dropIn: "[Journal]\nMaxRetentionSec=7day\n"})
		b.reboot()
		b.net.argv = nil
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		if b.net.ran(j.reread) != 1 {
			t.Fatalf("%s: not read: %q", j.dropIn, b.net.argv)
		}
	}
}
