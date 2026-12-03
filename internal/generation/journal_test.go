package generation

import "testing"

// journald reads its retention again when the drop-in comes, changes or goes, and is left alone otherwise.
func TestJournalRetention(t *testing.T) {
	if !allowed(journaldDropIn) || modeFor(journaldDropIn) != "0644" {
		t.Fatal("the journald drop-in is not a generation file")
	}
	b := newBench(t)
	b.live(one)
	reload := "systemctl reload systemd-journald.service"
	for i, s := range []struct {
		dropIn  string
		reloads int
	}{{"[Journal]\nMaxRetentionSec=7day\n", 1}, {"[Journal]\nMaxRetentionSec=7day\n", 0}, {"[Journal]\nMaxRetentionSec=90day\n", 1}, {"", 1}, {"", 0}} {
		set := map[string]string{"50-andaru-eth0.network": uplinkDHCP}
		if i%2 == 1 {
			set["50-andaru-eth0.network"] = uplinkStatic // every apply changes something
		}
		if s.dropIn != "" {
			set[journaldDropIn] = s.dropIn
		}
		b.net.argv = nil
		id := b.gen(set)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if got := b.net.ran(reload); got != s.reloads {
			t.Errorf("step %d: %d reloads: %q", i, got, b.net.argv)
		}
	}
}

// After a reboot journald started on the image's retention: boot makes it read the placed drop-in.
func TestJournalRetentionBoot(t *testing.T) {
	b := newBench(t)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, journaldDropIn: "[Journal]\nMaxRetentionSec=7day\n"})
	b.reboot()
	b.net.argv = nil
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl reload systemd-journald.service") != 1 {
		t.Fatalf("not reloaded: %q", b.net.argv)
	}
}
