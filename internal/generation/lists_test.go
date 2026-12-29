package generation

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

// listing is a filter that declares the sets of three lists, after the table's comment as the renderer writes them.
func listing(sum string) string {
	return strings.Replace(script(sum), "\n}\n", "\n\tset pfB_Abuse_v4 { type ipv4_addr; flags interval; auto-merge; comment \"ipl_abuse\"; }\n"+
		"\tset pfB_Abuse_v6 { type ipv6_addr; flags interval; auto-merge; comment \"ipl_abuse\"; }\n"+
		"\tset crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; comment \"combined:crowdsec\"; }\n}\n", 1)
}

const (
	abuse4 = "add element inet andaru pfB_Abuse_v4 { 192.0.2.1, 198.51.100.0/24 }\n"
	abuse6 = "add element inet andaru pfB_Abuse_v6 { 2001:db8::1 }\n"
)

func withLists(files map[string]string, sum string) map[string]string {
	out := maps.Clone(files)
	out[filterEntry] = listing(sum)
	return out
}

// listBench is a bench whose Outpost has a file for two of the three lists.
func listBench(t *testing.T) *bench {
	t.Helper()
	b := newBench(t)
	b.listFile("pfB_Abuse_v4", "192.0.2.1\n198.51.100.0/24\n")
	b.listFile("pfB_Abuse_v6", "2001:db8::1\n")
	return b
}

func (b *bench) listPath(name string) string { return filepath.Join(b.net.root, listsDir, name) }

func (b *bench) listFile(name, body string) { b.t.Helper(); writeFile(b.t, b.listPath(name), body) }

// listLock takes the Outpost's lock when it is free.
func (b *bench) listLock() (free bool, release func()) {
	b.t.Helper()
	f, err := os.OpenFile(b.listPath("lock"), os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		b.t.Fatal(err)
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	return err == nil, func() { _ = f.Close() }
}

// runs applies and confirms a generation of files.
func (b *bench) runs(files map[string]string) int {
	b.t.Helper()
	id := b.gen(files)
	if err := b.r.Activate(b.t.Context(), id); err != nil {
		b.t.Fatal(err)
	}
	if err := b.r.Confirm(b.t.Context(), id); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// fullLoadsFail has nft refuse every load that fills a list, and counts them.
func (b *bench) fullLoadsFail() (tried *int) {
	tried = new(int)
	b.net.onRun = func(command string) {
		b.net.fail = ""
		if path, ok := strings.CutPrefix(command, "nft -f "); ok {
			if data, _ := os.ReadFile(path); strings.Contains(string(data), "add element inet andaru pfB_") {
				*tried++
				b.net.fail = "nft -f"
			}
		}
	}
	return tried
}

// Each list's set is filled from its file in the transaction that loads the filter, under the Outpost's lock; a list
// without a file stays empty.
func TestListsAreFilledWithTheLoad(t *testing.T) {
	b := listBench(t)
	held := false
	b.net.onRun = func(command string) {
		if strings.HasPrefix(command, "nft -f ") {
			free, release := b.listLock()
			release()
			held = !free
		}
	}
	b.runs(withLists(one, "11"))
	if !strings.HasSuffix(b.net.script, abuse4+abuse6) || strings.Contains(b.net.script, "element inet andaru crowdsec") {
		t.Fatalf("loaded %q", b.net.script)
	}
	if !held {
		t.Error("the filter loaded without the Outpost's lock")
	}
	if free, release := b.listLock(); !free {
		t.Error("the lock is still held after the load")
	} else {
		release()
	}
	info, err := os.Stat(b.listPath("lock"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the Outpost's user cannot open the lock: %v %v", info, err)
	}
}

// Without the Outpost's folder, as before its first start, the lists are empty and nothing is made in its place.
func TestListsWithoutTheirFolder(t *testing.T) {
	b := newBench(t)
	b.runs(withLists(one, "11"))
	if strings.Contains(b.net.script, "add element") || b.exists("var/lib/andaru/pfblockerng") {
		t.Fatalf("loaded %q", b.net.script)
	}
}

// The folder belongs to another user: whatever is there, root loads addresses of the set's family from a plain file and
// nothing else, and an error never says what a file holds.
func TestListFileRefused(t *testing.T) {
	body := func(body string) func(*bench, string) {
		return func(b *bench, path string) { writeFile(b.t, path, body) }
	}
	do := func(b *bench, err error) {
		b.t.Helper()
		if err != nil {
			b.t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		make func(b *bench, path string)
		key  msg.Key
		line string
	}{
		"a link": {func(b *bench, path string) {
			b.listFile("other", "192.0.2.1\n")
			do(b, os.Symlink("other", path))
		}, listNotFile, ""},
		"a FIFO":            {func(b *bench, path string) { do(b, syscall.Mkfifo(path, 0o644)) }, listNotFile, ""},
		"a folder":          {func(b *bench, path string) { do(b, os.Mkdir(path, 0o755)) }, listNotFile, ""},
		"too large":         {func(b *bench, path string) { writeFile(b.t, path, ""); do(b, os.Truncate(path, maxLists+1)) }, listTooLarge, ""},
		"the other family":  {body("192.0.2.1\n2001:db8::1\n"), listLine, "2"},
		"a command":         {body("192.0.2.1\n192.0.2.2 }; flush ruleset; #\n"), listLine, "2"},
		"a host's name":     {body("secret.example.com\n"), listLine, "1"},
		"an empty line":     {body("192.0.2.1\n\n192.0.2.2\n"), listLine, "2"},
		"a space":           {body("192.0.2.1 \n"), listLine, "1"},
		"a carriage return": {body("192.0.2.1\r\n"), listLine, "1"},
		"a range":           {body("192.0.2.1-192.0.2.9\n"), listLine, "1"},
		"host bits":         {body("192.0.2.1/24\n"), listLine, "1"},
		"a whole prefix":    {body("192.0.2.1/32\n"), listLine, "1"},
		"a mapped address":  {body("::ffff:192.0.2.1\n"), listLine, "1"},
		"cut short":         {body("192.0.2.1\n192.0.2"), listLine, "2"},
		"cut after a digit": {body("192.0.2.1\n192.0.2.2"), listLine, "2"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.runs(filtered(one, "11"))
			if err := os.MkdirAll(b.listPath(""), 0o755); err != nil {
				t.Fatal(err)
			}
			c.make(b, b.listPath("pfB_Abuse_v4"))
			loads := b.net.ran("nft -f")
			id := b.gen(withLists(two, "22"))
			err := b.r.Activate(t.Context(), id)
			refused := b.read(id).Reason
			if err == nil || refused == nil || refused.Key != c.key || refused.Params["list"] != "pfB_Abuse_v4" {
				t.Fatalf("%v, reason %+v", err, refused)
			}
			if line, _ := refused.Params["line"].(string); line != c.line {
				t.Errorf("line %q, want %q", line, c.line)
			}
			if strings.Contains(err.Error(), "192.0.2") || strings.Contains(err.Error(), "example.com") {
				t.Errorf("the error says what the file holds: %v", err)
			}
			if _, all, err := List(b.r.dir()); err != nil || all[0].ListDamaged() != (c.key != listTooLarge) {
				t.Errorf("a damaged file: %v, %v", !(c.key != listTooLarge), err)
			}
			// The apply changed nothing: the live filter and files stay, and the Outpost's lock is free.
			b.wantDisk(one)
			if b.net.ran("nft -f") != loads || b.net.table != "sha256:11" {
				t.Errorf("a filter loaded: %q", b.net.argv)
			}
			if free, release := b.listLock(); !free {
				t.Error("the lock is still held")
			} else {
				release()
			}
		})
	}
}

func TestListMember(t *testing.T) {
	for member, v6 := range map[string]bool{"0.0.0.0": false, "0.0.0.0/0": false, "10.0.0.0/8": false, "::": true, "::/0": true, "2001:db8::/32": true, "fe80::1": true} {
		if !listMember(member, v6) || listMember(member, !v6) {
			t.Errorf("%s", member)
		}
	}
	for _, member := range []string{"", "fe80::1%eth0", "2001:DB8::1", "2001:db8:0::1", "010.0.0.1", "::1/128", "10.0.0.0/08", "::ffff:10.0.0.0/104"} {
		if listMember(member, false) || listMember(member, true) {
			t.Errorf("%q is a member", member)
		}
	}
}

// The load waits for a refill that holds the lock, and no longer than its context.
func TestListsWaitForTheOutpost(t *testing.T) {
	b := listBench(t)
	synctest.Test(t, func(t *testing.T) {
		_, release := b.listLock()
		go func() {
			time.Sleep(3 * time.Second)
			b.listFile("pfB_Abuse_v4", "203.0.113.1\n")
			release()
		}()
		fill, unlock, err := b.r.fillLists(t.Context(), []byte(listing("11")))
		if err != nil || !strings.Contains(string(fill), "pfB_Abuse_v4 { 203.0.113.1 }") {
			t.Fatalf("filled %q: %v", fill, err)
		}
		unlock()
	})
	synctest.Test(t, func(t *testing.T) {
		_, release := b.listLock()
		defer release()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, _, err := b.r.fillLists(ctx, []byte(listing("11"))); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a lock never released: %v", err)
		} else if refused, ok := errors.AsType[*msg.Error](err); !ok || refused.Key != listsBusy {
			t.Fatalf("a lock never released is told as %v", err)
		}
	})
}

// The limit is on all the files together.
func TestListsTooLargeTogether(t *testing.T) {
	b := listBench(t)
	b.listFile("crowdsec_v4", "192.0.2.1\n")
	if data, refused := b.r.listFile("crowdsec_v4", false, 10); refused != nil || len(data) != 10 {
		t.Fatalf("a file of the limit's size: %q %v", data, refused)
	}
	b.listFile("pfB_Abuse_v4", strings.Repeat("192.0.2.1\n", maxLists/10))
	_, _, err := b.r.fillLists(t.Context(), []byte(listing("11")))
	if refused, ok := errors.AsType[*msg.Error](err); !ok || refused.Key != listTooLarge || refused.Params["list"] != "pfB_Abuse_v6" {
		t.Fatalf("%v", err)
	}
}

// A lock that is a link is not followed: what it names is not the Outpost's to choose.
func TestListsLockIsNoLink(t *testing.T) {
	b := listBench(t)
	if err := os.Symlink("pfB_Abuse_v4", b.listPath("lock")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.r.fillLists(t.Context(), []byte(listing("11"))); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("%v", err)
	}
}

// A boot whose filter does not load with the lists comes up with the same generation and the lists empty, and says so;
// FillLists loads the live filter in full again once that works.
func TestBootWithoutTheLists(t *testing.T) {
	for name, breakIt := range map[string]func(b *bench) (mend func()){
		"a file that does not read": func(b *bench) func() {
			b.listFile("pfB_Abuse_v4", "no address\n")
			return func() { b.listFile("pfB_Abuse_v4", "192.0.2.1\n198.51.100.0/24\n") }
		},
		"nft refuses them": func(b *bench) func() {
			b.fullLoadsFail()
			return func() { b.net.onRun, b.net.fail = nil, "" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := listBench(t)
			b.runs(filtered(one, "11"))
			second := b.runs(withLists(two, "22"))
			mend := breakIt(b)
			b.reboot()
			b.net.table = ""
			if err := b.r.Boot(t.Context()); err != nil {
				t.Fatal(err)
			}
			if b.net.table != "sha256:22" || deref(b.pointers().Live) != second || strings.Contains(b.net.script, "add element inet andaru pfB_") {
				t.Fatalf("table %q, live %v, loaded %q", b.net.table, b.pointers().Live, b.net.script)
			}
			if !ListsEmpty(b.net.root) {
				t.Fatal("the lists are empty and nothing says so")
			}
			if damaged := name == "a file that does not read"; ListsDamaged(b.net.root) != damaged {
				t.Fatalf("after the boot, damaged: %v", !damaged)
			}
			if err := b.r.FillLists(t.Context()); err == nil || !ListsEmpty(b.net.root) {
				t.Fatalf("the lists still do not load: %v", err)
			}
			if damaged := name == "a file that does not read"; ListsDamaged(b.net.root) != damaged {
				t.Fatalf("damaged: %v", !damaged)
			}
			// The mark follows what the last try found.
			b.listFile("pfB_Abuse_v4", "no address\n")
			if err := b.r.FillLists(t.Context()); err == nil || !ListsDamaged(b.net.root) {
				t.Fatalf("a file damaged since: %v", err)
			}
			b.listFile("pfB_Abuse_v4", "192.0.2.1\n198.51.100.0/24\n")
			b.fullLoadsFail()
			if err := b.r.FillLists(t.Context()); err == nil || ListsDamaged(b.net.root) || !ListsEmpty(b.net.root) {
				t.Fatalf("a file mended since: %v", err)
			}
			b.net.onRun, b.net.fail = nil, ""
			mend()
			if err := b.r.FillLists(t.Context()); err != nil || ListsEmpty(b.net.root) || !strings.HasSuffix(b.net.script, abuse4+abuse6) {
				t.Fatalf("%v, loaded %q", err, b.net.script)
			}
			loads := b.net.ran("nft -f")
			if err := b.r.FillLists(t.Context()); err != nil || b.net.ran("nft -f") != loads {
				t.Fatalf("loaded again with nothing missing: %v", err)
			}
		})
	}
}

// Once a load with the lists failed, the next candidate is not tried with them: it would fail on the same files, and
// take its time too.
func TestBootTriesTheListsOnce(t *testing.T) {
	b := listBench(t)
	first := b.runs(withLists(one, "11"))
	second := b.runs(withLists(two, "22"))
	b.reboot()
	b.net.table = ""
	full := 0
	b.net.onRun = func(command string) {
		b.net.fail = ""
		if path, ok := strings.CutPrefix(command, "nft -f "); ok {
			data, _ := os.ReadFile(path)
			lists := strings.Contains(string(data), "add element inet andaru pfB_")
			if lists {
				full++
			}
			if lists || strings.Contains(string(data), "sha256:22") {
				b.net.fail = "nft -f"
			}
		}
	}
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if full != 1 || b.net.table != "sha256:11" || deref(b.pointers().Live) != first || !ListsEmpty(b.net.root) {
		t.Fatalf("%d loads with the lists, table %q, live %v (not %d)", full, b.net.table, b.pointers().Live, second)
	}
}

// The boot waits for the Outpost's lock no longer than its limit for the lists.
func TestBootDoesNotWaitForTheOutpost(t *testing.T) {
	b := listBench(t)
	var failed error
	path := filepath.Join(t.TempDir(), "filter.nft")
	writeFile(t, path, listing("11"))
	synctest.Test(t, func(t *testing.T) {
		_, release := b.listLock()
		defer release()
		start := time.Now() // the bubble's clock
		if err := b.r.loadRestored(t.Context(), path, "sha256:11", bootListsLimit, &failed); err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start); waited != bootListsLimit {
			t.Errorf("waited %v", waited)
		}
	})
	if failed == nil || b.net.table != "sha256:11" || !ListsEmpty(b.net.root) {
		t.Fatalf("failed %v, table %q", failed, b.net.table)
	}
	// With less time than that, half of it is left for the second try.
	failed = nil
	synctest.Test(t, func(t *testing.T) {
		_, release := b.listLock()
		defer release()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		start := time.Now() // the bubble's clock
		if err := b.r.loadRestored(ctx, path, "sha256:11", bootListsLimit, &failed); err != nil || time.Since(start) != 6*time.Second {
			t.Fatalf("waited %v: %v", time.Since(start), err)
		}
	})
	// A second try that fails leaves what was loaded, lists and all.
	b.r.markLists(false, false)
	b.net.fail, failed, b.net.table = "nft -f", nil, "sha256:00"
	if err := b.r.loadRestored(t.Context(), path, "sha256:11", bootListsLimit, &failed); err == nil || ListsEmpty(b.net.root) {
		t.Fatalf("the marker says the lists are empty, though no filter loaded: %v", err)
	}
	// One that loaded, and failed only at a later step, left them empty.
	b.net.fail, failed = "", errors.New("earlier")
	b.net.onRun = func(command string) {
		b.net.fail = ""
		if b.net.table == "sha256:11" && command == "nft -t -j list table inet andaru" {
			b.net.fail, b.net.onRun = "nft -t", func(string) { b.net.fail = "" }
		}
	}
	if err := b.r.loadRestored(t.Context(), path, "sha256:11", bootListsLimit, &failed); err == nil || !ListsEmpty(b.net.root) {
		t.Fatalf("the lists are empty and nothing says so: %v", err)
	}
}

// A rollback falls back in the same way; an apply does not: it fails, and what ran before comes back.
func TestRollbackWithoutTheLists(t *testing.T) {
	b := listBench(t)
	first := b.runs(withLists(one, "11"))
	second := b.gen(withLists(two, "22"))
	if err := b.r.Activate(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	tried := b.fullLoadsFail()
	if err := b.timerFires(second); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(one)
	if *tried != 1 || b.net.table != "sha256:11" || deref(b.pointers().Live) != first || !ListsEmpty(b.net.root) {
		t.Fatalf("%d loads with the lists, table %q, live %v", *tried, b.net.table, b.pointers().Live)
	}

	*tried = 0
	if err := b.r.Activate(t.Context(), b.gen(withLists(two, "33"))); err == nil {
		t.Fatal("an apply went on with empty lists")
	}
	if *tried == 0 || b.net.table != "sha256:11" {
		t.Fatalf("%d loads with the lists, table %q", *tried, b.net.table)
	}
}

// Any full load clears the marker, and a filter without lists has none missing. A filter that stands in for the live
// one is not replaced by FillLists.
func TestListsMarker(t *testing.T) {
	b := listBench(t)
	b.runs(withLists(one, "11"))
	mark := func() {
		t.Helper()
		b.r.markLists(true, false)
		if !ListsEmpty(b.net.root) {
			t.Fatal("no marker")
		}
	}
	mark()
	b.runs(withLists(two, "22"))
	if ListsEmpty(b.net.root) {
		t.Error("the marker stays after a full load")
	}

	mark()
	table, loads := b.net.table, b.net.ran("nft -f")
	b.net.table = denyAllComment
	if err := b.r.FillLists(t.Context()); err != nil || b.net.ran("nft -f") != loads {
		t.Errorf("the stand-in filter was replaced: %v", err)
	}
	b.net.table = table

	b.runs(filtered(one, "33"))
	if ListsEmpty(b.net.root) {
		t.Error("the marker stays with a filter that has no lists")
	}
	mark()
	if err := b.r.dropFilter(t.Context()); err != nil || ListsEmpty(b.net.root) {
		t.Errorf("the marker stays without a filter: %v", err)
	}
}

// The script that replaces a table empties its sets of ranges first, as nft would read them all otherwise, and so does
// the copy nft -c checks. nft writes a set's one flag as a list or alone, by its version.
func TestLoadedRangesAreFlushedFirst(t *testing.T) {
	b := listBench(t)
	run := b.r.Run
	flags := `["interval"]`
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := run(ctx, name, args...)
		if err == nil && slices.Equal(args, []string{"-t", "-j", "list", "table", "inet", "andaru"}) {
			out = []byte(strings.TrimSuffix(string(out), "]}") + `,{"set":{"family":"inet","name":"pfB_Abuse_v4","table":"andaru","type":"ipv4_addr","flags":` + flags + `}}` +
				`,{"set":{"name":"x\nflush ruleset","flags":["interval"]}},{"set":{"name":"counter","flags":["interval"]}}` +
				`,{"set":{"name":"attempted_4","flags":["timeout","dynamic"]}},{"set":{"name":"uplinks"}}]}`)
		}
		return out, err
	}
	const flush = "flush set inet andaru pfB_Abuse_v4\n"
	b.runs(withLists(one, "11")) // no table is loaded yet
	if strings.Contains(b.net.script, "flush set") {
		t.Fatalf("the first load flushes: %q", b.net.script)
	}
	checked := ""
	b.net.onRun = func(command string) {
		if path, ok := strings.CutPrefix(command, "nft -c -f "); ok {
			data, _ := os.ReadFile(path)
			checked = string(data)
		}
	}
	for i, form := range []string{`["interval"]`, `"interval"`} {
		flags, checked = form, ""
		sum := []string{"22", "33"}[i]
		b.runs(withLists(two, sum))
		if want := flush + listing(sum); checked != want || !strings.HasPrefix(b.net.script, want) || strings.Count(b.net.script, "flush set") != 1 {
			t.Fatalf("flags %s: checked %q, loaded %q", form, checked, b.net.script)
		}
	}
	// So does a filter that stands in for a generation's: it has to load on a box its lists filled.
	b.net.onRun = func(command string) {
		if path, ok := strings.CutPrefix(command, "nft -f "); ok {
			data, _ := os.ReadFile(path)
			checked = string(data)
		}
	}
	if err := b.r.DenyAll(t.Context()); err != nil || !strings.HasPrefix(checked, flush+"table inet andaru\n") {
		t.Fatalf("%v, loaded %q", err, checked)
	}
}
