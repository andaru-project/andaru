package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	// listsDir holds a file for each of pfBlockerNG's sets, and the lock its Outpost changes one under. It belongs to
	// the Outpost's user: whatever is in it is checked before root uses it.
	listsDir = "/var/lib/pfblockerng/sets"
	// listsEmpty says that the loaded filter's lists are empty because a boot or a rollback could not load them.
	listsEmpty = "/run/andaru-boot/lists-empty"
	// maxLists bounds what is read of all the files together: about 4 million IPv4 addresses, more than nft loads in the
	// time it has.
	maxLists = 64 << 20
	// bootListsLimit is how long a boot tries to load the filter with the lists filled. The second try, with them
	// empty, and all else Boot does must fit in what restoreLimit leaves.
	bootListsLimit = 10 * time.Second
	// rollbackListsLimit is the same for a rollback, whose candidates have verbLimit each.
	rollbackListsLimit = verbLimit / 2
)

// Why a list's file refuses the filter's load.
const (
	listsBusy      msg.Key = "generation.lists.busy"
	listUnreadable msg.Key = "generation.lists.unreadable"
	listNotFile    msg.Key = "generation.lists.notFile"
	listTooLarge   msg.Key = "generation.lists.tooLarge"
	listLine       msg.Key = "generation.lists.line"
)

// listSet is a set the renderer (internal/render, Lists) declares empty for one of pfBlockerNG's lists.
var listSet = regexp.MustCompile(`(?m)^\tset ((?:pfB_[0-9A-Za-z_]{1,24}|crowdsec)_v([46])) \{ type ipv[46]_addr; flags interval; auto-merge;(?: comment "[^"\n]*";)? \}$`)

// listName is the name of one of pfBlockerNG's sets.
var listName = regexp.MustCompile(`^(?:pfB_[0-9A-Za-z_]{1,24}|crowdsec)_v[46]$`)

// rangeSet is a set of ranges that can be large: one of pfBlockerNG's lists, or an address alias. No nft keyword matches.
var rangeSet = regexp.MustCompile(`^(?:(?:pfB_[0-9A-Za-z_]{1,24}|crowdsec)_v[46]|adr_[0-9a-z_]+)$`)

// ListsEmpty reports whether the loaded filter's lists are empty because a boot or a rollback could not load them.
func ListsEmpty(root string) bool {
	_, err := os.Lstat(root + listsEmpty)
	return err == nil
}

// damagedLists is the marker's content when a list's file was the reason that no Update but another one mends.
const damagedLists = "damaged\n"

// ListsDamaged reports whether the lists are empty because a list's file does not read. pfBlockerNG's next Update writes it
// again.
func ListsDamaged(root string) bool {
	data, err := os.ReadFile(root + listsEmpty)
	return err == nil && string(data) == damagedLists
}

// damagedList says whether why, an error or a generation's reason, is a list's file that another Update mends. One that is
// too large or whose lock is taken is not.
func damagedList(why error) bool {
	var m *msg.Error
	return errors.As(why, &m) && m != nil && (m.Key == listUnreadable || m.Key == listNotFile || m.Key == listLine)
}

// ListDamaged says whether the generation failed on a list's file that does not read.
func (g Generation) ListDamaged() bool {
	return g.State.State == Failed && g.Reason != nil && damagedList(g.Reason)
}

// markLists records whether the lists are empty in the filter that is loaded, and whether a damaged file is why.
func (r Realizer) markLists(empty, damaged bool) {
	path := r.Root + listsEmpty
	var err error
	if empty {
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			content := "1\n"
			if damaged {
				content = damagedLists
			}
			err = writeAtomic(path, []byte(content), 0o644)
		}
	} else if err = os.Remove(path); errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		slog.Error("record whether pfBlockerNG's lists are empty", "empty", empty, "error", err)
	}
}

// fillLists returns the nft commands that fill the sets script declares for pfBlockerNG's lists from the Outpost's
// files. It returns holding the Outpost's lock, so that no refill comes between the read and the load: unlock releases
// it. A list without a file has no Update yet: its set stays empty. A file that does not read is a *msg.Error.
func (r Realizer) fillLists(ctx context.Context, script []byte) (fill []byte, unlock func(), err error) {
	unlock = func() {}
	sets := listSet.FindAllSubmatch(script, -1)
	if len(sets) == 0 {
		return nil, unlock, nil
	}
	if unlock, err = r.lockLists(ctx); err != nil {
		return nil, func() {}, err
	}
	var out bytes.Buffer
	left := int64(maxLists)
	for _, m := range sets {
		name := string(m[1])
		data, refused := r.listFile(name, string(m[2]) == "6", left)
		if refused != nil {
			unlock()
			return nil, func() {}, refused
		}
		left -= int64(len(data))
		if len(data) > 0 {
			out.WriteString("add element inet andaru " + name + " { ")
			out.Write(bytes.ReplaceAll(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"), []byte(", ")))
			out.WriteString(" }\n")
		}
	}
	return out.Bytes(), unlock, nil
}

// openList opens a file in listsDir, never through a link and never waiting for a FIFO's writer.
func (r Realizer) openList(name string, flag int) (*os.File, error) {
	return os.OpenFile(filepath.Join(r.Root, listsDir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|flag, 0o644)
}

// lockLists takes the lock under which the Outpost changes a set and its file, and waits for it until ctx ends. Without
// the folder there is nothing to lock.
func (r Realizer) lockLists(ctx context.Context) (func(), error) {
	f, err := r.openList("lock", 0)
	if errors.Is(err, fs.ErrNotExist) {
		if f, err = r.openList("lock", os.O_CREATE|os.O_EXCL); err == nil {
			// Whatever the umask: the Outpost's user opens it too.
			err = f.Chmod(0o644)
		} else if errors.Is(err, fs.ErrExist) {
			f, err = r.openList("lock", 0) // the Outpost made it meanwhile
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return func() {}, nil
	}
	for err == nil {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			break
		}
		select {
		case <-ctx.Done():
			err = fmt.Errorf("%w: %w", msg.New(listsBusy), ctx.Err())
		case <-time.After(100 * time.Millisecond):
			err = nil
		}
	}
	if f != nil {
		_ = f.Close()
	}
	return nil, fmt.Errorf("lock pfBlockerNG's lists: %w", err)
}

// listFile returns a set's file of at most limit bytes, each line of it an address or a network of the set's family; nil
// without a file.
func (r Realizer) listFile(name string, v6 bool, limit int64) ([]byte, *msg.Error) {
	f, err := r.openList(name, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if errors.Is(err, syscall.ELOOP) { // a link
		return nil, msg.New(listNotFile).With(map[string]any{"list": name})
	}
	if err != nil {
		return nil, msg.New(listUnreadable).With(map[string]any{"list": name, "detail": err.Error()})
	}
	defer f.Close()
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		return nil, msg.New(listNotFile).With(map[string]any{"list": name})
	}
	var data []byte
	if err == nil && info.Size() <= limit {
		data, err = io.ReadAll(io.LimitReader(f, limit+1))
	}
	if err != nil {
		return nil, msg.New(listUnreadable).With(map[string]any{"list": name, "detail": err.Error()})
	}
	if info.Size() > limit || int64(len(data)) > limit {
		return nil, msg.New(listTooLarge).With(map[string]any{"list": name, "limit": maxLists >> 20})
	}
	n := 0
	for line := range bytes.Lines(data) {
		n++
		member, ended := bytes.CutSuffix(line, []byte("\n"))
		if !ended || !listMember(string(member), v6) {
			// The line is not quoted: who wrote the file may have had it name another.
			return nil, msg.New(listLine).With(map[string]any{"list": name, "line": strconv.Itoa(n)})
		}
	}
	return data, nil
}

// listMember reports whether member is an address or a network of the family in its one spelling, as the Outpost's
// canonical does: only such a line goes into the script that root loads.
func listMember(member string, v6 bool) bool {
	if a, err := netip.ParseAddr(member); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.Is6() == v6 && a.String() == member
	}
	p, err := netip.ParsePrefix(member)
	return err == nil && !p.Addr().Is4In6() && p.Addr().Is6() == v6 && p.Bits() < p.Addr().BitLen() && p.Masked().String() == member
}

// flushRanges returns the nft commands that empty each loaded set of ranges that can be large (rangeSet). At the head of a script that
// replaces the table they change nothing, but without them nft first reads every element of those sets, which takes
// longer than the load itself. When the table does not list, the load is only slower. The kernel takes any text as a set's
// name, and the Outpost may make sets: no other name goes into the script.
func (r Realizer) flushRanges(ctx context.Context) []byte {
	out, loaded, err := listTable(ctx, r.Run)
	if err != nil || !loaded {
		return nil
	}
	var listing struct {
		Nftables []struct {
			Set *struct {
				Name  string
				Flags json.RawMessage // a list, or the one flag alone, by nft's version
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &listing) != nil {
		return nil
	}
	var b strings.Builder
	for _, item := range listing.Nftables {
		if item.Set != nil && bytes.Contains(item.Set.Flags, []byte(`"interval"`)) && rangeSet.MatchString(item.Set.Name) {
			b.WriteString("flush set inet andaru " + item.Set.Name + "\n")
		}
	}
	return []byte(b.String())
}

// loadRestored loads the filter of a generation that a boot or a rollback restores. When it does not load within limit,
// a second try loads it with pfBlockerNG's lists empty, from no file and under no lock: a list that does not read, or
// that is too large for this box, must not leave it behind a filter that refuses everything. The first try takes at most
// half of the time that is left. failed holds why the
// lists did not load, and nil to try with them at all: once they failed, the next generation would fail on the same files.
func (r Realizer) loadRestored(ctx context.Context, path, comment string, limit time.Duration, failed *error) error {
	script, err := os.ReadFile(path)
	if err != nil || !listSet.Match(script) {
		return r.loadFilter(ctx, path, comment)
	}
	if *failed == nil {
		if end, ok := ctx.Deadline(); ok {
			limit = min(limit, time.Until(end)/2)
		}
		try, cancel := context.WithTimeout(ctx, limit)
		err = r.loadFilter(try, path, comment)
		cancel()
		if err == nil {
			return nil
		}
		*failed = err
		slog.Error("the packet filter does not load with pfBlockerNG's lists; they stay empty until it does", "error", err)
	}
	bare, were, wereDamaged := r, ListsEmpty(r.Root), ListsDamaged(r.Root)
	bare.emptyLists, bare.listsDamaged = true, damagedList(*failed)
	if second := bare.loadFilter(ctx, path, comment); second != nil {
		// Unless it is this filter that is loaded, as when only a step after the load failed, what was there before still is.
		if loaded, readErr := r.loadedComment(context.WithoutCancel(ctx)); readErr == nil && loaded != comment {
			r.markLists(were, wereDamaged)
		}
		return errors.Join(err, second)
	}
	return nil
}

// FillLists loads the live generation's filter again in full after a boot or a rollback loaded it with pfBlockerNG's
// lists empty. It does nothing when the lists are there, or when another filter stands in for the live one.
func (r Realizer) FillLists(ctx context.Context) error {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if !ListsEmpty(r.Root) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, verbLimit)
	defer cancel()
	p, err := readPointers(r.dir())
	if err != nil || p.Live == nil {
		return err
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return err
	}
	path, comment, ok, err := r.filter(g)
	if err != nil || !ok {
		return err
	}
	if loaded, err := r.loadedComment(ctx); err != nil || loaded != comment {
		return err
	}
	err = r.loadFilter(ctx, path, comment)
	if err != nil && ListsEmpty(r.Root) {
		r.markLists(true, damagedList(err)) // the files may read by now, or no longer
	}
	return err
}

// entriesFile keeps the entries counted of each set's file by the file's identity, so that a file is read again only once
// the Outpost replaced it.
const entriesFile = "list-entries.json"

type counted struct {
	Dev, Ino, Size uint64
	Mtime          int64
	Entries        int64
}

// listEntries fills in what each of sets holds: as the Outpost counts it, the lines of its file, which it writes once
// nftables has taken the set, or before the set is declared, which the load then fills from the file. A file is read again
// only when its device, inode, size or time of change differ, as a refill replaces it by a rename; reading a set's
// elements from nftables would cost more than the load itself. While the loaded filter's lists are empty, each holds
// none. No file is a list that no Update has filled; one that is no plain file, does not read or is larger than the
// load takes is not known.
func listEntries(root, stateDir string, sets map[string]ListSet) {
	empty := ListsEmpty(root)
	cachePath := filepath.Join(Dir(stateDir), entriesFile)
	var cache map[string]counted
	if data, err := os.ReadFile(cachePath); err == nil {
		_ = json.Unmarshal(data, &cache)
	}
	kept := map[string]counted{}
	r := Realizer{Root: root}
	for name, set := range sets {
		n, ok := r.countEntries(name, cache[name])
		switch {
		case empty:
			n = new(int64)
		case ok.Ino != 0:
			kept[name] = ok
		}
		set.Entries = n
		sets[name] = set
	}
	if fmt.Sprint(kept) != fmt.Sprint(cache) {
		if data, err := json.Marshal(kept); err == nil {
			// A cache that is not written only costs a count at the next read.
			_ = writeAtomic(cachePath, data, 0o600)
		}
	}
}

// countEntries counts the lines of name's file, or takes was when the file is the one counted then. With the count it
// returns the identity to keep, Ino 0 when there is none.
func (r Realizer) countEntries(name string, was counted) (*int64, counted) {
	f, err := r.openList(name, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return new(int64), counted{}
	}
	if err != nil {
		return nil, counted{}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxLists {
		return nil, counted{}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, counted{}
	}
	now := counted{Dev: uint64(st.Dev), Ino: st.Ino, Size: uint64(info.Size()), Mtime: info.ModTime().UnixNano()}
	if was.Ino != 0 && now.Dev == was.Dev && now.Ino == was.Ino && now.Size == was.Size && now.Mtime == was.Mtime {
		return &was.Entries, was
	}
	buf := make([]byte, 64<<10)
	for {
		k, err := f.Read(buf)
		now.Entries += int64(bytes.Count(buf[:k], []byte("\n")))
		if err == io.EOF {
			return &now.Entries, now
		}
		if err != nil {
			return nil, counted{}
		}
	}
}
