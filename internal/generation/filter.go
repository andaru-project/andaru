package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/host"
)

// filterEntry is a generation's packet filter: an nft script loaded from the generation directory, never placed in /run.
const filterEntry = FilterEntry

// FilterEntry is the path a generation, or a render, gives its packet filter: a table, not a file.
const FilterEntry = "nft:inet/andaru"

// ipv6Forwarding is the kernel's global IPv6 switch, under the realizer's root: networkd's per-interface
// IPv6Forwarding= does not route IPv6 by itself. It is on exactly while Andaru's filter is loaded.
const ipv6Forwarding = "/proc/sys/net/ipv6/conf/all/forwarding"

// ipv4Forwarding is the kernel's global IPv4 forwarding switch, under the realizer's root. Both global
// forwarding switches are on exactly while Andaru's filter is loaded so unmanaged add-on tunnel interfaces
// (e.g. tailscale0) can forward without container sysctl writes.
const ipv4Forwarding = "/proc/sys/net/ipv4/conf/all/forwarding"

var (
	tableComment  = regexp.MustCompile(`comment "([^"]+)"`)
	interfaceLine = regexp.MustCompile(`(?m)^# interface (\S+) (\S+)$`)
)

// filter returns the generation's script and its table comment; ok is false for a generation without a filter.
func (r Realizer) filter(g Generation) (path, comment string, ok bool, err error) {
	for _, f := range g.Files {
		if f.Path != filterEntry {
			continue
		}
		data, err := g.content(r.dir(), f)
		if err != nil {
			return "", "", true, err
		}
		m := tableComment.FindSubmatch(data)
		if m == nil {
			return "", "", true, fmt.Errorf("generation %d: its filter has no table comment", g.ID)
		}
		return g.stored(r.dir(), f), string(m[1]), true, nil
	}
	return "", "", false, nil
}

// loadFilter replaces table inet andaru with the generation's in one transaction, with its dynamic aliases' saved
// members and pfBlockerNG's lists, then checks the kernel has it.
func (r Realizer) loadFilter(ctx context.Context, path, comment string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("load the packet filter: %w", err)
	}
	renamed, err := r.currentNames(ctx, data)
	if err != nil {
		return fmt.Errorf("load the packet filter: %w", err)
	}
	// pfBlockerNG's lists too, read first: one that does not read refuses the load before anything changes. The Outpost's
	// lock is held until nft has them.
	var lists []byte
	unlockLists, hasLists := func() {}, listSet.Match(renamed)
	if !r.emptyLists {
		if lists, unlockLists, err = r.fillLists(ctx, renamed); err != nil {
			return fmt.Errorf("load the packet filter: %w", err)
		}
	}
	// The sets of aliases fed from a URL or from host names are filled in the same transaction, never empty between.
	renamed = append(renamed, aliasFill(r.StateDir, renamed)...)
	renamed = append(renamed, scheduleFill(renamed, r.Now())...)
	r.keepCounters(ctx)
	// So is the recovery set, while every card of the management path is missing.
	fill, recovery := recoveryFill(renamed)
	renamed = append(renamed, fill...)
	// And the management zones' address sets, with the addresses their interfaces hold now.
	zoneEnv, zones := r.zoneTarget(ctx, renamed)
	var zonePre []netip.Addr
	if zones {
		zonePre = union(webListenAddresses(zoneEnv), r.listening())
		renamed = append(renamed, zoneSets(zonePre)...)
	} else {
		// A table without management zones drops nothing there: andaru-web stops listening there before it loads.
		r.setZoneListeners(ctx, nil)
	}
	renamed = append(renamed, lists...)
	if r.emptyLists && hasLists {
		r.markLists(true, r.listsDamaged) // before the load: a boot killed after it must not leave them empty unnoticed
	}
	renamed = append(r.flushRanges(ctx), renamed...)
	if bytes.Equal(renamed, data) {
		_, err = r.Run(ctx, "/usr/sbin/nft", "-f", path)
	} else {
		err = r.loadScript(ctx, renamed)
	}
	unlockLists()
	if err != nil {
		return fmt.Errorf("load the packet filter: %w", err)
	}
	loaded, err := r.loadedComment(ctx)
	if err != nil {
		return fmt.Errorf("read back the packet filter: %w", err)
	}
	if loaded == comment {
		if !r.emptyLists || !hasLists {
			r.markLists(false, false)
		}
		prevV4, _ := os.ReadFile(filepath.Join(r.Root, ipv4Forwarding))
		wasOn := bytes.Equal(bytes.TrimSpace(prevV4), []byte("1"))
		if err := r.sysctl(ipv4Forwarding, "1\n"); err != nil {
			return err
		}
		if err := r.sysctl(ipv6Forwarding, "1\n"); err != nil {
			if !wasOn {
				_ = r.sysctl(ipv4Forwarding, "0\n")
			}
			return err
		}
		r.setRecovery(ctx, recovery)
		if zones {
			r.followZones(ctx, zoneEnv, zonePre)
		}
		return nil
	}
	return fmt.Errorf("the loaded packet filter is not this generation's")
}

// listTable lists table inet andaru as JSON without its sets' elements, which nft needs seconds and hundreds of
// megabytes to print for a large set; loaded is false when there is no such table.
func listTable(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (listing []byte, loaded bool, err error) {
	listing, err = run(ctx, "/usr/sbin/nft", "-t", "-j", "list", "table", "inet", "andaru")
	if noTable(err) {
		return nil, false, nil
	}
	return listing, err == nil, err
}

// loadedComment is the comment of the loaded table inet andaru, "" when none is loaded.
func (r Realizer) loadedComment(ctx context.Context) (string, error) {
	out, loaded, err := listTable(ctx, r.Run)
	if err != nil || !loaded {
		return "", err
	}
	var listing struct {
		Nftables []struct {
			Table *struct{ Comment string } `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &listing); err != nil {
		return "", err
	}
	var comment string
	for _, item := range listing.Nftables {
		if item.Table != nil {
			comment = item.Table.Comment
		}
	}
	return comment, nil
}

// currentNames rewrites the interface names in a filter to what the kernel calls each card now, found by its
// permanent MAC: a reboot can name a card differently from when the filter was rendered (its .link file not applied).
func (r Realizer) currentNames(ctx context.Context, script []byte) ([]byte, error) {
	cards := interfaceLine.FindAllSubmatch(script, -1)
	if len(cards) == 0 {
		return script, nil
	}
	out, err := r.Run(ctx, "/usr/bin/ip", "-d", "-j", "address", "show")
	if err != nil {
		return nil, err
	}
	links, err := host.ParseLinks(out)
	if err != nil {
		return nil, err
	}
	var pairs []string
	for n, c := range cards {
		was, mac := string(c[1]), string(c[2])
		// Virtual links inherit their parent's MAC; only the card itself carries its name.
		i := slices.IndexFunc(links, func(l host.LinkStatus) bool { return l.Kind == "" && strings.EqualFold(l.PermanentAddress, mac) })
		switch {
		case i < 0:
			// Fail closed: ':' is invalid in an interface name, so the absent card's rules match nothing.
			// Numbered, not named after it: nft refuses names over 15 characters.
			pairs = append(pairs, `"`+was+`"`, `"gone:`+strconv.Itoa(n)+`"`)
		case links[i].Name != was:
			pairs = append(pairs, `"`+was+`"`, `"`+links[i].Name+`"`)
		}
	}
	// Names appear only quoted; one Replacer swaps two cards' names without clobbering.
	return []byte(strings.NewReplacer(pairs...).Replace(string(script))), nil
}

// sysctl writes a kernel switch; one that does not exist (IPv6 on a kernel booted without it) has nothing to set.
func (r Realizer) sysctl(path, value string) error {
	f, err := os.OpenFile(filepath.Join(r.Root, path), os.O_WRONLY|os.O_TRUNC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	return errors.Join(err, f.Close())
}

// dropFilter removes table inet andaru; a table already gone is success.
func (r Realizer) dropFilter(ctx context.Context) error {
	loaded, err := r.tableLoaded(ctx)
	if err != nil {
		return err
	}
	if !loaded {
		// No filter opens the recovery segments, so their record goes even when there was none to drop.
		r.setRecovery(ctx, nil)
		r.setZoneListeners(ctx, nil)
		r.markLists(false, false)
		return nil
	}
	return r.deleteTable(ctx)
}

// tableLoaded reports whether table inet andaru exists. Without nft installed Andaru never loaded one.
func (r Realizer) tableLoaded(ctx context.Context) (bool, error) {
	_, loaded, err := listTable(ctx, r.Run)
	return loaded, err
}

// noTable reports nft's answer for an absent table: ENOENT on stderr, which the runner puts in its error; anything
// else may leave it loaded.
func noTable(err error) bool {
	return err != nil && (errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "Error: No such file or directory"))
}

// deleteTable switches forwarding off and removes the loaded table.
func (r Realizer) deleteTable(ctx context.Context) error {
	// Forwarding was Andaru's, switched on with its filter; it goes before the filter does.
	for _, path := range []string{ipv4Forwarding, ipv6Forwarding} {
		if err := r.sysctl(path, "0\n"); err != nil {
			return err
		}
	}
	r.keepCounters(ctx)
	_, err := r.Run(ctx, "/usr/sbin/nft", "delete", "table", "inet", "andaru")
	if err == nil {
		// Without Andaru's filter nothing opens the recovery segments, nor the management zones.
		r.setRecovery(ctx, nil)
		r.setZoneListeners(ctx, nil)
		r.markLists(false, false)
	}
	return err
}

// toward moves the host to target's files, tightening first and loosening last: a target with a filter
// has it loaded before its files; without one the files go first and the table last.
func (r Realizer) toward(ctx context.Context, target *Generation, place func() error) error {
	if target == nil {
		// No generation: the host goes back to its bare filter, tightened first. Its counters are kept first.
		r.keepCounters(ctx)
		if err := r.bareFilter(ctx); err != nil {
			return err
		}
		return place()
	}
	path, comment, ok, err := r.filter(*target)
	if err != nil {
		return err
	}
	if ok {
		if err := r.loadFilter(ctx, path, comment); err != nil {
			return err
		}
		return place()
	}
	// nft must answer before any file moves, or the files could end up under a filter that cannot be removed.
	loaded, err := r.tableLoaded(ctx)
	if err != nil {
		return err
	}
	if err := place(); err != nil || !loaded {
		return err
	}
	return r.deleteTable(ctx)
}
