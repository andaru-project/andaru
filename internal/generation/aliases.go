package generation

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/aliasfeed"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// dynamicSet is a set the filter declares without elements for an address alias fed from a URL or from host names,
// with the hash of the source it was rendered for: the renderer gives every other address set its elements.
var dynamicSet = regexp.MustCompile(`(?m)^\tset (adr_[0-9a-z_]+)_([46]) \{ type ipv[46]_addr; flags interval; auto-merge; comment "feed:([0-9a-f]{16})"; \}$`)

// feedSet is a set dynamicSet matched: its name and family, the hash of its source, and the alias it is for by the
// state directory, "" when no state file names it.
type feedSet struct{ name, family, id, hash string }

// feedSets returns each set script declares for an alias fed from a URL or from host names.
func feedSets(stateDir string, script []byte) []feedSet {
	sets := dynamicSet.FindAllSubmatch(script, -1)
	if len(sets) == 0 {
		return nil
	}
	// A set is named after its alias with every hyphen an underscore.
	ids := map[string]string{}
	for id := range aliasfeed.Sources(stateDir) {
		ids[strings.ReplaceAll(id, "-", "_")] = id
	}
	out := make([]feedSet, len(sets))
	for i, m := range sets {
		out[i] = feedSet{string(m[1]) + "_" + string(m[2]), string(m[2]), ids[string(m[1])], string(m[3])}
	}
	return out
}

// LiveFeeds returns the hashes of the sources the live generation's filter fills its alias sets from, by alias, for
// those with a state file, and of those that its policies for DNS clients use: none without a live generation.
func LiveFeeds(stateDir string) (map[string][]string, error) {
	dir := Dir(stateDir)
	p, err := readPointers(dir)
	if err != nil || p.Live == nil {
		return nil, err
	}
	g, err := read(dir, *p.Live, p)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, f := range g.Files {
		if f.Path != filterEntry && f.Path != pfblockerng.PlatformFile {
			continue
		}
		data, err := g.content(dir, f)
		if err != nil {
			return nil, err
		}
		if f.Path == pfblockerng.PlatformFile {
			for id, hash := range pfblockerng.Feeds(data) {
				if !slices.Contains(out[id], hash) {
					out[id] = append(out[id], hash)
				}
			}
			continue
		}
		for _, s := range feedSets(stateDir, data) {
			if s.id != "" && !slices.Contains(out[s.id], s.hash) {
				out[s.id] = append(out[s.id], s.hash)
			}
		}
	}
	return out, nil
}

// aliasFill returns the nft commands that load each such set script declares with the last good members of the
// source its comment names, from that source's state file: a source without one, or one that cannot be read, has its
// sets flushed only, so they match nothing.
func aliasFill(stateDir string, script []byte) []byte {
	sets := feedSets(stateDir, script)
	if len(sets) == 0 {
		return nil
	}
	// Each source is read once, so its two families' sets hold the same version of its list.
	type source struct{ id, hash string }
	type members struct{ v4, v6 []string }
	read := map[source]members{}
	var out strings.Builder
	for _, set := range sets {
		var list []string
		if set.id != "" {
			key := source{set.id, set.hash}
			m, ok := read[key]
			if !ok {
				m.v4, m.v6 = readMembers(stateDir, set.id, set.hash)
				read[key] = m
			}
			if list = m.v4; set.family == "6" {
				list = m.v6
			}
		}
		out.WriteString("flush set inet andaru " + set.name + "\n")
		if len(list) > 0 {
			out.WriteString("add element inet andaru " + set.name + " { " + strings.Join(list, ", ") + " }\n")
		}
	}
	return []byte(out.String())
}

// readMembers reads a source's members by family, checked again: a state that does not read gives none, and is left
// for the engine to move aside.
func readMembers(stateDir, id, hash string) (v4, v6 []string) {
	s, err := aliasfeed.Read(stateDir, id, hash)
	if err != nil {
		slog.Warn("alias set not filled; it matches nothing", "alias", id, "error", err)
		return nil, nil
	}
	list, merr := aliasfeed.Members(s.Members) // a *msg.Error: in err, a nil one would not be nil
	if merr != nil {
		slog.Warn("alias set not filled; it matches nothing", "alias", id, "error", merr)
		return nil, nil
	}
	return aliasfeed.Split(list)
}

// FillAliases loads the last good members of each address alias fed from a URL or from host names into the live
// filter's sets, in one transaction. Unless the live generation's filter is the one loaded (not a deny-all or factory
// filter standing in for it), there is nothing to fill there. The policies for DNS clients follow the same lists.
func (r Realizer) FillAliases(ctx context.Context) error {
	return errors.Join(r.fillLive(ctx, func(script []byte) []byte { return aliasFill(r.StateDir, script) }), r.followPlatform(ctx))
}

// fillLive loads what fill returns for the live generation's filter, if that filter is the one loaded.
func (r Realizer) fillLive(ctx context.Context, fill func(script []byte) []byte) error {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	data, comment, err := r.liveFilter()
	if err != nil || data == nil {
		return err
	}
	if loaded, err := r.loadedComment(ctx); err != nil || loaded != comment {
		return err
	}
	commands := fill(data)
	if len(commands) == 0 {
		return nil
	}
	return r.loadScript(ctx, commands)
}

// loadScript runs nft -f on a script written under /run: a boot also restores from a disk that takes no writes.
func (r Realizer) loadScript(ctx context.Context, script []byte) error {
	f, err := os.CreateTemp(filepath.Join(r.Root, "/run"), "andaru-filter-*.nft")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(script)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	_, err = r.Run(ctx, "/usr/sbin/nft", "-f", f.Name())
	return err
}
