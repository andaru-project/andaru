package pfblockerng

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Unlock is a temporary unlock of Core's: the set Table lets Address through until Expires, in Unix seconds. An address has
// one for each set that it was unlocked in.
type Unlock struct {
	Address string `json:"address"`
	Table   string `json:"table"`
	Expires int64  `json:"expires"`
}

// Unlocks are the unlocks that have not ended. Queued says that Core has not carried out the last change of them yet: it
// waits for an Update that runs or for the Outpost, or takes more than 3 s, as with sets of a million entries. DenyTables are the sets that Core lifts blocks in: those of the Deny lists and the combined one.
type Unlocks struct {
	Unlocks    []Unlock
	Queued     bool
	DenyTables []string
}

// Unlocks are the temporary unlocks that Core holds.
func (c Client) Unlocks(ctx context.Context) (Unlocks, error) {
	var answer Unlocks
	err := c.call(ctx, "GetTemporaryIPUnlocks", nil, &answer)
	if err == nil && answer.Unlocks == nil { // SetUnlocks would end what is not known here
		err = errors.New("GetTemporaryIPUnlocks: the answer does not say what is unlocked")
	}
	return answer, err
}

// ErrUncertain says that Core may have made a change that it was asked for: it did not answer, or failed on the way.
var ErrUncertain = errors.New("Core may have made the change")

// SetUnlocks makes unlocks the only ones, and says whether that waits. It is Conflict when a set does
// not hold the address of a new one, or holds it for a Custom Source, which Core never opens. Core may have made the
// rest of the change then.
func (c Client) SetUnlocks(ctx context.Context, unlocks []Unlock) (queued bool, err error) {
	var answer struct{ Queued bool }
	err = c.call(ctx, "SetTemporaryIPUnlocks", map[string]any{"unlocks": append([]Unlock{}, unlocks...)}, &answer)
	if err != nil && !errors.Is(err, Conflict) && !errors.Is(err, InvalidArgument) {
		err = fmt.Errorf("%w: %w", ErrUncertain, err)
	}
	return answer.Queued, err
}

// Holder is a set that holds an address, also one that lets it through for now. Own says that the set is a list's and has
// Custom Sources, whether or not the address is in one.
type Holder struct {
	Table string
	Own   bool
}

// resource is Core's ID of the set that is named table, "" when it is none of a list's.
func resource(table string) string {
	name, list := strings.CutPrefix(table, "pfB_")
	family := "/ipv4"
	name, ok := strings.CutSuffix(name, "_v4")
	if !ok {
		family = "/ipv6"
		name, ok = strings.CutSuffix(name, "_v6")
	}
	switch {
	case !list || !ok:
		return ""
	case name == "Deny_Aggregated":
		return "ip-aggregate/deny" + family
	}
	return "ip-set/" + name + family
}

// Table is the name of the list's set in Core and in the packet filter.
func (l *IPList) Table() string { return "pfB_" + l.Name + "_v" + l.Family[len("ipv"):] }

// HasSet says whether the list is on and has a set of its own, which an Exempt list has not.
func (l *IPList) HasSet() bool { return l.Enabled && l.Action != "exempt" }

// maxResources is how many resources Core describes in an answer.
const maxResources = 16

// Holders are those of tables that hold the address, as Core last made them.
func (c Client) Holders(ctx context.Context, tables []string, address netip.Addr) ([]Holder, error) {
	family := map[bool]string{true: "/ipv6", false: "/ipv4"}[address.Is6()]
	tables = slices.DeleteFunc(slices.Clone(tables), func(t string) bool { return !strings.HasSuffix(resource(t), family) })
	var out []Holder
	for some := range slices.Chunk(tables, maxResources) {
		ask := map[string]any{}
		for _, t := range some {
			ask[resource(t)] = map[string]any{}
		}
		var answer struct {
			Resources map[string]struct {
				Generation string
				Metadata   struct{ Kept, Unlocked []string }
				Error      *struct{ Code Refusal }
			}
		}
		if err := c.call(ctx, "GetResources", map[string]any{"resources": ask}, &answer); err != nil {
			return nil, err
		}
		for _, t := range some {
			id := resource(t)
			r, ok := answer.Resources[id]
			switch {
			case !ok:
				return nil, errors.New("GetResources: the answer leaves out a set")
			case r.Error != nil && r.Error.Code == notFound:
				continue // it was never made
			case r.Error != nil:
				return nil, r.Error.Code
			}
			held := slices.Contains(r.Metadata.Unlocked, address.String())
			if !held {
				var err error
				if held, err = c.holds(ctx, id, r.Generation, address); err != nil {
					return nil, err
				}
			}
			if held {
				out = append(out, Holder{t, len(r.Metadata.Kept) > 0 && strings.HasPrefix(id, "ip-set/")})
			}
		}
	}
	return out, nil
}

// holds says whether an address or a network of the resource's body holds the address.
func (c Client) holds(ctx context.Context, id, generation string, address netip.Addr) (bool, error) {
	body, err := c.ask(ctx, "GetResourceBody", map[string]any{"id": id, "generation": generation, "part": "members"})
	if err != nil {
		return false, err
	}
	defer body.Close()
	lines := bufio.NewScanner(body)
	for lines.Scan() {
		network, err := netip.ParsePrefix(lines.Text())
		if err != nil {
			a, err := netip.ParseAddr(lines.Text())
			if err != nil {
				return false, fmt.Errorf("GetResourceBody: %s has a line that is no address", id)
			}
			network = netip.PrefixFrom(a, a.BitLen())
		}
		if network.Contains(address) {
			return true, nil
		}
	}
	return false, lines.Err()
}
