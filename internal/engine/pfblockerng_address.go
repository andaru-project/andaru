package engine

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// pfbAddressPath is followed by the address that is asked about.
const pfbAddressPath = "/api/v1/pfblockerng/addresses/"

// pfbAddressView is what Core says now of an address.
type pfbAddressView struct {
	// Enabled says that the running configuration has an IP list that is on. Core is not asked without one.
	Enabled bool `json:"enabled"`
	// Known says that Core could look into its sets, and that the running configuration says which groups they are. Without it, no group is not "in none".
	Known bool `json:"known"`
	// Country is a two-letter code, ASN the number of the address's network, such as AS64496, and ASName its name; each "" when
	// Core does not know it.
	Country string `json:"country"`
	ASN     string `json:"asn"`
	ASName  string `json:"asName"`
	// CrowdSec is the address or network by which CrowdSec blocks the address now, if it does.
	CrowdSec string `json:"crowdSec,omitempty"`
	// Groups are the lists of the running configuration that say something of the address, by name.
	Groups []pfbAddressGroup `json:"groups"`
}

type pfbAddressGroup struct {
	ID     string               `json:"id"`
	Name   string               `json:"name"`
	Action string               `json:"action"`
	State  pfblockerng.SetState `json:"state"`
	// UnlockedUntil is when an unlock ends.
	UnlockedUntil *time.Time `json:"unlockedUntil,omitempty"`
	// Pending says that a newer set waits to be put into effect.
	Pending bool                     `json:"pending"`
	Feeds   []pfblockerng.ListedFeed `json:"feeds"`
	// Reputation is the network that Reputation blocks as a whole, and that has the address.
	Reputation string `json:"reputation,omitempty"`
}

func (u *pfbUpdates) address(ctx context.Context, address netip.Addr) (pfbAddressView, error) {
	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	out := pfbAddressView{Groups: []pfbAddressGroup{}}
	if file, err := u.file(); err != nil || !file.IPLists {
		return out, err
	}
	lists, err := u.listsByTable(ctx)
	if err != nil {
		return out, err
	}
	listed, err := u.core.LookupListed(ctx, []netip.Addr{address})
	if err != nil {
		return out, err
	}
	a := listed[0]
	out.Enabled, out.Known, out.Country, out.ASN, out.ASName = true, !a.SetsUnknown && lists != nil, a.Country, a.ASN, a.ASName
	for _, s := range a.Sets {
		if strings.HasPrefix(s.Table, "crowdsec_v") && s.State == pfblockerng.SetHeld {
			out.CrowdSec = s.Entry
		}
		l := lists[s.Table]
		if l == nil { // the combined list, which has what the groups in it have, or one that the next Update takes away
			continue
		}
		out.Groups = append(out.Groups, pfbAddressGroup{l.ID, l.Name, l.Action, s.State, unixTime(s.Expires), s.Pending, addressFeeds(s), s.Reputation.Network})
	}
	slices.SortFunc(out.Groups, func(a, b pfbAddressGroup) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// addressFeeds are the feeds that list the address. For a network that Reputation blocks, Core gives the feed that the network
// went to, which need not list the address, and names the one that does apart.
func addressFeeds(s pfblockerng.ListedSet) []pfblockerng.ListedFeed {
	switch r := s.Reputation; {
	case r.Network == "":
		return append([]pfblockerng.ListedFeed{}, s.Feeds...)
	case r.Feed == pfblockerng.ReputationFeed:
		return []pfblockerng.ListedFeed{}
	default:
		return []pfblockerng.ListedFeed{{Feed: r.Feed, Entry: r.Entry}}
	}
}

// address says what holds the address that the path names.
func (a *pfbAPI) address(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, r, "GET, HEAD")
		return
	}
	address, ok := unlockAddress(strings.TrimPrefix(r.URL.Path, pfbAddressPath))
	if !ok {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	view, err := a.updates.address(r.Context(), address)
	if err != nil {
		slog.ErrorContext(r.Context(), "pfBlockerNG's answer on an address unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
		return
	}
	writeJSON(w, r, http.StatusOK, view)
}
