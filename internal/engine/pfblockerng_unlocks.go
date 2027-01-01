package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of the temporary unlocks.
const (
	pfbUnlockInvalid      msg.Key = "api.pfblockerng.unlock.invalid"
	pfbUnlockAddress      msg.Key = "api.pfblockerng.unlock.address"
	pfbUnlockDuration     msg.Key = "api.pfblockerng.unlock.duration"
	pfbUnlockNotBlocked   msg.Key = "api.pfblockerng.unlock.notBlocked"
	pfbUnlockOff          msg.Key = "api.pfblockerng.unlock.off"
	pfbUnlockCustomSource msg.Key = "api.pfblockerng.unlock.customSource"
	pfbUnlockListsChange  msg.Key = "api.pfblockerng.unlock.listsChange"
	pfbUnlockEnded        msg.Key = "api.pfblockerng.unlock.ended"
)

const (
	pfbUnlocksPath = "/api/v1/pfblockerng/unlocks"
	// pfbUnlockPath is followed by an address that is unlocked.
	pfbUnlockPath = pfbUnlocksPath + "/"
)

// pfbUnlockDurations are how long an unlock lasts: what pfBlockerNG offers on pfSense. Core allows a day at most.
var pfbUnlockDurations = map[string]time.Duration{"1m": time.Minute, "5m": 5 * time.Minute, "15m": 15 * time.Minute, "1h": time.Hour, "24h": 24 * time.Hour}

// Why an address is not unlocked, or not locked again.
var (
	errPfbNotBlocked  = errors.New("no Deny list holds the address")
	errPfbNotUnlocked = errors.New("the address is not unlocked")
	errPfbListsChange = errors.New("Core is changing its lists")
)

// errPfbCustomSource are the names of the lists of which one holds the address for a Custom Source, which Core never opens.
// Core says of a set only that it has a Custom Source, not which addresses are in it.
type errPfbCustomSource []string

func (errPfbCustomSource) Error() string { return "a Custom Source holds the address" }

type pfbUnlocksView struct {
	// Enabled says that the running configuration has a list that is on. Nothing is unlocked without one.
	Enabled bool `json:"enabled"`
	// Queued says that the last change of the unlocks is not carried out yet (pfblockerng.Unlocks).
	Queued  bool            `json:"queued"`
	Unlocks []pfbUnlockView `json:"unlocks"`
}

type pfbUnlockView struct {
	Address   string    `json:"address"`
	ExpiresAt time.Time `json:"expiresAt"`
	// RemainingSeconds lets a reader count down on a clock that differs from this one.
	RemainingSeconds int64 `json:"remainingSeconds"`
	// Lists are those of the running configuration that held the address when it was unlocked.
	Lists []pfbUnlockList `json:"lists"`
}

type pfbUnlockList struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// unlocks are the temporary unlocks, the one that ends first at the top.
func (u *pfbUpdates) unlocks(ctx context.Context) (pfbUnlocksView, error) {
	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	out := pfbUnlocksView{Unlocks: []pfbUnlockView{}}
	if file, err := u.file(); err != nil || !file.IPLists {
		return out, err
	}
	held, err := u.core.Unlocks(ctx)
	if err != nil {
		return out, err
	}
	lists, err := u.listsByTable(ctx)
	if err != nil {
		return out, err
	}
	out.Enabled, out.Queued = true, held.Queued
	now, at := u.now(), map[string]int{}
	for _, row := range held.Unlocks {
		i, ok := at[row.Address]
		if !ok {
			i = len(out.Unlocks)
			at[row.Address] = i
			end := time.Unix(row.Expires, 0).UTC() // that of all its rows
			out.Unlocks = append(out.Unlocks, pfbUnlockView{Address: row.Address, ExpiresAt: end, RemainingSeconds: max(0, int64(end.Sub(now)/time.Second)), Lists: []pfbUnlockList{}})
		}
		if l := lists[row.Table]; l != nil {
			view := &out.Unlocks[i]
			view.Lists = append(view.Lists, pfbUnlockList{l.ID, l.Name})
		}
	}
	for _, v := range out.Unlocks {
		slices.SortFunc(v.Lists, func(a, b pfbUnlockList) int { return cmp.Compare(a.Name, b.Name) })
	}
	slices.SortFunc(out.Unlocks, func(a, b pfbUnlockView) int {
		return cmp.Or(a.ExpiresAt.Compare(b.ExpiresAt), cmp.Compare(a.Address, b.Address))
	})
	return out, nil
}

// listsByTable are the lists of the running configuration that have a set, by its name. The combined list is none of them.
func (u *pfbUpdates) listsByTable(ctx context.Context) (map[string]*pfblockerng.IPList, error) {
	live, err := u.live(ctx)
	if err != nil || live.settings == nil {
		return nil, err
	}
	out := map[string]*pfblockerng.IPList{}
	for i := range live.settings.IPLists {
		if l := &live.settings.IPLists[i]; l.HasSet() {
			out[l.Table()] = l
		}
	}
	return out, nil
}

// letThrough lets the address through for a while in every Deny list that holds it, also when it is unlocked already.
// Core then holds a row for each of those lists, which is how unlocks can name them later. An address that only some of
// them would let through stays blocked, so it is refused.
func (u *pfbUpdates) letThrough(ctx context.Context, address netip.Addr, d time.Duration) (queued bool, err error) {
	var holders []pfblockerng.Holder
	expires := u.now().Add(d).Unix()
	queued, err = u.changeUnlocks(ctx, address, func(held pfblockerng.Unlocks, _ bool) (rows []pfblockerng.Unlock, err error) {
		if holders, err = u.core.Holders(ctx, held.DenyTables, address); err != nil {
			return nil, err
		}
		if len(holders) == 0 {
			return nil, errPfbNotBlocked
		}
		for _, h := range holders {
			rows = append(rows, pfblockerng.Unlock{Address: address.String(), Table: h.Table, Expires: expires})
		}
		return rows, nil
	})
	if !errors.Is(err, pfblockerng.Conflict) {
		return queued, err
	}
	lists, err := u.listsByTable(ctx)
	if err != nil {
		return false, err
	}
	var own errPfbCustomSource
	for _, h := range holders {
		if !h.Own {
			continue
		}
		l := lists[h.Table]
		if l == nil { // switched off or made Exempt, with its Update still to come: the entry may be this one's
			return false, errPfbListsChange
		}
		own = append(own, l.Name)
	}
	if own == nil {
		return false, errPfbListsChange
	}
	slices.Sort(own)
	return false, own
}

// blockAgain ends an unlock before its time.
func (u *pfbUpdates) blockAgain(ctx context.Context, address netip.Addr) (queued bool, err error) {
	queued, err = u.changeUnlocks(ctx, address, func(_ pfblockerng.Unlocks, unlocked bool) ([]pfblockerng.Unlock, error) {
		if !unlocked {
			return nil, errPfbNotUnlocked
		}
		return nil, nil
	})
	if errors.Is(err, pfblockerng.Conflict) {
		return false, errPfbListsChange
	}
	return queued, err
}

// changeUnlocks replaces the unlocks of the address with those that change gives, and leaves the others. Core takes all of
// them at once and the engine is the only one here who sends them, so nothing else may change them from the read to the end.
//
// Core's Conflict can be about the row of another address, whose unlock an Update ended since the read, and can come after
// Core made the change. So the unlocks are read again, and the change is tried once more unless they show it.
func (u *pfbUpdates) changeUnlocks(ctx context.Context, address netip.Addr, change func(held pfblockerng.Unlocks, unlocked bool) ([]pfblockerng.Unlock, error)) (queued bool, err error) {
	if file, err := u.file(); err != nil {
		return false, err
	} else if !file.IPLists {
		return false, errPfbOff
	}
	u.unlocking.Lock()
	defer u.unlocking.Unlock()
	for again := false; ; again = true {
		ofAddress := func(row pfblockerng.Unlock) bool { return row.Address == address.String() }
		var rows []pfblockerng.Unlock
		held, err := u.core.Unlocks(ctx)
		if err == nil {
			rows, err = change(held, again || slices.ContainsFunc(held.Unlocks, ofAddress))
		}
		if err != nil {
			if again {
				err = fmt.Errorf("%w: %w", pfblockerng.ErrUncertain, err)
			}
			return false, err
		}
		for _, row := range held.Unlocks { // Core leaves out those that have ended
			if !ofAddress(row) {
				rows = append(rows, row)
			}
		}
		missing := func(row pfblockerng.Unlock) bool { return !slices.Contains(held.Unlocks, row) }
		if again && len(rows) == len(held.Unlocks) && !slices.ContainsFunc(rows, missing) {
			return held.Queued, nil
		}
		queued, err = u.core.SetUnlocks(ctx, rows)
		if again || !errors.Is(err, pfblockerng.Conflict) {
			return queued, err
		}
	}
}

// unlockAddress reads one address as Core writes it.
func unlockAddress(text string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	return a, err == nil && a.Zone() == "" && !a.Is4In6()
}

// unlocks shows the temporary unlocks and adds one.
func (a *pfbAPI) unlocks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		view, err := a.updates.unlocks(r.Context())
		if a.updates.noUnlocks.news(err) {
			slog.ErrorContext(r.Context(), "pfBlockerNG's unlocks unavailable", "error", err)
		}
		if err != nil {
			writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
			return
		}
		writeJSON(w, r, http.StatusOK, view)
	case http.MethodPost:
		var req struct {
			Address  string `json:"address"`
			Duration string `json:"duration"`
		}
		raw, err := readRequestBody(w, r, 1<<10)
		if err != nil || !strictJSON(raw, &req, "address", "duration") {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pfbUnlockInvalid))
			return
		}
		address, ok := unlockAddress(req.Address)
		if !ok {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_ADDRESS", msg.New(pfbUnlockAddress))
			return
		}
		d, ok := pfbUnlockDurations[req.Duration]
		if !ok {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_DURATION", msg.New(pfbUnlockDuration))
			return
		}
		a.changeUnlock(w, r, audit.ActionPfBlockerNGUnlocked, address.String()+" "+req.Duration, address, func(ctx context.Context) (bool, error) {
			return a.updates.letThrough(ctx, address, d)
		})
	default:
		methodNotAllowed(w, r, "GET, HEAD, POST")
	}
}

// lockAgain ends the unlock of the address that the path names.
func (a *pfbAPI) lockAgain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, r, "DELETE")
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	address, ok := unlockAddress(strings.TrimPrefix(r.URL.Path, pfbUnlockPath))
	if !ok {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	a.changeUnlock(w, r, audit.ActionPfBlockerNGLocked, address.String(), address, func(ctx context.Context) (bool, error) { return a.updates.blockAgain(ctx, address) })
}

func (a *pfbAPI) changeUnlock(w http.ResponseWriter, r *http.Request, action audit.Action, target string, address netip.Addr, change func(context.Context) (queued bool, err error)) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	finish, err := beginAudit(r.Context(), a.audits, actor, action, target)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	// A client that leaves does not end the change, which Core may have by then.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), pfbStepLimit)
	defer cancel()
	queued, err := change(ctx)
	if err == nil {
		finish(audit.ResultSuccess)
		writeJSON(w, r, http.StatusOK, map[string]bool{"queued": queued})
		return
	}
	result := audit.ResultFailure
	if errors.Is(err, pfblockerng.ErrUncertain) {
		result = audit.ResultUnavailable // whether Core did it is not known
	}
	finish(result)
	named := map[string]any{"address": address.String()}
	own, isOwn := errors.AsType[errPfbCustomSource](err)
	switch {
	case errors.Is(err, errPfbOff):
		writeMessage(w, r, http.StatusConflict, "PFBLOCKERNG_OFF", msg.New(pfbUnlockOff))
	case errors.Is(err, errPfbNotUnlocked):
		writeMessage(w, r, http.StatusNotFound, "NOT_UNLOCKED", msg.New(pfbUnlockEnded).With(named))
	case errors.Is(err, errPfbNotBlocked):
		writeMessage(w, r, http.StatusConflict, "NOT_BLOCKED", msg.New(pfbUnlockNotBlocked).With(named))
	case errors.Is(err, errPfbListsChange):
		writeMessage(w, r, http.StatusConflict, "LISTS_CHANGE", msg.New(pfbUnlockListsChange).With(named))
	case isOwn:
		named["lists"] = strings.Join(own, ", ")
		writeMessage(w, r, http.StatusConflict, "CUSTOM_SOURCE", msg.New(pfbUnlockCustomSource).With(named))
	default:
		slog.ErrorContext(r.Context(), "change pfBlockerNG's unlocks", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
	}
}
