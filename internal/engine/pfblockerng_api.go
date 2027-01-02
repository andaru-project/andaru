package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of pfBlockerNG's API.
const (
	pfbOff                msg.Key = "api.pfblockerng.off"
	pfbPending            msg.Key = "api.pfblockerng.pending"
	pfbRuns               msg.Key = "api.pfblockerng.runs"
	pfbStatusUnavailable  msg.Key = "api.pfblockerng.statusUnavailable"
	pfbCatalogInvalid     msg.Key = "api.pfblockerng.catalogInvalid"
	pfbCatalogNotWaiting  msg.Key = "api.pfblockerng.catalogNotWaiting"
	pfbCatalogUnavailable msg.Key = "api.pfblockerng.catalogUnavailable"
	pfbCountriesUnread    msg.Key = "api.pfblockerng.countriesUnavailable"
	pfbDoHServersUnread   msg.Key = "api.pfblockerng.dohServersUnavailable"
	pfbUnavailable        msg.Key = "api.pfblockerng.unavailable"
	pfbUpdateInvalid      msg.Key = "api.pfblockerng.updateInvalid"
	pfbTextInvalid        msg.Key = "api.pfblockerng.textInvalid"
	pfbUpstreamInvalid    msg.Key = "api.pfblockerng.upstreamInvalid"
)

const (
	pfbStatusPath = "/api/v1/pfblockerng/status"
	pfbUpdatePath = "/api/v1/pfblockerng/update"
	// pfbCatalogPath serves the catalog of known feeds (pfbAPI.feeds), and takes the version of a newer one to use.
	pfbCatalogPath = "/api/v1/pfblockerng/catalog"
	// pfbCountriesPath serves the countries that a list can hold (pfblockerng.ReadCountries).
	pfbCountriesPath = "/api/v1/pfblockerng/countries"
	// pfbDoHServersPath serves the DNS over HTTPS servers that can be blocked (pfblockerng.ReadDoHServers).
	pfbDoHServersPath = "/api/v1/pfblockerng/doh-servers"
	// pfbTextCheckPath tells which lines of a Custom List a save would refuse (pfbAPI.checkText).
	pfbTextCheckPath     = "/api/v1/pfblockerng/text-check"
	pfbUpstreamCheckPath = "/api/v1/pfblockerng/upstream-check"
)

// pfbStatus is what the API shows of pfBlockerNG. None of it is Core's own text.
type pfbStatus struct {
	// Enabled says that the running configuration has a list that is on, or a DNS setting that blocks by itself; Core that
	// Core answers, Outpost that it runs. Without either both are false whether they run or not.
	Enabled bool `json:"enabled"`
	Core    bool `json:"core"`
	Outpost bool `json:"outpost"`
	// Updating says that an Update runs: Update is that one, else the last one that ended.
	Updating bool       `json:"updating"`
	Update   *pfbUpdate `json:"update"`
	// Waiting says that the lists are not made from the running configuration yet, as far as is known, and ApplyPending that
	// an apply awaits its confirmation, before which no change is put into effect. NextUpdate is when Core starts the Update
	// that does it.
	Waiting      bool       `json:"waiting"`
	ApplyPending bool       `json:"applyPending"`
	NextUpdate   *time.Time `json:"nextUpdate"`
	// NextScheduled is when Core looks next for feeds that are due.
	NextScheduled *time.Time `json:"nextScheduled"`
	// CountriesCheckedAt is the last daily check for new country data that succeeded, as far as Core knows.
	CountriesCheckedAt *time.Time `json:"countriesCheckedAt"`
	// Lists are the lists of the running configuration that are on, and Feeds its feeds.
	Lists []pfbListView `json:"lists"`
	Feeds []pfbFeedView `json:"feeds"`
	// Failures are the lists, feeds and countries that failed in the last Update that tried them, and what the lists share.
	Failures []pfbFailureView `json:"failures"`
	// CrowdSec is what Core's CrowdSec bouncer does, absent while the running configuration has it off.
	CrowdSec *pfbCrowdSecView `json:"crowdsec,omitempty"`
	// HAProxy is what Core answers HAProxy, absent while the running configuration does not let it ask.
	HAProxy *pfbHAProxyView `json:"haproxy,omitempty"`
}

type pfbHAProxyView struct {
	// Listening is nil when Core does not say.
	Listening *bool `json:"listening"`
	// Asked, Refused and Errors count the questions Core was asked, each of which HAProxy sends with a request, those it
	// answered with a refusal, and the faults of its connections with HAProxy, since it began to listen.
	Asked   uint64 `json:"asked"`
	Refused uint64 `json:"refused"`
	Errors  uint64 `json:"errors"`
}

// haproxy is what Core answers HAProxy by a settings file that lets it ask.
func (u *pfbUpdates) haproxy(ctx context.Context, file pfblockerng.FileState) *pfbHAProxyView {
	if !file.HAProxy {
		return nil
	}
	s, err := u.core.SPOA(ctx)
	if u.noSPOA.news(err) {
		slog.WarnContext(ctx, "pfBlockerNG's SPOA status", "error", err)
	}
	if err != nil {
		return &pfbHAProxyView{}
	}
	return &pfbHAProxyView{Listening: &s.Listening, Asked: s.Asked, Refused: s.Refused, Errors: s.Errors}
}

type pfbCrowdSecView struct {
	// Running is nil when Core does not say.
	Running *bool `json:"running"`
	// PulledAt is when the bouncer last read the server's decisions, and FailedAt when that last failed.
	PulledAt *time.Time `json:"pulledAt"`
	FailedAt *time.Time `json:"failedAt"`
	// BannedV4 and BannedV6 are the addresses and networks that it blocks.
	BannedV4 int `json:"bannedV4"`
	BannedV6 int `json:"bannedV6"`
}

// crowdSec is what the CrowdSec bouncer does by a settings file that has it on.
func (u *pfbUpdates) crowdSec(ctx context.Context, file pfblockerng.FileState) *pfbCrowdSecView {
	if !file.CrowdSec {
		return nil
	}
	s, err := u.core.CrowdSec(ctx)
	if u.noCrowdSec.news(err) {
		slog.WarnContext(ctx, "pfBlockerNG's CrowdSec status", "error", err)
	}
	if err != nil {
		return &pfbCrowdSecView{}
	}
	return &pfbCrowdSecView{Running: &s.Running, PulledAt: unixTime(s.LastPull), FailedAt: unixTime(s.LastErrorTime), BannedV4: s.BannedV4, BannedV6: s.BannedV6}
}

type pfbUpdate struct {
	Trigger    string     `json:"trigger"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
	Result     string     `json:"result,omitempty"`
}

type pfbListView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Family string `json:"family"`
}

// pfbFailureView is a pfblockerng.ListFailure.
type pfbFailureView struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Family string `json:"family"`
	// Refs are the country codes, AS numbers or categories that failed, when it is they.
	Refs   []string   `json:"refs,omitempty"`
	Since  *time.Time `json:"since"`
	Reason *msg.Error `json:"reason"`
}

type pfbFeedView struct {
	ID string `json:"id"`
	// CheckedAt is the last check of the feed that succeeded, as far as Core knows.
	CheckedAt *time.Time `json:"checkedAt"`
}

// unixTime is a time of Core's, nil for none.
func unixTime(seconds int64) *time.Time {
	if seconds <= 0 {
		return nil
	}
	t := time.Unix(seconds, 0).UTC()
	return &t
}

// status is pfBlockerNG's state. down are the units that do not run.
func (u *pfbUpdates) status(ctx context.Context, down []string) (pfbStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	if err := u.lock(ctx); err != nil {
		return pfbStatus{}, err
	}
	defer u.unlock()
	out := pfbStatus{Lists: []pfbListView{}, Feeds: []pfbFeedView{}, Failures: []pfbFailureView{}}
	seen, err := u.look(ctx)
	out.CrowdSec = u.crowdSec(ctx, seen.file)
	out.HAProxy = u.haproxy(ctx, seen.file)
	if errors.Is(err, errPfbOff) {
		return out, nil
	}
	if seen.live.settings == nil && !seen.live.pending {
		return out, err
	}
	// From here on an error is Core's not answering.
	out.Enabled, out.Core, out.Outpost = true, err == nil, !slices.Contains(down, generation.OutpostUnit)
	out.ApplyPending = seen.live.pending
	var last pfblockerng.UpdateState
	switch {
	case err == nil:
		last = seen.update
	case u.ended != nil:
		last = *u.ended
	}
	// Core knows of a change once it was told of the file's token.
	out.Waiting = !u.follows(seen.file) || last.PendingApply
	if err == nil && last.PendingApply && !out.ApplyPending && !last.Running {
		next := u.now().UTC().Truncate(pfbQuarter).Add(pfbQuarter)
		out.NextUpdate = &next
	}
	if started := unixTime(last.Started); started != nil {
		out.Updating = last.Running
		out.Update = &pfbUpdate{Trigger: last.Trigger, StartedAt: *started, FinishedAt: unixTime(last.Finished), Result: last.Result}
	}
	var checked map[string]int64
	if err == nil {
		var next int64
		next, checked, err = u.core.Schedule(ctx)
		if u.noSchedule.news(err) {
			slog.WarnContext(ctx, "pfBlockerNG's schedule", "error", err)
		}
		if err != nil {
			out.Core, out.NextUpdate = false, nil
		}
		out.NextScheduled, out.CountriesCheckedAt = unixTime(next), unixTime(checked[pfblockerng.CountryData])
	}
	if seen.live.settings == nil {
		return out, nil
	}
	used := map[string]bool{}
	for _, l := range seen.live.settings.IPLists {
		if !l.Enabled {
			continue
		}
		out.Lists = append(out.Lists, pfbListView{l.ID, l.Name, l.Family})
		for _, e := range l.Entries {
			used[e.Ref] = used[e.Ref] || e.Enabled
		}
	}
	for _, l := range seen.live.settings.DNSLists {
		if !l.Enabled {
			continue
		}
		out.Lists = append(out.Lists, pfbListView{l.ID, l.Name, pfblockerng.StatusFamilyDNS})
		for _, e := range l.Entries {
			used[e.Ref] = used[e.Ref] || e.Enabled
		}
	}
	for _, f := range slices.Concat(seen.live.settings.IPFeeds, seen.live.settings.DNSFeeds) {
		if used[f.ID] {
			out.Feeds = append(out.Feeds, pfbFeedView{f.ID, unixTime(checked[f.CoreID()])})
		}
	}
	if failed := u.failed.Load(); failed != nil {
		for _, f := range *failed {
			out.Failures = append(out.Failures, pfbFailureView{f.Kind, f.ID, f.Name, f.Family, f.Refs, unixTime(f.Since), f.Reason})
		}
	}
	return out, nil
}

// pfbAPI shows pfBlockerNG's state, its catalog of known feeds and the countries it knows, asks for an Update now,
// shows, adds and ends temporary unlocks, and says what holds an address.
type pfbAPI struct {
	updates *pfbUpdates
	// bundle is the file of the feeds bundle that came with the image, countries that of the countries, and dohServers that of the
	// DNS over HTTPS servers.
	bundle, countries, dohServers string
	audits                        *audit.Store
	// saved is the saved declaration, and lines the check of a Custom List (pfblockerng.Checker.Lines).
	saved func(context.Context) (json.RawMessage, error)
	lines func(ctx context.Context, saved json.RawMessage, feed pfblockerng.Feed, lists []string) ([]pfblockerng.Line, error)
	// down are the units that do not run.
	down func(context.Context) ([]string, error)
}

func (a *pfbAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (r.URL.Path != pfbCatalogPath || r.Method == http.MethodPost) && !noQuery(w, r) {
		return
	}
	switch r.URL.Path {
	case pfbStatusPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		down, err := a.down(r.Context())
		var status pfbStatus
		if err == nil {
			status, err = a.updates.status(r.Context(), down)
		}
		if a.updates.noStatus.news(err) {
			slog.ErrorContext(r.Context(), "pfBlockerNG's status unavailable", "error", err)
		}
		if err != nil {
			writeMessage(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", msg.New(pfbStatusUnavailable))
			return
		}
		writeJSON(w, r, http.StatusOK, status)
	case pfbUpdatePath:
		a.update(w, r)
	case pfbUnlocksPath:
		a.unlocks(w, r)
	case pfbTextCheckPath:
		a.checkText(w, r)
	case pfbUpstreamCheckPath:
		a.checkUpstream(w, r)
	case pfbCatalogPath:
		if r.Method == http.MethodPost {
			a.acceptCatalog(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD, POST")
			return
		}
		locale := "en"
		if r.URL.RawQuery != "" {
			q := r.URL.Query()
			locale = q.Get("locale")
			if len(q) != 1 || len(q["locale"]) != 1 || !localeTag.MatchString(locale) {
				writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityQueryInvalid))
				return
			}
		}
		catalog, err := a.feeds(r.Context(), locale)
		if err != nil {
			slog.ErrorContext(r.Context(), "pfBlockerNG's catalog of feeds unavailable", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "CATALOG_UNAVAILABLE", msg.New(pfbCatalogUnavailable))
			return
		}
		writeJSON(w, r, http.StatusOK, catalog)
	case pfbCountriesPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		countries, err := pfblockerng.ReadCountries(a.countries)
		if err != nil {
			slog.ErrorContext(r.Context(), "pfBlockerNG's table of countries unavailable", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "COUNTRIES_UNAVAILABLE", msg.New(pfbCountriesUnread))
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"countries": countries})
	case pfbDoHServersPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		servers, err := pfblockerng.ReadDoHServers(a.dohServers)
		if err != nil {
			slog.ErrorContext(r.Context(), "pfBlockerNG's list of DNS over HTTPS servers unavailable", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "DOH_SERVERS_UNAVAILABLE", msg.New(pfbDoHServersUnread))
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"servers": servers})
	default:
		if strings.HasPrefix(r.URL.Path, pfbAddressPath) {
			a.address(w, r)
			return
		}
		a.lockAgain(w, r)
	}
}

// maxCheckedText bounds the text of a Custom List that is checked while it is typed, some 10,000 lines as on pfSense, and
// maxTextRequest the request that holds it, with its escapes.
const (
	maxCheckedText = 256 << 10
	maxTextRequest = 1 << 20
)

func (a *pfbAPI) checkUpstream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, http.MethodPost)
		return
	}
	var pair struct {
		Host  string `json:"host"`
		Relay string `json:"relay"`
	}
	raw, err := readRequestBody(w, r, 16<<10)
	if err != nil || !strictJSON(raw, &pair, "host", "relay") || pair.Host == "" || pair.Relay == "" ||
		len(pair.Host) > 253 || len(pair.Relay) > 2048 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pfbUpstreamInvalid))
		return
	}
	result, err := a.updates.core.CheckObliviousDNS(r.Context(), pair.Host, pair.Relay)
	switch {
	case errors.Is(err, pfblockerng.InvalidArgument):
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pfbUpstreamInvalid))
	case err != nil:
		writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
	default:
		writeJSON(w, r, http.StatusOK, result)
	}
}

// checkText answers which lines of a Custom List its save would refuse, and why. It saves nothing.
func (a *pfbAPI) checkText(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, http.MethodPost)
		return
	}
	var asked struct {
		ID      string   `json:"id"`
		Family  string   `json:"family"`
		Content string   `json:"content"`
		Text    *string  `json:"text"`
		Lists   []string `json:"lists"`
	}
	raw, err := readRequestBody(w, r, maxTextRequest)
	valid := err == nil && strictJSON(raw, &asked, "id", "family", "content", "text", "lists") && asked.ID != "" && asked.Text != nil && len(*asked.Text) <= maxCheckedText
	var feed pfblockerng.Feed
	if valid {
		feed, valid = pfblockerng.CustomSource(asked.ID, asked.Family, asked.Content, *asked.Text)
	}
	if !valid {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pfbTextInvalid))
		return
	}
	saved, err := a.saved(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	lines, err := a.lines(r.Context(), saved, feed, asked.Lists)
	if err != nil {
		if r.Context().Err() == nil { // the page drops a check when the text changes
			slog.WarnContext(r.Context(), "check of a pfBlockerNG Custom List", "error", err)
		}
		writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"lines": lines})
}

// localeTag is a language's tag, such as pt-BR.
var localeTag = regexp.MustCompile(`^[A-Za-z0-9-]{1,35}$`)

// feeds is the catalog of known feeds: the one that Core uses, which may be newer than the image's, with its texts in
// locale. While Core does not run, the image's is read, whose texts are there in every locale. The
// page asks when it opens and on Refresh.
func (a *pfbAPI) feeds(ctx context.Context, locale string) (*pfblockerng.Catalog, error) {
	if file, err := a.updates.file(); err == nil && (file.Lists || file.ServesDNS || file.CrowdSec) {
		ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
		defer cancel()
		catalog, err := a.updates.core.Catalog(ctx, locale)
		if err == nil {
			return catalog, nil
		}
		slog.WarnContext(ctx, "pfBlockerNG's Core gave no catalog of feeds, so the image's is shown", "error", err)
	}
	return pfblockerng.ReadCatalog(a.bundle)
}

// catalogVersion is the form of a catalog's version, such as v2026-12-23.2.1115aa8.
var catalogVersion = regexp.MustCompile(`^v[0-9A-Za-z.-]{1,63}$`)

// acceptCatalog has Core use the newer catalog that waits. It names its version, so that nobody takes one that came after the one they were shown.
func (a *pfbAPI) acceptCatalog(w http.ResponseWriter, r *http.Request) {
	var asked struct {
		Version string `json:"version"`
	}
	raw, err := readRequestBody(w, r, 1<<10)
	if err != nil || !strictJSON(raw, &asked, "version") || !catalogVersion.MatchString(asked.Version) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pfbCatalogInvalid))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionPfBlockerNGCatalog, asked.Version)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	// A client that leaves does not end the change, which Core may have by then.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), pfbStepLimit)
	defer cancel()
	if err = a.updates.core.AcceptCatalog(ctx, asked.Version); err == nil {
		finish(audit.ResultSuccess)
		writeJSON(w, r, http.StatusOK, map[string]string{"version": asked.Version})
		return
	}
	result := audit.ResultUnavailable // whether Core did it is not known
	if errors.Is(err, pfblockerng.Conflict) || errors.Is(err, pfblockerng.InvalidArgument) {
		result = audit.ResultFailure
	}
	finish(result)
	if errors.Is(err, pfblockerng.Conflict) {
		writeMessage(w, r, http.StatusConflict, "CATALOG_NOT_WAITING", msg.New(pfbCatalogNotWaiting).With(map[string]any{"version": asked.Version}))
		return
	}
	slog.ErrorContext(r.Context(), "have pfBlockerNG use its newer catalog of feeds", "error", err)
	writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
}

// pfbForce is what an Update does besides following the settings, as Core names it: nothing when the request does not say.
type pfbForce struct {
	ForceParse    bool   `json:"forceParse"`
	ForceDownload string `json:"forceDownload"`
}

func readPfbForce(w http.ResponseWriter, r *http.Request) (pfbForce, bool) {
	force := pfbForce{ForceDownload: pfblockerng.DownloadNone}
	raw, err := readRequestBody(w, r, 1<<10)
	if err != nil || len(raw) > 0 && !strictJSON(raw, &force, "forceParse", "forceDownload") || !slices.Contains(pfblockerng.Downloads, force.ForceDownload) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pfbUpdateInvalid))
		return force, false
	}
	return force, true
}

func (a *pfbAPI) update(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, "POST")
		return
	}
	asked, ok := readPfbForce(w, r)
	if !ok {
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionPfBlockerNGUpdate, "pfblockerng")
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	if err = a.updates.updateNow(r.Context(), asked.ForceParse, asked.ForceDownload); err == nil {
		finish(audit.ResultSuccess)
		writeJSON(w, r, http.StatusAccepted, map[string]bool{"ok": true})
		return
	}
	finish(audit.ResultFailure)
	switch {
	case errors.Is(err, errPfbOff):
		writeMessage(w, r, http.StatusConflict, "PFBLOCKERNG_OFF", msg.New(pfbOff))
	case errors.Is(err, errPfbPending):
		writeMessage(w, r, http.StatusConflict, "APPLY_PENDING", msg.New(pfbPending))
	case errors.Is(err, pfblockerng.Conflict):
		writeMessage(w, r, http.StatusConflict, "UPDATE_RUNS", msg.New(pfbRuns))
	default:
		slog.ErrorContext(r.Context(), "ask for pfBlockerNG's Update", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "PFBLOCKERNG_UNAVAILABLE", msg.New(pfbUnavailable))
	}
}
