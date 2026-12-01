package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the add-ons API.
const (
	addonsControlUnavailable        msg.Key = "api.addons.controlUnavailable"
	addonsGenerationsUnverified     msg.Key = "api.addons.generationsUnverified"
	addonsImageAwaitsUpgrade        msg.Key = "api.addons.imageAwaitsUpgrade"
	addonsImageInGeneration         msg.Key = "api.addons.imageInGeneration"
	addonsImageInSavedConfig        msg.Key = "api.addons.imageInSavedConfig"
	addonsLogCursorInvalid          msg.Key = "api.addons.logCursorInvalid"
	addonsLogFileUnavailable        msg.Key = "api.addons.logFileUnavailable"
	addonsLogLinesInvalid           msg.Key = "api.addons.logLinesInvalid"
	addonsLogSourceUnsupported      msg.Key = "api.addons.logSourceUnsupported"
	addonsLogsUnavailable           msg.Key = "api.addons.logsUnavailable"
	addonsNoIcon                    msg.Key = "api.addons.noIcon"
	addonsNoReleaseNotes            msg.Key = "api.addons.noReleaseNotes"
	addonsNotApplied                msg.Key = "api.addons.notApplied"
	addonsQueryMalformed            msg.Key = "api.addons.queryMalformed"
	addonsQueryParameterUnsupported msg.Key = "api.addons.queryParameterUnsupported"
	addonsReleaseNotesUnavailable   msg.Key = "api.addons.releaseNotesUnavailable"
	addonsRestartFailed             msg.Key = "api.addons.restartFailed"
	addonsSafeModeActive            msg.Key = "api.addons.safeModeActive"
	addonsSavedConfigUnverified     msg.Key = "api.addons.savedConfigUnverified"
	addonsStageInProgress           msg.Key = "api.addons.stageInProgress"
	addonsStagingUnavailable        msg.Key = "api.addons.stagingUnavailable"
	addonsStartFailed               msg.Key = "api.addons.startFailed"
	addonsStateUnavailable          msg.Key = "api.addons.stateUnavailable"
	addonsStopFailed                msg.Key = "api.addons.stopFailed"
	addonsUnstageFailed             msg.Key = "api.addons.unstageFailed"
	addonsUpdateStale               msg.Key = "api.addons.updateStale"
	addonsWebUIHostnameInvalid      msg.Key = "api.addons.webuiHostnameInvalid"
	addonsWebUIManagementHost       msg.Key = "api.addons.webuiManagementHost"
	addonsWebUIURLInvalid           msg.Key = "api.addons.webuiURLInvalid"
)

const (
	addonsAPIPrefix      = "/api/v1/addons"
	addonStageTimeout    = 10 * time.Minute
	addonControlTimeout  = 45 * time.Second
	addonStatusTimeout   = 3 * time.Second
	addonLogTimeout      = 5 * time.Second
	addonAuditTimeout    = 5 * time.Second
	defaultAddonLogLines = 200
	maxAddonLogLines     = 1000
	maxAddonLogBytes     = 256 << 10
	maxAddonStderrBytes  = 4 << 10
)

var addonLogCursorPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_;:=-]{0,255}$`)

type addonSnapshotReader interface {
	Snapshot(ctx context.Context) (config.SnapshotView, error)
	// AddonCatalogAt is the installed add-ons' pinned manifests over the live catalog; nil is the live catalog.
	AddonCatalogAt(ctx context.Context, version config.Version) (*addon.Catalog, error)
}

type addonsAPI struct {
	catalog     *addon.CatalogSource
	store       addonSnapshotReader
	stateDir    string
	systemRoot  string
	origins     []string
	runner      realizeRunner
	coordinator *securityCoordinator
	readUnit    func(ctx context.Context, unit string) (activeState, subState string, err error)
	readJournal func(ctx context.Context, unit string, lines int, cursor string) ([]string, string, bool, error)

	mu       sync.Mutex
	staging  map[string]bool
	stageErr map[string]string
	stageSeq uint64
}

// AddonIconCSP is the policy for catalog add-on icons. The public web proxy sends the same string in place
// of its application policy, because browsers enforce every policy a response carries.
const AddonIconCSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox"

func newAddonsAPI(catalog *addon.CatalogSource, store addonSnapshotReader, stateDir, root string, origins []string, runner realizeRunner, coordinator *securityCoordinator) *addonsAPI {
	return &addonsAPI{
		catalog:     catalog,
		store:       store,
		stateDir:    stateDir,
		systemRoot:  root,
		origins:     slices.Clone(origins),
		runner:      runner,
		coordinator: coordinator,
		readUnit:    defaultReadSystemdUnit,
		readJournal: defaultReadSystemdJournal,
		staging:     map[string]bool{},
		stageErr:    map[string]string{},
	}
}

type addonSavedEntry struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	// Installed false is an add-on uninstalled with its settings kept; absent is installed.
	Installed  *bool                 `json:"installed,omitempty"`
	Settings   map[string]any        `json:"settings,omitempty"`
	Interfaces []addonSavedInterface `json:"interfaces,omitempty"`
	BusGrants  addonSavedBusGrants   `json:"busGrants,omitzero"`
	Ports      []addonSavedPort      `json:"ports,omitempty"`
}

type addonSavedPort struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`
	Port     int      `json:"port"`
	LastPort int      `json:"lastPort,omitempty"`
	Listen   []string `json:"listen,omitempty"`
}

type addonSavedInterface struct {
	Name string `json:"name"`
	Zone string `json:"zone,omitempty"`
}

type addonSavedBusGrants struct {
	Publish   map[string]string `json:"publish,omitempty"`
	Subscribe map[string]string `json:"subscribe,omitempty"`
}

type addonStagedView struct {
	Present  bool   `json:"present"`
	Staging  bool   `json:"staging"`
	Digest   string `json:"digest"`
	StagedAt string `json:"stagedAt,omitempty"`
	Error    string `json:"error,omitempty"`
}

type addonRuntimeView struct {
	Applied         bool   `json:"applied"`
	ActiveState     string `json:"activeState"`
	SubState        string `json:"subState,omitempty"`
	Health          string `json:"health"`
	AppliedImage    string `json:"appliedImage,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
}

type addonWebUIView struct {
	Title          addon.Text `json:"title"`
	Path           string     `json:"path"`
	Hostname       string     `json:"hostname,omitempty"`
	URL            string     `json:"url,omitempty"`
	OriginConflict bool       `json:"originConflict"`
	// Conflict says why the link is hidden, when OriginConflict is set.
	Conflict *engineMessage `json:"conflict,omitempty"`
}

// engineMessage is a message the web UI shows: its catalog key and params, and the English, for any other client.
type engineMessage struct {
	Message string         `json:"message"`
	Key     string         `json:"key"`
	Params  map[string]any `json:"params,omitempty"`
}

func newEngineMessage(m *msg.Error) *engineMessage {
	return &engineMessage{Message: m.Log, Key: string(m.Key), Params: m.Params}
}

type addonSummary struct {
	ID          string      `json:"id"`
	Slug        string      `json:"slug"`
	Name        string      `json:"name"`
	Description *addon.Text `json:"description,omitempty"`
	// I18n holds the description's text, by locale, for the UI to resolve its key in its language.
	I18n            map[string]map[string]string `json:"i18n,omitempty"`
	Version         string                       `json:"version"`
	Application     addon.Application            `json:"application"`
	CatalogImage    string                       `json:"catalogImage"`
	CatalogImageTag string                       `json:"catalogImageTag"`
	Installed       bool                         `json:"installed"`
	// SystemAccess marks an add-on that runs with system access; only its details page says why (the manifest).
	SystemAccess bool `json:"systemAccess,omitempty"`
	// SettingsKept is an add-on uninstalled with its settings kept: installing it again starts from them.
	SettingsKept bool `json:"settingsKept,omitempty"`
	// NotInCatalog is a saved add-on the live catalog no longer lists. An installed one lists with its pinned
	// manifest. A saved add-on with no manifest to list (kept settings, or a pin that does not load) lists, marked or
	// not, with only its ID, as name, and no slug.
	NotInCatalog bool `json:"notInCatalog,omitempty"`
	// PinUnavailable is an installed add-on whose pinned manifest no longer loads: it lists with the catalog's
	// entry, so its version is not the installed one, and only saving its update lets it be applied again.
	PinUnavailable     bool             `json:"pinUnavailable,omitempty"`
	HasWebUI           bool             `json:"hasWebUI"`
	HasChangelog       bool             `json:"hasChangelog"`
	HasIcon            bool             `json:"hasIcon"`
	UnreviewedBusCount int              `json:"unreviewedBusCount"`
	Staged             addonStagedView  `json:"staged"`
	Runtime            addonRuntimeView `json:"runtime"`
	Saved              *addonSavedEntry `json:"saved,omitempty"`
	// Update is the catalog's newer entry for an installed add-on, which it moves to only when an administrator
	// saves it with that entry (PUT /api/v1/config/addons/{id}?manifest=DIGEST).
	Update *addonUpdateView `json:"update,omitempty"`
}

type addonUpdateView struct {
	ManifestDigest string            `json:"manifestDigest"`
	Version        string            `json:"version"`
	Application    addon.Application `json:"application"`
	Image          string            `json:"image"`
	ImageTag       string            `json:"imageTag"`
	Staged         addonStagedView   `json:"staged"`
	// Manifest is the newer entry in full, in the detail response only, for the settings form of the update.
	Manifest *addon.Manifest `json:"manifest,omitempty"`
}

type addonListResponse struct {
	Items    []addonSummary            `json:"items"`
	SafeMode generation.SafeModeStatus `json:"safeMode"`
}

type addonDetailResponse struct {
	addonSummary
	SafeMode generation.SafeModeStatus `json:"safeMode"`
	Manifest *addon.Manifest           `json:"manifest"`
	WebUI    *addonWebUIView           `json:"webui,omitempty"`
	// Deprecations are the saved settings that use a deprecated property or option, for configuration readers.
	Deprecations []addon.Deprecation `json:"deprecations,omitempty"`
}

type addonLogsResponse struct {
	Name      string   `json:"name"`
	Format    string   `json:"format"`
	Lines     []string `json:"lines"`
	Cursor    string   `json:"cursor,omitempty"`
	Truncated bool     `json:"truncated"`
}

func (a *addonsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// One catalog for the whole request, even if a refresh swaps another in meanwhile: the installed add-ons' pinned
	// manifests over the live catalog, which also offers their updates.
	live := a.catalog.Current()
	cat := live
	if a.store != nil {
		pinned, err := a.store.AddonCatalogAt(r.Context(), "")
		if err != nil {
			slog.WarnContext(r.Context(), "addons: read the installed add-ons' manifests", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsStateUnavailable, "Add-on configuration state is temporarily unavailable."))
			return
		}
		if pinned != nil {
			cat = pinned
		}
	}
	if r.URL.Path == addonsAPIPrefix {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		a.handleList(w, r, cat, live)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, addonsAPIPrefix+"/")
	if !ok || rest == "" {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
		return
	}
	parts := strings.Split(rest, "/")
	slug := parts[0]
	if !addon.ValidSlug(slug) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
		return
	}
	switch {
	case len(parts) == 1:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		m, ok := a.lookupManifest(w, r, cat, slug)
		if !ok {
			return
		}
		a.handleDetail(w, r, m, live, cat.PinUnavailable(m.ID))
	case len(parts) == 2 && parts[1] == "stage":
		switch r.Method {
		case http.MethodPost:
			if !requireNoBody(w, r) {
				return
			}
			m, ok := a.lookupManifest(w, r, cat, slug)
			if !ok {
				return
			}
			a.handleStage(w, r, m, live)
		case http.MethodDelete:
			if !noQuery(w, r) || !requireNoBody(w, r) {
				return
			}
			m, ok := a.lookupManifest(w, r, cat, slug)
			if !ok {
				return
			}
			a.handleUnstage(w, r, cat, m)
		default:
			methodNotAllowed(w, r, "POST, DELETE")
		}
	case len(parts) == 2 && (parts[1] == "start" || parts[1] == "stop" || parts[1] == "restart"):
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, "POST")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		m, ok := a.lookupManifest(w, r, cat, slug)
		if !ok {
			return
		}
		a.handleControl(w, r, m, parts[1])
	case len(parts) == 2 && (parts[1] == "changelog" || parts[1] == "icon.svg"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		m, ok := a.lookupManifest(w, r, cat, slug)
		if !ok {
			return
		}
		if parts[1] == "changelog" {
			a.handleChangelog(w, r, m)
		} else {
			handleIcon(w, r, m)
		}
	case len(parts) == 3 && parts[1] == "logs" && parts[2] != "":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if !requireNoBody(w, r) {
			return
		}
		m, ok := a.lookupManifest(w, r, cat, slug)
		if !ok {
			return
		}
		a.handleLogs(w, r, m, parts[2])
	default:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
	}
}

func (a *addonsAPI) lookupManifest(w http.ResponseWriter, r *http.Request, cat *addon.Catalog, slug string) (*addon.Manifest, bool) {
	if cat == nil {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
		return nil, false
	}
	m, ok := cat.BySlug(slug)
	if !ok {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
		return nil, false
	}
	return m, true
}

func (a *addonsAPI) readSavedMap(ctx context.Context) (map[string]addonSavedEntry, []byte, error) {
	out := map[string]addonSavedEntry{}
	if a.store == nil {
		return out, nil, nil
	}
	snap, err := a.store.Snapshot(ctx)
	if err != nil {
		return out, nil, err
	}
	var doc struct {
		Addons []addonSavedEntry `json:"addons"`
	}
	if err := json.Unmarshal(snap.Value, &doc); err != nil {
		return out, snap.Value, err
	}
	for _, entry := range doc.Addons {
		out[entry.ID] = entry
	}
	return out, snap.Value, nil
}

// savedInstalled is the saved entry of an installed add-on; one uninstalled with its settings kept is not installed.
func savedInstalled(savedMap map[string]addonSavedEntry, id string) (addonSavedEntry, bool) {
	entry, ok := savedMap[id]
	return entry, ok && (entry.Installed == nil || *entry.Installed)
}

func (a *addonsAPI) readStagedState() (addon.StagedState, error) {
	if a.stateDir == "" {
		return addon.StagedState{}, nil
	}
	return addon.ReadStagedState(a.stateDir)
}

func (a *addonsAPI) readLiveAppliedImages() map[string]string {
	out := map[string]string{}
	if a.stateDir == "" {
		return out
	}
	dir := generation.Dir(a.stateDir)
	p, err := generation.ReadPointers(dir)
	if err != nil || p.Live == nil {
		return out
	}
	g, err := generation.Read(dir, *p.Live)
	if err != nil {
		return out
	}
	contents, err := generation.Contents(dir, g)
	if err != nil {
		return out
	}
	for path, data := range contents {
		if slug, ok := generation.AddonUnit(path); ok {
			out[slug] = generation.AddonImage(data)
		}
	}
	return out
}

func (a *addonsAPI) buildStaged(ctx context.Context, m *addon.Manifest, st addon.StagedState, stErr error, staging bool, lastErr string) addonStagedView {
	v := addonStagedView{
		Digest:  m.Runtime.Image,
		Staging: staging,
	}
	if stErr != nil {
		slog.WarnContext(ctx, "addons: read staged state", "slug", m.Slug, "error", stErr)
		v.Error = "Staged image state is unavailable."
		return v
	}
	if rec, ok := st.Images[addon.StagedKeyOf(m)]; ok {
		v.Present = true
		if !rec.StagedAt.IsZero() {
			v.StagedAt = rec.StagedAt.UTC().Format(time.RFC3339)
		}
	}
	if !staging && !v.Present && lastErr != "" {
		v.Error = lastErr
	}
	return v
}

type stagedSnapshot struct {
	state    addon.StagedState
	err      error
	staging  map[string]bool
	stageErr map[string]string
}

// readStagedSnapshot reads staged.json and the in-memory staging map consistently: if a background
// stage completes while staged.json is being read, staged.json is re-read once so callers never
// observe staging=false with stale present=false.
func (a *addonsAPI) readStagedSnapshot() stagedSnapshot {
	for range 2 {
		a.mu.Lock()
		seqBefore := a.stageSeq
		a.mu.Unlock()

		st, stErr := a.readStagedState()

		a.mu.Lock()
		seqAfter := a.stageSeq
		if seqAfter == seqBefore {
			snap := stagedSnapshot{
				state:    st,
				err:      stErr,
				staging:  make(map[string]bool, len(a.staging)),
				stageErr: make(map[string]string, len(a.stageErr)),
			}
			for k, v := range a.staging {
				snap.staging[k] = v
			}
			for k, v := range a.stageErr {
				snap.stageErr[k] = v
			}
			a.mu.Unlock()
			return snap
		}
		a.mu.Unlock()
	}
	st, stErr := a.readStagedState()
	a.mu.Lock()
	snap := stagedSnapshot{
		state:    st,
		err:      stErr,
		staging:  make(map[string]bool, len(a.staging)),
		stageErr: make(map[string]string, len(a.stageErr)),
	}
	for k, v := range a.staging {
		snap.staging[k] = v
	}
	for k, v := range a.stageErr {
		snap.stageErr[k] = v
	}
	a.mu.Unlock()
	return snap
}

func (a *addonsAPI) buildRuntime(ctx context.Context, m *addon.Manifest, appliedImages map[string]string, safeMode generation.SafeModeStatus) addonRuntimeView {
	appliedImg, applied := appliedImages[m.Slug]
	if !applied {
		return addonRuntimeView{
			Applied:     false,
			ActiveState: "not-applied",
			Health:      "none",
		}
	}
	v := addonRuntimeView{
		Applied:      true,
		AppliedImage: appliedImg,
		ActiveState:  "unknown",
		Health:       "unknown",
	}
	readUnit := a.readUnit
	if readUnit == nil {
		readUnit = defaultReadSystemdUnit
	}
	unitCtx, cancel := context.WithTimeout(ctx, addonStatusTimeout)
	active, sub, err := readUnit(unitCtx, "andaru-addon-"+m.Slug+".service")
	cancel()
	if err == nil && active != "" {
		v.ActiveState = active
		v.SubState = sub
	}
	switch {
	case safeMode.Active && v.ActiveState != "active":
		v.Health = "held"
	case v.ActiveState == "active":
		v.Health = "running"
	case v.ActiveState == "activating" || v.ActiveState == "reloading":
		v.Health = "starting"
	case v.ActiveState == "failed":
		v.Health = "unhealthy"
	case v.ActiveState == "inactive" || v.ActiveState == "deactivating":
		v.Health = "stopped"
	}
	return v
}

func countUnreviewedBusGrants(m *addon.Manifest, entry addonSavedEntry, installed bool) int {
	if !installed || m.Bus == nil {
		return 0
	}
	count := 0
	for _, spec := range m.Bus.Publish {
		if st := entry.BusGrants.Publish[spec.Topic]; st != "granted" && st != "denied" {
			count++
		}
	}
	for _, spec := range m.Bus.Subscribe {
		if st := entry.BusGrants.Subscribe[spec.Topic]; st != "granted" && st != "denied" {
			count++
		}
	}
	return count
}

func (a *addonsAPI) buildSummary(
	ctx context.Context,
	m *addon.Manifest,
	live *addon.Catalog,
	pinUnavailable, detail bool,
	canReadConfig bool,
	savedMap map[string]addonSavedEntry,
	snap stagedSnapshot,
	appliedImages map[string]string,
	safeMode generation.SafeModeStatus,
) addonSummary {
	saved, present := savedMap[m.ID]
	_, installed := savedInstalled(savedMap, m.ID)
	// No catalog loaded (none downloaded yet, or the cached one refused) cannot tell what the catalog dropped.
	// shortcut: a loaded catalog with no entries counts as none loaded, so marks nothing; track loading if that matters.
	_, listed := live.ByID(m.ID)
	listed = listed || len(live.All()) == 0
	s := addonSummary{
		ID:                 m.ID,
		Slug:               m.Slug,
		Name:               m.Name,
		Description:        m.Description,
		Version:            m.Version,
		Application:        m.Application,
		CatalogImage:       m.Runtime.Image,
		CatalogImageTag:    m.Runtime.ImageTag,
		Installed:          installed,
		SystemAccess:       m.SystemAccess != nil,
		SettingsKept:       present && !installed,
		NotInCatalog:       !listed,
		PinUnavailable:     installed && pinUnavailable,
		HasWebUI:           m.WebUI != nil,
		HasChangelog:       m.HasChangelog(),
		HasIcon:            m.Icon() != nil,
		UnreviewedBusCount: countUnreviewedBusGrants(m, saved, installed),
		Staged:             a.buildStaged(ctx, m, snap.state, snap.err, snap.staging[addon.StagedKeyOf(m)], snap.stageErr[addon.StagedKeyOf(m)]),
		Runtime:            a.buildRuntime(ctx, m, appliedImages, safeMode),
	}
	// The detail page resolves the description from the manifest's own catalogs.
	if !detail {
		s.I18n = descriptionTexts(m)
	}
	if canReadConfig && present {
		copyEntry := saved
		s.Saved = &copyEntry
	}
	// An add-on whose pin does not load is offered the catalog's entry too, so an update pins it again.
	if newer, ok := live.ByID(m.ID); installed && ok && (newer.Digest() != m.Digest() || s.PinUnavailable) {
		s.Update = &addonUpdateView{
			ManifestDigest: newer.Digest(),
			Version:        newer.Version,
			Application:    newer.Application,
			Image:          newer.Runtime.Image,
			ImageTag:       newer.Runtime.ImageTag,
			Staged:         a.buildStaged(ctx, newer, snap.state, snap.err, snap.staging[addon.StagedKeyOf(newer)], snap.stageErr[addon.StagedKeyOf(newer)]),
		}
		if detail {
			s.Update.Manifest = newer
		}
		s.Runtime.UpdateAvailable = true
	}
	return s
}

// descriptionTexts are the catalogs of a summary: only its description's key, in each locale, since the list shows no
// other text of the add-on and the detail page has the manifest's own.
func descriptionTexts(m *addon.Manifest) map[string]map[string]string {
	if m.Description == nil || m.Description.I18n == "" {
		return nil
	}
	texts := map[string]map[string]string{}
	for locale, strs := range m.I18n {
		if v, ok := strs[m.Description.I18n]; ok {
			texts[locale] = map[string]string{m.Description.I18n: v}
		}
	}
	return texts
}

func (a *addonsAPI) buildWebUI(m *addon.Manifest, saved addonSavedEntry, installed bool, snapRaw []byte) *addonWebUIView {
	if m.WebUI == nil {
		return nil
	}
	view := &addonWebUIView{
		Title: m.WebUI.Title,
		Path:  m.WebUI.Path,
	}
	if !installed || m.WebUI.HostnameSetting == "" {
		return view
	}
	propName := strings.TrimPrefix(m.WebUI.HostnameSetting, "/")
	hostname, _ := saved.Settings[propName].(string)
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return view
	}
	view.Hostname = hostname
	if !addon.ValidHostname(hostname) {
		view.OriginConflict = true
		view.Conflict = newEngineMessage(msg.New(addonsWebUIHostnameInvalid, "Configured WebUI hostname is invalid and was suppressed."))
		return view
	}
	if config.MatchesManagementOrigin(a.origins, snapRaw, hostname) {
		view.OriginConflict = true
		view.Conflict = newEngineMessage(msg.New(addonsWebUIManagementHost, "Configured WebUI hostname matches an Andaru management host and was suppressed to protect your session."))
		return view
	}
	idx := slices.IndexFunc(m.Endpoints, func(ep addon.EndpointSpec) bool { return ep.Name == m.WebUI.Endpoint })
	if idx < 0 {
		return view
	}
	ep := m.Endpoints[idx]
	if ep.Protocol != "http" && ep.Protocol != "https" {
		return view
	}
	port, ok := m.EndpointPort(ep.Name, saved.Settings)
	if !ok {
		return view
	}
	authority := hostname
	if !(ep.Protocol == "https" && port == 443) && !(ep.Protocol == "http" && port == 80) {
		authority = net.JoinHostPort(hostname, strconv.Itoa(port))
	}
	assembled := fmt.Sprintf("%s://%s%s", ep.Protocol, authority, m.WebUI.Path)
	parsed, err := url.Parse(assembled)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" {
		view.OriginConflict = true
		view.Conflict = newEngineMessage(msg.New(addonsWebUIURLInvalid, "Configured WebUI URL is invalid and was suppressed."))
		return view
	}
	if config.MatchesManagementOrigin(a.origins, snapRaw, parsed.Hostname()) {
		view.OriginConflict = true
		view.Conflict = newEngineMessage(msg.New(addonsWebUIManagementHost, "Configured WebUI hostname matches an Andaru management host and was suppressed to protect your session."))
		return view
	}
	view.URL = parsed.String()
	return view
}

func (a *addonsAPI) handleList(w http.ResponseWriter, r *http.Request, cat, live *addon.Catalog) {
	actor, _ := actorFromRequest(r)
	canReadConfig := hasCapability(actor, authz.ConfigurationRead)
	safeMode := generation.ReadSafeMode(a.systemRoot, a.stateDir)
	savedMap, _, err := a.readSavedMap(r.Context())
	if err != nil && !errors.Is(err, config.ErrUpgradePending) {
		slog.WarnContext(r.Context(), "addons: read saved snapshot", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsStateUnavailable, "Add-on configuration state is temporarily unavailable."))
		return
	}
	snap := a.readStagedSnapshot()
	appliedImages := a.readLiveAppliedImages()
	items := []addonSummary{}
	if cat != nil {
		for _, m := range cat.All() {
			items = append(items, a.buildSummary(r.Context(), m, live, cat.PinUnavailable(m.ID), false, canReadConfig, savedMap, snap, appliedImages, safeMode))
		}
	}
	// A saved entry with no manifest at all still lists, to configuration readers, so it can be uninstalled or its
	// kept settings deleted.
	// A live entry whose slug a pinned add-on holds is left out of cat: it lists here too, not marked.
	if canReadConfig {
		for _, id := range slices.Sorted(maps.Keys(savedMap)) {
			if _, ok := cat.ByID(id); ok {
				continue
			}
			_, inLive := live.ByID(id)
			saved, installed := savedInstalled(savedMap, id)
			items = append(items, addonSummary{
				ID:           id,
				Name:         id,
				Installed:    installed,
				SettingsKept: !installed,
				NotInCatalog: !inLive && len(live.All()) > 0,
				// Its runtime is read by slug, which it no longer has.
				Runtime: addonRuntimeView{ActiveState: "unknown", Health: "unknown"},
				Saved:   &saved,
			})
		}
	}
	writeJSON(w, r, http.StatusOK, addonListResponse{Items: items, SafeMode: safeMode})
}

func (a *addonsAPI) handleDetail(w http.ResponseWriter, r *http.Request, m *addon.Manifest, live *addon.Catalog, pinUnavailable bool) {
	actor, _ := actorFromRequest(r)
	canReadConfig := hasCapability(actor, authz.ConfigurationRead)
	safeMode := generation.ReadSafeMode(a.systemRoot, a.stateDir)
	savedMap, snapRaw, err := a.readSavedMap(r.Context())
	if err != nil && !errors.Is(err, config.ErrUpgradePending) {
		slog.WarnContext(r.Context(), "addons: read saved snapshot", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsStateUnavailable, "Add-on configuration state is temporarily unavailable."))
		return
	}
	snap := a.readStagedSnapshot()
	appliedImages := a.readLiveAppliedImages()
	summary := a.buildSummary(r.Context(), m, live, pinUnavailable, true, canReadConfig, savedMap, snap, appliedImages, safeMode)
	saved, installed := savedInstalled(savedMap, m.ID)
	var deprecations []addon.Deprecation
	if summary.Saved != nil {
		deprecations = addon.Deprecations(m, summary.Saved.Settings)
	}
	writeJSON(w, r, http.StatusOK, addonDetailResponse{
		addonSummary: summary,
		SafeMode:     safeMode,
		Manifest:     m,
		WebUI:        a.buildWebUI(m, saved, installed, snapRaw),
		Deprecations: deprecations,
	})
}

type addonChangelogResponse struct {
	Markdown string `json:"markdown"`
}

func (a *addonsAPI) handleChangelog(w http.ResponseWriter, r *http.Request, m *addon.Manifest) {
	if !m.HasChangelog() {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(addonsNoReleaseNotes, "This add-on ships no release notes."))
		return
	}
	raw, err := m.Changelog()
	if err != nil {
		slog.WarnContext(r.Context(), "addons: read changelog", "slug", m.Slug, "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsReleaseNotesUnavailable, "Release notes are temporarily unavailable."))
		return
	}
	writeJSON(w, r, http.StatusOK, addonChangelogResponse{Markdown: string(raw)})
}

func handleIcon(w http.ResponseWriter, r *http.Request, m *addon.Manifest) {
	icon := m.Icon()
	if icon == nil {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(addonsNoIcon, "This add-on ships no icon."))
		return
	}
	// The catalog validated the SVG; this policy keeps it inert even when opened directly.
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Content-Security-Policy", AddonIconCSP)
	// Unlike the rest of the API, an icon may be cached, revalidated by its content hash once the catalog changes.
	sum := sha256.Sum256(icon)
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(icon))
}

// claimStage marks one add-on's copy of an image (an addon.StagedKey) as staging or unstaging. Staging state is by
// add-on and image, so staging an update's image leaves the installed one's state alone, and another add-on's copy of
// the same image is its own.
func (a *addonsAPI) claimStage(image string) (release func(stageErrMsg string), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.staging[image] {
		return nil, false
	}
	a.staging[image] = true
	delete(a.stageErr, image)
	a.stageSeq++
	return func(stageErrMsg string) {
		a.mu.Lock()
		delete(a.staging, image)
		if stageErrMsg != "" {
			a.stageErr[image] = stageErrMsg
		} else {
			delete(a.stageErr, image)
		}
		a.stageSeq++
		a.mu.Unlock()
	}, true
}

// beginAddonAudit persists a durable audit intent before invoking the privileged realizer, failing closed
// with 503 AUDIT_UNAVAILABLE if audit storage cannot commit the intent. The returned finish callback records
// the outcome with a fresh timeout context so canceled or timed-out requests never drop their outcome.
func (a *addonsAPI) beginAddonAudit(w http.ResponseWriter, r *http.Request, action audit.Action, slug string) (finish func(audit.Result), ok bool) {
	if a.coordinator == nil || a.coordinator.audits == nil {
		return func(audit.Result) {}, true
	}
	actor, hasActor := actorFromRequest(r)
	if !hasActor {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
		return nil, false
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable, "Security audit storage is unavailable."))
		return nil, false
	}
	opID := "addon-" + hex.EncodeToString(rnd[:])
	sum := sha256.Sum256([]byte(string(action) + "\x00" + slug))
	if _, err := a.coordinator.audits.Begin(r.Context(), audit.Intent{
		OperationID: opID,
		Actor:       actor.Actor,
		Source:      actor.Source,
		Action:      action,
		Target:      slug,
		RequestHash: hex.EncodeToString(sum[:]),
		Category:    audit.CategoryGeneral,
	}); err != nil {
		slog.WarnContext(r.Context(), "addons: begin audit intent", "action", action, "slug", slug, "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable, "Security audit storage is unavailable."))
		return nil, false
	}
	return func(result audit.Result) {
		auditCtx, cancel := context.WithTimeout(context.Background(), addonAuditTimeout)
		defer cancel()
		if err := a.coordinator.audits.Finish(auditCtx, audit.Outcome{
			OperationID: opID,
			Result:      result,
		}); err != nil {
			slog.Warn("addons: finish audit outcome", "action", action, "slug", slug, "operationId", opID, "error", err)
		}
	}, true
}

// handleStage runs `addon-stage` asynchronously so slow image downloads never hit the 180s web
// proxy timeout or orphan the staging lock when a browser disconnects.
// handleStage stages the image of the add-on's manifest, or with ?manifest=DIGEST of the catalog's newer entry for
// an update. The verb loads exactly that manifest.
func (a *addonsAPI) handleStage(w http.ResponseWriter, r *http.Request, m *addon.Manifest, live *addon.Catalog) {
	if a.runner == nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsStagingUnavailable, "Add-on image staging is unavailable."))
		return
	}
	q := r.URL.Query()
	if len(q) > 1 || len(q) == 1 && len(q["manifest"]) != 1 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(addonsQueryParameterUnsupported, "Unsupported query parameter."))
		return
	}
	if digest := q.Get("manifest"); digest != "" && digest != m.Digest() {
		newer, ok := live.ByID(m.ID)
		if !ok || newer.Digest() != digest {
			writeMessage(w, r, http.StatusConflict, "ADDON_UPDATE_STALE", msg.New(addonsUpdateStale, "The add-on catalog no longer offers this entry; reload the add-on."))
			return
		}
		m = newer
	}
	release, ok := a.claimStage(addon.StagedKeyOf(m))
	if !ok {
		writeMessage(w, r, http.StatusConflict, "STAGE_IN_PROGRESS", msg.New(addonsStageInProgress, "Image staging is already running for this add-on."))
		return
	}
	finishAudit, ok := a.beginAddonAudit(w, r, audit.ActionAddonStaged, m.Slug)
	if !ok {
		release("")
		return
	}
	go func() {
		stageCtx, cancel := context.WithTimeout(context.Background(), addonStageTimeout)
		defer cancel()
		if err := a.runner.Realize(stageCtx, "addon-stage", 0, m.Slug, m.Digest()); err != nil {
			finishAudit(audit.ResultFailure)
			slog.Warn("addons: stage image failed", "slug", m.Slug, "error", err)
			release("Failed to pull and verify the add-on container image.")
			return
		}
		finishAudit(audit.ResultSuccess)
		release("")
	}()
	snap := a.readStagedSnapshot()
	writeJSON(w, r, http.StatusAccepted, a.buildStaged(r.Context(), m, snap.state, snap.err, snap.staging[addon.StagedKeyOf(m)], snap.stageErr[addon.StagedKeyOf(m)]))
}

func (a *addonsAPI) handleUnstage(w http.ResponseWriter, r *http.Request, cat *addon.Catalog, m *addon.Manifest) {
	if a.runner == nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsStagingUnavailable, "Add-on image staging is unavailable."))
		return
	}
	release, ok := a.claimStage(addon.StagedKeyOf(m))
	if !ok {
		writeMessage(w, r, http.StatusConflict, "STAGE_IN_PROGRESS", msg.New(addonsStageInProgress, "Image staging is already running for this add-on."))
		return
	}
	defer release("")

	// Fail closed if saved configuration cannot be verified, and block removing this add-on's copy while the saved
	// configuration installs it or a retained generation runs it. Other add-ons' copies of the image are their own.
	savedMap, _, err := a.readSavedMap(r.Context())
	if err != nil {
		if errors.Is(err, config.ErrUpgradePending) {
			writeMessage(w, r, http.StatusConflict, "ADDON_IMAGE_IN_USE", msg.New(addonsImageAwaitsUpgrade, "Saved configuration awaits upgrade decisions; staged images cannot be removed yet."))
			return
		}
		slog.WarnContext(r.Context(), "addons: read saved snapshot for unstage", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsSavedConfigUnverified, "Could not verify saved add-on configuration."))
		return
	}
	if _, installed := savedInstalled(savedMap, m.ID); installed {
		writeMessage(w, r, http.StatusConflict, "ADDON_IMAGE_IN_USE", msg.New(addonsImageInSavedConfig, "This add-on image is still referenced by the saved configuration."))
		return
	}
	if a.stateDir != "" {
		refs, err := generation.ReferencedAddonImages(a.stateDir)
		if err != nil {
			slog.WarnContext(r.Context(), "addons: read referenced images", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsGenerationsUnverified, "Could not verify generation image references."))
			return
		}
		if refs[addon.StagedKeyOf(m)] {
			writeMessage(w, r, http.StatusConflict, "ADDON_IMAGE_IN_USE", msg.New(addonsImageInGeneration, "This add-on image is still referenced by a retained generation."))
			return
		}
	}

	finishAudit, ok := a.beginAddonAudit(w, r, audit.ActionAddonUnstaged, m.Slug)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), addonControlTimeout)
	defer cancel()
	if err := a.runner.Realize(ctx, "addon-unstage", 0, m.Slug, addon.Storage(m), m.Runtime.Image); err != nil {
		finishAudit(audit.ResultFailure)
		if imageReferenced(err) {
			writeMessage(w, r, http.StatusConflict, "ADDON_IMAGE_IN_USE", msg.New(addonsImageInGeneration, "This add-on image is still referenced by a retained generation."))
			return
		}
		slog.WarnContext(r.Context(), "addons: unstage image failed", "slug", m.Slug, "error", err)
		writeMessage(w, r, http.StatusBadGateway, "ADDON_UNSTAGE_FAILED", msg.New(addonsUnstageFailed, "Failed to remove the staged add-on container image."))
		return
	}
	finishAudit(audit.ResultSuccess)
	w.WriteHeader(http.StatusNoContent)
}

func (a *addonsAPI) handleControl(w http.ResponseWriter, r *http.Request, m *addon.Manifest, action string) {
	if a.runner == nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_UNAVAILABLE", msg.New(addonsControlUnavailable, "Add-on lifecycle control is unavailable."))
		return
	}
	safeMode := generation.ReadSafeMode(a.systemRoot, a.stateDir)
	if safeMode.Active {
		writeMessage(w, r, http.StatusConflict, "SAFE_MODE_ACTIVE", msg.New(addonsSafeModeActive, "Add-ons cannot be controlled while safe mode or settings hold is active."))
		return
	}
	appliedImages := a.readLiveAppliedImages()
	if _, applied := appliedImages[m.Slug]; !applied {
		writeMessage(w, r, http.StatusConflict, "ADDON_NOT_APPLIED", msg.New(addonsNotApplied, "This add-on is not enabled in the applied generation."))
		return
	}
	auditAction := map[string]audit.Action{
		"start":   audit.ActionAddonStarted,
		"stop":    audit.ActionAddonStopped,
		"restart": audit.ActionAddonRestarted,
	}[action]

	finishAudit, ok := a.beginAddonAudit(w, r, auditAction, m.Slug)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), addonControlTimeout)
	defer cancel()
	if err := a.runner.Realize(ctx, "addon-ctl", 0, action, m.Slug); err != nil {
		finishAudit(audit.ResultFailure)
		if strings.Contains(err.Error(), "SAFE_MODE_ACTIVE") {
			writeMessage(w, r, http.StatusConflict, "SAFE_MODE_ACTIVE", msg.New(addonsSafeModeActive, "Add-ons cannot be controlled while safe mode or settings hold is active."))
			return
		}
		if strings.Contains(err.Error(), "not enabled in the applied generation") {
			writeMessage(w, r, http.StatusConflict, "ADDON_NOT_APPLIED", msg.New(addonsNotApplied, "This add-on is not enabled in the applied generation."))
			return
		}
		slog.WarnContext(r.Context(), "addons: lifecycle control failed", "action", action, "slug", m.Slug, "error", err)
		switch action {
		case "start":
			writeMessage(w, r, http.StatusBadGateway, "ADDON_CONTROL_FAILED", msg.New(addonsStartFailed, "Failed to start add-on unit."))
		case "stop":
			writeMessage(w, r, http.StatusBadGateway, "ADDON_CONTROL_FAILED", msg.New(addonsStopFailed, "Failed to stop add-on unit."))
		default:
			writeMessage(w, r, http.StatusBadGateway, "ADDON_CONTROL_FAILED", msg.New(addonsRestartFailed, "Failed to restart add-on unit."))
		}
		return
	}
	finishAudit(audit.ResultSuccess)
	writeJSON(w, r, http.StatusOK, a.buildRuntime(r.Context(), m, appliedImages, generation.ReadSafeMode(a.systemRoot, a.stateDir)))
}

func (a *addonsAPI) handleLogs(w http.ResponseWriter, r *http.Request, m *addon.Manifest, logName string) {
	idx := slices.IndexFunc(m.Logs, func(l addon.LogSpec) bool { return l.Name == logName })
	if idx < 0 {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
		return
	}
	spec := m.Logs[idx]
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(addonsQueryMalformed, "Malformed query string."))
		return
	}
	for k, vals := range q {
		if (k != "lines" && k != "cursor") || len(vals) > 1 {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(addonsQueryParameterUnsupported, "Unsupported query parameter."))
			return
		}
	}
	lines := defaultAddonLogLines
	if raw := q.Get("lines"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxAddonLogLines {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(addonsLogLinesInvalid, fmt.Sprintf("lines must be an integer between 1 and %d.", maxAddonLogLines)).With(map[string]any{"max": maxAddonLogLines}))
			return
		}
		lines = n
	}
	cursor := q.Get("cursor")
	if cursor != "" {
		if spec.Source.Type != "runtime" || !addonLogCursorPattern.MatchString(cursor) {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(addonsLogCursorInvalid, "Invalid log cursor."))
			return
		}
	}
	format := spec.Format
	if format == "" {
		format = "text"
	}
	switch spec.Source.Type {
	case "runtime":
		readJournal := a.readJournal
		if readJournal == nil {
			readJournal = defaultReadSystemdJournal
		}
		jCtx, cancel := context.WithTimeout(r.Context(), addonLogTimeout)
		entries, nextCursor, truncated, err := readJournal(jCtx, "andaru-addon-"+m.Slug+".service", lines, cursor)
		cancel()
		if err != nil {
			slog.WarnContext(r.Context(), "addons: read runtime journal", "slug", m.Slug, "log", logName, "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", msg.New(addonsLogsUnavailable, "Add-on logs are temporarily unavailable."))
			return
		}
		if entries == nil {
			entries = []string{}
		}
		writeJSON(w, r, http.StatusOK, addonLogsResponse{
			Name:      spec.Name,
			Format:    format,
			Lines:     entries,
			Cursor:    nextCursor,
			Truncated: truncated,
		})
	case "file":
		entries, truncated, err := a.readFileLog(r.Context(), m, spec, lines)
		if err != nil {
			slog.WarnContext(r.Context(), "addons: read file log", "slug", m.Slug, "log", logName, "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", msg.New(addonsLogFileUnavailable, "Add-on log file is unavailable."))
			return
		}
		writeJSON(w, r, http.StatusOK, addonLogsResponse{
			Name:      spec.Name,
			Format:    format,
			Lines:     entries,
			Truncated: truncated,
		})
	default:
		writeMessage(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", msg.New(addonsLogSourceUnsupported, "Unsupported log source type."))
	}
}

// readFileLog reads a manifest-declared file log directly when accessible, and falls back to the
// privileged `andaru realize addon-log` helper on EACCES/EPERM (for containers whose storage directory
// is owned by a non-root container UID while andaru-engine runs without CAP_DAC_READ_SEARCH).
func (a *addonsAPI) readFileLog(ctx context.Context, m *addon.Manifest, spec addon.LogSpec, maxLines int) ([]string, bool, error) {
	slug := m.Slug
	entries, truncated, err := addon.ReadBoundedLogFile(a.systemRoot, slug, spec.Source.Storage, spec.Source.Path, maxLines, maxAddonLogBytes)
	if err == nil {
		return entries, truncated, nil
	}
	if (!errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM)) || a.runner == nil || a.stateDir == "" {
		return nil, false, err
	}
	tmp, tErr := os.CreateTemp(a.stateDir, "addon-log-*.json")
	if tErr != nil {
		return nil, false, tErr
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	logCtx, cancel := context.WithTimeout(ctx, addonLogTimeout)
	defer cancel()
	if rErr := a.runner.Realize(logCtx, "addon-log", 0, slug, spec.Name, strconv.Itoa(maxLines), tmpPath, m.Digest()); rErr != nil {
		return nil, false, rErr
	}
	raw, rErr := readFileNoFollow(tmpPath, maxAddonLogBytes*2+64<<10)
	if rErr != nil {
		return nil, false, rErr
	}
	var out struct {
		Lines     []string `json:"lines"`
		Truncated bool     `json:"truncated"`
	}
	if jErr := json.Unmarshal(raw, &out); jErr != nil {
		return nil, false, jErr
	}
	if out.Lines == nil {
		out.Lines = []string{}
	}
	return out.Lines, out.Truncated, nil
}

func defaultReadSystemdUnit(ctx context.Context, unit string) (string, string, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "-p", "SubState", "--value", unit).Output()
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	active := ""
	sub := ""
	if len(lines) >= 1 {
		active = strings.TrimSpace(lines[0])
	}
	if len(lines) >= 2 {
		sub = strings.TrimSpace(lines[1])
	}
	return active, sub, nil
}

func defaultReadSystemdJournal(ctx context.Context, unit string, lines int, cursor string) ([]string, string, bool, error) {
	args := []string{"--no-pager", "--output=short-iso", "--show-cursor", "-n", strconv.Itoa(lines), "-u", unit}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", args...)
	stdout := &tailBuffer{limit: maxAddonLogBytes + 512}
	var stderrBuf bytes.Buffer
	cmd.Stdout = stdout
	cmd.Stderr = &limitedBuffer{buf: &stderrBuf, limit: maxAddonStderrBytes}
	if err := cmd.Run(); err != nil {
		// journalctl exits 0 even with empty matches, so non-zero is a real failure.
		return nil, "", false, fmt.Errorf("journalctl: %w: %s", err, strings.TrimSpace(stderrBuf.String()))
	}
	entries, nextCursor, truncated := parseJournalOutput(stdout.Bytes(), stdout.Truncated(), maxAddonLogBytes)
	return entries, nextCursor, truncated, nil
}

// parseJournalOutput extracts the trailing "-- cursor: ..." line, preserves the newest bytes up to limit
// without splitting a UTF-8 rune, and strips any leading partial line when truncated.
func parseJournalOutput(rawBytes []byte, droppedHead bool, limit int) ([]string, string, bool) {
	truncated := droppedHead
	data := bytes.TrimRight(rawBytes, "\n")
	if len(data) == 0 {
		return []string{}, "", truncated
	}
	// Extract the trailing cursor line before enforcing the byte budget on log lines.
	nextCursor := ""
	if nl := bytes.LastIndexByte(data, '\n'); nl >= 0 {
		if c, ok := strings.CutPrefix(string(data[nl+1:]), "-- cursor: "); ok {
			nextCursor = strings.TrimSpace(c)
			data = data[:nl]
		}
	} else if c, ok := strings.CutPrefix(string(data), "-- cursor: "); ok {
		return []string{}, strings.TrimSpace(c), truncated
	}
	startsOnLineBoundary := false
	if len(data) > limit {
		startsOnLineBoundary = data[len(data)-limit-1] == '\n'
		data = data[len(data)-limit:]
		truncated = true
	}
	if truncated && !startsOnLineBoundary {
		// Advance past any partial leading UTF-8 rune or partial leading line.
		for len(data) > 0 && !utf8.RuneStart(data[0]) {
			data = data[1:]
		}
		if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
			data = data[nl+1:]
		}
	}
	text := strings.TrimRight(string(data), "\n")
	if text == "" {
		return []string{}, nextCursor, truncated
	}
	all := strings.Split(text, "\n")
	// journalctl prints "-- No entries --" when empty.
	if len(all) == 1 && all[0] == "-- No entries --" {
		return []string{}, nextCursor, truncated
	}
	return all, nextCursor, truncated
}

// tailBuffer retains the most recent `limit` bytes written to it so large journal outputs keep their
// newest lines and trailing "-- cursor: ..." marker.
type tailBuffer struct {
	data      []byte
	limit     int
	truncated bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	if t.limit <= 0 {
		if len(p) > 0 {
			t.truncated = true
		}
		return len(p), nil
	}
	if len(p) > t.limit {
		t.data = append(t.data[:0], p[len(p)-t.limit:]...)
		t.truncated = true
		return len(p), nil
	}
	if len(t.data)+len(p) > t.limit {
		drop := len(t.data) + len(p) - t.limit
		copy(t.data, t.data[drop:])
		t.data = t.data[:len(t.data)-drop]
		t.truncated = true
	}
	t.data = append(t.data, p...)
	return len(p), nil
}

func (t *tailBuffer) Bytes() []byte   { return t.data }
func (t *tailBuffer) Truncated() bool { return t.truncated }

type limitedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}
