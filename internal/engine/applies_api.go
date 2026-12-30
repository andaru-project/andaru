package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the applies API.
const (
	applyAwaitingConfirmation    msg.Key = "api.apply.awaitingConfirmation"
	applyIdentityChanged         msg.Key = "api.apply.identityChanged"
	applyNewAdminSessionRequired msg.Key = "api.apply.newAdminSessionRequired"
	applyNotChangeable           msg.Key = "api.apply.notChangeable"
	applyNotChanged              msg.Key = "api.apply.notChanged"
	applyNotSavedHead            msg.Key = "api.apply.notSavedHead"
	applyRealizeUnavailable      msg.Key = "api.apply.realizeUnavailable"
	applyRefused                 msg.Key = "api.apply.refused"
	applyRequestInvalid          msg.Key = "api.apply.requestInvalid"
	applyRolesForbidden          msg.Key = "api.apply.rolesForbidden"
	applySSHKeysForbidden        msg.Key = "api.apply.sshKeysForbidden"
	applyStandby                 msg.Key = "api.apply.standby"
	applyStateChanged            msg.Key = "api.apply.stateChanged"
	applyWindowEnded             msg.Key = "api.apply.windowEnded"
	applyWindowEndedRolledBack   msg.Key = "api.apply.windowEndedRolledBack"
	configSavedUnavailable       msg.Key = "api.config.savedUnavailable"
)

const (
	appliesPath = "/api/v1/applies"
	// The timer outlasts the confirmation deadline by this much, so it can never fire while activation still runs.
	timerMargin = 60
	// Longer than a verb may take to get the lock and do its work.
	realizeLimit = 150 * time.Second
)

var applyID = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

var (
	errNewAdminSessionRequired = errors.New("a new human administrator session is required")
	errAdministratorRequired   = errors.New("a human administrator's session is required")
)

var (
	errInventory = errors.New("host inventory unavailable")
	errRender    = errors.New("declaration could not be rendered")
	errLive      = errors.New("live generation unreadable")
)

// hostReader is what an apply observes of the host before changing it.
type hostReader struct {
	Links   func(context.Context) ([]host.LinkStatus, error)
	Facts   func() (host.RealizerFacts, error)
	Managed func(context.Context) ([]host.Managed, error)
	// BootUnit reports andaru-network-boot.service enabled.
	BootUnit func() bool
	StateDir string
}

func isAppliesPath(path string) bool {
	return path == appliesPath || strings.HasPrefix(path, appliesPath+"/")
}

// coreCheck has pfBlockerNG's Core judge the settings made of a declaration.
var coreCheck = pfblockerng.Checker{}.Check

// checkedLists are pfBlockerNG's lists for a render, as its Core judges them.
func checkedLists(ctx context.Context, declaration json.RawMessage, secrets map[string]secret.SecretValue) *render.Lists {
	report, err := coreCheck(ctx, declaration, secrets)
	return render.ListsOf(declaration, report, err)
}

// gatherGate collects everything the apply gates judge: the host, the rendered files and what is live now.
func gatherGate(ctx context.Context, read hostReader, dir string, pointers generation.Pointers, value json.RawMessage, secrets map[string]secret.SecretValue, addonSecrets map[string]map[string]string, certificateKeys map[string]secret.SecretValue, catalog *addon.Catalog) (gateInput, error) {
	gate := gateInput{Declaration: value}
	var facts host.RealizerFacts
	var err error
	if gate.Links, err = read.Links(ctx); err == nil {
		facts, err = read.Facts()
	}
	if err == nil {
		gate.Managed, err = read.Managed(ctx)
	}
	if err != nil {
		return gate, errors.Join(errInventory, err)
	}
	gate.BootUnit = read.BootUnit()
	if gate.Result, err = render.Network(render.Input{Declaration: value, Lists: checkedLists(ctx, value, secrets), Secrets: secrets, AddonSecrets: addonSecrets, CertificateKeys: certificateKeys, Catalog: catalog, StateDir: read.StateDir, Links: gate.Links, Facts: facts, Script: renderScripts.render}); err != nil {
		return gate, errors.Join(errRender, err)
	}
	if pointers.Live != nil {
		live, err := generation.Read(dir, *pointers.Live)
		if err == nil {
			gate.LiveFiles, err = generation.Contents(dir, live)
		}
		if err != nil {
			return gate, errors.Join(errLive, err)
		}
	}
	return gate, nil
}

type applyFile struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
}

// applyView is one generation as the API shows it; file content stays in the preview.
type applyView struct {
	ID           string `json:"id"`
	SavedVersion string `json:"savedVersion"`
	// Standby marks the standby configuration derived from SavedVersion, which does not realize it.
	Standby  bool       `json:"standby,omitempty"`
	State    string     `json:"state"`
	Previous *string    `json:"previous"`
	Deadline *time.Time `json:"deadline,omitempty"`
	// RemainingSeconds is the time left to confirm, rounded down, while the apply awaits confirmation. A client counts
	// down from it: Deadline is a time of this host's wall clock, which neither the client's clock nor the window follows.
	RemainingSeconds      *int        `json:"remainingSeconds,omitempty"`
	Reason                *msg.Error  `json:"reason,omitempty"`
	CreatedAt             time.Time   `json:"createdAt"`
	ConfirmTimeoutSeconds int         `json:"confirmTimeoutSeconds"`
	Files                 []applyFile `json:"files"`
}

type appliesView struct {
	Pointers struct {
		Confirmed     *string `json:"confirmed"`
		LastKnownGood *string `json:"lastKnownGood"`
		Pending       *string `json:"pending"`
		// Live is what runs now; null is no generation: the bare filter, and the catch-all once set up. It differs from confirmed after a boot fallback.
		Live *string `json:"live"`
	} `json:"pointers"`
	Items []applyView `json:"items"`
	// Unapplied says the saved head holds something the live generation does not realize, so an apply would change
	// the network. A save that takes effect at once, as of notifications, leaves it false.
	Unapplied bool `json:"unapplied"`
}

func idString(id *int) *string {
	if id == nil {
		return nil
	}
	return new(strconv.Itoa(*id))
}

// view is g as the API shows it: the generation this engine is starting reads as activating, not as never started.
func (h *appliesHandler) view(g generation.Generation) applyView {
	if int64(g.ID) == h.starting.Load() && g.ReasonIs(generation.ReasonNeverStarted) {
		g.State = generation.State{State: generation.Activating}
	}
	v := applyView{
		ID: strconv.Itoa(g.ID), SavedVersion: g.SavedVersion, Standby: g.Standby, State: g.State.State, Previous: idString(g.Previous),
		Deadline: g.Deadline, Reason: g.Reason, CreatedAt: g.CreatedAt, ConfirmTimeoutSeconds: g.ConfirmTimeoutSeconds, Files: []applyFile{},
	}
	if g.State.State == generation.Awaiting {
		v.RemainingSeconds = new(int(h.realizer.WindowLeft(g.State) / time.Second))
	}
	for _, f := range g.Files {
		v.Files = append(v.Files, applyFile{Path: f.Path, Mode: f.Mode})
	}
	return v
}

type applyIdentity interface {
	Revision(context.Context) (int64, error)
	GetAccount(context.Context, string) (identity.Account, error)
}

type appliesHandler struct {
	input func(context.Context, *config.Version) (config.RealizationInput, error)
	// realization reads a saved version as input does, but also one held for upgrade decisions: it only tells
	// whether the head needs an apply.
	realization func(context.Context, *config.Version) (config.RealizationInput, error)
	roles       func(context.Context, config.Version) ([]authz.Role, error)
	read        hostReader
	runner      realizeRunner
	dir         string
	stateDir    string
	identities  applyIdentity
	coordinator *securityCoordinator
	// realizer only tells the time left to confirm an apply; runner changes the host. Tests set its clock.
	realizer generation.Realizer
	// stored hears of each generation once it is stored, before realize runs it, and again once realize returns;
	// realize also tells of what it does, but only on a best-effort basis.
	stored func(id int)
	// addonBus keeps add-on event bus tokens and grants synchronized before and after realize transitions.
	addonBus *addonBusSync
	// standby reports whether this node is a standby, which accepts no apply by an account or token: it would run a
	// second copy of the shared services. Root over the socket, the console and the repair path, is not refused.
	standby func() bool
	// setActive switches the node back to active, when its standby configuration was rolled back.
	setActive func() error
	// mu keeps two requests from preparing generations against the same host state.
	mu sync.Mutex
	// starting is the generation this engine stored and has not heard back from realize on, 0 when none. Until realize
	// writes its state, which it does only once the checks have passed, the store reads it as never started (#600).
	starting atomic.Int64
}

// newAppliesHandler serves applies: the engine renders, gates and stores; realize, run by PID 1, changes the host.
func newAppliesHandler(input, realization func(context.Context, *config.Version) (config.RealizationInput, error), roles func(context.Context, config.Version) ([]authz.Role, error), read hostReader, runner realizeRunner, stateDir string, identities applyIdentity, coordinator *securityCoordinator, stored func(id int)) *appliesHandler {
	return &appliesHandler{
		input: input, realization: realization, roles: roles, read: read, runner: runner, dir: generation.Dir(stateDir), stateDir: stateDir,
		identities: identities, coordinator: coordinator, stored: stored,
	}
}

func (h *appliesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, appliesPath)
	allow := func(methods ...string) bool {
		for _, m := range methods {
			if r.Method == m {
				return true
			}
		}
		w.Header().Set("Allow", strings.Join(methods, ", "))
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
		return false
	}
	if rest == "" {
		if !allow(http.MethodGet, http.MethodHead, http.MethodPost) {
			return
		}
		if r.Method == http.MethodPost {
			h.create(w, r)
			return
		}
		h.list(w, r)
		return
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	if !strings.HasPrefix(rest, "/") || !applyID.MatchString(parts[0]) || len(parts) > 2 || (len(parts) == 2 && parts[1] != "confirmation" && parts[1] != "rollback") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	id, _ := strconv.Atoi(parts[0])
	if len(parts) == 1 {
		if allow(http.MethodGet, http.MethodHead) {
			h.show(w, r, id)
		}
		return
	}
	if allow(http.MethodPost) {
		h.finish(w, r, id, parts[1])
	}
}

func (h *appliesHandler) unavailable(w http.ResponseWriter, r *http.Request, what string, err error) {
	slog.ErrorContext(r.Context(), what, "error", err)
	writeMessage(w, r, http.StatusServiceUnavailable, "REALIZE_UNAVAILABLE", msg.New(applyRealizeUnavailable))
}

func (h *appliesHandler) list(w http.ResponseWriter, r *http.Request) {
	p, items, err := generation.List(h.dir)
	if err != nil {
		h.unavailable(w, r, "read generations", err)
		return
	}
	view := appliesView{Items: []applyView{}}
	view.Pointers.Confirmed, view.Pointers.LastKnownGood, view.Pointers.Pending, view.Pointers.Live = idString(p.Confirmed), idString(p.LastKnownGood), idString(p.Pending), idString(p.Live)
	for _, g := range items {
		view.Items = append(view.Items, h.view(g))
	}
	live, found := "", p.Live == nil
	standby := false
	if i := slices.IndexFunc(items, func(g generation.Generation) bool { return p.Live != nil && g.ID == *p.Live }); i >= 0 {
		live, found, standby = items[i].SavedVersion, true, items[i].Standby
	}
	same := false
	if !standby { // a standby configuration realizes no saved version
		if same, err = realizes(r.Context(), h.realization, nil, config.Version(live)); err != nil {
			slog.WarnContext(r.Context(), "compare the saved head with the live generation", "error", err)
		}
	}
	view.Unapplied = !same || !found // a live generation not listed runs something unknown
	writeJSON(w, r, http.StatusOK, view)
}

// realizes reports whether the live generation, made from saved version live, realizes saved version head, the
// saved head when nil: an apply of head would change nothing. With no live generation (live "") the factory network
// runs; it is no apply of any version, so only the factory version 0 needs none.
func realizes(ctx context.Context, read func(context.Context, *config.Version) (config.RealizationInput, error), head *config.Version, live config.Version) (bool, error) {
	if head != nil && *head == live {
		return true, nil
	}
	a, err := read(ctx, head)
	switch {
	case err != nil && head == nil:
		return false, fmt.Errorf("read the saved head: %w", err)
	case err != nil:
		return false, fmt.Errorf("read saved version %s: %w", *head, err)
	case live == "":
		return a.SavedVersion == "0", nil
	case a.SavedVersion == live:
		return true, nil
	}
	b, err := read(ctx, &live)
	if err != nil {
		return false, fmt.Errorf("read saved version %s, the live generation's: %w", live, err)
	}
	return config.SameRealization(a, b), nil
}

// show writes one apply and reports whether it existed.
func (h *appliesHandler) show(w http.ResponseWriter, r *http.Request, id int) {
	g, err := generation.Read(h.dir, id)
	if errors.Is(err, fs.ErrNotExist) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	if err != nil {
		h.unavailable(w, r, "read generation", err)
		return
	}
	writeJSON(w, r, http.StatusOK, h.view(g))
}

func sameGenerationPointer(a, b *int) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func (h *appliesHandler) stageAuthorizationTransition(ctx context.Context, id int, phase string, check func(*authz.StateLock, generation.Generation) error) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return generation.Observe(ctx, h.dir, func(observed generation.Observation) error {
		// The deadline's rollback may have ended the apply since the caller read it: nothing would remove the transition.
		if phase == authz.TransitionConfirm && (observed.Pending == nil || *observed.Pending != id) {
			return fmt.Errorf("stage the confirmation of %d: %w", id, generation.ErrWrongState)
		}
		lock, err := authz.Acquire(ctx, h.stateDir)
		if err != nil {
			return err
		}
		defer lock.Close()
		if _, found, err := lock.Pending(); err != nil {
			return err
		} else if found {
			return authz.ErrTransitionInProgress
		}
		candidate, err := generation.Read(h.dir, id)
		if err != nil {
			return err
		}
		if phase == authz.TransitionActivate {
			revision, err := h.identities.Revision(ctx)
			if err != nil {
				return err
			}
			if revision != candidate.IdentityRevision {
				return identity.ErrConflict
			}
		}
		if check != nil {
			if err = check(lock, candidate); err != nil {
				return err
			}
		}
		return lock.SetPending(authz.PendingTransition{
			GenerationID: id, Phase: phase, IdentityRevision: candidate.IdentityRevision,
			AuthorizationDigest: candidate.AuthorizationDigest,
		})
	})
}

func (h *appliesHandler) create(w http.ResponseWriter, r *http.Request) {
	var request struct {
		SavedVersion          *string `json:"savedVersion"`
		ConfirmTimeoutSeconds *int    `json:"confirmTimeoutSeconds"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err == nil && len(body) <= 4096 {
		err = decoder.Decode(&request)
	} else {
		err = errors.New("unreadable or oversized body")
	}
	timeout := 120
	if request.ConfirmTimeoutSeconds != nil {
		timeout = *request.ConfirmTimeoutSeconds
	}
	var version config.Version
	if err == nil && request.SavedVersion != nil {
		version, err = config.ParseVersion(*request.SavedVersion)
	}
	if err != nil || request.SavedVersion == nil || decoder.More() || timeout < 30 || timeout > 600 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(applyRequestInvalid))
		return
	}
	// The change must not die with the connection that asked for it: that connection is what the change may cut.
	h.mu.Lock()
	defer h.mu.Unlock()
	// Under the lock, which a switch to standby takes too (applyStandby).
	if actor, _ := actorFromRequest(r); !actor.Root && h.standby != nil && h.standby() {
		writeMessage(w, r, http.StatusConflict, "STANDBY", msg.New(applyStandby))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), realizeLimit)
	defer cancel()

	input, err := h.input(ctx, nil)
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	if input.SavedVersion != version {
		writeMessage(w, r, http.StatusPreconditionFailed, "PRECONDITION_FAILED", msg.New(applyNotSavedHead).With(map[string]any{"version": string(input.SavedVersion)}))
		return
	}
	if g, ok, _ := h.activate(ctx, w, r, input, input.Value, timeout, ""); ok {
		writeJSON(w, r, http.StatusOK, h.view(g))
	}
}

// activate stores a generation of value, the saved head input's declaration or, when standbyFrom names the role a switch
// to standby replaces, its standby configuration, and activates it with a confirmation deadline timeout seconds away.
// It holds h.mu. It writes any refusal or failure itself; on success it returns the generation for the caller to answer
// with. Otherwise, uncertain says the generation may have been activated all the same: realize was asked to, and what it
// did is unknown.
func (h *appliesHandler) activate(ctx context.Context, w http.ResponseWriter, r *http.Request, input config.RealizationInput, value json.RawMessage, timeout int, standbyFrom string) (g generation.Generation, ok, uncertain bool) {
	pointers, _, err := generation.List(h.dir)
	if err != nil {
		h.unavailable(w, r, "read generations", err)
		return generation.Generation{}, false, false
	}
	if pointers.Pending != nil {
		writeMessage(w, r, http.StatusConflict, "APPLY_IN_PROGRESS", msg.New(applyAwaitingConfirmation).With(map[string]any{"id": *pointers.Pending}))
		return generation.Generation{}, false, false
	}
	digest, ok := h.authorizeRoles(ctx, w, r, pointers.Live, input.Authorization)
	if !ok {
		return generation.Generation{}, false, false
	}
	gate, err := gatherGate(ctx, h.read, h.dir, pointers, value, input.Secrets, input.AddonSecrets, input.CertificateKeys, input.Catalog)
	switch {
	case errors.Is(err, errInventory):
		slog.ErrorContext(ctx, "host inventory unavailable for apply", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryInterfacesUnavailable))
		return generation.Generation{}, false, false
	case errors.Is(err, errRender):
		slog.ErrorContext(ctx, "saved declaration could not be rendered", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configSavedUnavailable))
		return generation.Generation{}, false, false
	case err != nil:
		h.unavailable(w, r, "read the live generation", err)
		return generation.Generation{}, false, false
	}
	// sshd takes a new key as soon as the apply is live, and no rollback ends a session it opened: making one live takes
	// what saving it does.
	if actor, _ := actorFromRequest(r); !setsSSHKeys(actor) && makesSSHKeyLive(gate) {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(applySSHKeysForbidden))
		return generation.Generation{}, false, false
	}
	gate.Seed, _ = ctx.Value(seedRequestKey{}).(bool)
	gate.Standby = standbyFrom != ""
	if findings := applyFindings(gate); len(findings) > 0 {
		refused := msg.New(applyRefused)
		writeJSON(w, r, http.StatusUnprocessableEntity, errorResponse{Error: errorBody{
			Code: "APPLY_REFUSED", Key: string(refused.Key), Message: refused.Error(), Details: []errorDetail{}, Findings: findings,
		}})
		return generation.Generation{}, false, false
	}
	manifest := generation.Manifest{
		SavedVersion: string(input.SavedVersion), Standby: standbyFrom != "", StandbyFrom: standbyFrom, Seed: gate.Seed, AuthorizationDigest: digest,
		CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: timeout,
	}
	contents := map[string][]byte{}
	for _, f := range gate.Result.Files {
		manifest.Files = append(manifest.Files, generation.FileEntry{Path: f.Path, Mode: f.Mode})
		contents[f.Path] = []byte(f.Real())
	}
	var id int
	var neededAddonImages []string
	for path, body := range contents {
		if key, ok := generation.AddonStagedKey(path, body); ok {
			neededAddonImages = append(neededAddonImages, key)
		}
	}
	store := func(observed generation.Observation) error {
		if observed.Pending != nil || !sameGenerationPointer(observed.Live, pointers.Live) {
			return authz.ErrTransitionInProgress
		}
		// Re-verify staged add-on images under generations/lock so concurrent addon-unstage cannot
		// remove an image between gatherGate and generation.Create.
		if len(neededAddonImages) > 0 && h.read.StateDir != "" {
			st, stErr := addon.ReadStagedState(h.read.StateDir)
			if stErr != nil {
				return stErr
			}
			for _, img := range neededAddonImages {
				if _, ok := st.Images[img]; !ok {
					return authz.ErrTransitionInProgress
				}
			}
		}
		return h.coordinator.withAuthorizationLock(ctx, func() error {
			revision, revisionErr := h.identities.Revision(ctx)
			if revisionErr != nil {
				return revisionErr
			}
			manifest.IdentityRevision = revision
			id, revisionErr = generation.Create(h.dir, manifest, contents)
			return revisionErr
		})
	}
	if os.Geteuid() != 0 {
		err = store(generation.Observation{Live: pointers.Live})
	} else {
		err = generation.Observe(ctx, h.dir, store)
	}
	if errors.Is(err, authz.ErrTransitionInProgress) {
		writeMessage(w, r, http.StatusConflict, "APPLY_IN_PROGRESS", msg.New(applyStateChanged))
		return generation.Generation{}, false, false
	}
	if err != nil {
		h.unavailable(w, r, "store generation", err)
		return generation.Generation{}, false, false
	}
	h.starting.Store(int64(id))
	defer func() {
		// An apply that returns before realize ran tells clients again, now that the generation reads as it stands.
		if h.starting.Swap(0) != 0 {
			h.stored(id)
		}
	}()
	h.stored(id)
	if closure, cerr := config.LANClosure(value); cerr == nil {
		if werr := os.WriteFile(generation.LANClosurePath(h.dir, id), closure, 0o600); werr != nil && manifest.Standby {
			// A live standby configuration's LAN is read from this file alone, which a save records for a reset.
			h.unavailable(w, r, "write the LAN closure", werr)
			return generation.Generation{}, false, false
		} else if werr != nil {
			slog.ErrorContext(ctx, "write the LAN closure", "error", werr)
		}
	}
	// Prepare add-on event bus tokens before arming/activating so add-ons never start without credentials;
	// if preparation fails, abort before changing the host (beginPrepare reconciles live clients on error).
	var finishAddonBus func(context.Context)
	if h.addonBus != nil {
		var prepErr error
		finishAddonBus, prepErr = h.addonBus.beginPrepare(ctx, id)
		if prepErr != nil {
			h.unavailable(w, r, "prepare add-on event bus tokens", prepErr)
			return generation.Generation{}, false, false
		}
	}
	// Armed before anything changes: from here the host returns to what it ran, with or without this engine.
	if err := h.runner.Arm(ctx, id, timerMargin+timeout); err != nil {
		if finishAddonBus != nil {
			finishAddonBus(ctx)
		}
		h.unavailable(w, r, "arm rollback timer", err)
		return generation.Generation{}, false, false
	}
	if err = h.stageAuthorizationTransition(ctx, id, authz.TransitionActivate, nil); err != nil {
		h.runner.Disarm(ctx, id)
		if finishAddonBus != nil {
			finishAddonBus(ctx)
		}
		if errors.Is(err, identity.ErrConflict) {
			writeMessage(w, r, http.StatusPreconditionFailed, "IDENTITY_REVISION_CHANGED", msg.New(applyIdentityChanged))
			return generation.Generation{}, false, false
		}
		h.unavailable(w, r, "authorize generation activation", err)
		return generation.Generation{}, false, false
	}
	runErr := h.runner.Realize(ctx, "activate", id)
	if finishAddonBus != nil {
		finishAddonBus(ctx)
	}
	h.starting.Store(0)
	h.stored(id)
	g, err = generation.Read(h.dir, id)
	if err != nil || (g.State.State == generation.Failed && g.ReasonIs(generation.ReasonNeverStarted)) {
		// Whether the unit ran is unknown, so the timer stays armed: it does nothing when there is nothing to undo.
		h.unavailable(w, r, "activate generation", errors.Join(runErr, err))
		return generation.Generation{}, false, err != nil
	}
	if runErr != nil {
		slog.WarnContext(ctx, "activation did not succeed", "generation", id, "error", runErr)
	}
	// Only a generation realize has finished with may lose its timer; one still pending has nothing else to undo it.
	if g.State.State == generation.Failed {
		h.disarm(ctx, id)
	}
	return g, true, false
}

// authorizeRoles returns the authorization digest a generation of these custom roles records, or false once it has
// refused them. Changed roles work before anyone confirms the apply: long enough to make oneself an administrator, which
// no rollback undoes. So applying them takes what saving them does.
func (h *appliesHandler) authorizeRoles(ctx context.Context, w http.ResponseWriter, r *http.Request, liveID *int, candidate authz.Snapshot) (string, bool) {
	authorization, err := authz.NewSnapshot(candidate.Roles)
	if err == nil && authorization.Digest != candidate.Digest {
		err = errors.New("candidate authorization digest does not match its roles")
	}
	if err != nil {
		h.unavailable(w, r, "resolve candidate authorization", err)
		return "", false
	}
	digest := authorization.Digest
	changed := len(authorization.Roles) > 0 // over the factory network, no custom role is live
	var liveErr error
	// Roles unchanged from the live generation keep its digest, which an older release may have computed
	// differently: otherwise the first apply after such an upgrade would count as an authorization change.
	if liveID != nil {
		var live generation.Generation
		live, liveErr = generation.Read(h.dir, *liveID)
		if liveErr == nil && live.AuthorizationDigest != digest {
			var roles []authz.Role
			var same authz.Snapshot
			if roles, liveErr = h.roles(ctx, config.Version(live.SavedVersion)); liveErr == nil {
				if same, liveErr = customRoleSnapshot(roles); liveErr == nil && same.Digest == digest {
					digest = live.AuthorizationDigest
				}
			}
		}
		changed = digest != live.AuthorizationDigest
	}
	if actor, _ := actorFromRequest(r); changed && !managesUsers(actor) {
		if liveErr != nil {
			h.unavailable(w, r, "read the live roles", liveErr) // whether they changed is unknown
			return "", false
		}
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(applyRolesForbidden))
		return "", false
	}
	if liveErr != nil {
		slog.WarnContext(ctx, "live roles unreadable; this apply counts as an authorization change", "error", liveErr)
	}
	return digest, true
}

// standbyTimeout is the standby configuration's confirmation deadline, in seconds.
const standbyTimeout = 120

// applyStandby switches the node to standby, as set does, and activates the standby configuration of the saved head
// with a confirmation deadline standbyTimeout seconds away, all under the applies lock. It returns an error, and writes
// nothing, when it refuses before set ran or set fails: errApplyAwaiting, config.ErrNoStandby or set's error.
// Otherwise it returns the apply made, or nil once it has written why none was. A standby configuration that did not
// start (none stored, realize failed it, or it reads rolled back) puts the role back as it was, unless the generation
// live is a standby configuration or cannot be read (liveStandby); one whose outcome cannot be read keeps the standby
// role, until revertStandby finds it failed.
func (h *appliesHandler) applyStandby(w http.ResponseWriter, r *http.Request, set func() error) (*generation.Generation, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), realizeLimit)
	defer cancel()
	if err := h.unlessPending(); err != nil {
		return nil, err
	}
	input, err := h.input(ctx, nil)
	if err != nil {
		writeConfigurationError(w, r, err) // as POST /api/v1/applies answers
		return nil, nil
	}
	value, err := config.StandbyDeclaration(input.Value)
	if errors.Is(err, config.ErrNoStandby) {
		return nil, err
	}
	if err != nil {
		writeConfigurationError(w, r, err)
		return nil, nil
	}
	was := h.standby != nil && h.standby()
	if err = set(); err != nil {
		return nil, err
	}
	from := syncRoleActive
	if was {
		from = syncRoleStandby
	}
	g, ok, uncertain := h.activate(ctx, w, r, input, value, standbyTimeout, from)
	if !was && !uncertain && (!ok || g.State.State == generation.Failed || g.State.State == generation.RolledBack) && h.setActive != nil && !h.liveStandby(ctx) {
		if err = h.setActive(); err != nil {
			slog.ErrorContext(ctx, "the standby configuration did not start, but the node stays a standby", "error", err)
		}
	}
	if !ok {
		return nil, nil
	}
	return &g, nil
}

// unlessAwaiting runs set holding the applies lock, unless an apply awaits confirmation: a switch to active made then
// would leave the node active on a standby configuration once confirmed, or roll it back to its full one later.
func (h *appliesHandler) unlessAwaiting(set func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.unlessPending(); err != nil {
		return err
	}
	return set()
}

// unlessPending returns errApplyAwaiting while an apply awaits confirmation. It holds h.mu.
func (h *appliesHandler) unlessPending() error {
	p, err := generation.ReadPointers(h.dir)
	if err == nil && p.Pending != nil {
		err = errApplyAwaiting
	}
	return err
}

// revertStandby puts back the role a switch to standby replaced (its manifest's StandbyFrom, active when older ones
// lack it) when the newest generation is a standby configuration that was rolled back, at its deadline or on request,
// or failed, and the generation live since is not a standby configuration: a node never runs as a standby on its
// active generation by Andaru's own doing, nor turns active when it was a standby before. It holds h.mu, so it never sees a
// switch to standby between its role and its generation.
func (h *appliesHandler) revertStandby(ctx context.Context) {
	if h.standby == nil || h.setActive == nil || !h.standby() {
		return
	}
	_, items, err := generation.List(h.dir)
	if err != nil {
		slog.WarnContext(ctx, "read generations for the node's role", "error", err)
		return
	}
	// The newest first: an older failed or rolled back one never flips a later state.
	if len(items) == 0 || !items[0].Standby || items[0].StandbyFrom == syncRoleStandby ||
		items[0].State.State != generation.RolledBack && items[0].State.State != generation.Failed {
		return
	}
	if h.liveStandby(ctx) {
		return // a standby configuration applied again and rolled back or failed leaves the earlier one live
	}
	if err = h.setActive(); err != nil {
		slog.ErrorContext(ctx, "the standby configuration did not stay, but the node stays a standby", "generation", items[0].ID, "error", err)
		return
	}
	slog.InfoContext(ctx, "the standby configuration did not stay; the node is active again", "generation", items[0].ID)
}

// liveStandby says whether the live generation is a standby configuration, or cannot be read: either way the node
// keeps the standby role rather than run as an active node on it.
func (h *appliesHandler) liveStandby(ctx context.Context) bool {
	p, err := generation.ReadPointers(h.dir)
	if err == nil && p.Live == nil {
		return false
	}
	var g generation.Generation
	if err == nil {
		g, err = generation.Read(h.dir, *p.Live)
	}
	if err != nil {
		slog.WarnContext(ctx, "read the live generation for the node's role", "error", err)
		return true
	}
	return g.Standby
}

// followApplies returns the apply events' handler: it follows a rollback realize made on its own, at a deadline, and
// calls nudge. The engine subscribes it before its start's followRollbacks, so no rollback falls between the two.
func (h *appliesHandler) followApplies(ctx context.Context, nudge func()) func(string, []byte) {
	return func(string, []byte) {
		go h.followRollbacks(ctx) // after the apply that may hold the lock and publish this
		nudge()
	}
}

// followRollbacks is revertStandby taking h.mu: at start, for what happened while the engine was down, and for a
// rollback realize made on its own, at a deadline.
func (h *appliesHandler) followRollbacks(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.revertStandby(ctx)
}

// errApplyAwaiting refuses a switch of the role while an apply awaits confirmation: no apply by an account or token is
// confirmed on a standby, and a node switched to active is not left on a standby configuration.
var errApplyAwaiting = errors.New("an apply awaits confirmation")

// refuseFinish answers a confirmation or rollback that did not happen with why, from g as it stands now.
func (h *appliesHandler) refuseFinish(w http.ResponseWriter, r *http.Request, g generation.Generation, action string) {
	params := map[string]any{"id": g.ID}
	why := msg.New(applyNotChanged).With(params)
	switch {
	case action == "confirmation" && g.State.State == generation.Awaiting && h.realizer.WindowLeft(g.State) == 0:
		why = msg.New(applyWindowEnded).With(params)
	case action == "confirmation" && g.ReasonIs(generation.ReasonDeadline, generation.ReasonDeadlineLastKnownGood):
		why = msg.New(applyWindowEndedRolledBack).With(params)
	case g.State.State != generation.Awaiting && g.State.State != generation.Activating:
		why = msg.New(applyNotChangeable).With(params)
	}
	writeMessage(w, r, http.StatusConflict, "APPLY_NOT_AWAITING", why)
}

// disarm stops the rollback timer of a generation whose result is recorded. A helper killed between its result and its
// cleanup leaves an authorization transition staged, which refuses sign-ins and writes: disarm removes it, or leaves
// the timer to, whose rollback then changes nothing else.
func (h *appliesHandler) disarm(ctx context.Context, id int) {
	if err := h.clearAuthorizationTransition(ctx, id); err != nil {
		slog.ErrorContext(ctx, "remove the staged authorization transition", "generation", id, "error", err)
		return
	}
	h.runner.Disarm(ctx, id)
}

func (h *appliesHandler) clearAuthorizationTransition(ctx context.Context, id int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	lock, err := authz.Acquire(ctx, h.stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	return lock.ClearPending(id, "")
}

// finish confirms or rolls back a pending apply. realize decides; the engine reports what it finds afterwards.
func (h *appliesHandler) finish(w http.ResponseWriter, r *http.Request, id int, action string) {
	actor, verified := actorFromRequest(r)
	if !verified {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Started after the wait for the mutex, so a queued request keeps its full time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), realizeLimit)
	defer cancel()
	before, err := generation.Read(h.dir, id)
	if errors.Is(err, fs.ErrNotExist) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	if err != nil {
		h.unavailable(w, r, "read generation", err)
		return
	}
	verb, want, extra := "confirm", generation.Confirmed, []string(nil)
	if action == "rollback" {
		verb, want, extra = "rollback", generation.RolledBack, []string{"requested"}
	}
	if err == nil && before.State.State != generation.Awaiting && before.State.State != generation.Activating {
		h.refuseFinish(w, r, before, action)
		return
	}
	if err == nil && action == "confirmation" {
		previousDigest := ""
		if before.Previous != nil {
			previous, previousErr := generation.Read(h.dir, *before.Previous)
			if previousErr != nil {
				h.unavailable(w, r, "read previous authorization", previousErr)
				return
			}
			previousDigest = previous.AuthorizationDigest
		}
		if before.AuthorizationDigest != previousDigest {
			err = h.stageAuthorizationTransition(ctx, id, authz.TransitionConfirm, func(lock *authz.StateLock, candidate generation.Generation) error {
				state, stateErr := lock.Read()
				if stateErr != nil || state.LiveDigest != candidate.AuthorizationDigest {
					return errors.Join(errLiveAuthorizationUnavailable, stateErr)
				}
				if actor.Root {
					return nil
				}
				if actor.Actor.Kind != authz.ActorAccount || actor.AccountKind != identity.Human || actor.SessionSelector == "" {
					return errAdministratorRequired
				}
				account, accountErr := h.identities.GetAccount(ctx, actor.AccountID)
				if accountErr != nil {
					return accountErr
				}
				if !account.Enabled || account.Kind != identity.Human || !slices.Contains(account.RoleIDs, authz.AdministratorRoleID) {
					return errAdministratorRequired
				}
				if actor.AuthorizationEpoch != state.AuthorizationEpoch {
					return errNewAdminSessionRequired
				}
				return nil
			})
			if errors.Is(err, generation.ErrWrongState) {
				if before, err = generation.Read(h.dir, id); err != nil {
					h.unavailable(w, r, "read generation", err)
					return
				}
				h.refuseFinish(w, r, before, action)
				return
			}
			// An administrator whose session is too old only has to sign in again: no denial.
			administratorRequired := errors.Is(err, errAdministratorRequired)
			if administratorRequired && !recordDenial(w, r, h.coordinator.audits, actor) {
				return
			}
			if administratorRequired || errors.Is(err, errNewAdminSessionRequired) {
				writeMessage(w, r, http.StatusForbidden, "NEW_ADMIN_SESSION_REQUIRED", msg.New(applyNewAdminSessionRequired))
				return
			}
			if err != nil {
				h.unavailable(w, r, "authorize generation confirmation", err)
				return
			}
		}
	}
	var finishAddonBus func(context.Context)
	if h.addonBus != nil && verb == "rollback" {
		prevID := 0
		if before.Previous != nil {
			prevID = *before.Previous
		}
		var prepErr error
		if finishAddonBus, prepErr = h.addonBus.beginPrepare(ctx, prevID); prepErr != nil {
			// Do not block an emergency network rollback on transient token delivery; sync retries after rollback.
			slog.WarnContext(ctx, "prepare add-on event bus tokens for rollback", "generation", id, "error", prepErr)
		}
	}
	runErr := h.runner.Realize(ctx, verb, id, extra...)
	if finishAddonBus != nil {
		finishAddonBus(ctx)
	} else if h.addonBus != nil && verb == "rollback" {
		if h.addonBus.sync(ctx) {
			h.addonBus.nudge()
		}
	}
	h.stored(id)
	g, err := generation.Read(h.dir, id)
	if err != nil {
		h.unavailable(w, r, verb+" generation", errors.Join(runErr, err))
		return
	}
	if runErr != nil {
		slog.WarnContext(ctx, verb+" did not finish cleanly", "generation", id, "error", runErr)
	}
	if g.State.State != want {
		h.refuseFinish(w, r, g, action)
		return
	}
	h.disarm(ctx, id)
	if g.Standby && verb == "rollback" {
		h.revertStandby(ctx)
	}
	writeJSON(w, r, http.StatusOK, h.view(g))
}
