package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	trafficsim "github.com/andaru-project/andaru/internal/traffic"
)

const trafficSimulatePath = "/api/v1/traffic/simulate"

// Message keys of the traffic simulator API.
const (
	trafficInvalidRequest   msg.Key = "api.traffic.invalidRequest"
	trafficValidationFailed msg.Key = "api.traffic.validationFailed"
	trafficNoLiveConfig     msg.Key = "api.traffic.noLiveConfig"
	trafficUnavailable      msg.Key = "api.traffic.unavailable"

	trafficFieldMode        msg.Key = "api.traffic.field.mode"
	trafficFieldIngress     msg.Key = "api.traffic.field.ingress"
	trafficFieldProtocol    msg.Key = "api.traffic.field.protocol"
	trafficFieldSrcIP       msg.Key = "api.traffic.field.srcIp"
	trafficFieldDestination msg.Key = "api.traffic.field.destination"
	trafficFieldFamily      msg.Key = "api.traffic.field.family"
	trafficFieldICMP        msg.Key = "api.traffic.field.icmp"
	trafficFieldICMPType    msg.Key = "api.traffic.field.icmpType"
	trafficFieldICMPv6      msg.Key = "api.traffic.field.icmpv6"
	trafficFieldSrcPort     msg.Key = "api.traffic.field.srcPort"
	trafficFieldDstPort     msg.Key = "api.traffic.field.dstPort"
)

const trafficMaxBodyBytes = 16 << 10

type trafficStore interface {
	Snapshot(context.Context) (config.SnapshotView, error)
	Version(context.Context, config.Version) (config.VersionView, error)
}

type trafficAPI struct {
	store      trafficStore
	stateDir   string
	readLinks  func(context.Context) ([]host.LinkStatus, error)
	core       trafficsim.CoreClient
	pfbWaiting func() bool
	setInputs  func(context.Context, *config.Version) (config.RealizationInput, error)
	listProof  *pfbListProof
}

func (a *trafficAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !noQuery(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, http.MethodPost)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !jsonContentType(ct) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(trafficInvalidRequest))
		return
	}
	raw, err := readRequestBody(w, r, trafficMaxBodyBytes)
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			writeMessage(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", msg.New(configRequestTooLarge))
			return
		}
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(trafficInvalidRequest))
		return
	}
	var req trafficsim.Request
	if !strictJSON(raw, &req, "mode", "ingressSegmentId", "protocol", "srcIp", "srcPort", "destination", "dstPort", "icmpType", "resolveUpstream") {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(trafficInvalidRequest))
		return
	}

	mode := cmp.Or(req.Mode, trafficsim.ModeSaved)
	if mode != trafficsim.ModeSaved && mode != trafficsim.ModeLive {
		writeTrafficValidation(w, r, []trafficsim.ValidationIssue{{Field: "mode", Code: trafficsim.ValidationMode}})
		return
	}

	var (
		evaluatedVersion     config.Version
		targetDecl           json.RawMessage
		liveDecl             json.RawMessage
		savedDiffersFromLive bool
		pendingApply         bool
	)

	switch mode {
	case trafficsim.ModeLive:
		liveVer, decl, pending, err := a.readLiveDeclaration(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "live configuration unavailable for traffic simulation", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "TRAFFIC_UNAVAILABLE", msg.New(trafficUnavailable))
			return
		}
		if len(decl) == 0 {
			writeMessage(w, r, http.StatusConflict, "NO_LIVE_CONFIGURATION", msg.New(trafficNoLiveConfig))
			return
		}
		evaluatedVersion = liveVer
		targetDecl, liveDecl, pendingApply = decl, decl, pending
	default:
		saved, err := a.store.Snapshot(r.Context())
		if err != nil {
			writeConfigurationError(w, r, err)
			return
		}
		evaluatedVersion = saved.SavedVersion
		targetDecl = saved.Value
		liveVersion, decl, pending, err := a.readLiveDeclaration(r.Context())
		if err != nil {
			slog.WarnContext(r.Context(), "live configuration unavailable for saved traffic simulation; treating pfBlockerNG sets as changed", "error", err)
			savedDiffersFromLive = true
		} else {
			liveDecl = decl
			pendingApply = pending
			savedDiffersFromLive = liveVersion == "" || liveVersion != saved.SavedVersion
		}
	}

	var links []host.LinkStatus
	now := leasesNow() // one time for the leases and the Schedules
	var leases6 []generation.Lease6View
	leasesAvailable := false
	var prefixes *generation.PrefixView

	// Live host links, DHCPv6 leases, and delegated prefixes carry live WAN addresses, client hostnames,
	// and ISP prefixes gated behind status.read; omit them for callers without status.read.
	actor, hasActor := actorFromRequest(r)
	if hasActor && hasCapability(actor, authz.StatusRead) {
		if a.readLinks != nil {
			l, err := a.readLinks(r.Context())
			if err != nil {
				if r.Context().Err() == nil {
					slog.ErrorContext(r.Context(), "host links unavailable for traffic simulation", "error", err)
				}
				writeMessage(w, r, http.StatusServiceUnavailable, "TRAFFIC_UNAVAILABLE", msg.New(trafficUnavailable))
				return
			}
			links = l
		}
		if lv, err := generation.ReadLeaseView(leasesRoot, now); err == nil {
			leases6 = lv.V6
			leasesAvailable = true
		} else if !errors.Is(err, os.ErrNotExist) {
			slog.ErrorContext(r.Context(), "DHCP leases unavailable for traffic simulation", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "TRAFFIC_UNAVAILABLE", msg.New(trafficUnavailable))
			return
		}
		if pv, err := generation.ReadPrefixView(prefixesRoot); err == nil {
			prefixes = &pv
		} else if !errors.Is(err, os.ErrNotExist) {
			slog.ErrorContext(r.Context(), "delegated prefixes unavailable for traffic simulation", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "TRAFFIC_UNAVAILABLE", msg.New(trafficUnavailable))
			return
		}
	}

	in := trafficsim.Input{
		Declaration:          targetDecl,
		LiveDeclaration:      liveDecl,
		SavedDiffersFromLive: savedDiffersFromLive,
		PfbWaiting:           pendingApply || generation.ListsEmpty(systemRoot) || (a.pfbWaiting != nil && a.pfbWaiting()),
		SuggestChanges:       hasActor && hasCapability(actor, authz.ConfigurationWrite),
		ComparePfbSets: func(ctx context.Context, saved, live *pfblockerng.Settings) map[string]bool {
			return a.compareSets(ctx, evaluatedVersion, saved, live)
		},
		LiveLinks:        links,
		LiveLeases6:      leases6,
		Leases6Available: leasesAvailable,
		LivePrefixes:     prefixes,
		Core:             a.core,
		Now:              now,
	}

	res, err := trafficsim.Simulate(r.Context(), in, req)
	if err != nil {
		if ve, ok := errors.AsType[*trafficsim.ValidationError](err); ok {
			writeTrafficValidation(w, r, ve.Issues)
			return
		}
		slog.ErrorContext(r.Context(), "traffic simulation failed", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "TRAFFIC_UNAVAILABLE", msg.New(trafficUnavailable))
		return
	}
	res.Version = string(evaluatedVersion)
	writeJSON(w, r, http.StatusOK, res)
}

func (a *trafficAPI) compareSets(ctx context.Context, version config.Version, saved, live *pfblockerng.Settings) map[string]bool {
	if a.core == nil || a.setInputs == nil {
		return nil
	}
	raw, current, inputs, err := readPfbListInputs()
	if err != nil {
		return nil
	}
	update, err := a.core.Update(ctx)
	if err != nil {
		return nil
	}
	listsMatch := a.listProof != nil && a.listProof.reusable(inputs, update) &&
		reflect.DeepEqual(saved.Scripts, live.Scripts) && reflect.DeepEqual(saved.Hooks, live.Hooks)
	// The confirmed apply loaded the file for CrowdSec, which needs no list Update.
	if !listsMatch && !current.CrowdSec {
		return nil
	}
	input, err := a.setInputs(ctx, &version)
	if err != nil {
		return nil
	}
	comparison := (pfblockerng.Checker{}).CompareSets(ctx, saved, input.Secrets, raw)
	tables := comparison.Tables
	if !listsMatch {
		tables = map[string]bool{}
	}
	if comparison.CrowdSec {
		tables[pfblockerng.CrowdSecTable(4)] = true
		tables[pfblockerng.CrowdSecTable(6)] = true
	}
	return tables
}

type pfbListInputs struct {
	token      string
	settingsAt time.Time
	hooksAt    time.Time
}

func readPfbListInputs() ([]byte, pfblockerng.FileState, pfbListInputs, error) {
	file, err := os.Open(systemRoot + pfblockerng.SettingsFile)
	if err != nil {
		return nil, pfblockerng.FileState{}, pfbListInputs{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, pfblockerng.FileState{}, pfbListInputs{}, err
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return nil, pfblockerng.FileState{}, pfbListInputs{}, err
	}
	current, err := pfblockerng.ReadFile(raw)
	if err != nil {
		return nil, pfblockerng.FileState{}, pfbListInputs{}, err
	}
	// Hooks are replaced by rename in this directory. They are outside the settings token.
	hooks, err := os.Stat(systemRoot + pfblockerng.HookDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, pfblockerng.FileState{}, pfbListInputs{}, err
	}
	inputs := pfbListInputs{token: current.Token, settingsAt: info.ModTime()}
	if hooks != nil {
		inputs.hooksAt = hooks.ModTime()
	}
	return raw, current, inputs, nil
}

// pfbListProof retains the inputs of a full rebuild that this engine has observed.
type pfbListProof struct {
	applied atomic.Pointer[pfbAppliedLists]
}

type pfbAppliedLists struct {
	inputs  pfbListInputs
	started int64
}

func (p *pfbListProof) reusable(inputs pfbListInputs, update pfblockerng.UpdateState) bool {
	if inputs.token == "" || !completedFullUpdate(update) {
		return false
	}
	if updateUsesInstalledInputs(update, inputs.settingsAt, inputs.hooksAt) {
		p.applied.Store(&pfbAppliedLists{inputs: inputs, started: update.Started})
		return true
	}
	// A scheduled success might have built nothing. It can preserve earlier evidence for the same inputs.
	applied := p.applied.Load()
	return applied != nil && applied.inputs == inputs && update.Started >= applied.started
}

func completedFullUpdate(update pfblockerng.UpdateState) bool {
	return !update.Running && !update.PendingApply && update.Scope == pfblockerng.UpdateBoth && update.Result == pfblockerng.Succeeded
}

func rebuiltBothLists(update pfblockerng.UpdateState) bool {
	// An automatic check of scheduled feeds can report success without rebuilding either set family.
	return completedFullUpdate(update) && (update.Trigger == pfblockerng.UpdateApply || update.Trigger == pfblockerng.UpdateManual)
}

func updateUsesInstalledInputs(update pfblockerng.UpdateState, settingsAt, hooksAt time.Time) bool {
	started := time.Unix(update.Started, 0)
	// The applied token establishes the ordering for settings written in the same second. It says nothing about hooks.
	return rebuiltBothLists(update) && !started.Before(settingsAt.Truncate(time.Second)) && started.After(hooksAt)
}

func (a *trafficAPI) readLiveDeclaration(ctx context.Context) (ver config.Version, decl json.RawMessage, pending bool, err error) {
	if a.stateDir == "" {
		return "", nil, false, nil
	}
	p, all, err := generation.List(generation.Dir(a.stateDir))
	if err != nil {
		return "", nil, false, err
	}
	pending = p.Pending != nil
	if p.Live == nil {
		return "", nil, pending, nil
	}
	for _, g := range all {
		if g.ID != *p.Live || g.SavedVersion == "" {
			continue
		}
		v, err := a.store.Version(ctx, config.Version(g.SavedVersion))
		if err != nil {
			return "", nil, pending, err
		}
		decl := v.Value
		ver = config.Version(g.SavedVersion)
		if g.Standby {
			decl, err = config.StandbyDeclaration(decl)
			if err != nil {
				return "", nil, pending, err
			}
			// Standby runs a stripped declaration rather than the full saved head.
			ver = ""
		}
		return ver, decl, pending, nil
	}
	return "", nil, pending, nil
}

func writeTrafficValidation(w http.ResponseWriter, r *http.Request, issues []trafficsim.ValidationIssue) {
	details := make([]errorDetail, 0, len(issues))
	for _, is := range issues {
		m := trafficFieldMessage(is)
		details = append(details, errorDetail{
			Path:    "/" + is.Field,
			Message: m.Error(),
			Key:     string(m.Key),
			Params:  m.Params,
		})
	}
	top := msg.New(trafficValidationFailed)
	writeJSON(w, r, http.StatusUnprocessableEntity, errorResponse{
		Error: errorBody{
			Code:    "VALIDATION_FAILED",
			Message: top.Error(),
			Key:     string(top.Key),
			Details: details,
		},
	})
}

func trafficFieldMessage(is trafficsim.ValidationIssue) *msg.Error {
	switch is.Code {
	case trafficsim.ValidationMode:
		return msg.New(trafficFieldMode)
	case trafficsim.ValidationIngress:
		return msg.New(trafficFieldIngress)
	case trafficsim.ValidationProtocol:
		return msg.New(trafficFieldProtocol)
	case trafficsim.ValidationSrcIP:
		return msg.New(trafficFieldSrcIP)
	case trafficsim.ValidationDestination:
		return msg.New(trafficFieldDestination)
	case trafficsim.ValidationFamily:
		return msg.New(trafficFieldFamily).With(map[string]any{"family": is.Params["family"]})
	case trafficsim.ValidationICMP:
		return msg.New(trafficFieldICMP)
	case trafficsim.ValidationICMPType:
		return msg.New(trafficFieldICMPType)
	case trafficsim.ValidationICMPv6:
		return msg.New(trafficFieldICMPv6)
	case trafficsim.ValidationSrcPort:
		return msg.New(trafficFieldSrcPort)
	case trafficsim.ValidationDstPort:
		return msg.New(trafficFieldDstPort)
	default:
		return msg.New(trafficInvalidRequest)
	}
}
