package pfblockerng

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	// CoreSocket is where Core serves its API.
	CoreSocket = "/run/pfblockerng-core/api.sock"
	// callLimit bounds a call where the caller does not bound it more: Core gives its methods 25 s.
	callLimit = 30 * time.Second
	// maxAnswer bounds an answer. The largest is GetUpdateFailures' ledger with every feed failing: a declaration fits in 4 MiB,
	// which holds some 76,000 feeds of 55 bytes, and each failure takes up to about 1,300 bytes, its message of at most
	// 1,024 included.
	maxAnswer = 128 << 20
)

// Client calls Core's API. Its errors never hold Core's words, which may quote settings that hold credentials: a refusal is
// a Refusal, and any other error is of the connection.
type Client struct {
	// Socket is CoreSocket, below the root of the box.
	Socket string
}

// Refusal is the code of an error that Core answers with.
type Refusal string

func (r Refusal) Error() string { return string(r) }

const (
	// Conflict refuses an Update while one runs, and an unlock that Core cannot carry out.
	Conflict Refusal = "conflict"
	notFound Refusal = "not_found"
	// InvalidArgument refuses what does not read. Nothing was changed.
	InvalidArgument Refusal = "invalid_argument"
)

// UpdateState is the last Update of Core's, or the one that runs; the zero value is none.
type UpdateState struct {
	Running       bool
	Trigger       string
	Scope         UpdateScope
	ForceParse    bool
	ForceDownload string
	// Started and Finished are Unix seconds. Finished and Result are there once it ended.
	Started  int64
	Finished int64
	Result   string
	// PendingApply says that the settings file holds a change that no Update has put into effect yet.
	PendingApply bool
}

// UpdateScope is what an Update covers.
type UpdateScope string

// UpdateBoth covers the IP and DNSBL lists together.
const UpdateBoth UpdateScope = "both"

// The results of an Update.
const (
	Succeeded    = "success"
	Failed       = "failed"
	UpdateApply  = "apply"
	UpdateManual = "manual"
)

// Version asks whether Core answers.
func (c Client) Version(ctx context.Context) error { return c.call(ctx, "GetVersion", nil, nil) }

// DNSChange is a change that pfB-DNS was told of: which run of Core was told, and the number of the change in that run.
type DNSChange struct {
	Instance   string `json:"dnsInstance"`
	Generation uint64 `json:"dnsGeneration"`
}

// SettingsChanged has Core read its settings file again. It answers before pfB-DNS follows them.
func (c Client) SettingsChanged(ctx context.Context) (told DNSChange, err error) {
	err = c.call(ctx, "SettingsChanged", nil, &told)
	return told, err
}

// DNSState is a state of pfB-DNS.
type DNSState string

const (
	DNSStarting DNSState = "starting"
	DNSServing  DNSState = "serving"
	DNSStopped  DNSState = "stopped"
	DNSFailed   DNSState = "failed" // Core tries again after 30 s, or once it is told again
)

// listening is the state of a listener that pfB-DNS serves on.
const listening = "listening"

// DNSStatus is what pfB-DNS does.
type DNSStatus struct {
	// Applied is the last change that it follows.
	Applied DNSChange
	State   DNSState
	// Listening are the addresses that it serves on, for UDP and TCP.
	Listening []netip.Addr
}

// Follows says whether told is in effect. Another run of Core has read the settings at its start.
func (s DNSStatus) Follows(told DNSChange) bool {
	return s.Applied.Instance != told.Instance || s.Applied.Generation >= told.Generation
}

// DNSStatus asks what pfB-DNS does.
func (c Client) DNSStatus(ctx context.Context) (DNSStatus, error) {
	var answer struct {
		Instance   string
		Generation uint64
		Outcome    struct{ State DNSState }
		Status     *struct {
			Listeners []struct{ Address, State string }
		}
	}
	if err := c.call(ctx, "GetDNSStatus", nil, &answer); err != nil {
		return DNSStatus{}, err
	}
	s := DNSStatus{Applied: DNSChange{answer.Instance, answer.Generation}, State: answer.Outcome.State}
	switch s.State {
	case DNSStarting, DNSServing, DNSStopped, DNSFailed:
	default:
		return DNSStatus{}, errors.New("GetDNSStatus: the answer does not say what pfB-DNS does")
	}
	if answer.Status == nil {
		return s, nil
	}
	missing := map[netip.Addr]bool{}
	for _, l := range answer.Status.Listeners {
		at, err := netip.ParseAddrPort(l.Address)
		if err != nil {
			return DNSStatus{}, errors.New("GetDNSStatus: a listener's address does not read")
		}
		if l.State != listening {
			missing[at.Addr()] = true
		} else if !slices.Contains(s.Listening, at.Addr()) {
			s.Listening = append(s.Listening, at.Addr())
		}
	}
	s.Listening = slices.DeleteFunc(s.Listening, func(a netip.Addr) bool { return missing[a] })
	return s, nil
}

// CrowdSecStatus is what Core's CrowdSec bouncer does. Times are Unix seconds, 0 for never.
type CrowdSecStatus struct {
	// Running says that the bouncer runs: it is on and has a key.
	Running bool
	// LastPull is when it last read the server's decisions, and LastErrorTime when that last failed.
	LastPull, LastErrorTime int64
	// BannedV4 and BannedV6 are the addresses and networks it blocks.
	BannedV4, BannedV6 int
}

// CrowdSec asks what the CrowdSec bouncer does.
func (c Client) CrowdSec(ctx context.Context) (CrowdSecStatus, error) {
	var answer struct {
		Running *bool
		Status  *struct {
			LastPull      int64 `json:"last_pull"`
			LastErrorTime int64 `json:"last_error_time"`
			Banned        map[string]struct{ Total int }
		}
	}
	if err := c.call(ctx, "CrowdSecStatus", nil, &answer); err != nil {
		return CrowdSecStatus{}, err
	}
	if answer.Running == nil || *answer.Running != (answer.Status != nil) {
		return CrowdSecStatus{}, errors.New("CrowdSecStatus: the answer does not say whether the bouncer runs")
	}
	s := CrowdSecStatus{Running: *answer.Running}
	if st := answer.Status; st != nil {
		s.LastPull, s.LastErrorTime = st.LastPull, st.LastErrorTime
		s.BannedV4, s.BannedV6 = st.Banned["ipv4"].Total, st.Banned["ipv6"].Total
	}
	return s, nil
}

// SPOAStatus is what Core's SPOA does, which answers HAProxy.
type SPOAStatus struct {
	// Listening says that its socket is open.
	Listening bool
	// Asked, Refused and Errors count the questions it was asked, each of which HAProxy sends with a request, those it
	// answered with a refusal, and the faults of its connections with HAProxy, since it began to listen.
	Asked, Refused, Errors uint64
}

// SPOA asks what Core's SPOA does.
func (c Client) SPOA(ctx context.Context) (SPOAStatus, error) {
	var answer struct {
		Listen                   *string
		Lookups, Blocked, Errors uint64
	}
	if err := c.call(ctx, "GetSPOAStatus", nil, &answer); err != nil {
		return SPOAStatus{}, err
	}
	if answer.Listen == nil {
		return SPOAStatus{}, errors.New("GetSPOAStatus: the answer does not say whether Core listens")
	}
	if *answer.Listen == "" {
		return SPOAStatus{}, nil
	}
	return SPOAStatus{Listening: true, Asked: answer.Lookups, Refused: answer.Blocked, Errors: answer.Errors}, nil
}

// PlatformChanged has Core read the platform document again, and try each of its listeners that it could not bind.
func (c Client) PlatformChanged(ctx context.Context) error {
	return c.call(ctx, "PlatformChanged", nil, nil)
}

// The feeds that an Update downloads although nothing says that they changed.
const (
	DownloadNone      = "none"
	DownloadScheduled = "scheduled" // those that the schedule downloads: no feed on hold, off or never updated
	DownloadFeeds     = "feeds"     // every feed
	DownloadAll       = "all"       // every feed, and the country data
)

// Downloads are the choices that StartUpdate has.
var Downloads = []string{DownloadNone, DownloadScheduled, DownloadFeeds, DownloadAll}

// StartUpdate asks for an Update with the settings as they are, and returns once it is admitted. It has everything follow
// the settings but a feed's changed source or list script, which wait for the feed's next scheduled check or a forced
// download. parse has it read each feed's last download again too, with a changed script.
func (c Client) StartUpdate(ctx context.Context, parse bool, download string) error {
	return c.call(ctx, "StartUpdate", map[string]any{"trigger": UpdateManual, "scope": UpdateBoth, "forceParse": parse, "forceDownload": download}, nil)
}

// Update is the last Update, or the one that runs.
func (c Client) Update(ctx context.Context) (UpdateState, error) {
	var answer struct {
		Running      *bool
		PendingApply bool
		Update       *struct {
			Trigger, ForceDownload, Result string
			Scope                          UpdateScope
			ForceParse                     bool
			StartedAt, FinishedAt          int64
		}
	}
	err := c.call(ctx, "GetUpdate", nil, &answer)
	if err == nil && answer.Running == nil {
		err = errors.New("GetUpdate: the answer does not say whether an Update runs")
	}
	if err != nil {
		return UpdateState{}, err
	}
	u := UpdateState{Running: *answer.Running, PendingApply: answer.PendingApply}
	if a := answer.Update; a != nil {
		u.Trigger, u.Scope, u.ForceParse, u.ForceDownload = a.Trigger, a.Scope, a.ForceParse, a.ForceDownload
		u.Started, u.Finished, u.Result = a.StartedAt, a.FinishedAt, a.Result
	}
	return u, nil
}

// CountryData is what Schedule gives the last check for new country data as.
const CountryData = "extra:dcc"

// Schedule is when Core downloads by itself next, 0 when it will not, and when each feed, by CoreID, and the country data,
// by CountryData, were last checked with success. Both are Unix seconds.
func (c Client) Schedule(ctx context.Context) (next int64, checked map[string]int64, err error) {
	var answer struct {
		Feeds               *struct{ NextDue int64 }
		LastSuccessfulCheck map[string]int64
	}
	if err = c.call(ctx, "GetSchedule", nil, &answer); err == nil && answer.Feeds != nil {
		next = answer.Feeds.NextDue
	}
	return next, answer.LastSuccessfulCheck, err
}

// CoreID is Core's name of the feed in its state.
func (f *Feed) CoreID() string { return f.Family + ":" + f.ID }

// Catalog is the catalog of known feeds that Core uses, with its texts in locale, such as pt-BR, where it has them, else in
// English.
func (c Client) Catalog(ctx context.Context, locale string) (*Catalog, error) {
	var answer struct {
		Version    string
		Waiting    string
		Catalog    json.RawMessage
		Categories catalogCategories
		Texts      map[string]string
	}
	if err := c.call(ctx, "GetFeedCatalog", map[string]any{"locale": locale}, &answer); err != nil {
		return nil, err
	}
	catalog, err := newCatalog(answer.Catalog, answer.Categories, map[string]map[string]string{locale: answer.Texts})
	if err == nil {
		catalog.Version, catalog.Newer = answer.Version, answer.Waiting
	}
	return catalog, err
}

// AcceptCatalog has Core use the catalog version, which waits (Catalog.Newer), from now on. Conflict is one that does not wait, or
// no longer. The predefined feeds follow it from their next download on.
func (c Client) AcceptCatalog(ctx context.Context, version string) error {
	return c.call(ctx, "AcceptFeedCatalog", map[string]any{"version": version}, nil)
}

// SyncScripts makes the scripts that Core keeps the administrator's: it saves each that differs and deletes the others.
// Core's own scripts stay, and stand for one of the same name.
func (c Client) SyncScripts(ctx context.Context, scripts []Script) error {
	var kept struct {
		Scripts []struct {
			Name    string
			Builtin bool
		}
	}
	if err := c.call(ctx, "ListListScripts", nil, &kept); err != nil {
		return err
	}
	want := map[string]string{}
	for _, s := range scripts {
		want[s.Name] = s.Content
	}
	for _, s := range kept.Scripts {
		content, ok := want[s.Name]
		switch {
		case s.Builtin:
			delete(want, s.Name)
			continue
		case !ok:
			if err := c.call(ctx, "DeleteListScript", map[string]any{"name": s.Name}, nil); err != nil && !errors.Is(err, notFound) {
				return err
			}
			continue
		}
		var has struct{ Content string }
		if err := c.call(ctx, "ReadListScript", map[string]any{"name": s.Name}, &has); err != nil && !errors.Is(err, notFound) {
			return err
		} else if err == nil && has.Content == content {
			delete(want, s.Name)
		}
	}
	for _, name := range sortedKeys(want) {
		if err := c.call(ctx, "SaveListScript", map[string]any{"name": name, "content": want[name]}, nil); err != nil {
			return err
		}
	}
	return nil
}

const upstreamCheckFailed msg.Key = "pfblockerng.upstreamCheckFailed"

// UpstreamCheck is the result of asking one DNS server through its ODoH relay.
type UpstreamCheck struct {
	Works  bool       `json:"works"`
	Reason *msg.Error `json:"reason,omitempty"`
}

func (c Client) CheckObliviousDNS(ctx context.Context, host, relay string) (UpstreamCheck, error) {
	var answer struct {
		Servers []struct {
			Reason    string `json:"reason"`
			Addresses []struct {
				Works  bool   `json:"works"`
				Reason string `json:"reason"`
			} `json:"addresses"`
		} `json:"servers"`
	}
	err := c.call(ctx, "CheckUpstreamServers", map[string]any{"row": map[string]string{
		"transport": "odoh", "host": host, "relay": relay,
	}}, &answer)
	if err != nil {
		return UpstreamCheck{}, err
	}
	if len(answer.Servers) != 1 {
		return UpstreamCheck{}, errors.New("CheckUpstreamServers did not return one server")
	}
	server := answer.Servers[0]
	result, detail := UpstreamCheck{}, server.Reason
	if len(server.Addresses) == 1 {
		result.Works, detail = server.Addresses[0].Works, server.Addresses[0].Reason
	}
	if detail != "" {
		result.Reason = msg.New(upstreamCheckFailed).With(map[string]any{"detail": detail})
	}
	return result, nil
}

// noID are the methods that take no ID of the request.
var noID = map[string]bool{"GetVersion": true, "SettingsChanged": true, "PlatformChanged": true, "GetUpdate": true, "GetSchedule": true, "GetUpdateFailures": true, "ListListScripts": true, "ReadListScript": true,
	"CheckUpstreamServers": true, "GetTemporaryIPUnlocks": true, "GetResources": true, "GetResourceBody": true, "GetFeedCatalog": true, "GetDNSStatus": true, "GetMetrics": true, "LookupListed": true, "SimulateTraffic": true, "CrowdSecStatus": true, "GetSPOAStatus": true}

// Metrics are the series of pfBlockerNG in the Prometheus text format.
func (c Client) Metrics(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	body, err := c.ask(ctx, "GetMetrics", nil)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return readAnswer(body)
}

func (c Client) call(ctx context.Context, method string, params map[string]any, answer any) error {
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	body, err := c.ask(ctx, method, params)
	if err != nil {
		return err
	}
	defer body.Close()
	if answer == nil {
		return nil
	}
	raw, err := readAnswer(body)
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, answer) != nil { // its error could quote the answer
		return fmt.Errorf("%s: the answer does not read", method)
	}
	return nil
}

// ask is the body of the method's answer, which the caller reads and closes. An answer that refuses is an error.
func (c Client) ask(ctx context.Context, method string, params map[string]any) (io.ReadCloser, error) {
	if params == nil {
		params = map[string]any{}
	}
	if !noID[method] {
		params["requestId"] = rand.Text()
	}
	body, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://core/v1/"+method, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp.Body, nil
	}
	defer resp.Body.Close()
	raw, err := readAnswer(resp.Body)
	if err != nil {
		return nil, err
	}
	var refusal struct{ Error struct{ Code Refusal } }
	if json.Unmarshal(raw, &refusal) != nil || refusal.Error.Code == "" {
		return nil, Refusal(resp.Status)
	}
	return nil, refusal.Error.Code
}

func readAnswer(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxAnswer+1))
	if err == nil && len(raw) > maxAnswer {
		err = errors.New("the answer is too long")
	}
	return raw, err
}
