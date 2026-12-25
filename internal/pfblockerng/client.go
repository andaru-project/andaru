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
	"time"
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
	// invalidArgument refuses what does not read. Nothing was changed.
	invalidArgument Refusal = "invalid_argument"
)

// UpdateState is the last Update of Core's, or the one that runs; the zero value is none.
type UpdateState struct {
	Running       bool   `json:"running,omitempty"`
	Trigger       string `json:"trigger,omitempty"`
	ForceParse    bool   `json:"forceParse,omitempty"`
	ForceDownload string `json:"forceDownload,omitempty"`
	// Started and Finished are Unix seconds. Finished and Result are there once it ended.
	Started  int64  `json:"started,omitempty"`
	Finished int64  `json:"finished,omitempty"`
	Result   string `json:"result,omitempty"`
}

// The results of an Update.
const (
	Succeeded = "success"
	Failed    = "failed"
)

// Version asks whether Core answers.
func (c Client) Version(ctx context.Context) error { return c.call(ctx, "GetVersion", nil, nil) }

// SettingsChanged has Core read its settings file again.
func (c Client) SettingsChanged(ctx context.Context) error {
	return c.call(ctx, "SettingsChanged", nil, nil)
}

// StartUpdate asks for an Update of the IP lists with the settings as they are, and returns once it is admitted. Without
// download it parses again what an earlier one downloaded, and downloads only what it has not got yet. With it, it downloads
// every feed again but one that has its list and is on hold or of a list that is never updated.
//
// Core's trigger "apply" is the other choice. It leaves a list as it is that an earlier Update built, also when its script
// changed since. No Update but one that downloads sees that a list's source changed.
func (c Client) StartUpdate(ctx context.Context, download bool) error {
	return c.call(ctx, "StartUpdate", map[string]any{"trigger": "manual", "scope": "ip", "forceDownload": map[bool]string{false: "none", true: "scheduled"}[download]}, nil)
}

// Update is the last Update, or the one that runs.
func (c Client) Update(ctx context.Context) (UpdateState, error) {
	var answer struct {
		Running *bool
		Update  *struct {
			Trigger, ForceDownload, Result string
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
	u := UpdateState{Running: *answer.Running}
	if a := answer.Update; a != nil {
		u.Trigger, u.ForceParse, u.ForceDownload, u.Started, u.Finished, u.Result = a.Trigger, a.ForceParse, a.ForceDownload, a.StartedAt, a.FinishedAt, a.Result
	}
	return u, nil
}

// CountryData is what Schedule gives the last check for new country data as.
const CountryData = "extra:dcc"

// Schedule is when Core downloads by itself next, 0 when it will not, and when each feed, by FeedID, and the country data,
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

// FeedID is Core's ID of a list's feed.
func (l *IPList) FeedID(feed string) string {
	return l.Family + ":" + feed + "_v" + l.Family[len("ipv"):]
}

// Catalog is the catalog of known feeds that Core uses, with its texts in locale, such as pt-BR, where it has them, else in
// English.
func (c Client) Catalog(ctx context.Context, locale string) (*Catalog, error) {
	var answer struct {
		Catalog json.RawMessage
		Texts   map[string]string
	}
	if err := c.call(ctx, "GetFeedCatalog", map[string]any{"locale": locale}, &answer); err != nil {
		return nil, err
	}
	return newCatalog(answer.Catalog, map[string]map[string]string{locale: answer.Texts})
}

// SyncScripts makes the scripts that Core keeps the administrator's: it saves each that differs and deletes the others.
// Before the first change it calls change, whose error ends it. Core's own scripts stay, and stand for one of the same name.
func (c Client) SyncScripts(ctx context.Context, scripts []Script, change func() error) error {
	var kept struct {
		Scripts []struct {
			Name    string
			Builtin bool
		}
	}
	if err := c.call(ctx, "ListListScripts", nil, &kept); err != nil {
		return err
	}
	changed := false
	write := func(method string, params map[string]any) error {
		if !changed {
			if err := change(); err != nil {
				return err
			}
			changed = true
		}
		return c.call(ctx, method, params, nil)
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
			if err := write("DeleteListScript", map[string]any{"name": s.Name}); err != nil && !errors.Is(err, notFound) {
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
		if err := write("SaveListScript", map[string]any{"name": name, "content": want[name]}); err != nil {
			return err
		}
	}
	return nil
}

// noID are the methods that take no ID of the request.
var noID = map[string]bool{"GetVersion": true, "SettingsChanged": true, "GetUpdate": true, "GetSchedule": true, "GetUpdateFailures": true, "ListListScripts": true, "ReadListScript": true,
	"GetTemporaryIPUnlocks": true, "GetResources": true, "GetResourceBody": true, "GetFeedCatalog": true}

func (c Client) call(ctx context.Context, method string, params map[string]any, answer any) error {
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	body, err := c.ask(ctx, method, params)
	if err != nil {
		return err
	}
	defer body.Close()
	if answer == nil {
		return nil // what SettingsChanged answers may hold every list's entries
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
