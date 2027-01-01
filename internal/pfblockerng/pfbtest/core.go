// Package pfbtest has a pfBlockerNG Core for tests: its API over a Unix socket, with no work behind it.
package pfbtest

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Categories are those of Catalog, as a bundle of feeds has them too.
const Categories = `{"ip":[{"id":"cat.ip.malware","label":{"i18n":"about"},"description":{"i18n":"about"}}],"dnsbl":[{"id":"cat.dnsbl.ads","label":{"i18n":"about"},"description":{"i18n":"about"}}]}`

// catalogInUse is the version of Core.Catalog.
const catalogInUse = "v2026-12-23.2.1115aa8"

// Core answers as pfBlockerNG's Core does. Its fields are under Mu.
type Core struct {
	Socket string
	Mu     sync.Mutex
	// Calls are the methods that were called and changed something, each with its forced download or script.
	Calls []string
	// Update is the last one, as Core shows it; nil is none.
	Update  map[string]any
	Running bool
	// Pending says that the settings file holds a change that waits for an Update.
	Pending bool
	// Scripts are the administrator's, and BuiltIn the names of Core's own.
	Scripts map[string]string
	BuiltIn []string
	// Checked is each feed's last successful check, and NextDue the next download that Core starts itself.
	Checked map[string]int64
	NextDue int64
	// Failures are what the Updates left failed, as Core shows it.
	Failures []map[string]any
	// Unlocks are the temporary unlocks, each with its address, table and expires; Queued says that they wait. DenyTables are
	// the tables that an unlock covers, and Resources the resources by their IDs.
	Unlocks    []map[string]any
	Queued     bool
	DenyTables []string
	Resources  map[string]Resource
	// Catalog is the catalog of known feeds, whose one text, "about", names the locale it was asked in; "" is none.
	Catalog string
	// Waiting is the version of a newer catalog, which Core uses once it is accepted.
	Waiting string
	// DNSChanges are the changes of its settings that pfB-DNS was told of, each of which it follows at once.
	DNSChanges int
	// Listen are the addresses that pfB-DNS serves on, beside loopback.
	Listen []string
	// Refuse is the code that a method is refused with, and Answer an answer instead of the method's own.
	Refuse, Answer map[string]string
	// Started is called for each Update that is admitted, and Called for each call before it is answered, with Mu held.
	Started  func()
	Called   func(method string)
	Received func(method string, raw []byte)

	server *http.Server
}

// Resource is a set of a list: its members, a line each, and what its metadata says of it.
type Resource struct {
	Members        string
	Kept, Unlocked []string
	// Breaks has the answer end after Members, before its end.
	Breaks bool
}

// New serves a Core until the test ends.
func New(t *testing.T) *Core {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfb") // a socket's path has at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	c := &Core{Socket: filepath.Join(dir, "api.sock"), Scripts: map[string]string{}, Refuse: map[string]string{}, Answer: map[string]string{}}
	c.Start(t)
	t.Cleanup(c.Stop)
	return c
}

// Start serves again after Stop.
func (c *Core) Start(t *testing.T) {
	t.Helper()
	l, err := net.Listen("unix", c.Socket)
	if err != nil {
		t.Fatal(err)
	}
	c.server = &http.Server{Handler: http.HandlerFunc(c.serve)}
	go func(s *http.Server) { _ = s.Serve(l) }(c.server)
}

// Stop ends the server, as a Core that does not run.
func (c *Core) Stop() { c.server.Close() }

// Took is what was called since the last time, as one line.
func (c *Core) Took() string {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	out := strings.Join(c.Calls, ", ")
	c.Calls = nil
	return out
}

func (c *Core) serve(w http.ResponseWriter, r *http.Request) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	var p struct {
		RequestID, Trigger, Scope, ForceDownload, Name, Content, ID, Generation, Locale, Version string
		Unlocks                                                                                  []map[string]any
		Resources                                                                                map[string]any
	}
	raw, _ := io.ReadAll(r.Body)
	refuse := func(code string) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": "hunter2"}})
	}
	if json.Unmarshal(raw, &p) != nil {
		refuse("invalid_argument")
		return
	}
	method := filepath.Base(r.URL.Path)
	if c.Received != nil {
		c.Received(method, raw)
	}
	if c.Called != nil {
		c.Called(method)
	}
	if code := c.Refuse[method]; code != "" {
		refuse(code)
		return
	}
	if text, ok := c.Answer[method]; ok {
		_, _ = io.WriteString(w, text)
		return
	}
	switch method {
	case "StartUpdate", "SaveListScript", "DeleteListScript", "SetTemporaryIPUnlocks", "AcceptFeedCatalog":
		if p.RequestID == "" {
			refuse("invalid_argument")
			return
		}
	case "CrowdSecStatus", "GetSPOAStatus": // Core takes no field with it
		if p.RequestID != "" {
			refuse("invalid_argument")
			return
		}
	}
	answer := any(map[string]any{})
	switch method {
	case "GetVersion":
	case "SettingsChanged":
		c.Calls = append(c.Calls, "settings")
		c.DNSChanges++
		answer = map[string]any{"dnsInstance": "one", "dnsGeneration": c.DNSChanges}
	case "GetDNSStatus":
		answer = map[string]any{"instance": "one", "generation": c.DNSChanges, "outcome": map[string]any{"state": "serving"}, "status": map[string]any{"listeners": c.listeners()}}
	case "GetUpdate":
		shown := map[string]any{"running": c.Running, "update": c.Update, "log": "hunter2", "next": "0"}
		if c.Pending { // else it is absent
			shown["pendingApply"] = true
		}
		answer = shown
	case "GetSchedule":
		answer = map[string]any{"scheduled": true, "feeds": map[string]int64{"lastRun": 0, "nextDue": c.NextDue}, "extras": map[string]any{}, "lastSuccessfulCheck": c.Checked}
	case "GetFeedCatalog":
		if c.Catalog == "" {
			refuse("unavailable")
			return
		}
		shown := map[string]any{"version": catalogInUse, "catalog": json.RawMessage(c.Catalog), "categories": json.RawMessage(Categories), "texts": map[string]string{"about": "in " + p.Locale}}
		if c.Waiting != "" { // else it is absent
			shown["waiting"] = c.Waiting
		}
		answer = shown
	case "AcceptFeedCatalog":
		if p.Version == catalogInUse { // which the real one takes too
			answer = map[string]string{"version": p.Version}
			break
		}
		if p.Version == "" || p.Version != c.Waiting {
			refuse("conflict")
			return
		}
		c.Calls, c.Waiting = append(c.Calls, "accept "+p.Version), ""
		answer = map[string]string{"version": p.Version}
	case "GetUpdateFailures":
		answer = map[string]any{"failures": c.Failures}
	case "StartUpdate":
		strict := json.NewDecoder(bytes.NewReader(raw))
		strict.DisallowUnknownFields()
		var asked struct {
			RequestID, Trigger, Scope, ForceDownload, Lifecycle, PkgOp string
			ForceParse                                                 bool
		}
		if strict.Decode(&asked) != nil {
			refuse("invalid_argument")
			return
		}
		if c.Running {
			refuse("conflict")
			return
		}
		call := p.Trigger + " " + p.Scope + " " + p.ForceDownload
		if asked.ForceParse {
			call += " parse"
		}
		c.Calls = append(c.Calls, call)
		c.Running = true
		c.Update = map[string]any{"trigger": p.Trigger, "scope": p.Scope, "forceParse": asked.ForceParse, "forceDownload": p.ForceDownload}
		if c.Started != nil {
			c.Started()
		}
	case "ListListScripts":
		list := []map[string]any{}
		for _, name := range c.BuiltIn {
			list = append(list, map[string]any{"name": name, "builtin": true})
		}
		for name := range c.Scripts {
			list = append(list, map[string]any{"name": name, "builtin": false})
		}
		answer = map[string]any{"scripts": list}
	case "ReadListScript":
		content, ok := c.Scripts[p.Name]
		if !ok {
			refuse("not_found")
			return
		}
		answer = map[string]any{"name": p.Name, "builtin": false, "content": content}
	case "SaveListScript":
		c.Calls = append(c.Calls, "save "+p.Name)
		c.Scripts[p.Name] = p.Content
	case "DeleteListScript":
		c.Calls = append(c.Calls, "delete "+p.Name)
		delete(c.Scripts, p.Name)
	case "GetTemporaryIPUnlocks":
		answer = map[string]any{"unlocks": append([]map[string]any{}, c.Unlocks...), "denyTables": c.DenyTables}
		if c.Queued {
			answer.(map[string]any)["queued"] = true
		}
	case "SetTemporaryIPUnlocks":
		c.Unlocks = p.Unlocks
		sent, _ := json.Marshal(p.Unlocks)
		c.Calls = append(c.Calls, "unlocks "+string(sent))
		if c.Queued {
			answer = map[string]any{"queued": true}
		}
	case "GetResources":
		if len(p.Resources) > 16 {
			refuse("invalid_argument")
			return
		}
		items := map[string]any{}
		for id := range p.Resources {
			if res, ok := c.Resources[id]; ok {
				items[id] = map[string]any{"kind": "full", "generation": "4", "metadata": map[string]any{"kept": res.Kept, "unlocked": res.Unlocked}}
			} else {
				items[id] = map[string]any{"error": map[string]string{"code": "not_found", "message": "hunter2"}}
			}
		}
		answer = map[string]any{"resources": items}
	case "GetResourceBody":
		res, ok := c.Resources[p.ID]
		if !ok || p.Generation != "4" {
			refuse("not_found")
			return
		}
		_, _ = io.WriteString(w, res.Members)
		if res.Breaks {
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}
		return
	default:
		refuse("not_found")
		return
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func (c *Core) listeners() []map[string]string {
	out := []map[string]string{}
	for _, a := range append([]string{"127.0.0.1"}, c.Listen...) {
		out = append(out, map[string]string{"transport": "udp", "address": net.JoinHostPort(a, "53"), "state": "listening"})
	}
	return out
}
