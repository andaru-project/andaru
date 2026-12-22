// Package pfbtest has a pfBlockerNG Core for tests: its API over a Unix socket, with no work behind it.
package pfbtest

import (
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

// Core answers as pfBlockerNG's Core does. Its fields are under Mu.
type Core struct {
	Socket string
	Mu     sync.Mutex
	// Calls are the methods that were called and changed something, each with its force or script.
	Calls []string
	// Update is the last one, as Core shows it; nil is none.
	Update  map[string]any
	Running bool
	// Scripts are the administrator's, and BuiltIn the names of Core's own.
	Scripts map[string]string
	BuiltIn []string
	// Checked is each feed's last successful check, and NextDue the next download that Core starts itself.
	Checked map[string]int64
	NextDue int64
	// Failures are what the Updates left failed, as Core shows it.
	Failures []map[string]any
	// Refuse is the code that a method is refused with, and Answer an answer instead of the method's own.
	Refuse, Answer map[string]string
	// Started is called for each Update that is admitted, and Called for each call before it is answered, with Mu held.
	Started func()
	Called  func(method string)

	server *http.Server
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
	var p struct{ RequestID, Trigger, Scope, Force, Name, Content string }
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
	case "StartUpdate", "SaveListScript", "DeleteListScript":
		if p.RequestID == "" {
			refuse("invalid_argument")
			return
		}
	}
	answer := any(map[string]any{})
	switch method {
	case "GetVersion", "SettingsChanged":
	case "GetUpdate":
		answer = map[string]any{"running": c.Running, "update": c.Update, "log": "hunter2", "next": "0"}
	case "GetSchedule":
		answer = map[string]any{"scheduled": true, "feeds": map[string]int64{"lastRun": 0, "nextDue": c.NextDue}, "extras": map[string]any{}, "lastSuccessfulCheck": c.Checked}
	case "GetUpdateFailures":
		answer = map[string]any{"failures": c.Failures}
	case "StartUpdate":
		if c.Running {
			refuse("conflict")
			return
		}
		c.Calls = append(c.Calls, p.Trigger+" "+p.Scope+" "+p.Force)
		c.Running = true
		c.Update = map[string]any{"trigger": p.Trigger, "scope": p.Scope, "force": p.Force}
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
	default:
		refuse("not_found")
		return
	}
	_ = json.NewEncoder(w).Encode(answer)
}
