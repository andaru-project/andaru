package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

// seedBundleGeneration makes id live with the sample add-on, and bundle as its scripts' bundle unless it is empty.
func seedBundleGeneration(t *testing.T, stateDir string, id int, bundle string) {
	t.Helper()
	dir := generation.Dir(stateDir)
	unit := "/run/containers/systemd/andaru-addon-sample.container"
	files := []generation.FileEntry{{Path: unit, Mode: "0600"}}
	contents := map[string][]byte{unit: []byte("[Container]\nImage=ghcr.io/example/sample@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")}
	if bundle != "" {
		files = append(files, generation.FileEntry{Path: addonscript.BundlePath("sample"), Mode: "0600"})
		contents[addonscript.BundlePath("sample")] = []byte(bundle)
	}
	if got, err := generation.Create(dir, generation.Manifest{SavedVersion: "1", CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 120, Files: files}, contents); err != nil || got != id {
		t.Fatalf("generation %d: %v", got, err)
	}
	raw, _ := json.Marshal(generation.Pointers{Live: &id, Confirmed: &id})
	if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The live generation's event handlers get the events of the topics the administrator granted, with the context of
// the add-on's last render, and their actions are carried out.
func TestAddonEventHandlers(t *testing.T) {
	stateDir := t.TempDir()
	events, err := bus.Open(bus.Options{Path: filepath.Join(stateDir, "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	grants := []config.AddonBusGrant{{ID: "org.andaru.sample", Enabled: true, Subscribe: map[string]string{"apply/+": "denied", "config/head": "granted"}}}
	s := newAddonBusSync(t.TempDir(), stateDir, "", staticCatalog(testBusAddonCatalog(t)), events,
		func(context.Context, config.Version) ([]config.AddonBusGrant, error) { return grants, nil },
		func(context.Context, string) error { return nil })
	requests := make(chan addonscript.Request, 4)
	s.script = func(_ context.Context, slug string, req addonscript.Request) (addonscript.Answer, error) {
		requests <- req
		return addonscript.Answer{Actions: []addonscript.Action{{Action: "log", Message: "handled " + req.Topic}}}, nil
	}
	logged := make(chan string, 4)
	s.host.Log = func(slug, msg string) error { logged <- slug + ": " + msg; return nil }

	seedBundleGeneration(t, stateDir, 1, `{"scripts":{"events":{"config/head":"scripts/s.star","apply/+":"scripts/s.star"}},"files":{"scripts/s.star":""},"context":{"site":"a"}}`)
	if s.sync(t.Context()) {
		t.Fatal("sync asked for a retry")
	}
	if err := events.Publish("apply/started", []byte(`{}`), false); err != nil {
		t.Fatal(err)
	}
	if err := events.Publish("config/head", []byte(`{"version":"2"}`), false); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-requests:
		if req.Job != addonscript.JobEvent || req.Entry != "scripts/s.star" || req.Topic != "config/head" || string(req.Event) != `{"version":"2"}` || string(req.Context) != `{"site":"a"}` {
			t.Fatalf("request = %+v", req)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no handler ran")
	}
	if got := <-logged; got != "sample: handled config/head" {
		t.Fatalf("logged %q", got)
	}

	// A generation without handlers ends the subscriptions.
	seedBundleGeneration(t, stateDir, 2, "")
	if s.sync(t.Context()) {
		t.Fatal("sync asked for a retry")
	}
	if err := events.Publish("config/head", []byte(`{}`), false); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-requests:
		t.Fatalf("a handler ran after its generation: %+v", req)
	case <-time.After(200 * time.Millisecond):
	}
	if len(requests) > 0 || len(s.eventStops) != 0 {
		t.Fatal("handlers left subscribed")
	}
}

func TestScriptCache(t *testing.T) {
	runs := 0
	c := &scriptCache{answers: map[[32]byte]addonscript.Answer{}, run: func(_ context.Context, slug string, req addonscript.Request) (addonscript.Answer, error) {
		runs++
		if string(req.Context) == `"bad"` {
			return addonscript.Answer{}, &addonscript.Error{Msg: "boom"}
		}
		return addonscript.Answer{Files: map[string]string{"a": string(req.Context)}}, nil
	}}
	req := addonscript.Request{Job: addonscript.JobRender, Entry: "scripts/a.star", Context: json.RawMessage(`"x"`)}
	for range 2 {
		if a, err := c.render("proxy", req); err != nil || a.Files["a"] != `"x"` {
			t.Fatalf("got %+v, %v", a, err)
		}
	}
	if _, err := c.render("other", req); err != nil || runs != 2 {
		t.Fatalf("runs %d, %v", runs, err)
	}
	bad := req
	bad.Context = json.RawMessage(`"bad"`)
	for range 2 {
		if _, err := c.render("proxy", bad); err == nil {
			t.Fatal("a failure was cached as an answer")
		}
	}
	if runs != 4 {
		t.Fatalf("a failure was cached: %d runs", runs)
	}
}
