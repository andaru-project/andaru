package pfblockerng_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func TestClientUpdate(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	if u, err := c.Update(t.Context()); err != nil || u != (pfblockerng.UpdateState{}) {
		t.Fatalf("%+v %v", u, err)
	}
	for download, want := range map[bool]string{false: "manual ip none", true: "manual ip download"} {
		core.Running = false
		if err := c.StartUpdate(t.Context(), download); err != nil || core.Took() != want {
			t.Fatalf("%v: %v", download, err)
		}
	}
	if err := c.StartUpdate(t.Context(), false); !errors.Is(err, pfblockerng.Conflict) {
		t.Fatalf("while one runs: %v", err)
	}
	core.Running = false
	core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "force": "none", "startedAt": 100, "finishedAt": 130, "result": "failed"}
	if u, err := c.Update(t.Context()); err != nil || u != (pfblockerng.UpdateState{Trigger: "scheduled", Force: "none", Started: 100, Finished: 130, Result: pfblockerng.Failed}) {
		t.Fatalf("%+v %v", u, err)
	}
	core.NextDue, core.Checked = 900, map[string]int64{"ipv4:a_v4": 7}
	if next, checked, err := c.Schedule(t.Context()); err != nil || next != 900 || checked["ipv4:a_v4"] != 7 {
		t.Fatalf("%d %v %v", next, checked, err)
	}
}

// Whatever Core answers, its words are in no error: they may quote settings that hold credentials.
func TestClientErrors(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	for name, set := range map[string]func(){
		"refused":       func() { core.Refuse["GetUpdate"] = "internal" },
		"does not read": func() { core.Answer["GetUpdate"] = `{"running":"hunter2"}` },
		"empty":         func() { core.Answer["GetUpdate"] = `{}` },
		"null":          func() { core.Answer["GetUpdate"] = `null` },
		"too long":      func() { core.Answer["GetUpdate"] = strings.Repeat("hunter2", 1<<20) },
	} {
		set()
		if _, err := c.Update(t.Context()); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
		clear(core.Refuse)
		clear(core.Answer)
	}
	core.Stop()
	if err := c.Version(t.Context()); err == nil {
		t.Error("a Core that does not run answers")
	}
}

func TestClientSyncScripts(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.BuiltIn = []string{"ip_pre_pfB_AWS_EU.star"}
	core.Scripts = map[string]string{"ip_pre_same.star": "same", "ip_pre_old.star": "old", "ip_pre_gone.star": "gone"}
	want := []pfblockerng.Script{{Name: "ip_pre_same.star", Content: "same"}, {Name: "ip_pre_old.star", Content: "new"}, {Name: "ip_pre_new.star", Content: "first"}, {Name: "ip_pre_pfB_AWS_EU.star", Content: "mine"}}
	changes := 0
	count := func() error { changes++; return nil }
	if err := c.SyncScripts(t.Context(), want, func() error { return errors.New("no") }); err == nil || core.Took() != "" {
		t.Fatalf("a refused change was made: %v", err)
	}
	if err := c.SyncScripts(t.Context(), want, count); err != nil || changes != 1 {
		t.Fatalf("%d changes, %v", changes, err)
	}
	if took := core.Took(); took != "delete ip_pre_gone.star, save ip_pre_new.star, save ip_pre_old.star" || core.Scripts["ip_pre_old.star"] != "new" {
		t.Fatalf("%s: %v", took, core.Scripts)
	}
	if err := c.SyncScripts(t.Context(), want, count); err != nil || changes != 1 || core.Took() != "" {
		t.Fatalf("again: %d changes, %v", changes, err)
	}
}
