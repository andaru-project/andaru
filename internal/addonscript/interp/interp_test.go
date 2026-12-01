package interp

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addonscript"
	"go.starlark.net/starlark"
)

func run(t *testing.T, job, src string, extra map[string]string) (addonscript.Answer, error) {
	t.Helper()
	files := map[string]string{"scripts/main.star": src}
	for k, v := range extra {
		files[k] = v
	}
	req := addonscript.Request{Job: job, Entry: "scripts/main.star", Files: files, Context: json.RawMessage(`{"settings": {"name": "web"}, "addon": {"slug": "proxy"}}`)}
	if job == addonscript.JobEvent {
		req.Topic, req.Event = "certificate/renewed", json.RawMessage(`{"id": "crt_1"}`)
	}
	return Run(req, nil)
}

func TestRender(t *testing.T) {
	a, err := run(t, addonscript.JobRender, `
load("lib.star", "line")
def render(ctx):
    return {"files": {"app.cfg": line(ctx["settings"]["name"]) + data("words.txt")}, "errors": [{"path": "/name", "message": {"i18n": "messages.short", "args": {"min": 3, "name": "web"}}}]}
`, map[string]string{"scripts/lib.star": `def line(s): return "name " + s + "\n"`, "data/words.txt": "w\n"})
	if err != nil {
		t.Fatal(err)
	}
	want := addonscript.Answer{Files: map[string]string{"app.cfg": "name web\nw\n"}, Errors: []addonscript.FieldError{{Path: "/name", Message: "messages.short", Args: map[string]string{"min": "3", "name": "web"}}}}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("got %+v", a)
	}
}

func TestHandlers(t *testing.T) {
	a, err := run(t, addonscript.JobEvent, `
def on_event(ctx, topic, event):
    return [socket("admin", "set ssl cert " + event["id"]), expect(contains="Success"), signal("HUP"), restart(), log(topic + " " + ctx["addon"]["slug"])]
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []addonscript.Action{{Action: "socket", Name: "admin", Data: "set ssl cert crt_1"}, {Action: "expect", Contains: "Success"},
		{Action: "signal", Name: "HUP"}, {Action: "restart"}, {Action: "log", Message: "certificate/renewed proxy"}}
	if !reflect.DeepEqual(a.Actions, want) {
		t.Fatalf("got %+v", a.Actions)
	}
	a, err = run(t, addonscript.JobReload, `def reload(ctx): return [socket(name="master", data="reload\n")]`, nil)
	if err != nil || len(a.Actions) != 1 || a.Actions[0].Data != "reload\n" {
		t.Fatalf("got %+v, %v", a, err)
	}
}

// A script sees only what Andaru passes it, and fails, as a script error, on anything it may not do or that
// runs away.
func TestRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ job, src, want string }{
		"no open":            {addonscript.JobRender, `def render(ctx): return open("/etc/passwd")`, "undefined: open"},
		"load outside":       {addonscript.JobRender, `load("../../etc/passwd", "x")`, "only files of the add-on's scripts/ directory load"},
		"load absolute":      {addonscript.JobRender, `load("/etc/x.star", "x")`, "only files of the add-on's scripts/ directory load"},
		"load data":          {addonscript.JobRender, `load("data/x.star", "x")`, "only files of the add-on's scripts/ directory load"},
		"load self":          {addonscript.JobRender, `load("main.star", "x")`, "loads itself"},
		"data escape":        {addonscript.JobRender, `def render(ctx): return data("../scripts/main.star")`, "no file"},
		"steps":              {addonscript.JobRender, "def render(ctx):\n  for i in range(1000000000): pass", "too many steps"},
		"no function":        {addonscript.JobReload, `x = 1`, "defines no function reload"},
		"bad render":         {addonscript.JobRender, `def render(ctx): return []`, "not a dict"},
		"bad file name":      {addonscript.JobRender, `def render(ctx): return {"files": {"../x": ""}}`, `file name "../x"`},
		"bad error":          {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "x", "message": {"i18n": "messages.m"}}]}`, "JSON Pointer"},
		"english message":    {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a", "message": "too short"}]}`, `not {"i18n"`},
		"key elsewhere":      {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a", "message": {"i18n": "title"}}]}`, `starting with "messages."`},
		"list argument":      {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a", "message": {"i18n": "messages.m", "args": {"v": []}}}]}`, "not a string or an integer"},
		"control in path":    {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a\nb", "message": {"i18n": "messages.m"}}]}`, "JSON Pointer"},
		"bad escape":         {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a~2", "message": {"i18n": "messages.m"}}]}`, "JSON Pointer"},
		"not UTF-8":          {addonscript.JobRender, `def render(ctx): return {"files": {"a": "é"[:1]}}`, "not UTF-8"},
		"argument not UTF-8": {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a", "message": {"i18n": "messages.m", "args": {"v": "é"[:1]}}}]}`, "not UTF-8"},
		"arguments count":    {addonscript.JobRender, `def render(ctx): return {"errors": [{"path": "/a", "message": {"i18n": "messages.m", "args": {"v": "x" * (17 << 20)}}}]}`, "more than"},
		"restarts count":     {addonscript.JobReload, `def reload(ctx): return [restart()] * 300000`, "more than"},
		"forged action":      {addonscript.JobReload, `def reload(ctx): return [{"action": "socket"}]`, "not an action"},
		"fail":               {addonscript.JobReload, `def reload(ctx): fail("broken")`, "broken"},
		"no while":           {addonscript.JobRender, "def render(ctx):\n  while True: pass", "does not support while loops"},
		"no recursion":       {addonscript.JobRender, "def f(): f()\ndef render(ctx): f()", "called recursively"},
		"no global reassign": {addonscript.JobRender, "x = 1\nx = 2", "cannot reassign global"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, tc.job, tc.src, nil)
			var se *addonscript.Error
			if !errors.As(err, &se) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a script error with %q", err, tc.want)
			}
		})
	}
}

func TestOutputCap(t *testing.T) {
	_, err := run(t, addonscript.JobRender, `def render(ctx): return {"files": {"a": "x" * (16 * 1024 * 1024 + 1)}}`, nil)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("got %v", err)
	}
}

func TestTimeout(t *testing.T) {
	in := newInterp(map[string]string{"scripts/main.star": "def f():\n  for i in range(1000000000): pass\n"}, nil)
	in.thread.SetMaxExecutionSteps(0)
	defer in.stop()
	g, err := in.load("scripts/main.star")
	if err != nil {
		t.Fatal(err)
	}
	in.timer.Reset(50 * time.Millisecond) // after the load, which must not be what times out
	if _, err := callFn(in, g["f"]); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("got %v", err)
	}
}

func TestRunTests(t *testing.T) {
	files := map[string]string{
		"scripts/main.star": `def reload(ctx): return [socket("master", "reload")]`,
		"scripts/main_test.star": `
load("main.star", "reload")
def test_reload():
    if reload({}) != [socket("master", "reload")]: fail("wrong actions")
def test_broken():
    if reload({}) != [restart()]: fail("not a restart")
def helper(): fail("not a test")
`,
	}
	got, err := RunTests(files, "scripts/main_test.star", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "test_broken" || got[0].Err == nil || !strings.Contains(got[0].Err.Error(), "not a restart") ||
		got[1].Name != "test_reload" || got[1].Err != nil {
		t.Fatalf("got %+v", got)
	}
}

func callFn(in *interp, f starlark.Value) (starlark.Value, error) {
	return starlark.Call(in.thread, f, nil, nil)
}
