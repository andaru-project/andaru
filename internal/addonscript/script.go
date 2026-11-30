// Package addonscript runs an add-on's Starlark scripts: render, which turns its settings into configuration files,
// and the event and reload handlers, which return actions on the add-on's own runtime for Andaru to carry out. The
// interpreter has no filesystem, network, clock or environment; Andaru runs it in a sandboxed helper process,
// andaru-addon-script, never inside the engine.
package addonscript

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	starjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"
)

// Limits of one run: a render, a handler, or one test.
const (
	MaxSteps  = 100_000_000
	Timeout   = 10 * time.Second
	MaxOutput = 16 << 20 // files and actions together
)

// Jobs, and the function each one calls in its entry file.
const (
	JobRender = "render"
	JobEvent  = "event"
	JobReload = "reload"
)

var jobFunctions = map[string]string{JobRender: "render", JobEvent: "on_event", JobReload: "reload"}

var (
	// ScriptName is a file of an add-on's scripts/ directory, and DataName one of its data/ directory.
	ScriptName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}\.star$`)
	DataName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	// FileName is a file render writes to the add-on's settings directory.
	FileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// Request is one run: the job, the entry file that defines its function, the add-on's scripts/ and data/ files by
// their paths in its catalog entry, and the job's inputs.
type Request struct {
	Job     string            `json:"job"`
	Entry   string            `json:"entry"`
	Files   map[string]string `json:"files"`
	Context json.RawMessage   `json:"context"`
	Topic   string            `json:"topic,omitempty"`
	Event   json.RawMessage   `json:"event,omitempty"`
}

// FieldError is a render error at a settings path, a JSON Pointer below the add-on's settings.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// Action is one step a handler asks Andaru to carry out on the add-on's own runtime.
type Action struct {
	Action   string `json:"action"` // socket, expect, signal, restart or log
	Name     string `json:"name,omitempty"`
	Data     string `json:"data,omitempty"`
	Contains string `json:"contains,omitempty"`
	Message  string `json:"message,omitempty"`
}

// Answer is what a run returns: render's files and errors, or a handler's actions.
type Answer struct {
	Files   map[string]string `json:"files,omitempty"`
	Errors  []FieldError      `json:"errors,omitempty"`
	Actions []Action          `json:"actions,omitempty"`
}

// Error is a script's failure: a Starlark error, the step limit or the timeout.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

var fileOptions = &syntax.FileOptions{Set: true, TopLevelControl: true}

// Run runs one job with the production limits. print() writes to out, which may be nil.
func Run(req Request, out io.Writer) (Answer, error) {
	fn, ok := jobFunctions[req.Job]
	if !ok {
		return Answer{}, fmt.Errorf("unknown job %q", req.Job)
	}
	var args starlark.Tuple
	ctx, err := decodeJSON(req.Context)
	if err != nil {
		return Answer{}, fmt.Errorf("context: %w", err)
	}
	args = append(args, ctx)
	if req.Job == JobEvent {
		event, err := decodeJSON(req.Event)
		if err != nil {
			return Answer{}, fmt.Errorf("event: %w", err)
		}
		args = append(args, starlark.String(req.Topic), event)
	}
	in := newInterp(req.Files, out)
	defer in.stop()
	globals, err := in.load(req.Entry)
	if err != nil {
		return Answer{}, scriptError(err)
	}
	f, ok := globals[fn].(starlark.Callable)
	if !ok {
		return Answer{}, &Error{Msg: fmt.Sprintf("%s defines no function %s", req.Entry, fn)}
	}
	v, err := starlark.Call(in.thread, f, args, nil)
	if err != nil {
		return Answer{}, scriptError(err)
	}
	var a Answer
	if req.Job == JobRender {
		a, err = renderAnswer(v)
	} else {
		a.Actions, err = actionsOf(v)
	}
	if err != nil {
		return Answer{}, &Error{Msg: fmt.Sprintf("%s: %s returned %v", req.Entry, fn, err)}
	}
	if size(a) > MaxOutput {
		return Answer{}, &Error{Msg: fmt.Sprintf("%s: %s returned more than %d bytes", req.Entry, fn, MaxOutput)}
	}
	return a, nil
}

// TestResult is one test function's outcome; Err is nil when it passed.
type TestResult struct {
	Name string
	Err  error
}

// RunTests runs every top-level test_* function of the test file, in name order, each with the production limits.
func RunTests(files map[string]string, test string, out io.Writer) ([]TestResult, error) {
	in := newInterp(files, out)
	globals, err := in.load(test)
	in.stop()
	if err != nil {
		return nil, scriptError(err)
	}
	var results []TestResult
	for _, name := range globals.Keys() {
		f, ok := globals[name].(*starlark.Function)
		if !strings.HasPrefix(name, "test_") || !ok {
			continue
		}
		in := newInterp(files, out)
		_, err := starlark.Call(in.thread, f, nil, nil)
		in.stop()
		if err != nil {
			err = scriptError(err)
		}
		results = append(results, TestResult{Name: name, Err: err})
	}
	return results, nil
}

// interp is one run's thread, with load() reading the add-on's scripts/ files only.
type interp struct {
	thread  *starlark.Thread
	files   map[string]string
	modules map[string]*module
	timer   *time.Timer
}

type module struct {
	globals starlark.StringDict
	err     error
}

func newInterp(files map[string]string, out io.Writer) *interp {
	in := &interp{files: files, modules: map[string]*module{}}
	in.thread = &starlark.Thread{
		Name: "addon",
		Load: func(_ *starlark.Thread, name string) (starlark.StringDict, error) { return in.load("scripts/" + name) },
		Print: func(_ *starlark.Thread, msg string) {
			if out != nil {
				fmt.Fprintln(out, msg)
			}
		},
	}
	in.thread.SetMaxExecutionSteps(MaxSteps)
	in.timer = time.AfterFunc(Timeout, func() { in.thread.Cancel(fmt.Sprintf("timed out after %s", Timeout)) })
	return in
}

func (in *interp) stop() { in.timer.Stop() }

func (in *interp) load(path string) (starlark.StringDict, error) {
	name, ok := strings.CutPrefix(path, "scripts/")
	if !ok || !ScriptName.MatchString(name) {
		return nil, fmt.Errorf("cannot load %q: only files of the add-on's scripts/ directory load", strings.TrimPrefix(path, "scripts/"))
	}
	if m, ok := in.modules[path]; ok {
		if m == nil {
			return nil, fmt.Errorf("cannot load %s: it loads itself", path)
		}
		return m.globals, m.err
	}
	src, ok := in.files[path]
	if !ok {
		return nil, fmt.Errorf("cannot load %s: no such file", path)
	}
	in.modules[path] = nil
	globals, err := starlark.ExecFileOptions(fileOptions, in.thread, path, src, in.predeclared())
	in.modules[path] = &module{globals, err}
	return globals, err
}

func (in *interp) predeclared() starlark.StringDict {
	return starlark.StringDict{
		"json": starjson.Module,
		"data": starlark.NewBuiltin("data", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var name string
			if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &name); err != nil {
				return nil, err
			}
			text, ok := in.files["data/"+name]
			if !ok || !DataName.MatchString(name) {
				return nil, fmt.Errorf("data: no file %q in the add-on's data/ directory", name)
			}
			return starlark.String(text), nil
		}),
		"socket":  actionBuiltin("socket", "name", "data"),
		"expect":  actionBuiltin("expect", "contains"),
		"signal":  actionBuiltin("signal", "name"),
		"restart": actionBuiltin("restart"),
		"log":     actionBuiltin("log", "message"),
	}
}

var actionConstructor = starlark.String("action")

// actionBuiltin builds an action from string arguments: an action(action=..., ...) struct, so tests compare them with ==.
func actionBuiltin(kind string, params ...string) *starlark.Builtin {
	return starlark.NewBuiltin(kind, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		vals := make([]string, len(params))
		pairs := make([]any, 0, 2*len(params))
		for i, p := range params {
			pairs = append(pairs, p, &vals[i])
		}
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, pairs...); err != nil {
			return nil, err
		}
		d := starlark.StringDict{"action": starlark.String(kind)}
		for i, p := range params {
			d[p] = starlark.String(vals[i])
		}
		return starlarkstruct.FromStringDict(actionConstructor, d), nil
	})
}

func decodeJSON(raw json.RawMessage) (starlark.Value, error) {
	if len(raw) == 0 {
		return starlark.None, nil
	}
	return starlark.Call(&starlark.Thread{}, starjson.Module.Members["decode"], starlark.Tuple{starlark.String(raw)}, nil)
}

func scriptError(err error) error {
	var ee *starlark.EvalError
	if errors.As(err, &ee) {
		msg := ee.Msg
		for i := len(ee.CallStack) - 1; i >= 0; i-- {
			if pos := ee.CallStack[i].Pos; pos.Filename() != "<builtin>" {
				msg = fmt.Sprintf("%s: %s", pos, ee.Msg)
				break
			}
		}
		return &Error{Msg: msg}
	}
	return &Error{Msg: err.Error()}
}

func renderAnswer(v starlark.Value) (Answer, error) {
	d, ok := v.(*starlark.Dict)
	if !ok {
		return Answer{}, fmt.Errorf("%s, not a dict", v.Type())
	}
	a := Answer{Files: map[string]string{}}
	for _, item := range d.Items() {
		switch key, _ := starlark.AsString(item[0]); key {
		case "files":
			files, ok := item[1].(*starlark.Dict)
			if !ok {
				return Answer{}, errors.New(`"files" that is not a dict`)
			}
			for _, f := range files.Items() {
				name, ok1 := starlark.AsString(f[0])
				text, ok2 := starlark.AsString(f[1])
				if !ok1 || !ok2 {
					return Answer{}, errors.New(`"files" that is not a dict of strings`)
				}
				if !FileName.MatchString(name) {
					return Answer{}, fmt.Errorf("file name %q (letters, digits, _, . and -, at most 64)", name)
				}
				a.Files[name] = text
			}
		case "errors":
			list, ok := item[1].(*starlark.List)
			if !ok {
				return Answer{}, errors.New(`"errors" that is not a list`)
			}
			for i := range list.Len() {
				e, ok := list.Index(i).(*starlark.Dict)
				if !ok {
					return Answer{}, errors.New(`an error that is not a dict`)
				}
				var fe FieldError
				for _, kv := range e.Items() {
					k, _ := starlark.AsString(kv[0])
					s, ok := starlark.AsString(kv[1])
					switch {
					case k == "path" && ok:
						fe.Path = s
					case k == "message" && ok:
						fe.Message = s
					default:
						return Answer{}, fmt.Errorf("an error with %s", kv[0])
					}
				}
				if fe.Message == "" || fe.Path != "" && !strings.HasPrefix(fe.Path, "/") {
					return Answer{}, errors.New(`an error without a "message", or whose "path" is not a JSON Pointer`)
				}
				a.Errors = append(a.Errors, fe)
			}
		default:
			return Answer{}, fmt.Errorf("unknown key %s", item[0])
		}
	}
	return a, nil
}

func actionsOf(v starlark.Value) ([]Action, error) {
	if v == starlark.None {
		return nil, nil
	}
	list, ok := v.(*starlark.List)
	if !ok {
		return nil, fmt.Errorf("%s, not a list of actions", v.Type())
	}
	out := []Action{}
	for i := range list.Len() {
		s, ok := list.Index(i).(*starlarkstruct.Struct)
		if !ok || s.Constructor() != actionConstructor {
			return nil, fmt.Errorf("%s, not an action", list.Index(i).Type())
		}
		field := func(name string) string {
			v, _ := s.Attr(name)
			str, _ := starlark.AsString(v)
			return str
		}
		out = append(out, Action{Action: field("action"), Name: field("name"), Data: field("data"), Contains: field("contains"), Message: field("message")})
	}
	return out, nil
}

func size(a Answer) int {
	n := 0
	for k, v := range a.Files {
		n += len(k) + len(v)
	}
	for _, e := range a.Errors {
		n += len(e.Path) + len(e.Message)
	}
	for _, x := range a.Actions {
		n += len(x.Name) + len(x.Data) + len(x.Contains) + len(x.Message)
	}
	return n
}

// MaxRequest bounds a request: the add-on's script and data files with the job's inputs.
const MaxRequest = 32 << 20
