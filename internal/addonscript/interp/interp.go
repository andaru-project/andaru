// Package interp is the Starlark interpreter of add-on scripts. It has no filesystem, network, clock or environment.
// Only andaru-addon-script, in its sandbox, and andaru-addon-lint link it; never the engine.
package interp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	starjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"
)

var fileOptions = &syntax.FileOptions{Set: true, TopLevelControl: true}

// Run runs one job with the production limits. print() writes to out, which may be nil.
func Run(req addonscript.Request, out io.Writer) (addonscript.Answer, error) {
	fn, ok := addonscript.Functions[req.Job]
	if !ok {
		return addonscript.Answer{}, fmt.Errorf("unknown job %q", req.Job)
	}
	var args starlark.Tuple
	ctx, err := decodeJSON(req.Context)
	if err != nil {
		return addonscript.Answer{}, fmt.Errorf("context: %w", err)
	}
	args = append(args, ctx)
	if req.Job == addonscript.JobEvent {
		event, err := decodeJSON(req.Event)
		if err != nil {
			return addonscript.Answer{}, fmt.Errorf("event: %w", err)
		}
		args = append(args, starlark.String(req.Topic), event)
	}
	in := newInterp(req.Files, out)
	defer in.stop()
	globals, err := in.load(req.Entry)
	if err != nil {
		return addonscript.Answer{}, scriptError(err)
	}
	f, ok := globals[fn].(starlark.Callable)
	if !ok {
		return addonscript.Answer{}, &addonscript.Error{Msg: fmt.Sprintf("%s defines no function %s", req.Entry, fn)}
	}
	v, err := starlark.Call(in.thread, f, args, nil)
	if err != nil {
		return addonscript.Answer{}, scriptError(err)
	}
	var a addonscript.Answer
	if req.Job == addonscript.JobRender {
		a, err = renderAnswer(v)
	} else {
		a.Actions, err = actionsOf(v)
	}
	if err != nil {
		return addonscript.Answer{}, &addonscript.Error{Msg: fmt.Sprintf("%s: %s returned %v", req.Entry, fn, err)}
	}
	if err := check(a); err != nil {
		return addonscript.Answer{}, &addonscript.Error{Msg: fmt.Sprintf("%s: %s returned %v", req.Entry, fn, err)}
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
	in.thread.SetMaxExecutionSteps(addonscript.MaxSteps)
	in.timer = time.AfterFunc(addonscript.Timeout, func() { in.thread.Cancel(fmt.Sprintf("timed out after %s", addonscript.Timeout)) })
	return in
}

func (in *interp) stop() { in.timer.Stop() }

func (in *interp) load(path string) (starlark.StringDict, error) {
	name, ok := strings.CutPrefix(path, "scripts/")
	if !ok || !addon.ScriptFileName.MatchString(name) {
		return nil, fmt.Errorf("cannot load %q: only files of the add-on's scripts/ directory load", name)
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
			if !ok || !addon.DataFileName.MatchString(name) {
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
		return &addonscript.Error{Msg: msg}
	}
	return &addonscript.Error{Msg: err.Error()}
}

func renderAnswer(v starlark.Value) (addonscript.Answer, error) {
	d, ok := v.(*starlark.Dict)
	if !ok {
		return addonscript.Answer{}, fmt.Errorf("%s, not a dict", v.Type())
	}
	a := addonscript.Answer{Files: map[string]string{}}
	for _, item := range d.Items() {
		rawKey, value := item[0], item[1]
		switch key, _ := starlark.AsString(rawKey); key {
		case "files":
			files, ok := value.(*starlark.Dict)
			if !ok {
				return addonscript.Answer{}, errors.New(`"files" that is not a dict`)
			}
			for _, f := range files.Items() {
				name, ok1 := starlark.AsString(f[0])
				text, ok2 := starlark.AsString(f[1])
				if !ok1 || !ok2 {
					return addonscript.Answer{}, errors.New(`"files" that is not a dict of strings`)
				}
				if !addonscript.FileName.MatchString(name) {
					return addonscript.Answer{}, fmt.Errorf("file name %q (letters, digits, _, . and -, at most 64)", name)
				}
				a.Files[name] = text
			}
		case "errors":
			list, ok := value.(*starlark.List)
			if !ok {
				return addonscript.Answer{}, errors.New(`"errors" that is not a list`)
			}
			for i := range list.Len() {
				e, ok := list.Index(i).(*starlark.Dict)
				if !ok {
					return addonscript.Answer{}, errors.New(`an error that is not a dict`)
				}
				var fe addonscript.FieldError
				for _, kv := range e.Items() {
					rawField, value := kv[0], kv[1]
					field, _ := starlark.AsString(rawField)
					s, ok := starlark.AsString(value)
					switch {
					case field == "path" && ok:
						fe.Path = s
					case field == "message":
						m, err := messageOf(value)
						if err != nil {
							return addonscript.Answer{}, err
						}
						fe.Message, fe.Args = m.key, m.args
					default:
						return addonscript.Answer{}, fmt.Errorf("an error with %s", rawField)
					}
				}
				if fe.Message == "" || !addonscript.JSONPointer.MatchString(fe.Path) {
					return addonscript.Answer{}, errors.New(`an error without a "message", or whose "path" is not a JSON Pointer`)
				}
				a.Errors = append(a.Errors, fe)
			}
		default:
			return addonscript.Answer{}, fmt.Errorf("unknown key %s", rawKey)
		}
	}
	return a, nil
}

type message struct {
	key  string
	args map[string]string
}

// messageOf reads an error's message: {"i18n": key, "args": {name: value}}, never English, so it can be translated.
// A value is a string or an integer, written into the text as it is.
func messageOf(v starlark.Value) (message, error) {
	bad := fmt.Errorf(`an error whose "message" is not {"i18n": key, "args": {...}}`)
	d, ok := v.(*starlark.Dict)
	if !ok {
		return message{}, bad
	}
	var m message
	for _, kv := range d.Items() {
		rawKey, value := kv[0], kv[1]
		switch key, _ := starlark.AsString(rawKey); key {
		case "i18n":
			s, ok := starlark.AsString(value)
			if !ok || !strings.HasPrefix(s, addon.MessagesPrefix) {
				return message{}, fmt.Errorf(`an error whose message key is not a string starting with %q`, addon.MessagesPrefix)
			}
			m.key = s
		case "args":
			args, ok := value.(*starlark.Dict)
			if !ok {
				return message{}, bad
			}
			m.args = map[string]string{}
			for _, a := range args.Items() {
				name, ok := starlark.AsString(a[0])
				if !ok {
					return message{}, bad
				}
				switch val := a[1].(type) {
				case starlark.String:
					m.args[name] = string(val)
				case starlark.Int:
					m.args[name] = val.String()
				default:
					return message{}, fmt.Errorf("an error whose message argument %s is a %s, not a string or an integer", name, val.Type())
				}
			}
		default:
			return message{}, bad
		}
	}
	if m.key == "" {
		return message{}, bad
	}
	return m, nil
}

func actionsOf(v starlark.Value) ([]addonscript.Action, error) {
	if v == starlark.None {
		return nil, nil
	}
	list, ok := v.(*starlark.List)
	if !ok {
		return nil, fmt.Errorf("%s, not a list of actions", v.Type())
	}
	out := []addonscript.Action{}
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
		out = append(out, addonscript.Action{Action: field("action"), Name: field("name"), Data: field("data"), Contains: field("contains"), Message: field("message")})
	}
	return out, nil
}

// recordCost is what each file, error and action counts toward MaxOutput beside its text: its JSON framing, so the
// encoded answer stays within six bytes per counted byte.
const recordCost = 64

// check refuses an answer over MaxOutput, or with text that is not UTF-8, which JSON would change.
func check(a addonscript.Answer) error {
	var texts []string
	for k, v := range a.Files {
		texts = append(texts, k, v)
	}
	for _, e := range a.Errors {
		texts = append(texts, e.Path, e.Message)
		for name, v := range e.Args {
			texts = append(texts, name, v)
		}
	}
	for _, x := range a.Actions {
		texts = append(texts, x.Action, x.Name, x.Data, x.Contains, x.Message)
	}
	n := recordCost * (len(a.Files) + len(a.Errors) + len(a.Actions))
	for _, t := range texts {
		if !utf8.ValidString(t) {
			return fmt.Errorf("text that is not UTF-8: %q", t[:min(len(t), 40)])
		}
		n += len(t)
	}
	if n > addonscript.MaxOutput {
		return fmt.Errorf("more than %d bytes", addonscript.MaxOutput)
	}
	return nil
}
