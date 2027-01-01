package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of add-on script findings.
const (
	addonsScriptFailed  msg.Key = "render.addons.scriptFailed"
	addonsScriptMessage msg.Key = "render.addons.scriptMessage"
)

// addonScriptContext is what an add-on's scripts get as ctx: its settings, its ports with their descriptors, the
// certificates and secrets it is given with their container paths, and the add-on itself.
func addonScriptContext(declaration json.RawMessage, m *addon.Manifest, a addonEntry, settings map[string]any, env map[string]string, certPaths map[string]map[string]string, secretPaths map[string]string) ([]byte, error) {
	type port struct {
		Name     string   `json:"name"`
		Protocol string   `json:"protocol"`
		Port     int      `json:"port"`
		LastPort int      `json:"lastPort,omitempty"`
		Listen   []string `json:"listen"`
		FD       string   `json:"fd"`
	}
	type certificate struct {
		ID    string            `json:"id"`
		Files map[string]string `json:"files"`
	}
	ports := []port{}
	for _, p := range a.Ports {
		ports = append(ports, port{p.Name, p.Protocol, p.Port, p.LastPort, p.Listen, env["ANDARU_PORT_"+strings.ToUpper(p.Name)]})
	}
	certificates := []certificate{}
	for _, id := range slices.Sorted(maps.Keys(certPaths)) {
		certificates = append(certificates, certificate{id, certPaths[id]})
	}
	type secret struct {
		Secret string `json:"secret"`
		File   string `json:"file"`
	}
	secrets := []secret{}
	for _, name := range slices.Sorted(maps.Keys(secretPaths)) {
		secrets = append(secrets, secret{name, secretPaths[name]})
	}
	ctx := map[string]any{
		"settings":     settings,
		"secrets":      secrets,
		"ports":        ports,
		"certificates": certificates,
		"addon":        map[string]string{"id": m.ID, "slug": m.Slug, "version": m.Version},
	}
	if m.PfBlockerNGAccess != nil {
		settings, err := pfblockerng.Read(declaration)
		if err != nil {
			return nil, err
		}
		appsec, captcha, deny := false, false, false
		processing := 100 * time.Millisecond
		if settings != nil && settings.CrowdSec() && settings.IPSettings.HAProxy {
			c := settings.IPSettings.CrowdSec
			if a := c.AppSec; a != nil {
				appsec, deny = true, a.FailureAction == "deny"
				timeout := 500 * time.Millisecond
				if configured, err := time.ParseDuration(a.Timeout); err == nil {
					timeout = configured
				}
				processing = max(timeout+250*time.Millisecond, 500*time.Millisecond)
			}
			if c.Captcha != nil {
				captcha = true
				// Core may wait up to three seconds for the CAPTCHA provider.
				processing = max(processing, 250*time.Millisecond) + 3*time.Second
			}
		}
		ctx["pfblockerng"] = map[string]any{"pages": addonSPOAPagesDir, "appsec": appsec, "captcha": captcha,
			"denyOnError": deny, "processingMillis": processing.Milliseconds()}
	}
	return json.Marshal(ctx)
}

// addonScripts runs the add-on's render, if it has one, and returns its files, beside the settings files already
// rendered (taken), and the bundle its handlers run on, if it has any. A script error is a finding at its settings
// path; a failure, one at the add-on. ok is false when either blocks the apply.
func (r *renderer) addonScripts(basePath string, m *addon.Manifest, a addonEntry, settings map[string]any, env map[string]string,
	certPaths map[string]map[string]string, secretPaths map[string]string, taken []renderedAddonSecret) (files []renderedAddonSecret, bundle []byte, ok bool) {
	failed := func(err error) ([]renderedAddonSecret, []byte, bool) {
		r.find("error", "ADDON_SCRIPT_FAILED", basePath, msg.New(addonsScriptFailed).With(map[string]any{"name": m.Name, "error": err.Error()}))
		return nil, nil, false
	}
	ctx, err := addonScriptContext(r.In.Declaration, m, a, settings, env, certPaths, secretPaths)
	if err != nil {
		return failed(err)
	}
	if m.Scripts.Render != "" {
		if r.In.Script == nil {
			return failed(errors.New("add-on scripts cannot run here"))
		}
		answer, err := r.In.Script(m.Slug, addonscript.Request{Job: addonscript.JobRender, Entry: m.Scripts.Render, Files: m.ScriptFiles(), Context: ctx})
		if err != nil {
			return failed(err)
		}
		resolved := 0 // the messages, resolved, stay within what the answer itself may hold
		for _, e := range answer.Errors {
			if !addonscript.JSONPointer.MatchString(e.Path) {
				return failed(fmt.Errorf("it returned an error at %q, which is not a JSON Pointer", e.Path))
			}
			text, err := m.Message(e.Message, e.Args)
			if err != nil {
				return failed(err)
			}
			texts := m.MessageTexts(e.Message)
			resolved += len(text)
			for _, v := range texts {
				resolved += len(v)
			}
			if resolved > addonscript.MaxOutput {
				return failed(fmt.Errorf("its messages come to more than %d bytes", addonscript.MaxOutput))
			}
			args := e.Args
			if args == nil {
				args = map[string]string{} // a map, as the UI takes it, for a message with no placeholders
			}
			// The add-on's own message: its English for logs, and its text in every locale it ships with the script's
			// arguments, for the UI to show in its language.
			r.find("error", "ADDON_SCRIPT_ERROR", basePath+"/settings"+e.Path, msg.New(addonsScriptMessage).With(map[string]any{"detail": text, "texts": texts, "args": args}))
		}
		used := map[string]bool{}
		for _, f := range taken {
			used[path.Base(f.hostPath)] = true
		}
		for _, name := range slices.Sorted(maps.Keys(answer.Files)) {
			if !addonscript.FileName.MatchString(name) || used[name] {
				return failed(fmt.Errorf("it returned file %q, which is not a free settings file name", name))
			}
			files = append(files, renderedAddonSecret{hostPath: addonRuntimeDir + m.Slug + "/settings/" + name, real: answer.Files[name]})
		}
		if len(answer.Errors) > 0 {
			return nil, nil, false
		}
	}
	if len(m.Scripts.Events) == 0 && m.Scripts.Reload == "" {
		return files, nil, true
	}
	bundle, err = json.Marshal(addonscript.Bundle{Scripts: *m.Scripts, Sockets: m.Sockets, Files: m.ScriptFiles(), Context: ctx})
	if err != nil {
		return failed(err)
	}
	return files, bundle, true
}
