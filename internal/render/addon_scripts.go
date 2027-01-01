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

	"golang.org/x/mod/semver"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of add-on script findings.
const (
	addonsScriptFailed          msg.Key = "render.addons.scriptFailed"
	addonsScriptMessage         msg.Key = "render.addons.scriptMessage"
	addonsHAProxyUpdateRequired msg.Key = "render.addons.haproxyUpdateRequired"
)

// addonScriptContext is what an add-on's scripts get as ctx: its settings, its ports with their descriptors, the
// certificates and secrets it is given with their container paths, and the add-on itself.
func addonScriptContext(pfb *pfblockerngAddonOptions, m *addon.Manifest, a addonEntry, settings map[string]any, env map[string]string, certPaths map[string]map[string]string, secretPaths map[string]string) ([]byte, error) {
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
	if pfb != nil {
		ctx["pfblockerng"] = pfb
	}
	return json.Marshal(ctx)
}

type pfblockerngAddonOptions struct {
	Pages            string `json:"pages"`
	AppSec           bool   `json:"appsec"`
	Captcha          bool   `json:"captcha"`
	DenyOnError      bool   `json:"denyOnError"`
	ProcessingMillis int64  `json:"processingMillis"`
}

const (
	spoaAddressProcessingMillis  = 100
	appSecProcessingMarginMillis = 250
	appSecMinProcessingMillis    = 500
	captchaMinProcessingMillis   = 250
	captchaVerificationMillis    = 3000
)

func addonPfBlockerNGOptions(declaration json.RawMessage) (*pfblockerngAddonOptions, error) {
	s, err := pfblockerng.Read(declaration)
	if err != nil {
		return nil, err
	}
	opt := &pfblockerngAddonOptions{Pages: addonSPOAPagesDir, ProcessingMillis: spoaAddressProcessingMillis}
	if s == nil || !s.CrowdSec() || !s.IPSettings.HAProxy {
		return opt, nil
	}
	c := s.IPSettings.CrowdSec
	if a := c.AppSec; a != nil {
		opt.AppSec, opt.DenyOnError = true, a.FailureAction == pfblockerng.AppSecFailureDeny
		timeout, err := time.ParseDuration(a.Timeout)
		if err != nil {
			timeout = pfblockerng.DefaultAppSecTimeout
		}
		opt.ProcessingMillis = max(timeout.Milliseconds()+appSecProcessingMarginMillis, appSecMinProcessingMillis)
	}
	if c.Captcha != nil {
		opt.Captcha = true
		// Core may wait up to three seconds for the CAPTCHA provider.
		opt.ProcessingMillis = max(opt.ProcessingMillis, captchaMinProcessingMillis) + captchaVerificationMillis
	}
	return opt, nil
}

// An older HAProxy renderer only sends a client address, so it cannot ask Core for the HTTP decision.
func haproxyNeedsHTTPUpdate(m *addon.Manifest, settings map[string]any) bool {
	if m.ID != "org.andaru.haproxy" || semver.Compare("v"+m.Version, "v0.1.7") >= 0 {
		return false
	}
	frontends, _ := settings["frontends"].([]any)
	return slices.ContainsFunc(frontends, func(value any) bool {
		frontend, _ := value.(map[string]any)
		kind, _ := frontend["type"].([]any)
		return frontend["pfblockerng"] == true && frontend["shared"] != true && len(kind) != 0 &&
			(kind[0] == "http" || kind[0] == "https")
	})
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
	var pfb *pfblockerngAddonOptions
	if m.PfBlockerNGAccess != nil {
		var err error
		pfb, err = addonPfBlockerNGOptions(r.In.Declaration)
		if err != nil {
			return failed(err)
		}
		if (pfb.AppSec || pfb.Captcha) && haproxyNeedsHTTPUpdate(m, settings) {
			r.find("error", "ADDON_HAPROXY_UPDATE_REQUIRED", basePath, msg.New(addonsHAProxyUpdateRequired))
			return nil, nil, false
		}
	}
	ctx, err := addonScriptContext(pfb, m, a, settings, env, certPaths, secretPaths)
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
