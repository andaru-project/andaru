package pfblockerng

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

const (
	checkFailed    msg.Key = "pfblockerng.checkFailed"
	checkTimedOut  msg.Key = "pfblockerng.checkTimedOut"
	countryUnknown msg.Key = "pfblockerng.countryUnknown"
	nameReserved   msg.Key = "pfblockerng.nameReserved"
	refused        msg.Key = "pfblockerng.refused"
	scriptFails    msg.Key = "pfblockerng.scriptFails"
	scriptMissing  msg.Key = "pfblockerng.scriptMissing"

	basicAndAuthorization msg.Key = "pfblockerng.check.basicAndAuthorization"
	characters            msg.Key = "pfblockerng.check.characters"
	credentialsInMirror   msg.Key = "pfblockerng.check.credentialsInMirror"
	credentialsInSource   msg.Key = "pfblockerng.check.credentialsInSource"
	crowdsecURL           msg.Key = "pfblockerng.check.crowdsecURL"
	fieldInHost           msg.Key = "pfblockerng.check.fieldInHost"
	headerName            msg.Key = "pfblockerng.check.headerName"
	headerReserved        msg.Key = "pfblockerng.check.headerReserved"
	headerTwice           msg.Key = "pfblockerng.check.headerTwice"
	headerValue           msg.Key = "pfblockerng.check.headerValue"
	headersNeedHTTP       msg.Key = "pfblockerng.check.headersNeedHTTP"
	keyPlaceholder        msg.Key = "pfblockerng.check.keyPlaceholder"
	licenseKey            msg.Key = "pfblockerng.check.licenseKey"
	localSource           msg.Key = "pfblockerng.check.localSource"
	proxyURL              msg.Key = "pfblockerng.check.proxy"
	schemeRequired        msg.Key = "pfblockerng.check.schemeRequired"
	sourceRequired        msg.Key = "pfblockerng.check.sourceRequired"
	lookupFrequency       msg.Key = "pfblockerng.check.lookupFrequency"
	twice                 msg.Key = "pfblockerng.check.twice"
	typedAsNumber         msg.Key = "pfblockerng.check.typedAsNumber"
	typedExemptSize       msg.Key = "pfblockerng.check.typedExemptSize"
	typedDNSLine          msg.Key = "pfblockerng.check.typedDNSLine"
	typedNoAAAA           msg.Key = "pfblockerng.check.typedNoAaaa"
	typedNoAAAALine       msg.Key = "pfblockerng.check.typedNoAaaaLine"
	typedRegex            msg.Key = "pfblockerng.check.typedRegex"
	typedRegexLong        msg.Key = "pfblockerng.check.typedRegexLong"
	typedLine             msg.Key = "pfblockerng.check.typedLine"
	typedOtherFamily      msg.Key = "pfblockerng.check.typedOtherFamily"
	unknownCredentials    msg.Key = "pfblockerng.check.unknownCredentials"
)

// checks are the texts of the codes of Core's check that a saved configuration can still end with, but those that problem
// fills in.
var checks = map[string]*msg.Error{
	"api_key_placeholder":       msg.New(keyPlaceholder),
	"authorization_and_basic":   msg.New(basicAndAuthorization),
	"credential_fields_missing": msg.New(failedCredentials),
	"credential_field_in_host":  msg.New(fieldInHost),
	"credentials_in_url":        msg.New(credentialsInSource),
	"credentials_need_http":     msg.New(headersNeedHTTP),
	"credentials_need_scheme":   msg.New(schemeRequired),
	"duplicate_key":             msg.New(twice),
	"invalid_header_name":       msg.New(headerName),
	"invalid_http_url":          msg.New(crowdsecURL),
	"invalid_proxy_url":         msg.New(proxyURL),
	"local_path":                msg.New(localSource),
	"lookup_frequency":          msg.New(lookupFrequency),
	"no_aaaa_source":            msg.New(typedNoAAAA),
	"pattern_mismatch":          msg.New(characters),
	"reserved_group_name":       msg.New(nameReserved),
	"url_required":              msg.New(sourceRequired),
}

const (
	// SettingsFile is where the settings document is placed for Core.
	SettingsFile = "/run/pfblockerng/settings.json"
	coreProgram  = "/usr/lib/pfblockerng/bin/pfb-core"
	// checkLimit bounds a run of the check, which takes milliseconds, where the caller does not bound it more: a save has 3 s
	// for all it does. maxReport bounds what the check prints.
	checkLimit = 10 * time.Second
	maxReport  = 4 << 20
	// maxErrors bounds what Core says of a failure, and maxEcho each text of its report, which may be the requester's own. More
	// is read of a failure, so that a secret which the limit cuts is found whole.
	maxErrors = 4 << 10
	maxEcho   = 256
)

// Checker runs Core's check of a settings document. The zero value runs the installed program.
type Checker struct {
	Program string // Core
	File    string // the settings in force, as they were placed
	// Countries is the table of countries (ReadCountries).
	Countries string
	limit     time.Duration
}

// Report is what Core says of a declaration's document: its sets, or why it refuses it.
type Report struct {
	Sets     []Set
	Problems []Problem
}

// Set is one of the firewall's sets that Core fills.
type Set struct {
	Name   string
	Family int // 4 or 6
	// List is the ID of the list in it, or "combined:" and the class of the lists it has all of.
	List string
}

// Problem is why Core refuses the document, at a path of the declaration.
type Problem struct {
	Path    string
	Message *msg.Error
}

// Check has Core judge a declaration's document and the administrator's scripts, and looks the codes of countries up; nil
// when the declaration has no list, no CrowdSec that is on, no DNS setting or policy that blocks by itself, and nothing is wrong with what it has. An error is a check that could not be made, as a *msg.Error.
func (c Checker) Check(ctx context.Context, declaration json.RawMessage, secrets map[string]secret.SecretValue) (*Report, error) {
	s, err := section(declaration)
	if err != nil {
		return nil, err
	}
	return c.check(ctx, s, secrets)
}

// SetComparison reports which sets take the same inputs in the two documents.
type SetComparison struct {
	Tables   map[string]bool
	CrowdSec bool
}

// CompareSets checks candidate against the settings file whose inputs the caller has verified. Script names in the
// documents do not establish that the scripts' contents match. Errors leave the comparison unknown and are not relayed.
func (c Checker) CompareSets(ctx context.Context, candidate *Settings, secrets map[string]secret.SecretValue, current []byte) SetComparison {
	inForce, err := fileDocument(current)
	if err != nil {
		return SetComparison{}
	}
	if c.Program == "" {
		c.Program = coreProgram
	}
	if c.limit == 0 {
		c.limit = checkLimit
	}
	doc := encode(candidate.document(values(secrets), DNSOff))
	raw, err := c.run(ctx, doc, []string{inForce}, "--check-settings", "--current-settings", "/dev/fd/3")
	if err != nil {
		return SetComparison{}
	}
	var reply struct {
		Sets []struct {
			Name      string
			Unchanged bool
		}
		CrowdSecUnchanged bool
	}
	if json.Unmarshal(raw, &reply) != nil {
		return SetComparison{}
	}
	unchanged := make(map[string]bool)
	for _, set := range reply.Sets {
		if set.Unchanged {
			unchanged[set.Name] = true
		}
	}
	return SetComparison{Tables: unchanged, CrowdSec: reply.CrowdSecUnchanged}
}

// Line is why Core refuses a line of a Custom Source.
type Line struct {
	Line   int        `json:"line"`
	Reason *msg.Error `json:"reason"`
}

// CustomSource is a Custom Source with the text given, of the family ipv4, ipv6 or dns. Only one of dns has a content, and it
// must have one; ok is false for another family or content.
func CustomSource(id, family, content, text string) (f Feed, ok bool) {
	f = Feed{ID: id, Name: "check", Family: family, Kind: customSource, State: feedEnabled, Content: content, Text: text}
	switch family {
	case "ipv4", "ipv6":
		f.Update = &Update{Every: "daily"} // without one, Core refuses a text with a name to look up before it reads the lines
		return f, content == ""
	case StatusFamilyDNS:
		f.Family = familyDNS
		return f, slices.Contains([]string{"domains", "regex", "tlds"}, content)
	}
	return f, false
}

// Lines are the lines of a Custom Source that a save of it would be refused for, when the lists with the IDs given hold it.
// saved is the saved declaration, which says what those lists and the settings are.
func (c Checker) Lines(ctx context.Context, saved json.RawMessage, feed Feed, lists []string) ([]Line, error) {
	whole, err := section(saved)
	if err != nil {
		return nil, err
	}
	s, err := section(json.RawMessage("{}"))
	if err != nil {
		return nil, err
	}
	path := "/pfblockerng/ipFeeds/0/text"
	if feed.Family == familyDNS {
		path, s.DNSFeeds, s.DNSSettings.ShortRegex = "/pfblockerng/dnsFeeds/0/text", []Feed{feed}, whole.DNSSettings.ShortRegex
	} else {
		s.IPFeeds = []Feed{feed}
	}
	for _, l := range whole.IPLists {
		if l.Family == feed.Family && slices.Contains(lists, l.ID) {
			l.Entries = []Entry{{Kind: "feed", Ref: feed.ID, Enabled: true}}
			s.IPLists = append(s.IPLists, l)
		}
	}
	for _, l := range whole.DNSLists {
		if feed.Family != familyDNS || !slices.Contains(lists, l.ID) {
			continue
		}
		entry := DNSEntry{Kind: "feed", Ref: feed.ID, Enabled: true, Action: DNSDeny}
		if i := slices.IndexFunc(l.Entries, func(e DNSEntry) bool { return e.Kind == "feed" && e.Ref == feed.ID }); i >= 0 {
			entry = l.Entries[i]
		}
		l.Entries = []DNSEntry{entry}
		s.DNSLists = append(s.DNSLists, l)
	}
	report, err := c.check(ctx, s, nil)
	out := []Line{}
	if err != nil || report == nil {
		return out, err
	}
	for _, p := range report.Problems {
		if line, _ := p.Message.Params["line"].(int); p.Path == path && line > 0 {
			out = append(out, Line{line, p.Message})
		}
	}
	return out, nil
}

func (c Checker) check(ctx context.Context, s *Settings, secrets map[string]secret.SecretValue) (*Report, error) {
	var err error
	countries := c.unknownCountries(ctx, s)
	judged := len(s.feeds())+len(s.IPLists)+len(s.DNSLists) > 0 || s.BlocksByItself() || s.CrowdSec() // by Core, which has nothing to say of the other settings alone
	if !judged && len(s.Scripts)+len(s.Hooks)+len(countries) == 0 {
		return nil, nil
	}
	if c.Program == "" {
		c.Program = coreProgram
	}
	if c.File == "" {
		c.File = SettingsFile
	}
	if c.limit == 0 {
		c.limit = checkLimit
	}
	var used []secret.SecretValue
	for _, ref := range s.Refs() {
		used = append(used, secrets[ref.Secret])
	}
	forms := redact.DataForms(used)
	// What Core says may be the requester's own text, who reads the answer: only a whole form of a secret is hidden.
	say := func(text string, limit int) string {
		if text = redact.Data(text, forms); len(text) > limit {
			text = strings.ToValidUTF8(text[:limit], "") + redact.Ellipsis
		}
		return text
	}
	failed := func(err error) (*Report, error) {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, msg.New(checkTimedOut)
		}
		return nil, msg.Wrap(checkFailed, errors.New(say(err.Error(), maxErrors)))
	}
	r := &Report{}
	if r.Problems, err = c.scripts(ctx, s.Scripts, listScripts, say); err != nil {
		return failed(err)
	}
	var hooks []Script
	for _, h := range s.Hooks {
		hooks = append(hooks, Script{Name: h.Name, Content: h.Content + hookShim})
	}
	problems, err := c.scripts(ctx, hooks, hookScripts, say)
	if err != nil {
		return failed(err)
	}
	r.Problems = append(append(r.Problems, problems...), countries...)
	if !judged {
		if len(r.Problems) == 0 {
			return nil, nil
		}
		return r, nil
	}
	document := encode(s.document(values(secrets), DNSOff))
	var answer struct {
		FieldErrors []struct {
			Field, Message, Code string
			Params               map[string]any
		}
		Faults []string
		Sets   []struct{ Name, Family, Resource string }
	}
	inForce, err := c.inForce()
	if err != nil {
		return failed(err)
	}
	names := []string{}
	for _, own := range s.Scripts {
		names = append(names, own.Name)
	}
	// Core's check knows pfBlockerNG's own scripts of the image only, and Core may use a newer catalog, whose feeds have others. One that
	// Core lacks fails in its feed's Update, which says so.
	for _, f := range s.feeds() {
		if strings.HasPrefix(f.Script, "ip_pre_pfB_") || strings.HasPrefix(f.Script, "dnsbl_pre_pfB_") {
			names = append(names, f.Script)
		}
	}
	raw, err := c.judge(ctx, document, inForce, names)
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 2 && inForce != "{}" {
		// Core may no longer read what an older one placed. Then the whole document is judged as new.
		raw, err = c.judge(ctx, document, "{}", names)
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 {
		err = nil // the report says what is wrong
	}
	if err == nil {
		err = json.Unmarshal(raw, &answer)
	}
	if err != nil {
		return failed(err)
	}
	for _, e := range answer.FieldErrors {
		path := s.path(e.Field)
		name, named := e.Params["header"].(string)
		name = say(name, maxEcho)
		script, missing := e.Params["script"].(string)
		set, unknown := e.Params["set"].(string)
		line, _ := e.Params["line"].(float64)
		value, _ := e.Params["value"].(string)
		if name, ok := e.Params["header"].(string); ok || e.Code == "invalid_header_name" {
			path = s.header(path, e.Code, name)
		}
		of := map[string]any{"line": int(line), "value": say(value, maxEcho)} // a line of a Custom Source
		m := checks[e.Code]
		switch {
		case strings.HasSuffix(path, "/maxmind/licenseKey"):
			m = msg.New(licenseKey)
		case e.Code == "credentials_in_url" && strings.Contains(path, "/mirrors/"): // no set of credentials goes with a mirror
			m = msg.New(credentialsInMirror)
		case e.Code == "reserved_value" && strings.HasSuffix(path, "/name"):
			m = msg.New(nameReserved)
		case e.Code == "invalid_header_value" && named:
			m = msg.New(headerValue).With(map[string]any{"header": name})
		case e.Code == "repeated_header" && named:
			m = msg.New(headerTwice).With(map[string]any{"header": name})
		case e.Code == "reserved_header" && named:
			m = msg.New(headerReserved).With(map[string]any{"header": name})
		case e.Code == "unknown_list_script" && missing:
			m = msg.New(scriptMissing).With(map[string]any{"script": say(script, maxEcho)})
		case e.Code == "unknown_credential_set" && unknown:
			m = msg.New(unknownCredentials).With(map[string]any{"set": say(set, maxEcho)})
		case e.Code == "typed_regex" && line > 0:
			detail, _ := e.Params["detail"].(string)
			m = msg.New(typedRegex).With(map[string]any{"line": int(line), "detail": say(detail, maxEcho)})
		case e.Code == "typed_regex_too_long" && line > 0:
			longest, _ := e.Params["max"].(float64)
			m = msg.New(typedRegexLong).With(map[string]any{"line": int(line), "max": int(longest)})
		case e.Code == "no_aaaa_line" && line > 0:
			m = msg.New(typedNoAAAALine).With(of)
		case e.Code == "typed_line" && line > 0 && strings.HasPrefix(path, "/pfblockerng/dnsFeeds/"):
			m = msg.New(typedDNSLine).With(of)
		case e.Code == "typed_line" && line > 0:
			m = msg.New(typedLine).With(of)
		case e.Code == "typed_other_family" && line > 0:
			m = msg.New(typedOtherFamily).With(of)
		case e.Code == "typed_as_number" && line > 0:
			m = msg.New(typedAsNumber).With(of)
		case e.Code == "typed_exempt_size" && line > 0:
			widest, _ := e.Params["min"].(float64)
			narrowest, _ := e.Params["max"].(float64)
			of["min"], of["max"] = int(widest), int(narrowest)
			m = msg.New(typedExemptSize).With(of)
		case m == nil:
			m = msg.Wrap(refused, errors.New(say(e.Message, maxEcho)))
		}
		r.Problems = append(r.Problems, Problem{path, m})
	}
	for _, fault := range answer.Faults {
		r.Problems = append(r.Problems, Problem{"/pfblockerng", msg.Wrap(refused, errors.New(say(fault, maxEcho)))})
	}
	if len(r.Problems) > 0 {
		return r, nil
	}
	if !s.on() {
		return nil, nil
	}
	for _, set := range answer.Sets {
		out := Set{Name: set.Name, Family: 4}
		if set.Family == "ipv6" {
			out.Family = 6
		}
		parts := strings.Split(set.Resource, "/")
		if len(parts) != 3 {
			return failed(fmt.Errorf("unknown resource %q", set.Resource))
		}
		switch parts[0] {
		case "ip-set":
			i := slices.IndexFunc(s.IPLists, func(l IPList) bool { return l.Name == parts[1] && l.Family == set.Family })
			if i < 0 {
				return failed(fmt.Errorf("unknown resource %q", set.Resource))
			}
			out.List = s.IPLists[i].ID
		case "ip-aggregate":
			out.List = "combined:" + parts[1]
		default:
			return failed(fmt.Errorf("unknown resource %q", set.Resource))
		}
		r.Sets = append(r.Sets, out)
	}
	// Core names no set for a list whose name is that of a combined one's set, and says nothing else of it.
	for i, l := range s.IPLists {
		if l.HasSet() && !slices.ContainsFunc(r.Sets, func(set Set) bool { return set.List == l.ID }) {
			r.Problems = append(r.Problems, Problem{fmt.Sprintf("/pfblockerng/ipLists/%d/name", i), msg.New(nameReserved)})
		}
	}
	return r, nil
}

// unknownCountries are the codes that the table of countries lacks: Core takes any code, and finds no data for it in each
// Update. A table that does not read refuses none.
func (c Checker) unknownCountries(ctx context.Context, s *Settings) (out []Problem) {
	codes := map[string]string{} // by their paths
	for i, l := range s.IPLists {
		for j, e := range l.Entries {
			if e.Kind == "country" {
				codes[fmt.Sprintf("/pfblockerng/ipLists/%d/entries/%d/ref", i, j)] = e.Ref
			}
		}
	}
	for i, code := range s.IPSettings.Reputation.ExcludedCountries {
		codes[fmt.Sprintf("/pfblockerng/ipSettings/reputation/excludedCountries/%d", i)] = code
	}
	if len(codes) == 0 {
		return nil
	}
	table, err := ReadCountries(cmp.Or(c.Countries, CountriesFile))
	if err != nil {
		slog.WarnContext(ctx, "the countries of pfBlockerNG's lists were not checked", "error", err)
		return nil
	}
	for _, path := range sortedKeys(codes) {
		if !slices.ContainsFunc(table, func(known Country) bool { return known.Code == codes[path] }) {
			out = append(out, Problem{path, msg.New(countryUnknown).With(map[string]any{"code": codes[path]})})
		}
	}
	return out
}

// inForce is the document in force, in the form the check takes it: {} when there is none.
func (c Checker) inForce() (string, error) {
	raw, err := os.ReadFile(c.File)
	if errors.Is(err, os.ErrNotExist) {
		return "{}", nil
	} else if err != nil {
		return "", err
	}
	doc, err := fileDocument(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", c.File, err)
	}
	return doc, nil
}

func fileDocument(raw []byte) (string, error) {
	var file struct {
		Projections map[string]struct {
			Values json.RawMessage `json:"values"`
		} `json:"projections"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return "", err
	}
	doc := map[string]json.RawMessage{}
	for id, p := range file.Projections {
		doc[id] = p.Values
	}
	return encode(doc), nil
}

// shipped are the scripts that come with Core, by their file names.
func (c Checker) shipped() (map[string]string, error) {
	b, err := readBundle(filepath.Join(filepath.Dir(c.Program), "../share", filepath.Base(BundleFile)))
	return b.Scripts, err
}

// ownKind is a kind of the administrator's own scripts: list scripts or hooks.
type ownKind struct {
	field string // of the section
	call  string // the function Core calls
	// shipped says that the scripts may load those that come with Core.
	shipped bool
}

var (
	listScripts = ownKind{"scripts", "transform", true}
	hookScripts = ownKind{"hooks", "hook", false}
)

// hookShim ends each hook that is checked. Core gives a hook http, which reaches the network, and the check runs as the
// engine, which is root: here it is nothing, so a hook that uses it at its top level, which Core would run as its own user,
// does not load. A hook that names its own http does not load either.
// shortcut: such a hook is refused although Core would run it; Core's check of a hook, if it gets one, replaces this.
const hookShim = "\nhttp = None\n"

// scripts has Core load the administrator's scripts as an Update does, without calling them: Core has no check of its own
// for one, and would find a mistake at the download only, or for a hook in the log only.
func (c Checker) scripts(ctx context.Context, scripts []Script, kind ownKind, say func(string, int) string) ([]Problem, error) {
	var out []Problem
	if len(scripts) == 0 {
		return nil, nil
	}
	dir, err := os.MkdirTemp("", "pfb-scripts-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	files := map[string]string{}
	if kind.shipped {
		shipped, err := c.shipped()
		if err != nil {
			return nil, err
		}
		maps.Copy(files, shipped)
	}
	for _, s := range scripts { // none has the name of a shipped one, which the configuration refuses
		files[s.Name] = s.Content
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.limit)
	defer cancel()
	// All at once, as a save has little time; each alone only to tell which is wrong.
	if err := c.load(ctx, dir, scripts, kind); err == nil {
		return nil, nil
	} else if _, ok := errors.AsType[*exec.ExitError](err); !ok {
		return nil, err
	}
	for i := range scripts {
		err := c.load(ctx, dir, scripts[i:i+1], kind)
		if _, ok := errors.AsType[*exec.ExitError](err); ok {
			_, detail, found := strings.Cut(err.Error(), checkScript+" failed: ")
			if !found {
				detail = err.Error()
			}
			detail = strings.ReplaceAll(detail, dir+"/", "")
			out = append(out, Problem{fmt.Sprintf("/pfblockerng/%s/%d/content", kind.field, i), msg.Wrap(scriptFails, errors.New(say(detail, maxErrors)))})
		} else if err != nil && len(out) == 0 { // out of time: what was found by then says more
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the scripts load one by one, and not together")
	}
	return out, nil
}

// checkScript is the script that loads those to check.
const checkScript = "andaru_check.star"

// load runs a script that loads scripts from dir. An *exec.ExitError is one that does not load, or has not kind's function.
func (c Checker) load(ctx context.Context, dir string, scripts []Script, kind ownKind) error {
	var text strings.Builder
	var names []string
	for i, s := range scripts {
		fmt.Fprintf(&text, "load(%q, t%d=%q)\n", s.Name, i, kind.call)
		names = append(names, fmt.Sprintf("t%d", i))
	}
	fmt.Fprintf(&text, "def check():\n  for t in [%s]:\n    if type(t) not in [\"function\", \"builtin_function_or_method\"]:\n      fail(\"%s is not a function\")\n", strings.Join(names, ", "), kind.call)
	path := filepath.Join(dir, checkScript)
	if err := os.WriteFile(path, []byte(text.String()), 0o600); err != nil {
		return err
	}
	_, err := c.run(ctx, encode(map[string]any{"script": path, "dirs": []string{dir}, "call": "check", "args": []any{}}), nil, "--star-script")
	return err
}

// judge runs Core's check on a document, with the administrator's scripts by their names. No file holds either document: they
// go in by a pipe each.
func (c Checker) judge(ctx context.Context, document, inForce string, scripts []string) ([]byte, error) {
	return c.run(ctx, document, []string{inForce, encode(scripts)}, "--check-settings", "--current-settings", "/dev/fd/3", "--list-scripts", "/dev/fd/4")
}

// run runs Core with args, and gives it stdin and, as its files from 3 on, more.
func (c Checker) run(ctx context.Context, stdin string, more []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.limit)
	defer cancel()
	var ins, outs []*os.File
	for range more {
		in, out, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		defer in.Close()
		defer out.Close()
		ins, outs = append(ins, in), append(outs, out)
	}
	cmd := exec.CommandContext(ctx, c.Program, args...)
	stdout, stderr := &capped{limit: maxReport}, &capped{limit: 16 * maxErrors}
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env, cmd.ExtraFiles = strings.NewReader(stdin), stdout, stderr, []string{}, ins
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	for _, in := range ins {
		in.Close() // the program has its own: a write ends once that one is gone
	}
	var wrote sync.WaitGroup
	for i, out := range outs {
		wrote.Go(func() {
			defer out.Close()
			_, _ = io.WriteString(out, more[i]) // a program that ended without reading it says why itself
		})
	}
	err := cmd.Wait()
	wrote.Wait()
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case stdout.over:
		return nil, errors.New("the report is too long")
	case err != nil && stderr.kept.Len() > 0:
		return stdout.kept.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.kept.String()))
	}
	return stdout.kept.Bytes(), err
}

// capped keeps what is written to it up to limit, and drops the rest.
type capped struct {
	kept  bytes.Buffer // not embedded: io.Copy would use its ReadFrom, which knows no limit
	limit int
	over  bool
}

func (c *capped) Write(p []byte) (int, error) {
	keep := p[:min(len(p), c.limit-c.kept.Len())]
	c.over = c.over || len(keep) < len(p)
	c.kept.Write(keep)
	return len(p), nil
}

// groupFields, entryFields, feedFields and headerFields are Andaru's paths of the fields of a list, of an entry of it, of a feed
// and of a header of it in Core's document.
var (
	groupFields = map[string]string{"name": "/name", "action": "/action", "listClass": "/contents", "entries": "/entries", "cidrLimit": "/cidrLimit",
		"statesRemoval": "/killStates"}
	entryFields  = map[string]string{"kind": "/kind", "ref": "/ref", "enabled": "/enabled", "action": "/action"}
	headerFields = map[string]string{"name": "/name", "value": "/value"} // a mirror's url is the item itself
	feedFields   = map[string]string{"catalogFeed": "/catalogFeed", "name": "/name", "state": "/state", "skipCertificateCheck": "/skipCertificateCheck", "allowOldTls": "/allowOldTls", "text": "/text", "content": "/content", "format": "/format", "url": "/source", "mirrors": "/mirrors",
		"credentials": "/credential", "credential": "/credential", "basicUser": "/userField", "basicPassword": "/passwordField", "headers": "/headers", "preScript": "/script",
		"updateFrequency": "/update/every", "weekday": "/update/at/weekday", "hour": "/update/at/hour", "minute": "/update/at/minute", "bindAddress": "/downloadFrom"}
	settingsFields = map[string]string{
		"schedule.scheduledUpdates": "/scheduledUpdates", "schedule.weekday": "/updateAt/weekday", "schedule.hour": "/updateAt/hour", "schedule.minute": "/updateAt/minute",
		"ingest.skipFeedLimit": "/maxFailures", "ingest.feedSanity": "/checkText", "ingest.feedHostFilter": "/blockPrivateHosts",
		"ingest.feedHostAllowlist": "/allowedHosts", "ingest.proxyUrl": "/proxy/url", "ingest.proxyUser": "/proxy/username", "ingest.proxyPassword": "/proxy/password",
		"policy/ip.aggregates": "/combined", "extras.countryProvider": "/countrySource", "extras.asnProvider": "/asnSource", "extras.ipinfoToken": "/ipinfoToken", "extras.ip2locationToken": "/ip2locationToken", "ingest.reservedFilter": "/reservedFilter",
		"ingest.cidrLimitV4": "/cidrLimitV4", "ingest.cidrLimitV6": "/cidrLimitV6", "policy/ip.killStates": "/killStates",
		"policy/ip.max": "/reputation/max", "policy/ip.maxLimit": "/reputation/maxLimit", "policy/ip.pMax": "/reputation/pMax", "policy/ip.pMaxLimit": "/reputation/pMaxLimit",
		"policy/ip.dMax": "/reputation/dMax", "policy/ip.dMaxLimit": "/reputation/dMaxLimit", "policy/ip.countryWhitelist": "/reputation/excludedCountries",
		"extras.maxmindAccount": "/maxmind/account", "extras.maxmindKey": "/maxmind/licenseKey",
		"crowdsec.appsecUrl": "/crowdsec/appsec/url", "crowdsec.appsecTimeout": "/crowdsec/appsec/timeout",
		"crowdsec.appsecFailureAction": "/crowdsec/appsec/failureAction", "crowdsec.captchaProvider": "/crowdsec/captcha/provider",
		"crowdsec.captchaSiteKey": "/crowdsec/captcha/siteKey", "crowdsec.captchaSecret": "/crowdsec/captcha/secret",
		"spoa.enabled": "/haproxy", "crowdsec.spoa": "/haproxy", "crowdsec.enabled": "/crowdsec/enabled", "crowdsec.lapiUrl": "/crowdsec/url", "crowdsec.apiKey": "/crowdsec/key",
	}
	coreItem    = regexp.MustCompile(`^feeds/(ipv[46]|dnsbl)\.(feeds|groups)\[(\d+)\](?:\.(\w+))?(?:\[(\d+)\](?:\.(\w+))?)?`)
	coreValue   = regexp.MustCompile(`^credentials\.sets\[(\d+)\](?:\.values\[(\d+)\])?`)
	coreSetting = regexp.MustCompile(`^([a-z/]+\.\w+)(?:\[(\d+)\])?`)
)

// path is where the declaration has a field of Core's document; the section when it is nowhere in it.
func (s *Settings) path(field string) string {
	const section = "/pfblockerng"
	if m := coreItem.FindStringSubmatch(field); m != nil {
		// The document has the feeds and the lists of each family apart.
		var kind string
		var families []string
		fields, itemFields := feedFields, headerFields
		if m[2] == "groups" {
			fields, itemFields = groupFields, entryFields
		}
		switch dns := m[1] == familyDNS; {
		case dns && m[2] == "groups":
			kind, families = "dnsLists", slices.Repeat([]string{familyDNS}, len(s.DNSLists))
		case dns:
			kind, families = "dnsFeeds", slices.Repeat([]string{familyDNS}, len(s.DNSFeeds))
		case m[2] == "groups":
			kind = "ipLists"
			for _, l := range s.IPLists {
				families = append(families, l.Family)
			}
		default:
			kind = "ipFeeds"
			for _, f := range s.IPFeeds {
				families = append(families, f.Family)
			}
		}
		left, err := strconv.Atoi(m[3])
		for i, family := range families {
			if family != m[1] || err != nil {
				continue
			}
			if left--; left >= 0 {
				continue
			}
			out := fmt.Sprintf("%s/%s/%d%s", section, kind, i, fields[m[4]])
			if m[5] != "" {
				out += "/" + m[5] + itemFields[m[6]]
			}
			return out
		}
		return section
	}
	if m := coreValue.FindStringSubmatch(field); m != nil {
		left, _ := strconv.Atoi(m[1])
		for i, c := range s.Credentials {
			if !s.uses(c.ID) {
				continue
			}
			if left--; left >= 0 {
				continue
			}
			out := fmt.Sprintf("%s/credentials/%d", section, i)
			if j, err := strconv.Atoi(m[2]); err == nil && j < len(c.Secrets) {
				out += "/secrets/" + sortedKeys(c.Secrets)[j]
			}
			return out
		}
		return section
	}
	if field == "extras.top1mToken" {
		return section + "/dnsSettings/cloudflareToken"
	}
	if m := coreSetting.FindStringSubmatch(field); m != nil && settingsFields[m[1]] != "" {
		out := section + "/ipSettings" + settingsFields[m[1]]
		if m[2] != "" {
			out += "/" + m[2]
		}
		return out
	}
	return section
}

// credentialOf is the path of a feed's credentials.
var credentialOf = regexp.MustCompile(`^(/pfblockerng/(ipFeeds|dnsFeeds)/(\d+))/credential$`)

// headerToken is RFC 9110's token, which Core has the name of a header be.
var headerToken = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// header is where the feed whose credentials are at path has the header that Core refuses with code: Core says its name, except
// of one that is no name, and gives the credentials as the place. path itself when the feed has no such header.
func (s *Settings) header(path, code, name string) string {
	m := credentialOf.FindStringSubmatch(path)
	if m == nil {
		return path
	}
	feeds := s.IPFeeds
	if m[2] == "dnsFeeds" {
		feeds = s.DNSFeeds
	}
	i, _ := strconv.Atoi(m[3])
	seen := map[string]bool{}
	for j, h := range feeds[i].Headers {
		at := fmt.Sprintf("%s/headers/%d", m[1], j)
		same := strings.ToLower(h.Name)
		switch {
		case code == "invalid_header_name" && !headerToken.MatchString(h.Name), code == "reserved_header" && h.Name == name,
			code == "repeated_header" && h.Name == name && seen[same]:
			return at + "/name"
		case code == "invalid_header_value" && h.Name == name:
			return at + "/value"
		}
		seen[same] = true
	}
	return path
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
