package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of Custom dynamic DNS.
const (
	customAuthNeedsSecret          msg.Key = "ddns.custom.authNeedsSecret"
	customCombinedFamilies         msg.Key = "ddns.custom.combinedFamilies"
	customFamilyUnpublished        msg.Key = "ddns.custom.familyUnpublished"
	customGetHasNoBody             msg.Key = "ddns.custom.getHasNoBody"
	customHTTPNeedsInsecure        msg.Key = "ddns.custom.httpNeedsInsecure"
	customIPInCombined             msg.Key = "ddns.custom.ipInCombined"
	customRegexInvalid             msg.Key = "ddns.custom.regexInvalid"
	customSecretMissing            msg.Key = "ddns.custom.secretMissing"
	customSecretPlaceholderInvalid msg.Key = "ddns.custom.secretPlaceholderInvalid"
	customURLInvalid               msg.Key = "ddns.custom.urlInvalid"
)

// CustomSettings are the Custom provider's settings.
type CustomSettings struct {
	Method  string            `json:"method,omitempty"` // GET (default), POST, PUT or PATCH
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Auth is none (default), basic with Username and the secret "password", or bearer with the secret "token".
	Auth     string `json:"auth,omitempty"`
	Username string `json:"username,omitempty"`
	// Requests is perFamily (default), one request for each due family sent over it, or combined, one for both.
	Requests            string         `json:"requests,omitempty"`
	Success             *CustomSuccess `json:"success,omitempty"`
	AllowPrivateAddress bool           `json:"allowPrivateAddress,omitempty"`
	AllowInsecureHTTP   bool           `json:"allowInsecureHttp,omitempty"`
}

// CustomSuccess matches the trimmed body of a 2xx answer.
type CustomSuccess struct {
	Contains string `json:"contains,omitempty"`
	Regex    string `json:"regex,omitempty"`
}

// A secret's name in {secret.<name>} is a secret name the schema takes: a letter, then up to 31 letters and digits.
var placeholder = regexp.MustCompile(`\{(ip|ipv4|ipv6|hostname|secret\.[A-Za-z][A-Za-z0-9]{0,31})\}`)

// secretLike is anything written as a secret placeholder, so one whose name the schema refuses is reported.
var secretLike = regexp.MustCompile(`\{secret\.[^{}]*\}`)

// CheckCustom returns the problems of Custom settings for an entry publishing the families v4 and v6 with the named
// secrets, each with the JSON pointer of its field below the settings.
func CheckCustom(s CustomSettings, v4, v6 bool, secrets []string) map[string]*msg.Error {
	out := map[string]*msg.Error{}
	problem := func(path string, m *msg.Error) { out[path] = m }
	combined := s.Requests == "combined"
	check := func(path, template string) {
		for _, m := range placeholder.FindAllStringSubmatch(pfsense(template), -1) {
			switch name := m[1]; {
			case name == "ip" && combined:
				// The catalog's placeholders are filled with the template's own, written as they are.
				problem(path, msg.New(customIPInCombined, "{ip} names the family of one request; a combined request uses {ipv4} and {ipv6}.").With(map[string]any{"ip": "{ip}", "ipv4": "{ipv4}", "ipv6": "{ipv6}"}))
			case name == "ipv4" && !v4, name == "ipv6" && !v6:
				problem(path, msg.New(customFamilyUnpublished, "{"+name+"} names a family the entry does not publish.").With(map[string]any{"placeholder": "{" + name + "}"}))
			case strings.HasPrefix(name, "secret.") && !slices.Contains(secrets, strings.TrimPrefix(name, "secret.")):
				problem(path, msg.New(customSecretMissing, "{"+name+"} names a secret the entry does not have.").With(map[string]any{"placeholder": "{" + name + "}"}))
			}
		}
		for _, m := range secretLike.FindAllString(pfsense(template), -1) {
			if !placeholder.MatchString(m) {
				problem(path, msg.New(customSecretPlaceholderInvalid, m+" is no secret placeholder: a secret's name is a letter, then up to 31 letters and digits.").With(map[string]any{"placeholder": m}))
			}
		}
	}
	u, err := url.Parse(pfsense(s.URL))
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.Fragment != "":
		problem("/url", msg.New(customURLInvalid, "Expected an https URL with a host."))
	case u.Scheme == "http" && !s.AllowInsecureHTTP:
		problem("/url", msg.New(customHTTPNeedsInsecure, "An http URL sends the credentials in the clear: it needs allowInsecureHttp."))
	case u.Scheme != "https" && u.Scheme != "http":
		problem("/url", msg.New(customURLInvalid, "Expected an https URL with a host."))
	}
	if _, refused := out["/url"]; !refused {
		check("/url", s.URL)
	}
	for name, v := range s.Headers {
		check("/headers/"+name, v)
	}
	if s.Body != "" && (s.Method == "" || s.Method == http.MethodGet) {
		problem("/body", msg.New(customGetHasNoBody, "A GET request has no body."))
	}
	check("/body", s.Body)
	if s.Success != nil {
		check("/success/contains", s.Success.Contains)
		check("/success/regex", s.Success.Regex)
		if s.Success.Regex != "" {
			if _, err := regexp.Compile(placeholder.ReplaceAllString(pfsense(s.Success.Regex), "x")); err != nil {
				problem("/success/regex", msg.New(customRegexInvalid, "Expected a regular expression."))
			}
		}
	}
	if named := s.families(""); combined && len(named) > 0 && (v4 && !slices.Contains(named, IPv4) || v6 && !slices.Contains(named, IPv6)) {
		problem("/requests", msg.New(customCombinedFamilies, "A combined request names the address of every family the entry publishes, or of none."))
	}
	need := map[string]string{"basic": "password", "bearer": "token"}[s.Auth]
	if need != "" && !slices.Contains(secrets, need) {
		problem("/auth", msg.New(customAuthNeedsSecret, fmt.Sprintf("%s authentication needs the secret %q.", s.Auth, need)).With(map[string]any{"auth": s.Auth, "secret": need}))
	}
	return out
}

// pfsense reads pfSense's %IP% as {ip}.
func pfsense(s string) string { return strings.ReplaceAll(s, "%IP%", "{ip}") }

// families are the families whose address the templates name; {ip} names family, a per-family request's own.
func (s CustomSettings) families(family string) []string {
	templates := []string{s.URL, s.Body}
	for _, v := range s.Headers {
		templates = append(templates, v)
	}
	if s.Success != nil {
		templates = append(templates, s.Success.Contains, s.Success.Regex)
	}
	var out []string
	for _, t := range templates {
		for _, m := range placeholder.FindAllStringSubmatch(pfsense(t), -1) {
			name := m[1]
			if name == "ip" {
				name = family
			}
			if (name == IPv4 || name == IPv6) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// waitFor is why a request that carries families waits, when one of them has no address in all.
func waitFor(families []string, all map[string]netip.Addr) string {
	for _, f := range families {
		if _, ok := all[f]; !ok {
			return fmt.Sprintf("the request needs the %s address, which is not known yet", map[string]string{IPv4: "IPv4", IPv6: "IPv6"}[f])
		}
	}
	return ""
}

type custom struct{}

func (custom) Families() (bool, bool) { return true, true }

func (custom) Update(ctx context.Context, n *Net, job Job, due, all map[string]netip.Addr) map[string]Outcome {
	var s CustomSettings
	if err := json.Unmarshal(job.Settings, &s); err != nil {
		return each(due, func(string, netip.Addr) Outcome { return failed(errors.New("unreadable settings"), false) })
	}
	if s.Requests == "combined" {
		// One request carries the families its templates name, or, naming none, every family the job has. It waits
		// while one of them has no address, publishing nothing.
		carried := s.families("")
		if len(carried) == 0 {
			carried = slices.Collect(maps.Keys(all))
		}
		out := map[string]Outcome{}
		if why := waitFor(carried, all); why != "" {
			for family := range due {
				out[family] = Outcome{Waiting: why}
			}
			return out
		}
		o := customSend(ctx, n.HTTP("", "", s.AllowPrivateAddress), s, job, "", all)
		for _, family := range carried {
			o.Address = all[family].String()
			out[family] = o
		}
		return out
	}
	targets := map[string]*Target{IPv4: job.IPv4, IPv6: job.IPv6}
	return each(due, func(family string, a netip.Addr) Outcome {
		if why := waitFor(s.families(family), all); why != "" {
			return Outcome{Waiting: why}
		}
		local := ""
		if t := targets[family]; t != nil {
			local = t.Local
		}
		return customSend(ctx, n.HTTP(family, local, s.AllowPrivateAddress), s, job, family, all)
	})
}

// customSend sends one request, for family or, combined, for every family in all.
func customSend(ctx context.Context, client *http.Client, s CustomSettings, job Job, family string, all map[string]netip.Addr) Outcome {
	values := map[string]string{"hostname": job.Hostname}
	for f, a := range all {
		values[f] = a.String()
	}
	if family != "" {
		values["ip"] = values[family]
	}
	for name, v := range job.Secrets {
		values["secret."+name] = v
	}
	expand := func(template string, escape func(string) string) string {
		return placeholder.ReplaceAllStringFunc(pfsense(template), func(m string) string {
			return escape(values[m[1:len(m)-1]])
		})
	}
	raw := func(v string) string { return v }
	method := s.Method
	if method == "" {
		method = http.MethodGet
	}
	contentType := ""
	for k, v := range s.Headers {
		if strings.EqualFold(k, "Content-Type") {
			contentType = v
		}
	}
	bodyEscape := raw
	switch mt, _, _ := mime.ParseMediaType(contentType); {
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		bodyEscape = func(v string) string {
			b, _ := json.Marshal(v)
			return string(b[1 : len(b)-1])
		}
	case mt == "application/x-www-form-urlencoded":
		bodyEscape = url.QueryEscape
	}
	var body io.Reader
	if s.Body != "" {
		body = strings.NewReader(expand(s.Body, bodyEscape))
	}
	// The path is path-escaped, the query query-escaped: a value's / or ? never ends either.
	path, query, hasQuery := strings.Cut(pfsense(s.URL), "?")
	target := expand(path, pathEscape)
	if hasQuery {
		target += "?" + expand(query, url.QueryEscape)
	}
	if u, err := url.Parse(target); err != nil || u.Scheme != "https" && !(u.Scheme == "http" && s.AllowInsecureHTTP) {
		return failed(errors.New("the URL is not a valid https URL"), false)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return failed(errors.New("the URL is not valid"), false)
	}
	for k, v := range s.Headers {
		v = expand(v, raw)
		if strings.ContainsAny(v, "\r\n") {
			return failed(fmt.Errorf("the header %s holds a line break", k), false)
		}
		req.Header.Set(k, v)
	}
	switch s.Auth {
	case "basic":
		req.SetBasicAuth(s.Username, job.Secrets["password"])
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+job.Secrets["token"])
	}
	status, answer, err := send(client, req, maxAnswer)
	if err != nil {
		return failed(err, false)
	}
	if status < 200 || status > 299 {
		return failed(fmt.Errorf("status %d: %s", status, snippet(answer)), false)
	}
	if m := s.Success; m != nil {
		if m.Contains != "" && !strings.Contains(answer, expand(m.Contains, raw)) {
			return failed(fmt.Errorf("the answer does not match: %s", snippet(answer)), false)
		}
		if m.Regex != "" {
			re, err := regexp.Compile(expand(m.Regex, regexp.QuoteMeta))
			if err != nil {
				return failed(errors.New("the success regex does not compile"), false)
			}
			if !re.MatchString(answer) {
				return failed(fmt.Errorf("the answer does not match: %s", snippet(answer)), false)
			}
		}
	}
	return Outcome{OK: true}
}

// pathEscape escapes a value for anywhere before the query: url.PathEscape leaves @ and : as they are, and in the
// authority those would add userinfo or a port.
func pathEscape(v string) string {
	return strings.NewReplacer("@", "%40", ":", "%3A").Replace(url.PathEscape(v))
}
