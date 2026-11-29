package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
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

var placeholder = regexp.MustCompile(`\{(ip|ipv4|ipv6|hostname|secret\.[A-Za-z_][A-Za-z0-9_]{0,63})\}`)

// CheckCustom returns the problems of Custom settings for an entry publishing the families v4 and v6 with the named
// secrets, each with the JSON pointer of its field below the settings.
func CheckCustom(s CustomSettings, v4, v6 bool, secrets []string) map[string]string {
	out := map[string]string{}
	combined := s.Requests == "combined"
	check := func(path, template string) {
		for _, m := range placeholder.FindAllStringSubmatch(pfsense(template), -1) {
			switch name := m[1]; {
			case name == "ip" && combined:
				out[path] = "{ip} names the family of one request; a combined request uses {ipv4} and {ipv6}."
			case name == "ipv4" && !v4, name == "ipv6" && !v6:
				out[path] = "{" + name + "} names a family the entry does not publish."
			case strings.HasPrefix(name, "secret.") && !slices.Contains(secrets, strings.TrimPrefix(name, "secret.")):
				out[path] = "{" + name + "} names a secret the entry does not have."
			}
		}
	}
	u, err := url.Parse(pfsense(s.URL))
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.Fragment != "":
		out["/url"] = "Expected an https URL with a host."
	case u.Scheme == "http" && !s.AllowInsecureHTTP:
		out["/url"] = "An http URL sends the credentials in the clear: it needs allowInsecureHttp."
	case u.Scheme != "https" && u.Scheme != "http":
		out["/url"] = "Expected an https URL with a host."
	}
	if out["/url"] == "" {
		check("/url", s.URL)
	}
	for name, v := range s.Headers {
		check("/headers/"+name, v)
	}
	if s.Body != "" && (s.Method == "" || s.Method == http.MethodGet) {
		out["/body"] = "A GET request has no body."
	}
	check("/body", s.Body)
	if s.Success != nil {
		check("/success/contains", s.Success.Contains)
		check("/success/regex", s.Success.Regex)
		if s.Success.Regex != "" {
			if _, err := regexp.Compile(placeholder.ReplaceAllString(pfsense(s.Success.Regex), "x")); err != nil {
				out["/success/regex"] = "Expected a regular expression."
			}
		}
	}
	need := map[string]string{"basic": "password", "bearer": "token"}[s.Auth]
	if need != "" && !slices.Contains(secrets, need) {
		out["/auth"] = fmt.Sprintf("%s authentication needs the secret %q.", s.Auth, need)
	}
	return out
}

// pfsense reads pfSense's %IP% as {ip}.
func pfsense(s string) string { return strings.ReplaceAll(s, "%IP%", "{ip}") }

type custom struct{}

func (custom) Families() (bool, bool) { return true, true }

func (custom) Update(ctx context.Context, n *Net, job Job, due, all map[string]netip.Addr) map[string]Outcome {
	var s CustomSettings
	if err := json.Unmarshal(job.Settings, &s); err != nil {
		return each(due, func(string, netip.Addr) Outcome { return failed(errors.New("unreadable settings"), false) })
	}
	if s.Requests == "combined" {
		// One request names every published address, so it publishes them all.
		o := customSend(ctx, n.HTTP("", "", s.AllowPrivateAddress), s, job, "", all)
		out := map[string]Outcome{}
		for family, a := range all {
			o.Address = a.String()
			out[family] = o
		}
		return out
	}
	targets := map[string]*Target{IPv4: job.IPv4, IPv6: job.IPv6}
	return each(due, func(family string, a netip.Addr) Outcome {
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
	if mt, _, _ := mime.ParseMediaType(contentType); mt == "application/json" || strings.HasSuffix(mt, "+json") {
		bodyEscape = func(v string) string {
			b, _ := json.Marshal(v)
			return string(b[1 : len(b)-1])
		}
	}
	var body io.Reader
	if s.Body != "" {
		body = strings.NewReader(expand(s.Body, bodyEscape))
	}
	target := expand(s.URL, url.QueryEscape)
	if u, err := url.Parse(target); err != nil || u.Scheme != "https" && !(u.Scheme == "http" && s.AllowInsecureHTTP) {
		return failed(errors.New("the URL is not a valid https URL"), false)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return failed(errors.New("the URL is not valid"), false)
	}
	req.Header.Set("User-Agent", "andaru-outbound")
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
	resp, err := client.Do(req)
	if err != nil {
		return failed(unwrapURL(err), false)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return failed(unwrapURL(err), false)
	}
	answer := strings.TrimSpace(string(data))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return failed(fmt.Errorf("status %d: %s", resp.StatusCode, snippet(answer)), false)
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
