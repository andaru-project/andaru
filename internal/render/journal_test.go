package render

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The drop-in comes with a retention setting only: without one the image's 30 days apply.
func TestJournalRetention(t *testing.T) {
	has := func(r Result) bool {
		return slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == JournaldDropIn })
	}
	if has(render(t, fixture(t, "openvpn"))) {
		t.Fatal("a drop-in without a setting")
	}
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"retentionDays": 7} }))
	f := metricsFile(t, r, JournaldDropIn)
	if f.Content != "[Journal]\nMaxRetentionSec=7day\n" || f.Mode != "0644" || !slices.Equal(f.Sources, []string{"/logs"}) {
		t.Fatalf("drop-in %+v", f)
	}
}

// Forwarding renders rsyslog's configuration while it is enabled, with the sources it names in the Logs screen's
// order, the transport's default port, and for TLS the chosen CA or else the system's.
func TestSyslogForwarding(t *testing.T) {
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	with := func(f map[string]any) Result {
		return render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"forwarding": f} }))
	}
	has := func(r Result, path string) bool {
		return slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == path })
	}
	off := with(map[string]any{"enabled": false, "host": "logs.example.com", "transport": "udp", "sources": []any{"dns"}})
	if has(off, SyslogConf) || has(off, JournaldDropIn) {
		t.Fatal("files for a disabled forwarding")
	}
	for name, c := range map[string]struct {
		f       map[string]any
		sources []string
	}{
		"syslog-udp":    {map[string]any{"host": "logs.example.com", "transport": "udp", "sources": []any{"andaru", "firewall", "dhcp", "dns"}}, []string{"/logs"}},
		"syslog-tcp":    {map[string]any{"host": "192.0.2.10", "port": 1514, "transport": "tcp", "sources": []any{"dns"}}, []string{"/logs"}},
		"syslog-tls":    {map[string]any{"host": "logs.example.com", "transport": "tls", "sources": []any{"dhcp"}}, []string{"/logs"}},
		"syslog-tls-ca": {map[string]any{"host": "logs.example.com", "transport": "tls", "sources": []any{"firewall"}, "caId": ca}, []string{"/logs", "/pki"}},
	} {
		c.f["enabled"] = true
		r := with(c.f)
		f := metricsFile(t, r, SyslogConf)
		if f.Mode != "0644" || !slices.Equal(f.Sources, c.sources) || len(r.Findings) != 0 {
			t.Fatalf("%s: %+v %+v", name, f, r.Findings)
		}
		matchGolden(t, name+".conf.golden", f.Content)
		if has(r, SyslogCA) != (c.f["caId"] != nil) {
			t.Fatalf("%s: CA file %v", name, has(r, SyslogCA))
		}
	}
}

// Forwarding sends Andaru's entries, not another program's that names itself as one of Andaru's: told by the fields
// journald sets (systemd.journal-fields(7)), never by the identifier alone.
func TestSyslogAndaruByTrustedFields(t *testing.T) {
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		d["logs"] = map[string]any{"forwarding": map[string]any{"enabled": true, "host": "logs.example.com", "transport": "udp", "sources": []any{"andaru"}}}
	}))
	conf := metricsFile(t, r, SyslogConf).Content
	start, end := strings.Index(conf, "\nif "), strings.Index(conf, " then {")
	if start < 0 || end < start {
		t.Fatalf("no filter in %s", conf)
	}
	for _, e := range []struct {
		name   string
		fields map[string]string
		want   bool
	}{
		{"engine", map[string]string{"SYSLOG_IDENTIFIER": "andaru-engine", "_UID": "0", "_SYSTEMD_UNIT": "andaru-engine.service"}, true},
		// journald has neither its executable nor its slice for a helper gone before it took the line.
		{"helper", map[string]string{"SYSLOG_IDENTIFIER": "andaru", "_UID": "0", "_SYSTEMD_UNIT": "andaru-realize-apply-3.service"}, true},
		{"web", map[string]string{"SYSLOG_IDENTIFIER": "andaru-web", "_UID": "981", "_SYSTEMD_UNIT": "andaru-web.service"}, true},
		{"a user's program", map[string]string{"SYSLOG_IDENTIFIER": "andaru-engine", "_UID": "1000", "_SYSTEMD_UNIT": "session-1.scope"}, false},
		{"another service", map[string]string{"SYSLOG_IDENTIFIER": "andaru-web", "_UID": "975", "_SYSTEMD_UNIT": "forger.service"}, false},
		{"an add-on's script", map[string]string{"SYSLOG_IDENTIFIER": "andaru-addon-script", "_UID": "0", "_SYSTEMD_UNIT": "andaru-realize-addon-run-1.service"}, false},
	} {
		if got := rsyslogMatch(t, conf[start+len("\nif "):end], e.fields); got != e.want {
			t.Errorf("%s: forwarded %v", e.name, got)
		}
	}
}

// rsyslogMatch evaluates the part of rsyslog's script language the sources use ($!field == "text", $msg startswith
// "text", and, or, parentheses) over an entry's fields, as imjournal hands them: a field it lacks is empty.
func rsyslogMatch(t *testing.T, expr string, fields map[string]string) bool {
	t.Helper()
	tokens := regexp.MustCompile(`[()]|"(?:[^"\\]|\\.)*"|[^\s()]+`).FindAllString(expr, -1)
	next := func() string {
		if len(tokens) == 0 {
			t.Fatalf("%s ends early", expr)
		}
		tok := tokens[0]
		tokens = tokens[1:]
		return tok
	}
	var or func() bool
	operand := func() bool {
		tok := next()
		if tok == "(" {
			v := or()
			if next() != ")" {
				t.Fatalf("unbalanced %s", expr)
			}
			return v
		}
		op, lit := next(), next()
		want, err := strconv.Unquote(lit)
		var have string
		switch {
		case err != nil:
			t.Fatalf("literal %s: %v", lit, err)
		case tok == "$msg":
			have = fields["MESSAGE"]
		case strings.HasPrefix(tok, "$!"):
			have = fields[tok[2:]]
		default:
			t.Fatalf("operand %s", tok)
		}
		switch op {
		case "==":
			return have == want
		case "startswith":
			return strings.HasPrefix(have, want)
		}
		t.Fatalf("operator %s", op)
		return false
	}
	binary := func(word string, side func() bool, join func(a, b bool) bool) func() bool {
		return func() bool {
			v := side()
			for len(tokens) > 0 && tokens[0] == word {
				tokens = tokens[1:]
				v = join(v, side())
			}
			return v
		}
	}
	or = binary("or", binary("and", operand, func(a, b bool) bool { return a && b }), func(a, b bool) bool { return a || b })
	v := or()
	if len(tokens) != 0 {
		t.Fatalf("%s: left %q", expr, tokens)
	}
	return v
}

// The Andaru source names every packaged unit that runs Andaru's programs as a user of its own: its entries are not
// root's.
func TestAndaruUserUnits(t *testing.T) {
	paths, err := filepath.Glob("../../packaging/systemd/*.service")
	if err != nil || len(paths) == 0 {
		t.Fatalf("units %v %v", paths, err)
	}
	runs := regexp.MustCompile(`(?m)^Exec\w+=[-@:+!]*/usr/bin/andaru(-web)?(\s|$)`)
	user := regexp.MustCompile(`(?m)^(User|DynamicUser)=`)
	var units []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if runs.Match(b) && user.Match(b) && !regexp.MustCompile(`(?m)^User=root$`).Match(b) {
			units = append(units, filepath.Base(p))
		}
	}
	if !slices.Equal(units, slices.Sorted(slices.Values(AndaruUserUnits))) {
		t.Fatalf("units with users of their own %q, the source names %q", units, AndaruUserUnits)
	}
}
