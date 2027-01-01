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
	// The DNS log's journal keeps as many days. Its drop-in replaces the image's file whole, so all else is as there.
	f = metricsFile(t, r, JournaldDNSDropIn)
	image, err := os.ReadFile("../../packaging/systemd/journald@dns.conf.d/50-andaru.conf")
	if err != nil {
		t.Fatal(err)
	}
	settings := regexp.MustCompile(`(?m)^#.*\n`).ReplaceAllString(string(image), "")
	lines := func(s string) []string { return slices.Sorted(strings.Lines(s)) }
	if want := strings.Replace(settings, "=30day", "=7day", 1); !slices.Equal(lines(f.Content), lines(want)) || f.Mode != "0644" || !slices.Equal(f.Sources, []string{"/logs"}) {
		t.Fatalf("the DNS log's drop-in %+v, want %q", f, want)
	}
}

// The firewall log's drop-in comes with its settings only, and holds both limits, as it replaces the image's file whole:
// a limit that is not set is the image's.
func TestFirewallJournal(t *testing.T) {
	with := func(f map[string]any) Result {
		return render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"firewall": f} }))
	}
	if r := render(t, fixture(t, "openvpn")); slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == JournaldFirewallDropIn }) {
		t.Fatal("a drop-in without a setting")
	}
	f := metricsFile(t, with(map[string]any{"retentionDays": 7, "maxSizeMB": 200}), JournaldFirewallDropIn)
	if f.Content != "[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=7day\n" || f.Mode != "0644" || !slices.Equal(f.Sources, []string{"/logs"}) {
		t.Fatalf("drop-in %+v", f)
	}
	image, err := os.ReadFile("../../packaging/systemd/journald@firewall.conf.d/50-andaru.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(metricsFile(t, with(map[string]any{}), JournaldFirewallDropIn).Content), "\n") {
		if !slices.Contains(strings.Split(string(image), "\n"), line) {
			t.Errorf("%s is not the image's default", line)
		}
	}
}

// Forwarding renders rsyslog's configuration while it is enabled, with the sources it names in the Logs screen's
// order, the transport's default port, and for TLS the chosen CA or else the system's. The firewall log is an rsyslog's
// of its own.
func TestSyslogForwarding(t *testing.T) {
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	with := func(f map[string]any) Result {
		return render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"forwarding": f} }))
	}
	has := func(r Result, path string) bool {
		return slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == path })
	}
	off := with(map[string]any{"enabled": false, "host": "logs.example.com", "transport": "udp", "sources": []any{"dns"}})
	if has(off, SyslogConf) || has(off, SyslogFirewallConf) || has(off, SyslogDNSConf) || has(off, JournaldDropIn) || has(off, JournaldDNSDropIn) {
		t.Fatal("files for a disabled forwarding")
	}
	for name, c := range map[string]struct {
		f       map[string]any
		sources []string
		files   map[string]string // the configurations and their goldens
	}{
		"syslog-udp": {map[string]any{"host": "logs.example.com", "transport": "udp", "sources": []any{"andaru", "firewall", "dhcp", "dns"}}, []string{"/logs"},
			map[string]string{SyslogConf: "syslog-udp", SyslogFirewallConf: "syslog-udp-firewall", SyslogDNSConf: "syslog-udp-dns"}},
		"syslog-tcp":    {map[string]any{"host": "192.0.2.10", "port": 1514, "transport": "tcp", "sources": []any{"dns"}}, []string{"/logs"}, map[string]string{SyslogConf: "syslog-tcp", SyslogDNSConf: "syslog-tcp-dns"}},
		"syslog-tls":    {map[string]any{"host": "logs.example.com", "transport": "tls", "sources": []any{"dhcp"}}, []string{"/logs"}, map[string]string{SyslogConf: "syslog-tls"}},
		"syslog-tls-ca": {map[string]any{"host": "logs.example.com", "transport": "tls", "sources": []any{"firewall"}, "caId": ca}, []string{"/logs", "/pki"}, map[string]string{SyslogFirewallConf: "syslog-tls-ca"}},
	} {
		c.f["enabled"] = true
		r := with(c.f)
		for _, path := range []string{SyslogConf, SyslogFirewallConf, SyslogDNSConf} {
			golden, ok := c.files[path]
			if has(r, path) != ok {
				t.Fatalf("%s: %s is rendered: %v", name, path, !ok)
			}
			if !ok {
				continue
			}
			f := metricsFile(t, r, path)
			if f.Mode != "0644" || !slices.Equal(f.Sources, c.sources) || len(r.Findings) != 0 {
				t.Fatalf("%s: %+v %+v", name, f, r.Findings)
			}
			matchGolden(t, golden+".conf.golden", f.Content)
		}
		if has(r, SyslogCA) != (c.f["caId"] != nil) {
			t.Fatalf("%s: CA file %v", name, has(r, SyslogCA))
		}
	}
}

// Forwarding sends Andaru's entries, not another program's that names itself as one of Andaru's: told by the fields
// journald sets (systemd.journal-fields(7)), never by the identifier alone.
func TestSyslogAndaruByTrustedFields(t *testing.T) {
	i := slices.IndexFunc(syslogSources, func(s struct{ name, conf, match string }) bool { return s.name == "andaru" })
	for _, e := range []struct {
		name   string
		fields map[string]string
		want   bool
	}{
		{"engine", map[string]string{"SYSLOG_IDENTIFIER": "andaru-engine", "_UID": "0", "_SYSTEMD_UNIT": "andaru-engine.service"}, true},
		// journald has neither its executable nor its slice for a helper gone before it took the line.
		{"helper", map[string]string{"SYSLOG_IDENTIFIER": "andaru", "_UID": "0", "_SYSTEMD_UNIT": "andaru-realize-apply-3.service"}, true},
		// Nor its unit for a datagram from one that has gone.
		{"helper's datagram", map[string]string{"SYSLOG_IDENTIFIER": "andaru", "_UID": "0"}, true},
		{"web", map[string]string{"SYSLOG_IDENTIFIER": "andaru-web", "_UID": "981", "_SYSTEMD_UNIT": "andaru-web.service"}, true},
		{"a user's program", map[string]string{"SYSLOG_IDENTIFIER": "andaru-engine", "_UID": "1000", "_SYSTEMD_UNIT": "session-1.scope"}, false},
		{"another service", map[string]string{"SYSLOG_IDENTIFIER": "andaru-web", "_UID": "975", "_SYSTEMD_UNIT": "forger.service"}, false},
		{"the CrowdSec bouncer in Core", map[string]string{"SYSLOG_IDENTIFIER": "pfb_crowdsec", "_UID": "195", "_SYSTEMD_UNIT": "pfblockerng-core.service"}, true},
		{"another program in Core's unit", map[string]string{"SYSLOG_IDENTIFIER": "sh", "_UID": "195", "_SYSTEMD_UNIT": "pfblockerng-core.service"}, false},
		{"another service as the bouncer", map[string]string{"SYSLOG_IDENTIFIER": "pfb_crowdsec", "_UID": "975", "_SYSTEMD_UNIT": "forger.service"}, false},
		{"web as the engine", map[string]string{"SYSLOG_IDENTIFIER": "andaru-engine", "_UID": "981", "_SYSTEMD_UNIT": "andaru-web.service"}, false},
		{"another program in web's unit", map[string]string{"SYSLOG_IDENTIFIER": "sh", "_UID": "981", "_SYSTEMD_UNIT": "andaru-web.service"}, false},
		{"an add-on's script", map[string]string{"SYSLOG_IDENTIFIER": "andaru-addon-script", "_UID": "0", "_SYSTEMD_UNIT": "andaru-realize-addon-run-1.service"}, false},
		{"systemd about another service", map[string]string{"_PID": "1", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "unbound.service"}, false},
		{"systemd about a unit that a timer runs", map[string]string{"_PID": "1", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "andaru-update-check.service"}, false},
		{"a user as systemd", map[string]string{"_PID": "4242", "_UID": "1000", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "pfblockerng-core.service"}, false},
		{"another program of root's as systemd", map[string]string{"_PID": "4242", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "pfblockerng-core.service"}, false},
	} {
		if got := rsyslogMatch(t, syslogSources[i].match, e.fields); got != e.want {
			t.Errorf("%s: forwarded %v", e.name, got)
		}
	}
	for _, unit := range []string{"andaru-engine", "andaru-firewall-log", "andaru-metrics", "andaru-netplane", "andaru-outbound", "andaru-web", "pfblockerng-core", "pfblockerng-outpost"} {
		if !rsyslogMatch(t, syslogSources[i].match, map[string]string{"_PID": "1", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": unit + ".service"}) {
			t.Errorf("systemd about %s: not forwarded", unit)
		}
	}
}

// The reports about a unit that others write, as journald records them on a box.
func TestSyslogUnitReports(t *testing.T) {
	const coredump, user = "system_u:system_r:systemd_coredump_t:s0", "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"
	report := func(unit, messageID, label string) map[string]string {
		return map[string]string{"_UID": "978", "COREDUMP_UNIT": unit, "MESSAGE_ID": messageID, "_SELINUX_CONTEXT": label}
	}
	for _, test := range []struct {
		name   string
		fields map[string]string
		want   bool
	}{
		// journald found no unit of a writer that had exited.
		{"a crash", report("unbound.service", CoredumpMessageID, coredump), true},
		{"a crash an ordinary user claims", report("unbound.service", CoredumpMessageID, user), false},
		{"a crash claimed without a label", report("unbound.service", CoredumpMessageID, ""), false},
		{"another unit's crash", report("kea-dhcp4.service", CoredumpMessageID, coredump), false},
		{"another message of systemd-coredump's", report("unbound.service", "other", coredump), false},
		{"root's about the unit", map[string]string{"_UID": "0", "OBJECT_SYSTEMD_UNIT": "unbound.service"}, true},
		{"systemd-coredump's about the unit", map[string]string{"_UID": "978", "OBJECT_SYSTEMD_UNIT": "unbound.service", "_SELINUX_CONTEXT": coredump}, false},
	} {
		if got := rsyslogMatch(t, syslogUnit("unbound.service"), test.fields); got != test.want {
			t.Errorf("%s: forwarded %v, want %v", test.name, got, test.want)
		}
	}
}

// rsyslogMatch evaluates the sources' field comparisons and boolean operators over an entry as imjournal hands it
// to the ruleset. A field it lacks is empty.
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
	peek := func(word string) bool {
		if len(tokens) > 0 && tokens[0] == word {
			tokens = tokens[1:]
			return true
		}
		return false
	}
	var condition func() bool
	operand := func() bool {
		tok := next()
		if tok == "(" {
			v := condition()
			if next() != ")" {
				t.Fatalf("unbalanced %s", expr)
			}
			return v
		}
		op, lit := next(), next()
		want, err := strconv.Unquote(lit)
		if err != nil || !strings.HasPrefix(tok, "$!") {
			t.Fatalf("not a field test: %s %s %s", tok, op, lit)
		}
		value := fields[tok[2:]]
		switch op {
		case "==":
			return value == want
		case "startswith":
			return strings.HasPrefix(value, want)
		default:
			t.Fatalf("unsupported field test: %s %s %s", tok, op, lit)
			return false
		}
	}
	// "and" and "or" have one precedence in rsyslog's grammar, and group from the left.
	condition = func() bool {
		v := operand()
		for {
			switch {
			case peek("and"):
				v = operand() && v
			case peek("or"):
				v = operand() || v
			default:
				return v
			}
		}
	}
	v := condition()
	if len(tokens) != 0 {
		t.Fatalf("%s: left %q", expr, tokens)
	}
	return v
}

// The Andaru source knows every packaged unit that runs Andaru's programs or pfBlockerNG's: a service with a user of its own as one of
// AndaruServices, logging under its name; one that runs as root under an identifier of AndaruRootIdentifiers.
func TestAndaruUnitsInSource(t *testing.T) {
	paths, err := filepath.Glob("../../packaging/systemd/*.service")
	if err != nil || len(paths) == 0 {
		t.Fatalf("units %v %v", paths, err)
	}
	runs := regexp.MustCompile(`(?m)^Exec\w+=[-@:+!]*(/usr/bin/andaru(-web)?|/usr/lib/pfblockerng/bin/\w[\w-]*)(\s|$)`)
	user := regexp.MustCompile(`(?m)^User=(.+)$`)
	identifier := regexp.MustCompile(`(?m)^SyslogIdentifier=(.+)$`)
	dynamic := regexp.MustCompile(`(?m)^DynamicUser=yes$`)
	var services []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !runs.Match(b) {
			continue
		}
		id := "andaru" // a program's name, when its unit gives none
		if m := identifier.FindSubmatch(b); m != nil {
			id = string(m[1])
		}
		name := strings.TrimSuffix(filepath.Base(p), ".service")
		if m := user.FindSubmatch(b); m != nil && string(m[1]) != "root" || dynamic.Match(b) {
			services = append(services, name)
			if id != name {
				t.Errorf("%s logs as %s", name, id)
			}
		} else if !slices.Contains(AndaruRootIdentifiers, id) {
			t.Errorf("%s logs as %s, which the source does not name", name, id)
		}
	}
	if !slices.Equal(services, AndaruServices) {
		t.Errorf("services with users of their own %q, the source names %q", services, AndaruServices)
	}
	for _, s := range AndaruReported {
		if !slices.Contains(paths, "../../packaging/systemd/"+s+".service") {
			t.Errorf("%s, whose messages of systemd's the source takes, is no unit", s)
		}
	}
}
