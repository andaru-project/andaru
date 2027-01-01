package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

func TestLogsAPI(t *testing.T) {
	orig := readJournal
	t.Cleanup(func() { readJournal = orig })
	h := newHandler(nil, nil)
	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/logs"+query))
		return rec
	}

	var args []string
	var limit int
	readJournal = func(_ context.Context, a []string, l int) ([]logEntry, string, error) {
		args, limit = a, l
		return []logEntry{{Time: "2026-12-03T17:44:19.865578Z", Priority: 6, Identifier: "kea-dhcp4", Message: "lease"}}, "s=1;i=2", nil
	}
	rec := get("?source=dhcp&since=2026-12-03T17:00:00Z&until=2026-12-03T18:00:00.5Z&limit=1&cursor=s%3D9%3Bi%3D1")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body)
	}
	var page logsPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.NextCursor != "s=1;i=2" {
		t.Fatalf("page %v %s", err, rec.Body)
	}
	for _, want := range []string{"--reverse", "--lines=1", "--until=@1796320800.500000", "--after-cursor=s=9;i=1", "--unit=kea-dhcp4.service", "--unit=kea-dhcp6.service"} {
		if !slices.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
	if limit != 1 {
		t.Errorf("limit %d", limit)
	}
	// journalctl refuses a start beside a cursor, so a page that reaches entries before the start ends there.
	if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--since") }) {
		t.Errorf("args %q have a start and a cursor", args)
	}
	if rec := get("?source=dhcp&since=2026-12-03T17:44:20Z&limit=1&cursor=s%3D9%3Bi%3D1"); rec.Body.String() != "{\"items\":[]}\n" {
		t.Errorf("a page past its start: %s", rec.Body)
	}
	// An entry at the start itself belongs to the page.
	if rec := get("?source=dhcp&since=2026-12-03T17:44:19.865578Z&limit=1&cursor=s%3D9%3Bi%3D1"); !strings.Contains(rec.Body.String(), `"lease"`) {
		t.Errorf("a page that ends at its start: %s", rec.Body)
	}
	if get("?source=dhcp&since=2026-12-03T17:00:00Z"); !slices.Contains(args, "--since=@1796317200.000000") {
		t.Errorf("args %q lack the start", args)
	}
	// A page shorter than the limit is the last.
	if rec := get("?source=firewall"); !strings.Contains(rec.Body.String(), `"items":[`) || strings.Contains(rec.Body.String(), "nextCursor") {
		t.Fatalf("firewall page %s", rec.Body)
	}
	if limit != defaultLogsLimit || !slices.Equal(args[len(args)-len(logSources["firewall"]):], logSources["firewall"]) {
		t.Errorf("firewall args %q limit %d", args, limit)
	}
	// DNS is in two journals, told apart by the fields of its entries.
	if get("?source=dns"); !slices.Contains(args, "--namespace=+dns") {
		t.Errorf("dns args %q", args)
	}

	for _, query := range []string{"", "?source=kernel", "?source=dns&limit=0", "?source=dns&limit=501", "?source=dns&limit=01", "?source=dns&since=yesterday",
		"?source=dns&cursor=-x", "?source=dns&source=dhcp", "?source=dns&grep=x", "?source=dns&until=",
		"?source=dns&since=2026-12-03T18:00:00Z&until=2026-12-03T17:00:00Z", "?source=dns&since=1969-12-31T23:59:59Z"} {
		if rec := get(query); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), string(logsQueryInvalid)) {
			t.Errorf("%q: %d %s", query, rec.Code, rec.Body)
		}
	}

	get("?source=andaru")
	if !slices.Equal(args[len(args)-len(logSources["andaru"]):], logSources["andaru"]) {
		t.Errorf("andaru args %q", args)
	}

	readJournal = func(context.Context, []string, int) ([]logEntry, string, error) {
		return nil, "", errors.New("no journal")
	}
	if rec := get("?source=andaru"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "LOGS_UNAVAILABLE") {
		t.Fatalf("failure: %d %s", rec.Code, rec.Body)
	}
}

// No entries is an answer only from a journalctl that succeeded.
func TestReadJournalFailure(t *testing.T) {
	orig := journalctl
	t.Cleanup(func() { journalctl = orig })
	for program, fails := range map[string]bool{"true": false, "false": true} { // exit 0 and 1, without a word
		path, err := exec.LookPath(program)
		if err != nil {
			t.Fatal(err)
		}
		journalctl = path
		if entries, _, err := readJournal(t.Context(), nil, 1); (err != nil) != fails || len(entries) != 0 {
			t.Errorf("%s: %v %v", program, entries, err)
		}
	}
}

func TestParseJournalJSON(t *testing.T) {
	out := `{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1796319859865578","PRIORITY":"4","SYSLOG_IDENTIFIER":"andaru-firewall","MESSAGE":"andaru drop rul_1 IN=ens18 OUT= SRC=192.0.2.1"}
{"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1796319859000000","_SYSTEMD_UNIT":"andaru-engine.service","MESSAGE":[104,105,255]}
{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1796319858000000","PRIORITY":["3","6"],"SYSLOG_IDENTIFIER":["a","b"],"MESSAGE":null}
`
	entries, cursor, err := parseJournalJSON(strings.NewReader(out), 2)
	if err != nil || cursor != "c2" || len(entries) != 2 {
		t.Fatalf("%v %q %v", entries, cursor, err)
	}
	if e := entries[0]; e.Time != "2026-12-03T17:44:19.865578Z" || e.Priority != 4 || e.Identifier != "andaru-firewall" || e.Message != "andaru drop rul_1 IN=ens18 OUT= SRC=192.0.2.1" {
		t.Errorf("first %+v", e)
	}
	// No priority reads as journald's default; bytes that are not UTF-8 are replaced; the unit stands in for an identifier.
	if e := entries[1]; e.Priority != 6 || e.Identifier != "andaru-engine.service" || e.Message != "hi�" {
		t.Errorf("second %+v", e)
	}
	entries, _, err = parseJournalJSON(strings.NewReader(out), 10)
	if err != nil || len(entries) != 3 || entries[2].Identifier != "a" || entries[2].Message != "" || entries[2].Priority != 3 {
		t.Fatalf("third %+v %v", entries, err)
	}
	// A message is scrubbed of the secrets the engine knows.
	defer redact.Learn(nil)
	redact.Learn([]secret.SecretValue{"hunter2secret"})
	entries, _, err = parseJournalJSON(strings.NewReader(`{"__REALTIME_TIMESTAMP":"1","MESSAGE":"login with hunter2secret"}`+"\n"), 10)
	if err != nil || len(entries) != 1 || entries[0].Message != "login with ***" {
		t.Errorf("not scrubbed: %+v %v", entries, err)
	}
	if _, _, err := parseJournalJSON(strings.NewReader("{\"__REALTIME_TIMESTAMP\":\"x\"}\n"), 10); err == nil {
		t.Error("a bad time passed")
	}
}

// What the firewall log's fields say goes beside the entry's text, as far as the entry has them.
func TestLogsFirewallFields(t *testing.T) {
	const line = `{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1796319859865578","PRIORITY":"6","SYSLOG_IDENTIFIER":"andaru-firewall","MESSAGE":"m"`
	for name, c := range map[string]struct{ fields, want string }{
		"tcp": {`,"ANDARU_ACTION":"drop","ANDARU_RULE":"rul_1","ANDARU_DIRECTION":"input","ANDARU_DEVICE":"ens18","ANDARU_SOURCE":"198.51.100.7","ANDARU_DESTINATION":"203.0.113.9","ANDARU_PROTOCOL":"TCP","ANDARU_SOURCE_PORT":"40000","ANDARU_DESTINATION_PORT":"22"`,
			`{"action":"drop","rule":"rul_1","direction":"input","interfaceIn":"ens18","source":"198.51.100.7","destination":"203.0.113.9","protocol":"TCP","sourcePort":40000,"destinationPort":22}`},
		"IPv6 between networks, without ports": {`,"ANDARU_ACTION":"accept","ANDARU_RULE":"rul_1","ANDARU_DIRECTION":"forward","ANDARU_DEVICE":"ens18","ANDARU_DEVICE_OUT":"ens19","ANDARU_SOURCE":"2001:db8::7","ANDARU_DESTINATION":"2001:db8:1::9","ANDARU_PROTOCOL":"ICMPv6"`,
			`{"action":"accept","rule":"rul_1","direction":"forward","interfaceIn":"ens18","interfaceOut":"ens19","source":"2001:db8::7","destination":"2001:db8:1::9","protocol":"ICMPv6"}`},
		"port 0": {`,"ANDARU_ACTION":"drop","ANDARU_RULE":"policy:input","ANDARU_DIRECTION":"input","ANDARU_PROTOCOL":"UDP","ANDARU_SOURCE_PORT":"0","ANDARU_DESTINATION_PORT":"0"`,
			`{"action":"drop","rule":"policy:input","direction":"input","protocol":"UDP","sourcePort":0,"destinationPort":0}`},
		"a packet cut short": {`,"ANDARU_ACTION":"drop","ANDARU_RULE":"policy:input","ANDARU_DIRECTION":"input","ANDARU_DEVICE":"ens18"`,
			`{"action":"drop","rule":"policy:input","direction":"input","interfaceIn":"ens18"}`},
		"a packet that a list's rule for arriving traffic blocked": {`,"PFB_ACTION":"block","PFB_REPEAT":"0","PFB_RULE":"ipl_1","PFB_LIST":"pfB_Abuse_v4","PFB_FEED":"ET_Block_v4","PFB_ENTRY":"198.51.100.0/24","PFB_CLIENT_NAME":"nas","PFB_DIRECTION":"in","PFB_INTERFACE":"ens18","PFB_DEVICE":"ens18","PFB_PROTOCOL":"TCP","PFB_SOURCE":"198.51.100.7","PFB_DESTINATION":"203.0.113.9","PFB_SOURCE_PORT":"40000","PFB_DESTINATION_PORT":"22"`,
			`{"action":"drop","rule":"ipl_1","list":"pfB_Abuse_v4","feed":"ET_Block_v4","entry":"198.51.100.0/24","client":"nas","interface":"ens18","interfaceIn":"ens18","source":"198.51.100.7","destination":"203.0.113.9","protocol":"TCP","sourcePort":40000,"destinationPort":22}`},
		"one that a list's rule for leaving traffic blocked": {`,"PFB_ACTION":"block","PFB_RULE":"ipl_1","PFB_LIST":"pfB_Abuse_v4","PFB_DIRECTION":"out"`, `{"action":"reject","rule":"ipl_1","list":"pfB_Abuse_v4"}`},
		"one that a list allowed":                            {`,"PFB_ACTION":"permit","PFB_RULE":"ipl_1","PFB_LIST":"pfB_Office_v4","PFB_DIRECTION":"in","PFB_DEVICE":"ens18"`, `{"action":"accept","rule":"ipl_1","list":"pfB_Office_v4","interface":"ens18","interfaceIn":"ens18"}`},
		"one that a list matched":                            {`,"PFB_ACTION":"match","PFB_RULE":"ipl_1","PFB_LIST":"pfB_Seen_v6","PFB_DIRECTION":"out","PFB_DEVICE":"ens19","PFB_PROTOCOL":"ICMPV6"`, `{"action":"match","rule":"ipl_1","list":"pfB_Seen_v6","interface":"ens19","protocol":"ICMPv6"}`},
		"lost packets":                                       {`,"ANDARU_LOST":"12"`, `{"lost":12}`},
		"no fields":                                          {``, ``},
	} {
		t.Run(name, func(t *testing.T) {
			entries, _, err := parseJournalJSON(strings.NewReader(line+c.fields+"}\n"), 1)
			if err != nil || len(entries) != 1 {
				t.Fatalf("%+v %v", entries, err)
			}
			got := ""
			if entries[0].Firewall != nil {
				raw, err := json.Marshal(entries[0].Firewall)
				if err != nil {
					t.Fatal(err)
				}
				got = string(raw)
			}
			if got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

// What pfB-DNS answered or blocked goes beside the entry's text, and is no packet of the firewall.
func TestLogsDNSFields(t *testing.T) {
	const line = `{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1796319859865578","PRIORITY":"6","SYSLOG_IDENTIFIER":"pfblockerng","MESSAGE":"m"`
	for name, c := range map[string]struct{ fields, want string }{
		"a block": {`,"PFB_KIND":"dnsbl","PFB_ACTION":"block","PFB_REPEAT":"0","PFB_QNAME":"ads.example","PFB_CLIENT":"192.0.2.10","PFB_BLOCK_TYPE":"DNSBL","PFB_GROUP":"DNSBL_Ads","PFB_EVALUATED":"example","PFB_FEED":"Easy","PFB_QTYPE":"A","PFB_TRANSPORT":"DoT"`,
			`{"action":"block","name":"ads.example","type":"A","client":"192.0.2.10","group":"Ads","feed":"Easy","entry":"example"}`},
		"a policy's block": {`,"PFB_KIND":"dnsbl","PFB_ACTION":"block","PFB_QNAME":"ads.example","PFB_CLIENT":"192.0.2.10","PFB_GROUP":"DNSBL_Ads","PFB_POLICY":"pol_1"`,
			`{"action":"block","name":"ads.example","client":"192.0.2.10","group":"Ads","policy":"pol_1"}`},
		"a lookalike name that is only reported": {`,"PFB_KIND":"dnsbl","PFB_ACTION":"alert","PFB_QNAME":"xn--a","PFB_CLIENT":"192.0.2.10","PFB_GROUP":"DNSBL_Homoglyph","PFB_FEED":"Homoglyph"`,
			`{"action":"alert","name":"xn--a","client":"192.0.2.10","group":"Homoglyph","feed":"Homoglyph"}`},
		"an answer": {`,"PFB_KIND":"dns_reply","PFB_REPLY_FROM":"cache","PFB_QTYPE":"A","PFB_ANSWER_TYPE":"CNAME","PFB_TTL":"300","PFB_QNAME":"www.example","PFB_CLIENT":"192.0.2.10","PFB_ANSWER":"203.0.113.5"`,
			`{"action":"answer","name":"www.example","type":"A","client":"192.0.2.10","answer":"203.0.113.5"}`},
		"an answer that an allowed name has although a feed blocks it": {`,"PFB_KIND":"dns_reply","PFB_REPLY_FROM":"reply","PFB_QNAME":"www.example","PFB_CLIENT":"192.0.2.10","PFB_ANSWER":"203.0.113.5","PFB_POLICY_ACTION":"permit","PFB_POLICY_RULE":".example","PFB_FEED":"Easy","PFB_GROUP":"DNSBL_Ads","PFB_EVALUATED":"www.example"`,
			`{"action":"allow","name":"www.example","client":"192.0.2.10","answer":"203.0.113.5","group":"Ads","feed":"Easy","entry":"www.example","allowedBy":".example"}`},
		"no answer from the servers": {`,"PFB_KIND":"dns_reply","PFB_REPLY_FROM":"servfail","PFB_QTYPE":"A","PFB_QNAME":"www.example","PFB_CLIENT":"192.0.2.10"`,
			`{"action":"fail","name":"www.example","type":"A","client":"192.0.2.10"}`},
		"a server's refusal, also to the firewall's own query": {`,"PFB_KIND":"dns_reply","PFB_REPLY_FROM":"resolver","PFB_QNAME":"www.example","PFB_CLIENT":"127.0.0.1","PFB_ANSWER":"ServFail"`,
			`{"action":"fail","name":"www.example","client":"127.0.0.1","answer":"ServFail"}`},
		"no answer for a name that is allowed": {`,"PFB_KIND":"dns_reply","PFB_REPLY_FROM":"servfail","PFB_QNAME":"www.example","PFB_POLICY_RULE":".example","PFB_FEED":"Easy","PFB_GROUP":"DNSBL_Ads"`,
			`{"action":"fail","name":"www.example","group":"Ads","feed":"Easy","allowedBy":".example"}`},
		"an entry of Unbound": {``, `null`},
		"a packet":            {`,"PFB_KIND":"firewall","PFB_ACTION":"block","PFB_FEED":"ET_Block_v4"`, `null`},
	} {
		t.Run(name, func(t *testing.T) {
			entries, _, err := parseJournalJSON(strings.NewReader(line+c.fields+"}\n"), 1)
			if err != nil || len(entries) != 1 {
				t.Fatalf("%+v %v", entries, err)
			}
			if got, err := json.Marshal(entries[0].DNS); err != nil || string(got) != c.want {
				t.Errorf("%v\ngot  %s\nwant %s", err, got, c.want)
			}
			if c.want != "null" && entries[0].Firewall != nil {
				t.Errorf("a DNS query is a packet: %+v", entries[0].Firewall)
			}
		})
	}
}

// A secret of the store in a query is hidden in the fields as in the text.
func TestLogsDNSFieldsScrubbed(t *testing.T) {
	const hidden = "hooks-3f9a1c77d2.example"
	redact.Learn([]secret.SecretValue{hidden})
	t.Cleanup(func() { redact.Learn(nil) })
	entries, _, err := parseJournalJSON(strings.NewReader(`{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1796319859865578","MESSAGE":"Answered `+hidden+`","PFB_KIND":"dns_reply","PFB_QNAME":"`+hidden+`","PFB_ANSWER":"`+hidden+`","PFB_EVALUATED":"`+hidden+`","PFB_GROUP":"DNSBL_Ads","PFB_POLICY_RULE":"`+hidden+`"}`+"\n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := json.Marshal(entries); err != nil || strings.Contains(string(got), hidden) || !strings.Contains(string(got), `"group":"Ads"`) {
		t.Errorf("%v %s", err, got)
	}
}

// A policy has the name it has now, for who may read the configuration.
func TestLogsDNSPolicyNames(t *testing.T) {
	orig := readJournal
	t.Cleanup(func() { readJournal = orig })
	var args []string
	readJournal = func(_ context.Context, a []string, _ int) ([]logEntry, string, error) {
		args = a
		return []logEntry{{DNS: &dnsEntry{Action: "block", Policy: "pol_1"}}, {Message: "plain"}}, "", nil
	}
	h := newHandlerWithDeps(handlerDeps{ruleNames: func(context.Context) (map[string]string, error) { return map[string]string{"pol_1": "Night"}, nil }})
	for _, c := range []struct {
		caps []authz.Capability
		want string
	}{{[]authz.Capability{authz.LogsRead, authz.ConfigurationRead}, `"policyName":"Night"`}, {[]authz.Capability{authz.LogsRead}, `"policy":"pol_1"}`}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/logs?source=dns", nil), c.caps...))
		if !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%v: %s, want %s", c.caps, rec.Body, c.want)
		}
	}
	asked := strings.Split(args[slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "--output-fields=") })], ",")
	for _, field := range []string{"PFB_KIND", "PFB_ACTION", "PFB_REPLY_FROM", "PFB_QNAME", "PFB_QTYPE", "PFB_CLIENT", "PFB_ANSWER", "PFB_GROUP", "PFB_FEED", "PFB_EVALUATED", "PFB_POLICY", "PFB_POLICY_RULE"} {
		if !slices.Contains(asked, field) {
			t.Errorf("args %q do not ask for %s", args, field)
		}
	}
}

// The firewall log is what two programs write to its journal, and journald's count of what it dropped of theirs. All
// filters must hold for an entry of either; an address matches as source or as destination.
func TestLogsFirewallFilters(t *testing.T) {
	orig := readJournal
	t.Cleanup(func() { readJournal = orig })
	var args []string
	var failure error
	readJournal = func(ctx context.Context, a []string, _ int) ([]logEntry, string, error) {
		args = a
		return []logEntry{}, "", failure
	}
	h := newHandler(nil, nil)
	get := func(query string) *httptest.ResponseRecorder {
		args = nil
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/logs?"+query, nil), authz.LogsRead))
		return rec
	}
	packet := func(unit, prefix, action, rule, source, port string, more ...string) map[string]string {
		fields := map[string]string{"_SYSTEMD_UNIT": unit, prefix + "ACTION": action, prefix + "RULE": rule, prefix + "SOURCE": source, prefix + "DESTINATION": "2001:db8::9", prefix + "DESTINATION_PORT": port}
		for i := 0; i < len(more); i += 2 {
			fields[more[i]] = more[i+1]
		}
		return fields
	}
	const reader, core = "andaru-firewall-log.service", "pfblockerng-core.service"
	entries := map[string]map[string]string{
		"rule drops":     packet(reader, "ANDARU_", "drop", "rul_1a-2b", "2001:db8::7", "22"),
		"rule accepts":   packet(reader, "ANDARU_", "accept", "rul_2", "2001:db8::8", "443"),
		"rule rejects":   packet(reader, "ANDARU_", "reject", "rul_3", "2001:db8::8", "0"),
		"forward":        packet(reader, "ANDARU_", "translate", "pfw_1", "2001:db8::8", "80"),
		"policy":         packet(reader, "ANDARU_", "drop", "policy:input", "2001:db8::8", "23"),
		"list drops":     packet(core, "PFB_", "block", "ipl_1", "2001:db8::7", "22", "PFB_DIRECTION", "in"),
		"list rejects":   packet(core, "PFB_", "block", "ipl_1", "2001:db8::8", "443", "PFB_DIRECTION", "out"),
		"list allows":    packet(core, "PFB_", "permit", "ipl_2", "2001:db8::8", "443", "PFB_DIRECTION", "in"),
		"list matches":   packet(core, "PFB_", "match", "ipl_3", "2001:db8::8", "443", "PFB_DIRECTION", "in"),
		"reader dropped": {"_UID": "0", "_SYSTEMD_UNIT": "systemd-journald@firewall.service", "OBJECT_SYSTEMD_UNIT": reader},
		"Core dropped":   {"_UID": "0", "_SYSTEMD_UNIT": "systemd-journald@firewall.service", "OBJECT_SYSTEMD_UNIT": core},
		"another's":      packet("forger.service", "ANDARU_", "drop", "rul_1a-2b", "2001:db8::7", "22"),
		"another's list": packet("forger.service", "PFB_", "block", "ipl_1", "2001:db8::7", "22", "PFB_DIRECTION", "in"),
	}
	for query, want := range map[string][]string{
		"":                       {"Core dropped", "forward", "list allows", "list drops", "list matches", "list rejects", "policy", "reader dropped", "rule accepts", "rule drops", "rule rejects"},
		"&action=drop":           {"list drops", "policy", "rule drops"},
		"&action=reject":         {"list rejects", "rule rejects"},
		"&action=accept":         {"list allows", "rule accepts"},
		"&action=translate":      {"forward"},
		"&action=match":          {"list matches"},
		"&port=22":               {"list drops", "rule drops"},
		"&port=0":                {"rule rejects"},
		"&rule=policy:input":     {"policy"},
		"&rule=crowdsec":         nil,
		"&rule=rul_1a-2b":        {"rule drops"},
		"&rule=ipl_1":            {"list drops", "list rejects"},
		"&address=2001:DB8:0::7": {"list drops", "rule drops"}, // as the log writes it
		"&address=2001:db8::9":   {"forward", "list allows", "list drops", "list matches", "list rejects", "policy", "rule accepts", "rule drops", "rule rejects"},
		"&action=accept&address=2001:db8::8&port=443&rule=ipl_2&limit=5&cursor=s%3D9": {"list allows"},
		"&action=accept&address=2001:db8::7&port=443&rule=ipl_2":                      nil,
		"&action=match&address=2001:db8::9&port=22":                                   nil,
	} {
		if rec := get("source=firewall" + query); rec.Code != http.StatusOK || rec.Body.String() != "{\"items\":[]}\n" {
			t.Errorf("%s: %d %s", query, rec.Code, rec.Body)
		}
		i := slices.Index(args, "--namespace=firewall")
		if i < 0 {
			t.Fatalf("%s: args %q read another journal", query, args)
		}
		var got []string
		for name, fields := range entries {
			if journalMatch(t, args[i+1:], fields) {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: shows %q, want %q", query, got, want)
		}
	}
	for _, query := range []string{"source=firewall&action=block", "source=firewall&action=--help", "source=firewall&address=--file=/etc/shadow",
		"source=firewall&address=192.0.2.0/24", "source=firewall&address=fe80::1%25eth0", "source=firewall&address=phone", "source=firewall&port=-1",
		"source=firewall&port=022", "source=firewall&port=65536", "source=firewall&port=ssh", "source=firewall&rule=--all", "source=firewall&rule=rul_1%0Ab",
		"source=firewall&rule=%2B", "source=firewall&action=permit", "source=firewall&rule=", "source=firewall&port=1&port=2", "source=dns&action=drop", "source=andaru&address=192.0.2.1"} {
		if rec := get(query); rec.Code != http.StatusBadRequest || args != nil {
			t.Errorf("%s: %d %s, args %q", query, rec.Code, rec.Body, args)
		}
	}
	// The API's description names the same rule IDs as the engine takes, for GET and for HEAD.
	if n := strings.Count(string(openAPIDocument), `"pattern": "`+firewallRulePattern.String()+`"`); n != 2 {
		t.Errorf("%d rule parameters of the OpenAPI document have the pattern %s, want 2", n, firewallRulePattern)
	}
	// A search that the time limit ended has not seen the whole period, and says so.
	failure = fmt.Errorf("journalctl: %w", context.DeadlineExceeded)
	if rec := get("source=firewall&action=drop"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), string(logsTooSlow)) {
		t.Errorf("a slow search: %d %s", rec.Code, rec.Body)
	}
}

// journalctl killed at the time limit is told from one that failed.
func TestReadJournalTimeLimit(t *testing.T) {
	orig := journalctl
	t.Cleanup(func() { journalctl = orig })
	journalctl = filepath.Join(t.TempDir(), "slow")
	if err := os.WriteFile(journalctl, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, _, err := readJournal(ctx, nil, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v", err)
	}
}

// An entry holds a rule's ID. Its name is the one the rule has when the log is read, and only for who may read the
// configuration.
func TestLogsRuleNames(t *testing.T) {
	orig := readJournal
	t.Cleanup(func() { readJournal = orig })
	var args []string
	readJournal = func(_ context.Context, a []string, _ int) ([]logEntry, string, error) {
		args = a
		entry := func(id string) logEntry { return logEntry{Firewall: &firewallEntry{Action: "drop", Rule: id}} }
		return []logEntry{entry("rul_1"), entry("pfw_1"), entry("rul_deleted"), entry("policy:input"), {Firewall: &firewallEntry{Lost: new(3)}}, {Message: "plain"}}, "", nil
	}
	saved, failure := map[string]string{"rul_1": "Allow LAN out", "pfw_1": "Web server"}, error(nil)
	h := newHandlerWithDeps(handlerDeps{ruleNames: func(context.Context) (map[string]string, error) { return saved, failure }})
	names := func(source string, caps ...authz.Capability) (names []string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/logs?source="+source, nil), caps...))
		var page logsPage
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK || len(page.Items) != 6 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		for _, e := range page.Items[:4] {
			names = append(names, e.Firewall.RuleName)
		}
		return names
	}
	if got := names("firewall", authz.LogsRead, authz.ConfigurationRead); !slices.Equal(got, []string{"Allow LAN out", "Web server", "", ""}) {
		t.Errorf("names %q", got)
	}
	asked := strings.Split(args[slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "--output-fields=") })], ",")
	for _, field := range []string{"ANDARU_ACTION", "ANDARU_RULE", "PFB_ACTION", "PFB_RULE", "PFB_LIST", "PFB_FEED", "PFB_ENTRY", "PFB_CLIENT_NAME", "PFB_DIRECTION",
		"PFB_DEVICE", "PFB_SOURCE", "PFB_DESTINATION", "PFB_PROTOCOL", "PFB_SOURCE_PORT", "PFB_DESTINATION_PORT"} {
		if !slices.Contains(asked, field) {
			t.Errorf("args %q do not ask for %s", args, field)
		}
	}
	saved = map[string]string{"rul_1": "LAN to anywhere"}
	if got := names("firewall", authz.LogsRead, authz.ConfigurationRead); got[0] != "LAN to anywhere" {
		t.Errorf("a renamed rule: %q", got)
	}
	if got := names("firewall", authz.LogsRead); !slices.Equal(got, make([]string, 4)) {
		t.Errorf("names without configuration.read: %q", got)
	}
	// The log is readable while the configuration is not.
	saved, failure = nil, errors.New("no store")
	if got := names("firewall", authz.LogsRead, authz.ConfigurationRead); !slices.Equal(got, make([]string, 4)) {
		t.Errorf("names without a store: %q", got)
	}
	// Any program may put such fields into the main journal, so they are the firewall log's alone.
	if names("andaru", authz.LogsRead); slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "ANDARU_") || strings.Contains(a, "PFB_") }) {
		t.Errorf("args %q ask another source for the firewall's fields", args)
	}
}

// The Andaru source is its programs' entries and systemd's about render.AndaruReported, told by the fields journald sets:
// not another program's that names itself as one of Andaru's, nor the add-ons' scripts, which log as andaru-addon-script.
func TestLogsAndaruByTrustedFields(t *testing.T) {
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
		{"systemd about another service", map[string]string{"_SYSTEMD_CGROUP": "/init.scope", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "unbound.service"}, false},
		{"systemd about a unit that a timer runs", map[string]string{"_SYSTEMD_CGROUP": "/init.scope", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "andaru-update-check.service"}, false},
		{"a user as systemd", map[string]string{"_SYSTEMD_CGROUP": "/user.slice/user-1000.slice/session-1.scope", "_UID": "1000", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "pfblockerng-core.service"}, false},
		{"another program of root's as systemd", map[string]string{"_SYSTEMD_CGROUP": "/system.slice/other.service", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "pfblockerng-core.service"}, false},
	} {
		if got := journalMatch(t, logSources["andaru"], e.fields); got != e.want {
			t.Errorf("%s: shown %v", e.name, got)
		}
	}
	for _, unit := range []string{"andaru-engine", "andaru-firewall-log", "andaru-metrics", "andaru-netplane", "andaru-outbound", "andaru-web", "pfblockerng-core", "pfblockerng-outpost"} {
		if !journalMatch(t, logSources["andaru"], map[string]string{"_SYSTEMD_CGROUP": "/init.scope", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": unit + ".service"}) {
			t.Errorf("systemd about %s: not shown", unit)
		}
	}
}

// The DNS source is Unbound's entries, as --unit gives them, and pfB-DNS's answers with journald's count of those it
// dropped: not what else pfBlockerNG's Core says, nor another program's that names itself as pfB-DNS.
func TestLogsDNSSource(t *testing.T) {
	const coredump = "fc2e22bc6ee647b6b90729ab34a250b1"
	for _, e := range []struct {
		name   string
		fields map[string]string
		want   bool
	}{
		{"Unbound", map[string]string{"SYSLOG_IDENTIFIER": "unbound", "_SYSTEMD_UNIT": "unbound.service"}, true},
		{"systemd about Unbound", map[string]string{"_SYSTEMD_CGROUP": "/init.scope", "UNIT": "unbound.service"}, true},
		{"root about Unbound", map[string]string{"_UID": "0", "OBJECT_SYSTEMD_UNIT": "unbound.service"}, true},
		{"Unbound's crash", map[string]string{"_UID": "978", "COREDUMP_UNIT": "unbound.service", "MESSAGE_ID": coredump}, true},
		{"Unbound's crash from root", map[string]string{"_UID": "0", "COREDUMP_UNIT": "unbound.service", "MESSAGE_ID": coredump}, true},
		{"a crash another user claims", map[string]string{"_UID": "1000", "COREDUMP_UNIT": "unbound.service", "MESSAGE_ID": coredump}, false},
		{"not a crash", map[string]string{"_UID": "0", "COREDUMP_UNIT": "unbound.service"}, false},
		{"the journal about another", map[string]string{"_SYSTEMD_UNIT": "systemd-journald@dns.service", "OBJECT_SYSTEMD_UNIT": "forger.service"}, false},
		{"an answer", map[string]string{"SYSLOG_IDENTIFIER": "pfblockerng", "_SYSTEMD_UNIT": "pfblockerng-core.service"}, true},
		{"dropped answers", map[string]string{"_SYSTEMD_UNIT": "systemd-journald@dns.service", "OBJECT_SYSTEMD_UNIT": "pfblockerng-core.service"}, true},
		{"Core about itself", map[string]string{"SYSLOG_IDENTIFIER": "pfblockerng-core", "_SYSTEMD_UNIT": "pfblockerng-core.service"}, false},
		{"Core's dropped messages", map[string]string{"_SYSTEMD_UNIT": "systemd-journald.service", "OBJECT_SYSTEMD_UNIT": "pfblockerng-core.service"}, false},
		{"another service", map[string]string{"SYSLOG_IDENTIFIER": "pfblockerng", "_SYSTEMD_UNIT": "forger.service"}, false},
		{"a user about Unbound", map[string]string{"_UID": "1000", "UNIT": "unbound.service", "OBJECT_SYSTEMD_UNIT": "unbound.service"}, false},
	} {
		if got := journalMatch(t, dnsMatches("0", "978")[1:], e.fields); got != e.want { // the first is the journals to read
			t.Errorf("%s: shown %v", e.name, got)
		}
	}
}

// The source as it runs believes no crash report but root's and systemd-coredump's, whose account an image has in the
// second passwd file only.
func TestLogsDNSCrashReporters(t *testing.T) {
	report := map[string]string{"_UID": "1000", "COREDUMP_UNIT": "unbound.service", "MESSAGE_ID": "fc2e22bc6ee647b6b90729ab34a250b1"}
	if journalMatch(t, logSources["dns"][1:], report) {
		t.Error("another user's crash report is shown")
	}
	etc, lib := filepath.Join(t.TempDir(), "passwd"), filepath.Join(t.TempDir(), "passwd")
	for file, line := range map[string]string{etc: "root:x:0:0::/root:/bin/bash\n", lib: "systemd-coredump:x:978:978:systemd Core Dumper:/:/usr/sbin/nologin\n"} {
		if err := os.WriteFile(file, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := coredumpUIDs(etc, lib); !slices.Equal(got, []string{"0", "978"}) {
		t.Errorf("reporters %q", got)
	}
	if got := coredumpUIDs(etc, lib+".none"); !slices.Equal(got, []string{"0"}) {
		t.Errorf("reporters without the account %q", got)
	}
}

// journalMatch is journalctl(1)'s reading of matches: a field's values are alternatives, an entry matches every field
// named, and "+" separates alternatives. Of units, which hold for all of them, it knows a unit's own entries and root's about it.
func journalMatch(t *testing.T, matches []string, fields map[string]string) bool {
	t.Helper()
	groups := []map[string][]string{{}}
	var units []string
	for _, m := range matches {
		if unit, ok := strings.CutPrefix(m, "--unit="); ok {
			units = append(units, unit)
			continue
		}
		if m == "+" {
			groups = append(groups, map[string][]string{})
			continue
		}
		field, value, ok := strings.Cut(m, "=")
		if !ok || strings.HasPrefix(field, "-") {
			t.Fatalf("not a match: %q", m)
		}
		g := groups[len(groups)-1]
		g[field] = append(g[field], value)
	}
	if units != nil && !slices.Contains(units, fields["_SYSTEMD_UNIT"]) && (fields["_UID"] != "0" || !slices.Contains(units, fields["OBJECT_SYSTEMD_UNIT"])) {
		return false
	}
	return slices.ContainsFunc(groups, func(g map[string][]string) bool {
		for field, values := range g {
			if !slices.Contains(values, fields[field]) {
				return false
			}
		}
		return true
	})
}
