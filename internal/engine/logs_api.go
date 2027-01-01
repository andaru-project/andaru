package engine

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of the log viewer.
const (
	logsQueryInvalid msg.Key = "api.logs.queryInvalid"
	logsUnavailable  msg.Key = "api.logs.unavailable"
	logsTooSlow      msg.Key = "api.logs.tooSlow"
)

const (
	logsPath         = "/api/v1/logs"
	defaultLogsLimit = 100
	maxLogsLimit     = 500
	logsTimeout      = 10 * time.Second
)

// logSources are journalctl's matches for each source; internal/render/syslog.go forwards the same entries, in
// rsyslog's script.
var logSources = map[string][]string{
	// The packets that rules log are in a journal of their own: those of Andaru's rules, which its reader writes
	// (internal/firewalllog), and those of pfBlockerNG's lists, which Core writes.
	"firewall": {"--namespace=firewall", "--unit=andaru-firewall-log.service", "--unit=pfblockerng-core.service"},
	"dhcp":     {"--unit=kea-dhcp4.service", "--unit=kea-dhcp6.service"},
	"dns":      dnsMatches(coredumpUIDs("/etc/passwd", "/usr/lib/passwd")...),
	// By its programs' identifiers from root or from their services' units (render.AndaruRootIdentifiers), and systemd's
	// about render.AndaruReported; not by a unit glob: the helpers run in a transient unit each
	// (andaru-realize-<verb>-<n>, cert-sync in andaru-realize-cert-sync), which it would expand to thousands of matches.
	// A field's values are alternatives, different fields must all match, and "+" joins such sets (journalctl(1)).
	"andaru": andaruMatches(),
}

// dnsMatches are journalctl's matches for the DNS source: Unbound's entries in the main journal, by the filter that
// --unit stands for in systemd 262, and what pfB-DNS answered and blocked, in the journal dns ("+" reads both). Core's own messages are in the main one, for the
// Andaru source, so its unit alone does not tell. A crash report names the unit in a field any program can send, so its
// writer must be one of coredumpUIDs.
func dnsMatches(coredumpUIDs ...string) []string {
	const unbound, core = "unbound.service", "pfblockerng-core.service"
	matches := []string{"--namespace=+dns", "_SYSTEMD_UNIT=" + unbound,
		"+", "_SYSTEMD_CGROUP=/init.scope", "UNIT=" + unbound,
		"+", "_UID=0", "OBJECT_SYSTEMD_UNIT=" + unbound,
		"+", "_SYSTEMD_UNIT=" + core, "SYSLOG_IDENTIFIER=pfblockerng",
		// journald's count of what its rate limit dropped.
		"+", "_SYSTEMD_UNIT=systemd-journald@dns.service", "OBJECT_SYSTEMD_UNIT=" + core,
		"+", "COREDUMP_UNIT=" + unbound, "MESSAGE_ID=" + render.CoredumpMessageID}
	for _, uid := range coredumpUIDs {
		matches = append(matches, "_UID="+uid)
	}
	return matches
}

// coredumpUIDs are the users whose crash reports journalctl's --unit believes: root and systemd-coredump, if one of the
// passwd files names it. An image keeps its system accounts in /usr/lib/passwd (nss-altfiles), which os/user does not
// read in a binary built without cgo.
func coredumpUIDs(passwd ...string) []string {
	for _, file := range passwd {
		data, _ := os.ReadFile(file)
		for line := range strings.Lines(string(data)) {
			if f := strings.Split(line, ":"); len(f) > 2 && f[0] == "systemd-coredump" {
				return []string{"0", f[2]}
			}
		}
	}
	return []string{"0"}
}

// andaruMatches are journalctl's matches for Andaru's entries: its root programs' identifiers from root, each of its
// services' from that service's unit, and what systemd says about render.AndaruReported, such as that one failed.
func andaruMatches() []string {
	matches := []string{"_UID=0"}
	for _, id := range render.AndaruRootIdentifiers {
		matches = append(matches, "SYSLOG_IDENTIFIER="+id)
	}
	for _, s := range render.AndaruServices {
		matches = append(matches, "+", "_SYSTEMD_UNIT="+s+".service", "SYSLOG_IDENTIFIER="+s)
	}
	matches = append(matches, "+", "_SYSTEMD_UNIT=pfblockerng-core.service", "SYSLOG_IDENTIFIER="+render.CoreBouncerIdentifier)
	matches = append(matches, "+", "_SYSTEMD_CGROUP=/init.scope")
	for _, s := range render.AndaruReported {
		matches = append(matches, "UNIT="+s+".service")
	}
	return matches
}

type logEntry struct {
	Time       string `json:"time"`
	Priority   int    `json:"priority"`
	Identifier string `json:"identifier"`
	Message    string `json:"message"`
	// Firewall is what an entry of the firewall log says in fields; nil for one without them.
	Firewall *firewallEntry `json:"firewall,omitempty"`
	// DNS is what pfB-DNS did with a query; nil for an entry of another program.
	DNS *dnsEntry `json:"dns,omitempty"`
}

// dnsEntry is a query that pfB-DNS answered or blocked, as Core's journal has it (eventlog.DNSJournal).
type dnsEntry struct {
	// Action is answer, fail when no server gave an answer, block, alert for a lookalike name that is only reported, or allow for
	// an answer to a name that a group would block.
	Action string `json:"action"`
	Name   string `json:"name,omitempty"`
	Type   string `json:"type,omitempty"`
	Client string `json:"client,omitempty"`
	Answer string `json:"answer,omitempty"`
	// Group is the name that the group had then, or Core's word for a setting that blocked, such as TLD_Allow. Feed and Entry
	// are what of the group had the name.
	Group string `json:"group,omitempty"`
	Feed  string `json:"feed,omitempty"`
	Entry string `json:"entry,omitempty"`
	// AllowedBy is the rule that allowed a name.
	AllowedBy string `json:"allowedBy,omitempty"`
	// Policy is the ID of the policy that decided, and PolicyName the name it has now.
	Policy     string `json:"policy,omitempty"`
	PolicyName string `json:"policyName,omitempty"`
}

// dnsFields are the journal's fields of a dnsEntry, for journalctl's --output-fields.
const dnsFields = ",PFB_KIND,PFB_ACTION,PFB_REPLY_FROM,PFB_QNAME,PFB_QTYPE,PFB_CLIENT,PFB_ANSWER,PFB_GROUP,PFB_FEED,PFB_EVALUATED,PFB_POLICY,PFB_POLICY_RULE"

// dnsRefusals are Core's names of the codes that a server answers with when it does not resolve a name.
var dnsRefusals = []string{"FormErr", "ServFail", "NotImp", "Refused"}

// dnsOf is an entry's query, read with raw; nil if it is about none. Who asks chooses the name, so its fields are scrubbed
// of the secret store's values as an entry's text is.
func dnsOf(raw func(string) string) *dnsEntry {
	known := redact.Known()
	field := func(name string) string { return redact.Text(raw(name), known) }
	e := &dnsEntry{Action: field("PFB_ACTION"), Name: field("PFB_QNAME"), Type: field("PFB_QTYPE"), Client: field("PFB_CLIENT"), Answer: field("PFB_ANSWER"),
		Group: strings.TrimPrefix(field("PFB_GROUP"), "DNSBL_"), Feed: field("PFB_FEED"), Entry: field("PFB_EVALUATED"), Policy: field("PFB_POLICY")}
	switch field("PFB_KIND") {
	case "dnsbl":
		return e
	case "dns_reply":
	default:
		return nil
	}
	if e.Group != "" {
		e.AllowedBy = field("PFB_POLICY_RULE")
	}
	switch {
	case field("PFB_REPLY_FROM") == "servfail" || slices.Contains(dnsRefusals, e.Answer):
		e.Action = "fail"
	case e.Group != "":
		e.Action = "allow"
	default:
		e.Action = "answer"
	}
	return e
}

// firewallEntry is a packet as the firewall log's reader (internal/firewalllog/entry.go) or pfBlockerNG's Core saw it, as
// far as it could read it, or how many packets are missing at this place.
type firewallEntry struct {
	Action string `json:"action,omitempty"`
	// Rule is the ID of what decided: a rule, a port forward, one of pfBlockerNG's lists or a chain's default policy
	// ("policy:input").
	Rule string `json:"rule,omitempty"`
	// RuleName is the name the rule, port forward or list has now, not when the packet came.
	RuleName string `json:"ruleName,omitempty"`
	// List is the name of a list's set, and Feed and Entry are what had put the address into it when the packet came.
	List  string `json:"list,omitempty"`
	Feed  string `json:"feed,omitempty"`
	Entry string `json:"entry,omitempty"`
	// Client is the name that the other address had then.
	Client string `json:"client,omitempty"`
	// Interface is the one Core names, which does not say of a list's packet whether it came in there or was to leave by it.
	Interface       string `json:"interface,omitempty"`
	Direction       string `json:"direction,omitempty"`
	InterfaceIn     string `json:"interfaceIn,omitempty"`
	InterfaceOut    string `json:"interfaceOut,omitempty"`
	Source          string `json:"source,omitempty"`
	Destination     string `json:"destination,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	SourcePort      *int   `json:"sourcePort,omitempty"`
	DestinationPort *int   `json:"destinationPort,omitempty"`
	Lost            *int   `json:"lost,omitempty"`
}

// firewallFields are the journal's fields of a firewallEntry, for journalctl's --output-fields.
const firewallFields = ",ANDARU_ACTION,ANDARU_RULE,ANDARU_DIRECTION,ANDARU_DEVICE,ANDARU_DEVICE_OUT,ANDARU_SOURCE,ANDARU_DESTINATION," +
	"ANDARU_PROTOCOL,ANDARU_SOURCE_PORT,ANDARU_DESTINATION_PORT,ANDARU_LOST," +
	"PFB_ACTION,PFB_RULE,PFB_LIST,PFB_FEED,PFB_ENTRY,PFB_CLIENT_NAME,PFB_DIRECTION,PFB_DEVICE,PFB_SOURCE,PFB_DESTINATION,PFB_PROTOCOL,PFB_SOURCE_PORT,PFB_DESTINATION_PORT"

type firewallAction struct{ andaru, core []string }

// firewallActions are an entry's actions, each with the matches for it in Andaru's entries and in Core's; nil is none. A
// list's rule drops what arrives, whose source the list holds (in), and rejects what leaves (internal/render, listRules).
var firewallActions = map[string]firewallAction{
	"accept":    {[]string{"ANDARU_ACTION=accept"}, []string{"PFB_ACTION=permit"}},
	"drop":      {[]string{"ANDARU_ACTION=drop"}, []string{"PFB_ACTION=block", "PFB_DIRECTION=in"}},
	"reject":    {[]string{"ANDARU_ACTION=reject"}, []string{"PFB_ACTION=block", "PFB_DIRECTION=out"}},
	"translate": {[]string{"ANDARU_ACTION=translate"}, nil},
	"match":     {nil, []string{"PFB_ACTION=match"}},
}

// listAction is the action of an entry: Core's word for what a list's rule did in Andaru's, any other as it is.
func listAction(action, direction string) string {
	switch {
	case action == "permit":
		return "accept"
	case action == "block" && direction == "out":
		return "reject"
	case action == "block":
		return "drop"
	}
	return action
}

// firewallRulePattern is the ID of a rule, a port forward, a list, CrowdSec's rules or a default policy.
var firewallRulePattern = regexp.MustCompile(`^(?:crowdsec|[a-z]+[_:][a-z0-9_-]{1,64})$`)

type logsPage struct {
	Items      []logEntry `json:"items"`
	NextCursor string     `json:"nextCursor,omitempty"`
}

var journalctl = "/usr/bin/journalctl" // tests replace it

// readJournal runs journalctl with args and returns up to limit entries and the last one's cursor; tests replace it.
var readJournal = func(ctx context.Context, args []string, limit int) ([]logEntry, string, error) {
	cmd := exec.CommandContext(ctx, journalctl, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, limit: maxAddonStderrBytes}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	if err := cmd.Start(); err != nil {
		return nil, "", err
	}
	entries, cursor, parseErr := parseJournalJSON(out, limit)
	if parseErr != nil {
		_ = cmd.Process.Kill()
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil, "", fmt.Errorf("journalctl: %w", ctx.Err())
	}
	if err != nil && parseErr == nil {
		return nil, "", fmt.Errorf("journalctl: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return entries, cursor, parseErr
}

// parseJournalJSON reads journalctl's -o json lines. journalctl leaves out a field over 4 KiB (null), which bounds
// each line, and -n the count.
func parseJournalJSON(r io.Reader, limit int) ([]logEntry, string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	entries := []logEntry{}
	cursor := ""
	for scanner.Scan() && len(entries) < limit {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			return nil, "", fmt.Errorf("journalctl: %w", err)
		}
		field := func(name string) string { return journalText(raw[name]) }
		number := func(name string) *int {
			if n, err := strconv.Atoi(field(name)); err == nil {
				return &n
			}
			return nil
		}
		micros, err := strconv.ParseInt(field("__REALTIME_TIMESTAMP"), 10, 64)
		if err != nil {
			return nil, "", fmt.Errorf("journalctl: an entry's time %q", field("__REALTIME_TIMESTAMP"))
		}
		priority, err := strconv.Atoi(field("PRIORITY"))
		if err != nil || priority < 0 || priority > 7 {
			priority = 6 // journald's default when a program gives none
		}
		identifier := cmp.Or(field("SYSLOG_IDENTIFIER"), field("_SYSTEMD_UNIT"))
		// The fields that both programs write have the same names after its prefix; no entry has both.
		prefix := "ANDARU_"
		if field("PFB_ACTION") != "" {
			prefix = "PFB_"
		}
		firewall := &firewallEntry{
			Action:          listAction(field(prefix+"ACTION"), field("PFB_DIRECTION")),
			Rule:            field(prefix + "RULE"),
			List:            field("PFB_LIST"),
			Feed:            field("PFB_FEED"),
			Entry:           field("PFB_ENTRY"),
			Client:          field("PFB_CLIENT_NAME"),
			Interface:       field("PFB_DEVICE"),
			Direction:       field("ANDARU_DIRECTION"),
			InterfaceIn:     field("ANDARU_DEVICE"),
			InterfaceOut:    field("ANDARU_DEVICE_OUT"),
			Source:          field(prefix + "SOURCE"),
			Destination:     field(prefix + "DESTINATION"),
			Protocol:        field(prefix + "PROTOCOL"),
			SourcePort:      number(prefix + "SOURCE_PORT"),
			DestinationPort: number(prefix + "DESTINATION_PORT"),
			Lost:            number("ANDARU_LOST"),
		}
		if prefix == "PFB_" && field("PFB_DIRECTION") == "in" {
			firewall.InterfaceIn = firewall.Interface
		}
		if firewall.Protocol == "ICMPV6" { // Core writes all names in capitals
			firewall.Protocol = "ICMPv6"
		}
		dns := dnsOf(field)
		if dns != nil || *firewall == (firewallEntry{}) {
			firewall = nil
		}
		entries = append(entries, logEntry{
			Time:       time.UnixMicro(micros).UTC().Format(time.RFC3339Nano),
			Priority:   priority,
			Identifier: identifier,
			Message:    redact.Text(field("MESSAGE"), redact.Known()),
			Firewall:   firewall,
			DNS:        dns,
		})
		cursor = field("__CURSOR")
	}
	if err := scanner.Err(); err != nil {
		return nil, "", fmt.Errorf("journalctl: %w", err)
	}
	return entries, cursor, nil
}

// journalText is a journal field as text: journalctl writes a string, an array of bytes when the value is not UTF-8,
// an array of values when the field repeats (the first is taken) and null when the value is too large.
func journalText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []byte
	var numbers []int
	if json.Unmarshal(raw, &numbers) == nil {
		for _, n := range numbers {
			b = append(b, byte(n))
		}
		return strings.ToValidUTF8(string(b), string(utf8.RuneError))
	}
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) == nil && len(values) > 0 {
		return journalText(values[0])
	}
	return ""
}

// serveLogs answers GET /api/v1/logs: one source's entries, newest first, between since and until, a page of limit
// at a time; cursor continues from a page's last entry towards older ones. ruleNames gives a firewall entry its rule's
// name and a DNS entry its policy's.
func serveLogs(w http.ResponseWriter, r *http.Request, ruleNames func(context.Context) (map[string]string, error)) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	invalid := func() { writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(logsQueryInvalid)) }
	if err != nil {
		invalid()
		return
	}
	for key, values := range query {
		switch key {
		case "source", "since", "until", "limit", "cursor":
		case "action", "address", "port", "rule":
			if query.Get("source") != "firewall" {
				invalid()
				return
			}
		default:
			invalid()
			return
		}
		if len(values) != 1 || values[0] == "" {
			invalid()
			return
		}
	}
	matches, ok := logSources[query.Get("source")]
	if !ok {
		invalid()
		return
	}
	filters, ok := firewallFilters(query)
	if !ok {
		invalid()
		return
	}
	limit := defaultLogsLimit
	if raw := query.Get("limit"); raw != "" {
		if limit, err = strconv.Atoi(raw); err != nil || limit < 1 || limit > maxLogsLimit || strconv.Itoa(limit) != raw {
			invalid()
			return
		}
	}
	fields := "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT"
	switch query.Get("source") {
	case "firewall":
		fields += firewallFields
	case "dns":
		fields += dnsFields
	}
	args := []string{"--no-pager", "--quiet", "--output=json", "--reverse", "--lines=" + strconv.Itoa(limit), fields}
	var bounds [2]time.Time
	for i, bound := range []string{"since", "until"} {
		if raw := query.Get(bound); raw != "" {
			at, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil || at.Unix() < 0 {
				invalid()
				return
			}
			bounds[i] = at
			if bound == "since" && query.Get("cursor") != "" {
				continue // journalctl takes one or the other: the entries before it are left out below
			}
			// The journal's clock counts microseconds.
			args = append(args, fmt.Sprintf("--%s=@%d.%06d", bound, at.Unix(), at.Nanosecond()/1000))
		}
	}
	if !bounds[0].IsZero() && !bounds[1].IsZero() && bounds[0].After(bounds[1]) {
		invalid() // journalctl refuses it
		return
	}
	if cursor := query.Get("cursor"); cursor != "" {
		if !addonLogCursorPattern.MatchString(cursor) {
			invalid()
			return
		}
		// With --reverse, after the cursor is older than it.
		args = append(args, "--after-cursor="+cursor)
	}
	args = append(append(args, matches...), filters...)
	ctx, cancel := context.WithTimeout(r.Context(), logsTimeout)
	defer cancel()
	entries, cursor, err := readJournal(ctx, args, limit)
	if errors.Is(err, context.DeadlineExceeded) {
		writeMessage(w, r, http.StatusServiceUnavailable, "LOGS_TOO_SLOW", msg.New(logsTooSlow))
		return
	}
	if err != nil {
		if r.Context().Err() == nil {
			slog.ErrorContext(r.Context(), "logs unavailable", "error", err)
		}
		writeMessage(w, r, http.StatusServiceUnavailable, "LOGS_UNAVAILABLE", msg.New(logsUnavailable))
		return
	}
	// Newest first, so nothing after an entry from before the start is wanted.
	if i := slices.IndexFunc(entries, func(e logEntry) bool {
		at, err := time.Parse(time.RFC3339Nano, e.Time)
		return err == nil && at.Before(bounds[0].Truncate(time.Microsecond))
	}); i >= 0 {
		entries = entries[:i]
	}
	if actor, _ := actorFromRequest(r); ruleNames != nil && (query.Get("source") == "firewall" || query.Get("source") == "dns") && hasCapability(actor, authz.ConfigurationRead) {
		names, err := ruleNames(ctx)
		if err != nil {
			slog.ErrorContext(r.Context(), "the log's rules have no names", "error", err)
		}
		for _, e := range entries {
			if e.Firewall != nil {
				e.Firewall.RuleName = names[e.Firewall.Rule]
			}
			if e.DNS != nil {
				e.DNS.PolicyName = names[e.DNS.Policy]
			}
		}
	}
	page := logsPage{Items: entries}
	if len(entries) == limit {
		page.NextCursor = cursor
	}
	writeJSON(w, r, http.StatusOK, page)
}

// firewallFilters are journalctl's matches for the filters of the firewall log, all of which must hold; false if a value
// is not valid. The journal has an index of its fields, so a search of a full journal of 1 GiB takes about a second.
func firewallFilters(query url.Values) ([]string, bool) {
	actions := firewallAction{[]string{}, []string{}}
	if action := query.Get("action"); action != "" {
		var ok bool
		if actions, ok = firewallActions[action]; !ok {
			return nil, false
		}
	}
	// Each writer's fields have the same names after its prefix.
	var fields []string
	if port := query.Get("port"); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != port {
			return nil, false
		}
		fields = append(fields, "DESTINATION_PORT="+port)
	}
	if rule := query.Get("rule"); rule != "" {
		if !firewallRulePattern.MatchString(rule) {
			return nil, false
		}
		fields = append(fields, "RULE="+rule)
	}
	either := [][]string{fields}
	if raw := query.Get("address"); raw != "" {
		address, err := netip.ParseAddr(raw)
		if err != nil || address.Zone() != "" {
			return nil, false
		}
		either = [][]string{append(slices.Clone(fields), "SOURCE="+address.String()), append(fields, "DESTINATION="+address.String())}
	}
	if query.Get("action") == "" && len(either) == 1 && len(fields) == 0 {
		return nil, true
	}
	var out []string
	for _, w := range []struct {
		prefix  string
		matches []string
	}{{"ANDARU_", actions.andaru}, {"PFB_", actions.core}} {
		if w.matches == nil {
			continue
		}
		for _, fields := range either {
			// "+" separates alternatives, each with all of its matches.
			out = append(append(out, "+"), w.matches...)
			for _, f := range fields {
				out = append(out, w.prefix+f)
			}
		}
	}
	return out[1:], true
}

// savedRuleNames are the names the saved configuration gives its rules, port forwards, IP lists and DNS policies, by ID.
func savedRuleNames(store *config.Store) func(context.Context) (map[string]string, error) {
	return func(ctx context.Context) (map[string]string, error) {
		names := map[string]string{}
		for _, collection := range []config.Collection{config.CollectionRules, config.CollectionPortForwards, config.CollectionPfBlockerNGIPLists, config.CollectionPfBlockerNGPolicies} {
			list, err := store.List(ctx, collection)
			if err != nil {
				return nil, err
			}
			for _, item := range list.Items {
				var rule struct{ ID, Name string }
				if err := json.Unmarshal(item.Value, &rule); err != nil {
					return nil, err
				}
				names[rule.ID] = rule.Name
			}
		}
		return names, nil
	}
}
