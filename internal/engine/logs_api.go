package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of the log viewer.
const (
	logsQueryInvalid msg.Key = "api.logs.queryInvalid"
	logsUnavailable  msg.Key = "api.logs.unavailable"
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
	// The packets that rules log are in a journal of their own (internal/firewalllog).
	"firewall": {"--namespace=firewall", "--unit=andaru-firewall-log.service"},
	"dhcp":     {"--unit=kea-dhcp4.service", "--unit=kea-dhcp6.service"},
	"dns":      dnsMatches(coredumpUIDs("/etc/passwd", "/usr/lib/passwd")...),
	// By its programs' identifiers from root or from their services' units (render.AndaruRootIdentifiers), and systemd's
	// about render.AndaruReported; not by a unit glob: the helpers run in a transient unit each
	// (andaru-realize-<verb>-<n>, cert-sync in andaru-realize-cert-sync), which it would expand to thousands of matches.
	// A field's values are alternatives, different fields must all match, and "+" joins such sets (journalctl(1)).
	"andaru": andaruMatches(),
}

// dnsMatches are journalctl's matches for the DNS source: Unbound's entries in the main journal, by the filter that
// --unit stands for in systemd 262, and what pfB-DNS answered, in the journal dns ("+" reads both). Core's own messages are in the main one, for the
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
}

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
	if err := cmd.Wait(); err != nil && parseErr == nil {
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
		var raw struct {
			Cursor     string          `json:"__CURSOR"`
			Realtime   string          `json:"__REALTIME_TIMESTAMP"`
			Priority   json.RawMessage `json:"PRIORITY"`
			Identifier json.RawMessage `json:"SYSLOG_IDENTIFIER"`
			Unit       json.RawMessage `json:"_SYSTEMD_UNIT"`
			Message    json.RawMessage `json:"MESSAGE"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			return nil, "", fmt.Errorf("journalctl: %w", err)
		}
		micros, err := strconv.ParseInt(raw.Realtime, 10, 64)
		if err != nil {
			return nil, "", fmt.Errorf("journalctl: an entry's time %q", raw.Realtime)
		}
		priority, err := strconv.Atoi(journalText(raw.Priority))
		if err != nil || priority < 0 || priority > 7 {
			priority = 6 // journald's default when a program gives none
		}
		identifier := journalText(raw.Identifier)
		if identifier == "" {
			identifier = journalText(raw.Unit)
		}
		entries = append(entries, logEntry{
			Time:       time.UnixMicro(micros).UTC().Format(time.RFC3339Nano),
			Priority:   priority,
			Identifier: identifier,
			Message:    redact.Text(journalText(raw.Message), redact.Known()),
		})
		cursor = raw.Cursor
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
// at a time; cursor continues from a page's last entry towards older ones.
func serveLogs(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	invalid := func() { writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(logsQueryInvalid)) }
	if err != nil {
		invalid()
		return
	}
	for key, values := range query {
		switch key {
		case "source", "since", "until", "limit", "cursor":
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
	limit := defaultLogsLimit
	if raw := query.Get("limit"); raw != "" {
		if limit, err = strconv.Atoi(raw); err != nil || limit < 1 || limit > maxLogsLimit || strconv.Itoa(limit) != raw {
			invalid()
			return
		}
	}
	args := []string{"--no-pager", "--quiet", "--output=json", "--reverse", "--lines=" + strconv.Itoa(limit),
		"--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT"}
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
	args = append(args, matches...)
	ctx, cancel := context.WithTimeout(r.Context(), logsTimeout)
	defer cancel()
	entries, cursor, err := readJournal(ctx, args, limit)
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
	page := logsPage{Items: entries}
	if len(entries) == limit {
		page.NextCursor = cursor
	}
	writeJSON(w, r, http.StatusOK, page)
}
