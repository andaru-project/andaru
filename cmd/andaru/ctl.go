package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

type ctlRequest struct {
	method, path, kind, tag string
	body                    bool
	status                  int
	// payload is a request body built from flags instead of stdin.
	payload []byte
	// apply marks the requests that change live networking: they take longer and their outcome needs explaining.
	apply string
}

type applyReply struct {
	ID       string
	State    string
	Deadline string
	Reason   *msg.Error
	Files    []json.RawMessage
}

// objectIDPattern is an object's ID. That of a feed of pfBlockerNG's is a UUID alone.
var objectIDPattern = regexp.MustCompile(`^((lnk|seg|zon|adr|svc|rul|dhp|pfw|oto|dh6|vip|rol|ntf|rte|wg|ips|ovp|ddn|ipl|lsc|hok|fcr)_)?[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var applyIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

// errUsage marks a usage error; its text is never printed, the caller prints the command's usage.
var errUsage = errors.New("invalid arguments")

var collections = []string{"links", "segments", "zones", "aliases/addresses", "aliases/ports", "dhcp", "dhcp6", "virtualAddresses", "notifications/channels", "rules", "nat/port-forwards", "nat/one-to-one", "routes", "vpn/wireguard", "vpn/ipsec", "vpn/openvpn", "ddns", "pfblockerng/ipLists", "pfblockerng/ipFeeds", "pfblockerng/scripts", "pfblockerng/hooks", "pfblockerng/credentials"}

// singletons are the configuration objects that exist at most once and have no ID.
var singletons = []string{"management", "nat/outbound", "dns", "upnp", "metrics", "logs", "system", "oidc", "pfblockerng/ipSettings"}

func collectionName(s string) bool { return slices.Contains(collections, s) }
func singletonName(s string) bool  { return slices.Contains(singletons, s) }

// validChanged checks one batch-result item as the store emits it: filter collections are dotted,
// a singleton's or a list order's ID is its collection, and a list order carries only a version.
func validChanged(item config.ChangedView) bool {
	switch item.Collection {
	case config.CollectionManagement, config.CollectionOutboundNAT, config.CollectionDNS, config.CollectionUPnP, config.CollectionMetrics, config.CollectionLogs, config.CollectionSystem, config.CollectionOIDC, config.CollectionPfBlockerNGIPSettings:
		var value map[string]any
		return item.ID == string(item.Collection) && (item.Deleted || validVersion(item.Version) && item.Version != "0" && json.Unmarshal(item.Value, &value) == nil)
	case config.CollectionRules, config.CollectionPortForwards, config.CollectionOneToOneNAT, config.CollectionPfBlockerNGIPLists, config.CollectionPfBlockerNGHooks:
		if item.ID == string(item.Collection) {
			return validVersion(item.Version) && item.Version != "0"
		}
	case config.CollectionLinks, config.CollectionSegments, config.CollectionZones, config.CollectionAddressAliases, config.CollectionPortAliases, config.CollectionDHCP, config.CollectionDHCP6, config.CollectionVirtualAddresses, config.CollectionChannels, config.CollectionRoles, config.CollectionRoutes, config.CollectionWireGuard, config.CollectionIPsec, config.CollectionOpenVPN, config.CollectionDDNS, config.CollectionPfBlockerNGIPFeeds, config.CollectionPfBlockerNGScripts, config.CollectionPfBlockerNGCredentials:
	default:
		return false
	}
	return objectIDPattern.MatchString(item.ID) && (item.Deleted || validObject(config.ObjectView{Value: item.Value, Version: item.Version}))
}
func ctlOperation(args []string, stderr io.Writer) (ctlRequest, error) {
	req := ctlRequest{method: "GET", status: 200}
	if len(args) == 1 {
		switch args[0] {
		case "links":
			req.path = "/api/v1/status/links"
			req.kind = "links"
			return req, nil
		case "prefixes":
			req.path = "/api/v1/status/prefixes"
			req.kind = "prefixes"
			return req, nil
		case "leases":
			req.path = "/api/v1/status/leases"
			req.kind = "leases"
			return req, nil
		case "lldp":
			req.path = "/api/v1/status/lldp"
			req.kind = "lldp"
			return req, nil
		case "offloads":
			req.path = "/api/v1/status/offloads"
			req.kind = "offloads"
			return req, nil
		case "ddns":
			req.path = "/api/v1/status/ddns"
			req.kind = "ddns"
			return req, nil
		case "pfblockerng":
			req.path = "/api/v1/pfblockerng/status"
			req.kind = "pfblockerng"
			return req, nil
		case "openapi":
			req.path = "/api/v1/openapi.json"
			req.kind = "openapi"
			return req, nil
		}
	}
	if len(args) == 3 && args[0] == "ddns" && args[1] == "update" {
		if !objectIDPattern.MatchString(args[2]) || !strings.HasPrefix(args[2], "ddn_") {
			return req, errUsage
		}
		req.method, req.path, req.kind, req.status = "POST", "/api/v1/ddns/"+args[2]+"/update", "accepted", 202
		return req, nil
	}
	if len(args) >= 2 && args[0] == "pfblockerng" && args[1] == "update" {
		fs := flag.NewFlagSet("update", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() {} // the caller prints the command's usage
		parse := fs.Bool("force-parse", false, "")
		download := fs.String("force-download", pfblockerng.DownloadNone, "")
		if e := fs.Parse(args[2:]); e != nil {
			return req, e
		}
		if fs.NArg() > 0 || !slices.Contains(pfblockerng.Downloads, *download) {
			return req, errUsage
		}
		req.method, req.path, req.kind, req.status = "POST", "/api/v1/pfblockerng/update", "accepted", 202
		req.payload, _ = json.Marshal(struct {
			ForceParse    bool   `json:"forceParse"`
			ForceDownload string `json:"forceDownload"`
		}{*parse, *download})
		return req, nil
	}
	if len(args) >= 2 && args[0] == "pfblockerng" {
		return unlockOperation(req, args[1:])
	}
	if len(args) < 2 {
		return req, errUsage
	}
	if args[0] == "config" {
		verb := args[1]
		leaf := args[2:]
		version := ""
		chain := ""
		settings := ""
		if verb == "order" && len(leaf) > 0 {
			// andaru ctl config order rules|nat/port-forwards|nat/one-to-one|pfblockerng/ipLists|pfblockerng/hooks --version V <id>...: the list comes before the flags.
			chain, leaf = leaf[0], leaf[1:]
		}
		if verb == "replace" || verb == "delete" || verb == "order" {
			fs := flag.NewFlagSet(verb, flag.ContinueOnError)
			fs.SetOutput(stderr)
			fs.Usage = func() {} // the caller prints the command's usage
			fs.StringVar(&version, "version", "", "")
			if verb == "delete" {
				fs.StringVar(&settings, "settings", "", "") // uninstalling an add-on: keep or delete its settings
			}
			if e := fs.Parse(leaf); e != nil {
				return req, e
			}
			leaf = fs.Args()
			// "0" is the version of a singleton not yet set.
			if _, e := config.ParseVersion(version); e != nil && !(version == "0" && len(leaf) == 1 && singletonName(leaf[0])) {
				return req, errUsage
			}
		}
		if verb == "order" {
			prefix := map[string]string{"rules": "rul_", "nat/port-forwards": "pfw_", "nat/one-to-one": "oto_", "pfblockerng/ipLists": "ipl_", "pfblockerng/hooks": "hok_"}[chain]
			if prefix == "" {
				return req, errUsage
			}
			for _, id := range leaf {
				if !objectIDPattern.MatchString(id) || !strings.HasPrefix(id, prefix) {
					return req, errUsage
				}
			}
			req.method, req.path, req.kind = "PUT", "/api/v1/config/"+chain+"/order", "order"
			req.tag = `"order.` + version + `"`
			req.payload, _ = json.Marshal(append([]string{}, leaf...))
			return req, nil
		}
		if verb == "delete" && len(leaf) == 2 && leaf[0] == "addons" {
			if settings != "keep" && settings != "delete" || !addon.ValidID(leaf[1]) {
				return req, errUsage
			}
			req.method, req.kind = "DELETE", "ack"
			req.path = "/api/v1/config/addons/" + leaf[1] + "?settings=" + settings
			req.tag = `"` + leaf[1] + "." + version + `"`
			return req, nil
		}
		if settings != "" {
			return req, errUsage
		}
		if len(leaf) == 1 && singletonName(leaf[0]) && (verb == "get" || verb == "replace" || verb == "delete") {
			req.path, req.kind = "/api/v1/config/"+leaf[0], "singleton"
			switch verb {
			case "replace":
				req.method, req.body = "PUT", true
				req.tag = `"` + strings.ReplaceAll(leaf[0], "/", ".") + "." + version + `"`
			case "delete":
				req.method, req.kind = "DELETE", "ack"
				req.tag = `"` + strings.ReplaceAll(leaf[0], "/", ".") + "." + version + `"`
			}
			return req, nil
		}
		if verb == "show" && len(leaf) == 0 {
			req.path = "/api/v1/config"
			req.kind = "snapshot"
			return req, nil
		}
		if verb == "changes" && len(leaf) == 0 {
			req.method = "POST"
			req.path = "/api/v1/config/changes"
			req.kind = "save"
			req.body = true
			return req, nil
		}
		if len(leaf) < 1 || !collectionName(leaf[0]) {
			return req, errUsage
		}
		col := leaf[0]
		base := "/api/v1/config/" + col
		switch verb {
		case "list":
			if len(leaf) != 1 {
				return req, errUsage
			}
			req.path = base
			req.kind = "collection"
		case "create":
			if len(leaf) != 1 {
				return req, errUsage
			}
			req.method = "POST"
			req.path = base
			req.body = true
			req.status = 201
			req.kind = "object"
		case "get", "replace", "delete":
			if len(leaf) != 2 || !objectIDPattern.MatchString(leaf[1]) {
				return req, errUsage
			}
			req.path = base + "/" + url.PathEscape(leaf[1])
			req.kind = "object"
			if verb != "get" {
				req.tag = `"` + leaf[1] + "." + version + `"`
				if verb == "replace" {
					req.method = "PUT"
					req.body = true
				} else {
					req.method = "DELETE"
					req.kind = "ack"
				}
			}
		default:
			return req, errUsage
		}
		return req, nil
	}
	if args[0] == "preview" {
		if args[1] != "network" {
			return req, errUsage
		}
		fs := flag.NewFlagSet("preview network", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() {} // the caller prints the command's usage
		// A flag given as "" (an unset shell variable) must be refused, not read as "the head".
		var saved *config.Version
		fs.Func("saved-version", "", func(s string) error {
			v, e := config.ParseVersion(s)
			saved = &v
			return e
		})
		if e := fs.Parse(args[2:]); e != nil {
			return req, e
		}
		if fs.NArg() != 0 {
			return req, errUsage
		}
		req.path = "/api/v1/preview/network"
		req.kind = "preview"
		if saved != nil {
			req.path += "?" + url.Values{"savedVersion": {string(*saved)}}.Encode()
		}
		return req, nil
	}
	if args[0] == "versions" {
		if args[1] == "get" && len(args) == 3 {
			v, e := config.ParseVersion(args[2])
			if e != nil {
				return req, errUsage
			}
			req.path = "/api/v1/versions/" + url.PathEscape(string(v))
			req.kind = "version"
			return req, nil
		}
		if args[1] != "list" {
			return req, errUsage
		}
		fs := flag.NewFlagSet("versions list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() {} // the caller prints the command's usage
		limit := fs.Int("limit", 50, "")
		before := fs.String("before", "", "")
		if e := fs.Parse(args[2:]); e != nil {
			return req, e
		}
		if fs.NArg() != 0 || *limit < 1 || *limit > 100 {
			return req, errUsage
		}
		q := url.Values{"limit": {strconv.Itoa(*limit)}}
		if *before != "" {
			v, e := config.ParseVersion(*before)
			if e != nil {
				return req, errUsage
			}
			q.Set("before", string(v))
		}
		req.path = "/api/v1/versions?" + q.Encode()
		req.kind = "history"
		return req, nil
	}
	if args[0] == "apply" {
		if args[1] != "network" {
			return req, errUsage
		}
		fs := flag.NewFlagSet("apply network", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() {} // the caller prints the command's usage
		// Required and never defaulted: the operator applies the version they previewed.
		var saved *config.Version
		fs.Func("saved-version", "", func(s string) error {
			v, e := config.ParseVersion(s)
			saved = &v
			return e
		})
		timeout := fs.Int("confirm-timeout", 120, "")
		if e := fs.Parse(args[2:]); e != nil {
			return req, e
		}
		if fs.NArg() != 0 || saved == nil {
			return req, errUsage
		}
		req.method, req.path, req.kind, req.apply = "POST", "/api/v1/applies", "apply", "apply"
		req.payload, _ = json.Marshal(struct {
			SavedVersion          config.Version `json:"savedVersion"`
			ConfirmTimeoutSeconds int            `json:"confirmTimeoutSeconds"`
		}{*saved, *timeout})
		return req, nil
	}
	if args[0] == "sync" {
		// andaru ctl sync role active|standby: the console's way to switch a node cut off from its networks. A switch to
		// standby applies the standby configuration, to confirm as any apply.
		if len(args) != 3 || args[1] != "role" || args[2] != "active" && args[2] != "standby" {
			return req, errUsage
		}
		req.method, req.path, req.kind = "PUT", "/api/v1/sync/role", "role"
		req.payload, _ = json.Marshal(map[string]string{"role": args[2]})
		if args[2] == "standby" {
			req.apply = "standby"
		}
		return req, nil
	}
	if args[0] == "applies" {
		if args[1] == "list" && len(args) == 2 {
			req.path, req.kind = "/api/v1/applies", "applies"
			return req, nil
		}
		if len(args) != 3 || !applyIDPattern.MatchString(args[2]) {
			return req, errUsage
		}
		req.path, req.kind = "/api/v1/applies/"+args[2], "apply"
		switch args[1] {
		case "get":
		case "confirm":
			req.method, req.apply = "POST", "confirm"
			req.path += "/confirmation"
		case "rollback":
			req.method, req.apply = "POST", "rollback"
			req.path += "/rollback"
		default:
			return req, errUsage
		}
		return req, nil
	}
	return req, errUsage
}

// readInput bounds stdin to the request limit and abandons the read when ctx ends.
// shortcut: a blocked read keeps its goroutine until the reader unblocks; the CLI exits right after, so upgrade only if runCtl becomes long-lived.
func readInput(ctx context.Context, r io.Reader) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
		done <- result{data, err}
	}()
	select {
	case res := <-done:
		return res.data, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func unixHTTPClient(socket string, timeout time.Duration) (*http.Client, *http.Transport) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, transport
}

func runCtl(ctx context.Context, socket string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return ctlUsageError(stderr, "")
	}
	name, help := args[0], helpRequested(args[1:])
	if name == "help" {
		if len(args) == 1 || isHelp(args[1]) {
			ctlHelp(stdout)
			return 0
		}
		name, help = args[1], true
	}
	// A command without an entry in ctlCommands does not exist: the help lists every command.
	command, known := findCtlCommand(name)
	if !known {
		return ctlUsageError(stderr, "")
	}
	if help {
		fmt.Fprint(stdout, command.help())
		return 0
	}
	switch name {
	case "backup":
		return runBackup(ctx, socket, args[1:], stdin, stdout, stderr)
	case "factory-reset":
		return runFactoryReset(ctx, socket, args[1:], stdout, stderr)
	case "management":
		return runManagement(ctx, socket, args[1:], stdout, stderr)
	case "ssh":
		return runSSH(ctx, socket, args[1:], stdout, stderr)
	case "users", "tokens", "audit":
		return runIdentity(ctx, socket, args, stdout, stderr)
	}
	spec, e := ctlOperation(args, stderr)
	if e != nil {
		return ctlUsageError(stderr, name)
	}
	payload := spec.payload
	if spec.body {
		payload, e = readInput(ctx, stdin)
		if e != nil || len(payload) > 1<<20 {
			fmt.Fprintln(stderr, "request input could not be read within its size limit")
			return 1
		}
	}
	client, transport := unixHTTPClient(socket, 5*time.Second)
	defer transport.CloseIdleConnections()
	if spec.method != "GET" {
		client.Timeout = 10 * time.Second
	}
	if strings.HasPrefix(spec.path, "/api/v1/pfblockerng/") {
		client.Timeout = 15 * time.Second // the engine gives pfBlockerNG's Core 10 s
	}
	if spec.apply != "" {
		// An apply waits for networkd to settle and may first wait behind the rollback of another.
		client.Timeout = 160 * time.Second
	}
	request, e := http.NewRequestWithContext(ctx, spec.method, "http://unix"+spec.path, bytes.NewReader(payload))
	if e != nil {
		fmt.Fprintln(stderr, "could not construct local engine request")
		return 1
	}
	if spec.body || spec.payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if spec.tag != "" {
		request.Header.Set("If-Match", spec.tag)
	}
	response, e := client.Do(request)
	if e != nil {
		switch {
		case spec.apply != "":
			fmt.Fprintln(stderr, "response unavailable; outcome may be unknown; run: andaru ctl applies list")
		case spec.method == "GET":
			fmt.Fprintln(stderr, "could not reach the local engine")
		case spec.kind == "accepted":
			fmt.Fprintln(stderr, "could not reach the local engine; the update may not have been asked for")
		default:
			fmt.Fprintln(stderr, "response unavailable; outcome may be unknown; read current state before retrying")
		}
		return 1
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	if e != nil || len(body) > responseLimit {
		fmt.Fprintln(stderr, "engine response exceeded its read/size budget")
		return 1
	}
	if response.StatusCode != spec.status {
		if jsontext.Value(body).IsValid() {
			fmt.Fprintln(stderr, string(body))
		} else {
			fmt.Fprintf(stderr, "engine returned HTTP %d\n", response.StatusCode)
		}
		return 1
	}
	if !validEnvelope(spec.kind, body) {
		fmt.Fprintln(stderr, "engine returned an invalid "+spec.kind+" response")
		return 1
	}
	if n, e := stdout.Write(body); e != nil || n != len(body) {
		fmt.Fprintln(stderr, "could not write engine response")
		return 1
	}
	if len(body) == 0 || body[len(body)-1] != '\n' {
		if _, e := io.WriteString(stdout, "\n"); e != nil {
			fmt.Fprintln(stderr, "could not finish engine response")
			return 1
		}
	}
	if spec.apply == "" {
		return 0
	}
	// validEnvelope accepted the body above.
	var reply applyReply
	if spec.apply == "standby" {
		var status struct{ Apply *applyReply }
		if _ = json.Unmarshal(body, &status); status.Apply == nil {
			fmt.Fprintln(stderr, "the engine switched the role but reported no apply of the standby configuration")
			return 1
		}
		reply, spec.apply = *status.Apply, "apply"
	} else {
		_ = json.Unmarshal(body, &reply)
	}
	switch {
	case spec.apply == "apply" && reply.State == "awaiting_confirmation":
		// A session that survived the change does not show that a new one can be opened.
		fmt.Fprintf(stderr, "Live until %s. From a NEW session, run: andaru ctl applies confirm %s\n", reply.Deadline, reply.ID)
	case spec.apply == "apply" && reply.State == "activating":
		// The activation restarts the engine when the web interface's addresses change, ending this request first.
		fmt.Fprintf(stderr, "Apply %[1]s is still activating, and the engine may restart meanwhile. Once it answers, run: andaru ctl applies get %[1]s; when it awaits confirmation, from a NEW session run: andaru ctl applies confirm %[1]s\n", reply.ID)
		return 1
	case spec.apply == "apply":
		fmt.Fprintf(stderr, "apply failed: %s\n", reply.Reason)
		return 1
	case reply.Reason != nil && spec.apply == "confirm":
		fmt.Fprintln(stderr, reply.Reason.Error())
	}
	return 0
}

// unlockOperation is andaru ctl pfblockerng unlocks, unlock ADDRESS [DURATION] and lock ADDRESS. The engine says which
// durations there are.
func unlockOperation(req ctlRequest, args []string) (ctlRequest, error) {
	const path = "/api/v1/pfblockerng/unlocks"
	if len(args) == 1 && args[0] == "unlocks" {
		req.path, req.kind = path, "unlocks"
		return req, nil
	}
	if len(args) < 2 {
		return req, errUsage
	}
	address, err := netip.ParseAddr(args[1])
	if err != nil {
		return req, errUsage
	}
	req.kind = "queued"
	switch {
	case args[0] == "unlock" && len(args) <= 3:
		duration := "5m"
		if len(args) == 3 {
			duration = args[2]
		}
		req.method, req.path = "POST", path
		req.payload, err = json.Marshal(map[string]string{"address": address.String(), "duration": duration})
		return req, err
	case args[0] == "lock" && len(args) == 2:
		req.method, req.path = "DELETE", path+"/"+url.PathEscape(address.String())
		return req, nil
	}
	return req, errUsage
}
func validVersion(v config.Version) bool { _, e := config.ParseVersion(string(v)); return e == nil }
func validObject(v config.ObjectView) bool {
	if !validVersion(v.Version) || v.Version == "0" {
		return false
	}
	var value struct{ ID, Name string }
	if e := json.Unmarshal(v.Value, &value); e != nil {
		return false
	}
	return objectIDPattern.MatchString(value.ID) && value.Name != ""
}
func validDeclarationView(raw json.RawMessage) bool {
	var d struct {
		SchemaVersion          int
		Links, Segments, Zones []json.RawMessage
	}
	return json.Unmarshal(raw, &d) == nil && d.SchemaVersion == 4 && d.Links != nil && d.Segments != nil && d.Zones != nil
}
func validEnvelope(kind string, body []byte) bool {
	if !jsontext.Value(body).IsValid() {
		return false
	}
	var document map[string]json.RawMessage
	if e := json.Unmarshal(body, &document); e != nil || document == nil {
		return false
	}
	switch kind {
	case "links", "lldp", "offloads":
		var items []json.RawMessage
		return json.Unmarshal(document["items"], &items) == nil && items != nil
	case "prefixes":
		var wans []json.RawMessage
		return json.Unmarshal(document["wans"], &wans) == nil && wans != nil
	case "ddns":
		var entries []json.RawMessage
		return json.Unmarshal(document["entries"], &entries) == nil && entries != nil
	case "pfblockerng":
		var lists []json.RawMessage
		return json.Unmarshal(document["lists"], &lists) == nil && lists != nil
	case "unlocks":
		var unlocks []json.RawMessage
		return json.Unmarshal(document["unlocks"], &unlocks) == nil && unlocks != nil
	case "queued":
		var queued *bool
		return json.Unmarshal(document["queued"], &queued) == nil && queued != nil
	case "accepted":
		var ok bool
		return json.Unmarshal(document["ok"], &ok) == nil && ok
	case "leases":
		var v4, v6 []json.RawMessage
		return json.Unmarshal(document["v4"], &v4) == nil && v4 != nil && json.Unmarshal(document["v6"], &v6) == nil && v6 != nil
	case "openapi":
		var version string
		var paths map[string]json.RawMessage
		return json.Unmarshal(document["openapi"], &version) == nil && version != "" && json.Unmarshal(document["paths"], &paths) == nil && paths != nil
	case "object":
		var v config.ObjectView
		return json.Unmarshal(body, &v) == nil && validObject(v)
	case "snapshot":
		var v config.SnapshotView
		return json.Unmarshal(body, &v) == nil && v.State == "saved" && validVersion(v.SavedVersion) && v.UnusedSecrets != nil && validDeclarationView(v.Value)
	case "singleton":
		var v config.ObjectView
		var value map[string]any
		// An unset singleton reads as a null value at version 0, and only it.
		return json.Unmarshal(body, &v) == nil && validVersion(v.Version) && json.Unmarshal(v.Value, &value) == nil && (value == nil) == (v.Version == "0")
	case "collection":
		var v config.CollectionView
		if json.Unmarshal(body, &v) != nil || v.State != "saved" || !validVersion(v.SavedVersion) || v.Items == nil {
			return false
		}
		for _, item := range v.Items {
			if !validObject(item) {
				return false
			}
		}
		return true
	case "save":
		var v config.SaveResult
		if json.Unmarshal(body, &v) != nil || v.State != "saved" || !validVersion(v.SavedVersion) || v.Items == nil || v.Created == nil {
			return false
		}
		for _, item := range v.Items {
			if !validChanged(item) {
				return false
			}
		}
		return true
	case "order":
		var v struct {
			State                 string
			SavedVersion, Version config.Version
			Order                 []string
		}
		return json.Unmarshal(body, &v) == nil && v.State == "saved" && validVersion(v.SavedVersion) && validVersion(v.Version) && v.Version != "0" && v.Order != nil
	case "ack":
		var v struct {
			State        string
			SavedVersion config.Version
		}
		return json.Unmarshal(body, &v) == nil && v.State == "saved" && validVersion(v.SavedVersion)
	case "history":
		var v config.HistoryView
		if json.Unmarshal(body, &v) != nil || v.State != "saved" || v.Items == nil {
			return false
		}
		for _, item := range v.Items {
			if !validVersion(item.ID) || item.ChangedObjectCount < 0 {
				return false
			}
		}
		return v.NextBefore == nil || validVersion(*v.NextBefore)
	case "preview":
		var v struct {
			State                     string
			SavedVersion              config.Version
			Realizable                *bool
			Resolved, Files, Findings []json.RawMessage
		}
		return json.Unmarshal(body, &v) == nil && v.State == "preview" && validVersion(v.SavedVersion) && v.Realizable != nil && v.Resolved != nil && v.Files != nil && v.Findings != nil
	case "apply":
		var v applyReply
		return json.Unmarshal(body, &v) == nil && applyIDPattern.MatchString(v.ID) && v.State != "" && v.Files != nil
	case "role":
		// The sync status; after a switch to standby, with the apply of the standby configuration.
		var v struct {
			Role  string
			Apply *json.RawMessage
		}
		if json.Unmarshal(body, &v) != nil || v.Role != "active" && v.Role != "standby" {
			return false
		}
		return v.Apply == nil || validEnvelope("apply", *v.Apply)
	case "applies":
		var v struct {
			Pointers map[string]*string
			Items    []applyReply
		}
		if json.Unmarshal(body, &v) != nil || v.Pointers == nil || v.Items == nil {
			return false
		}
		for _, item := range v.Items {
			if !applyIDPattern.MatchString(item.ID) || item.State == "" || item.Files == nil {
				return false
			}
		}
		return true
	case "version":
		var v config.VersionView
		return json.Unmarshal(body, &v) == nil && v.State == "saved" && validVersion(v.ID) && v.Changes != nil && validDeclarationView(v.Value)
	}
	return false
}
