package engine

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the inventory API.
const (
	inventoryConnectionsQueryInvalid msg.Key = "api.inventory.connectionsQueryInvalid"
	inventoryConnectionsUnavailable  msg.Key = "api.inventory.connectionsUnavailable"
	inventoryInterfacesUnavailable   msg.Key = "api.inventory.interfacesUnavailable"
	inventoryLeasesUnavailable       msg.Key = "api.inventory.leasesUnavailable"
	inventoryLldpUnavailable         msg.Key = "api.inventory.lldpUnavailable"
	inventoryOffloadsUnavailable     msg.Key = "api.inventory.offloadsUnavailable"
	inventoryPrefixesUnavailable     msg.Key = "api.inventory.prefixesUnavailable"
	inventorySystemUnavailable       msg.Key = "api.inventory.systemUnavailable"
	inventoryUsageQueryInvalid       msg.Key = "api.inventory.usageQueryInvalid"
	inventoryUsageUnavailable        msg.Key = "api.inventory.usageUnavailable"
)

//go:embed openapi.json
var openAPIDocument []byte

type peerKey struct{}

type peerIdentity struct {
	uid      uint32
	verified bool
	web      bool
}

type linksResponse struct {
	Items []host.LinkStatus `json:"items"`
}

type lldpResponse struct {
	Items []host.LLDPNeighbor `json:"items"`
}

type offloadsResponse struct {
	Items []host.DeviceOffloads `json:"items"`
}

type errorDetail = config.FieldError

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Key and Params name the message in the web UI's catalog, as config.FieldError's do.
	Key     string          `json:"key,omitempty"`
	Params  map[string]any  `json:"params,omitempty"`
	Details []errorDetail   `json:"details"`
	Current *config.Current `json:"current,omitempty"`
	// Findings explain a refused apply in the preview's own vocabulary.
	Findings []render.Finding `json:"findings,omitempty"`
}

type errorResponse struct {
	Error errorBody `json:"error"`
}

// prefixesRoot is where the prefix view reads the host's files; tests point it elsewhere.
var prefixesRoot = ""

// leasesRoot is where the lease view reads the host's files; tests point it elsewhere.
var leasesRoot = ""

// leasesNow supplies the clock used to evaluate lease expiry; tests pin it.
var leasesNow = time.Now

// readLLDP reads live LLDP neighbors from systemd-networkd; tests swap it.
var readLLDP = host.ReadLLDPNeighbors

// readOffloads reads the live offloads of the Ethernet devices; tests swap it.
var readOffloads = host.ReadOffloads

// offloadsRoot is where the offload view reads recorded defaults and .link files; tests point it elsewhere.
var offloadsRoot = ""

// systemRoot is where the system description reads the kernel's files and the web certificate; tests point it elsewhere.
var systemRoot = ""

// systemResponse is the box's description beside the Andaru version that serves it.
type systemResponse struct {
	Version  string                    `json:"version"`
	SafeMode generation.SafeModeStatus `json:"safeMode"`
	// WebCertificateSHA256 is the fingerprint of the certificate the web interface serves, when it has one.
	WebCertificateSHA256 string                    `json:"webCertificateSha256,omitempty"`
	Recovery             generation.RecoveryStatus `json:"recovery"`
	host.SystemInfo
}

func newHandler(readLinks func(context.Context) ([]host.LinkStatus, error), configuration http.Handler) http.Handler {
	return newHandlerWithAPIs(readLinks, configuration, nil, nil)
}

func newHandlerWithAPIs(readLinks func(context.Context) ([]host.LinkStatus, error), configuration, identityAPI, auditAPI http.Handler) http.Handler {
	return newHandlerWithFleet(readLinks, configuration, identityAPI, auditAPI, nil)
}

func newHandlerWithFleet(readLinks func(context.Context) ([]host.LinkStatus, error), configuration, identityAPI, auditAPI, fleetAPI http.Handler) http.Handler {
	return newHandlerWithServices(readLinks, configuration, identityAPI, auditAPI, fleetAPI, nil)
}

func newHandlerWithServices(readLinks func(context.Context) ([]host.LinkStatus, error), configuration, identityAPI, auditAPI, fleetAPI, updateAPI http.Handler) http.Handler {
	return newHandlerWithAllServices(readLinks, configuration, identityAPI, auditAPI, fleetAPI, updateAPI, nil, nil, nil)
}

type handlerDeps struct {
	readLinks        func(context.Context) ([]host.LinkStatus, error)
	configuration    http.Handler
	identityAPI      http.Handler
	auditAPI         http.Handler
	fleetAPI         http.Handler
	updateAPI        http.Handler
	hostnameAPI      http.Handler
	notificationsAPI http.Handler
	aliasesAPI       http.Handler
	addonsAPI        http.Handler
	addonCatalogAPI  http.Handler
	pkiAPI           http.Handler
	acmeAPI          http.Handler
	wireguardAPI     http.Handler
	ipsecAPI         http.Handler
	upnpAPI          http.Handler
	ruleCountersAPI  http.Handler
	openvpnAPI       http.Handler
	ddnsAPI          http.Handler
	pfbAPI           http.Handler
	trafficAPI       http.Handler
	syncAPI          http.Handler
	retentionAPI     http.Handler
	stateDir         string
	// ruleNames are the names of the rules and port forwards by ID, for the firewall log.
	ruleNames func(context.Context) (map[string]string, error)
	// onTrial says that an update is on trial; nil is never.
	onTrial func() bool
}

func newHandlerWithAllServices(readLinks func(context.Context) ([]host.LinkStatus, error), configuration, identityAPI, auditAPI, fleetAPI, updateAPI, hostnameAPI, notificationsAPI, aliasesAPI http.Handler) http.Handler {
	return newHandlerWithDeps(handlerDeps{
		readLinks:        readLinks,
		configuration:    configuration,
		identityAPI:      identityAPI,
		auditAPI:         auditAPI,
		fleetAPI:         fleetAPI,
		updateAPI:        updateAPI,
		hostnameAPI:      hostnameAPI,
		notificationsAPI: notificationsAPI,
		aliasesAPI:       aliasesAPI,
	})
}

func newHandlerWithDeps(d handlerDeps) http.Handler {
	readLinks, configuration, identityAPI, auditAPI, fleetAPI, updateAPI, hostnameAPI, notificationsAPI, aliasesAPI, addonsAPI, stateDir :=
		d.readLinks, d.configuration, d.identityAPI, d.auditAPI, d.fleetAPI, d.updateAPI, d.hostnameAPI, d.notificationsAPI, d.aliasesAPI, d.addonsAPI, d.stateDir
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if _, ok := authorizeRequest(w, r); !ok {
			return
		}
		if refusedInTrial(w, r, d.onTrial) {
			return
		}
		if (r.URL.Path == "/api/v1/capabilities" || r.URL.Path == "/api/v1/roles" || r.URL.Path == "/api/v1/admin-password" || strings.HasPrefix(r.URL.Path, "/api/v1/users") || strings.HasPrefix(r.URL.Path, "/api/v1/tokens")) && identityAPI != nil {
			identityAPI.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/v1/system/hostname" && hostnameAPI != nil {
			hostnameAPI.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/audit/") && auditAPI != nil {
			auditAPI.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, fleetAPIPrefix+"/") && fleetAPI != nil {
			fleetAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == notificationsPath || strings.HasPrefix(r.URL.Path, notificationsPath+"/")) && notificationsAPI != nil {
			notificationsAPI.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, aliasesPath+"/") && aliasesAPI != nil {
			aliasesAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == updateAPIPrefix || strings.HasPrefix(r.URL.Path, updateAPIPrefix+"/")) && updateAPI != nil {
			updateAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == addonCatalogPath || r.URL.Path == addonCatalogRefreshPath) && d.addonCatalogAPI != nil {
			d.addonCatalogAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == addonsAPIPrefix || strings.HasPrefix(r.URL.Path, addonsAPIPrefix+"/")) && addonsAPI != nil {
			addonsAPI.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, pkiAPIPrefix+"/") && d.pkiAPI != nil {
			d.pkiAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == acmeStatusPath || strings.HasPrefix(r.URL.Path, acmeOrdersPrefix)) && d.acmeAPI != nil {
			d.acmeAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == wireguardStatusPath || strings.HasPrefix(r.URL.Path, wireguardAPIPrefix)) && d.wireguardAPI != nil {
			d.wireguardAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == ipsecStatusPath || strings.HasPrefix(r.URL.Path, ipsecAPIPrefix)) && d.ipsecAPI != nil {
			d.ipsecAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == upnpStatusPath || r.URL.Path == upnpClearPath) && d.upnpAPI != nil {
			d.upnpAPI.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == ruleCountersPath && d.ruleCountersAPI != nil {
			d.ruleCountersAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == openvpnStatusPath || strings.HasPrefix(r.URL.Path, openvpnAPIPrefix)) && d.openvpnAPI != nil {
			d.openvpnAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == pfbStatusPath || r.URL.Path == pfbUpdatePath || r.URL.Path == pfbCatalogPath || r.URL.Path == pfbCountriesPath || r.URL.Path == pfbDoHServersPath || r.URL.Path == pfbTextCheckPath ||
			r.URL.Path == pfbUpstreamCheckPath || r.URL.Path == pfbUnlocksPath || strings.HasPrefix(r.URL.Path, pfbUnlockPath) || strings.HasPrefix(r.URL.Path, pfbAddressPath)) && d.pfbAPI != nil {
			d.pfbAPI.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == trafficSimulatePath && d.trafficAPI != nil {
			d.trafficAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == ddnsStatusPath || strings.HasPrefix(r.URL.Path, ddnsAPIPrefix)) && d.ddnsAPI != nil {
			d.ddnsAPI.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == syncAPIPath || strings.HasPrefix(r.URL.Path, syncAPIPath+"/")) && d.syncAPI != nil {
			d.syncAPI.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == retentionPath && d.retentionAPI != nil {
			d.retentionAPI.ServeHTTP(w, r)
			return
		}
		saved := r.URL.Path == "/api/v1/schema" || r.URL.Path == "/api/v1/config" || strings.HasPrefix(r.URL.Path, "/api/v1/config/") || r.URL.Path == "/api/v1/versions" || strings.HasPrefix(r.URL.Path, "/api/v1/versions/") || r.URL.Path == previewPath || isBackupPath(r.URL.Path)
		if saved || isAppliesPath(r.URL.Path) {
			configuration.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status/links", "/api/v1/status/prefixes", "/api/v1/status/leases", "/api/v1/status/lldp", "/api/v1/status/offloads", "/api/v1/status/system", "/api/v1/status/usage", "/api/v1/status/traffic", "/api/v1/status/connections", "/api/v1/openapi.json", logsPath:
		default:
			writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
			return
		}
		if r.URL.Path == logsPath {
			serveLogs(w, r, d.ruleNames)
			return
		}
		if r.URL.Path == "/api/v1/openapi.json" {
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(openAPIDocument)
			}
			return
		}
		if r.URL.Path == "/api/v1/status/prefixes" {
			view, err := generation.ReadPrefixView(prefixesRoot)
			if err != nil {
				slog.ErrorContext(r.Context(), "delegated prefixes unavailable", "error", err)
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryPrefixesUnavailable))
				return
			}
			writeJSON(w, r, http.StatusOK, view)
			return
		}
		if r.URL.Path == "/api/v1/status/leases" {
			view, err := generation.ReadLeaseView(leasesRoot, leasesNow())
			if err != nil {
				slog.ErrorContext(r.Context(), "DHCP leases unavailable", "error", err)
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryLeasesUnavailable))
				return
			}
			writeJSON(w, r, http.StatusOK, view)
			return
		}
		if r.URL.Path == "/api/v1/status/lldp" {
			neighbors, err := readLLDP(r.Context())
			if err != nil {
				if r.Context().Err() == nil {
					slog.ErrorContext(r.Context(), "LLDP neighbors unavailable", "error", err)
				}
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryLldpUnavailable))
				return
			}
			if neighbors == nil {
				neighbors = []host.LLDPNeighbor{}
			}
			writeJSON(w, r, http.StatusOK, lldpResponse{Items: neighbors})
			return
		}
		if r.URL.Path == "/api/v1/status/offloads" {
			devices, err := readOffloads(r.Context())
			if err != nil {
				if r.Context().Err() == nil {
					slog.ErrorContext(r.Context(), "device offloads unavailable", "error", err)
				}
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryOffloadsUnavailable))
				return
			}
			if devices == nil {
				devices = []host.DeviceOffloads{}
			}
			if r.Method != http.MethodHead {
				generation.FillOffloadDefaults(offloadsRoot, devices)
			}
			writeJSON(w, r, http.StatusOK, offloadsResponse{Items: devices})
			return
		}
		if r.URL.Path == "/api/v1/status/traffic" {
			// since is the time of the newest reading a client holds: it is sent what came after. It is the one
			// parameter, once, with a value. ParseQuery, not URL.Query, which drops what it cannot parse.
			query, err := url.ParseQuery(r.URL.RawQuery)
			var since time.Time
			if values, given := query["since"]; err == nil && given {
				if len(values) == 1 {
					since, err = time.Parse(time.RFC3339Nano, values[0])
				} else {
					err = errors.New("since given more than once")
				}
				delete(query, "since")
			}
			if err != nil || len(query) != 0 {
				writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(inventoryUsageQueryInvalid))
				return
			}
			writeJSON(w, r, http.StatusOK, traffic.view(since))
			return
		}
		if r.URL.Path == "/api/v1/status/connections" {
			// filter is the one parameter, once, and short: each of its words is sought in every connection.
			query, err := url.ParseQuery(r.URL.RawQuery)
			filter, given := query.Get("filter"), len(query["filter"])
			delete(query, "filter")
			if err != nil || given > 1 || len(query) != 0 || len(filter) > 200 {
				writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(inventoryConnectionsQueryInvalid))
				return
			}
			list, err := host.ReadConnections(systemRoot, filter)
			if err != nil {
				slog.ErrorContext(r.Context(), "connection tracking table unavailable", "error", err)
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryConnectionsUnavailable))
				return
			}
			writeJSON(w, r, http.StatusOK, list)
			return
		}
		if r.URL.Path == "/api/v1/status/usage" {
			usage, err := host.ReadUsage(systemRoot, time.Now())
			if err != nil {
				slog.ErrorContext(r.Context(), "system usage unavailable", "error", err)
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryUsageUnavailable))
				return
			}
			writeJSON(w, r, http.StatusOK, usage)
			return
		}
		if r.URL.Path == "/api/v1/status/system" {
			info, err := host.ReadSystemInfo(systemRoot, time.Now())
			if err != nil {
				slog.ErrorContext(r.Context(), "system description unavailable", "error", err)
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventorySystemUnavailable))
				return
			}
			writeJSON(w, r, http.StatusOK, systemResponse{Version: buildVersion, SafeMode: generation.ReadSafeMode(systemRoot, stateDir), WebCertificateSHA256: generation.WebCertificateSHA256(systemRoot), Recovery: generation.ReadRecovery(systemRoot), SystemInfo: info})
			return
		}
		links, err := readLinks(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "interface inventory unavailable", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(inventoryInterfacesUnavailable))
			return
		}
		if links == nil {
			links = []host.LinkStatus{}
		}
		writeJSON(w, r, http.StatusOK, linksResponse{Items: links})
	})
}

// writeMessage writes m as the response's error: code for clients to branch on, m's key and params for the UI, and its
// Log as the English message.
func writeMessage(w http.ResponseWriter, r *http.Request, status int, code string, m *msg.Error) {
	writeJSON(w, r, status, errorResponse{Error: errorBody{Code: code, Message: m.Error(), Key: string(m.Key), Params: m.Params, Details: []errorDetail{}}})
}

// secretLearner reads the secret store's values (read) for the engine's outputs (logs, bus events, API errors) to
// scrub, once each time it is called: at the start and after each save, which may add or replace one.
func secretLearner(ctx context.Context, read func(context.Context) ([]secret.SecretValue, error)) func() {
	var learning sync.Mutex
	return func() {
		learning.Lock() // one read at a time, so the last to finish read the last save
		defer learning.Unlock()
		values, err := read(ctx)
		if err != nil {
			slog.Error("the engine's outputs are scrubbed of the secrets it knew before", "error", err)
			return
		}
		redact.Learn(values)
	}
}

// writeJSON writes body as the response; an error's scrubbed of the secrets the engine knows (redact.KnownData), as its
// message and params may carry a library's or a remote service's text.
// A failure of a request its client left is answered 499 alone (clientLeft), as a configuration read's is.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	if status >= http.StatusInternalServerError && clientLeft(r) {
		w.WriteHeader(clientClosedRequest)
		return
	}
	b, err := json.Marshal(body)
	if err != nil {
		slog.ErrorContext(r.Context(), "write engine API response", "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if status >= http.StatusBadRequest {
		b = redact.JSON(b, redact.KnownData())
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(append(b, '\n'))
	}
}
