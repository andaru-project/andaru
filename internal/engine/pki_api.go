package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the PKI API.
const (
	pkiCACannotSign             msg.Key = "api.pki.caCannotSign"
	pkiCACreateFailed           msg.Key = "api.pki.caCreateFailed"
	pkiCaKeyMissing             msg.Key = "api.pki.caKeyMissing"
	pkiCaKeyUnavailable         msg.Key = "api.pki.caKeyUnavailable"
	pkiCaUnknown                msg.Key = "api.pki.caUnknown"
	pkiCertificateIssueFailed   msg.Key = "api.pki.certificateIssueFailed"
	pkiEncodeFailed             msg.Key = "api.pki.encodeFailed"
	pkiIdAllocationFailed       msg.Key = "api.pki.idAllocationFailed"
	pkiImportFailed             msg.Key = "api.pki.importFailed"
	pkiKeyAlgorithmInvalid      msg.Key = "api.pki.keyAlgorithmInvalid"
	pkiKeyGenerationFailed      msg.Key = "api.pki.keyGenerationFailed"
	pkiNameInvalid              msg.Key = "api.pki.nameInvalid"
	pkiRequestInvalidJSON       msg.Key = "api.pki.requestInvalidJSON"
	pkiRequestTooLarge          msg.Key = "api.pki.requestTooLarge"
	pkiSavedResponseUnavailable msg.Key = "api.pki.savedResponseUnavailable"
	pkiStoreUnavailable         msg.Key = "api.pki.storeUnavailable"
	pkiTLSCryptKeyInvalid       msg.Key = "api.pki.tlsCryptKeyInvalid"
)

const (
	pkiAPIPrefix       = "/api/v1/pki"
	pkiConfigPrefix    = "/api/v1/config/pki/"
	certSyncTempGlob   = "cert-sync-*.json"
	certSyncRetryDelay = 5 * time.Second
	certSyncTimeout    = 30 * time.Second
	pkiAuditTimeout    = 5 * time.Second
)

// pkiKinds maps the PKI collections' path names to their collections.
var pkiKinds = map[string]config.Collection{"cas": config.CollectionCAs, "certificates": config.CollectionCertificates, "tls-crypt-keys": config.CollectionTLSCryptKeys}

type pendingRenewal struct {
	id string
	r  renewal
}

// certSync keeps the certificates the live generation's services name in place, as the saved head holds them now:
// on startup, after each activation or rollback, and when a certificate is renewed or replaced. It stages them for
// andaru realize cert-sync, which opens no database.
type certSync struct {
	stateDir   string
	runtimeDir string
	catalog    catalogAt
	bindings   func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error)
	realize    func(ctx context.Context, file string) error
	events     *bus.Bus

	mu              sync.Mutex
	last            string // the live generation and payload last placed, hashed, so an unchanged sync spawns nothing
	pendingRenewals []pendingRenewal
	wake            chan struct{}
}

func newCertSync(stateDir, runtimeDir string, catalog catalogAt,
	bindings func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error),
	realize func(ctx context.Context, file string) error) *certSync {
	if matches, err := filepath.Glob(filepath.Join(runtimeDir, certSyncTempGlob)); err == nil {
		for _, m := range matches {
			_ = os.Remove(m) // left by a killed engine; each holds private keys
		}
	}
	return &certSync{stateDir: stateDir, runtimeDir: runtimeDir, catalog: catalog, bindings: bindings, realize: realize, wake: make(chan struct{}, 1)}
}

func (c *certSync) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// invalidate clears the cached placement hash before nudging, so even a failed activation that restored the
// previous generation's stale certificate files without changing Pointers.Live still re-syncs renewed certs.
func (c *certSync) invalidate() {
	c.mu.Lock()
	c.last = ""
	c.mu.Unlock()
	c.nudge()
}

// enqueueRenewal queues a certificate/renewed bus event to be published only after cert-sync succeeds on disk.
func (c *certSync) enqueueRenewal(id string, r renewal) {
	c.mu.Lock()
	c.pendingRenewals = append(c.pendingRenewals, pendingRenewal{id: id, r: r})
	c.mu.Unlock()
}

// run syncs on each nudge, and again after a failure.
func (c *certSync) run(ctx context.Context, retry bool) {
	timer := time.NewTimer(certSyncRetryDelay)
	if !retry {
		timer.Stop()
	}
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		case <-timer.C:
		}
		timer.Stop()
		if err := c.sync(ctx); err != nil {
			slog.Warn("cert-sync: certificates not placed; retrying", "error", err)
			timer.Reset(certSyncRetryDelay)
		}
	}
}

// sync places the live generation's certificates unless they are already in place.
func (c *certSync) sync(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, certSyncTimeout)
	defer cancel()
	live, payload, err := c.payload(ctx)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if len(raw) > generation.MaxCertSyncBytes {
		return fmt.Errorf("cert-sync payload exceeds maximum size (%d bytes)", generation.MaxCertSyncBytes)
	}
	// The generation is part of the key: an activation or rollback places its own copies, which must be replaced.
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("%d\x00", live)), raw...))
	if hex.EncodeToString(sum[:]) == c.last {
		c.drainRenewalsLocked()
		return nil
	}
	f, err := os.CreateTemp(c.runtimeDir, certSyncTempGlob)
	if err != nil {
		return fmt.Errorf("stage cert-sync: %w", err)
	}
	staged := f.Name()
	defer os.Remove(staged) // realize removes it once read; this covers its failing first
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("stage cert-sync: %w", err)
	}
	if err = c.realize(ctx, staged); err != nil {
		return err
	}
	c.last = hex.EncodeToString(sum[:])
	c.drainRenewalsLocked()
	return nil
}

func (c *certSync) drainRenewalsLocked() {
	if len(c.pendingRenewals) == 0 {
		return
	}
	queued := c.pendingRenewals
	c.pendingRenewals = nil
	for _, item := range queued {
		publishCertificateRenewed(c.events, item.id, item.r)
	}
}

// payload is what the live generation's services name: management.certificate and the certificate-reference
// settings of the add-ons it realized, each with the certificate the saved head holds now.
func (c *certSync) payload(ctx context.Context) (int, generation.CertSync, error) {
	payload := generation.CertSync{Addons: map[string]map[string]string{}}
	dir := generation.Dir(c.stateDir)
	p, err := generation.ReadPointers(dir)
	if err != nil {
		return 0, payload, err
	}
	if p.Live == nil {
		zero := 0
		payload.ExpectedLive = &zero
		return 0, payload, nil
	}
	g, err := generation.Read(dir, *p.Live)
	if err != nil {
		return 0, payload, err
	}
	liveID := g.ID
	payload.ExpectedLive = &liveID
	if g.SavedVersion == "" {
		return g.ID, payload, nil
	}
	consumers, material, err := c.bindings(ctx, config.Version(g.SavedVersion))
	if fault := (*config.Fault)(nil); errors.As(err, &fault) && fault.Code == "NOT_FOUND" {
		slog.Warn("cert-sync: the live generation's saved version is unavailable; serving no managed certificate", "generation", g.ID, "version", g.SavedVersion)
		return g.ID, payload, nil
	}
	if err != nil {
		return 0, payload, err
	}
	// The manifests the live generation's version pinned, not the catalog's newer ones.
	catalog, err := c.catalog(ctx, config.Version(g.SavedVersion))
	if err != nil {
		return 0, payload, err
	}
	realized := map[string]bool{}
	for _, f := range g.Files {
		if slug, ok := generation.AddonUnit(f.Path); ok {
			realized[slug] = true
		}
	}
	for _, consumer := range consumers {
		m, ok := material[consumer.CertificateID]
		if !ok {
			if consumer.Kind == "management" {
				// Certificate deleted in saved head after this live generation was applied: keep the live web cert until Apply.
				payload.KeepWeb = true
			}
			continue
		}
		// An instance's files are realized when the live generation holds them; their content is render's.
		openvpnFile := func(name, content string) {
			if !slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == render.OpenVPNDir+consumer.Ifname+"/"+name }) {
				return
			}
			if payload.OpenVPN == nil {
				payload.OpenVPN = map[string]map[string]string{}
			}
			if payload.OpenVPN[consumer.Ifname] == nil {
				payload.OpenVPN[consumer.Ifname] = map[string]string{}
			}
			payload.OpenVPN[consumer.Ifname][name] = content
		}
		// A VPN's CA replaced by a trust anchor that is no CA keeps the live one until an apply, which validation refuses.
		if (consumer.Kind == "openvpn-ca" || consumer.Kind == "ipsec-ca") && !render.CertificateAuthority(m.CertPEM) {
			slog.Warn("cert-sync: kept a VPN's CA, which is no longer a CA, until an apply", "consumer", consumer.Kind, "certificate", consumer.CertificateID)
			continue
		}
		if consumer.Kind == "openvpn-ca" {
			// An intermediate's openvpn.conf pins its fingerprint, which only an apply rewrites: while the applied CA
			// is pinned, only a new chain above that same intermediate is staged; a root replacing a root is too.
			staged := m.CertPEM == consumer.Applied || (!consumer.Pinned && m.ChainPEM == "")
			if staged {
				openvpnFile("ca.crt", render.OpenVPNCertificate(m.CertPEM, m.ChainPEM))
			}
			// The CRLs, as render joins them: a renewed or revoking one is in force at once. The CA's CRL verifies
			// against the applied certificate while its key is the same.
			if staged || sameKey(m.CertPEM, consumer.Applied) {
				var crls []string
				for _, crl := range m.CRLs {
					crls = append(crls, crl.PEM)
				}
				if crl := render.OpenVPNCRL(crls); crl != "" {
					openvpnFile("crl.pem", crl)
				}
			}
			continue
		}
		if consumer.Kind == "syslog-ca" {
			if slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == render.SyslogCA }) {
				payload.SyslogCA = strings.TrimRight(m.CertPEM, "\n") + "\n"
			}
			continue
		}
		if consumer.Kind == "ipsec-ca" {
			// The CA, then each CA above it in a file of its own, as render places them. The realizer removes the
			// CA's chain files beyond these, so a chain that grew or shrank is complete at once (#507).
			ca := "x509ca/" + consumer.CertificateID + ".pem"
			if !slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == render.IPsecDir+ca }) {
				continue // not realized: the live generation does not trust this CA
			}
			if payload.IPsec == nil {
				payload.IPsec = map[string]string{}
			}
			payload.IPsec[ca] = strings.TrimRight(m.CertPEM, "\n") + "\n"
			for n, blk := range render.SplitPEMCertificates(m.ChainPEM) {
				payload.IPsec[fmt.Sprintf("x509ca/%s-chain-%d.pem", consumer.CertificateID, n)] = blk
			}
			for _, crl := range m.CRLs {
				if slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == render.IPsecDir+render.IPsecCRL(crl.CAID) }) {
					payload.IPsec[render.IPsecCRL(crl.CAID)] = render.OpenVPNPEM(crl.PEM)
				}
			}
			continue
		}
		if consumer.Kind == "addon" {
			manifest, ok := catalog.ByID(consumer.AddonID)
			if !ok || catalog.PinUnavailable(consumer.AddonID) || !realized[manifest.Slug] {
				continue
			}
			placed := func(name string) bool {
				return slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == addonRuntimeDir+manifest.Slug+"/certs/"+name })
			}
			var files map[string]string
			var needsKey bool
			key := func() string { // a key only trusted is never handled
				if needsKey {
					return m.Key
				}
				return ""
			}
			i := slices.IndexFunc(manifest.Properties, func(p addon.Property) bool { return p.Name == consumer.Setting })
			switch {
			case i >= 0 && manifest.Properties[i].Type == addon.TypeCertificateReference && manifest.Properties[i].Binding != nil:
				prop := manifest.Properties[i]
				needsKey = prop.Format != addon.FormatTrust
				files, _ = render.CertificateFiles(prop.Binding, m.CertPEM, m.ChainPEM, key())
			case placed("cert-" + consumer.CertificateID + ".crt"):
				// A certificate a settings list names: realized when the live generation placed its files, its key
				// only when a reference to it placed it. A row that trusts it reads its cert-ID.crt beside any keyed
				// one, so while one does, its files are rewritten only with a root, as render checks.
				if trustedInList(manifest, consumers, consumer.CertificateID) && !render.TrustAnchor(m.CertPEM) {
					slog.Warn("cert-sync: kept an add-on's trusted certificate, which is no longer its own root, until an apply", "addon", manifest.Slug, "certificate", consumer.CertificateID)
					continue
				}
				needsKey = placed("cert-" + consumer.CertificateID + ".key")
				files = render.ListCertificateFiles(consumer.CertificateID, m.CertPEM, m.ChainPEM, key(), needsKey)
			default:
				continue
			}
			if needsKey && (m.Unresolved || m.Key == "") {
				continue
			}
			if !needsKey && !render.TrustAnchor(m.CertPEM) { // a trust file holds a root alone, as render checks
				slog.Warn("cert-sync: kept an add-on's trusted certificate, which is no longer its own root, until an apply", "addon", manifest.Slug, "certificate", consumer.CertificateID)
				continue
			}
			if payload.Addons[manifest.Slug] == nil {
				payload.Addons[manifest.Slug] = map[string]string{}
			}
			for name, content := range files {
				payload.Addons[manifest.Slug][name] = content
			}
			continue
		}
		if m.Unresolved || m.Key == "" {
			continue // with no key there is nothing to serve: management falls back to the bootstrap certificate
		}
		switch consumer.Kind {
		case "management":
			payload.Web = &generation.CertPair{Cert: joinPEM(m.CertPEM, m.ChainPEM), Key: m.Key}
		case "metrics":
			if slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == render.MetricsCertificate }) {
				payload.Metrics = &generation.CertPair{Cert: render.OpenVPNCertificate(m.CertPEM, m.ChainPEM), Key: render.OpenVPNPEM(m.Key)}
			}
		case "dns":
			// One that DNS cannot serve leaves the certificate before it in place, until an apply, which is refused.
			if why := config.DNSCertificateUnusable(m.CertPEM, consumer.Name, time.Now()); why != nil {
				slog.Warn("cert-sync: kept the DNS service's certificate", "certificate", consumer.CertificateID, "reason", why.Error())
			} else if slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == pfblockerng.DNSCertificateFile }) {
				payload.DNS = render.DNSCertificate(m.CertPEM, m.ChainPEM, m.Key)
			}
		case "ipsec":
			cert, key := "x509/"+consumer.CertificateID+".pem", "private/"+consumer.CertificateID+".key"
			if !slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return f.Path == render.IPsecDir+cert }) {
				continue // not realized: the live generation does not run this connection
			}
			if payload.IPsec == nil {
				payload.IPsec = map[string]string{}
			}
			payload.IPsec[cert] = strings.TrimRight(m.CertPEM, "\n") + "\n"
			payload.IPsec[key] = strings.TrimRight(m.Key, "\n") + "\n"
			for n, blk := range render.SplitPEMCertificates(m.ChainPEM) {
				payload.IPsec[fmt.Sprintf("x509ca/%s-chain-%d.pem", consumer.CertificateID, n)] = blk
			}
		case "openvpn":
			openvpnFile("cert.crt", render.OpenVPNCertificate(m.CertPEM, m.ChainPEM))
			openvpnFile("cert.key", render.OpenVPNPEM(m.Key))
		}
	}
	return g.ID, payload, nil
}

// trustedInList says whether a row of one of m's settings lists trusts certificate id: a consumer's Path leads, through
// the list's items, to a certificate-reference of format trust.
func trustedInList(m *addon.Manifest, consumers []config.CertificateConsumer, id string) bool {
	return slices.ContainsFunc(consumers, func(c config.CertificateConsumer) bool {
		if c.Kind != "addon" || c.AddonID != m.ID || c.CertificateID != id || c.Path == "" {
			return false
		}
		i := slices.IndexFunc(m.Properties, func(p addon.Property) bool { return p.Name == c.Setting })
		if i < 0 {
			return false
		}
		prop := m.Properties[i]
		for _, step := range strings.Split(c.Path, "/")[1:] {
			if _, err := strconv.Atoi(step); err == nil {
				continue // a row
			}
			j := slices.IndexFunc(prop.Items, func(p addon.Property) bool { return p.Name == step })
			if j < 0 {
				return false
			}
			prop = prop.Items[j]
		}
		return prop.Type == addon.TypeCertificateReference && prop.Format == addon.FormatTrust
	})
}

func joinPEM(certPEM, chainPEM string) string {
	out := strings.TrimRight(certPEM, "\n") + "\n"
	if strings.TrimSpace(chainPEM) != "" {
		out += strings.TrimRight(chainPEM, "\n") + "\n"
	}
	return out
}

// pkiAPI serves the imperative PKI routes and supplies PKI audit/sync hooks to config routes.
type pkiAPI struct {
	store       *config.Store
	coordinator *securityCoordinator
	events      *bus.Bus
	certs       *certSync
	now         func() time.Time // nil is time.Now
}

type apiFailure struct {
	status        int
	code, message string
	details       []errorDetail
	// key and params name message in the web UI's catalog, as errorBody's do.
	key    string
	params map[string]any
}

func (f *apiFailure) write(w http.ResponseWriter, r *http.Request) {
	details := f.details
	if details == nil {
		details = []errorDetail{}
	}
	writeJSON(w, r, f.status, errorResponse{Error: errorBody{Code: f.code, Message: f.message, Key: f.key, Params: f.params, Details: details}})
}

// invalidMessage is a refused request whose field at path carries m.
func invalidMessage(path string, m *msg.Error) *apiFailure {
	detail := errorDetail{Path: path, Message: m.Error(), Key: string(m.Key), Params: m.Params}
	return &apiFailure{status: http.StatusUnprocessableEntity, code: "VALIDATION_FAILED", message: "The request is not valid.", key: string(msg.RequestInvalid), details: []errorDetail{detail}}
}

// failure is a refused request with m, answered with status and code.
func failure(status int, code string, m *msg.Error) *apiFailure {
	return &apiFailure{status: status, code: code, key: string(m.Key), message: m.Error(), params: m.Params}
}

func (a *pkiAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, pkiAPIPrefix+"/"), "/")
	switch {
	case len(parts) == 2 && parts[1] == "generate" && (parts[0] == "cas" || parts[0] == "certificates" || parts[0] == "tls-crypt-keys"),
		len(parts) == 2 && (parts[0] == "certificates" || parts[0] == "cas" || parts[0] == "tls-crypt-keys") && parts[1] == "import":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
			return
		}
		a.create(w, r, parts[0], parts[1])
	case len(parts) == 3 && (parts[0] == "cas" || parts[0] == "certificates") && parts[1] != "" && parts[2] == "pem":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
			return
		}
		a.pem(w, r, pkiKinds[parts[0]], parts[1])
	case len(parts) == 3 && parts[0] == "certificates" && parts[2] == "revoke":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
			return
		}
		a.revoke(w, r, parts[1])
	default:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
	}
}

// pem sends a CA's or certificate's public PEM, a certificate's chain appended; never a private key.
func (a *pkiAPI) pem(w http.ResponseWriter, r *http.Request, collection config.Collection, id string) {
	object, err := a.store.PKIObject(r.Context(), collection, id)
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="`+object.ID+`.pem"`)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(joinPEM(object.CertPEM, object.ChainPEM)))
	}
}

// sameKey reports whether certificates a and b hold the same public key.
func sameKey(a, b string) bool {
	_, x, err := pki.Inspect([]byte(a))
	if err != nil {
		return false
	}
	_, y, err := pki.Inspect([]byte(b))
	return err == nil && bytes.Equal(x.RawSubjectPublicKeyInfo, y.RawSubjectPublicKeyInfo)
}

// revoke revokes a certificate a CA Andaru holds the key of issued, answering with that CA as it is saved: its CRL
// lists the certificate. The saved CRL reaches the live OpenVPN and IPsec services through cert-sync.
func (a *pkiAPI) revoke(w http.ResponseWriter, r *http.Request, id string) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !audit.ValidTarget(audit.ActionCertificateRevoked, id) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	finish, ok := a.beginAudit(w, r, actor, audit.ActionCertificateRevoked, id)
	if !ok {
		return
	}
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	version, err := objectPrecondition(id, r.Header.Values("If-Match"), false)
	var result config.SaveResult
	if err == nil {
		result, err = a.store.RevokeCertificate(r.Context(), actor.Actor, id, version, now())
	}
	if err != nil {
		finish(audit.ResultFailure)
		writeConfigurationError(w, r, err)
		return
	}
	finish(audit.ResultSuccess)
	recordLiveLAN(r.Context(), a.store, actor.Actor)
	w.Header().Set("Andaru-Saved-Version", string(result.SavedVersion))
	for _, item := range result.Items {
		if item.Collection == config.CollectionCAs {
			writeJSON(w, r, http.StatusOK, config.ObjectView{Value: item.Value, Version: item.Version})
			return
		}
	}
	writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiSavedResponseUnavailable))
}

// renewal is the certificate a create made, for its certificate/renewed event.
type renewal struct {
	name   string
	info   pki.Info
	source string
}

func (a *pkiAPI) create(w http.ResponseWriter, r *http.Request, kind, verb string) {
	raw, err := readRequestBody(w, r, 1<<20)
	if err != nil {
		writeMessage(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", msg.New(pkiRequestTooLarge))
		return
	}
	collection := pkiKinds[kind]
	action := audit.ActionCertificateCreated
	if verb == "import" {
		action = audit.ActionCertificateImported
	}
	// Each builder checks its request before anything is recorded, then makes the object under its new ID.
	var build func(ctx context.Context, id string) (map[string]any, *renewal, *apiFailure)
	switch {
	case kind == "cas" && verb == "import":
		build = a.importCA(raw)
	case kind == "cas":
		build = a.generateCA(raw)
	case kind == "certificates" && verb == "generate":
		build = a.generateCertificate(raw)
	case kind == "certificates":
		build = a.importCertificate(raw)
	case verb == "import":
		build = importTLSCryptKey(raw)
	default:
		build = generateTLSCryptKey(raw)
	}
	if build == nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pkiRequestInvalidJSON))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	id, err := config.NewID(collection)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiIdAllocationFailed))
		return
	}
	finish, ok := a.beginAudit(w, r, actor, action, id)
	if !ok {
		return
	}
	value, renewed, failure := build(r.Context(), id)
	if failure != nil {
		finish(audit.ResultFailure)
		failure.write(w, r)
		return
	}
	body, err := json.Marshal(value)
	if err != nil {
		finish(audit.ResultFailure)
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiEncodeFailed))
		return
	}
	changes, err := config.ObjectCreateWithID(collection, id, body)
	var result config.SaveResult
	if err == nil {
		result, err = a.store.Save(r.Context(), actor.Actor, changes)
	}
	if err != nil {
		finish(audit.ResultFailure)
		writeConfigurationError(w, r, err)
		return
	}
	finish(audit.ResultSuccess)
	recordLiveLAN(r.Context(), a.store, actor.Actor)
	if renewed != nil {
		publishCertificateRenewed(a.events, id, *renewed)
	}
	w.Header().Set("Andaru-Saved-Version", string(result.SavedVersion))
	w.Header().Set("Location", pkiConfigPrefix+kind+"/"+id)
	for _, item := range result.Items {
		if item.Collection == collection && item.ID == id {
			writeJSON(w, r, http.StatusCreated, config.ObjectView{Value: item.Value, Version: item.Version})
			return
		}
	}
	writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiSavedResponseUnavailable))
}

// certFields are the recorded fields of a certificate's PEM, as the store checks them.
func certFields(name string, certPEM []byte, info pki.Info) map[string]any {
	return map[string]any{"name": name, "subject": info.Subject, "serial": info.Serial, "fingerprintSha256": info.FingerprintSHA256,
		"notBefore": info.NotBefore, "notAfter": info.NotAfter, "certPem": string(certPEM)}
}

// keyWrite is the secret write that stores key: where a PKI key leaves its type, for the store.
func keyWrite(id string, key secret.SecretValue) map[string]any {
	return map[string]any{"secret": config.PKISecretName(id), "set": string(key), "expectedVersion": "0"}
}

// requestSecret is a secret a request carries, a key or a password, typed as it is decoded.
type requestSecret struct{ secret.SecretValue }

func (k *requestSecret) UnmarshalJSON(raw []byte) error {
	var s string
	err := json.Unmarshal(raw, &s)
	k.SecretValue = secret.SecretValue(s)
	return err
}

func validName(name string) *apiFailure {
	if name == "" || len(name) > 128 {
		return invalidMessage("/name", msg.New(pkiNameInvalid))
	}
	return nil
}

// issuer loads a stored CA able to sign: its certificate and resolved key.
func (a *pkiAPI) issuer(ctx context.Context, path, id string) (pki.Issuer, *apiFailure) {
	ca, err := a.store.PKIObject(ctx, config.CollectionCAs, id)
	var fault *config.Fault
	if errors.As(err, &fault) && fault.Code == "NOT_FOUND" {
		return pki.Issuer{}, invalidMessage(path, msg.New(pkiCaUnknown))
	}
	if err != nil {
		return pki.Issuer{}, failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiStoreUnavailable))
	}
	if ca.Key == "" {
		f := failure(http.StatusConflict, "CA_KEY_UNAVAILABLE", msg.New(pkiCaKeyUnavailable))
		missing := msg.New(pkiCaKeyMissing)
		f.details = []errorDetail{{Path: path, Key: string(missing.Key), Message: missing.Error()}}
		return pki.Issuer{}, f
	}
	issuer, err := pki.ParseIssuer([]byte(ca.CertPEM), ca.Key)
	if err != nil {
		return pki.Issuer{}, invalidMessage(path, msg.Keep(pkiCACannotSign, err))
	}
	return issuer, nil
}

func (a *pkiAPI) generateCA(raw []byte) func(context.Context, string) (map[string]any, *renewal, *apiFailure) {
	var req struct {
		Name         string `json:"name"`
		CommonName   string `json:"commonName"`
		Organization string `json:"organization"`
		KeyAlgorithm string `json:"keyAlgorithm"`
		ValidDays    int    `json:"validDays"`
		ParentCAID   string `json:"parentCaId"`
	}
	if !strictJSON(raw, &req, "name", "commonName", "organization", "keyAlgorithm", "validDays", "parentCaId") {
		return nil
	}
	req.Name, req.CommonName, req.Organization = strings.TrimSpace(req.Name), strings.TrimSpace(req.CommonName), strings.TrimSpace(req.Organization)
	return func(ctx context.Context, id string) (map[string]any, *renewal, *apiFailure) {
		if f := validName(req.Name); f != nil {
			return nil, nil, f
		}
		if !slices.Contains(pki.Algorithms, req.KeyAlgorithm) {
			return nil, nil, invalidMessage("/keyAlgorithm", msg.New(pkiKeyAlgorithmInvalid))
		}
		var parent *pki.Issuer
		if req.ParentCAID != "" {
			p, f := a.issuer(ctx, "/parentCaId", req.ParentCAID)
			if f != nil {
				return nil, nil, f
			}
			parent = &p
		}
		issued, err := pki.NewCA(pki.CARequest{CommonName: req.CommonName, Organization: req.Organization, KeyAlgorithm: req.KeyAlgorithm, ValidDays: req.ValidDays}, parent)
		if err != nil {
			return nil, nil, invalidMessage("", msg.New(pkiCACreateFailed).With(map[string]any{"detail": err.Error()}))
		}
		value := certFields(req.Name, issued.CertPEM, issued.Info)
		if req.ParentCAID != "" {
			value["parentCaId"] = req.ParentCAID
		}
		value["keyRef"] = keyWrite(id, issued.KeyPEM)
		return value, nil, nil
	}
}

func (a *pkiAPI) generateCertificate(raw []byte) func(context.Context, string) (map[string]any, *renewal, *apiFailure) {
	var req struct {
		Name         string   `json:"name"`
		CAID         string   `json:"caId"`
		CommonName   string   `json:"commonName"`
		SANs         []string `json:"sans"`
		Usage        string   `json:"usage"`
		KeyAlgorithm string   `json:"keyAlgorithm"`
		ValidDays    int      `json:"validDays"`
	}
	if !strictJSON(raw, &req, "name", "caId", "commonName", "sans", "usage", "keyAlgorithm", "validDays") {
		return nil
	}
	req.Name, req.CommonName = strings.TrimSpace(req.Name), strings.TrimSpace(req.CommonName)
	for i := range req.SANs {
		req.SANs[i] = strings.TrimSpace(req.SANs[i])
	}
	return func(ctx context.Context, id string) (map[string]any, *renewal, *apiFailure) {
		if f := validName(req.Name); f != nil {
			return nil, nil, f
		}
		if !slices.Contains(pki.Algorithms, req.KeyAlgorithm) {
			return nil, nil, invalidMessage("/keyAlgorithm", msg.New(pkiKeyAlgorithmInvalid))
		}
		issuer, f := a.issuer(ctx, "/caId", req.CAID)
		if f != nil {
			return nil, nil, f
		}
		issued, err := pki.NewLeaf(pki.LeafRequest{CommonName: req.CommonName, SANs: req.SANs, Usage: req.Usage, KeyAlgorithm: req.KeyAlgorithm, ValidDays: req.ValidDays}, issuer)
		if err != nil {
			return nil, nil, invalidMessage("", msg.New(pkiCertificateIssueFailed).With(map[string]any{"detail": err.Error()}))
		}
		value := certFields(req.Name, issued.CertPEM, issued.Info)
		value["caId"], value["sans"], value["keyAlgorithm"], value["keyRef"] = req.CAID, issued.Info.SANs, issued.Info.KeyAlgorithm, keyWrite(id, issued.KeyPEM)
		chain, err := a.chain(ctx, issuer.Cert)
		if err != nil {
			return nil, nil, failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiStoreUnavailable))
		}
		if len(chain) > 0 {
			value["chainPem"] = string(chain)
		}
		return value, &renewal{name: req.Name, info: issued.Info, source: "manual"}, nil
	}
}

// chain is the intermediates from issuer up to, not including, a self-signed root, as far as the stored CAs reach.
func (a *pkiAPI) chain(ctx context.Context, issuer *x509.Certificate) ([]byte, error) {
	stored, _, err := a.store.PKICertificateAuthorities(ctx)
	if err != nil {
		return nil, err
	}
	var cas []*x509.Certificate
	for _, ca := range stored {
		if _, cert, err := pki.Inspect([]byte(ca.CertPEM)); err == nil {
			cas = append(cas, cert)
		}
	}
	var out []*x509.Certificate
	for current := issuer; current != nil && len(out) < 10; {
		if bytes.Equal(current.RawIssuer, current.RawSubject) && current.CheckSignatureFrom(current) == nil {
			break
		}
		out = append(out, current)
		next := current
		current = nil
		for _, ca := range cas {
			if !ca.Equal(next) && pki.SignedBy(next, ca) {
				current = ca
				break
			}
		}
	}
	return pki.Encode(out...), nil
}

func (a *pkiAPI) importCertificate(raw []byte) func(context.Context, string) (map[string]any, *renewal, *apiFailure) {
	var req struct {
		Name          string        `json:"name"`
		CertPEM       string        `json:"certPem"`
		ChainPEM      string        `json:"chainPem"`
		PrivateKeyPEM requestSecret `json:"privateKeyPem"`
	}
	if !strictJSON(raw, &req, "name", "certPem", "chainPem", "privateKeyPem") {
		return nil
	}
	req.Name = strings.TrimSpace(req.Name)
	return func(_ context.Context, id string) (map[string]any, *renewal, *apiFailure) {
		if f := validName(req.Name); f != nil {
			return nil, nil, f
		}
		imported, err := pki.Import([]byte(req.CertPEM), []byte(req.ChainPEM), req.PrivateKeyPEM.SecretValue)
		if err != nil {
			return nil, nil, invalidMessage("", msg.New(pkiImportFailed).With(map[string]any{"detail": err.Error()})) // never the key itself
		}
		value := certFields(req.Name, imported.CertPEM, imported.Info)
		value["sans"], value["keyAlgorithm"], value["keyRef"] = imported.Info.SANs, imported.Info.KeyAlgorithm, keyWrite(id, imported.KeyPEM)
		if len(imported.ChainPEM) > 0 {
			value["chainPem"] = string(imported.ChainPEM)
		}
		return value, &renewal{name: req.Name, info: imported.Info, source: "import"}, nil
	}
}

// importCA adds an external CA from its certificate alone: a trust anchor, which signs nothing. An intermediate's
// parent is the stored CA that issued it (#506).
func (a *pkiAPI) importCA(raw []byte) func(context.Context, string) (map[string]any, *renewal, *apiFailure) {
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"certPem"`
	}
	if !strictJSON(raw, &req, "name", "certPem") {
		return nil
	}
	req.Name = strings.TrimSpace(req.Name)
	return func(ctx context.Context, _ string) (map[string]any, *renewal, *apiFailure) {
		if f := validName(req.Name); f != nil {
			return nil, nil, f
		}
		stored, _, err := a.store.PKICertificateAuthorities(ctx)
		if err != nil {
			return nil, nil, failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiStoreUnavailable))
		}
		var cas []*x509.Certificate
		var ids []string
		for _, ca := range stored {
			if certs, err := pki.Certificates([]byte(ca.CertPEM)); err == nil && len(certs) == 1 {
				cas, ids = append(cas, certs[0]), append(ids, ca.ID)
			}
		}
		info, parent, err := pki.ImportCA([]byte(req.CertPEM), cas)
		if err != nil {
			return nil, nil, invalidMessage("/certPem", msg.Keep(pkiImportFailed, err))
		}
		value := certFields(req.Name, []byte(strings.TrimSpace(req.CertPEM)+"\n"), info)
		if parent >= 0 {
			value["parentCaId"] = ids[parent]
		}
		return value, nil, nil
	}
}

func generateTLSCryptKey(raw []byte) func(context.Context, string) (map[string]any, *renewal, *apiFailure) {
	var req struct {
		Name string `json:"name"`
	}
	if !strictJSON(raw, &req, "name") {
		return nil
	}
	req.Name = strings.TrimSpace(req.Name)
	return func(_ context.Context, id string) (map[string]any, *renewal, *apiFailure) {
		if f := validName(req.Name); f != nil {
			return nil, nil, f
		}
		key, err := pki.TLSCryptV2ServerKey()
		if err != nil {
			return nil, nil, failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiKeyGenerationFailed))
		}
		return map[string]any{"name": req.Name, "keyRef": keyWrite(id, key)}, nil, nil
	}
}

// importTLSCryptKey stores a tls-crypt key another server issued: a static key, or a tls-crypt-v2 client key from a
// profile it exported (or a server key, for a server moved here). It is the key block alone, never a whole profile.
// Its refusal names no part of it: the key is not yet in the secret store, so nothing would scrub it from an error.
func importTLSCryptKey(raw []byte) func(context.Context, string) (map[string]any, *renewal, *apiFailure) {
	var req struct {
		Name string        `json:"name"`
		Key  requestSecret `json:"key"`
	}
	if !strictJSON(raw, &req, "name", "key") {
		return nil
	}
	req.Name = strings.TrimSpace(req.Name)
	return func(_ context.Context, id string) (map[string]any, *renewal, *apiFailure) {
		if f := validName(req.Name); f != nil {
			return nil, nil, f
		}
		key := pki.TLSCryptKeyBlock(req.Key.SecretValue)
		if pki.TLSCryptKeyKind(key) == pki.TLSCryptInvalid {
			return nil, nil, invalidMessage("/key", msg.New(pkiTLSCryptKeyInvalid))
		}
		return map[string]any{"name": req.Name, "keyRef": keyWrite(id, key)}, nil, nil
	}
}

// publishCertificateRenewed tells the bus, and the add-ons subscribed to it, that a certificate changed. The event
// carries no key.
func publishCertificateRenewed(events *bus.Bus, id string, r renewal) {
	if events == nil {
		return
	}
	payload, err := bus.NewEvent("certificate.renewed.v1", "engine", map[string]string{
		"certificateId": id, "name": r.name, "fingerprintSha256": r.info.FingerprintSHA256, "serial": r.info.Serial,
		"notBefore": r.info.NotBefore, "notAfter": r.info.NotAfter, "source": r.source,
	})
	if err == nil {
		// Not durable: a reader that was away reads the certificate's files afresh when it starts.
		err = events.Publish("certificate/renewed", payload, false)
	}
	if err != nil {
		slog.Warn("publish certificate/renewed", "certificate", id, "error", err)
	}
}

// beginAudit records the intent durably before anything changes; it fails closed when audit storage cannot.
func (a *pkiAPI) beginAudit(w http.ResponseWriter, r *http.Request, actor requestActor, action audit.Action, target string) (func(audit.Result), bool) {
	var audits *audit.Store
	if a.coordinator != nil {
		audits = a.coordinator.audits
	}
	finish, err := beginAudit(r.Context(), audits, actor, action, target)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return nil, false
	}
	return finish, true
}
