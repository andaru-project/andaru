package engine

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the OpenVPN API.
const (
	openvpnCaUnreadable                msg.Key = "openvpn.caUnreadable"
	openvpnCertificateKeyUnresolved    msg.Key = "openvpn.certificateKeyUnresolved"
	openvpnCertificateNotClient        msg.Key = "openvpn.certificateNotClient"
	openvpnCertificateUnknown          msg.Key = "openvpn.certificateUnknown"
	openvpnCertificateWrongCA          msg.Key = "openvpn.certificateWrongCA"
	openvpnClientNotConnected          msg.Key = "openvpn.clientNotConnected"
	openvpnDisconnectFailed            msg.Key = "openvpn.disconnectFailed"
	openvpnDisconnectNotServer         msg.Key = "openvpn.disconnectNotServer"
	openvpnInstanceNotFound            msg.Key = "openvpn.instanceNotFound"
	openvpnInstanceOrClientNotFound    msg.Key = "openvpn.instanceOrClientNotFound"
	openvpnNotRunning                  msg.Key = "openvpn.notRunning"
	openvpnPrivateKeyForbidden         msg.Key = "openvpn.privateKeyForbidden"
	openvpnPrivateKeyNeedsCert         msg.Key = "openvpn.privateKeyNeedsCert"
	openvpnProfileNotServer            msg.Key = "openvpn.profileNotServer"
	openvpnRemoteHostInvalid           msg.Key = "openvpn.remoteHostInvalid"
	openvpnServerCertificateUnreadable msg.Key = "openvpn.serverCertificateUnreadable"
	openvpnServerNameUnsupported       msg.Key = "openvpn.serverNameUnsupported"
	openvpnStatusUnavailable           msg.Key = "openvpn.statusUnavailable"
	openvpnTlsCryptKeyUnreadable       msg.Key = "openvpn.tlsCryptKeyUnreadable"
	openvpnTlsCryptKeyUnresolved       msg.Key = "openvpn.tlsCryptKeyUnresolved"
)

const (
	openvpnStatusPath = "/api/v1/status/vpn/openvpn"
	openvpnAPIPrefix  = "/api/v1/vpn/openvpn/"
	openvpnWait       = 40 * time.Second
)

// openvpnAPI serves the OpenVPN instances' status, client disconnects and client profiles.
type openvpnAPI struct {
	store    *config.Store
	audits   *audit.Store
	stateDir string
	// status runs andaru realize openvpn-status into file, which the engine created inside stateDir.
	status func(ctx context.Context, file string) error
	// disconnect runs andaru realize openvpn-ctl disconnect ifname cid.
	disconnect func(ctx context.Context, ifname, cid string) error
}

func (a *openvpnAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	only := func(methods ...string) bool {
		if slices.Contains(methods, r.Method) {
			return true
		}
		w.Header().Set("Allow", strings.Join(methods, ", "))
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed, "Method not allowed."))
		return false
	}
	if r.URL.Path == openvpnStatusPath {
		if only(http.MethodGet, http.MethodHead) {
			a.statusView(w, r)
		}
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, openvpnAPIPrefix), "/")
	switch {
	case len(parts) == 2 && parts[0] != "" && parts[1] == "client-profile":
		if only(http.MethodPost) {
			a.profile(w, r, parts[0])
		}
	case len(parts) == 4 && parts[0] != "" && parts[1] == "clients" && parts[2] != "" && parts[3] == "disconnect":
		if only(http.MethodPost) {
			a.kick(w, r, parts[0], parts[2])
		}
	default:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
	}
}

type openvpnStatus struct {
	ID            string                     `json:"id"`
	Name          string                     `json:"name"`
	Role          string                     `json:"role"`
	Ifname        string                     `json:"ifname"`
	Applied       bool                       `json:"applied"`
	ActiveState   string                     `json:"activeState"`
	State         string                     `json:"state,omitempty"`
	LocalAddress  string                     `json:"localAddress,omitempty"`
	RemoteAddress string                     `json:"remoteAddress,omitempty"`
	DCOEnabled    *bool                      `json:"dcoEnabled,omitempty"`
	Clients       []generation.OpenVPNClient `json:"clients"`
}

// statusView joins the running instances, by interface name, with the saved ones.
func (a *openvpnAPI) statusView(w http.ResponseWriter, r *http.Request) {
	instances, err := a.store.OpenVPNInstances(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	runtime, err := a.runtime(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "OpenVPN status unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", msg.New(openvpnStatusUnavailable, "The OpenVPN status is unavailable; inspect the engine journal."))
		return
	}
	items := []openvpnStatus{}
	for _, o := range instances {
		item := openvpnStatus{ID: o.ID, Name: o.Name, Role: o.Role, Ifname: o.Ifname, ActiveState: "inactive", Clients: []generation.OpenVPNClient{}}
		// By ID: the saved head may have renamed an interface the live generation still runs.
		if i := slices.IndexFunc(runtime.Instances, func(s generation.OpenVPNInstanceStatus) bool { return s.ID == o.ID }); i >= 0 {
			s := runtime.Instances[i]
			item.Ifname, item.Applied, item.ActiveState, item.State, item.LocalAddress, item.RemoteAddress, item.DCOEnabled = s.Ifname, true, s.ActiveState, s.State, s.LocalAddress, s.RemoteAddress, s.DCO
			if s.Clients != nil {
				item.Clients = s.Clients
			}
		}
		items = append(items, item)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"items": items})
}

// kick disconnects one client of a running server; it is audited.
func (a *openvpnAPI) kick(w http.ResponseWriter, r *http.Request, id, cid string) {
	instances, err := a.store.OpenVPNInstances(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	i := slices.IndexFunc(instances, func(o config.OpenVPNInstance) bool { return o.ID == id })
	if i < 0 || !generation.ValidOpenVPNClientID(cid) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(openvpnInstanceOrClientNotFound, "The instance or client does not exist."))
		return
	}
	o := instances[i]
	if o.Role != "server" {
		writeMessage(w, r, http.StatusConflict, "OPENVPN_NOT_SERVER", msg.New(openvpnDisconnectNotServer, "Only a server has clients to disconnect."))
		return
	}
	runtime, err := a.runtime(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "OpenVPN status unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", msg.New(openvpnStatusUnavailable, "The OpenVPN status is unavailable; inspect the engine journal."))
		return
	}
	j := slices.IndexFunc(runtime.Instances, func(s generation.OpenVPNInstanceStatus) bool { return s.ID == o.ID })
	if j < 0 || runtime.Instances[j].ActiveState != "active" {
		writeMessage(w, r, http.StatusConflict, "OPENVPN_NOT_RUNNING", msg.New(openvpnNotRunning, "The instance is not running; apply it first."))
		return
	}
	if !slices.ContainsFunc(runtime.Instances[j].Clients, func(c generation.OpenVPNClient) bool { return c.ID == cid }) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(openvpnClientNotConnected, "The client is not connected."))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
		return
	}
	// The intent is durable before OpenVPN is told; an action audit storage cannot record does not happen.
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionOpenVPNDisconnected, id)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable, "Security audit storage is unavailable."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), openvpnWait)
	defer cancel()
	if err = a.disconnect(ctx, runtime.Instances[j].Ifname, cid); err != nil {
		finish(audit.ResultFailure)
		slog.ErrorContext(r.Context(), "OpenVPN disconnect failed", "instance", id, "client", cid, "error", err)
		writeMessage(w, r, http.StatusBadGateway, "OPENVPN_CONTROL_FAILED", msg.New(openvpnDisconnectFailed, "OpenVPN could not disconnect the client; inspect the journal."))
		return
	}
	finish(audit.ResultSuccess)
	writeJSON(w, r, http.StatusOK, map[string]bool{"ok": true})
}

// profile is a client's .ovpn for a server: the server's CA and tls-crypt key inline, and the client's certificate
// and, for an actor who manages certificates and asks, its private key. It is audited: the tls-crypt key is secret.
func (a *openvpnAPI) profile(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		CertID            string `json:"certId"`
		IncludePrivateKey bool   `json:"includePrivateKey"`
		RemoteHost        string `json:"remoteHost"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if !validProfileHost(req.RemoteHost) {
		invalidMessage("/remoteHost", msg.New(openvpnRemoteHostInvalid, "Expected the host name or address clients reach the server at.")).write(w, r)
		return
	}
	if req.IncludePrivateKey && req.CertID == "" {
		invalidMessage("/includePrivateKey", msg.New(openvpnPrivateKeyNeedsCert, "A private key goes with a certificate; name one in certId.")).write(w, r)
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
		return
	}
	if req.IncludePrivateKey && !hasCapability(actor, authz.CertificatesManage) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(openvpnPrivateKeyForbidden, "Exporting a private key needs the certificates.manage capability."))
		return
	}
	instances, err := a.store.OpenVPNInstances(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	i := slices.IndexFunc(instances, func(o config.OpenVPNInstance) bool { return o.ID == id })
	if i < 0 {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(openvpnInstanceNotFound, "The instance does not exist."))
		return
	}
	o := instances[i]
	if o.Role != "server" {
		writeMessage(w, r, http.StatusConflict, "OPENVPN_NOT_SERVER", msg.New(openvpnProfileNotServer, "Only a server has client profiles."))
		return
	}
	// The intent is durable before any key is read; an export audit storage cannot record does not happen.
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionOpenVPNProfileExported, id)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable, "Security audit storage is unavailable."))
		return
	}
	body, failure := a.render(r.Context(), o, req.CertID, req.IncludePrivateKey, req.RemoteHost)
	if failure != nil {
		finish(audit.ResultFailure)
		failure.write(w, r)
		return
	}
	finish(audit.ResultSuccess)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+o.Ifname+`.ovpn"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// render builds a profile, or says why it cannot: an error code and its message.
func (a *openvpnAPI) render(ctx context.Context, o config.OpenVPNInstance, certID string, withKey bool, host string) (string, *apiFailure) {
	inline := func(tag, pem string) string {
		return "<" + tag + ">\n" + strings.TrimRight(pem, "\n") + "\n</" + tag + ">\n"
	}
	ca, err := a.store.PKIObject(ctx, "pki.cas", o.CAID)
	if err != nil {
		return "", failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(openvpnCaUnreadable, "The instance's CA cannot be read."))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "client\ndev tun\nproto %s\nremote %s %d\nresolv-retry infinite\nnobind\npersist-tun\nremote-cert-tls server\ndata-ciphers %s\nverb 3\n",
		map[string]string{"udp": "udp", "tcp": "tcp-client"}[o.Protocol], host, o.Port, strings.Join(o.DataCiphers, ":"))
	b.WriteString(inline("ca", ca.CertPEM))
	// Any server certificate of the CA would pass remote-cert-tls alone: the client also checks the name.
	server, err := a.store.PKIObject(ctx, "pki.certificates", o.CertID)
	if err != nil {
		return "", failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(openvpnServerCertificateUnreadable, "The server's certificate cannot be read."))
	}
	// A certificate without a common name (SAN only) cannot be pinned by name; remote-cert-tls still applies.
	switch cn := certificateCN(server.CertPEM); {
	case profileCN.MatchString(cn):
		fmt.Fprintf(&b, "verify-x509-name %q name\n", cn)
	case cn != "":
		return "", failure(http.StatusConflict, "SERVER_NAME_UNSUPPORTED", msg.New(openvpnServerNameUnsupported, "The server certificate's common name has characters other than printable ASCII, which a profile cannot pin."))
	}
	if certID != "" {
		cert, err := a.store.PKIObject(ctx, "pki.certificates", certID)
		switch {
		case err != nil:
			return "", invalidMessage("/certId", msg.New(openvpnCertificateUnknown, "Expected a certificate of this configuration."))
		case cert.CAID != o.CAID:
			return "", invalidMessage("/certId", msg.New(openvpnCertificateWrongCA, "Expected a certificate signed by the instance's CA."))
		case !config.CertificateAllows(cert.CertPEM, x509.ExtKeyUsageClientAuth):
			return "", invalidMessage("/certId", msg.New(openvpnCertificateNotClient, "Expected a certificate for client authentication."))
		}
		b.WriteString(inline("cert", strings.TrimRight(cert.CertPEM, "\n")+"\n"+cert.ChainPEM))
		if withKey {
			if cert.Unresolved || cert.Key == "" {
				return "", failure(http.StatusConflict, "CERTIFICATE_KEY_UNAVAILABLE", msg.New(openvpnCertificateKeyUnresolved, "The certificate's private key is unresolved; set it first."))
			}
			b.WriteString(inline("key", cert.Key))
		} else {
			b.WriteString("<key>\n# Replace this line with the client's private key (PEM).\n</key>\n")
		}
	}
	if o.TLSCryptKeyID != "" {
		key, err := a.store.PKIObject(ctx, "pki.tlsCryptKeys", o.TLSCryptKeyID)
		if err != nil {
			return "", failure(http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(openvpnTlsCryptKeyUnreadable, "The instance's tls-crypt key cannot be read."))
		}
		if key.Unresolved || key.Key == "" {
			return "", failure(http.StatusConflict, "CERTIFICATE_KEY_UNAVAILABLE", msg.New(openvpnTlsCryptKeyUnresolved, "The tls-crypt key is unresolved; set it first."))
		}
		b.WriteString(inline("tls-crypt", key.Key))
	}
	return b.String(), nil
}

// profileCN is a common name verify-x509-name takes quoted: printable ASCII, where %q escapes only " and \ as
// OpenVPN's parser reads them.
var profileCN = regexp.MustCompile(`^[ -~]{1,64}$`)

// certificateCN is a PEM certificate's subject common name, "" when it has none or does not parse.
func certificateCN(certPEM string) string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return ""
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return c.Subject.CommonName
}

// validProfileHost is an address or DNS name, one word in a remote directive.
func validProfileHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified()
	}
	_, ok := formatClientEndpoint(host, 1194)
	return ok && host != "" && !strings.ContainsAny(host, ":[]")
}

// runtime asks andaru realize for the instances' state, through a file of the engine's own in its state directory.
func (a *openvpnAPI) runtime(ctx context.Context) (generation.OpenVPNStatus, error) {
	var status generation.OpenVPNStatus
	if a.status == nil || a.stateDir == "" {
		return status, errors.New("no realizer")
	}
	tmp, err := os.CreateTemp(a.stateDir, "openvpn-status-*.json")
	if err != nil {
		return status, err
	}
	path := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(ctx, openvpnWait)
	defer cancel()
	if err = a.status(ctx, path); err != nil {
		return status, err
	}
	raw, err := readFileNoFollow(path, 4<<20)
	if err == nil {
		err = json.Unmarshal(raw, &status)
	}
	return status, err
}
