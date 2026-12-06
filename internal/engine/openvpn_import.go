package engine

import (
	"cmp"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
)

// Message keys of an imported OpenVPN profile. None names a value from the profile: its keys are not in the secret
// store yet, so nothing would scrub them from an error.
const (
	ovpnImportAuthMissing            msg.Key = "openvpn.import.authMissing"
	ovpnImportBlockUnterminated      msg.Key = "openvpn.import.blockUnterminated"
	ovpnImportCaAmbiguous            msg.Key = "openvpn.import.caAmbiguous"
	ovpnImportCaInvalid              msg.Key = "openvpn.import.caInvalid"
	ovpnImportCaMissing              msg.Key = "openvpn.import.caMissing"
	openvpnImportCredentialsRequired msg.Key = "openvpn.import.credentialsRequired"
	openvpnImportCredentialsUnused   msg.Key = "openvpn.import.credentialsUnused"
	openvpnImportForbidden           msg.Key = "openvpn.import.forbidden"
	ovpnImportCertificateInvalid     msg.Key = "openvpn.import.certificateInvalid"
	ovpnImportCertificateMissing     msg.Key = "openvpn.import.certificateMissing"
	ovpnImportCipherUnsupported      msg.Key = "openvpn.import.cipherUnsupported"
	ovpnImportDirectiveRepeated      msg.Key = "openvpn.import.directiveRepeated"
	ovpnImportDirectiveUnsupported   msg.Key = "openvpn.import.directiveUnsupported"
	ovpnImportFileReference          msg.Key = "openvpn.import.fileReference"
	ovpnImportKeyMissing             msg.Key = "openvpn.import.keyMissing"
	ovpnImportLineUnreadable         msg.Key = "openvpn.import.lineUnreadable"
	ovpnImportPasswordFile           msg.Key = "openvpn.import.passwordFile"
	ovpnImportRemoteMissing          msg.Key = "openvpn.import.remoteMissing"
	ovpnImportTLSAuthUnsupported     msg.Key = "openvpn.import.tlsAuthUnsupported"
	ovpnImportTLSCryptInvalid        msg.Key = "openvpn.import.tlsCryptInvalid"
	ovpnImportTrustUnsupported       msg.Key = "openvpn.import.trustUnsupported"
	ovpnImportValueInvalid           msg.Key = "openvpn.import.valueInvalid"
)

// ovpnProfile is what an imported client profile holds, each part checked.
type ovpnProfile struct {
	RemoteHost string
	Port       int
	Protocol   string
	// CAs is the chain that verifies the server, the instance's CA first and its self-signed root, when the profile
	// holds it, last.
	CAs []*x509.Certificate
	// Cert is the client's certificate and key, nil for a profile that authenticates with a password alone.
	Cert         *pki.Imported
	TLSCrypt     string
	TLSCryptKind pki.TLSCryptKind
	// ServerName is the server certificate's common name verify-x509-name pins, "" when the profile pins none.
	ServerName   string
	DataCiphers  []string
	AuthUserPass bool
}

// ovpnDirectiveName is a word that reads as an OpenVPN directive: it may be named in an error. Any other word, such as
// a line of a key outside its block, is not repeated. 31 characters keep out a static key's 32-digit lines.
var ovpnDirectiveName = regexp.MustCompile(`^[a-z]+(-[a-z0-9]+)*$`)

// ovpnBlocks are the inline blocks an imported profile may hold.
var ovpnBlocks = []string{"ca", "cert", "key", "tls-crypt", "tls-crypt-v2"}

// ovpnIgnored are directives that pfSense, OPNsense and Access Server write into client profiles which change nothing
// an instance keeps, or only weaken what it does not do: they are skipped, whatever they say.
var ovpnIgnored = []string{
	"auth",                  // the HMAC digest of tls-auth and non-AEAD ciphers; tls-crypt and the data ciphers fix their own
	"data-ciphers-fallback", // a cipher for servers older than OpenVPN 2.4
	"ncp-ciphers",           // data-ciphers' old name, a narrower list of the same
	"tls-version-min",       // an instance requires TLS 1.2 or later
	"key-direction",         // only for tls-auth, which is refused
	"allow-compression",     // an instance compresses nothing
	"explicit-exit-notify", "float", "lport", "setenv", "auth-nocache", "remote-random", "mute-replay-warnings",
	"reneg-sec", "ignore-unknown-option",
}

// ovpnSupportedCiphers are the data ciphers an instance may name, as the configuration schema lists them.
var ovpnSupportedCiphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}

// parseOVPN reads an untrusted client profile. It acts on a bounded list of directives and inline blocks and refuses
// every other one, so nothing it does not know (a script, a plugin, a file) is run or read, and a profile whose trust
// Andaru cannot keep (tls-auth, a verify-x509-name other than by name, remote-cert-tls other than server) is refused
// rather than weakened.
func parseOVPN(text string) (*ovpnProfile, *msg.Error) {
	p := &ovpnProfile{}
	readable := func(word string) bool { return len(word) <= 31 && ovpnDirectiveName.MatchString(word) }
	// where is a refusal's line and the directive it names, when word reads as one.
	where := func(line int, word string) map[string]any {
		if readable(word) {
			return map[string]any{"line": line, "directive": word}
		}
		return map[string]any{"line": line}
	}
	unsupported := func(line int, word string) *msg.Error {
		if readable(word) {
			return msg.New(ovpnImportDirectiveUnsupported).With(where(line, word))
		}
		return msg.New(ovpnImportLineUnreadable).With(where(line, ""))
	}
	blocks := map[string]string{}
	blockLine := map[string]int{}
	seen := map[string]bool{}
	port, proto := "", ""
	var remote []string
	remoteLine, portLine, protoLine := 0, 0, 0
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		n := i + 1
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "<") {
			tag, ok := strings.CutSuffix(strings.TrimPrefix(line, "<"), ">")
			if !ok || strings.HasPrefix(tag, "/") {
				return nil, msg.New(ovpnImportLineUnreadable).With(where(n, ""))
			}
			if tag == "tls-auth" {
				return nil, msg.New(ovpnImportTLSAuthUnsupported).With(where(n, tag))
			}
			if !slices.Contains(ovpnBlocks, tag) {
				return nil, unsupported(n, tag)
			}
			if _, dup := blocks[tag]; dup {
				return nil, msg.New(ovpnImportDirectiveRepeated).With(where(n, tag))
			}
			end := slices.IndexFunc(lines[i+1:], func(l string) bool { return strings.TrimSpace(l) == "</"+tag+">" })
			if end < 0 {
				return nil, msg.New(ovpnImportBlockUnterminated).With(where(n, tag))
			}
			blocks[tag], blockLine[tag] = strings.Join(lines[i+1:i+1+end], "\n"), n
			i += end + 1
			continue
		}
		words, ok := ovpnWords(line)
		if !ok {
			return nil, msg.New(ovpnImportLineUnreadable).With(where(n, ""))
		}
		name, args := words[0], words[1:]
		arity := func(lo, hi int) *msg.Error {
			if len(args) < lo || len(args) > hi {
				return msg.New(ovpnImportValueInvalid).With(where(n, name))
			}
			return nil
		}
		if slices.Contains(ovpnIgnored, name) {
			continue
		}
		// Each directive whose value is used is given once, but remote: OpenVPN would try the others in turn.
		if seen[name] && name != "remote" {
			return nil, msg.New(ovpnImportDirectiveRepeated).With(where(n, name))
		}
		seen[name] = true
		var bad *msg.Error
		switch {
		case name == "client" || name == "tls-client" || name == "pull" || name == "nobind":
			bad = arity(0, 0)
		case name == "resolv-retry" || name == "verb":
			bad = arity(1, 1)
		case strings.HasPrefix(name, "persist-") && readable(name):
			bad = arity(0, 0)
		case name == "dev":
			if bad = arity(1, 1); bad == nil {
				// Andaru's client is a tun device; a number after it is a device name, which Andaru chooses.
				if digits := strings.TrimPrefix(args[0], "tun"); !strings.HasPrefix(args[0], "tun") || strings.Trim(digits, "0123456789") != "" {
					bad = msg.New(ovpnImportValueInvalid).With(where(n, name))
				}
			}
		case name == "remote":
			if bad = arity(1, 3); bad == nil && remote == nil {
				remote, remoteLine = args, n
			}
		case name == "port":
			bad = arity(1, 1)
			port, portLine = strings.Join(args, ""), n
		case name == "proto":
			bad = arity(1, 1)
			proto, protoLine = strings.Join(args, ""), n
		case name == "verify-x509-name":
			if bad = arity(1, 2); bad == nil {
				// Without a type OpenVPN matches the whole subject, which an instance cannot pin.
				if len(args) != 2 || args[1] != "name" {
					bad = msg.New(ovpnImportTrustUnsupported).With(where(n, name))
				} else if !config.OpenVPNName.MatchString(args[0]) {
					bad = msg.New(ovpnImportValueInvalid).With(where(n, name))
				} else {
					p.ServerName = args[0]
				}
			}
		case name == "remote-cert-tls":
			if bad = arity(1, 1); bad == nil && args[0] != "server" {
				bad = msg.New(ovpnImportTrustUnsupported).With(where(n, name))
			}
		case name == "data-ciphers":
			if bad = arity(1, 1); bad == nil {
				// Only the ciphers an instance may name: the rest are left out, which narrows what is negotiated.
				for _, c := range strings.Split(strings.ToUpper(args[0]), ":") {
					if slices.Contains(ovpnSupportedCiphers, c) && !slices.Contains(p.DataCiphers, c) {
						p.DataCiphers = append(p.DataCiphers, c)
					}
				}
				if len(p.DataCiphers) == 0 {
					bad = msg.New(ovpnImportCipherUnsupported).With(where(n, name))
				}
			}
		case name == "cipher":
			// The fallback for a server older than OpenVPN 2.4, which an instance does not negotiate.
			bad = arity(1, 1)
		case name == "auth-user-pass":
			if len(args) > 0 {
				bad = msg.New(ovpnImportPasswordFile).With(where(n, name))
			}
			p.AuthUserPass = true
		case slices.Contains(ovpnBlocks, name):
			// Only "[inline]", which names the block of that name; anything else is a file on the importing machine.
			if len(args) != 1 || args[0] != "[inline]" {
				bad = msg.New(ovpnImportFileReference).With(where(n, name))
			}
		case name == "tls-auth":
			bad = msg.New(ovpnImportTLSAuthUnsupported).With(where(n, name))
		default:
			bad = unsupported(n, name)
		}
		if bad != nil {
			return nil, bad
		}
	}
	if remote == nil {
		return nil, msg.New(ovpnImportRemoteMissing)
	}
	if len(remote) > 1 {
		port, portLine = remote[1], remoteLine
	}
	if len(remote) > 2 {
		proto, protoLine = remote[2], remoteLine
	}
	p.RemoteHost, p.Port, p.Protocol = remote[0], 1194, "udp"
	if !validProfileHost(p.RemoteHost) {
		return nil, msg.New(ovpnImportValueInvalid).With(where(remoteLine, "remote"))
	}
	if port != "" {
		v, err := strconv.Atoi(port)
		if err != nil || v < 1 || v > 65535 {
			return nil, msg.New(ovpnImportValueInvalid).With(where(portLine, "port"))
		}
		p.Port = v
	}
	if proto != "" {
		protocols := map[string]string{"udp": "udp", "udp4": "udp", "udp6": "udp", "tcp": "tcp", "tcp4": "tcp", "tcp6": "tcp", "tcp-client": "tcp", "tcp4-client": "tcp", "tcp6-client": "tcp"}
		if p.Protocol = protocols[proto]; p.Protocol == "" {
			return nil, msg.New(ovpnImportValueInvalid).With(where(protoLine, "proto"))
		}
	}
	if m := p.readKeys(blocks, blockLine); m != nil {
		return nil, m
	}
	return p, nil
}

// ovpnTLSCryptBlocks are the tls-crypt blocks and the kind of key each holds, in the order they are checked: a
// refusal is the same on every run.
var ovpnTLSCryptBlocks = []struct {
	tag  string
	kind pki.TLSCryptKind
}{{"tls-crypt", pki.TLSCryptV1}, {"tls-crypt-v2", pki.TLSCryptV2Client}}

// readKeys checks the profile's inline blocks: the CA chain, the client's certificate and key, and its tls-crypt key.
func (p *ovpnProfile) readKeys(blocks map[string]string, line map[string]int) *msg.Error {
	at := func(tag string) map[string]any { return map[string]any{"line": line[tag], "directive": tag} }
	ca, ok := blocks["ca"]
	if !ok {
		return msg.New(ovpnImportCaMissing)
	}
	cas, err := pki.Certificates([]byte(ca))
	if err != nil {
		return msg.New(ovpnImportCaInvalid).With(at("ca"))
	}
	// A self-signed certificate that is no CA cannot be stored as one.
	for _, c := range cas {
		if !c.IsCA {
			return msg.New(ovpnImportCaInvalid).With(at("ca"))
		}
	}
	// A key block with nothing but comments is the place Andaru's profile export leaves for a key it was not asked for.
	key := strings.TrimSpace(strings.Join(slices.DeleteFunc(strings.Split(blocks["key"], "\n"), func(l string) bool {
		return strings.HasPrefix(strings.TrimSpace(l), "#")
	}), "\n"))
	cert, hasCert := blocks["cert"]
	switch {
	case hasCert && key == "":
		return msg.New(ovpnImportKeyMissing)
	case !hasCert && key != "":
		return msg.New(ovpnImportCertificateMissing)
	case hasCert:
		imported, err := pki.Import([]byte(cert), nil, []byte(key))
		if err != nil {
			// pki's errors name what is wrong, never the key's content.
			return msg.New(ovpnImportCertificateInvalid).With(map[string]any{"line": line["cert"], "detail": err.Error()})
		}
		p.Cert = &imported
	case !p.AuthUserPass:
		return msg.New(ovpnImportAuthMissing)
	}
	for _, b := range ovpnTLSCryptBlocks {
		tag, want := b.tag, b.kind
		block, ok := blocks[tag]
		if !ok {
			continue
		}
		if p.TLSCrypt != "" {
			return msg.New(ovpnImportDirectiveRepeated).With(at(tag))
		}
		p.TLSCrypt = pki.TLSCryptKeyBlock(block)
		if p.TLSCryptKind = pki.TLSCryptKeyKind([]byte(p.TLSCrypt)); p.TLSCryptKind != want {
			return msg.New(ovpnImportTLSCryptInvalid).With(at(tag))
		}
	}
	return p.chain(cas)
}

// chain orders the <ca> block's certificates from the CA that verifies the server up to its root: the one CA no other
// in the block was issued by. A block of more than one chain is refused rather than guessed from the client's
// certificate: the instance pins its CA, and a server issued by another one would fail only once it connects. CAs off
// that path, such as a cross-signature, are left out, which trusts less, never more.
func (p *ovpnProfile) chain(cas []*x509.Certificate) *msg.Error {
	var bottoms []int
	for i, c := range cas {
		if !slices.ContainsFunc(cas, func(o *x509.Certificate) bool { return !o.Equal(c) && pki.SignedBy(o, c) }) {
			bottoms = append(bottoms, i)
		}
	}
	if len(bottoms) != 1 {
		return msg.New(ovpnImportCaAmbiguous)
	}
	issuedBy := func(c *x509.Certificate) int {
		return slices.IndexFunc(cas, func(ca *x509.Certificate) bool { return !ca.Equal(c) && pki.SignedBy(c, ca) })
	}
	for i := bottoms[0]; i >= 0 && len(p.CAs) < len(cas); i = issuedBy(cas[i]) {
		p.CAs = append(p.CAs, cas[i])
		if pki.SelfSigned(cas[i]) {
			break
		}
	}
	return nil
}

// ovpnWords splits a line as OpenVPN's parser does: words separated by spaces, double quotes holding spaces and
// backslash escapes, single quotes holding text as it is, and a # or ; starting a word starting a comment. ok is false
// for a quote left open.
func ovpnWords(line string) (words []string, ok bool) {
	var word strings.Builder
	in, quote, escaped := false, rune(0), false
	for _, r := range line {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case quote == '\'' && r == '\'', quote == '"' && r == '"':
			quote = 0
		case quote == '\'':
			word.WriteRune(r)
		case r == '\\':
			in, escaped = true, true
		case quote == '"':
			word.WriteRune(r)
		case r == '"' || r == '\'':
			in, quote = true, r
		case r == ' ' || r == '\t':
			if in {
				words, in = append(words, word.String()), false
				word.Reset()
			}
		case !in && (r == '#' || r == ';'):
			return words, len(words) > 0
		default:
			in = true
			word.WriteRune(r)
		}
	}
	if quote != 0 || escaped {
		return nil, false
	}
	if in {
		words = append(words, word.String())
	}
	return words, len(words) > 0
}

// ovpnImportCA is a CA of an imported profile's chain, as the review shows it: StoredName names a CA this host already
// holds, which the instance uses rather than a copy.
type ovpnImportCA struct {
	Subject    string `json:"subject"`
	NotAfter   string `json:"notAfter"`
	StoredName string `json:"storedName,omitempty"`
}

type ovpnImportCertificate struct {
	Subject      string `json:"subject"`
	NotAfter     string `json:"notAfter"`
	KeyAlgorithm string `json:"keyAlgorithm"`
}

// ovpnImportPreview is what an import would create, for the review before it is saved. It holds no key.
type ovpnImportPreview struct {
	RemoteHost  string                 `json:"remoteHost"`
	Port        int                    `json:"port"`
	Protocol    string                 `json:"protocol"`
	ServerName  string                 `json:"serverName"`
	CAs         []ovpnImportCA         `json:"cas"`
	Certificate *ovpnImportCertificate `json:"certificate"`
	TLSCryptKey string                 `json:"tlsCryptKey"`
	Credentials bool                   `json:"credentials"`
}

// ovpnPlannedCA is a CA of the chain: a stored one's ID, or a new one's certificate and its parent's ID.
type ovpnPlannedCA struct {
	id, parent string
	stored     string
	cert       *x509.Certificate
	info       pki.Info
}

// planCAs matches the profile's chain, root first, with the stored CAs: a CA stored already is used as it is, and each
// other is a trust anchor whose parent, for an intermediate, is the CA above it.
func planCAs(chain []*x509.Certificate, stored []config.PKIObject) ([]ovpnPlannedCA, error) {
	var known []*x509.Certificate
	var ids, names []string
	for _, ca := range stored {
		if certs, err := pki.Certificates([]byte(ca.CertPEM)); err == nil && len(certs) == 1 {
			known, ids, names = append(known, certs[0]), append(ids, ca.ID), append(names, ca.Name)
		}
	}
	plan := make([]ovpnPlannedCA, len(chain))
	for i, c := range slices.Backward(chain) {
		if j := slices.IndexFunc(known, c.Equal); j >= 0 {
			plan[i] = ovpnPlannedCA{id: ids[j], stored: names[j], cert: c}
			continue
		}
		info, parent, err := pki.ImportCA(pki.Encode(c), known)
		if err != nil {
			return nil, msg.Keep(pkiImportFailed, err)
		}
		id, err := config.NewID("pki.cas")
		if err != nil {
			return nil, err
		}
		plan[i] = ovpnPlannedCA{id: id, cert: c, info: info}
		if parent >= 0 {
			plan[i].parent = ids[parent]
		}
		known, ids, names = append(known, c), append(ids, id), append(names, "")
	}
	return plan, nil
}

// importProfile reads a client profile another server exported and, unless asked for a preview alone, saves in one
// change the CAs that verify the server (trust anchors), the client's certificate and key, the tls-crypt key and a
// client instance using them: a refusal leaves nothing behind. Nothing in an answer repeats a key of the profile.
func (a *openvpnAPI) importProfile(w http.ResponseWriter, r *http.Request) {
	raw, err := readRequestBody(w, r, 1<<20)
	if err != nil {
		writeMessage(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", msg.New(pkiRequestTooLarge))
		return
	}
	var req struct {
		Profile    string `json:"profile"`
		Preview    bool   `json:"preview"`
		Name       string `json:"name"`
		Zone       string `json:"zone"`
		ServerName string `json:"serverName"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if !strictJSON(raw, &req, "profile", "preview", "name", "zone", "serverName", "username", "password") {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(pkiRequestInvalidJSON))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	// The route takes certificates.manage, for the keys it stores; the instance is configuration.
	if !hasCapability(actor, authz.ConfigurationWrite) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(openvpnImportForbidden))
		return
	}
	p, m := parseOVPN(req.Profile)
	if m != nil {
		invalidMessage("/profile", m).write(w, r)
		return
	}
	stored, err := a.store.PKICertificateAuthorities(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	cas, err := planCAs(p.CAs, stored)
	if m, ok := errors.AsType[*msg.Error](err); ok {
		invalidMessage("/profile", m).write(w, r)
		return
	}
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	if req.Preview {
		preview := ovpnImportPreview{RemoteHost: p.RemoteHost, Port: p.Port, Protocol: p.Protocol, ServerName: p.ServerName, Credentials: p.AuthUserPass, CAs: []ovpnImportCA{}}
		for _, ca := range cas {
			preview.CAs = append(preview.CAs, ovpnImportCA{Subject: ca.cert.Subject.String(), NotAfter: ca.cert.NotAfter.UTC().Format(time.RFC3339), StoredName: ca.stored})
		}
		if p.Cert != nil {
			preview.Certificate = &ovpnImportCertificate{Subject: p.Cert.Info.Subject, NotAfter: p.Cert.Info.NotAfter, KeyAlgorithm: p.Cert.Info.KeyAlgorithm}
		}
		if p.TLSCrypt != "" {
			preview.TLSCryptKey = p.TLSCryptKind.String()
		}
		writeJSON(w, r, http.StatusOK, preview)
		return
	}
	if p.AuthUserPass && req.Username == "" {
		invalidMessage("/username", msg.New(openvpnImportCredentialsRequired)).write(w, r)
		return
	}
	if p.AuthUserPass && req.Password == "" {
		invalidMessage("/password", msg.New(openvpnImportCredentialsRequired)).write(w, r)
		return
	}
	if !p.AuthUserPass && (req.Username != "" || req.Password != "") {
		invalidMessage("/username", msg.New(openvpnImportCredentialsUnused)).write(w, r)
		return
	}
	instances, err := a.store.OpenVPNInstances(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	var taken []string
	for _, ca := range stored {
		taken = append(taken, ca.Name)
	}
	changes, ids, err := buildProfileImport(p, cas, instances, taken, req.Name, req.Zone, cmp.Or(req.ServerName, p.ServerName), req.Username, req.Password)
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	// Each key stored is audited as an import, before anything is saved; an import audit storage cannot record does
	// not happen.
	var finishes []func(audit.Result)
	finish := func(result audit.Result) {
		for _, f := range finishes {
			f(result)
		}
	}
	for _, id := range ids[:len(ids)-1] {
		f, err := beginAudit(r.Context(), a.audits, actor, audit.ActionCertificateImported, id)
		if err != nil {
			finish(audit.ResultFailure)
			writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
			return
		}
		finishes = append(finishes, f)
	}
	result, err := a.store.Save(r.Context(), actor.Actor, changes)
	if err != nil {
		finish(audit.ResultFailure)
		writeConfigurationError(w, r, err)
		return
	}
	finish(audit.ResultSuccess)
	if err := recordLiveLAN(r.Context(), a.store, actor.Actor); err != nil {
		slog.Error("record the last LAN", "error", err)
	}
	instance := ids[len(ids)-1]
	w.Header().Set("Andaru-Saved-Version", string(result.SavedVersion))
	w.Header().Set("Location", "/api/v1/config/vpn/openvpn/"+instance)
	for _, item := range result.Items {
		if item.Collection == "vpn.openvpn" && item.ID == instance {
			writeJSON(w, r, http.StatusCreated, config.ObjectView{Value: item.Value, Version: item.Version})
			return
		}
	}
	writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(pkiSavedResponseUnavailable))
}

// buildProfileImport is the change an import saves, and the IDs it creates, the instance's last. The keys are named
// after the instance, as is each CA it adds: its own by the instance's name, unless a stored CA (taken) holds that
// name, and one above it by that name and a number, which no stored CA holds.
func buildProfileImport(p *ovpnProfile, cas []ovpnPlannedCA, instances []config.OpenVPNInstance, taken []string, name, zone, serverName, username, password string) (config.Changes, []string, error) {
	var ops []map[string]any
	var ids []string
	add := func(collection, id string, value map[string]any) {
		ops, ids = append(ops, map[string]any{"op": "create", "collection": collection, "value": value}), append(ids, id)
	}
	for i, ca := range slices.Backward(cas) {
		if ca.stored != "" {
			continue
		}
		value := certFields(ovpnCAName(name, i, &taken), pki.Encode(ca.cert), ca.info)
		if ca.parent != "" {
			value["parentCaId"] = ca.parent
		}
		add("pki.cas", ca.id, value)
	}
	instance := map[string]any{"name": name, "enabled": true, "role": "client", "ifname": freeOpenVPNIfname(instances), "protocol": p.Protocol, "port": p.Port,
		"caId": cas[0].id, "remoteHost": p.RemoteHost}
	if p.Cert != nil {
		id, err := config.NewID("pki.certificates")
		if err != nil {
			return config.Changes{}, nil, err
		}
		value := certFields(name, p.Cert.CertPEM, p.Cert.Info)
		value["sans"], value["keyAlgorithm"], value["keyRef"] = p.Cert.Info.SANs, p.Cert.Info.KeyAlgorithm, keyWrite(id, p.Cert.KeyPEM)
		if len(p.Cert.ChainPEM) > 0 {
			value["chainPem"] = string(p.Cert.ChainPEM)
		}
		add("pki.certificates", id, value)
		instance["certId"] = id
	}
	if p.TLSCrypt != "" {
		id, err := config.NewID("pki.tlsCryptKeys")
		if err != nil {
			return config.Changes{}, nil, err
		}
		add("pki.tlsCryptKeys", id, map[string]any{"name": name, "keyRef": keyWrite(id, []byte(p.TLSCrypt))})
		instance["tlsCryptKeyId"] = id
	}
	// Left out when empty, for validation to say which the user must give.
	for field, v := range map[string]string{"zone": zone, "serverName": serverName, "username": username} {
		if v != "" {
			instance[field] = v
		}
	}
	if p.DataCiphers != nil {
		instance["dataCiphers"] = p.DataCiphers
	}
	if password != "" {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return config.Changes{}, nil, err
		}
		instance["passwordRef"] = map[string]any{"secret": "openvpn_" + hex.EncodeToString(b[:]), "set": password, "expectedVersion": "0"}
	}
	id, err := config.NewID("vpn.openvpn")
	if err != nil {
		return config.Changes{}, nil, err
	}
	add("vpn.openvpn", id, instance)
	body, err := json.Marshal(map[string]any{"operations": ops})
	if err != nil {
		return config.Changes{}, nil, err
	}
	// The batch's schema checks the values a user gave, such as the name's length.
	changes, err := config.DecodeChanges(body)
	for i := range ids {
		if err == nil {
			err = changes.AssignID(i, ids[i])
		}
	}
	return changes, ids, err
}

// ovpnCAName is a name for the i-th CA of an imported chain that no name in taken holds, which it adds there: the
// instance's name for its own CA, else that name and a number, cut to the 128 characters a name may have.
func ovpnCAName(name string, i int, taken *[]string) string {
	for n := i + 1; ; n++ {
		candidate := name
		if n > 1 {
			suffix := fmt.Sprintf(" (%d)", n)
			candidate = string([]rune(name)[:min(len([]rune(name)), 128-len(suffix))]) + suffix
		}
		if !slices.Contains(*taken, candidate) {
			*taken = append(*taken, candidate)
			return candidate
		}
	}
}

// freeOpenVPNIfname is the first OpenVPN interface name no instance holds.
func freeOpenVPNIfname(instances []config.OpenVPNInstance) string {
	for i := range 100 {
		if name := fmt.Sprintf("ovpn%d", i); !slices.ContainsFunc(instances, func(o config.OpenVPNInstance) bool { return o.Ifname == name }) {
			return name
		}
	}
	return "ovpn0" // every name is taken: validation says so
}
