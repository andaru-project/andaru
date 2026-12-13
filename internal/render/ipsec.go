package render

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of IPsec findings.
const (
	certificatesCaChainIncomplete msg.Key = "render.certificates.caChainIncomplete"
	certificatesCaNotFound        msg.Key = "render.certificates.caNotFound"
	certificatesKeyUnavailable    msg.Key = "render.certificates.keyUnavailable"
	certificatesNotFound          msg.Key = "render.certificates.notFound"
	devicesIfnameTaken            msg.Key = "render.devices.ifnameTaken"
	ipsecLocalSegmentUnavailable  msg.Key = "render.ipsec.localSegmentUnavailable"
	secretsUnavailable            msg.Key = "render.secrets.unavailable"
)

// IPsecDir holds strongSwan's swanctl.conf and the credentials beside it, which swanctl --file loads from there.
const IPsecDir = "/run/andaru-ipsec/"

// IPsecConfig is the swanctl.conf of the enabled IPsec connections.
const IPsecConfig = IPsecDir + "swanctl.conf"

// Explicit modern IKEv2 and ESP proposal suites emitted whenever a connection omits custom proposals,
// preventing strongSwan from falling back to its built-in default suite (which includes 3DES and SHA1).
const (
	defaultIPsecIKEProposals = "aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-curve25519,aes256-sha256-modp2048"
	defaultIPsecESPProposals = "aes256gcm16-ecp384,aes256gcm16-curve25519,aes256-sha256-modp2048,aes256gcm16,aes256-sha256"
)

type ipsecConnection struct {
	ID              string   `json:"id"`
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"`
	Ifname          string   `json:"ifname"`
	XFRMIfID        int      `json:"xfrmIfId"`
	Zone            string   `json:"zone"`
	TunnelAddresses []string `json:"tunnelAddresses"`
	LocalSegment    string   `json:"localSegment"`
	LocalAddress    string   `json:"localAddress"`
	RemoteAddress   string   `json:"remoteAddress"`
	Proposals       []string `json:"proposals"`
	ESPProposals    []string `json:"espProposals"`
	Auth            struct {
		LocalType   string     `json:"localType"`
		RemoteType  string     `json:"remoteType"`
		LocalID     string     `json:"localId"`
		RemoteID    string     `json:"remoteId"`
		PSKRef      *secretRef `json:"pskRef"`
		LocalCertID string     `json:"localCertId"`
		CAID        string     `json:"caId"`
		EAPUsers    []struct {
			Username    string    `json:"username"`
			PasswordRef secretRef `json:"passwordRef"`
		} `json:"eapUsers"`
	} `json:"auth"`
	LocalSubnets    []string `json:"localSubnets"`
	RemoteSubnets   []string `json:"remoteSubnets"`
	VirtualPool     []string `json:"virtualPool"`
	DPDDelaySeconds *int     `json:"dpdDelaySeconds"`
	StartAction     string   `json:"startAction"`
	NATTraversal    *bool    `json:"natTraversal"`
}

func (c ipsecConnection) xfrm() bool { return c.Mode == "route-based" || c.Mode == "road-warrior" }

func swanAuth(t string) string {
	if t == "cert" {
		return "pubkey"
	}
	return t
}

// ipsecReqid returns a deterministic, collision-free policy-based reqid derived from the connection's ID, well above
// charon's auto-allocated range so adding, removing or toggling another connection never shifts this one's reqid.
func ipsecReqid(id string, used map[int]bool) int {
	const base = 100_000
	const span = 2_000_000_000
	sum := sha256.Sum256([]byte(id))
	n := base + int(binary.BigEndian.Uint32(sum[:4])%span)
	for used[n] {
		n++
		if n >= base+span {
			n = base
		}
	}
	used[n] = true
	return n
}

// SplitPEMCertificates splits a PEM bundle into individual normalized CERTIFICATE PEM blocks.
// strongSwan reads only the first PEM block from each file in x509/ and x509ca/, so intermediate CA chains must
// be written one certificate per file under x509ca/.
func SplitPEMCertificates(pemData string) []string {
	var out []string
	rest := []byte(pemData)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		out = append(out, strings.TrimRight(string(pem.EncodeToMemory(blk)), "\n")+"\n")
	}
	return out
}

// ipsecs are the enabled connections, with the deterministic reqid each policy-based one's kernel policies carry,
// so the packet filter names the same policies swanctl.conf installs.
func (r *renderer) ipsecs() (out []ipsecConnection, reqids map[string]int) {
	reqids = map[string]int{}
	used := map[int]bool{}
	for _, c := range r.d.VPN.IPsec {
		// A connection on an unbound local segment is left out with it.
		if !c.Enabled || c.xfrm() && r.taken(c.Ifname, "xfrm") || r.unbound(c.LocalSegment) {
			continue
		}
		if !c.xfrm() {
			reqids[c.ID] = ipsecReqid(c.ID, used)
		}
		out = append(out, c)
	}
	return out, reqids
}

// ipsec renders each enabled connection's XFRM interface and, when any is enabled, swanctl.conf with the credentials
// it names. The interface's routes are networkd's: charon installs none (install_routes_xfrmi = no).
func (r *renderer) ipsec() {
	var connections, pools, secrets, shown []string
	secret := false
	credentials := map[string]bool{}
	usedReqids := map[int]bool{}
	for i, c := range r.d.VPN.IPsec {
		if !c.Enabled || r.unbound(c.LocalSegment) {
			continue
		}
		path := fmt.Sprintf("/vpn/ipsec/%d", i)
		if c.xfrm() && r.taken(c.Ifname, "xfrm") {
			r.find("error", "NAME_COLLISION", path+"/ifname", msg.New(devicesIfnameTaken).With(map[string]any{"name": c.Ifname}))
			continue
		}
		if c.LocalSegment != "" {
			if s, ok := r.segmentByID(c.LocalSegment); !ok || !r.usable[s.Link] {
				r.find("error", "DEPENDENCY_UNAVAILABLE", path+"/localSegment", msg.New(ipsecLocalSegmentUnavailable).With(map[string]any{"segment": c.LocalSegment}))
			}
		}
		if c.xfrm() {
			r.xfrmInterface(c, path)
		}
		conn := []string{"version = 2"}
		if c.LocalAddress != "" {
			conn = append(conn, "local_addrs = "+c.LocalAddress)
		}
		conn = append(conn, "remote_addrs = "+cmp.Or(c.RemoteAddress, "%any"))
		ikeProposals := defaultIPsecIKEProposals
		if len(c.Proposals) > 0 {
			ikeProposals = strings.Join(c.Proposals, ",")
		}
		conn = append(conn, "proposals = "+ikeProposals)
		if c.DPDDelaySeconds != nil && *c.DPDDelaySeconds > 0 {
			conn = append(conn, fmt.Sprintf("dpd_delay = %ds", *c.DPDDelaySeconds))
		}
		if c.NATTraversal != nil && !*c.NATTraversal {
			conn = append(conn, "mobike = no")
		}
		if c.xfrm() {
			conn = append(conn, fmt.Sprintf("if_id_in = %d", c.XFRMIfID), fmt.Sprintf("if_id_out = %d", c.XFRMIfID))
		}
		var poolNames []string
		for j, p := range c.VirtualPool {
			name := fmt.Sprintf("%s-%d", c.ID, j)
			poolNames = append(poolNames, name)
			pools = append(pools, block(name, "addrs = "+p))
		}
		if len(poolNames) > 0 {
			conn = append(conn, "pools = "+strings.Join(poolNames, ","))
		}
		local := []string{"auth = " + swanAuth(c.Auth.LocalType), "id = " + quote(c.Auth.LocalID)}
		if c.Auth.LocalType == "cert" {
			local = append(local, "certs = "+r.ipsecCertificate(c.Auth.LocalCertID, path, credentials))
		}
		remote := []string{"auth = " + swanAuth(c.Auth.RemoteType)}
		if c.Auth.RemoteID != "" {
			remote = append(remote, "id = "+quote(c.Auth.RemoteID))
		}
		if c.Auth.RemoteType == "cert" {
			remote = append(remote, "cacerts = "+r.ipsecCA(c.Auth.CAID, path, credentials))
		}
		everything := "0.0.0.0/0,::/0"
		localTS, remoteTS := everything, everything
		if len(c.LocalSubnets) > 0 {
			localTS = strings.Join(c.LocalSubnets, ",")
		}
		if len(c.RemoteSubnets) > 0 {
			remoteTS = strings.Join(c.RemoteSubnets, ",")
		}
		if c.Mode == "road-warrior" {
			remoteTS = "dynamic"
		}
		espProposals := defaultIPsecESPProposals
		if len(c.ESPProposals) > 0 {
			espProposals = strings.Join(c.ESPProposals, ",")
		}
		child := []string{"local_ts = " + localTS, "remote_ts = " + remoteTS, "esp_proposals = " + espProposals}
		if !c.xfrm() {
			child = append(child, fmt.Sprintf("reqid = %d", ipsecReqid(c.ID, usedReqids)))
		}
		startAction := c.StartAction
		if startAction == "" {
			if c.Mode == "road-warrior" {
				startAction = "none"
			} else {
				startAction = "trap"
			}
		}
		child = append(child, "start_action = "+startAction, "dpd_action = "+map[string]string{"trap": "trap", "start": "restart", "none": "clear"}[startAction])
		if startAction == "start" {
			// strongSwan gives up an initiation after one retransmission sequence (about 165 s): a tunnel that starts
			// keeps trying until its peer answers (#603).
			conn = append(conn, "keyingtries = 0")
		}
		if c.Auth.RemoteType == "eap-mschapv2" {
			// Local EAP secrets have no per-connection scope in strongSwan, and a fixed eap_id skips the
			// EAP-Identity exchange; validation therefore allows a single eap-mschapv2 connection.
			remote = append(remote, "eap_id = %any")
		}
		conn = append(conn, block("local", local...), block("remote", remote...), block("children", block(c.ID, child...)))
		connections = append(connections, block(c.ID, conn...))

		add := func(name, field string, ref secretRef, ids ...string) {
			secret = true
			value, ok := r.In.Secrets[ref.Secret]
			if !ok || ref.Unresolved {
				r.find("error", "SECRET_UNAVAILABLE", path+field, msg.New(secretsUnavailable).With(map[string]any{"secret": ref.Secret}))
			}
			// Base64, so no secret can end its value or open a section.
			lines := append(ids, pskLine(value))
			secrets = append(secrets, block(name, lines...))
			shown = append(shown, block(name, append(ids, "secret = "+redacted)...))
		}
		if ref := c.Auth.PSKRef; ref != nil {
			ids := []string{"id-local = " + quote(c.Auth.LocalID)}
			if c.Auth.RemoteID != "" {
				ids = append(ids, "id-remote = "+quote(c.Auth.RemoteID))
			}
			add("ike-"+c.ID, "/auth/pskRef", *ref, ids...)
		}
		for j, u := range c.Auth.EAPUsers {
			add(fmt.Sprintf("eap-%s-%d", c.ID, j), fmt.Sprintf("/auth/eapUsers/%d/passwordRef", j), u.PasswordRef, "id = "+quote(u.Username))
		}
	}
	if len(connections) == 0 {
		return
	}
	head := "# Generated by Andaru; swanctl --load-all --clear --file " + IPsecConfig + " loads it.\n"
	conf := func(secrets []string) string {
		out := head + block("connections", connections...)
		if len(pools) > 0 {
			out += block("pools", pools...)
		}
		if len(secrets) > 0 {
			out += block("secrets", secrets...)
		}
		return out
	}
	r.result.Files = append(r.result.Files, File{Path: IPsecConfig, Mode: "0600", Secret: secret, Content: conf(shown), real: conf(secrets),
		Sources: []string{"/vpn"}})
}

// xfrmInterface renders a route-based or road-warrior connection's interface: its device, its addresses, the routes
// to its clients' pool and the static routes through it.
func (r *renderer) xfrmInterface(c ipsecConnection, path string) {
	base := networkDir + c.Ifname
	r.file(base+".netdev", "0644", ini(section{"NetDev", []string{"Name=" + c.Ifname, "Kind=xfrm"}},
		section{"Xfrm", []string{fmt.Sprintf("InterfaceId=%d", c.XFRMIfID), "Independent=yes"}}), []string{path})
	network := []string{}
	for _, a := range c.TunnelAddresses {
		network = append(network, "Address="+a)
	}
	network = append(network, "IPv4Forwarding=yes", "IPv6Forwarding=yes")
	sections := []section{{"Match", []string{"Name=" + c.Ifname}}, {"Network", network}}
	static := r.routes("ipsec", c.ID)
	for _, p := range c.VirtualPool {
		if !slices.ContainsFunc(static, func(s section) bool { return s.lines[0] == "Destination="+p }) {
			sections = append(sections, section{"Route", []string{"Destination=" + p}})
		}
	}
	sources := []string{path}
	if len(static) > 0 {
		sources = append(sources, "/routes")
	}
	r.file(base+".network", "0644", ini(append(sections, static...)...), sources)
}

// ipsecCertificate renders a local leaf certificate in x509/, each intermediate chain certificate as its own file in
// x509ca/ (strongSwan reads only the first PEM block per file), and its private key in private/, once.
func (r *renderer) ipsecCertificate(id, path string, done map[string]bool) string {
	file := IPsecDir + "x509/" + id + ".pem"
	if done[file] {
		return file
	}
	done[file] = true
	i := slices.IndexFunc(r.d.PKI.Certificates, func(c certificate) bool { return c.ID == id })
	if i < 0 {
		r.find("error", "CERTIFICATE_UNAVAILABLE", path+"/auth/localCertId", msg.New(certificatesNotFound).With(map[string]any{"id": id}))
		return file
	}
	c := r.d.PKI.Certificates[i]
	r.file(file, "0644", strings.TrimRight(c.CertPEM, "\n")+"\n", []string{"/pki"})
	for n, blk := range SplitPEMCertificates(c.ChainPEM) {
		r.file(fmt.Sprintf("%sx509ca/%s-chain-%d.pem", IPsecDir, id, n), "0644", blk, []string{"/pki"})
	}
	key, ok := r.In.CertificateKeys[id]
	if !ok {
		r.find("error", "SECRET_UNAVAILABLE", path+"/auth/localCertId", msg.New(certificatesKeyUnavailable).With(map[string]any{"id": id}))
	}
	r.result.Files = append(r.result.Files, File{Path: IPsecDir + "private/" + id + ".key", Mode: "0400", Secret: true,
		Content: redacted + "\n", real: strings.TrimRight(string(key), "\n") + "\n", Sources: []string{"/pki"}})
	return file
}

// ipsecCA renders a CA certificate once and returns its path.
func (r *renderer) ipsecCA(id, path string, done map[string]bool) string {
	file := IPsecDir + "x509ca/" + id + ".pem"
	if done[file] {
		return file
	}
	done[file] = true
	i := slices.IndexFunc(r.d.PKI.CAs, func(c certificate) bool { return c.ID == id })
	if i < 0 {
		r.find("error", "CERTIFICATE_UNAVAILABLE", path+"/auth/caId", msg.New(certificatesCaNotFound).With(map[string]any{"id": id}))
		return file
	}
	r.file(file, "0644", strings.TrimRight(r.d.PKI.CAs[i].CertPEM, "\n")+"\n", []string{"/pki"})
	// A CA above it is a file of its own, as a certificate's chain is: strongSwan anchors trust only in a root.
	for n, blk := range SplitPEMCertificates(r.caChain(id, path+"/auth/caId")) {
		r.file(fmt.Sprintf("%sx509ca/%s-chain-%d.pem", IPsecDir, id, n), "0644", blk, []string{"/pki"})
	}
	// strongSwan's default revocation policy, relaxed, refuses what a CRL it holds revokes.
	for _, ca := range r.crlCAs(id) {
		if crl := IPsecCRL(ca.ID); !done[crl] {
			done[crl] = true
			r.file(IPsecDir+crl, "0644", OpenVPNPEM(ca.CRL.PEM), []string{"/pki"})
		}
	}
	return file
}

// IPsecCRL is the path of CA id's CRL under IPsecDir.
func IPsecCRL(id string) string { return "x509crl/" + id + ".crl" }

// caPath is the CA id and each CA above it, nearest first, as far as the stored CAs reach.
func (r *renderer) caPath(id string) []certificate {
	var out []certificate
	for len(out) <= 10 {
		i := slices.IndexFunc(r.d.PKI.CAs, func(c certificate) bool { return c.ID == id })
		if i < 0 {
			break
		}
		out = append(out, r.d.PKI.CAs[i])
		if id = r.d.PKI.CAs[i].ParentCAID; id == "" {
			break
		}
	}
	return out
}

// crlCAs are the CAs with a CRL that a peer trusted through CA id is checked against: id, the CAs above it, and the
// CAs below it, which a peer's chain up to id can pass through.
func (r *renderer) crlCAs(id string) []certificate {
	var out []certificate
	for _, ca := range r.d.PKI.CAs {
		if ca.CRL != nil && (r.onPath(id, ca.ID) || r.onPath(ca.ID, id)) {
			out = append(out, ca)
		}
	}
	return out
}

// onPath reports whether CA id is CA from or one of the CAs above it.
func (r *renderer) onPath(from, id string) bool {
	return slices.ContainsFunc(r.caPath(from), func(c certificate) bool { return c.ID == id })
}

// OpenVPNCRL is an instance's crl.pem: the CRLs of crlCAs. OpenVPN checks each certificate of a peer's chain against
// its issuer's CRL, and takes one it lacks as no revocation.
func OpenVPNCRL(crls []string) string {
	var out string
	for _, crl := range crls {
		out += OpenVPNPEM(crl)
	}
	return out
}

// caChain is the PEM of the CAs above the CA id up to its root, which a peer needs to verify what the CA issued; a
// CA that reaches no root is a finding at path.
func (r *renderer) caChain(id, path string) string {
	chain, ok := pki.Ancestors(id, func(id string) (string, string, bool) {
		i := slices.IndexFunc(r.d.PKI.CAs, func(c certificate) bool { return c.ID == id })
		if i < 0 {
			return "", "", false
		}
		return r.d.PKI.CAs[i].CertPEM, r.d.PKI.CAs[i].ParentCAID, true
	})
	if !ok {
		r.find("error", "CERTIFICATE_UNAVAILABLE", path, msg.New(certificatesCaChainIncomplete).With(map[string]any{"id": id}))
	}
	return chain
}

// ipsecListeners are the input rules that let peers reach IKE, NAT-T and ESP: on the local segment's interface when
// a connection names one, else on every uplink.
func (r *renderer) ipsecListeners() []string {
	conns, _ := r.ipsecs()
	var out []string
	for _, c := range conns {
		iface := "iifname @uplinks"
		if c.LocalSegment != "" {
			s, ok := r.segmentByID(c.LocalSegment)
			if !ok || !r.usable[s.Link] {
				continue
			}
			iface = fmt.Sprintf("iifname %q", r.name[s.Link])
		}
		ports := "udp dport { 500, 4500 }"
		if c.NATTraversal != nil && !*c.NATTraversal {
			ports = "udp dport 500"
		}
		out = append(out, iface+" "+ports+" accept", iface+" ip protocol esp accept", iface+" ip6 nexthdr esp accept")
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// block is one swanctl.conf section, its lines indented.
func block(name string, lines ...string) string {
	var b strings.Builder
	b.WriteString(name + " {\n")
	for _, l := range lines {
		for line := range strings.SplitSeq(strings.TrimRight(l, "\n"), "\n") {
			b.WriteString("\t" + line + "\n")
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// quote is a swanctl.conf string; validation keeps quotes, braces and backslashes out of what it quotes.
func quote(s string) string { return `"` + s + `"` }

// pskLine is a secrets block's secret line, base64 so no secret can end its value or open a section.
func pskLine(value secret.SecretValue) string {
	return "secret = 0s" + base64.StdEncoding.EncodeToString([]byte(value))
}
