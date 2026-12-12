package render

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of OpenVPN findings.
const (
	openvpnProfileIssuerUnpinned  msg.Key = "render.openvpn.profileIssuerUnpinned"
	openvpnTlsCryptKeyNotFound    msg.Key = "render.openvpn.tlsCryptKeyNotFound"
	openvpnTlsCryptKeyUnavailable msg.Key = "render.openvpn.tlsCryptKeyUnavailable"
	openvpnTlsCryptKeyWrongRole   msg.Key = "render.openvpn.tlsCryptKeyWrongRole"
)

// OpenVPNDir holds each instance's openvpn.conf and credentials in a directory named after its interface, and the
// management sockets under run/.
const OpenVPNDir = "/run/andaru-openvpn/"

// OpenVPNSocket is the management socket of an instance's interface.
func OpenVPNSocket(ifname string) string { return OpenVPNDir + "run/" + ifname + ".sock" }

type openvpnInstance struct {
	ID                  string     `json:"id"`
	Enabled             bool       `json:"enabled"`
	Role                string     `json:"role"`
	Ifname              string     `json:"ifname"`
	Zone                string     `json:"zone"`
	Protocol            string     `json:"protocol"`
	Port                int        `json:"port"`
	DCO                 *bool      `json:"dco"`
	CAID                string     `json:"caId"`
	CertID              string     `json:"certId"`
	TLSCryptKeyID       string     `json:"tlsCryptKeyId"`
	DataCiphers         []string   `json:"dataCiphers"`
	AllowListenPort     *bool      `json:"allowListenPort"`
	AllowListenSegments []string   `json:"allowListenSegments"`
	TunnelNetwork4      string     `json:"tunnelNetwork4"`
	TunnelNetwork6      string     `json:"tunnelNetwork6"`
	PushRoutes          []string   `json:"pushRoutes"`
	PushDNS             []string   `json:"pushDns"`
	RedirectGateway     bool       `json:"redirectGateway"`
	RemoteHost          string     `json:"remoteHost"`
	ServerName          string     `json:"serverName"`
	UplinkNAT           bool       `json:"uplinkNat"`
	PullRoutes          bool       `json:"pullRoutes"`
	Username            string     `json:"username"`
	PasswordRef         *secretRef `json:"passwordRef"`
	ClientOverrides     []struct {
		CommonName    string   `json:"commonName"`
		StaticIP4     string   `json:"staticIp4"`
		RemoteSubnets []string `json:"remoteSubnets"`
	} `json:"clientOverrides"`
}

type tlsCryptKey struct {
	ID     string    `json:"id"`
	KeyRef secretRef `json:"keyRef"`
}

// tlsCryptKind is what the tls-crypt key id holds, TLSCryptInvalid when there is none or it cannot be read.
func (r *renderer) tlsCryptKind(id string) pki.TLSCryptKind {
	if i := slices.IndexFunc(r.d.PKI.TLSCryptKeys, func(k tlsCryptKey) bool { return k.ID == id }); i >= 0 {
		return pki.TLSCryptKeyKind(r.In.Secrets[r.d.PKI.TLSCryptKeys[i].KeyRef.Secret])
	}
	return pki.TLSCryptInvalid
}

// openvpns are the enabled instances whose interface name no other kind of device holds.
func (r *renderer) openvpns() []openvpnInstance {
	var out []openvpnInstance
	for _, o := range r.d.VPN.OpenVPN {
		if o.Enabled && !r.taken(o.Ifname, "tun", "ovpn") {
			out = append(out, o)
		}
	}
	return out
}

// mask is an IPv4 prefix's netmask in dotted form, as OpenVPN's IPv4 directives take it.
func mask(p netip.Prefix) string { return net.IP(net.CIDRMask(p.Bits(), 32)).String() }

// OpenVPNCertificate is an instance's cert.crt: its certificate with the chain after it. cert-sync writes the same
// bytes, so a renewal it already placed is not seen as a change.
func OpenVPNCertificate(certPEM, chainPEM string) string {
	return strings.TrimRight(certPEM, "\n") + "\n" + chainPEM
}

// OpenVPNVerifyHash is the openvpn.conf line that accepts only peers whose certificate the CA certPEM issued. A
// ca.crt holding an intermediate's chain trusts its root, and through it every CA under that root. OpenVPN 2.6 and
// 2.7 call verify-hash deprecated but have no other check of the issuer short of a --tls-verify script; OpenVPN 3
// refuses it, so exported profiles leave it out.
func OpenVPNVerifyHash(certPEM string) string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "" // a CA with a chain has parsed
	}
	return "verify-hash " + strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(block.Bytes)), " ", ":") + " SHA256"
}

// OpenVPNPEM is an instance's ca.crt or cert.key, with one trailing newline.
func OpenVPNPEM(pem string) string { return strings.TrimRight(pem, "\n") + "\n" }

// OpenVPNInstanceID is the openvpn.conf line that names the instance, which status reads back.
const OpenVPNInstanceID = "# Andaru instance "

// ovpnRoute is a route directive: route network netmask, or route-ipv6 prefix.
func ovpnRoute(directive, prefix string) string {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return ""
	}
	words := []string{directive + "-ipv6", p.String()}
	if p.Addr().Is4() {
		words = []string{directive, p.Addr().String(), mask(p)}
	}
	return strings.Join(words, " ")
}

// openvpn renders each enabled instance: its openvpn.conf, credentials and ccd files, the unit that runs it, and a
// .network that lets networkd forward through its interface without touching the addresses and routes OpenVPN sets.
func (r *renderer) openvpn() {
	for i, o := range r.d.VPN.OpenVPN {
		if !o.Enabled {
			continue
		}
		path := fmt.Sprintf("/vpn/openvpn/%d", i)
		if r.taken(o.Ifname, "tun", "ovpn") {
			r.find("error", "NAME_COLLISION", path+"/ifname", msg.New(devicesIfnameTaken).With(map[string]any{"name": o.Ifname}))
			continue
		}
		dir := OpenVPNDir + o.Ifname + "/"
		sources := []string{path, "/pki"}
		server := o.Role == "server"
		conf := []string{OpenVPNInstanceID + o.ID, "dev " + o.Ifname, "dev-type tun", "persist-tun", "verb 3",
			"management " + OpenVPNSocket(o.Ifname) + " unix", "management-client-user root",
			"tls-version-min 1.2", "data-ciphers " + strings.Join(o.DataCiphers, ":")}
		if o.DCO != nil && !*o.DCO {
			conf = append(conf, "disable-dco")
		}
		conf = append(conf, "ca "+dir+"ca.crt")
		if i := slices.IndexFunc(r.d.PKI.CAs, func(c certificate) bool { return c.ID == o.CAID }); i >= 0 {
			chain := r.caChain(o.CAID, path+"/caId")
			r.file(dir+"ca.crt", "0644", OpenVPNCertificate(r.d.PKI.CAs[i].CertPEM, chain), sources)
			if chain != "" {
				conf = append(conf, OpenVPNVerifyHash(r.d.PKI.CAs[i].CertPEM))
				// An exported profile cannot carry verify-hash, so it trusts the root and pins the server's common name
				// alone: a certificate with that name from another CA under the root passes it. A tls-crypt-v2 key keeps
				// out such a server, which cannot read the key each profile carries; a tls-crypt key every profile shares
				// does not keep out a profile holder.
				// A key that is missing, unreadable or on the wrong side has a finding of its own.
				if server && (o.TLSCryptKeyID == "" || r.tlsCryptKind(o.TLSCryptKeyID) == pki.TLSCryptV1) {
					r.find("warning", "PROFILE_ISSUER_UNPINNED", path+"/tlsCryptKeyId", msg.New(openvpnProfileIssuerUnpinned))
				}
			}
			var crls []string
			for _, ca := range r.crlCAs(o.CAID) {
				crls = append(crls, ca.CRL.PEM)
			}
			if crl := OpenVPNCRL(crls); crl != "" {
				r.file(dir+"crl.pem", "0644", crl, sources)
				conf = append(conf, "crl-verify "+dir+"crl.pem")
			}
		} else {
			r.find("error", "CERTIFICATE_UNAVAILABLE", path+"/caId", msg.New(certificatesCaNotFound).With(map[string]any{"id": o.CAID}))
		}
		if o.CertID != "" {
			if i := slices.IndexFunc(r.d.PKI.Certificates, func(c certificate) bool { return c.ID == o.CertID }); i >= 0 {
				c := r.d.PKI.Certificates[i]
				r.file(dir+"cert.crt", "0644", OpenVPNCertificate(c.CertPEM, c.ChainPEM), sources)
			} else {
				r.find("error", "CERTIFICATE_UNAVAILABLE", path+"/certId", msg.New(certificatesNotFound).With(map[string]any{"id": o.CertID}))
			}
			key, ok := r.In.CertificateKeys[o.CertID]
			if !ok {
				r.find("error", "SECRET_UNAVAILABLE", path+"/certId", msg.New(certificatesKeyUnavailable).With(map[string]any{"id": o.CertID}))
			}
			r.secret(dir+"cert.key", key, sources)
			conf = append(conf, "cert "+dir+"cert.crt", "key "+dir+"cert.key")
		}
		if o.TLSCryptKeyID != "" {
			var value secret.SecretValue
			if i := slices.IndexFunc(r.d.PKI.TLSCryptKeys, func(k tlsCryptKey) bool { return k.ID == o.TLSCryptKeyID }); i >= 0 {
				v, ok := r.In.Secrets[r.d.PKI.TLSCryptKeys[i].KeyRef.Secret]
				if !ok {
					r.find("error", "SECRET_UNAVAILABLE", path+"/tlsCryptKeyId", msg.New(openvpnTlsCryptKeyUnavailable).With(map[string]any{"id": o.TLSCryptKeyID}))
				}
				value = v
			} else {
				r.find("error", "CERTIFICATE_UNAVAILABLE", path+"/tlsCryptKeyId", msg.New(openvpnTlsCryptKeyNotFound).With(map[string]any{"id": o.TLSCryptKeyID}))
			}
			// A server holds a tls-crypt-v2 server key, a client its own client key; a static key is the same for both.
			directive := "tls-crypt"
			switch kind := pki.TLSCryptKeyKind(value); {
			case kind == pki.TLSCryptV2Server && server, kind == pki.TLSCryptV2Client && !server:
				directive = "tls-crypt-v2"
			case kind == pki.TLSCryptV2Server, kind == pki.TLSCryptV2Client:
				r.find("error", "TLS_CRYPT_KEY_WRONG_ROLE", path+"/tlsCryptKeyId", msg.New(openvpnTlsCryptKeyWrongRole).With(map[string]any{"id": o.TLSCryptKeyID}))
			}
			r.secret(dir+"tls-crypt.key", value, sources)
			conf = append(conf, directive+" "+dir+"tls-crypt.key")
		}
		if server {
			conf = append(conf, r.openvpnServer(o, dir, sources)...)
		} else {
			// A client resolves its server again on every reconnect, and leaves the routes pushed to it alone unless asked.
			// keepalive notices a dead link when the server pushes none; values it pushes still win.
			// remote-cert-tls accepts any server certificate the CA issued; the name says which server. Validation keeps
			// it printable ASCII, which %q quotes as OpenVPN reads it.
			conf = append(conf, "client", "nobind", "resolv-retry infinite", "remote-cert-tls server", fmt.Sprintf("verify-x509-name %q name", o.ServerName), "keepalive 10 60",
				fmt.Sprintf("remote %s %d %s", o.RemoteHost, o.Port, map[string]string{"udp": "udp", "tcp": "tcp-client"}[o.Protocol]))
			if !o.PullRoutes {
				conf = append(conf, "route-nopull")
			}
			if o.PasswordRef != nil {
				password, ok := r.In.Secrets[o.PasswordRef.Secret]
				if !ok || o.PasswordRef.Unresolved {
					r.find("error", "SECRET_UNAVAILABLE", path+"/passwordRef", msg.New(secretsUnavailable).With(map[string]any{"secret": o.PasswordRef.Secret}))
				}
				r.result.Files = append(r.result.Files, File{Path: dir + "auth.txt", Mode: "0400", Secret: true,
					Content: o.Username + "\n" + redacted + "\n", real: authFile(o.Username, password), Sources: []string{path}})
				// A refused password is retried by OpenVPN's backoff, not by a restart every five seconds.
				conf = append(conf, "auth-user-pass "+dir+"auth.txt", "auth-nocache", "auth-retry nointeract")
			}
		}
		r.file(dir+"openvpn.conf", "0644", strings.Join(conf, "\n")+"\n", sources)
		r.file("/run/systemd/system/andaru-openvpn-"+o.Ifname+".service", "0644", ini(
			section{"Unit", []string{
				"Description=Andaru OpenVPN " + o.Role + " " + o.Ifname,
				"Wants=systemd-networkd.service",
				"After=systemd-networkd.service",
			}},
			section{"Service", []string{
				"Type=notify",
				// A client is ready only once connected, which may take as long as its server is unreachable.
				"TimeoutStartSec=infinity",
				"ExecStart=/usr/sbin/openvpn --suppress-timestamps --config " + dir + "openvpn.conf",
				"Restart=on-failure",
				"RestartSec=5",
				"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
				"NoNewPrivileges=yes",
			}}), []string{path})
		// KeepConfiguration stops networkd removing the addresses and routes OpenVPN installs; the static routes through
		// a client are networkd's, as through any other tunnel.
		static := r.routes("openvpn", o.ID)
		networkSources := []string{path}
		if len(static) > 0 {
			networkSources = append(networkSources, "/routes")
		}
		r.file(networkDir+o.Ifname+".network", "0644", ini(append([]section{
			{"Match", []string{"Name=" + o.Ifname}},
			{"Link", []string{"RequiredForOnline=no"}},
			{"Network", []string{"KeepConfiguration=yes", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "IPv4Forwarding=yes", "IPv6Forwarding=yes"}},
		}, static...)...), networkSources)
	}
}

// openvpnServer is a server's part of openvpn.conf; it renders the ccd files of its client overrides.
func (r *renderer) openvpnServer(o openvpnInstance, dir string, sources []string) []string {
	// udp6 and tcp6-server listen on IPv6 and IPv4 alike.
	conf := []string{"proto " + map[string]string{"udp": "udp6", "tcp": "tcp6-server"}[o.Protocol], fmt.Sprintf("port %d", o.Port),
		"topology subnet", "dh none", "remote-cert-tls client", "keepalive 10 60"}
	pool, err := netip.ParsePrefix(o.TunnelNetwork4)
	if err != nil || !pool.Addr().Is4() {
		return conf // validation refuses a server without one
	}
	pool6, _ := netip.ParsePrefix(o.TunnelNetwork6) // invalid when there is none
	// OpenVPN does not keep fixed client addresses out of its pool: the pool starts above the highest one.
	var highest netip.Addr
	for _, c := range o.ClientOverrides {
		if a, err := netip.ParseAddr(c.StaticIP4); err == nil && (!highest.IsValid() || a.Compare(highest) > 0) {
			highest = a
		}
	}
	if highest.IsValid() {
		b, m := pool.Masked().Addr().As4(), net.CIDRMask(pool.Bits(), 32)
		for i := range b {
			b[i] |= ^m[i]
		}
		last := netip.AddrFrom4(b) // the broadcast address
		conf = append(conf, fmt.Sprintf("server %s %s nopool", pool.Addr(), mask(pool)),
			fmt.Sprintf("ifconfig-pool %s %s %s", highest.Next(), last.Prev(), mask(pool)))
		if pool6.IsValid() {
			// server-ipv6 refuses nopool (#615): what it stands for, its pool too above the fixed addresses.
			server := pool6.Masked().Addr().Next()
			conf = append(conf, fmt.Sprintf("ifconfig-ipv6 %s/%d %s", server, pool6.Bits(), server.Next()), "ifconfig-ipv6-pool "+tunnel6(pool6, highest.Next()))
		}
	} else {
		conf = append(conf, fmt.Sprintf("server %s %s", pool.Addr(), mask(pool)))
		if pool6.IsValid() {
			conf = append(conf, "server-ipv6 "+pool6.String())
		}
	}
	for _, p := range o.PushRoutes {
		conf = append(conf, fmt.Sprintf("push %q", ovpnRoute("route", p)))
	}
	for _, a := range o.PushDNS {
		conf = append(conf, fmt.Sprintf("push %q", "dhcp-option DNS "+a))
	}
	if o.RedirectGateway {
		redirect := "redirect-gateway def1 bypass-dhcp"
		if o.TunnelNetwork6 != "" {
			redirect = "redirect-gateway def1 ipv6 bypass-dhcp"
		}
		conf = append(conf, fmt.Sprintf("push %q", redirect))
	}
	if len(o.ClientOverrides) > 0 {
		conf = append(conf, "client-config-dir "+dir+"ccd")
	}
	for _, c := range o.ClientOverrides {
		var ccd []string
		if c.StaticIP4 != "" {
			ccd = append(ccd, fmt.Sprintf("ifconfig-push %s %s", c.StaticIP4, mask(pool)))
			if a, err := netip.ParseAddr(c.StaticIP4); err == nil && pool6.IsValid() {
				// OpenVPN gives a client with a fixed IPv4 address none of its IPv6 pool.
				ccd = append(ccd, "ifconfig-ipv6-push "+tunnel6(pool6, a))
			}
		}
		for _, s := range c.RemoteSubnets {
			// iroute tells OpenVPN which client a subnet is behind; route sends it to OpenVPN.
			ccd = append(ccd, ovpnRoute("iroute", s))
			conf = append(conf, ovpnRoute("route", s))
		}
		r.file(dir+"ccd/"+c.CommonName, "0644", strings.Join(ccd, "\n")+"\n", sources)
	}
	return conf
}

// tunnel6 is the address in pool6, with its prefix length, that ends in the last 16 bits of tunnel address a: unique,
// since validation holds the IPv4 tunnel network to a /16 and the IPv6 one to a /112.
func tunnel6(pool6 netip.Prefix, a netip.Addr) string {
	b, v4 := pool6.Masked().Addr().As16(), a.As4()
	copy(b[14:], v4[2:])
	return netip.PrefixFrom(netip.AddrFrom16(b), pool6.Bits()).String()
}

// secret renders a credential readable by root alone, shown redacted.
func (r *renderer) secret(path string, value secret.SecretValue, sources []string) {
	slices.Sort(sources)
	r.result.Files = append(r.result.Files, File{Path: path, Mode: "0400", Secret: true,
		Content: redacted + "\n", real: OpenVPNPEM(string(value)), Sources: sources})
}

// openvpnListeners are the input rules that let clients reach each server's port: from the segments it names, or
// from every uplink.
func (r *renderer) openvpnListeners() []string {
	var out []string
	for _, o := range r.openvpns() {
		if o.Role != "server" || o.AllowListenPort != nil && !*o.AllowListenPort {
			continue
		}
		iface := "iifname @uplinks"
		if len(o.AllowListenSegments) > 0 {
			var names []string
			for _, id := range o.AllowListenSegments {
				if s, ok := r.segmentByID(id); ok && r.usable[s.Link] {
					names = append(names, r.name[s.Link])
				}
			}
			slices.Sort(names)
			if names = slices.Compact(names); len(names) == 0 {
				continue
			}
			iface = fmt.Sprintf("iifname { %s }", strings.Join(quoted(names), ", "))
		}
		out = append(out, fmt.Sprintf("%s %s dport %d accept", iface, o.Protocol, o.Port))
	}
	return out
}

// authFile is a client's auth-user-pass file: its username and password, a line each.
func authFile(username string, password secret.SecretValue) string {
	return username + "\n" + string(password) + "\n"
}
