package render

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	// WebConf is andaru-web's configuration and EngineWebConf the engine's web arguments: andaru-web.service runs only
	// while both exist, and the engine reads its arguments when it starts.
	WebConf       = "/run/andaru-web/web.conf"
	EngineWebConf = "/run/andaru-web/engine-web.conf"
	// webTLSCertificate and webTLSKey are the web interface's own certificate, which realize generates when it is
	// missing or does not name every address the web interface listens on.
	webTLSCertificate = "/etc/andaru/tls/web.crt"
	webTLSKey         = "/etc/andaru/tls/web.key"
)

// webAddresses are the management segment's static addresses, where the web interface listens from the start; none
// when the box has no filter. The addresses a dynamic family takes are realize's to add (webInterface). An IPv6
// link-local address is left out: it cannot be bound without its interface's zone, and a browser cannot name it as an
// origin.
func (r *renderer) webAddresses() []netip.Addr {
	if !r.d.filtered() {
		return nil
	}
	var out []netip.Addr
	for _, s := range r.d.Segments {
		if s.ID != r.d.Management.Segment || !r.usable[s.Link] {
			continue
		}
		for _, raw := range slices.Concat(s.Addressing.IPv4.Addresses, s.Addressing.IPv6.Addresses) {
			if p, err := netip.ParsePrefix(raw); err == nil && !(p.Addr().Is6() && p.Addr().IsLinkLocalUnicast()) {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

// webInterface is the management segment's interface when a family of it takes its address from DHCP, SLAAC, DHCPv6
// or a delegated prefix: realize follows the addresses it holds there (generation.WebDynamicEnv). Empty otherwise.
func (r *renderer) webInterface() string {
	if !r.d.filtered() {
		return ""
	}
	for _, s := range r.d.Segments {
		if s.ID == r.d.Management.Segment && r.usable[s.Link] &&
			(s.Addressing.IPv4.Mode == "dhcp" || slices.Contains([]string{"slaac", "dhcp6", "delegated"}, s.Addressing.IPv6.Mode)) {
			return r.name[s.Link]
		}
	}
	return ""
}

// web renders andaru-web's listeners and origins, one of each per static management address, and the engine's web
// socket arguments with the same origins. A dynamically addressed management segment also names its interface, whose
// addresses realize adds once it holds them; until then, with no static address, andaru-web does not run and the
// engine has no web socket.
func (r *renderer) web() {
	addrs, iface := r.webAddresses(), r.webInterface()
	if len(addrs) == 0 && iface == "" {
		return
	}
	var args, origins, engineOrigins []string
	for _, a := range addrs {
		hostPort := netip.AddrPortFrom(a, 8443).String()
		args = append(args, "--listen "+hostPort)
		origins = append(origins, "--origin https://"+hostPort)
		engineOrigins = append(engineOrigins, "--web-origin https://"+hostPort)
	}
	sources := []string{"/management", "/segments"}
	dynamic, engineArgs := "", ""
	if iface != "" {
		dynamic = "ANDARU_WEB_INTERFACE=" + iface + "\n"
	}
	if len(addrs) > 0 {
		engineArgs = "--web-socket /run/andaru-web/engine.sock " + strings.Join(engineOrigins, " ")
	}
	r.file(WebConf, "0644", "# Rendered by Andaru from the management segment. andaru-web.service runs on this file.\n"+
		"ANDARU_WEB_ARGS="+strings.Join(append(args, origins...), " ")+"\n"+dynamic+
		"ANDARU_WEB_TLS_CERT="+webTLSCertificate+"\nANDARU_WEB_TLS_KEY="+webTLSKey+"\n", sources)
	r.file(EngineWebConf, "0644", "# Rendered by Andaru from the management segment. andaru-engine.service reads it when it starts.\n"+
		"ANDARU_ENGINE_WEB_ARGS="+engineArgs+"\n", sources)
}
