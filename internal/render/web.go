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

// webAddresses are the management segment's static addresses, where the web interface listens; none when the box
// has no filter, or its management segment takes its addresses from DHCP or SLAAC. An IPv6 link-local address is left
// out: it cannot be bound without its interface's zone, and a browser cannot name it as an origin.
// shortcut: a dynamically addressed management segment gets no web interface; give it one once andaru-web can
// follow its addresses.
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

// web renders andaru-web's listeners and origins, one of each per management address, and the engine's web socket
// arguments with the same origins.
func (r *renderer) web() {
	addrs := r.webAddresses()
	if len(addrs) == 0 {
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
	r.file(WebConf, "0644", "# Rendered by Andaru from the management segment. andaru-web.service runs on this file.\n"+
		"ANDARU_WEB_ARGS="+strings.Join(append(args, origins...), " ")+"\n"+
		"ANDARU_WEB_TLS_CERT="+webTLSCertificate+"\nANDARU_WEB_TLS_KEY="+webTLSKey+"\n", sources)
	r.file(EngineWebConf, "0644", "# Rendered by Andaru from the management segment. andaru-engine.service reads it when it starts.\n"+
		"ANDARU_ENGINE_WEB_ARGS=--web-socket /run/andaru-web/engine.sock "+strings.Join(engineOrigins, " ")+"\n", sources)
}
