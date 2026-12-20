package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/sshkey"
)

const (
	sshKeyInvalid    msg.Key = "config.ssh.keyInvalid"
	sshPortForwarded msg.Key = "config.ssh.portForwarded"
	sshAddresses     msg.Key = "config.ssh.addresses"

	// sshAddressesMax is what sshd takes (16, OpenSSH's MAX_LISTEN_SOCKS) less loopback, which it always listens on.
	sshAddressesMax = 15
)

// validateSSH refuses an SSH key that is not one (invalidSSHKey), a segment that does not exist or is listed twice, more
// static addresses than sshd can listen on (the realizer leaves out what comes at runtime beyond them), and an SSH port another of the firewall's own services, an enabled add-on, or a port forward on a management zone
// (managementTaken) takes.
func validateSSH(d *declaration) []FieldError {
	if d.Management != nil && d.Management.SSH != nil {
		if i := invalidSSHKey(d.Management.SSH.Keys); i >= 0 {
			return []FieldError{fieldError(fmt.Sprintf("/management/ssh/keys/%d", i), msg.New(sshKeyInvalid).With(map[string]any{"index": i + 1}))}
		}
		if errs := segmentRefs(d, "/management/ssh/segments", d.Management.SSH.Segments); len(errs) > 0 {
			return errs
		}
	}
	port, ok := d.Management.sshPort()
	if !ok {
		return nil
	}
	var static []netip.Prefix
	for _, s := range d.Segments {
		if s.ID == d.Management.Segment || slices.Contains(d.Management.SSH.Segments, s.ID) {
			static = append(static, staticPrefixes(s)...)
		}
	}
	if len(static) > sshAddressesMax {
		return []FieldError{fieldError("/management/ssh/segments", msg.New(sshAddresses).With(map[string]any{"count": len(static), "max": sshAddressesMax}))}
	}
	for _, l := range hostListeners(d) {
		if l.protocol == "tcp" && l.port == port && l.what != sshListener {
			return []FieldError{fieldError("/management/ssh/port", portTaken(l, "tcp"))}
		}
	}
	// The add-on's own port is refused too (validateAddonPortConflicts); this names the field being changed.
	for _, a := range d.Addons {
		if !a.Enabled || !a.installed() {
			continue
		}
		for _, p := range a.Ports {
			if p.Protocol == "tcp" && p.Port <= port && port <= p.last() {
				return []FieldError{fieldError("/management/ssh/port", portTaken(hostListener{what: a.ID, port: port}, "tcp"))}
			}
		}
	}
	for _, f := range d.NAT.PortForwards {
		if l, ok := managementTaken(d, f); ok && l.what == sshListener {
			return []FieldError{fieldError("/management/ssh/port", msg.New(sshPortForwarded).With(map[string]any{"name": f.Name}))}
		}
	}
	return nil
}

// invalidSSHKey is the index of the first of keys that is not one OpenSSH public key as authorized_keys writes it
// (type, key, comment) of a type the image's OpenSSH takes (sshkey.Supported), or repeats an earlier key; -1 when
// all are good. Options (command=, from= and the like) are refused rather than dropped; the parser refuses a type
// field that names another type than the key's, and the check for line breaks catches a \r it would keep.
func invalidSSHKey(keys []string) int {
	seen := map[string]bool{}
	for i, line := range keys {
		if strings.ContainsAny(line, "\r\n") {
			return i
		}
		key, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(options) > 0 || !sshkey.Supported(key) || seen[string(key.Marshal())] {
			return i
		}
		seen[string(key.Marshal())] = true
	}
	return -1
}
