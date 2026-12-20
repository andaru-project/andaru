package render

import (
	"fmt"
	"strings"
)

const (
	// SSHConfig is sshd's configuration; Andaru's drop-in runs sshd.service on it, and only while it exists.
	SSHConfig = "/run/andaru-ssh/sshd_config"
	// SSHAuthorizedKeys holds admin's keys, the management settings' (management.ssh.keys).
	SSHAuthorizedKeys = "/run/andaru-ssh/authorized_keys"
	// sshListen holds the listen addresses known only at runtime (internal/generation writes it).
	sshListen = "/run/andaru-ssh/listen.conf"
)

// sshPort is the port SSH listens on, and false while SSH is off.
func (r *renderer) sshPort() (int, bool) {
	m := r.d.Management
	if m == nil || m.SSH == nil || !m.SSH.Enabled {
		return 0, false
	}
	return m.SSH.Port, true
}

// ssh renders sshd's configuration and admin's keys while SSH is on: the console account admin only, with its keys
// and, when passwords are accepted, its password. sshd keeps the first value it reads, so these settings come before
// Fedora's own configuration, which supplies the rest. sshd listens where the web interface does, and on the rest of the
// management segment's addresses: the static ones are named here, the others in sshListen, which the address sync keeps.
// Loopback comes first, so sshd has an address to start on while the others are not there yet, and never a
// configuration that names none, with which it listens on every address.
func (r *renderer) ssh() {
	port, ok := r.sshPort()
	if !ok {
		return
	}
	passwords := "no"
	if r.d.Management.SSH.Passwords {
		passwords = "yes"
	}
	listen := ""
	if s, ok := r.segmentByID(r.d.Management.Segment); ok && r.usable[s.Link] {
		listen = "# management-interface " + r.name[s.Link] + "\n"
	}
	listen += "ListenAddress 127.0.0.1\n"
	for _, a := range r.webAddresses() {
		listen += "ListenAddress " + a.String() + "\n"
	}
	r.file(SSHConfig, "0644", fmt.Sprintf(`# Rendered by Andaru from the management settings. sshd.service runs on this file.
Port %d
%sInclude %s
PermitRootLogin no
AllowUsers admin
AuthorizedKeysFile %s
AuthorizedKeysCommand none
AuthorizedPrincipalsFile none
PasswordAuthentication %s
KbdInteractiveAuthentication no
Include /etc/ssh/sshd_config
`, port, listen, sshListen, SSHAuthorizedKeys, passwords), []string{"/management", "/segments"})
	keys := "# Rendered by Andaru from the management settings. Changes here are lost.\n"
	if k := r.d.Management.SSH.Keys; len(k) > 0 {
		keys += strings.Join(k, "\n") + "\n"
	}
	r.file(SSHAuthorizedKeys, "0644", keys, []string{"/management/ssh"})
}
