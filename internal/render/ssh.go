package render

import "fmt"

const (
	// SSHConfig is sshd's configuration; Andaru's drop-in runs sshd.service on it, and only while it exists.
	SSHConfig = "/run/andaru-ssh/sshd_config"
	// SSHAuthorizedKeys holds the keys of the administrators allowed SSH; the engine writes it from the identity store.
	SSHAuthorizedKeys = "/etc/ssh/andaru/authorized_keys"
)

// sshPort is the port SSH listens on, and false while SSH is off.
func (r *renderer) sshPort() (int, bool) {
	m := r.d.Management
	if m == nil || m.SSH == nil || !m.SSH.Enabled {
		return 0, false
	}
	return m.SSH.Port, true
}

// ssh renders sshd's configuration while SSH is on: the console account admin only, with the keys Andaru installs and,
// when passwords are accepted, its password. sshd keeps the first value it reads, so these settings come before
// Fedora's own configuration, which supplies the rest.
func (r *renderer) ssh() {
	port, ok := r.sshPort()
	if !ok {
		return
	}
	passwords := "no"
	if r.d.Management.SSH.Passwords {
		passwords = "yes"
	}
	r.file(SSHConfig, "0644", fmt.Sprintf(`# Rendered by Andaru from the management settings. sshd.service runs on this file.
Port %d
PermitRootLogin no
AllowUsers admin
AuthorizedKeysFile %s
AuthorizedKeysCommand none
AuthorizedPrincipalsFile none
PasswordAuthentication %s
KbdInteractiveAuthentication no
Include /etc/ssh/sshd_config
`, port, SSHAuthorizedKeys, passwords), []string{"/management/ssh"})
}
