package config

// validateSSH refuses an SSH port another of the firewall's own services takes.
func validateSSH(d *declaration) []FieldError {
	port, ok := d.Management.sshPort()
	if !ok {
		return nil
	}
	for _, l := range hostListeners(d) {
		if l.protocol == "tcp" && l.port == port && l.what != sshListener {
			return []FieldError{fieldError("/management/ssh/port", portTaken(l, "tcp"))}
		}
	}
	return nil
}
