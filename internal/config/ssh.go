package config

// validateSSH refuses an SSH port another of the firewall's own services, or an enabled add-on, takes.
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
	return nil
}
