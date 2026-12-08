package config

import "testing"

func withSSH(d map[string]any, enabled bool, port int) map[string]any {
	d["management"] = map[string]any{"segment": lanSeg, "ssh": map[string]any{"enabled": enabled, "port": port, "passwords": false}}
	return d
}

func TestSSHPortIsAHostListener(t *testing.T) {
	has := func(d declaration, port int) bool {
		for _, l := range hostListeners(&d) {
			if l.what == sshListener && l.port == port && l.protocol == "tcp" && l.addrs == nil {
				return true
			}
		}
		return false
	}
	if d := accepted(t, fixtureMap(t)); has(d, 22) {
		t.Fatal("SSH off, yet it takes port 22")
	}
	if d := accepted(t, withSSH(fixtureMap(t), false, 2222)); has(d, 2222) {
		t.Fatal("SSH disabled, yet it takes its port")
	}
	if d := accepted(t, withSSH(fixtureMap(t), true, 2222)); !has(d, 2222) {
		t.Fatal("SSH on, yet its port is free")
	}
}

func TestSSHPortTaken(t *testing.T) {
	refusedAt(t, withSSH(fixtureMap(t), true, 8443), "/management/ssh/port")
	refusedAt(t, withSSH(fixtureMap(t), true, 53), "/management/ssh/port")
	// Off, it takes nothing.
	accepted(t, withSSH(fixtureMap(t), false, 8443))
	for _, port := range []int{0, 65536} {
		refusedAt(t, withSSH(fixtureMap(t), true, port), "/management/ssh/port")
	}
}
