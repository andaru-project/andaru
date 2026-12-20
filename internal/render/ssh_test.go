package render

import (
	"strings"
	"testing"
)

func withSSH(enabled bool, port int, passwords bool) func(map[string]any) {
	return func(d map[string]any) {
		d["management"].(map[string]any)["ssh"] = map[string]any{"enabled": enabled, "port": port, "passwords": passwords}
	}
}

// On, SSH gets its configuration and the anti-lockout rule its port, under the allowed sources; off, neither. The
// fixture's management segment has no static address, so no web interface either.
func TestSSHFollowsItsSettings(t *testing.T) {
	on := render(t, change(t, fixture(t, "filter-management-sources"), withSSH(true, 2222, true)))
	conf := metricsFile(t, on, SSHConfig)
	for _, want := range []string{"\nPort 2222\n", "\nPermitRootLogin no\n", "\nAllowUsers admin\n", "\nAuthorizedKeysFile " + SSHAuthorizedKeys + "\n",
		"\nPasswordAuthentication yes\n", "\nInclude /etc/ssh/sshd_config\n"} {
		if !strings.Contains(conf.Content, want) || conf.Mode != "0644" {
			t.Fatalf("sshd_config lacks %q:\n%s", want, conf.Content)
		}
	}
	f, _ := nftFile(t, on)
	if !strings.Contains(f.Content, "ip saddr @mgmt_4 tcp dport 2222 accept") || !strings.Contains(f.Content, "tcp dport 2222 drop") || strings.Contains(f.Content, "dport 22 ") {
		t.Fatalf("filter:\n%s", f.Content)
	}
	keys := render(t, change(t, change(t, fixture(t, "filter-management-sources"), withSSH(true, 22, false)), func(d map[string]any) {
		d["management"].(map[string]any)["ssh"].(map[string]any)["keys"] = []any{"ssh-ed25519 AAAA one", "ssh-ed25519 BBBB"}
	}))
	if conf := metricsFile(t, keys, SSHConfig); !strings.Contains(conf.Content, "\nPasswordAuthentication no\n") {
		t.Fatalf("sshd_config:\n%s", conf.Content)
	}
	if f := metricsFile(t, keys, SSHAuthorizedKeys); !strings.HasSuffix(f.Content, "\nssh-ed25519 AAAA one\nssh-ed25519 BBBB\n") || f.Mode != "0644" {
		t.Fatalf("authorized_keys:\n%s", f.Content)
	}
	off := render(t, change(t, fixture(t, "filter-management-sources"), withSSH(false, 2222, true)))
	for _, file := range off.Files {
		if file.Path == SSHConfig || file.Path == SSHAuthorizedKeys {
			t.Fatal("SSH off, yet sshd has a configuration")
		}
	}
	if f, _ = nftFile(t, off); strings.Contains(f.Content, "2222") || strings.Contains(f.Content, "dport 22 ") || strings.Contains(f.Content, "@mgmt_4 tcp dport") {
		t.Fatalf("filter:\n%s", f.Content)
	}
}

// sshd listens on loopback, on the web interface's addresses and on what the address sync adds, never on every address:
// also while the management segment has no address to name.
func TestSSHListensOnTheManagementAddresses(t *testing.T) {
	for name, tc := range map[string]struct {
		ipv4 map[string]any
		want string
	}{
		"static": {map[string]any{"mode": "static", "addresses": []any{"192.0.2.1/24", "198.51.100.1/24"}}, "ListenAddress 192.0.2.1\nListenAddress 198.51.100.1\n"},
		"none":   {map[string]any{"mode": "dhcp"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := render(t, change(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(tc.ipv4, map[string]any{"mode": "none"})), withSSH(true, 2222, false)))
			want := "\nPort 2222\n# listen-interfaces [\"ens19\"]\n# interface ens19 52:54:00:aa:bb:02\nListenAddress 127.0.0.1\n" + tc.want + "Include /run/andaru-ssh/listen.conf\nPermitRootLogin no\n"
			if conf := metricsFile(t, r, SSHConfig); !strings.Contains(conf.Content, want) {
				t.Fatalf("sshd_config:\n%s", conf.Content)
			}
		})
	}
}

// The interfaces of the segments chosen for SSH are named after management's, each once, with the MACs of their cards,
// and the filter stays as it was.
func TestSSHListensOnTheChosenSegments(t *testing.T) {
	const wan, lan = "seg_00000001-0000-4000-8000-000000000001", "seg_00000002-0000-4000-8000-000000000002"
	with := func(segments ...any) (conf, filter string) {
		r := render(t, change(t, change(t, fixture(t, "filter-two-zones"), withSSH(true, 22, false)), func(d map[string]any) {
			d["management"].(map[string]any)["ssh"].(map[string]any)["segments"] = segments
		}))
		f, _ := nftFile(t, r)
		return metricsFile(t, r, SSHConfig).Content, f.Content
	}
	_, filter := with()
	conf, chosen := with(wan, lan)
	if !strings.Contains(conf, "\n# listen-interfaces [\"ens19\"]\n# listen-further [\"ens18\"]\n# interface ens18 52:54:00:aa:bb:01\n# interface ens19 52:54:00:aa:bb:02\n") {
		t.Errorf("sshd_config:\n%s", conf)
	}
	if chosen != filter {
		t.Errorf("the choice changed the filter:\n%s", chosen)
	}
}

// A chosen segment whose link is off has no interface to name.
func TestSSHLeavesOutAnUnusableSegment(t *testing.T) {
	r := render(t, change(t, change(t, fixture(t, "filter-two-zones"), withSSH(true, 22, false)), func(d map[string]any) {
		d["links"].([]any)[0].(map[string]any)["enabled"] = false
		d["management"].(map[string]any)["ssh"].(map[string]any)["segments"] = []any{"seg_00000001-0000-4000-8000-000000000001"}
	}))
	if conf := metricsFile(t, r, SSHConfig).Content; !strings.Contains(conf, "\n# listen-interfaces [\"ens19\"]\n") || strings.Contains(conf, "ens18") {
		t.Errorf("sshd_config:\n%s", conf)
	}
}
