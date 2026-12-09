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
