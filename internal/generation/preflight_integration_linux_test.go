//go:build integration

package generation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

// Each checker the apply runs before it places anything is installed, takes the flags it is given, passes a valid file
// and refuses a broken one: Fedora's tools, as the image ships them.
func TestPreflightToolsJudgeTheirFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("nft -c needs root")
	}
	for _, tool := range []string{"/usr/sbin/nft", "/usr/sbin/kea-dhcp4", "/usr/sbin/kea-dhcp6", "/usr/sbin/unbound-checkconf", "/usr/sbin/sshd",
		"/usr/sbin/rsyslogd", "/usr/bin/systemd-analyze", "/usr/libexec/podman/quadlet"} {
		if _, err := os.Stat(tool); err != nil {
			if os.Getenv("ANDARU_TEST_REQUIRE_TOOLS") == "1" {
				t.Fatalf("%s is required", tool)
			}
			t.Skipf("%s not installed", tool)
		}
	}
	const syslog = `global(workDirectory="/var/lib/rsyslog")
if $programname == "andaru" then {
  action(type="omfwd" target="192.0.2.1" port="514" protocol="udp" template="RSYSLOG_SyslogProtocol23Format")
}
`
	for _, c := range []struct {
		service, path, valid, broken string
	}{
		{"nftables", filterEntry, script("aa"), script("aa") + "add rule inet andaru nowhere accept\n"},
		{"Kea", keaFile, `{"Dhcp4":{"interfaces-config":{"interfaces":["lo"]},"lease-database":{"type":"memfile","persist":false}}}`,
			`{"Dhcp4":{"interfaces-config":{"interfaces":["lo"]},"lease-database":{"type":"nowhere"}}}`},
		{"Kea", kea6File, `{"Dhcp6":{"interfaces-config":{"interfaces":["lo"]},"lease-database":{"type":"memfile","persist":false}}}`,
			`{"Dhcp6":{"interfaces-config":{"interfaces":["lo"]},"lease-database":{"type":"nowhere"}}}`},
		{"Unbound", unboundFile, "server:\n\tinterface: 127.0.0.1\n", "server:\n\tinterface: 127.0.0.1\n\tno-such-option: yes\n"},
		{"OpenSSH", sshConf, "Port 2222\nAllowUsers admin\nInclude /etc/ssh/sshd_config\n", "Port 70000\nInclude /etc/ssh/sshd_config\n"},
		{"rsyslog", syslogConf, syslog, syslog + "action(type=\"omfwd\" target=\"192.0.2.1\" no_such_parameter=\"1\")\n"},
		{"systemd", pppUnitPrefix + "pp0.service", "[Service]\nExecStart=/usr/bin/true\n", "[Service]\nExecStart=/usr/bin/no-such-command\n"},
		{"Podman", addonQuadletPrefix + "box.container", "[Container]\nImage=example.com/box:1\nNetwork=host\n", "[Container]\nImage=example.com/box:1\nNoSuchKey=1\n"},
	} {
		t.Run(c.service+" "+c.path, func(t *testing.T) {
			b := newBench(t)
			b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
				if err != nil {
					err = fmt.Errorf("%w: %s", err, out)
				}
				return out, err
			}
			judge := func(content string) error {
				g := b.read(b.gen(map[string]string{c.path: content}))
				next, err := b.r.files(g)
				if err != nil {
					t.Fatal(err)
				}
				return b.r.preflight(t.Context(), g, next)
			}
			if err := judge(c.valid); err != nil {
				t.Fatalf("a valid file was refused: %v", err)
			}
			err := judge(c.broken)
			if refused, ok := errors.AsType[*msg.Error](err); !ok || refused.Key != preflightRefused || refused.Params["service"] != c.service {
				t.Fatalf("a broken file was not refused: %v", err)
			}
		})
	}
}
