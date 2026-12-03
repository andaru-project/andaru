package generation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryFill(t *testing.T) {
	const two = `{"interface":"br0","cards":["gone:1","eth2"],"listen":""},{"interface":"vl0","cards":["eth3"],"listen":"fd00::1"}`
	for name, tc := range map[string]struct {
		line, fill, listen string
		active             bool
	}{
		"no line":                {"", "", "", false},
		"management present":     {`{"management":["gone:0","eth1"],"segments":[` + two + `]}`, "", "", false},
		"every card gone":        {`{"management":["gone:0"],"segments":[` + two + `]}`, `add element inet andaru recovery { "br0", "vl0" }` + "\n", "fd00::1", true},
		"recovery segments gone": {`{"management":["gone:0"],"segments":[{"interface":"x","cards":["gone:1"],"listen":"10.0.0.1"}]}`, "", "", true},
		"malformed":              {`{"management":`, "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			script := "table inet andaru {}\n"
			if tc.line != "" {
				script = "# recovery " + tc.line + "\n" + script
			}
			fill, listen, active := recoveryFill([]byte(script))
			if string(fill) != tc.fill || listen != tc.listen || active != tc.active {
				t.Fatalf("fill %q listen %q active %v", fill, listen, active)
			}
		})
	}
}

// The management card (02:..:99) is gone at activation: the recovery segment, rendered as eth7 and now eth0, opens,
// and andaru-web takes its address. The next generation, whose management card is present, ends it.
func TestRecoveryFollowsTheManagementCard(t *testing.T) {
	b := newBench(t)
	if err := os.MkdirAll(filepath.Join(b.net.root, "run/andaru-web"), 0o710); err != nil {
		t.Fatal(err)
	}
	lost := "# interface eth9 02:00:00:00:00:99\n# interface eth7 02:00:00:00:00:01\n" +
		`# recovery {"management":["eth9"],"segments":[{"interface":"eth7","cards":["eth7"],"listen":"192.168.2.1"}]}` + "\n" + script("aa")
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: lost})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.net.script, `add element inet andaru recovery { "eth0" }`) {
		t.Fatalf("loaded %q", b.net.script)
	}
	env, err := os.ReadFile(filepath.Join(b.net.root, RecoveryEnv))
	if err != nil || !strings.Contains(string(env), "ANDARU_WEB_LISTEN=192.168.2.1:8443\nANDARU_WEB_ORIGIN=https://192.168.2.1:8443\n") {
		t.Fatalf("recovery file %q: %v", env, err)
	}
	if s := ReadRecovery(b.net.root); !s.Active || s.Listen != "192.168.2.1:8443" {
		t.Fatalf("status %+v", s)
	}
	if b.index("systemctl try-restart andaru-web.service") < 0 {
		t.Fatalf("andaru-web not restarted: %q", b.net.argv)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	back := "# interface eth0 02:00:00:00:00:01\n" +
		`# recovery {"management":["eth0"],"segments":[{"interface":"eth5","cards":["eth5"],"listen":"192.168.2.1"}]}` + "\n" + script("bb")
	next := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: back})
	if err := b.r.Activate(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.net.script, "add element") || ReadRecovery(b.net.root).Active {
		t.Fatalf("recovery kept: %q", b.net.script)
	}
}
