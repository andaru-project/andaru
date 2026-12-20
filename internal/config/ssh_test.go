package config

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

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

// An enabled add-on's TCP port is refused at the SSH port being set, and a disabled add-on takes nothing.
func TestSSHPortTakenByAddon(t *testing.T) {
	d := portsDeclaration()
	d.Management.SSH = &managementSSH{Enabled: true, Port: 443}
	errs := validateSSH(d)
	if len(errs) != 1 || errs[0].Path != "/management/ssh/port" || !strings.Contains(errs[0].Message, "org.example.proxy") {
		t.Fatalf("got %+v", errs)
	}
	d.Addons[0].Enabled = false
	if errs := validateSSH(d); len(errs) != 0 {
		t.Fatalf("disabled add-on: %+v", errs)
	}
}

// sshd takes 16 addresses, loopback among them: more static ones are refused while SSH is on.
func TestSSHStaticAddressesFitSshd(t *testing.T) {
	with := func(n int, enabled bool) *declaration {
		d := portsDeclaration()
		d.Management.SSH = &managementSSH{Enabled: enabled, Port: 2222}
		var further segment
		further.ID = "seg_further"
		for i := range n - len(staticPrefixes(d.Segments[0])) {
			further.Addressing.IPv4.Addresses = append(further.Addressing.IPv4.Addresses, fmt.Sprintf("10.9.%d.1/24", i))
		}
		d.Segments = append(d.Segments, further)
		d.Management.SSH.Segments = []string{further.ID}
		if d.Segments[0].ID != d.Management.Segment || len(staticPrefixes(d.Segments[0])) == 0 {
			t.Fatal("the first segment is not management's, with a static address")
		}
		return d
	}
	if errs := validateSSH(with(15, true)); len(errs) != 0 {
		t.Fatalf("15 addresses: %+v", errs)
	}
	if errs := validateSSH(with(16, true)); len(errs) != 1 || errs[0].Path != "/management/ssh/segments" || errs[0].Key != string(sshAddresses) {
		t.Fatalf("16 addresses: %+v", errs)
	}
	if errs := validateSSH(with(16, false)); len(errs) != 0 {
		t.Fatalf("SSH off: %+v", errs)
	}
}

// testSSHKey is an ed25519 public key from seed, as authorized_keys writes it, without a comment.
func testSSHKey(t *testing.T, seed byte) string {
	t.Helper()
	pk, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(append(make([]byte, 31), seed)).Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pk)), "\n")
}

// testMLDSAKey is an ssh-mldsa44-ed25519 public key, which the image's OpenSSH does not take.
func testMLDSAKey(t *testing.T) string {
	t.Helper()
	sk, err := ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519, make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(sk.Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pk)), "\n")
}

// Admin's keys are OpenSSH public keys, each once and without options, whether SSH is on or off.
func TestSSHKeys(t *testing.T) {
	a, b := testSSHKey(t, 1), testSSHKey(t, 2)
	withKeys := func(keys ...string) map[string]any {
		d := withSSH(fixtureMap(t), false, 22)
		d["management"].(map[string]any)["ssh"].(map[string]any)["keys"] = keys
		return d
	}
	accepted(t, withKeys("  "+a+"  alice@laptop ", strings.Replace(b, " ", "\t", 1)))
	for name, keys := range map[string][]string{
		"options":     {b, `command="/bin/true" ` + a},
		"garbage":     {b, "ssh-ed25519 not-base64"},
		"two in one":  {b, a + "\n" + b},
		"twice":       {a + " one", a + " two"},
		"mislabelled": {b, "ssh-rsa " + strings.Fields(a)[1]},
		"return":      {b, a + "\r"},
		"ML-DSA":      {b, testMLDSAKey(t)},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, withKeys(keys...), "/management/ssh/keys/1") })
	}
	// The schema refuses an empty key, one too long and too many keys.
	refusedAt(t, withKeys(""), "/management/ssh")
	refusedAt(t, withKeys(a+" "+strings.Repeat("x", 4096)), "/management/ssh")
	many := make([]string, 17)
	for i := range many {
		many[i] = testSSHKey(t, byte(i+1))
	}
	refusedAt(t, withKeys(many...), "/management/ssh")
}

// Further segments for SSH to listen on: existing ones, each once, a WAN one and the management segment among them,
// whether SSH is on or off.
func TestSSHSegments(t *testing.T) {
	wan := item(segmentsOf(fixtureMap(t)), 0)["id"]
	for _, enabled := range []bool{true, false} {
		with := func(ids ...any) map[string]any {
			d := withSSH(fixtureMap(t), enabled, 22)
			d["management"].(map[string]any)["ssh"].(map[string]any)["segments"] = ids
			return d
		}
		if d := accepted(t, with(wan, lanSeg)); len(d.Management.SSH.Segments) != 2 {
			t.Fatalf("segments = %v", d.Management.SSH.Segments)
		}
		refusedAt(t, with(wan, wan), "/management/ssh/segments/1")
		refusedAt(t, with("seg_00000009-0000-4000-8000-000000000009"), "/management/ssh/segments/0")
	}
}
