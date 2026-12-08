package identity

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/authz"
)

// testSSHKey is an ed25519 public key from seed, as authorized_keys writes it, without a comment.
func testSSHKey(t *testing.T, seed byte) string {
	t.Helper()
	key := ed25519.NewKeyFromSeed(append(make([]byte, 31), seed)).Public().(ed25519.PublicKey)
	pk, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pk)), "\n")
}

func TestCanonicalSSHKeys(t *testing.T) {
	a, b := testSSHKey(t, 1), testSSHKey(t, 2)
	got, err := CanonicalSSHKeys([]string{"  " + a + "  alice@laptop ", strings.Replace(b, " ", "\t", 1)})
	if err != nil || len(got) != 2 || got[0] != a+" alice@laptop" || got[1] != b {
		t.Fatalf("got %q, %v", got, err)
	}
	for name, keys := range map[string][]string{
		"options":       {`command="/bin/true" ` + a},
		"garbage":       {"ssh-ed25519 not-base64"},
		"two in one":    {a + "\n" + b},
		"twice":         {a + " one", a + " two"},
		"empty":         {""},
		"mislabelled":   {"ssh-rsa " + strings.Fields(a)[1]},
		"too long":      {a + " " + strings.Repeat("x", maxSSHKeyBytes)},
		"too many keys": make([]string, MaxSSHKeys+1),
	} {
		if _, err := CanonicalSSHKeys(keys); err != ErrSSHKey || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Only an enabled administrator allowed SSH has its keys installed.
func TestAuthorizedKeys(t *testing.T) {
	admin := []string{authz.AdministratorRoleID}
	a, b, c, d := testSSHKey(t, 1), testSSHKey(t, 2), testSSHKey(t, 3), testSSHKey(t, 4)
	got := string(AuthorizedKeys([]Account{
		{Login: "alice", Enabled: true, RoleIDs: admin, SSHAllowed: true, SSHKeys: []string{a + " alice", b}},
		{Login: "bob", Enabled: true, RoleIDs: admin, SSHKeys: []string{c}},
		{Login: "carol", Enabled: false, RoleIDs: admin, SSHAllowed: true, SSHKeys: []string{d}},
		{Login: "dave", Enabled: true, RoleIDs: []string{authz.ReadOnlyRoleID}, SSHAllowed: true, SSHKeys: []string{d}},
	}))
	want := "# Written by Andaru from the users allowed SSH. Changes here are lost.\n# alice\n" + a + " alice\n" + b + "\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
