package identity

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/authz"
)

// MaxSSHKeys is how many SSH keys an account may hold; maxSSHKeyBytes how long each may be, comment included.
const (
	MaxSSHKeys     = 16
	maxSSHKeyBytes = 4096
)

// ErrSSHKey is CanonicalSSHKeys' refusal; it is an ErrInvalid.
var ErrSSHKey = fmt.Errorf("%w: SSH public keys", ErrInvalid)

// CanonicalSSHKeys checks an account's OpenSSH public keys, one per item as authorized_keys writes them (type, key,
// comment), and returns them in the form Andaru stores: the key as OpenSSH prints it and its comment. It refuses
// options (command=, from= and the like), more than one key in an item, and a key given twice.
func CanonicalSSHKeys(keys []string) ([]string, error) {
	if len(keys) > MaxSSHKeys {
		return nil, ErrSSHKey
	}
	out := make([]string, 0, len(keys))
	seen := map[string]bool{}
	for _, line := range keys {
		if len(line) > maxSSHKeyBytes || strings.ContainsAny(line, "\r\n") {
			return nil, ErrSSHKey
		}
		key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		// A type field that names another type than the key's is refused rather than corrected.
		if err != nil || len(options) > 0 || len(rest) > 0 || strings.Fields(line)[0] != key.Type() {
			return nil, ErrSSHKey
		}
		wire := string(key.Marshal())
		if seen[wire] {
			return nil, ErrSSHKey
		}
		seen[wire] = true
		canonical := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
		if comment != "" {
			canonical += " " + comment
		}
		out = append(out, canonical)
	}
	return out, nil
}

// AuthorizedKeys is the authorized_keys file of the console account admin, which every SSH sign-in uses: the keys of
// each enabled account holding the administrator role that is allowed SSH, under a comment naming its login.
func AuthorizedKeys(accounts []Account) []byte {
	var b bytes.Buffer
	b.WriteString("# Written by Andaru from the users allowed SSH. Changes here are lost.\n")
	for _, a := range accounts {
		if !a.SignsInOverSSH() {
			continue
		}
		b.WriteString("# " + a.Login + "\n")
		for _, k := range a.SSHKeys {
			b.WriteString(k + "\n")
		}
	}
	return b.Bytes()
}

// SignsInOverSSH reports whether a's keys are in AuthorizedKeys: it is enabled, holds the administrator role, is
// allowed SSH and has keys.
func (a Account) SignsInOverSSH() bool {
	return a.Enabled && a.SSHAllowed && slices.Contains(a.RoleIDs, authz.AdministratorRoleID) && len(a.SSHKeys) > 0
}

func encodeSSHKeys(keys []string) string { return strings.Join(keys, "\n") }

func decodeSSHKeys(raw string) []string {
	if raw == "" {
		return []string{}
	}
	return strings.Split(raw, "\n")
}
