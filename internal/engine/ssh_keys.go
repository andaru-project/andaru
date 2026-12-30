package engine

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/render"
)

// setsSSHKeys says whether actor may give admin an SSH key, which opens a shell with sudo on the box: only who has that
// access already, root or admin's own session. users.manage is not enough, nor is another administrator, nor an API
// token, admin's own included (#741).
func setsSSHKeys(actor requestActor) bool { return actor.Root || actor.Admin }

// lacksSSHKey says whether next holds a key that have lacks. Keys compare as written, comment included, since the
// comment tells people whose key it is; only whitespace around a key is no change.
func lacksSSHKey(have, next []string) bool {
	return slices.ContainsFunc(next, func(k string) bool {
		return !slices.ContainsFunc(have, func(h string) bool { return strings.TrimSpace(h) == strings.TrimSpace(k) })
	})
}

// managementSSHKeys are admin's SSH keys in management, the management settings' value.
func managementSSHKeys(management json.RawMessage) []string {
	var m struct {
		SSH struct {
			Keys []string `json:"keys"`
		} `json:"ssh"`
	}
	_ = json.Unmarshal(management, &m) // a value that does not decode is refused where it is saved, or holds no key
	return m.SSH.Keys
}

// configurationSSHKeys are admin's SSH keys in configuration, a whole declaration.
func configurationSSHKeys(configuration json.RawMessage) []string {
	var c struct {
		Management json.RawMessage `json:"management"`
	}
	_ = json.Unmarshal(configuration, &c)
	return managementSSHKeys(c.Management)
}

// makesSSHKeyLive says whether sshd would take a key with gate's files that it does not take now: none while SSH is off.
func makesSSHKeyLive(gate gateInput) bool {
	keys := func(file string) []string {
		return slices.DeleteFunc(strings.Split(file, "\n"), func(line string) bool { return line == "" || line[0] == '#' })
	}
	i := slices.IndexFunc(gate.Result.Files, func(f render.File) bool { return f.Path == render.SSHAuthorizedKeys })
	return i >= 0 && lacksSSHKey(keys(string(gate.LiveFiles[render.SSHAuthorizedKeys])), keys(gate.Result.Files[i].Real()))
}
