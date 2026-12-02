// Package allowed is on the test's allowlist for every operation.
package allowed

import "github.com/andaru-project/andaru/internal/secret"

func send(store secret.Store) []byte {
	v, _ := secret.Ref("K", true).Reveal(store)
	token := "Bearer " + v
	_ = secret.SecretValue(string(token))
	return []byte(v)
}
