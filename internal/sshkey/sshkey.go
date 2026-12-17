// Package sshkey says which SSH public keys the image's OpenSSH takes.
package sshkey

import (
	"slices"

	"golang.org/x/crypto/ssh"
)

// types are the key types the image's OpenSSH (10.5) takes in authorized_keys and allowed_signers. x/crypto/ssh
// parses more (ssh-mldsa44-ed25519, certificates), which OpenSSH would refuse after the key was stored.
var types = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256,
	ssh.KeyAlgoRSA,
}

// Supported says the image's OpenSSH takes key.
func Supported(key ssh.PublicKey) bool { return slices.Contains(types, key.Type()) }
