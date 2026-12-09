package generation

import "context"

const (
	// sshConf is sshd's configuration; Andaru's drop-in runs sshd.service on it, and only while it exists.
	sshConf = "/run/andaru-ssh/sshd_config"
	sshUnit = "sshd.service"
)

// ssh runs sshd while the generation turns SSH on, restarted when its configuration changed; existing sessions stay.
func (r Realizer) ssh(ctx context.Context, from, to []placed) error {
	return r.runOn(ctx, sshUnit, from, to, sshConf)
}
