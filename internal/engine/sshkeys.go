package engine

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"

	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/render"
)

// sshKeys keeps the console account admin's authorized_keys (render.SSHAuthorizedKeys) to the identity store's
// administrators allowed SSH, at the start and after each change of the users. sshd reads it while SSH is on.
type sshKeys struct {
	path       string
	identities interface {
		ListAccounts(context.Context, string, int) (identity.AccountPage, error)
	}
	poke chan struct{}
}

func newSSHKeys(root string, identities identity.Store) *sshKeys {
	return &sshKeys{path: root + render.SSHAuthorizedKeys, identities: identities, poke: make(chan struct{}, 1)}
}

// nudge asks for the file again; it never blocks (identity.Store.OnChange).
func (k *sshKeys) nudge() {
	select {
	case k.poke <- struct{}{}:
	default:
	}
}

// run writes the file now and after each nudge until ctx ends. A failure is logged, without the keys, and tried
// again with the next change.
func (k *sshKeys) run(ctx context.Context) {
	for {
		if err := k.write(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "the SSH keys of the users allowed SSH are not installed", "path", k.path, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-k.poke:
		}
	}
}

// write writes the file when its content changed. Without its directory (tmpfiles.d's), as off the box, there is
// nothing to write.
func (k *sshKeys) write(ctx context.Context) error {
	var accounts []identity.Account
	for cursor := ""; ; {
		page, err := k.identities.ListAccounts(ctx, cursor, identity.MaxAccountPageSize)
		if err != nil {
			return err
		}
		accounts = append(accounts, page.Items...)
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	content := identity.AuthorizedKeys(accounts)
	if old, err := os.ReadFile(k.path); err == nil && bytes.Equal(old, content) {
		return nil
	}
	err := writeFileAtomic(k.path, content, 0o644)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
