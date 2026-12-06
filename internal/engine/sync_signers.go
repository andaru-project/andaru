package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the allowed signers' API.
const (
	syncOwnSignerRequired msg.Key = "api.sync.ownSignerRequired"
	syncSignersFull       msg.Key = "api.sync.signersFull"
)

var (
	errSyncOwnSignerRequired = errors.New("the node's own signing key is not an allowed signer")
	errSyncSignersFull       = errors.New("too many allowed signers for the node's own signing key")
)

// syncSigner is an allowed signer as GET /api/v1/sync shows it.
type syncSigner struct {
	Principal   string `json:"principal"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
}

// signerOf is an allowed_signers line, as gitsync.ParseSigner writes it, as the status shows it.
func signerOf(line string) syncSigner {
	principal, key, _ := strings.Cut(line, " ")
	s := syncSigner{Principal: principal, Key: key}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key)); err == nil {
		s.Fingerprint = ssh.FingerprintSHA256(pub)
	}
	return s
}

// signersOf is the allowed signers as the status shows them; never nil, so the JSON is [], not null.
func signersOf(lines []string) []syncSigner {
	out := make([]syncSigner, 0, len(lines))
	for _, line := range lines {
		out = append(out, signerOf(line))
	}
	return out
}

// withOwnSigner is signers with the node's signing key under node:<node> alone: a line of the key under another
// principal becomes that one, kept once, so one key never carries two principals; add appends it when no line has
// it. It also says whether the result holds it. c.mu held; the signing key exists once the settings are configured.
func (c *syncCoordinator) withOwnSigner(signers []string, node string, add bool) ([]string, bool, error) {
	key := c.publicKey("signing")
	if key == "" {
		return nil, false, errors.New("no signing key")
	}
	own := "node:" + node + " " + key
	out := make([]string, 0, len(signers)+1)
	found := false
	for _, line := range signers {
		if _, k, _ := strings.Cut(line, " "); k == key {
			if found {
				continue
			}
			line, found = own, true
		}
		out = append(out, line)
	}
	if add && !found {
		out, found = append(out, own), true
	}
	if len(out) > gitsync.MaxSigners {
		return nil, false, errSyncSignersFull
	}
	return out, found, nil
}

// setSigners replaces the allowed signers; it returns the list it replaced and the one it saved, where the node's own
// key has its principal. The own key cannot be removed while sync is enabled, and the list cannot change while a
// restore is interrupted. A list other than the last fetch's drops that fetch: the restore would save the fetch's
// list over it, so it fetches again first (finishRestore refuses one whose fetch was dropped or replaced).
func (c *syncCoordinator) setSigners(ctx context.Context, signers []string) ([]string, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	interrupted := false
	if err == nil {
		_, interrupted, err = c.restoreHead(ctx)
	}
	switch {
	case err != nil:
		return nil, nil, err
	case c.restoring:
		return nil, nil, errSyncRestoreRunning
	case interrupted:
		return nil, nil, errSyncRestoreInterrupted
	}
	if st.NodeName != "" {
		var own bool
		if signers, own, err = c.withOwnSigner(signers, st.NodeName, false); err != nil {
			return nil, nil, err
		}
		if st.Enabled && !own {
			return nil, nil, errSyncOwnSignerRequired
		}
	}
	old := st.AllowedSigners
	st.AllowedSigners = signers
	if err = c.save(st); err != nil {
		return nil, nil, err
	}
	if c.fetch != nil && !slices.Equal(c.fetch.signers, signers) {
		c.fetch = nil
	}
	if st.Refused != nil {
		c.pullNow = true // verified again: a signer added may clear the refusal
		c.nudge()
	}
	return old, signers, nil
}

// signers serves PUT /api/v1/sync/signers, which replaces the allowed signers. It takes the account's password and
// backups.exportSecrets, as a signer can change secrets; root over the socket needs neither. The change is audited,
// and so is each signer added (+) and removed (-), by its principal and key fingerprint.
func (a *syncAPI) signers(w http.ResponseWriter, r *http.Request, actor requestActor) {
	_, in, ok := decodeIdentityBody[struct {
		Password       string   `json:"password"`
		AllowedSigners []string `json:"allowedSigners"`
	}](w, r, syncRestoreBodyMax, "password", "allowedSigners")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if !mayExportSecrets(actor, password) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupSecretExportForbidden))
		return
	}
	signers, bad := gitsync.ParseSigners(in.AllowedSigners)
	if bad > 0 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncSignersInvalid).With(map[string]any{"line": bad}))
		return
	}
	var old []string
	if !a.audited(w, r, actor, audit.ActionSyncSettingsChanged, "", func() error {
		return a.locked(r.Context(), func() (err error) {
			if err = verifyExportPassword(r.Context(), a.verify, actor, password); err == nil {
				old, signers, err = a.sync.setSigners(r.Context(), signers)
			}
			return err
		})
	}) {
		return
	}
	// Recorded whether or not the client is still there: the change was saved.
	ctx := context.WithoutCancel(r.Context())
	a.auditSigners(ctx, actor, "+", signers, old)
	a.auditSigners(ctx, actor, "-", old, signers)
	a.writeStatus(w, r)
}

// auditSigners records each line of from that is not in to as sign (+ or -), its principal and key fingerprint.
func (a *syncAPI) auditSigners(ctx context.Context, actor requestActor, sign string, from, to []string) {
	if a.audits == nil {
		return
	}
	for _, line := range from {
		if slices.Contains(to, line) {
			continue
		}
		s := signerOf(line)
		if _, err := a.audits.Append(ctx, audit.Event{Actor: actor.Actor, Source: actor.Source, Action: audit.ActionSyncSettingsChanged,
			Target: sign + s.Principal + " " + s.Fingerprint, Result: audit.ResultSuccess, Category: audit.CategoryOf(audit.ActionSyncSettingsChanged)}); err != nil {
			slog.WarnContext(ctx, "audit an allowed signer", "principal", s.Principal, "error", err)
		}
	}
}
