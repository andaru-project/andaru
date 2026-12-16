package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
)

// printable reports 1 to limit characters of printable ASCII.
func printable(value string, limit int) bool {
	return value != "" && len(value) <= limit && !slices.ContainsFunc([]byte(value), func(c byte) bool { return c < ' ' || c > '~' })
}

// Valid reports an issuer and subject the store takes: printable ASCII, as the audit log does.
func (e ExternalIdentity) Valid() bool {
	return printable(e.Issuer, 512) && printable(e.Subject, 255)
}

// AccountByExternal returns the provider account of that issuer and subject.
func (s *store) AccountByExternal(ctx context.Context, external ExternalIdentity) (Account, error) {
	return accountByExternal(ctx, s.db, external)
}

func accountByExternal(ctx context.Context, q accountQueryer, external ExternalIdentity) (Account, error) {
	var id string
	err := q.QueryRowContext(ctx, "SELECT account_id FROM external_identities WHERE issuer=? AND subject=?", external.Issuer, external.Subject).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, err
	}
	return accountByID(ctx, q, id)
}

// SyncProviderAccount gives the person's account exactly the roles of in, which ends its sessions when they change,
// and creates it at their first sign-in. It writes nothing when the roles are as they were. The account it returns may
// have no role left, and then may not sign in. ErrUnauthorized refuses a person with neither an account nor a role,
// and one whose account, returned with it, is disabled.
func (s *store) SyncProviderAccount(ctx context.Context, in ProviderSignIn) (Account, error) {
	roleIDs, err := canonicalRoleIDs(in.RoleIDs)
	if err != nil || !in.External.Valid() {
		return Account{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, err
	}
	defer tx.Rollback()
	account, err := accountByExternal(ctx, tx, in.External)
	switch {
	case errors.Is(err, ErrNotFound):
		if len(roleIDs) == 0 {
			return Account{}, ErrUnauthorized
		}
		login, err := providerLogin(ctx, tx, in)
		if err != nil {
			return Account{}, err
		}
		name := in.Name
		if name == "" || validateAccountFields(login, name, Human) != nil {
			name = login
		}
		account, _, err = s.createAccount(ctx, tx, Account{Login: login, DisplayName: name, Kind: Human, Enabled: true, RoleIDs: roleIDs, External: &in.External})
		return account, err
	case err != nil:
		return Account{}, err
	case !account.Enabled:
		return account, ErrUnauthorized
	case slices.Equal(account.RoleIDs, roleIDs):
		return account, nil
	}
	account, _, err = s.updateAccount(ctx, tx, account, UpdateAccountInput{RoleIDs: &roleIDs})
	return account, err
}

// RetainProviderRoles takes from the provider account id, enabled or not, each role not in keep, which ends its
// sessions. It never adds one, and writes nothing when the account holds no other.
func (s *store) RetainProviderRoles(ctx context.Context, id string, keep []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	account, err := accountByID(ctx, tx, id)
	if err != nil {
		return err
	}
	if account.External == nil {
		return ErrInvalid
	}
	roleIDs := slices.DeleteFunc(slices.Clone(account.RoleIDs), func(role string) bool { return !slices.Contains(keep, role) })
	if len(roleIDs) == len(account.RoleIDs) {
		return nil
	}
	_, _, err = s.updateAccount(ctx, tx, account, UpdateAccountInput{RoleIDs: &roleIDs})
	return err
}

// ProviderSessions are the sessions a logout at external's issuer names: those that began in the provider's session
// providerSID, of the subject alone when there is one, or without providerSID all the subject's. ErrInvalid refuses a
// logout with neither.
func (s *store) ProviderSessions(ctx context.Context, external ExternalIdentity, providerSID string) ([]ProviderSession, error) {
	if external.Subject == "" && providerSID == "" {
		return nil, ErrInvalid
	}
	rows, err := s.db.QueryContext(ctx, `SELECT s.account_id,s.session_selector,e.subject
		FROM sessions s JOIN external_identities e ON e.account_id=s.account_id
		WHERE e.issuer=?1 AND (?2='' OR e.subject=?2) AND (?3='' OR s.provider_sid=?3)`, external.Issuer, external.Subject, providerSID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []ProviderSession
	for rows.Next() {
		var session ProviderSession
		var selector []byte
		if err = rows.Scan(&session.AccountID, &selector, &session.Subject); err != nil {
			return nil, err
		}
		session.Selector = base64.RawURLEncoding.EncodeToString(selector)
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// providerLogin is the login of a new provider account: the person's preferred username, or one made from their
// identity, with a number when it is taken. admin always counts as taken: it is the console account's.
func providerLogin(ctx context.Context, q accountQueryer, in ProviderSignIn) (string, error) {
	base, err := canonicalLogin(in.PreferredUsername)
	if err != nil {
		sum := sha256.Sum256([]byte(in.External.Issuer + "\x00" + in.External.Subject))
		base = "oidc-" + hex.EncodeToString(sum[:])[:12]
	}
	login := base
	for n := 2; ; n++ {
		if login != AdminLogin {
			if _, err = accountByLogin(ctx, q, login); errors.Is(err, ErrNotFound) {
				return login, nil
			} else if err != nil {
				return "", err
			}
		}
		suffix := "-" + strconv.Itoa(n)
		login = base[:min(len(base), 64-len(suffix))] + suffix
	}
}
