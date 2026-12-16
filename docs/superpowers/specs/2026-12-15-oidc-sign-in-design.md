# Sign in through an OpenID Connect provider

Issue: [#284](https://github.com/andaru-project/andaru/issues/284).
Status: proposed.
Parent spec: [2026-11-15-identity-audit-core-design.md](2026-11-15-identity-audit-core-design.md), whose accounts,
sessions, limits and audit records this extends.

## Objective

People sign in to the web interface through one external OpenID Connect (OIDC) provider, and the provider's groups
decide their Andaru roles. Signing in with a local password keeps working whatever state the provider is in.

### Decided by the owner

- An account is created at the first sign-in, only when one of the person's provider groups maps to an Andaru role. It
  is keyed by issuer and subject, never matched by email or login.
- Provider accounts have no local password. The built-in `admin` and other local accounts keep password sign-in.
- Operations that ask for the password again are for local accounts only (section 4).
- Provider accounts have no API tokens. Automation uses service accounts.
- Andaru trusts the provider's multi-factor policy and checks neither `acr` nor `amr`.

### Out of scope

A second provider, Andaru as a provider, single sign-on for add-ons, the console and SSH, refresh tokens, logging out
at the provider from Andaru (RP-initiated logout), linking a provider identity to an existing local account, encrypted
ID tokens, and turning password sign-in off.

## Summary of the design

| Question | Answer |
| --- | --- |
| Settings | One optional, shared `oidc` section, in effect when saved; changed by root, or a signed-in session with `configuration.write` and `users.manage` |
| Flow | Authorization code with PKCE (S256), state and nonce; one attempt per browser, held in engine memory for 10 minutes |
| Who talks to the provider | The engine, with TLS end to end, through a CONNECT relay in andaru-outbound |
| Roles | Replaced at every sign-in; never edited by hand |
| Credentials | A provider account has no password and no API token |
| Standby | Creates and changes no account; signs in people it already knows with unchanged roles |
| Back-channel logout | In the first version, as its last pull request |
| Library | `coreos/go-oidc` v3.22.0 with `golang.org/x/oauth2` |

## 1. Settings

```json
"oidc": {
  "issuer": "https://auth.example.net/application/o/andaru/",
  "clientId": "andaru",
  "clientSecret": { "secret": "oidc_client" },
  "scopes": ["openid", "profile", "groups"],
  "groupsClaim": "groups",
  "roles": [
    { "group": "network-admins", "role": "administrator" },
    { "group": "helpdesk", "role": "read-only" }
  ],
  "caCertificate": "-----BEGIN CERTIFICATE-----…"
}
```

The section is absent by default, and removing it turns the feature off. There is no separate `enabled` switch.

| Field | Validation |
| --- | --- |
| `issuer` | An `https` URL with a host and no user info, query or fragment (Core §2), at most 512 characters, kept exactly as written: a trailing slash is part of it. |
| `clientId` | 1 to 255 printable ASCII characters. |
| `clientSecret` | Required reference to a named secret. Andaru can keep a secret, so public clients are not supported. |
| `scopes` | 1 to 16 distinct scope tokens, with `openid` among them. `offline_access` is refused: Andaru never uses a refresh token. Default as above. |
| `groupsClaim` | One top-level claim name, 1 to 128 characters. Default `groups`. No path syntax. |
| `roles` | 1 to 64 distinct pairs. The group is compared exactly, case included. The role is a built-in or a saved custom role; a role named here cannot be deleted. |
| `caCertificate` | Optional PEM CA certificates, at most 64 KiB. When present, they are trusted instead of the system's. |

Validation is local. A save never contacts the provider, so it also works while the provider is down.

**In effect when saved.** Like notification channels, the section configures the control plane and not the network. It
joins the settings that `realized` (`internal/config/history.go`) leaves out of the comparison between versions, so it
never asks for an apply, and the flow reads the saved head. As everywhere else, what a *custom role* grants comes from
the live generation, so a role that is saved but not applied grants nothing yet.

**Shared.** The section is the same on both nodes, so settings sync puts it in `shared/`, with the secret encrypted as
others are. The sync design's list of settings that act on save gains it, so it waits in a pending import as they do.

**The private CA is inline, not a reference to a PKI object.** Whoever can replace the CA can impersonate the provider
and sign in as an Administrator. A reference would hand that power to `certificates.manage`.

### Who may change it

Whoever controls the issuer or the mapping can make themselves an Administrator. `users.manage` already carries
exactly that power, because its holder can assign any role to any account. So:

- Creating, changing or removing the section takes root, or a signed-in browser session with `configuration.write` and
  `users.manage`. An API token is refused, because it outlives its issuer. [SSH keys](2026-12-08-ssh-settings-design.md)
  set the precedent, for adding a key only; here removal is gated too. The save handler in
  `internal/engine/config_api.go` checks it, whichever route carries the change.
- A restore takes `backups.restore`, and a sync import takes what it takes today.
- Reading takes `configuration.read`. The secret's value is never returned.

A new Administrator-only capability was rejected: `users.manage` would remain a way around it. Writing the named
secret's value needs no extra rule, since a wrong client secret breaks sign-in but impersonates nobody.

### When the settings change

After each save, restore or accepted import on an active node, when a node becomes active, and at engine start, the
engine *reconciles* provider accounts with the saved section:

- an account of another issuer, or any provider account when the section is gone, loses all its roles;
- an account loses each role the mapping no longer names.

Losing a role goes through the existing role change, which ends the account's sessions. The step is idempotent, so a
crash between the save and the reconciliation is repaired at the next start. It never adds a role. When the mapping
still names a role but for another group, the change reaches a person at their next sign-in, at most one session
lifetime (12 hours) later.

**One lock orders saves and sign-ins.** A change to the section is published *and* reconciled under the engine's
authorization lock. The last step of a sign-in holds the same lock from its check of the settings to the new session,
and refuses, as expired, an attempt that began under different settings. A sign-in can therefore never store roles from
a mapping that was just replaced. Today `Store.Save` takes only the configuration store's own gate, so the save handler
takes the authorization lock first when a change touches `oidc`. That is the existing order, which restores and imports
already follow: generation lock, authorization lock, configuration store, identity transaction. A save does not need
the generation lock. The store's `OnSave` hook cannot reconcile, because it runs with the store held.

## 2. The sign-in flow

### Routes

All are served by andaru-web and proxied to the engine like the rest of the API.

| Route | Purpose |
| --- | --- |
| `GET /api/v1/session/oidc` | Before sign-in: `{ "configured": true }` and nothing else. The issuer is not disclosed. |
| `POST /api/v1/session/oidc` | Starts an attempt. Answers `{ "authorizationUrl": "…" }` and sets the attempt cookie. |
| `GET /api/v1/session/oidc/callback` | The redirect URI. Always answers `303` to a fixed path of Andaru's own. |
| `POST /api/v1/session/oidc/logout` | Back-channel logout (section 7). |

1. The page posts to start an attempt. `Origin` is required and must be trusted, in andaru-web and again in the engine,
   as for a password sign-in. A request that already carries a session is refused.
2. The engine makes sure it has the provider's metadata, creates the attempt and returns the authorization URL:
   `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`,
   `code_challenge_method=S256`. The page navigates to it. A `fetch` followed by a navigation avoids relaxing the
   content security policy's `form-action 'self'`.
3. The person signs in at the provider, which redirects the browser to the callback with `code` and `state`.
4. The engine takes the attempt out of memory, checks the response, redeems the code with the PKCE verifier and the
   client secret, checks the ID token, and calls UserInfo when it must (below).
5. In one identity transaction the engine finds or creates the account and replaces its roles, then creates the
   ordinary session with the ordinary cookie and limits (30 minutes idle, 12 hours absolute, five per account, ended by
   a reboot). It discards the provider's tokens.
6. The callback answers `303 See Other` to `/`, or to `/?signIn=<code>` with one of the fixed codes of section 8. The
   browser follows it with a `GET`.

### Redirect URI

Andaru has no setting for its external URL, and this adds none. The redirect URI is
`https://<Host of the start request>/api/v1/session/oidc/callback`. The engine already refuses a `Host` that is not one
of its management origins or a listener it opened itself, so a forged `Host` never reaches the flow. The attempt keeps
the URI and sends the same one to the token endpoint.

The provider compares redirect URIs exactly ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) §2.1), so the
administrator registers one per address people use. The settings page lists them, ready to copy: one for each static
IPv4 address of the management segment, which the web interface listens on, and one for the address the page itself is
open at. An unregistered
address, such as a recovery listener's, ends on the provider's own error page. Password sign-in works there.

Today these are IP addresses, such as `https://192.168.1.1:8443/…`. If Andaru later serves the web interface under a
name, that name becomes an origin and this rule covers it unchanged.

### Attempt state

An attempt holds the state, nonce, PKCE verifier (each 32 random bytes), redirect URI, a digest of the `oidc` settings
and its start time. It lives in engine memory:

- keyed by the SHA-256 of a random cookie value, so every attempt is bound to the browser that began it;
- used once: the callback removes it before doing anything else;
- valid for 10 minutes, long enough for a second factor;
- at most 8 for each source (the oldest is dropped) and 256 in all (then a start is refused).

An engine restart loses attempts, and the person clicks again. Storing them would add a table and encryption for no
gain. A signed cookie holding them was rejected: the verifier would leave the engine, and single use would need a
store anyway.

### Cookies and SameSite

The session cookie is `SameSite=Strict`. The callback is a navigation that another site began, so the browser would
not send a Strict cookie with it. The attempt therefore has its own cookie:

`__Host-andaru_oidc=<random>; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`

Lax is sent on a top-level `GET` navigation and not on other cross-site requests. This is also why Andaru uses the
`query` response mode: `form_post` would need `SameSite=None`. The callback deletes the cookie whatever the outcome.

The session cookie stays Strict. A browser stores a Strict cookie set by a top-level navigation's response, and the
page loaded from `/` then asks for its session from the same origin, which does send it.

### Login CSRF

An attacker could try to complete a sign-in in the victim's browser with the attacker's own code. The callback needs
the attempt cookie **and** the `state` of that same attempt, compared in constant time. RFC 9700 §2.1 requires CSRF
protection bound to the user agent; §4.5 and §4.7 describe PKCE and the nonce, which also bind the code and the ID
token to this attempt. Another site cannot start an attempt either, since the start requires a trusted `Origin`.

### Return path

The page keeps the path the person wanted in `sessionStorage`, and opens it after sign-in only when it is one of the
application's own routes. The server never receives a return address, so it cannot become an open redirector
(RFC 9700 §4.11).

### Checks on the authorization response

- Exactly one attempt cookie, `state`, and one of `code` or `error`; a repeated parameter is refused.
- `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)): when present it must equal the issuer, and it must be
  present when the metadata says `authorization_response_iss_parameter_supported`. A client with one provider does not
  need a mix-up defense (RFC 9700 §2.1), but the check costs one comparison.
- `error` ends the attempt. The provider's `error_description` is neither shown nor logged.

### Checks on the ID token

From [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) §3.1.3.7. "Library" is go-oidc's
verifier as read in v3.22.0; "Andaru" is what the engine adds.

| Check | Rule | By |
| --- | --- | --- |
| Signature | Against the provider's JWKS, though Core allows relying on TLS here. Exactly one signature. | Library |
| `alg` | Only RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA, and of those only what the metadata lists; RS256 when it lists none. If it lists only others, sign-in fails. Never `none`, never HMAC. | Andaru sets the list, library enforces |
| `iss` | Equals the configured issuer exactly. The library also accepts Google's issuer without its scheme; Andaru does not. | Library, then Andaru |
| `aud` | Contains the client ID, and holds no other audience: Andaru trusts none. | Library, then Andaru |
| `azp` | When present, equals the client ID. | Andaru |
| `exp` | Not in the past, with no leeway. A token that expires at this very instant passes. | Library |
| `nbf` | When present, at most 5 minutes ahead. | Library |
| `iat` | Present. Its age is not limited: the nonce already ties the token to an attempt of the last 10 minutes. | Andaru |
| `nonce` | Present and equal to the attempt's, in constant time. | Andaru |
| `sub` | 1 to 255 printable ASCII characters (as the audit record takes, section 8), kept as it is, case included (Core §2). | Andaru |

Clock skew matters in one direction. A box clock that runs ahead by more than the token's lifetime sees every token as
expired. Core allows a few minutes of leeway on `exp`, but a token is checked seconds after it is issued, so leeway
would only hide a wrong clock. The audit reason (section 8) names an expired token.

### Groups and names

Providers differ in where they put groups.
[Authelia](https://www.authelia.com/integration/openid-connect/openid-connect-1.0-claims/) returns them from UserInfo
and not in the ID token by default. VoidAuth's configuration puts scope claims in the ID token as well. So the engine
uses the ID token's claims, which win, and turns to UserInfo for what they lack:

- **Groups missing:** UserInfo is required. The sign-in fails when the metadata names no endpoint or the request fails.
- **Only `preferred_username` missing:** UserInfo is called when the metadata names an endpoint. When it names none, or
  the request fails, the sign-in goes on with the fallback login of section 4.

An answer whose `sub` differs from the ID token's is never used (Core §5.3.2) and counts as a failed request.

The groups claim must be an array of strings. A missing or malformed claim means no groups, hence no access.

### Discovery and keys

- Metadata comes from the issuer, without its final slash if it has one, plus `/.well-known/openid-configuration`
  ([Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) §4), and its `issuer` must match the setting
  exactly, slash included.
  Every endpoint Andaru uses must be `https`.
- Metadata and keys stay in memory for an hour, and are dropped when the settings change. go-oidc's key set never
  expires by itself, so the engine replaces it together with the metadata. They are fetched at the first
  attempt, not at start, so a provider that starts after Andaru is no problem.
- An unknown `kid`, or a signature no cached key verifies, triggers one new JWKS request, as Core §10.1.1 describes for
  rotation. Simultaneous requests share one fetch.
- The client's authentication method is `client_secret_basic`, or `client_secret_post` when the metadata lists only
  that. The engine sets it explicitly: with `x/oauth2`'s automatic detection the first try can consume the code.
- Andaru does not require `code_challenge_methods_supported`, since a provider may support PKCE without announcing it.
- Each request has a 10-second limit and a response of at most 1 MiB; a sign-in has 20 seconds in all. Redirects are
  not followed.

## 3. Which process talks to the provider

**The engine is the OIDC client. andaru-outbound only relays its bytes.**

The engine has no network (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`) and runs as root. andaru-outbound has the
network, no privileges and no secret store. The design keeps both as they are:

- andaru-outbound serves HTTP `CONNECT` on a Unix socket only the engine can reach. It resolves the name, dials, and
  copies bytes.
- The engine's `http.Transport` uses that socket as its proxy. This is standard library behavior: for an `https` URL
  the transport sends `CONNECT`, then performs the TLS handshake with the provider *through* the tunnel. Certificates
  are checked in the engine.

andaru-outbound therefore never sees the client secret, the code, a token or a claim, and cannot alter an answer. If it
is compromised it can stop provider sign-ins, not forge one.

| Rejected | Reason |
| --- | --- |
| The engine opens network sockets | It drops the sandbox of the most privileged process for one feature. |
| andaru-web is the client | It is the process most exposed to the network. It would hold the client secret and assert identities, which the parent spec forbids. |
| A bus job for andaru-outbound, as for ACME | Outbound would hand the engine "this person is in this group": whoever controls it becomes Administrator. Settings sync re-verifies in the engine for the same reason. Verifying only the ID token in the engine is not enough, because groups may come from UserInfo, which providers may sign but usually do not. |

**The socket.** `/run/andaru-relay/relay.sock`, in a directory that tmpfiles creates as `2750 andaru-outbound root`. The
engine has no capabilities, so it needs an ordinary permission: the socket inherits the group `root` from its directory
and has mode `0660`. The relay also checks that the peer's UID is 0 (`SO_PEERCRED`, as the bus does), accepts only
`CONNECT`, and limits connections and their lifetime. The outbound unit gains one `ReadWritePaths=` entry.

**Private CA.** `caCertificate` replaces the system's roots for this client. There is no option to skip verification.

**A provider on the LAN.** It works like any other: the relay reaches private addresses, as a dynamic DNS entry may be
allowed to. Its destinations are the configured issuer and the endpoints that issuer's discovery document names, which
may be other hosts. Whoever sets the issuer trusts it with sign-in, so that adds no new trust. The names must resolve
on the box, and the issuer's to the same provider the browsers reach.

**A provider on the box**, for example the planned VoidAuth add-on. The issuer is its `https` name, which the browser
must reach too. VoidAuth serves plain HTTP and needs a TLS proxy in front of it. The relay reaches the box's own
addresses over loopback, which the packet filter accepts. Such a provider is down in safe mode, after a failed apply
and before the network is up: exactly when people sign in with a password.

## 4. Accounts

### Schema

The identity database gets one table and one session column. Its `LayoutVersion` goes up with each change to it, here and
in section 8. Andaru is unreleased, so there is no migration: the engine refuses a database of another layout.

```sql
CREATE TABLE external_identities (
 account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 512),
 subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
 UNIQUE(issuer, subject)
) STRICT;
-- sessions gains: provider_sid TEXT CHECK(provider_sid IS NULL OR length(provider_sid) BETWEEN 1 AND 255)
```

An account with a row here is a *provider account*. The API never turns a local account into one, nor the other way
around; a restore or an import replaces accounts with those of its documents (section 5).

`provider_sid` is the `sid` of the ID token a session came from (section 7). One that is not 1 to 255 printable ASCII
characters is not stored: the sign-in goes on, and no logout by `sid` finds that session.

Every change to accounts, passwords and tokens already ends in one check of the whole store,
`validateAdministratorInvariant`: `finishMutation` and `finishTokenMutation` call it, and so does a restore. Sessions
and rate limits do not, and change nothing it looks at. A second rule joins it there: **a provider account is human, is
not named `admin`, and has no password, no console credential and no API token.**

### Login names

Andaru shows logins and uses them in history, so a provider account needs one. It is not an identifier for matching.

1. Take `preferred_username`, in lower case, if it is a valid Andaru login (3 to 64 of `a-z 0-9 . _ -`,
   starting with a letter or digit).
2. Otherwise take `oidc-` and the first 12 hexadecimal digits of the SHA-256 of the issuer, a zero byte and the subject.
3. If the login is taken, or is `admin`, append the first free number from `-2` on, shortening it to fit.

The login and the display name are set once, when the account is created. Later changes at the provider do not rename
it. The display name is `name`, or the login when `name` is missing or the store would refuse it: over 128 characters, a
NUL, or invalid UTF-8.

**Someone named `admin` at the provider** becomes `admin-2`, or the next free number. The name `admin` is reserved even
when no local account holds it, because the console password and `ResetAdminPassword` find their account by that login.
A provider account can thus never become or replace the console's account. A local account with the same login as a
provider user stays a separate account, and neither can sign in as the other.

### Roles

At each sign-in the account's roles become exactly the mapped roles of the person's current groups.

| Situation | Result |
| --- | --- |
| Roles unchanged | Only a session is created. The identity revision does not move, so nothing is committed to the sync repository. |
| Roles changed | Stored in the sign-in's transaction. The account's other sessions end. |
| No group maps, account exists | Roles are cleared, sessions end, sign-in is refused. The account stays, for its history. |
| No group maps, no account | Refused. Nothing is created. |
| Account disabled | Refused. Roles are not touched. |

An administrator cannot edit a provider account's roles, login, display name, kind or password: the next sign-in would
undo a role edit, and a silent revert is worse than a refusal. The API refuses such changes, and the Users screen shows
the values read-only. An administrator **can** disable, enable and delete the account.

**Disabled** accounts stay disabled whatever the provider says. Disabling ends sessions, as today.
**Deleted** accounts lose everything, and their ID is never reused. If the person still has a mapped group, the next
sign-in creates a new account with a new ID. The delete dialog says so and suggests disabling instead.

### Access after removal at the provider

Andaru learns of a change at the provider only at a sign-in, or through back-channel logout. Until then a running
browser session keeps its roles. A provider account has no other credential, so after someone is removed at the
provider, **a running browser session of at most 12 hours is all that remains of their account's access**, and less with
back-channel logout. An administrator ends it at once by disabling the account.

### What a provider account cannot do

**Hold an API token.** The API refuses to create one for a provider account, with its own message, whoever asks: the
person, an administrator with `tokens.manageAll`, or root. Automation uses a service account. Its tokens belong to that
account and not to the person who created them, so they are revoked there.

**Give a password again.** Several operations ask for the signed-in account's password: exporting secrets, restoring a
backup, some steps of settings sync, a factory reset, setting another account's password, and creating an API
token scoped to every capability. They are for local accounts only, so a provider account's session cannot perform them even as Administrator. The interface says that a
local account is needed, in place of a password field nobody can fill.

Everything else an Administrator does works, including confirming an apply that changes authorization.

## 5. Backup, restore, sync and standby

- **Documents.** An account in `users.json` gains an optional `external: { "issuer", "subject" }`. Subjects are
  identifiers, not secrets, and stay readable like logins. `validateUsersBackup` applies the rules of section 4 and
  refuses a duplicate identity, or a password, console credential or API token on a provider account.
  `user-credentials.json` alone is checked against the accounts that stay. `users.json` alone drops every password and
  token, as today, so nothing is left to conflict.
- **Restore.** Provider accounts come back with their IDs and last roles. A restore that includes users or credentials
  ends all sessions, as today; one of the configuration alone does not, and reconciliation ends those of accounts that
  lose a role. A full restore brings the mapping too; after a partial one, reconciliation removes the roles the mapping
  in force does not name.
- **Settings sync.** The section, its secret and provider accounts are shared. A first sign-in or a role change on the
  active node is a change of users, so it becomes a commit like any other. An unchanged sign-in does not. The
  repository never holds API tokens, and an import keeps the node's own. One that would put a kept token on a provider
  account, by marking a local account as one, is refused and stays pending with its error.
- **Reset.** The section goes with the rest of the configuration, and provider accounts with the other accounts.

### Signing in on a standby

A standby's users come from the repository. An account written there would make a commit that conflicts with the active
node's, over a sign-in. So **a standby writes no account**:

- Someone whose account is already synced, and whose mapped roles equal the stored ones, signs in normally. Only a
  session is written, and sessions are never shared.
- Someone new, or whose roles changed, or who no longer has any, is refused. A new person or one with changed roles is
  told to sign in on the active node first; losing access is stored by the active node at the next sign-in there.
- Password sign-in works as always, and is the way in to take over. After a takeover the node is active, and creates
  accounts.

A role that cannot be read counts as standby, as elsewhere. The standby's own redirect URI must be registered too.

Creating a temporary account on the standby was rejected: the next import would remove it and end its session, and its
audit records would name an account that no longer exists.

## 6. A local administrator always remains

The rule exists and needs no change. `validateAdministratorInvariant` (section 4) demands an enabled human account with
the Administrator role **and a password**, and `hasRecoveryAdministrator` demands the same of a restore. A provider
account can never have a password, so it never counts. Disabling, demoting or deleting the last local administrator is
refused even when ten provider accounts are Administrators.

The recovery path of a restore does need one. When the documents leave no administrator with a password, root picks an
account to give one, and today every enabled human Administrator qualifies. The previews of a restore and of a join
must leave provider accounts out of that list (`identityRestorePreview`), and the restore must refuse one
(`addRootAdministrator`).

Two more properties complete the guarantee. No setting disables password sign-in, and no failure of the provider
affects it: the password form and its rate limits are independent (section 8).

## 7. Back-channel logout

It belongs in the first version. The issue asks for it, and without it only an administrator can shorten the 12 hours
of section 4. It is the last pull request, because sign-in is complete without it.

`POST /api/v1/session/oidc/logout`, with a form field `logout_token`, at most 16 KiB. The provider calls it directly, so
there is no cookie, session or `Origin`; the signature is the authentication. A request that has an `Origin` header,
whatever its value, comes from a browser and not from a provider. The engine refuses it before the limiter and the token
check, and does not count it (section 8).

**Checks** ([Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) §2.6). go-oidc's
`VerifyLogout` checks the signature and algorithm, `iss`, `aud`, `exp`, `jti`, the `events` member, the presence of
`sub` or `sid`, and the absence of `nonce`. Andaru adds the single audience, the presence of `iat`, and, when the token
has a `typ`, that it is `logout+jwt` or `JWT`, in upper or lower case as media types are. The absent nonce and the
event keep an ID token and a logout token from standing in for each other. An empty `sid` counts as none. The request
needs exactly one `logout_token`; other form fields are ignored (§2.5). The client secret plays no part, so a logout
works while a restore has left it unresolved.

**Which sessions end.** Each session stores the `sid` of the ID token that created it, when there was one.

| Token has | Ends |
| --- | --- |
| `sid` only | Sessions of this issuer's accounts with that `sid` |
| `sid` and `sub` | That account's sessions with that `sid` |
| `sub` only | All the account's sessions (§2.4) |

Each ends the way an administrator's revocation ends one: its requests are refused at once, and an open event stream
(`/api/v1/events`) closes at its next heartbeat, within 25 seconds. The fleet's stream
(`/api/v1/fleet/events/stream`) checks its session only when it opens, so neither a logout nor a revocation closes it;
that is not part of this design. If one session cannot be ended the others still are.

**Answers.** `200` when the token is valid, also when nothing matched (§2.7), and `400` otherwise, also when a session
could not be ended, both with `Cache-Control: no-store` (§2.8) and no body. The reason is in the engine's log only. A
refused logout is not an audit record, since anyone can send one. An attempt still in progress is not affected: a logout
that arrives just before its session exists ends nothing, and that session lasts until its normal limits.

**No replay store.** The `jti` check is optional in §2.6. Replaying a valid token can only end sessions of the same
person again until the token expires, and reading one takes breaking the provider's TLS connection.

**Reaching the box.** The provider must be able to open `https://<management address>:8443` and trust its certificate,
and management access restricted by `allowedSources` must include it. A provider add-on needs `hostAccess` to TCP 8443.
The settings page shows the URL beside the redirect URIs. A provider has one such URL per client, so a pair of nodes
gets logouts on one node only; the other relies on session limits.

**On a standby** a logout works as on the active node. It ends the standby's own sessions, which are never shared, and
writes no account (section 5).

**Support** as of 2026-12-16: Authentik announces it in its metadata, and Authelia does not have it yet. VoidAuth enables
it but cannot deliver to a private address, which is where Andaru usually is: version 1.19.4 uses oidc-provider 9.13.0,
which closes every connection to a special-use address (`lib/helpers/fetch_request.js`), and sets no `fetch` of its own.
Where it is missing, everything else works.

## 8. Audit, errors and limits

### Audit records

| Event | Record |
| --- | --- |
| Signed in | `login.success`, target the account ID, metadata `issuer` and `subject` |
| Account created | `account.created`, actor system, same metadata, in the same operation |
| Roles replaced | `account.updated`, actor system, `changed=true` |
| Refused | `login.failure`, with a reason code, the configured `issuer`, and `subject` once the ID token is verified |
| Provider ended sessions | `session.revoked` for each session, actor system, reason `provider_logout`, metadata `issuer` and `subject`, as the target is the session and names no person |
| Reconciliation removed roles | `account.updated`, actor system |

The store accepts only known metadata keys and at most 64 characters of a narrow alphabet. `issuer` and `subject` become
new keys with their own rule (printable ASCII, at most 512 and 255 characters), since a subject such as
`auth0|5f7c…` does not fit the general one. The audit database checks the key names and the length too, so
its layout version goes up. As for passwords, the intent is recorded before the session exists.

The store merges repeated login failures from one source into one record and keeps the first one's metadata, which would
hide other people and reasons. A failure with an `issuer` therefore merges only with one of the same issuer, subject and
reason code, and never with a password failure. Password failures merge as they do today.

New reason codes: `provider_unreachable`, `provider_refused` (an error in the authorization response or from the token
endpoint), `token_invalid`, `token_expired`, `no_mapped_role`, `standby_account`. `account_disabled` and `rate_limited`
exist. A callback without a valid attempt, or with one begun under other settings, is not recorded: anyone can send the
first, and the second is nobody's failure. Nor is a browser that leaves while the provider is silent. A start that
fails is recorded like a callback.

`provider_unreachable` is any failure to get the metadata or the keys, whatever is wrong with them, and for the token
and UserInfo endpoints a connection that fails, an answer cut short or a 5xx status. It is also a client secret that a
restore left unresolved, for which the provider is not asked; the engine's log says so. The endpoints' other error
statuses, and an OAuth error in a 2xx answer, are `provider_refused`. An answer that says success and is not what it
should be is `token_invalid`, as is missing groups with no UserInfo endpoint to ask.

### Messages

Before sign-in a person sees one of five localized texts, and the address bar carries only the code:

| Code | Text (English) | When |
| --- | --- | --- |
| `failed` | Single sign-on failed. Try again, or use a password. | Any refusal not listed |
| `expired` | This sign-in expired. Start again. | No valid attempt |
| `unavailable` | The single sign-on service cannot be reached. Use a password. | Provider or relay unreachable |
| `noAccess` | Your account has no access to this device. Ask its administrator. | No mapped role, or disabled |
| `standby` | This device is on standby. Sign in on the active one first, or use a password. | Section 5 |

`noAccess` and `standby` appear only after the provider has authenticated the person, so they tell a stranger nothing.
They do not distinguish a disabled account from a missing group. The page maps the code to a catalog key, and treats an
unknown code as `failed`, so the URL cannot inject text.

**Nothing secret in errors.** go-oidc and x/oauth2 put response bodies in their errors, and a token endpoint's body can
hold a token. The engine never logs, returns or records such an error. It maps it to a reason code and logs the step,
the host and the HTTP status. The client secret, the state, nonce, verifier and the attempt cookie are each a
`secret.SecretValue`, converted only where they enter the library, the cookie or a comparison; those call sites join the
list in `internal/secretcheck`.

### Rate limits

A failed callback counts against its source in the existing limiter (five failures in 15 minutes, then the growing
backoff), apart from password sign-in. Separate keys alone would not do, because the limiter also caps the rows of all
sources together and refuses everyone while they are full. So `source_limits` gets bucket kinds for single sign-on,
each side counts only its own kinds against the cap, and `limiter_overload` gets a flag for single sign-on. Nothing
that happens to single sign-on can make the limiter refuse a password.

Counted: a response or token the checks refuse, an error the provider sends the person back with, and a code it
rejects. Not counted: a callback without a valid
attempt, since a hostile page could send those from the victim's browser; an unreachable provider; and a person without
access, whom the provider authenticated.

Starting an attempt costs the provider nothing once its metadata is cached. While the provider is down, concurrent
starts share one discovery request.

Logout tokens that fail verification count in the single sign-on kinds too, and a source over its limit is refused
before its token is looked at. Not counted: a request without exactly one `logout_token`, and an unreachable provider.
Nor is a request with an `Origin` header, so a hostile page cannot spend a visitor's limit by having their browser send
junk tokens: browsers put an `Origin`, `null` at least, on every form another site posts. Whoever shares the provider's
source (its IPv4 address or IPv6 /64, so also a proxy or NAT in front of both) can keep its logouts from being heard for
as long as they go on failing.

**Waiting requests.** andaru-web has 64 connections to the engine, and a request that waits for the provider holds one.
So the engine lets at most 8 requests wait for the provider at once: starts, callbacks and logouts together. Above
that it answers at once, `unavailable` to a person and `400` to a logout, and the rest stay free for passwords.

## 9. Web interface

**Sign-in page.** The login and password form stays as it is. When the section exists, a "Sign in with single sign-on"
button follows it. Nothing on the page depends on the provider: if it is down, the button reports `unavailable` after at
most 10 seconds and the form works. While the provider's metadata is cached, the engine does not notice: the browser
goes to the provider and shows its own connection error, and the person comes back to the password form. The engine does
not probe the provider in the background.

**System > Users** gets two tabs:

- **Users.** The existing table. A provider account carries a "Single sign-on" badge. Its dialog shows the issuer, the
  subject and the roles read-only, with the enabled switch. The password action is absent, the dialog says that the
  account has no password and no API tokens, and deleting it warns that the person can come back.
- **Single sign-on.** The settings form: issuer, client ID, secret, and the table of groups and roles. Scopes, groups
  claim and CA certificate are in a collapsed "Advanced" part with their defaults. Below it, "Register at your
  provider" lists the redirect URIs and the back-channel logout URL with copy buttons. Mapping a group to Administrator
  shows a warning. Without both `configuration.write` and `users.manage` the form is read-only.

There is no "test connection" button. An administrator tests by signing in from a private window: the audit record
shows the reason code, and the engine's log names the step that failed.

**System > Tokens.** For a provider account, its own or one chosen as the owner, the "Create token" button is absent and
a text takes its place: "Accounts that use single sign-on cannot have API tokens. Use a service account."

**Password prompts.** Where a password is required, a provider account sees that a local account is needed. Its own
"Change password" entry is hidden.

The session response and the users list say whether an account is a provider account, which these screens go by.

Every text is a catalog key. Issuer, subject, group and role values are shown as text and tolerated when empty.

## 10. Dependencies

State on 2026-12-15, from the Go module proxy, the GitHub API, [OSV](https://osv.dev) and the modules' source:

| Candidate | State | Assessment |
| --- | --- | --- |
| [coreos/go-oidc](https://github.com/coreos/go-oidc) v3.22.0 | Released 2026-12-03, five releases in 2026. About 2,400 lines without tests. No `unsafe`, no OSV entry. Needs go-jose and x/oauth2 (it asks for v0.36.0). | **Recommended** |
| [golang.org/x/oauth2](https://pkg.go.dev/golang.org/x/oauth2) v0.38.0 | Released 2026-11-06 by the Go team. No `unsafe`. Its `go.mod` names `cloud.google.com/go/compute/metadata`, which only its Google packages import. | Needed by go-oidc; v0.38.0 is our choice |
| [go-jose/go-jose](https://github.com/go-jose/go-jose) v4.1.9 | Released 2026-11-05. About 12,100 lines, no dependencies, no `unsafe`. | Needed by go-oidc; pin v4.1.9 |
| [zitadel/oidc](https://github.com/zitadel/oidc) v3.55.1 | Maintained. About 20,600 lines, with a router, OpenTelemetry and more. | Rejected: mostly a provider implementation |
| [golang-jwt/jwt](https://github.com/golang-jwt/jwt) v5.4.0 | Maintained. About 2,800 lines, no dependencies. | Rejected: no discovery or JWKS, so key handling would be ours |
| Standard library only | `crypto` has the primitives, but no JOSE. | Rejected, below |

**Recommendation: go-oidc v3.22.0 with x/oauth2 v0.38.0 and go-jose v4.1.9.** The standard library would mean writing
JWS parsing, JWK decoding, algorithm selection and key rotation ourselves. That is the code where JWT
vulnerabilities live ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html)), and its users would be our only
testers. go-oidc also brings logout token verification and accepts our `http.Client` and clock.

go-jose had several advisories in 2026, all fixed by v4.1.6 (GO-2026-6810, denial of service by an RSA key).
go-oidc v3.22.0 asks for v4.1.8, so Andaru pins v4.1.9 itself. Most are denial of service through input the provider
controls, which the size limits of section 2 also bound. CI runs no vulnerability scan today, so these three modules
need their updates followed like any other dependency's.

Limits found in go-oidc's source, which the engine covers: it does not check the nonce, `azp` or extra audiences; it
accepts Google's scheme-less issuer; its key set never expires; it
reads response bodies without a limit; and its errors contain response bodies.

## 11. Tests

Deterministic, with no network but the loopback and no real clock:

- **Fake provider.** A small test package runs an `httptest` TLS server with discovery, JWKS, token and UserInfo
  endpoints and keys generated in the test. Each test changes one thing: a claim, the algorithm, the key, a status. It
  checks PKCE and the client's authentication itself, as a provider would.
- **Token checks.** A table with one wrong case per row of section 2, including `none`, HMAC with the client secret, an
  extra audience, a wrong `azp`, Google's scheme-less issuer and a control character in `sub`. Each must fail with its
  reason code, so a test cannot pass for another row's reason. With an injected clock, both sides of each time limit:
  `exp` now and `nbf` in exactly 5 minutes pass, and one second beyond either fails.
- **Flow.** State of another attempt, a missing cookie, a used attempt, an attempt past its life, changed settings,
  attempt limits, key rotation, metadata and keys replaced after an hour, an issuer with a final slash, and a provider
  that never answers (the test cancels the request; nothing waits for a duration).
- **UserInfo.** Groups missing and the request failing: refused. Only the name missing, with no endpoint, a failing one
  or another `sub`: signed in with the fallback login.
- **Save against sign-in.** A callback held just before its last step while the mapping is saved is refused, and a save
  that begins during the last step reconciles after it. The test steps both through hooks.
- **Limits.** The single sign-on rows and flag full: a password from a new source still signs in. Eight requests waiting
  on the provider: the ninth gets `unavailable` while they wait, and a password signs in.
- **Audit.** Failures from one source with different subjects or reasons stay apart, equal ones merge, and none merges
  with a password failure.
- **Accounts.** Every row of the tables of section 4; `admin` and taken logins, the fallback's included;
  a `name` the store refuses; the last local administrator with
  provider Administrators present; a password, the login `admin` or a service kind on a provider account, through each
  of create, update, restore and import. A preview never offers a provider account as the recovery administrator, and
  a restore that names one is refused.
- **API tokens.** Creating one for a provider account is refused to the person, to an administrator and to root, and
  leaves the store unchanged. So is a restore with such a token, of both documents or of the credentials alone, and an
  import that marks a local account holding a token as a provider account. Service accounts still get tokens. A restore
  of the users alone succeeds and leaves no token.
- **Password asked again.** Each operation of section 4 is refused to a provider Administrator's session.
- **Standby.** Each case of section 5, asserting that the identity revision did not move.
- **Relay.** A peer that is not root, a method other than `CONNECT`, and a TLS server with the wrong certificate, which
  must fail in the engine.
- **Secrets.** A token endpoint that echoes the client secret and a token in its error: neither appears in the logs,
  the answer or the audit record.
- **Back-channel logout.** Tokens with `sid` only, `sub` only and both end exactly the sessions of section 7; one that
  matches nothing gets `200`, an invalid one `400`. One wrong case per check, an ID token among them. Sessions of other
  accounts, other issuers and local accounts stay. An open stream closes. Failures limit single sign-on and not
  passwords, and the ninth waiting request gets `400`. With an `Origin`, a valid token ends nothing and a bad one counts
  nothing. On a standby the identity revision does not move. andaru-web passes the route on without an `Origin`, and no
  other.
- **Web interface.** Each code and an unknown one, the button with and without the section, the return path with an
  outside address, provider accounts' dialogs, and the Tokens screen of a provider account: no button and the reason,
  as its own and as a chosen owner.

In the lab, before the last pull request closes the issue: one sign-in and one back-channel logout with Authentik and
VoidAuth, a sign-in with Authelia (UserInfo), and the cookies of section 2 in Firefox, Chromium and Safari. VoidAuth's
logout needs an Andaru at an address it sends to (section 7).

## 12. Implementation order

Each pull request leaves main working. Until the fourth, nothing can sign in through a provider.

1. **Provider accounts in the identity store.** The table, the rules of section 4, lookup and creation, roles,
   `users.json`, restore and sync. The whole-store check, and the API's refusal of the edits and API tokens of
   section 4. The recovery administrator of section 6.
2. **The relay.** The CONNECT service in andaru-outbound, its socket and unit changes, and the engine's HTTP client with
   its limits.
3. **Settings.** The `oidc` section, its validation, who may change it, sync, and reconciliation
   under the authorization lock.
4. **Sign-in.** The dependencies, attempts, the three routes, token checks, the standby rule, audit and limits, with
   the fake provider.
5. **Web interface.** The sign-in button and messages, the settings tab, the Users and Tokens screens and the password
   prompts, with screenshots.
6. **Back-channel logout.** The route, `provider_sid`, the URL on the settings page, and the user documentation.

The `sessions` column comes with the sixth, as it is the first to use it; each layout change replaces the last without
a migration.
