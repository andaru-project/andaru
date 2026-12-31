# Single sign-on

People can sign in to Andaru's web interface through an OpenID Connect provider, such as Authentik, VoidAuth or
Authelia. Their groups at the provider decide their roles in Andaru. Signing in with a local password keeps working,
whatever state the provider is in.

The settings are on **System › Users**, in the **SSO** (single sign-on) tab. Seeing them takes the capabilities
`users.read` and `configuration.read`; changing them takes `configuration.write` and `users.manage` as well. They take
effect as soon as they are saved, without an apply.

## Before you start

- **A provider reached over `https`**, at a name that resolves both on the Andaru device and in people's browsers. A
  provider on your own network works like any other. If a private authority issued its certificate, have that
  authority's certificate at hand, in PEM form.
- **Asymmetric signatures.** The provider must sign its tokens with an RSA, ECDSA or EdDSA key. Andaru refuses tokens
  signed with the client secret (HS256), and encrypted ones.
- **A local administrator.** Keep at least one local account with the role Administrator, and its password. Andaru
  refuses to remove the last one. It is the way in when the provider is down, and some operations need it (see "What
  needs a local account").
- **Correct time** on the Andaru device. With a clock that runs ahead, every token looks expired.

## Set up

1. Open **System › Users**, then **SSO**. **Register at your provider** lists the redirect URIs, such as
   `https://192.0.2.1:8443/api/v1/session/oidc/callback`.
2. At the provider, create a confidential client (one with a secret) for Andaru:
   - Register each redirect URI exactly as the page shows it. There is one for each static IPv4 address of the
     management segment. If people also open Andaru at the address of a management zone, such as a VPN add-on's tunnel,
     open Andaru there: the page then lists that address too. Andaru's web interface is reached by IP address, and
     refuses requests for a DNS name.
   - Allow the authorization code flow. Andaru always uses PKCE with the method `S256`, so the provider may require it.
   - Allow the scopes `openid`, `profile` and `groups`.
   - Optionally, enter the back-channel logout URL (see "Sign-out at the provider").
3. At the provider, create the groups that are to have access, such as `network-admins`, and add people to them.
4. In Andaru, choose **Set up single sign-on** and enter the provider's **Issuer**, the **Client ID** and the **Client
   secret**. The issuer must be exactly what the provider calls itself: a slash at the end counts.
5. Under **Who gets access**, enter each group and choose its role. Group names are compared exactly, upper and lower
   case included. Someone in several groups gets all their roles. Someone in none of them cannot sign in.
6. If the provider's certificate comes from a private authority, paste that authority's certificate under **Advanced**.
   It is then trusted for the provider instead of the public authorities. **Advanced** also holds the scopes, and the
   name of the claim that lists the groups.
7. Choose **Save**. A save does not contact the provider, so test it: open Andaru in a private browser window and
   choose **Sign in with single sign-on**.

Everyone in a group mapped to Administrator has full control of the device, so whoever manages that group at the
provider decides who that is.

### Authentik

As documented for version 2026.11
([create a provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/create-oauth2-provider/),
[OAuth 2.0 provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/),
[logout](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/frontchannel_and_backchannel_logout/)):

- Under **Applications › Applications**, choose **New Application**, with the provider type **OAuth2/OIDC**.
- Select a **Signing Key**. Without one, Authentik signs with the client secret, which Andaru refuses. Select no
  encryption key.
- The issuer is `https://<authentik>/application/o/<application slug>/`, with the slash at the end, in Authentik's
  default issuer mode, where each provider has its own.
- The scope `profile` carries the groups, so Andaru's default settings work.
- For back-channel logout, enter the URL as the **Logout URI** and choose **Back-channel** as the **Logout Method**.
  Authentik labels this feature a preview.

### VoidAuth

As documented for version 1.19 ([OIDC apps](https://voidauth.app/#/OIDC-Setup),
[security groups](https://voidauth.app/#/Security-Groups)):

- Create an app on the admin **OIDC** page. Keep the **Auth Method** at its default, Client Secret Basic, and the
  response type `code`.
- The panel at the top of that page shows the issuer, which is VoidAuth's own address followed by `/oidc`.
- The scope `groups` carries the groups, so Andaru's default settings work. The app's own **Groups** setting limits who
  may use the app at all.
- **Back-channel logout does not work when Andaru is at a private address,** which is the usual case. As of version
  1.19.4, VoidAuth refuses to send logouts to private and other special-use addresses (such as `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and IPv6 unique local addresses), and has no setting for it. Leave
  the URL out: sessions then end at their usual limits, or when you disable the account in Andaru. Everything else works.
- Only if Andaru answers at a public address, enter the URL as the **Backchannel Logout URL**. VoidAuth names only the
  person and not the session, so a logout there ends all of that person's sessions in Andaru.

### Authelia

As documented for version 4.39
([clients](https://www.authelia.com/configuration/identity-providers/openid-connect/clients/),
[claims](https://www.authelia.com/integration/openid-connect/openid-connect-1.0-claims/)):

- Add a client under `identity_providers.oidc.clients`:

  ```yaml
  - client_id: 'andaru'
    client_name: 'Andaru'
    client_secret: '$pbkdf2-sha512$…' # the digest; Andaru gets the secret itself
    redirect_uris:
      - 'https://192.0.2.1:8443/api/v1/session/oidc/callback'
    scopes: ['openid', 'profile', 'groups']
    require_pkce: true
    pkce_challenge_method: 'S256'
  ```

- The issuer is Authelia's root address, such as `https://auth.example.com`.
- Authelia gives the groups in its UserInfo answer by default. Andaru asks for it, so no claims policy is needed.
- Authelia does not support back-channel logout yet. Leave that URL out; everything else works.

## Accounts and roles

The first sign-in creates an account in Andaru for the person, marked **SSO** in the list of users. Andaru
recognizes people by the issuer and the identifier the provider gives them, never by name or email address, so a local
account with the same login stays a separate account. If the login is taken, the new account gets a number, such as
`casey-2`.

Each sign-in gives the account exactly the roles of the person's current groups. You cannot edit its roles, login or
display name in Andaru, but you can disable, enable or delete it. Someone whose account you delete gets a new one at
their next sign-in if one of their groups still has a role. To keep a person out, disable the account.

Changing the mapping does not look anyone's groups up again, so its effect on people who are signed in depends on the
roles it still names:

- A role that no group has any more is taken from every account of the provider at once, and the sessions of those
  accounts end.
- If another group still has the role, removing a group takes nothing away yet. Its members keep the role, and their
  sessions, until they sign in again or the session ends by itself.
- A new role arrives at the next sign-in.

To end one person's access at once, disable their account. Turning single sign-on off, or changing the issuer, takes all
roles from the accounts of the previous provider at once.

### What needs a local account

An account of the provider has no password in Andaru and cannot have one, so the operations that ask for the password
again are for local accounts only, even when the person is an Administrator:

- Exporting configuration secrets or user credentials in a backup, and restoring a backup.
- In settings sync, the steps that ask for the password: generating and downloading the identity, enabling sync,
  restoring from or joining a repository, accepting a pending import or keeping the node's own settings instead,
  confirming a replaced history, changing the role or the allowed signers, and starting a new history.
- A factory reset.
- Setting another account's password.
- Creating an API token with every capability.

Accounts of the provider cannot have API tokens either. Use a service account for automation.

## When access is removed at the provider

Andaru learns the state of a person's groups only when they sign in. After you remove someone at the provider, they
cannot sign in again, but a session they already have goes on until it ends by itself: after 30 minutes without
activity, 12 hours after the sign-in at the latest, or when the firewall's clock is set back. To end it at once,
disable the account in Andaru, or let the provider tell Andaru, as follows.

### Sign-out at the provider

With *back-channel logout*, the provider tells Andaru when it signs someone out, and Andaru ends that person's
sessions. It is optional, and needs the following:

- **The URL.** Enter the **Back-channel logout URL** of the **SSO** tab, such as
  `https://192.0.2.1:8443/api/v1/session/oidc/logout`, in the client's settings at the provider. A provider takes one
  such URL. Any IP address Andaru's web interface answers at works; a DNS name does not.
- **Reachability.** The provider itself, not the browser, must be able to open that URL. If you limited management
  access (**Network › Interfaces**, **Allowed management sources**), include the provider's address. A provider that runs
  as an Andaru add-on also needs `hostAccess` to TCP port 8443 in its manifest.
- **A trusted certificate.** The provider must trust the certificate Andaru's web interface serves, and the certificate
  must be valid for the IP address in the URL. The built-in certificate names every address the web interface answers
  at, but is self-signed: add it to the certificates the provider trusts, and again if Andaru renews it because an
  address was added. Or choose another **HTTPS certificate** in the management access settings, one that a trusted
  authority issued and that names that IP address, not only a DNS name.

Which sessions end depends on what the provider names: one sign-in, or the person, which ends all their sessions in
Andaru. Sessions of local accounts never end this way. Each session ended is in the audit log as `session.revoked`, with
the reason `provider_logout`.

What counts as a sign-out is the provider's decision. Taking someone out of a group usually is not one, so disable the
account in Andaru if the change must take effect at once.

## Two nodes

With [settings sync](settings-sync.md), both nodes share the single sign-on settings and the accounts of the people who
have signed in.

- Register the redirect URIs of both nodes. Each node's page lists its own.
- The standby creates and changes no account. People who have already signed in to the active node, and whose roles have
  not changed, can sign in to the standby too. Everyone else is asked to sign in on the active node first.
- A provider takes one back-channel logout URL, so only the node it names learns of sign-outs. It ends its own sessions,
  as active node or as standby. Sessions on the other node last until their usual limits.

## When the provider is down

People with a running session keep it. Nobody can sign in through the provider: the button reports that the single
sign-on service cannot be reached, or the browser shows its own connection error. Sign in with a local account and its
password, which does not depend on the provider in any way.

## If a sign-in fails

The sign-in page gives a general reason only. Sign in with a local account and look at:

- **System › Audit**: the failed sign-in, with one of these reasons.

  | Reason | Meaning |
  | --- | --- |
  | `provider_unreachable` | The provider did not answer, its certificate is not trusted, or it names another issuer |
  | `provider_refused` | The provider refused the request, often because of a wrong client secret |
  | `token_invalid` | The provider's token did not pass a check, such as its signature, or it lacks the groups and the provider's UserInfo endpoint is missing or gave an unusable answer |
  | `token_expired` | The token had expired: check the clock |
  | `no_mapped_role` | None of the person's groups has a role here, or the provider's groups claim is missing or is not a list of names |
  | `account_disabled` | The account is disabled in Andaru |
  | `standby_account` | This node is the standby, and the account is new or its roles changed |
  | `trial_account` | The account is new or its roles changed, and Andaru is checking an update, or cannot tell whether it is. In the first case, try again in a few minutes. In the second, the web interface shows a banner that says so |
  | `rate_limited` | Too many failed attempts from this address. Passwords are not affected |

- **System › Logs**, source **Andaru**: the step that failed, and why a sign-out from the provider was refused.

If the provider shows an error about the redirect URI, the address you opened Andaru at is not registered there.
