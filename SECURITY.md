# Security Policy

## Reporting a vulnerability

Please report a vulnerability in private, not in a public issue or pull request:

1. Open [Security › Advisories](https://github.com/andaru-project/andaru/security/advisories) of this repository.
2. Click **Report a vulnerability**.

Only you and the maintainers can read the report, and it is the place where we answer.

If you cannot use GitHub, email [security@andaru.io](mailto:security@andaru.io).

Please include:

- what an attacker can do, and what they need for it: a place on the LAN or the WAN, an account, an add-on
- the steps to reproduce it
- the Andaru version, and whether it is the appliance or standalone Netplane
- your configuration as far as it matters, **without passwords, keys or tokens**

### Response timeline

- We will acknowledge receipt of your report **within 48 hours**.
- We aim to provide an initial assessment **within 7 days**.
- We will work with you to understand and resolve the issue as quickly as possible.
- Once a fix is ready, we will coordinate a disclosure timeline with you.

We publish the vulnerability once a release has the fix, and name you if you want that.

## Supported versions

Andaru has only prereleases so far, now alphas. A fix goes into the next alpha, and older ones get none. To have every
fix, move to the newest alpha, but first read the [release notes](https://github.com/andaru-project/andaru/releases) of
every alpha since yours: some need a new installation instead of an update. Nightly builds get a fix with the next
build, and add-ons get theirs through the add-on catalog.

## Scope

In scope is what the Andaru project builds and publishes:

- the Andaru image and its install ISO, with the way Andaru configures the software in them
- the engine, the web interface, the API, the command line and the installer
- Netplane, in the appliance and standalone
- the [add-on catalog](https://github.com/andaru-project/addons) (report it here too), and the sandbox that add-ons run in
- how releases are built, signed and updated

Not in scope is a fault in software that Andaru only ships or runs; please report it to that project:

- packages of Fedora and Fedora CoreOS
- pfBlockerNG itself, which has [its own policy](https://github.com/pfBlockerNG/pfBlockerNG/security/policy)
- the applications in add-ons' containers
- blocklists and other data from third parties

Report it here all the same if it can be used only because of the way Andaru sets that software up, if the fix exists
but Andaru's newest build does not have it, or if you are not sure whose it is.
