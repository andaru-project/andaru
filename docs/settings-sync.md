# Settings sync

Andaru can back up its settings to a Git repository. After each saved version, the node commits the settings to a
local repository, signs the commit with its own SSH key, and pushes it to the repository over SSH. Secret values are
encrypted before they are committed; everything else is plain JSON, so the history reads as a log of every change.

This version backs up one node. It never pulls from the repository: the only read is a restore. The settings live on
**System › Backups**, in the **Settings repository** panel.

## What the repository holds

```
shared/manifest.json
shared/config.json
shared/secrets.json
shared/users.json
shared/user-credentials.json
nodes/<node>/manifest.json
nodes/<node>/config.json
nodes/<node>/secrets.json
```

Each secret value is written as `ENC[age:…]`, encrypted to the node's sync identity, so changing one secret changes
one line. Each commit's message names what changed and ends with a trailer naming the saved version, such as
`Andaru-Saved-Version: 41`. The node pushes to the `main` branch, fast-forward only.

## Before you start

- **An empty, private repository** reachable over SSH. Settings sync refuses a repository that already holds commits;
  to bring an existing repository's settings onto a node, restore from it instead (below).
- **Deploy keys allowed.** The node pushes with a deploy key that has write access. GitHub organizations can turn
  deploy keys off (**Organization settings › Member privileges › Deploy keys**); while they are off, GitHub refuses to
  add the key with "Deploy keys are disabled for this repository". Turn them on, or use a repository under a personal
  account.
- **The capabilities** `backups.create` and `backups.exportSecrets`, and your account password.

## Set up

1. Enter the **Repository URL**, such as `git@github.com:example/firewall-settings.git`, and the **Node name**, which
   names this node's folder under `nodes/`. Choose **Save and probe**.
2. The panel shows the SSH host key the server offered. Compare its fingerprint with the one your Git host publishes
   (GitHub lists its fingerprints in its documentation), then choose **Confirm host key**. Every push checks the server
   against it.
3. Choose **Generate identity**. This creates the node's sync identity, which encrypts the secret values, and its deploy
   and signing keys.
4. Enter a passphrase and choose **Download identity file**. Sync cannot be enabled until the identity file has been
   downloaded.
5. Add the **Deploy key** to the repository with write access.
6. Choose **Enable settings sync**. The node commits and pushes the current settings at once, and every saved version
   after that.

The panel then shows the last commit and the last push.

## Keep these safe

- **The identity file and its passphrase.** Once every node is lost, they are the only way to read the secret values in
  the repository. Store them apart from the node, such as in a password manager.
- **The signing key** (its public half, shown in the panel). A restore asks which keys may have signed the repository's
  commits; without this key, you cannot verify the commits this node pushed. Keep a copy with the identity file.

The deploy key needs no copy. A restored node generates a new one.

## Protect the repository

A restore checks every commit's signature itself, against the allowed signers you enter. It restores only a head
commit signed by an allowed signer, and warns about earlier commits that fail the checks (below). The repository
should still refuse anything else, so that nobody can rewrite it without your knowing:

- **Let only the nodes push to `main`.** Give write access to no one but the deploy keys and the administrators who
  need it, and block force pushes and branch deletion.
  - On GitHub, add a ruleset for `main` that blocks force pushes and deletion and restricts updates, with **Deploy
    keys** on its bypass list. Rulesets on private repositories need a paid plan.
  - GitHub's **Require signed commits** rule does not work here. GitHub verifies a signature against the keys of
    its user accounts, not against Andaru's signers, so it marks every node commit "Unverified" and refuses the push.
- **On a server you run, accept signed commits only.** A `pre-receive` hook can check each pushed commit against the
  same allowed signers file a restore uses:

  ```sh
  #!/bin/sh
  # pre-receive: refuse any commit not signed by a key in the allowed signers file.
  signers=/srv/git/allowed_signers
  zero=0000000000000000000000000000000000000000
  while read -r old new ref; do
    [ "$new" = "$zero" ] && { echo "deleting $ref is not allowed"; exit 1; }
    if [ "$old" = "$zero" ]; then range=$new; else range=$old..$new; fi
    for commit in $(git rev-list "$range"); do
      git -c gpg.ssh.allowedSignersFile="$signers" verify-commit "$commit" >/dev/null 2>&1 ||
        { echo "commit $commit is not signed by an allowed signer"; exit 1; }
    done
  done
  ```

  The file holds one signer per line, such as `node:firewall-1 ssh-ed25519 AAAA…` (the node's signing key).

## When a push fails

- **The repository cannot be reached.** The node raises the notification "The settings repository cannot be reached",
  keeps its commits, and keeps trying. Settings keep saving. Once the repository can be reached again, the next push
  sends every waiting commit, and the notification clears.
- **The repository refused the push.** The node raises the notification "The settings repository refused a push". The
  repository holds commits this node does not have, such as one pushed from a clone, or a rule refused the node's
  commit. Backups stop until the repository is fixed, because this version does not pull. The node keeps its commits.

  If a rule refused the push, change the rule. Otherwise, put `main` back on the newest commit this node pushed: in a
  clone, find it with `git log` (the commits after it are the ones the node does not have), then run
  `git push --force origin <commit>:main`. The node does not retry a refused push on its own: its next saved version
  pushes every commit it holds.

## Restore from the repository

A restore replaces a node's settings, secrets and users with the repository's shared settings and one node's folder,
then enables sync on it. Use it to rebuild a lost node, such as after reinstalling it.

It needs the capabilities `backups.restore` and `backups.exportSecrets`, the identity file and its passphrase, and the
lost node's signing key.

1. On the new node, enter the **Repository URL** and the **Node name** of the folder to restore. Choose **Save and
   probe**, confirm the host key, and add the new node's **Deploy key** to the repository.
2. Under **Restore from the repository**, enter the **Allowed signers**, one per line: `node:<name>` or
   `admin:<label>`, then an SSH public key. Enter at least the lost node's signing key, such as
   `node:firewall-1 ssh-ed25519 AAAA…`. They are kept after the restore.
3. Choose **Fetch**. The node fetches the repository and verifies its head. Check the commit, signer and date it
   shows, and continue only if you expect them.
4. Choose the **Identity file**, and enter its passphrase and your account password. Choose **Preview restore** to see
   what changes.
5. Choose **Restore and enable sync**.

The restored node signs with a new key of its own, under the same `node:<name>` principal. Keep a copy of its signing
key, as at setup.

### "Earlier commits failed their checks"

The head that is restored passed every check. The warning means that commits below it did not: they are unsigned,
signed by a key that is not an allowed signer, or change files their signer may not change. The preview lists the
first 20, and the restore raises a notification.

A commit signed by an earlier key of the same node, such as one replaced by an earlier restore, fails this way too.
Add that key to the allowed signers if you have it. Otherwise, look at each listed commit in the repository. If you
did not expect it, someone changed the repository without a node's key: protect the repository (above), and check
the head's settings before you rely on them.
