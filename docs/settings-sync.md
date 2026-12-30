# Settings sync

Andaru can back up its settings to a Git repository. After each saved version, and each change to the users, the
node commits the settings to a local repository, signs the commit with its own SSH key, and pushes it to the
repository over SSH. Secret values are encrypted before they are committed; everything else is plain JSON, so the
history reads as a log of every change.

A node also pulls the repository every 5 minutes and verifies what it finds (see "Pulling"). Two nodes can share one
repository: an active node, which runs the network, and a standby, which holds the same shared settings and can take
over (see "Two nodes"). A change to the shared settings made on one node waits on the other until an administrator
accepts it there. The settings live on **System › Backups**, in the **Settings repository** panel.

## What the repository holds

```
shared/manifest.json
shared/config.json
shared/secrets.json
shared/users.json
shared/user-credentials.json
shared/netplane.json          (only when you include the devices)
nodes/<node>/manifest.json
nodes/<node>/config.json
nodes/<node>/secrets.json
```

Each secret value is written as `ENC[age:…]` on a line of its own, encrypted to the node's sync identity, so changing
one secret changes one line. Each commit's message names what changed and ends with a trailer naming the saved
version, such as `Andaru-Saved-Version: 41`. The node pushes to the `main` branch, fast-forward only.

A restore or join (below) fetches the whole history as one Git bundle of at most 256 MiB, and refuses a larger one, naming
the cause. Unchanged secrets keep their ciphertext, so a history reaches that size only after a very large number of
saved versions.

`shared/netplane.json` holds the devices under **Network › Devices** and the credentials Andaru reads them with. It is
there only when you choose so (see "Netplane devices").

## Before you start

- **An empty, private repository** reachable over SSH, whose server offers an ed25519 host key (GitHub, GitLab and
  current OpenSSH servers do). Empty means it has no `main` branch: create it without a README. To bring an existing
  repository's settings onto a node, restore from it or join it instead (below). A node that has made no commit yet
  refuses to enable sync on a repository that is not empty.
- **Deploy keys allowed.** The node pushes with a deploy key that needs write access. GitHub organizations can turn
  deploy keys off (**Organization settings › Member privileges › Deploy keys**); while they are off, GitHub refuses to
  add the key with "Deploy keys are disabled for this repository". Turn them on, or use a repository under a personal
  account.
- **An account** (not an API token) with the capabilities `backups.create` and `backups.exportSecrets`, and its
  password. Generating the identity, downloading it and enabling sync each ask for the password again.

## Set up

1. Enter the **Repository URL**, such as `git@github.com:example/firewall-settings.git`, and the **Node name**, which
   names this node's folder under `nodes/`. Choose **Save and probe**. The panel now shows the node's **Deploy key**
   and **Signing key**.
2. Add the **Deploy key** to the repository, with write access. If the server runs a `pre-receive` hook that checks
   signers, add the **Signing key** to its allowed signers too: it refuses the node's pushes until then.
3. The panel shows the SSH host key the server offered. Compare its fingerprint with the one your Git host publishes
   (GitHub lists its fingerprints in its documentation), then choose **Confirm host key**. Every push checks the server
   against it. The node then probes the repository with the deploy key; if the probe fails because the key was not
   added yet, add it and choose **Probe again**.
4. Enter your account password and choose **Generate identity**. This creates the sync identity that encrypts the
   secret values.
5. Enter a passphrase of at least 12 characters twice and your account password, and choose **Download identity
   file**. Sync cannot be enabled until the identity file has been downloaded. Generating a new identity means
   downloading its file again.
6. Enter your account password and choose **Enable settings sync**. The node commits and pushes the current settings
   at once, and every change after that.

The panel then shows the last commit and the last push.

## Keep these safe

- **The identity file and its passphrase.** Once every node is lost, they are the only way to read the secret values in
  the repository. Store them apart from the node, such as in a password manager. A restore installs the same identity,
  so they stay valid after it.
- **The signing key** (its public half, shown in the panel). A restore asks which keys may have signed the repository's
  commits; without this key, you cannot verify the commits this node pushed. Keep a copy with the identity file, and
  keep the copy current: a restored node has a new one.

The deploy key needs no copy. A restored node generates a new one.

While Andaru checks an update, for some minutes after the restart into it, the node commits, pushes and fetches nothing:
if the update fails, the box goes back to the settings from before it.

## Role and allowed signers

The panel shows two settings that matter once a second node shares the repository. Each is local to the node: it is
never committed, exported or restored.

- **Role of this node:** **Active** (the default) or **Standby**. Only an active node sends dynamic DNS updates and
  places ACME orders, so two nodes never update the same DNS name or order the same certificate. A standby still saves,
  commits and pushes its settings, but it accepts no apply by an account or API token. Switching a node to standby
  applies its standby configuration (see "Two nodes"): its management access on its standby address only, with a default
  route through its standby gateway, and none of the shared DHCP servers, router advertisements, virtual addresses,
  uplinks, VPN tunnels or add-ons. Confirm that apply before its deadline, as any apply, from the standby address: if it
  is rolled back, or fails, the node goes back to the configuration it had, and to the role it had unless that configuration is a standby one. Applying the standby
  configuration again on a standby, such as after its address changed, works the same way. To take over, switch the node
  to active, then apply. A standby fetches only the alias feeds its applied configuration uses, and still installs
  renewed certificates for the services it runs, so its own web interface keeps a valid certificate. Neither switch is
  made while an apply awaits confirmation: confirm it or roll it back first. Changing the role takes your account
  password and the capability `backups.create`, a switch to standby also `configuration.apply`, and is audited. It works
  with sync disabled. At the console, root switches the role with `andaru ctl sync role active` or `andaru ctl sync role
  standby`, and confirms the standby configuration with `andaru ctl applies confirm <apply>`. Before switching a node to
  active, switch the active node to standby or stop it: a DDNS update, ACME order or alias fetch the other node already
  started still finishes. `andaru ctl apply network`, run as root at the console, is not refused on a standby. A node
  whose role cannot be read acts as a standby and its role cannot be changed from the web interface; root at the console
  repairs it by fixing or removing `/var/lib/andaru/engine/sync/settings.json`.
- **Allowed signers:** the SSH keys whose commits this node accepts from the repository, each with its principal,
  `node:<name>` for a node or `admin:<label>` for a person. Enabling sync adds this node's own signing key as
  `node:<name>`, and it cannot be removed while sync is enabled. Changing the list takes your account password and
  the capabilities `backups.create` and `backups.exportSecrets`, since a signer can change secrets, and is audited.
  A restore asks for its own list and keeps it, plus the restored node's new key.

## Netplane devices

**Upgrade every node that shares the repository before you include the devices.** A version of Andaru that does not know
their file, `shared/netplane.json`, cannot accept a commit that holds it. If you choose **Keep this node's settings** on
such a node instead, its commit removes the file, and the devices are left out for every node.

The repository leaves out the devices under **Network › Devices** until you turn on **Include Netplane devices** in the
panel, once settings sync is enabled. The next commit then adds the devices the node has at that time, each credential
encrypted like every other secret. A device you removed before is in no commit. From then on, each change to a device is
a commit.

The choice belongs to the repository, so it is the same for every node that shares it:

- **Turned on:** the other nodes hold the commit as a pending import. Accepting it replaces their devices with the
  repository's, at once and without an apply. Each node then reads the same devices while someone looks at them there,
  and keeps its own observations, so a standby has them when it takes over. A device that only one
  node can reach shows as failing on the other.
- **Turned off:** the next commit removes the file. Every node keeps the devices it has, and later changes to them stay
  on that node. Earlier commits still hold the devices with their encrypted credentials.

A node that restores from or joins a repository with the devices gets them; from one without them, it keeps its own.
**Keep this node's settings** also keeps whether the devices are included, as they were on this node.

Turning it on or off takes your account password and the capabilities `backups.create` and `backups.exportSecrets`, and
is audited. Through the API it is `PUT /api/v1/sync/netplane` with `{"include": true, "password": "…"}`.

## Protect the repository

A restore checks the repository itself, against the allowed signers you enter: it restores a head commit only if an
allowed signer signed it, it is not a merge, and it changes only what its signer may change. It warns about earlier
commits that fail the same checks (below). The repository should still refuse anything else, so that nobody can
rewrite it without your knowing:

- **Let only the nodes push to `main`.** Give write access to no one but the deploy keys and the administrators who
  need it, and block force pushes and branch deletion.
  - On GitHub, add two rulesets for `main`, since a bypass covers every rule in its ruleset. One restricts updates,
    with **Deploy keys** on its bypass list. The other blocks force pushes and deletion, with no deploy keys on its
    bypass list. Rulesets on private repositories need a paid plan. To repair the repository (see "When a push
    fails"), put an administrator on both bypass lists, or turn both rulesets off while repairing.
  - GitHub's **Require signed commits** rule does not work here. GitHub verifies a signature against the keys of
    its user accounts, not against Andaru's signers, so it marks every node commit "Unverified" and refuses the push.
- **On a server you run, accept signed commits only.** A `pre-receive` hook can check each pushed commit against the
  same allowed signers a restore uses. It needs Git 2.34 or later and OpenSSH's `ssh-keygen` on the server:

  ```sh
  #!/bin/sh
  # pre-receive: refuse rewriting or deleting a branch, merges, and commits not signed by an allowed signer.
  signers=/srv/git/allowed_signers
  zero=0000000000000000000000000000000000000000
  while read -r old new ref; do
    [ "$new" = "$zero" ] && { echo "deleting $ref is not allowed"; exit 1; }
    if [ "$old" = "$zero" ]; then range=$new; else range=$old..$new; fi
    [ "$old" = "$zero" ] || git merge-base --is-ancestor "$old" "$new" ||
      { echo "rewriting $ref is not allowed"; exit 1; }
    [ -z "$(git rev-list --merges "$range")" ] || { echo "merges are not allowed"; exit 1; }
    commits=$(git rev-list "$range") || exit 1
    for commit in $commits; do
      git -c gpg.ssh.allowedSignersFile="$signers" verify-commit "$commit" >/dev/null 2>&1 ||
        { echo "commit $commit is not signed by an allowed signer"; exit 1; }
    done
  done
  ```

  The file holds one signer per line, such as `node:firewall-1 ssh-ed25519 AAAA…` (the node's signing key). Before
  a restore, add the new node's signing key, or the hook refuses its pushes. The hook checks who signed each commit,
  not which files the signer changed: a node's key may change only `shared/` and its own folder, and the hook lets
  it change any file. The node that receives the commits enforces that rule: a restore refuses a head that breaks it
  and warns about earlier commits that do. To repair the repository, an administrator on the server moves `main`
  with `git update-ref`, which the hook does not see.

## When a commit fails

If the node cannot commit its saved settings to its local repository, it raises the notification "Settings are not
being committed to the local repository", and the panel shows why. It tries again every minute, and the notification
clears once a commit succeeds. Settings keep saving meanwhile, and nothing is pushed; the commits catch up in order, and the push follows.

## When a push fails

The reason the repository or the network gave is shown in the notification and in the panel, under **The last push
failed**.

- **The repository cannot be reached.** The node raises the notification "The settings repository cannot be reached",
  keeps its commits, and keeps trying. Settings keep saving. Once the push gets through, it sends every waiting
  commit, and the notification clears. A missing deploy key, or one added without write access, fails this way too:
  check the key if the reason says the server refused the connection or the permission.
- **The repository refused the push.** The node raises the notification "The settings repository refused a push" and
  keeps its commits. Either the repository holds commits this node does not have, such as one pushed from a clone, or
  a rule or hook refused the node's commit; the notification says which, and its reason quotes the server. When the
  repository holds commits the node lacks, the node pulls them at once (see "Pulling"); backups stop until the
  repository is fixed.

  If a rule or hook refused the push, change the rule, or add the node's signing key to the hook's allowed signers.
  Otherwise, put `main` back on the newest commit this node pushed:

  1. In an up-to-date clone, keep a branch on the current tip so that nothing is lost:
     `git branch before-repair origin/main`.
  2. Find the node's newest commit by its signature, never by its author or email, which anyone can write. Put the
     node's signing key in a file in the clone's top directory, such as `signers`
     (`node:firewall-1 ssh-ed25519 AAAA…`), then run
     `git -c gpg.ssh.allowedSignersFile="$PWD/signers" log --format='%H %G? %GS %s' origin/main` there. The node's
     commits show `G` and its principal. The panel's **Last push**, while it read **Pushed**, named that commit; a
     later refused push replaces what the panel shows.
  3. Move `main` back to that commit only if the tip is still the one you kept:
     `git push --force-with-lease=main:before-repair origin <commit>:main`. This throws away the commits after it,
     so keep anything you need from them first; the `before-repair` branch still holds them. A repository that
     blocks force pushes refuses this: on GitHub, an administrator on the rulesets' bypass lists pushes it (see
     "Protect the repository"); on a server with the `pre-receive` hook above, an administrator on the server runs
     `git update-ref refs/heads/main <commit> <tip>` instead, where `<tip>` makes it fail if `main` moved.

  The node does not retry a refused push on its own: its next change, or disabling and enabling sync, pushes every
  commit it holds.

## Pulling

Every 5 minutes, and at once after a push refused for commits the node lacks, the node fetches the repository's head
and checks every commit after the last one it took: each is signed by an allowed signer, none is a merge, each
changes only what its signer may change (a node the shared folder and its own, an administrator anything), and the
head's documents are regular files within their limits. The node checks the head again itself, on its own copy,
before it takes anything. Through the API, `POST /api/v1/sync/pull` asks for a pull now.

- **Nothing new, or the node's own pushes:** nothing changes. A push whose answer was lost is recognized here.
- **Only other nodes' folders changed:** the node takes the head. Nothing is saved: other nodes' folders are not
  this node's settings. Commits it has not pushed are rebuilt on the head and pushed.
- **Anything else** (the shared folder or this node's folder changed): the head
  waits as a pending import, with the notification "The settings repository's head … is waiting". Nothing is saved,
  and the node stops pushing until you accept it or keep this node's settings (see "Pending imports and conflicts"),
  or a later pull no longer finds it, such as after the repository went back to what the node took.
- **A commit fails its checks:** the head is refused with the notification "The settings repository's head … was
  refused", which names the commit and why. Nothing is taken, and the node stops pushing. Signing a newer commit on
  top does not clear it; rewriting the history without the commit, on top of what the node took, does, and so does
  adding a missing signer to the allowed signers.
- **The history was rewritten** (a force push): the refusal says the head does not descend from the last commit the node
  took. The node stops pushing and pulling until an administrator checks the new history and confirms its head on the
  node: **Accept this history** in the panel, behind a confirmation, or `POST /api/v1/sync/history` with `{"head":
  "<commit>", "password": "…"}`. It needs `backups.create` and `backups.exportSecrets`, and is audited. The node then
  fetches that head in full, checks it as a restore checks one, and takes it when it holds exactly what the node last
  committed. Otherwise the node holds it as a pending import, even when only another node's folder differs. If the
  repository moved again meanwhile, sync again and confirm the newer head.
- **Another history** (such as a repository URL pointing at another repository): the head is refused and cannot be
  confirmed, as its secrets are encrypted to another identity. Fix the repository URL. Changing the URL or the host
  key keeps the last commit the node took, so a moved copy of the same repository continues where it was.

## Pending imports and conflicts

A head that changes the shared settings or this node's own folder waits in the panel under **Settings from the
repository are waiting**. The panel shows the commit, who signed it and when, and the objects it would save: each
created, updated or deleted object with its changed fields (at most 200 objects) and the address of each new or moved
Netplane device, the accounts whose password or roles change, and whether each change takes effect once saved or at the
next apply. A change to users or their credentials ends every session when it is accepted, yours too: sign in again with
an account the repository holds.

When this node also saved changes it has not pushed, the panel says **Both this node and the repository changed
settings**: a conflict. Choose one of:

- **Accept:** the repository's settings are saved on this node as a new saved version, in place of its unpushed changes,
  which stay in its settings history. Whether the repository includes Netplane devices is taken from the head too: a
  choice made here that no commit holds yet is dropped. Unpushed changes to users and their passwords are lost: users
  have no saved versions. Note any you need before accepting, and make them again afterwards. Like a restore, accepting
  does not apply the network configuration; open **Review and apply** to apply it on the active node. A standby refuses
  the apply and keeps running what it last applied (see "Two nodes").
- **Keep this node's settings:** this node commits its own settings on top of the head and pushes them. The head's
  changes stay in the repository's history, and the other node then sees this node's settings as its own pending
  import.

Both need your account password and the capabilities `backups.restore` and `backups.exportSecrets`, or an API token
as for a restore (below). The panel says why when a head cannot be accepted; keep this node's settings, or fix the
cause on the node that wrote the head. Among the causes:

- **The shared settings are of another schema version** than this node's: upgrade the node that wrote the older side
  and save there again (see "Upgrade Andaru").
- **The head deletes a segment this node's management uses:** keeping writes it back. To delete it, bind this node's
  management to another segment first, then delete it again.
- **A secret is named both in the shared settings and in this node's folder:** rename one of them.
- **The head is of a newer schema than this node reads, or holds an add-on property this node keeps as its own:**
  upgrade this node, or the add-on on it.

One cause shows only when you accept: a head that brings an SSH key for `admin` this node's saved settings lack takes
`admin`'s own signed-in session or the root console, so another administrator, or an API token, is refused.

Keeping is refused when the head is of a newer schema than this node reads, or its shared settings hold an add-on
property this node does not know or keeps as its own: keeping could drop them. Upgrade this node, or the add-on on
it, first.

## Restore from the repository

A restore replaces a node's settings, secrets and users with the repository's shared settings and one node's folder,
then enables sync on it. Use it to rebuild a lost node, such as after reinstalling it.

It needs an account with the capabilities `backups.create`, `backups.restore` and `backups.exportSecrets`, the
identity file and its passphrase, the lost node's signing key, and the password of an administrator account in the
repository. The restore asks for your account password again. Through the API, an API token may restore only when its
account has the built-in Administrator role and its scope holds every capability; it needs no password, and every other
token is refused. A restore from a backup archive follows the same rule, whatever stores it restores.

Restored settings that hold an SSH key for `admin` which the new node's saved settings lack take more: only `admin`,
signed in on the new node, or the root console can restore them, and later apply them while SSH is on in them. Another
administrator, or an API token, is refused.

1. On the new node, enter the **Repository URL** and the **Node name** of the folder to restore, and choose **Save and
   probe**. Add the new node's **Deploy key** to the repository, then confirm the host key as in setup. If the server
   runs a `pre-receive` hook, add the new node's **Signing key** to its allowed signers now: the restore pushes at
   once. Once the probe finds the repository not empty, the panel shows **Restore from the repository**.
2. Enter the **Allowed signers**, one per line: `node:<name>` or `admin:<label>`, then an SSH public key. Enter at
   least the lost node's signing key, such as `node:firewall-1 ssh-ed25519 AAAA…`, and any earlier signing keys of the
   same node you still have.
3. Choose **Fetch**. The node fetches the repository and verifies its head. Check the commit, signer and date it
   shows, and continue only if you expect them.
4. Choose the **Identity file**, enter its passphrase, and choose **Preview restore** to see what changes.
5. Enter your account password and choose **Restore and enable sync**. The node pushes at once.
6. Sign in again with a restored administrator account: the restore ends your session (below).
7. Download the image of every add-on the restored settings enable, on each add-on's page: an add-on whose image is
   not downloaded refuses the apply. A node that has no add-on catalog yet, because it needs the restored settings to
   reach the internet, cannot: choose **Turn off** on the add-on under **System**, **Add-ons**, and in step 8 apply the
   saved version this makes. Once the catalog and the image are downloaded, turn the add-on on again, then apply and
   confirm that change too. On any other node that shares the repository, the settings that wait meanwhile turn the
   add-on off too, and leave its settings and secrets as they are: to keep it on there, accept them only once the
   add-on is on again on this node and that change has arrived.
8. Open **Review and apply**, apply the restored saved version, and confirm it. An apply that is not confirmed in time
   rolls back. If the restored settings change the roles, the apply ends your session: sign in again as an
   administrator to confirm it before its deadline.

A restore that stopped after saving the settings, before sync was enabled, says so in its answer, unless the engine
itself stopped, and, unless it stopped before it noted the restore, on the panel until it is finished or given up (by
a reset, or a move to another repository or node before its commit), and how: once its commit exists, enable sync, as an account with `backups.create` and `backups.exportSecrets` (an API
token cannot); otherwise fetch the repository again and restore again.

The restore saves the repository's settings as a new saved version but does not apply them: the node keeps running
its current network configuration (interfaces, addresses, firewall rules, DHCP, DNS, VPNs and add-ons) until you
apply it. Some settings take effect when they are saved, without an apply, so they change with the restore:

- **Dynamic DNS:** updates for the restored entries go out at once, with their credentials.
- **ACME:** orders and renewals follow the restored orders from the next check.
- **Notification channels:** notifications go to the restored channels from then on.
- **Certificates:** services already running with a certificate get the restored version of that certificate.
- **Netplane devices:** the restored devices replace those of before, when the repository includes them. Andaru reads
  them when someone next looks at them.
- **Alias feeds:** the restored dynamic aliases' lists are fetched from their URLs.
- **History retention:** older saved versions are removed down to the restored number to keep.
- **Users and their passwords:** they are replaced at once, because they have no saved versions, and every session
  ends.

A standby sends no DDNS update, places no ACME order, and fetches only the alias feeds its applied configuration
uses; everything else in the list changes on a standby too, renewed certificates for the services it runs included.

The account you restored with is gone unless the repository has it too, so sign in with a password the lost node
used. Without one, you cannot apply the restored version. Use an administrator, and `admin` itself when the restored
settings turn SSH on with keys: custom roles come with the restored settings, so they take effect only once those are
applied.

The repository holds no API tokens, so the lost node's tokens are not restored: issue new ones. The new node keeps
its own tokens of accounts the repository also has, except a token set to end on a password change when the restore
changes that password.

The restored node signs with a new signing key. Keep a copy of it, as at setup, and give it the node's name
(`node:<name>`) wherever you list allowed signers: in every other node's allowed signers, beside the lost key until
every node has taken the restored node's first push (a node refuses commits by a signer it no longer allows, the lost
node's last ones included), in the next restore, and in a `pre-receive` hook. Until the other nodes allow it, they
refuse the restored node's commits as an unknown signer's.

Then remove the lost node's deploy key from the repository, and its old signing key from a `pre-receive` hook's
allowed signers. Their private halves are on the lost node's disk. Keep the old signing key for the allowed signers
you enter in a restore: it verifies the commits the lost node made.

### Join the repository

A node can also join a repository that another node already uses, as a new node beside it. Joining replaces the new
node's shared settings, secrets and users with the repository's, keeps its own interfaces, addresses and management
settings as its folder `nodes/<name>/`, then enables sync. Its other segments that the repository lacks, and what
depends on them, are dropped. It needs what a restore needs, except the lost node's
signing key: the allowed signers you enter are the other nodes' and administrators' keys.

As with a restore, the join saves the repository's settings without applying them, and the settings that take
effect once saved change at once. The web interface keeps this node's management certificate until the join is
applied, unless the repository holds that same certificate, as it does for a node restored from it or from its backup
before: then new connections get the repository's version of it once the join is saved, as a renewal would give
them, and a browser or client that trusts only the old version asks again.

1. To join as a standby, set the new node's standby address and gateway in its management settings, then switch it to
   standby and confirm its standby configuration (see "Two nodes"). Its default route through the standby gateway
   reaches the repository.
2. Enter the **Repository URL** and a **Node name** no other node uses, choose **Save and probe**, add the **Deploy
   key** and confirm the host key, as in a restore.
3. Add the new node's **Signing key** to the allowed signers of every other node, and of a `pre-receive` hook. Until
   they allow it, they refuse its commits as an unknown signer's.
4. Choose **Join as a new node**, enter the allowed signers and choose **Fetch**. Check the commit, its subject and
   the signer it shows.
5. Choose the **Identity file** of the repository's nodes and enter its passphrase, and choose **Preview join**. If
   the panel lists segments of this node's management or recovery access that the repository lacks, choose the repository segment each
   one becomes, and preview again. A repository segment this node has no interface on stays unbound on it: bind it
   on this node later, with the address it takes over with (see "Two nodes").
6. Check the accounts that replace this node's: confirm that you can sign in as one of the listed administrators. Then
   enter your account password and choose **Join and enable sync**. The node pushes its folder at once, and the other
   node takes it at its next pull.

A join is refused, naming the cause, when the repository already has a node of that name, lacks a certificate, alias or
zone this node's management uses, has no administrator that can recover the node, names a secret also named in this
node's own settings, or holds shared settings of another schema version than this node's. A node whose local
repository already holds commits starts a new history first (below).

### "Earlier commits failed their checks"

The head that is restored passed every check. The warning means that commits below it did not: they are unsigned,
signed by a key that is not an allowed signer, merges, or change files their signer may not change. The preview lists
the first 20, newest first, and the restore raises a notification.

A commit signed by an earlier key of the same node, such as one replaced by an earlier restore, fails this way too.
Add that key to the allowed signers if you have it. Otherwise, look at each listed commit in the repository. If you
did not expect it, someone changed the repository without a node's key: protect the repository (above), and check
the head's settings before you rely on them.

## Two nodes

One node is active and the other a standby (see "Role and allowed signers"). The standby holds the shared settings
and its own folder, which holds the addresses it takes over with: bind each shared segment on the standby with the
address the active node uses there. The standby does not hold those addresses while it runs its standby configuration;
it takes them when it takes over and applies.

- **Standby address and gateway:** each node sets, in its management settings, the address it keeps on the management
  segment as a standby, one of that segment's own addresses, and the gateway it reaches the repository through as a
  standby: the address the active node serves clients at. A node without them is not switched to standby.

- **Management segment:** an address clients use there, such as their gateway, cannot be a shared virtual address,
  since a virtual address may not lie in a segment's subnet. Add it to the standby's management addresses, beside the
  standby's own address.
- **DHCP:** set the shared DHCP server's gateway and DNS servers to the address clients use. Otherwise each node hands
  out its own address on the segment.
- **Node-local secrets:** the secrets of a node's own settings, such as a PPPoE password, are not shared. Set them on
  the standby when you add its links.

### Take over

1. Stop the active node, or cut it off from the networks it serves, and switch it to standby if it still runs. A DDNS
   update, ACME order or alias fetch it already handed to its outbound helper still finishes.
2. On the standby, switch the role to **Active**.
3. Open **Review and apply**, apply its saved version and confirm it. Clients then reach the takeover addresses.

Andaru does not announce the addresses it takes over. A client that cached the old node's MAC address for one of
them keeps sending to the old node until that cache entry expires. Clear the entry on the client, or reconnect the
client, to reach the new node at once.

The old node keeps its role, and the configuration it last applied, while stopped: started again, it serves the
takeover addresses, the DHCP servers and the uplinks the new active node now serves, and the networks get two of each.
Do not start it connected to those networks. To bring it back as the standby:

1. Start it cut off from the networks it served.
2. At its console, as root, run `andaru ctl sync role standby`, then confirm the standby configuration it applies with
   `andaru ctl applies confirm <apply>`.
3. Reconnect it. It takes the repository's settings at its next pull; accept them if they wait as a pending import.

Switch back later in the same order: stop the active node, take over on the standby, then bring the old active node
back as a standby.

### Upgrade Andaru

Upgrade the standby first, then the active node soon after, and save nothing on the standby in between: a head the
upgraded standby pushes is of a newer schema than the active node reads, which the active node can neither accept nor
keep until it is upgraded. Once the active node is upgraded and saves, the standby holds the change as a pending import:
accept it on the standby (see "Pending imports and conflicts"). Its own folder, still of the older schema, is taken from
its saved settings.

### Remove a node

When a node leaves for good, disable sync on it, or make sure it is gone. Then an administrator removes its folder:
in a clone, delete `nodes/<name>/`, commit it signed
with a key listed as `admin:<label>` in every remaining node's allowed signers, and push it. The remaining nodes take
it at their next pull, since only another node's folder changed. Then remove the departed node's deploy key from the
repository, and its signing key from every remaining node's allowed signers and from a `pre-receive` hook.

## Start a new history

Changing the repository URL or its host key keeps the node's history and identity, so a corrected typo or a repository
moved elsewhere loses nothing. To start over instead, such as to move to a new repository with a new identity, disable
sync and start a new history (`POST /api/v1/sync/reset`, with your account password). It removes the identity and the
local repository's commits; the signing and deploy keys, the allowed signers, the role, the node name and whether the
repository includes Netplane devices stay. Afterwards, generate and download a new identity and enable sync on an empty
repository, or join or restore from a repository with the identity file of its nodes.

A new history needs an empty repository, and its first commit holds the current settings only. Make no settings
change on any node from the first node's reset until every node has joined the new repository: a change saved on
another node in between is not in it, and that node's join replaces it.

To move every node to a new repository with a new identity, such as when the identity file may have leaked or the
history outgrew the restore limit (see "What the repository holds"):

1. Create the new, empty repository and add every node's deploy key to it. GitHub refuses a deploy key that another
   repository already uses: remove the keys from the old repository first. The nodes then cannot push to it, so make
   no settings change until every node has joined.
2. On the first node (the active node): disable sync and choose **Start a new history**. Enter the new **Repository
   URL**, choose **Save and probe**, and confirm its host key. Generate a new identity, download its file, and enable
   sync.
3. On each other node: disable sync and choose **Start a new history**. Enter the new **Repository URL**, choose
   **Save and probe**, confirm its host key, and join the repository with the new identity file (see "Join the
   repository"). Bindings of segments the repository already knows are kept.
4. Remove a departed node's signing key from every node's allowed signers.
5. Delete the old repository, every clone of it, and the old identity file. Change any secret that may have leaked
   at its source: the old repository still holds it, encrypted to the old identity.
