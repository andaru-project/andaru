# Settings Backup and Sync Through Git

Status: approved by the owner (2026-12-02).
Parent spec: [2026-11-14-portable-backups-design.md](2026-11-14-portable-backups-design.md), whose documents, restore
path and limits this reuses. It is the first remote destination of that spec's remaining stages.

---

## Objective

Keep every saved version of an Andaru node's settings in a Git repository the administrator owns, and let a second
node share the settings the two have in common through that repository.

1. **Backup:** each saved version becomes one commit. The repository's history is the backup history: what changed,
   when and by whom, readable by anyone with access to the repository, with no other tool.
2. **Sync:** nodes that use the same repository receive each other's changes to the shared settings. Each node keeps
   the settings that belong to it alone (hardware, its own addresses, its management path) in its own folder.
3. **Settings as code:** a signed commit made by hand is a change like any other. A node does not tell it apart from
   one another node made.

Only secret values are encrypted. Everything else stays plain JSON, so diffs stay readable.

pfSense's equivalent is its XMLRPC high-availability sync (`rc.filter_synchronize`, `xmlrpc.php`): one primary
pushes ticked `config.xml` sections to one secondary, which merges them with no record beyond its logs. Its rules
name interface slots, so both nodes need identical interface assignment, and it rewrites per-node fields (CARP
`advskew`, DHCP failover peer, Kea HA roles) in flight. Andaru's zones remove the interface-slot constraint, and the
node folder holds what pfSense rewrites.

### Supported uses

- **One node with a remote backup.**
- **A cold standby:** a second node on the same networks, holding the same settings, that is applied only when the
  active node is gone. Each node has a local **role**, `active` or `standby` (below).

### Not in scope

- **Two nodes active at once,** on the same networks or on separate ones. Andaru has no address failover
  (VRRP/CARP), DHCP failover or single-writer election, and shared objects hold values that make sense on one network
  only (DHCP ranges, route gateways, one-to-one NAT external addresses, VPN tunnel addresses and keys). High
  availability and multi-site sharing are their own future designs.
- **Managing several instances from one** (amended 2026-12-06): two live nodes that share settings, or one node that
  manages several sites, is a possible future stage. It needs per-site values in shared objects, imports accepted
  without an administrator on each node, and more than one active node, none of which this design has.
- **Automatic failover** (amended 2026-12-06): a standby takes over only when an administrator takes it over (Roles).
- **Three or more nodes in one repository** (amended 2026-12-06): stage 2 is planned and tested for two. A third
  node would bring races the two-node flows do not handle, such as two joins claiming one free node name.
- **Per-object "this node only" flags.** The split below is fixed. A flag that moves any object between the shared
  and node documents is deferred until a supported use needs it.
- **Merging.** Two nodes that change settings at the same time do not get a merge; one side is chosen (below).
- **Other remote destinations** (filesystem, S3, SFTP), archive retention and add-on storage data stay as the parent
  spec plans them.

## Delivery stages

1. **Backup:** enabling, the sync identity, commit and push, the shared/node split, add-on `sync` declarations, and
   restoring a node from the repository. No pull.
2. **Sync:** pull, verification, pending imports, conflicts, roles and takeover, joining a second node, and moving to
   a new repository to rotate the identity (amended 2026-12-06).

Each stage gets its own implementation plan.

## Repository layout

```
shared/
  manifest.json
  config.json
  secrets.json
  users.json
  user-credentials.json
nodes/<node>/
  manifest.json
  config.json
  secrets.json
```

The documents are the parent spec's archive members, unzipped, in their canonical JSON form, with these changes:

- The declaration is split between `shared/config.json` and `nodes/<node>/config.json` (below). Each holds the same
  document shape with the objects and fields that belong there.
- Secret values are encrypted one by one inside the plain JSON document (below), so `secrets.json` and
  `user-credentials.json` show which secret changed without showing its value.
- `manifest.json` holds only the manifest format version and each document's schema version. Random IDs, times,
  saved-version numbers, generation state and digests are left out: Git already identifies and hashes the content,
  digests would break with every hand edit, and per-write fields would make every node rewrite the manifest.

- `users.json` and `user-credentials.json` leave out the identity store's `identityRevision`, which restore reassigns
  on every import, and API tokens, which stay on the node that issued them. Reading puts the receiving node's own
  revision back before the parent spec's restore path runs.

**Writing is deterministic.** The same declaration always produces the same bytes. A node that saves a version
equal to the repository's content, as it does after importing a pulled change, writes nothing and commits nothing.

### Node names

The administrator chooses a node name when enabling sync, defaulting to the hostname. It must be a valid hostname
label and names the folder. It does not follow later hostname changes. Setup refuses a name whose folder exists,
unless the administrator chooses to take that folder over (below).

## What is shared and what belongs to a node

The split exists only in the written documents. The store keeps one declaration and one saved version per change, as
now; writing splits it and reading joins the shared part and the node's own part back into one declaration, which is
validated as a whole, as today.

| Node folder | Shared |
| --- | --- |
| `links`, including a PPPoE link's password secret | `zones`, `roles`, `aliases`, `rules`, `nat` |
| each segment's `link` and `addressing` | each segment's `id`, `name`, `description`, `zone` |
| `management` | `dhcp`, `dhcp6`, `dns`, `virtualAddresses`, `routes`, `ddns`, `acme`, `pki` |
| IPsec connections' `localAddress` | the rest of `vpn` (WireGuard, IPsec, OpenVPN) |
| `upnp.externalAddress`, `upnp.externalStun` | the rest of `upnp` |
| add-on ports with a literal listen address | other add-on ports, and each add-on's `id`, `enabled`, `interfaces`, `busGrants` |
| each add-on's `installed` | |
| add-on properties declared `node`, and undeclared ones | add-on properties declared `shared` |
| | `notifications`, users and their credentials |

Host settings outside the declaration (hostname, the sync settings and credentials, the role, generations, add-on
pins and installation state, audit logs, sessions and tokens) are neither shared nor written. Sync credentials live
outside the configuration-secret store, so an import, which replaces that store, never touches them.

Reasons for the less obvious rows:

- Two nodes on one network cannot use the same address, so a segment's addresses and gateway, IPsec's local address,
  UPnP's external address and an add-on's literal listen address are the node's own. A segment's zone and identity
  are shared, so rules, DHCP and virtual addresses that name it mean the same on both nodes.
- The management segment and its allowed sources decide how this node is reached; a pulled change must never move
  them.
- WireGuard and PKI keys are shared: a standby that takes over must answer with the same keys.

### Segments with no binding

A shared segment that the node's folder does not bind to a link is **unbound** on that node, as every segment is on a
newly joined node until the administrator binds it, except the management and recovery segments, which the
administrator maps to this node's own during the join, since segment IDs differ between nodes (amended 2026-12-05). Like an unresolved secret reference in the parent spec, it is an
explicit saved state. Validators that today read a segment's own addresses (DHCP ranges and gateways, UPnP listen
segments, add-on listen places) report a warning for an unbound segment instead of an error. Preview lists unbound
segments, and rendering leaves out everything that needs one (its addresses, DHCP, virtual addresses, rules whose
only zone has no bound segment). Binding is an ordinary edit on that node.

### Add-on settings

A manifest `Property` gains `sync`: `"shared"` or `"node"`. It is declared on top-level properties; an object-list's
items follow their property. A secret-format property's value goes to the `secrets.json` of the same side.

- A property with no `sync` belongs to the node folder: still backed up, never shared. Manifests written before this
  feature therefore change nothing, and an author opts properties into sharing deliberately. `andaru-addon-lint`
  warns about a property with no `sync`.
- Imported settings are checked against the manifest the receiving node has installed. A property that node does not
  know, or declares on the other side, refuses the import with a notification, as a newer schema does (below). When
  an add-on upgrade moves a property between sides, the node's next commit moves it in the repository.
- A node that has no manifest for an add-on, as one restored or joined before it has an add-on catalog, moves none of
  the add-on's properties (amended 2026-12-16, #665). It reads each one on the side the repository holds it, and
  writes it on the side the commit it builds on holds it: shared when that commit's shared folder has it, otherwise
  the node's. A secret follows the property that refers to it. An add-on that commit does not hold, such as one from a
  backup archive, is therefore written to the node folder. Once the node has the manifest, its next commit places the
  properties as the manifest says.

## Encrypting secret values

Each secret value is encrypted on its own with age ([filippo.io/age](https://pkg.go.dev/filippo.io/age), already a
dependency), to the sync identity's post-quantum hybrid (ML-KEM-768 + X25519) recipient. No other cryptography is
added.

```json
"wan-pppoe": { "kind": "password", "value": "ENC[age:YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IGE...]" }
```

- The encrypted plaintext is `{"scope": "<shared | nodes/name>", "store": "...", "name": "...", "kind": "...",
  "value": "..."}`, where `store` is `core`, `addon:<id>` or, for a user's password hash, `identity`. Reading checks
  scope, store, name and kind against where the value was found. This catches a value pasted into the wrong
  place by hand; it authenticates nothing, since the recipient is public. Signed commits protect the values.
- An unchanged secret keeps its ciphertext, so a commit shows only the secrets that changed. Before writing, the node
  decrypts the value already committed for that secret and reuses it when the plaintext is equal.
- User password hashes in `user-credentials.json` are encrypted the same way, as is the console account `admin`'s
  crypt(3) hash that sits beside the main administrator's (`consoleHash`, kind `consoleHash`, #538).

### The sync identity

The first node has one post-quantum hybrid age identity (ML-KEM-768 + X25519, #668), so a recorded repository cannot be
decrypted later with a quantum computer. Enabling sync does not make it: the administrator generates it in its own step
(**Generate identity**), then downloads its file (**Download identity file**), and only then enables sync. Every node in
the repository uses the same identity, so any node, or a person holding the identity file, can decrypt every folder.
That is what restoring a lost node from the repository needs. The identity is kept in the node's local state, never in
the repository.

1. **Export before enable.** Sync cannot be enabled until the administrator has downloaded the identity file: the
   identity encrypted with age's scrypt recipient to a passphrase entered twice, with the parent spec's passphrase
   rules and work factor. There is no unencrypted export.
2. **Import on another node.** Joining, or restoring a node, takes the identity file and its passphrase, decrypted
   with the parent spec's work-factor ceiling.
3. **Rotation is a new repository** (amended 2026-12-06; it replaces the in-place rotation of 2026-12-05). When a
   node leaves or the identity may have leaked, the administrator creates a new, empty repository, enables sync on
   one node with a new identity, joins the other nodes to it, and then deletes the old repository. Rotating in place
   cannot work: the repository's history keeps every old ciphertext, readable with the old identity whatever later
   commits do, and a node key may rewrite only `shared/` and its own folder, so no node can re-encrypt another
   node's folder. A new repository starts with no history, so nothing in it is encrypted to the old identity, and a
   departed node's folder is simply not there. Secrets that may have leaked are still changed at their source: the
   old repository, and any copy of it, stay readable with the old identity until they are deleted.
   Starting over is a separate action, **Start a new history**, which removes the node's local history and identity
   (amended 2026-12-06, the owner's decision). Changing the repository URL keeps both, so a typo fix or a moved
   repository loses nothing, and it never rotates: pointed at an empty repository, the node pushes its existing
   history, still encrypted to the old identity. Pointed at a repository with another history, the node refuses it
   until the URL is fixed or the node starts a new history and joins.

Export and import need fresh password reauthentication and the backup-secret permission, and are audited.
The identity file is the only way to read secrets after every node is lost; the enable screen says so.

## Trust: what a node accepts from the repository

**Anyone who can push to the repository can change firewall rules unless commits are verified.** A node takes no
trust from the repository's contents.

- **Allowed signers** are a local setting of each node, never read from the repository. Each entry is an SSH public
  key with a principal: `node:<name>` for a node, `admin:<label>` for a person. Changing them needs fresh
  reauthentication and is audited.
- Each node signs its commits with its own SSH key, generated locally when sync is enabled.
- **Verifying a fetched head:**
  1. The head descends from the last commit the node accepted (`git merge-base --is-ancestor`). A head that does not
     (a force-push, a rewritten history) is never imported. It raises an alarm, and the node accepts it only when an
     administrator confirms it on that node.
  2. History since the accepted commit is linear (no merge commits), and every commit in it carries a valid signature
     by an allowed signer (`git verify-commit`, `gpg.ssh.allowedSignersFile`).
  3. Each commit is authorized on its own diff against its parent: a `node:<name>` signer may only change `shared/`
     and `nodes/<name>/`; a change to another path needs an `admin:` signer. An administrator's edit to one node's
     folder followed by another node's shared change is therefore accepted, each commit by its own signer.
  4. A commit that fails step 2 or 3 stops the pull at that commit and raises an alarm. Signing on top does not clear
     it; an administrator rewrites the history without it, which the node accepts after the confirmation in step 1,
     or with no confirmation when the rewritten head descends from the accepted commit, which step 1 already
     allows (amended 2026-12-06).
- The history shows the signer's principal as "who", not the commit's author field, which anyone can write.
- **First fetch.** A node joining or restoring has no accepted commit. Allowed signers must be entered before the first
  fetch, the head commit must pass steps 2 and 3, and setup shows the head's signer and date for the administrator to
  confirm. The commits below the head are checked as in steps 2 and 3 too, but one that fails is a warning, not a
  refusal: setup lists it, and the restore raises a notification. Its keys may be gone (each restore gives the node a
  new one), and the head that is restored passed. The commits checked are those between the commit the node is on and
  the head, not counting the former: an interrupted restore's head, whose settings the node already took, when the new
  head descends from it. A node on no commit, or a head that does not descend from it, has every commit below the
  head checked. Administrators set up the repository to accept signed commits only,
  so no unsigned commit reaches it; the user docs say how.

A node's folder is therefore writable only by that node's key and by administrators. Taking over a folder means
giving the new node's key that node's principal and removing the old key.

## Git operations

The engine has no network. It commits and signs in a local repository, and its signing key never leaves it.
`andaru-outbound`, which holds the network for the engine, fetches from that local repository and talks to the
remote. Both run the system `git` binary, which the appliance image installs, with a fixed argument list and no
hooks; go-git is not added. Outbound, which talks to the remote, runs it with its own `GIT_SSH_COMMAND`, `HOME` and
configuration, `transfer.fsckObjects=true` and no submodules; only its fetch from the local repository allows the
file protocol. The engine runs it on its local repository only, with its own `HOME`, no system configuration and
no repository search above it (amended 2026-12-06, as `syncCoordinator.git` does). Outbound fetches the remote and
verifies its head, then hands the engine a Git bundle. The root engine does not take outbound's verification on
trust (amended 2026-12-06, as the code does): it copies the bundle, a regular file within a size limit, into its own
directory, fetches it into its local repository with `transfer.fsckObjects`, and verifies the head again with Git and
`ssh-keygen` against the allowed signers before it reads any document. Trusting outbound's verification instead
would let a compromised outbound choose what the engine restores.

- **Reading:** documents are read with `git cat-file` from the verified commit, at known paths, as regular blobs,
  within the parent spec's size limits. No working-copy file is read, so a symlink in the repository reads nothing.
- **Transport:** SSH only, with a deploy key generated locally (setup shows its public half) and a host key pinned
  when sync is enabled, after the administrator confirms its fingerprint.
- **Commit:** after each saved version, the engine writes `shared/` and its own folder from that version as one
  commit, when the bytes differ. The message is the version's change summary, and a trailer records the saved
  version (`Andaru-Saved-Version: 412`).
- **Push:** commits push in order, fast-forward only. A failure to reach the remote keeps the commits locally,
  retries with backoff and raises a notification that clears when a push succeeds. A rejected push is not a network
  failure: the node fetches and classifies the new head (below).

## Pull and pending imports

Stage 2. The node fetches on an interval (default 5 minutes) and on request, verifies the head (above) and compares
it with the last commit it accepted:

- **Only other nodes' folders changed:** the node accepts the head. If it has unpushed commits, it recreates them on
  top of the new head (the paths do not overlap) and pushes.
- **`shared/` or its own folder changed:** the node joins the new `shared/` with its own folder into a **pending
  import**. Nothing is saved yet.

A pending import is never saved automatically. Several settings take effect the moment they are saved (amended
2026-12-06 to the full list, and 2026-12-15 with the OpenID Connect provider: DDNS updates and ACME orders on an active node, notification channels, the certificates
live services use, dynamic alias feeds (on a standby, only those its live generation uses), the history's retention,
the OpenID Connect provider, whose mapping can take roles away at once, users and credentials), so saving a pulled change unseen would let one signed commit change passwords, redirect DDNS
names or send notifications elsewhere on every node. The administrator sees a notification and the import's diff and
validation, then accepts it, which saves it through the parent spec's restore path, all stores, with the current saved
version as its precondition. Applying stays the ordinary preview, apply and confirm path.

A pending import that fails validation (for example a schema or add-on manifest the node does not have) stays pending
with its errors, and the node stops pushing until the administrator resolves it, by upgrading or editing and then
accepting, or by one of the choices below. Each later pull replaces it with the newer head.

**Both sides changed** (unpushed local versions and a new remote head touching `shared/` or this node's folder): the
node stops pushing and the administrator chooses:

- **Take the repository's settings:** accept the pending import. The local versions stay in the node's local
  settings history.
- **Keep this node's settings:** the node writes its current saved version on top of the remote head and pushes. The
  remote changes stay in Git history. This choice is refused when the remote documents' schema versions are newer
  than the node's: writing would drop the fields the node does not know.

### Schema versions

A node refuses an import whose documents have a newer schema version than it reads, as the parent spec does. Nodes
are upgraded together: the release notes say that settings saved on an upgraded node reach the others only after
they are upgraded too. The order is the standby first, then the active node (amended 2026-12-06, the owner's
decision). An import whose `shared/` is older than the node's own folder waits until the node that wrote it is
upgraded and saves again; the join does not upgrade one side alone.

## Roles

Each node has a local role, never synced:

- **`active`:** runs everything as today, including DDNS updates and ACME orders and renewals. A renewal saves a
  version, which syncs like any other change.
- **`standby`:** keeps its settings, accepts imports and backs up, but sends no DDNS updates and places no ACME
  orders, so the two nodes never fight over a DNS name or renew the same certificate twice. It fetches only the
  alias feeds its running generation uses, not those only its saved settings name (amended 2026-12-06, the owner's
  decision); switched to active, it fetches them at once. It still places renewed certificates for the services it
  runs: that is how its own web interface's certificate stays current, since it orders none. It also refuses every
  apply made by an account or an API token, its own management changes included, which wait until it is taken over
  (amended 2026-12-06, the owner's decision): an applied standby would run a second copy of the shared DHCP servers,
  router advertisements, virtual addresses and VPN tunnels on the active node's networks. A node cannot become a
  standby while an apply awaits its confirmation, so no apply finishes on a standby. Root over the local socket is
  the one exception: it is the operator at the console, and the repair path when the role cannot be read.

**What a standby runs** (amended 2026-12-06, the owner's decision). A standby keeps running the generation it last
confirmed while it was active, and nothing builds another for it. The administrator therefore prepares it in this
order: while the node is still active, apply and confirm a state that holds its management path and nothing else,
then switch it to standby, then join it to the repository. No mechanism enforces the order; the user docs, and the
lab, follow it.

**Explicit takeover** (amended 2026-12-06). A standby becomes active only when an administrator takes it over: switch
its role to `active` (the same reauthenticated, audited change as any role change), then preview, apply and confirm
its saved version as usual. There is no automatic failover. The administrator takes over only once the old node is
gone, stopped or cut off from the networks. Jobs it handed to `andaru-outbound` before that still finish (a DDNS update
within its expiry, an ACME order until its deadline). Switching the old node to standby applies its standby
configuration, which drops the takeover addresses and shared services it ran ([#565](2026-12-08-sync-standby-configuration.md));
it is switched while still cut off, then reconnected (lab, 2026-12-08).

**Takeover addressing.** Addresses are per node, so the standby needs the addresses clients use without holding the
lost node's folder. Because a standby never applies, its own folder can hold them: on each segment it serves, the
administrator binds the standby's link with the addresses the active node uses there (the gateways and DNS servers
clients know), and they go live only when it is taken over and applied. The management segment is the exception,
since both nodes are reached there at once: each node keeps its own address on it, and an address clients use on
that segment is an extra management address in the standby's folder (with DHCP's gateway set to it), which only the
applied node holds. A shared virtual address cannot serve: a virtual address may not lie in a segment's subnet
(lab, 2026-12-08).
Restoring the lost node's folder onto the standby was rejected: that folder holds the lost node's links, which name
its hardware, and taking it over would also need the standby's own folder dropped.

## Restoring from the repository

- **A lost node:** a new installation imports the identity file, enters allowed signers, connects to the repository,
  and takes over the lost node's folder. It imports `shared/` and that folder as one saved version.
- **An earlier state:** revert the change in Git (`git revert`, signed by an administrator) and let the node pull it.
  The parent spec's archive restore remains for everything else.

**Restore authorization** (amended 2026-12-06, the owner's decision for archive and repository restores alike).
Every restore writes secrets and users, and a restored configuration can carry custom roles that grant more after
an apply, and settings that act on save. So, whatever stores a restore touches, and for accepting an import or
joining a repository too:

- an account session gives its password again and holds `backups.exportSecrets`, besides `backups.restore`;
- an API token gives no password; it may restore only when its account has the built-in Administrator role and its
  scope holds every capability;
- root over the local socket is unchanged and needs neither.

## Setup screens and API

**System → Backup → Sync** holds:

1. Repository URL and host-key confirmation, with this node's deploy key and signing key shown for copying.
2. New repository or join: new generates the identity and requires the identity download; join takes the identity
   file and passphrase.
3. Node name: a new name, or an existing folder to take over.
4. Allowed signers and role.
5. Status: last push, last accepted head, pending commits, a pending import with its diff, conflicts, with **Sync
   now**.

Every text uses `t()` keys and every engine message is a `msg.Key`, per the repository's localization rules. The API
follows the existing `/api/v1` conventions; each stage's plan settles exact paths and schemas.

## Testing

- Round trip: a declaration with every section, split and joined, equals the original. Writing the same declaration
  twice gives identical bytes.
- An import followed by a save of the imported version makes no commit.
- Unchanged secrets keep their ciphertext; a changed secret changes only its own line.
- Two engines on one bare repository: a change on one becomes a pending import on the other; accepting saves it;
  simultaneous changes produce the conflict state; both choices behave as described; a push rejected because the
  other node wrote only its own folder is recreated and pushed.
- Refused with nothing saved: a head that does not descend from the accepted commit, an unsigned commit anywhere in the new range, a merge commit, a head signed
  by an unknown key, a node key changing another node's folder, a symlinked or oversized document, a newer schema,
  an unknown add-on property.
- The identity file round-trips between two engines; a wrong passphrase and an excessive work factor are refused.
- Moving a node to a new repository with a new identity leaves no ciphertext under the old identity in the new
  repository, and the other node joins it (amended 2026-12-06).
- A standby node sends no DDNS update, places no ACME order, fetches no alias feed only its saved settings name, and
  refuses an account's or token's apply; it cannot become a standby while an apply awaits confirmation; switched to
  active, it applies.
- No secret value, passphrase or identity appears in the repository in plain text, in logs or in API responses.

## Decisions

- Git, not an RPC protocol: the repository is the record of what was synced, when and by whom.
- Only secret values are encrypted, one by one with age to one post-quantum hybrid identity shared by the nodes. sops
  is not used: its Go library brings cloud KMS clients, and reimplementing its format would add custom cryptography.
- The identity is exported only passphrase-encrypted, before sync can be enabled. It is rotated by moving to a new
  repository, never in place (amended 2026-12-06).
- One shared folder and one folder per node, with a fixed split; add-on manifests declare their properties' side.
  The split is in the written documents, not in the store.
- Allowed signers are local to each node; heads must descend from the accepted commit; node keys may write only
  their own folder and `shared/`.
- Pulled changes wait for the administrator before they are saved, and are never applied automatically.
- Simultaneous changes are a choice, never a merge.
- One node is active at a time; a standby refuses to apply until an administrator takes it over (amended
  2026-12-06).
- Backup ships first; sync second.
