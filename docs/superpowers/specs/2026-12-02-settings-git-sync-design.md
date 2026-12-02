# Settings Backup and Sync Through Git

Status: approved by the owner (2026-12-02).
Parent spec: [2026-11-14-portable-backups-design.md](2026-11-14-portable-backups-design.md), whose documents, restore
path and limits this reuses. It is the first remote destination of that spec's remaining stages.

---

## Objective

Keep every saved version of an Andaru node's settings in a Git repository the administrator owns, and let several
nodes share the settings they have in common through that repository.

1. **Backup:** each saved version becomes one commit. The repository's history is the backup history: what changed,
   when, by whom, readable by anyone with access to the repository and with no other tool.
2. **Sync:** nodes that use the same repository import each other's changes to the shared settings. Each node keeps
   the settings that belong to it alone (hardware, its own addresses, its management path) in its own folder.
3. **Settings as code:** a commit made by hand is a change like any other. A node cannot tell it apart from one
   another node made, and it does not try to.

Only secret values are encrypted. Everything else stays plain JSON, so diffs stay readable.

pfSense's equivalent is its XMLRPC high-availability sync (`rc.filter_synchronize`, `xmlrpc.php`): one primary
pushes ticked `config.xml` sections to one secondary, which merges them with no record beyond its logs. Its rules
name interface slots, so both nodes need identical interface assignment, and it rewrites per-node fields (CARP
`advskew`, DHCP failover peer, Kea HA roles) in flight. Andaru's zones make the interface-slot constraint unnecessary,
and the per-node folder below holds what pfSense rewrites.

### Not in scope

- **Running two nodes active on the same networks.** Andaru has no address failover (VRRP/CARP), DHCP failover or
  single-writer election for DDNS and ACME. Two nodes that both hold the same shared virtual address, serve the same
  DHCP range or update the same DDNS name conflict. Sync makes their settings identical; it does not make them a
  cluster. Supported uses are one node with a remote backup, a cold standby that is applied only when the active node
  is gone, and nodes on separate networks that share rules, aliases, users and VPN definitions. High availability is
  its own future design, and it will decide which fields become per-node roles, as `advskew` is in pfSense.
- **Automatic apply.** A pulled change becomes a saved version. Applying it stays the existing preview, apply and
  confirm path.
- **Merging.** Two nodes that change settings at the same time do not get a merge; one side is chosen (below).
- **Other remote destinations** (filesystem, S3, SFTP) and archive retention stay as the parent spec plans them.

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

The documents are the parent spec's archive members, unzipped, in their canonical JSON form, with two changes:

- The declaration is split between `shared/config.json` and `nodes/<node>/config.json` (below). Each holds the same
  document shape with the objects and fields that belong there.
- Secret values are encrypted one by one inside the plain JSON document (below), so `secrets.json` and
  `user-credentials.json` show which secret changed without showing its value.

`manifest.json` keeps the parent spec's fields (format version, source Andaru version, source saved version, document
schema versions, digests). The node's manifest also records the node name and the shared manifest's commit it was
written against.

### Node names

The administrator chooses a node name when enabling sync, defaulting to the hostname. It must be a valid hostname
label, and it names the folder. It does not follow later hostname changes: the folder name never changes.

## What is shared and what belongs to a node

The split is a property of the serialized documents only. The store keeps one declaration and one saved version per
change, as now; export splits it and import joins the shared part and the node's own part back into one declaration.

| Node folder | Shared |
| --- | --- |
| `links`, including a PPPoE link's password secret | `zones`, `roles`, `aliases`, `rules`, `nat` |
| each segment's `link` and `addressing` | each segment's `id`, `name`, `description`, `zone` |
| `management` | `dhcp`, `dhcp6`, `dns`, `virtualAddresses`, `routes` |
| IPsec connections' `localAddress` | `vpn` (WireGuard, IPsec, OpenVPN), `pki`, `acme`, `ddns`, `upnp` |
| objects flagged "this node only" | `notifications`, `addons`, users and their credentials |

Host settings that are not part of the declaration (hostname, the sync settings themselves, generations, audit logs,
sessions and tokens) are neither shared nor written.

Reasons for the less obvious rows:

- A segment's addresses and gateway are the node's own: two nodes on one network cannot use the same address. Its
  zone and identity are shared, so rules, DHCP and virtual addresses that name it mean the same thing on every node.
- The management segment and its allowed sources decide how this node is reached; a pulled change must never move
  them.
- IPsec `localAddress` is a literal address of the node. `localSegment` refers to a shared segment and stays shared.
- WireGuard private keys and PKI keys are shared: a standby that takes over must answer with the same keys.

### Segments with no binding

A shared segment that the node's folder does not bind to a link is **unbound** on that node. Like an unresolved secret
reference in the parent spec, it is an explicit saved state, not an error: the configuration stays readable and
editable, the preview lists it, and rendering leaves out everything that needs it (its addresses, DHCP, virtual
addresses, rules whose only zone has no bound segment). Binding it is an ordinary edit on that node.

### "This node only"

Every object in a collection with an `id` (rules, aliases, port forwards, one-to-one NAT, DHCP entries, virtual
addresses, routes, VPN instances, DDNS entries, ACME orders, notification channels, add-ons) gains a `nodeOnly`
boolean. A flagged object is written to the node's folder instead of `shared/`. Clearing the flag moves it back; in
Git that is a removal from one file and an addition to the other in the same commit.

Ordered lists (`rules`, port forwards, one-to-one NAT) keep their order across the split. A node-only item records
`after`: the ID of the nearest shared item before it, or `null` for the start of the list. Import puts it back after
that item. If that item no longer exists in the shared list, the preview reports it and the item goes after the nearest
earlier shared item that still exists, or at the start.

### References point from node to shared only

A node object may refer to a shared object; a segment binding names a shared segment. A shared object must never
refer to a node-only object, or every other node would import a dangling reference. Saving is refused with a field
error when it would create one, before anything reaches Git.

## Encrypting secret values

Each secret value is encrypted on its own with age ([filippo.io/age](https://pkg.go.dev/filippo.io/age), already a
dependency), to X25519 recipients. No other cryptography is added.

```json
"wan-pppoe": { "kind": "password", "value": "ENC[age:YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBh...]" }
```

- The encrypted plaintext is `{"scope": "<shared | nodes/name>", "name": "...", "kind": "...", "value": "..."}`.
  Import checks that scope, name and kind match where the value was found, so a value cannot be moved to another
  secret, another node's folder or between files.
- An unchanged secret keeps its ciphertext. age output is randomized, and re-encrypting would rewrite every line on
  every commit. The node keeps, outside the repository, each secret's local version and the ciphertext written for it.
- User password hashes in `user-credentials.json` are encrypted the same way.
- Per-value encryption is not a whole-file seal: anyone who can push can remove a value or put back an older
  ciphertext of the same secret. Signed commits (below) close that, as they do for the plain configuration.

### The sync identity

Enabling sync on the first node generates one age X25519 identity. Every node in the repository uses the same
identity, so any node, or a person holding the identity, can decrypt every folder. That is what restoring a lost node
from another node needs.

The identity is kept in the node's local state, never in the repository.

1. **Export before enable.** Sync cannot be enabled until the administrator has downloaded the identity file. The file
   is the identity encrypted with age's scrypt recipient to a passphrase the administrator enters twice, with the
   parent spec's passphrase rules and work factor. There is no unencrypted export.
2. **Import on another node.** Joining a repository takes the identity file and its passphrase. The node decrypts it
   with the parent spec's work-factor ceiling and keeps the identity.

Both actions need fresh password reauthentication and the backup-secret permission, and both are audited.

The identity file is the only way to read secrets after every node is lost. The enable screen says so.

## Trust: what a node accepts from the repository

**Anyone who can push to the repository can change firewall rules.** A node therefore never takes its trust from the
repository's contents.

- **Recipients** (the age public keys secrets are encrypted to) and **allowed signers** (the SSH keys whose commits a
  node accepts) are local settings of each node. The repository is never read for them. A node writes
  `.andaru/recipients` and `.andaru/allowed_signers` as information for readers only.
- The recipients are the sync identity's public key plus any keys the administrator adds, for example a key on an
  administrator's laptop for reading secrets offline with `age -d`.
- Each node signs its commits with its own SSH key, generated locally when sync is enabled. Allowed signers hold every
  node's key and any administrator keys. Joining a node means adding its key to the other nodes' allowed signers,
  which the join screen shows.
- Pull verifies every new commit since the last one the node accepted (`git verify-commit` with
  `gpg.ssh.allowedSignersFile`). One commit that fails stops the pull and raises a notification; the node keeps its
  settings and does not push.

Changing recipients or allowed signers needs fresh reauthentication and is audited.

## Git operations

The engine runs the system `git` binary (which the Andaru package adds to its dependencies) with a fixed argument list, its own
`GIT_SSH_COMMAND`, `HOME` and configuration, and no hooks. go-git is not added. The working copy is under the
engine's state directory, owned by the engine.

- **Transport:** SSH with a deploy key generated locally (the setup screen shows its public half) and a host key
  pinned when sync is enabled, after the administrator confirms its fingerprint; or HTTPS with a token kept as a
  node-local secret. Credentials are never written to the repository.
- **Commit:** after each saved version, the engine writes `shared/` and its own folder from that version and commits
  them as one commit. The author is the Andaru user who saved, the message is the version's change summary, and the
  commit carries the saved version number in a trailer (`Andaru-Saved-Version: 412`). A version that changes nothing
  in the written documents makes no commit.
- **Push:** commits push in order. A failed push (network, credentials) keeps the commits locally, retries with
  backoff and raises a notification that clears when a push succeeds. Pushes are fast-forward only.
- **Pull:** the engine fetches on an interval (default 5 minutes) and on request.

## Pull and conflicts

The node remembers the last commit it accepted. After a fetch with new, verified commits:

- **Only other nodes' folders changed:** nothing to import; the node accepts the new head.
- **`shared/` or the node's own folder changed, and the node has no unpushed saved version:** the node joins the
  remote `shared/` with its own folder and imports the result through the parent spec's restore path, all stores,
  with the current saved version as its precondition. The result is a new saved version, not applied. A notification
  says a synced change was saved and links to the apply preview. Validation failures (for example a shared object
  referring to a missing one) refuse the import and raise a notification; nothing is saved.
- **Both sides changed:** the node stops pushing and pulling and raises a notification. The administrator chooses:
  - **Keep this node's settings:** the node writes its current saved version on top of the remote head and pushes.
    The remote changes remain in Git history.
  - **Take the repository's settings:** the node imports the remote head as above. Its own unpushed versions remain in
    its local settings history.

A node never writes another node's folder. A commit that changes this node's folder, made by hand or by an
administrator, is imported like any other change.

## Restoring from the repository

- **A lost node:** a new installation imports the identity file, connects to the repository and chooses an existing
  node name instead of a new one. It imports `shared/` and that folder and takes over the folder.
- **An earlier state:** the restore screen lists the repository's commits for this node and imports the chosen one
  through the same path, as a new saved version.

## Setup screens and API

**System → Backup → Sync** holds:

1. Repository URL, transport credential and host-key confirmation.
2. New repository or join: new generates the identity and requires the identity download; join takes the identity file
   and passphrase.
3. Node name: a new name, or an existing folder to take over.
4. Recipients and allowed signers, with this node's signing key and deploy key shown for copying.
5. Status: last push, last accepted pull, pending commits, conflicts, with **Sync now**.

Every text uses `t()` keys, and every engine message is a `msg.Key`, per the repository's localization rules. The API
follows the existing `/api/v1` conventions; the implementation plan settles exact paths and schemas.

## Testing

- Round trip: a declaration with every section, split and joined, equals the original, including node-only items in
  ordered lists.
- A shared object referring to a node-only object is refused at save.
- Two engines on one bare repository: a change on one is saved on the other; simultaneous changes produce the
  conflict state on the second and no push; both resolutions behave as described.
- An unsigned commit, a commit by a key not in allowed signers, and a moved or replayed ciphertext are refused with no
  saved change.
- Unchanged secrets keep their ciphertext across commits; a changed secret changes only its own line.
- The identity file round-trips between two engines; a wrong passphrase and an excessive work factor are refused.
- No secret value, passphrase or identity appears in the repository in plain text, in logs or in API responses.

## Decisions

- Git, not an RPC protocol: the repository is the record of what was synced, when and by whom.
- Only secret values are encrypted, one by one with age to X25519 recipients. sops is not used: its Go library brings
  cloud KMS clients, and reimplementing its format would add custom cryptography.
- One sync identity for all nodes, exported only passphrase-encrypted, before sync can be enabled.
- One shared folder and one folder per node; the split is in serialization, not in the store.
- Trust anchors (recipients, allowed signers) are local to each node and never read from the repository.
- Pulled changes are saved, never applied automatically; simultaneous changes are a choice, never a merge.
