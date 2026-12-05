# Settings sync through Git, stage 2: sync

**Spec:** [2026-12-02-settings-git-sync-design.md](../specs/2026-12-02-settings-git-sync-design.md), approved by the
owner on 2026-12-02, as amended under **Decisions** below. **Stage 1:** [2026-12-02-settings-git-sync-stage1.md](2026-12-02-settings-git-sync-stage1.md),
merged and run in the lab (#434).

**Goal:** two nodes share their common settings through one repository. Each node pulls, verifies every new commit,
holds a change to `shared/` or its own folder as a pending import until an administrator accepts it, and stops pushing
when both sides changed until the administrator chooses a side. A node has a local role, `active` or `standby`; a
standby sends no DDNS update and places no ACME order. A second node joins an existing repository, and the sync
identity can be rotated.

## What stage 1 left

- **State** (`internal/engine/sync.go:90`): `settings.json` has no accepted commit. After a restore, the restored head
  is the parent of the node's first commit (`sync_restore.go:369`). `AllowedSigners` is written only by a restore and
  read by nothing.
- **Catch-up** (`commitAll`, `sync.go:671`) starts after `max(headVersion(HEAD), Processed)`, where `headVersion`
  reads HEAD's `Andaru-Saved-Version` trailer and fails when it is missing. That holds while HEAD is always the node's
  own commit; it breaks once HEAD can be another node's or an administrator's.
- **Verification** (`internal/gitsync/verify.go`): `Verify` checks one commit strictly, and requires the node's own
  folder (`Documents`, `verify.go:206`). `History` checks a range but only warns, and falls back to the whole history
  when `since` is not an ancestor.
- **Fetch:** `sync-fetch` clones the whole repository each time and writes a full bundle to the inbox under a fixed
  name. Outbound keeps a bare clone for pushes (`<cache>/sync/repo`), whose `main` `fetchLocal` force-updates and
  whose directory it removes after a failure; fetches and pushes run in separate goroutines.
- **Push:** a rejected push only notifies; `Result.Behind` marks a non-fast-forward. A successful push records
  nothing but `LastPush`.
- **Joining:** the panel refuses a non-empty repository, in the UI only (`SyncPanel.tsx:244`). `setEnabled` does not
  check, so an API enable on an occupied repository would push a second root history and be rejected. Object IDs are
  random per node (`config/changes.go:316`), so two nodes' segments never share an ID by chance.
- **Validation** has no warning channel (`FieldError` has no severity), and a segment's `link` is required by the
  schema. Render already leaves out a segment whose link is not usable (`internal/render/resolve.go:140`) and reports
  render findings with a warning level.
- **Roles** do not exist. The safe-mode gates in `acme.go` (`check` at :264, `trigger` at :316) are the precedent for
  gating ACME; DDNS publishes jobs only from `ddnsCoordinator.schedule` (`ddns.go:423`).

## The sync state machine

Every pull, accept and push reasons over three commits:

- **`Accepted`** (new, in `settings.json`): the newest remote commit this node has taken, its own pushed commits
  included. Enabling on an empty repository sets it to the first pushed commit, a restore to the restored head, a
  `pushed` result to the pushed commit, an accepted pull to the pulled head.
- **Local HEAD:** the node's branch. **Unpushed** commits are `Accepted..HEAD`.
- **`Processed`:** the last saved version written. Catch-up starts after `Processed` alone; HEAD's trailer is read
  only when `Processed` is zero (no commit recorded yet, such as a restore interrupted before its save). A commit with
  no trailer (another node's, an administrator's) is never a reason to stop committing.

**Branch moves.** Every step that moves `main`, `Accepted` or `Processed` runs under the coordinator's lock, as
`finishRestore` does, so a save arriving meanwhile is committed after it, on the new branch. A branch move is always
`update-ref` followed by `read-tree <head>`: the index must hold the new head's tree, or the next commit
(`add -A -- shared nodes/<self>`, then a commit of the whole index) would revert other nodes' folders. Every commit
run also starts with `read-tree HEAD`, so a crash between the two never leaves a stale index behind. A node with a
pending import or conflict commits locally but never pushes.

**Stage 1 nodes.** A `settings.json` without `Accepted` takes `LastPush.Commit` when the last push was `pushed`;
otherwise the next pull is a first fetch (head strict, history warnings only).

**Disabling and moving.** Disabling keeps `Accepted` and the allowed signers, so re-enabling continues where the node
stopped; a local head is never "occupied". A `configure` that moves the repository or the node clears `Accepted`, the
pending import and any refused head, as `forgetPush` clears the push state.

## PRs

| PR | Content | Depends on |
| --- | --- | --- |
| 1 | Unbound segments: an optional segment `link`, validators that skip an unbound segment, render and preview | — |
| 2 | Roles: the local role, the DDNS and ACME gates, API | — |
| 3 | Allowed signers: a local setting with its API, the node's own key at enable | — |
| 4 | Pull: `Accepted`, catch-up by `Processed`, outbound fetch since `Accepted`, strict range verification | 3 |
| 5 | Pending imports and conflicts: classify, accept, keep this node's, replay unpushed commits | 4 |
| 6 | Join an existing repository | 1, 5 |
| 7 | Identity rotation | 5 |
| 8 | Web: status, pending import, conflict, refused history, join, rotation | 2, 3, 5 (6, 7 as they land) |
| 9 | Docs and lab with two nodes | all |

Each PR gets its own review round. PRs 1, 2 and 3 can be built in parallel. The web panel gains PR 2's role selector
and PR 3's signer list in those PRs; PR 8 holds the larger screens, and first splits `SyncPanel.tsx` (621 lines) into a
status component and a setup component.

## Calls

1. **Unbound segments (PR 1), `internal/config`, `internal/render`.**
   - `schema.json`: a segment's `link` becomes optional. A segment with no `link` is **unbound**; it may not have
     `addressing`, which belongs to the link side of the split.
   - Validators skip an unbound segment where they read its own addresses, instead of refusing:
     - topology (`validateTopology`, `validate.go:276`): no link-exists or MTU check for it;
     - DHCP and DNS (`services.go`: `servedPrefix`, `servedV6`, `ownAddresses`, `listensOn`), delegated DHCPv6
       (`dhcp6_delegated.go`);
     - UPnP (`upnp.go:84`, `:98`), add-on listen places (`addon_ports.go:62`, `addons.go:577`), virtual addresses
       (`virtual.go:66`, `:244`), NAT's own addresses (`nat.go:249`), DDNS (`ddns.go:120`).
   - Refused even unbound: the management segment and the recovery segment (`policy.go:384`, `:413`). A node must
     reach its own management path.
   - Render leaves an unbound segment out as it does an unusable link (`resolve.go:140`), and so everything that needs
     it: its DHCP, virtual addresses and UPnP places, and rules whose only zone has no bound segment. It adds one
     warning finding per unbound segment, which the preview lists. The two `d.Links[r.index[s.Link]]` reads
     (`nat.go:269`, `nft.go:150`) gain the `usable` guard their callers have.
   - Binding is the ordinary segment edit; the web segment editor offers "not bound on this node".
   - Tests: a declaration with an unbound segment that DHCP, UPnP, a virtual address and a rule name validates, and
     renders without them, with one warning; a rule whose only zone is unbound renders nothing; an unbound management
     segment is refused; split and join keep an unbound segment unbound.

2. **Roles (PR 2), `internal/engine`.**
   - The role is host state in `settings.json` (`Role`, `"active"` by default, the stage 1 behaviour). It is not in
     the declaration, so it is never synced, exported or restored.
   - `GET /api/v1/sync` shows it; `PUT /api/v1/sync/role` sets it, takes the account password, needs
     `backups.create`, and is audited. It works with sync disabled, so a standby can be prepared before its first pull.
   - DDNS: `ddnsCoordinator.schedule` asks for no job on a standby, and keeps observing addresses and serving status;
     `updateNow` is refused with a `msg.Key` naming the role.
   - ACME: `check` places no renewal and `trigger` refuses an order on a standby, staging included: a standby never
     talks to the CA.
   - A role change nudges both coordinators, so a node switched to active catches up at once.
   - A job published before the switch still runs: a DDNS job until its expiry, an ACME order until its deadline
     (minutes). No recall mechanism is added: a role switch is part of a takeover, which happens after the old node
     is gone, and the docs say to switch a running node to standby (or stop it) before switching the other to active.
   - Tests: a standby publishes no DDNS job and starts no ACME order, shown with `synctest.Wait()`; switching to
     active publishes the pending update.

3. **Allowed signers (PR 3), `internal/engine/sync.go`, `sync_api.go`.**
   - `AllowedSigners` becomes the node's setting for every verification, not only a restore's.
   - Enabling adds the node's own signing key as `node:<name>` when it is missing, so a single node verifies its own
     history. A restore keeps the list it verified with, plus the new key.
   - `PUT /api/v1/sync/signers` replaces the list: `gitsync.ParseSigners`, at most `MaxSigners`, the account password,
     `backups.exportSecrets` (a signer can change secrets), audited with the principals and key fingerprints. The
     node's own key cannot be removed while sync is enabled.
   - `configure` (`sync.go:397`) keeps the list on a URL change; a node rename replaces the own key's principal, so
     one key never carries two principals. Disabling keeps the list (above).
   - Changing the list re-runs the verification of a refused head (PR 4), so adding a missing key clears an
     unknown-signer refusal.
   - `GET /api/v1/sync` lists the principals and fingerprints.
   - Tests: enable adds the own key; a rename replaces its principal; replacing the list is refused without the
     password or capability; a malformed line is refused with its line number.

4. **Pull (PR 4), `internal/gitsync`, `internal/outbound/gitsync.go`, `internal/engine/sync.go`.**
   - **State:** `Accepted` and catch-up by `Processed`, as in the state machine above. A `pushed` result moves
     `Accepted`.
   - **Job:** `gitsync.Fetch` gains `Since` (`Accepted`). With `Since` set, outbound fetches the remote's `main` into
     `refs/remotes/origin/main` of its clone, never into the `refs/heads/main` that pushes use, and runs fetches and
     pushes behind one lock. A missing clone, or a `Since` the clone lacks, falls back to a full clone.
   - **Strict verification:** a new `gitsync.Range(git, since, head, node, signers)`:
     1. `merge-base --is-ancestor since head`, else a `diverged` error: no fall-back to the whole history.
     2. Every commit in `since..head`, oldest first: signed by an allowed signer, not a merge, its diff within its
        signer's principal (`May`).
     3. The head's documents (`Documents`).
     4. The first commit that fails stops the range; the result names it and the reason.
     `History` stays for a first fetch, whose earlier commits only warn.
   - **Bundle:** an incremental bundle `since..head` in the inbox as `pull.bundle`, beside `restore.bundle`, so a pull
     never overwrites a restore's. The engine fetches it with `transfer.fsckObjects` into `refs/andaru/pulled` and
     runs `Range` again on its own copy, as a restore verifies its head (`sync_restore.go:261`). A head equal to
     `Since` is answered "no change", with no bundle: git refuses an empty one.
   - **Engine loop:** `cycle` asks for a pull every `PullEvery` (5 minutes), on **Sync now**
     (`POST /api/v1/sync/pull`), and at once after a rejected push with `Behind`, with the push's ID and lease pattern.
   - **Outcome in this PR:** a head that changes only other nodes' folders, with no unpushed commits, is accepted
     (`Accepted` moves, the branch fast-forwards). Every other verified head is **held**: recorded, notified, nothing
     saved, pushing stopped. PR 5 turns held heads into imports, conflicts and replays.
   - **Refusals** raise a notification `sync/refused` that names the commit and the reason, with nothing saved:
     - `diverged`: the head does not descend from `Accepted`. The node stops pushing and pulling until an
       administrator confirms the new head on this node (`POST /api/v1/sync/history`, the head, the account password,
       audited). The head is then checked as a first fetch and classified against the local HEAD's tree, never against
       `Accepted`: a pending import without unpushed commits, a conflict with them (PR 5). The branch moves only
       through Accept or Keep;
     - an unsigned commit, an unknown signer, a merge, a path its signer may not change, a symlinked or oversized
       document. A newer commit on top does not clear it; a rewritten history does, through the same
       confirmation, and so does adding a missing signer (PR 3). A newer schema or an unknown add-on property is not
       a refusal: it is a pending import that cannot be accepted yet (PR 5).
   - Tests (two engines and outbounds on one bare repository): a node's own push, then a pull, takes nothing; another
     node's folder change is accepted with nothing saved; an administrator's commit with no trailer is accepted, and
     the next local save still commits; each refusal above with nothing saved; a force-push is `diverged` until
     confirmed; a fetch and a push at once both complete.

5. **Pending imports and conflicts (PR 5), new `internal/engine/sync_import.go`.**
   - **Classify** a verified head by `git diff --name-only Accepted head`, under the lock:
     - only other nodes' folders: accept it. With unpushed commits, **replay** them: for each, oldest first, write
       its `shared/` and own folder onto the new head and commit it with the same message, re-signed. The paths do
       not overlap, so no content changes. Then push;
     - `shared/` or the node's own folder changed, and no unpushed commits: a **pending import**;
     - both: a **conflict**.
   - A local commit while an import waits turns it into a conflict; a later pull re-classifies against the newer head.
   - **Pending import** (`<stateDir>/sync/pending.json`, `0600`): the head, its signer and date, the kind (import or
     conflict) and the validation errors. Never the documents, never a secret: they are read from the commit when
     needed. The preview is computed on each `GET`, as it diffs against the current store.
   - **Building it** reuses the restore's document path (`readRestore`'s second half): `readTree`, `DecryptSecrets`,
     `JoinFromSync` with the pinned catalog, `identity.FromSyncDocuments`, then `previewRestore`. An import that fails
     validation (a newer schema, an add-on property this node does not know or declares on the other side) stays
     pending with its errors, and **Accept** is refused until the node is upgraded or the errors are gone.
   - **Accept** (`POST /api/v1/sync/import`) takes the same checks as the sync restore: `backups.restore` and
     `backups.exportSecrets`, the account password, an `operationId`, the expected saved version, identity revision
     and head (the pending head, refused with `syncFetchChanged` when a pull replaced it), and the refusal of a
     root-administrator recovery (`sync_restore.go:447`, `:494`, `:537`). Under the lock:
     1. record the head and the operation ID in `pending.json`, so a crash or a failure resumes the accept;
     2. `executeRestore` with the target `sync:<head>`. A refusal before the restore journal is prepared (a moved
        saved version, a validation error) clears the record and changes nothing. A failure after it (the identity
        publish after the configuration's) keeps the record: the retry, with the same operation ID, completes through
        the restore journal, as an archive restore does;
     3. move the branch to the head (`update-ref`, `read-tree`); the node's unpushed commits leave it, and their
        versions stay in the node's settings history;
     4. set `Processed` to the restored version, so no local version saved before it is replayed onto the head, and
        move `Accepted` to the head.
     The restored version's tree equals the head's, so the next run commits nothing, as the spec requires.
   - **Keep this node's** (`POST /api/v1/sync/keep`, same checks, the expected head included), offered for any pending import, a conflict or not:
     the node writes its current saved version on top of the head, pushes, and moves `Accepted`. Refused when the
     head's schema versions are newer than the node's.
   - **Notifications:** `sync/import` (an import waits), `sync/conflict` (a choice is needed); both clear when it is
     resolved.
   - Tests: the spec's two-engine cases: a change on one node becomes a pending import on the other; accepting saves
     it, and a save of the imported version makes no commit; simultaneous changes are a conflict; a save while an
     import waits makes it a conflict; both choices; a save during Accept is committed after it, on the new branch; a
     refused accept leaves the branch and `Accepted` unchanged; a failure or crash after the journal is prepared is
     completed by the retry with the same operation ID; after a
     fast-forward to the other node's folder change, a local save leaves `nodes/<other>/` unchanged; a push rejected because the other node wrote only its folder is replayed and pushed; an import
     with an unknown add-on property or a newer schema stays pending and cannot be accepted; `pending.json` and the
     API responses hold no secret value.

6. **Join an existing repository (PR 6).**
   - The panel's occupied state offers **Join** beside **Restore**. `setEnabled` refuses an occupied repository unless
     the node is joining or restoring, closing the API gap.
   - **Join mode in verification:** `Verify` and `Documents` gain a join mode that requires `shared/` only, and refuse
     a name whose `nodes/<name>/` exists. Outbound's `fetchSync` passes it through.
   - **Steps:** the allowed signers, then a first fetch (head checks strict, history warnings only), then the identity
     file and passphrase, a new node name, and the **segment mapping**: the repository's segments are listed by name,
     and the administrator says which one this node's management segment is, and its recovery segment if separate.
     Every other repository segment starts unbound.
   - A new `config.JoinNode(shared SyncTree, current Declaration, mapping)` builds the joined declaration: the
     repository's `shared/`, this node's links, and its management and recovery bindings moved onto the mapped
     segments. The users and credentials are the repository's, through `identity.FromSyncDocuments` as a restore
     takes them, so the joined node never writes its own users over the other node's. Its management sources must resolve in the joined declaration (aliases the repository lacks are
     refused, named). The whole declaration is validated as usual.
   - Before the join, the docs tell the administrator to add the new node's signing key to the other nodes' allowed
     signers. Otherwise they refuse its first push as an unknown signer, until the key is added (PR 3).
   - Saving uses the restore's execute path, then the node writes its folder on top of the head and pushes. `Accepted`
     is the head.
   - Tests: a join from a two-segment repository with one mapped and one unbound; a management source naming a missing
     alias is refused; a name whose folder exists is refused; the new node's first commit leaves `shared/` byte-identical,
     and the existing node pulls the new node's folder and takes nothing.

7. **Identity rotation (PR 7).**
   - `POST /api/v1/sync/identity/rotate` (the account password, `backups.exportSecrets`, audited, refused while an
     import or conflict waits): catch-up commits run first, then a new identity is generated and written,
     `IdentityExported` is set false, and `shared/` and the node's folder are committed re-encrypted to it, with a
     rotation message (a reason, as `restoredFrom` is for a restore)
     (`EncryptSecrets` re-encrypts everything, as no old ciphertext decrypts with the new identity). Pushing waits
     until the new identity file is downloaded.
   - **Other nodes' folders:** a node key may change only `shared/` and its own folder (`gitsync.May`), so the rotating
     node cannot re-encrypt another node's folder. A node whose identity no longer decrypts a pulled `shared/` holds
     the head and asks for the new identity file. Given it, the node keeps both identities for reading (age opens a
     value with any of several) until its re-encrypted folder is accepted, classifies the head on the decrypted
     plaintext as any pull (a rotation alone changes no plaintext, so without unpushed commits it is accepted; real
     changes are a pending import). With unpushed commits it is a conflict by its paths, as any `shared/` change is,
     so a replay never writes ciphertext under the old identity onto the rotated head; Keep re-encrypts to the new
     identity as every commit does, takes its own folder's secrets from its local store, re-encrypts its folder and pushes. The rotating
     node likewise keeps the old identity for reading until its rotation commit is accepted, so a change the other
     node pushed under the old identity meanwhile still reads. The folder of a node that left keeps the old encryption; the docs say to
     remove it with an administrator-signed commit.
   - **Restore between rotation and re-encryption:** a node lost before it re-encrypted its folder is restored from a
     head whose `shared/` is on the new identity and its folder on the old one. The restore form takes an optional
     previous identity file, and decryption tries both. The docs say to keep the previous identity file until every
     node has re-encrypted its folder.
   - Tests: rotation re-encrypts every value in `shared/` and the own folder, and none decrypts with the old identity;
     an unpushed commit under the old identity, then a pulled rotation, is a conflict, and Keep leaves no old
     ciphertext; a restore from the in-between head with both identity files succeeds, and with the new one alone
     names the folder it cannot read;
     the other node holds the head until given the new identity, then re-encrypts its folder; rotation while an import
     waits is refused; no identity or passphrase appears in a response or log.

8. **Web (PR 8), `web/src/screens/SyncPanel.tsx`.**
   - Status: the last push, the unpushed commit count, the accepted commit and its signer, the last pull and its
     result, **Sync now**.
   - Pending import: the head's signer and date, `RestorePreviewSummary`, errors, **Accept** and **Keep this node's
     settings**, with Keep's refusal when the schema is newer; a conflict says both sides changed.
   - Refused history: the commit and reason, and **Accept this history** behind a confirmation.
   - **Join** with the segment mapping (PR 6), **Rotate identity** with the download step and the new-identity prompt
     on the other node (PR 7).
   - Every text through `t()`, plural keys for counts, `npm run catalog:types`. Screenshots in the PR.

9. **Docs and lab (PR 9).**
   - `docs/settings-sync.md`: joining (signing keys first), roles and taking over, pending imports and conflicts,
     refused history and its repair, allowed signers, rotation, and removing a departed node's folder.
   - **Lab** with VM 130 and a second node on the same networks, against `andrebrait/andaru-lab-settings`:
     1. Join the second node as a standby, mapping its management segment, with one other segment unbound.
     2. A change on the active node becomes a pending import on the standby; accept it and see it apply.
     3. Change both nodes at once and resolve the conflict each way.
     4. A standby sends no DDNS update while the active node does.
     5. Push an unsigned commit by hand and see it refused.
     6. Rotate the identity and import it on the standby.
     7. Take over: stop the active node, apply the standby's settings and switch it to active.

## Decisions

Approved by the owner on 2026-12-05. They amend the spec.

- **Rotation in more than one commit** (call 7): the spec says one commit re-encrypts every secret, which the trust
  rules forbid for other nodes' folders. The plan has each node re-encrypt its own folder.
- **Joining maps the management segment** (call 6): the spec says every segment is unbound on a newly joined node.
  Segment IDs differ between nodes, so the plan has the administrator map this node's management (and recovery)
  segment to a repository segment during the join, so a joined node is never cut off from its own web interface.

## Not in this stage

Two active nodes, address or DHCP failover, per-object "this node only" flags, merging, other remote destinations, and
a CLI.
