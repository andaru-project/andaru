# Settings sync through Git, stage 2: sync

**Spec:** [2026-12-02-settings-git-sync-design.md](../specs/2026-12-02-settings-git-sync-design.md), approved by the
owner on 2026-12-02, as amended under **Decisions** below. **Stage 1:** [2026-12-02-settings-git-sync-stage1.md](2026-12-02-settings-git-sync-stage1.md),
merged and run in the lab (#434).

**Goal:** two nodes share their common settings through one repository. Each node pulls, verifies every new commit,
holds a change to `shared/` or its own folder as a pending import until an administrator accepts it, and stops pushing
when both sides changed until the administrator chooses a side. A node has a local role, `active` or `standby`; a
standby sends no DDNS update, places no ACME order and applies nothing until an administrator takes it over. A
second node joins an existing repository, and the sync identity is rotated by moving to a new repository.

**Amended after the review of 2026-12-06** (Decisions). PRs 1, 2 and 3 have landed (#487, #488, #486); the
amendments are in the state machine, the PR table and calls 2 to 9, each marked "review of 2026-12-06".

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
`finishRestore` does, so a save arriving meanwhile is committed after it, on the new branch. No step takes the
authorization lock while it holds the coordinator's lock: the order is the authorization lock first, then `c.mu`
(`sync_api.go:266`, `sync_role.go:92` then `:45`, `sync_signers.go:146` then `:89`), and `executeRestore` takes the
authorization lock itself (`restore_coordinator_linux.go:111`). A step that restores (Accept, join)
therefore reserves under `c.mu`, releases it, restores, and finalizes under `c.mu` again (call 5, review of
2026-12-06). A branch move is always
`update-ref` followed by `read-tree <head>`: the index must hold the new head's tree, or the next commit
(`add -A -- shared nodes/<self>`, then a commit of the whole index) would revert other nodes' folders. Every commit
run also starts with `read-tree HEAD`, so a crash between the two never leaves a stale index behind. A node with a
pending import or conflict commits locally but never pushes.

**Recorded moves** (review of 2026-12-06). Before a step moves the branch or the watermarks it writes its targets
(the head, `Accepted`, `Processed`) to `settings.json` as `Moving`, and clears it once done. At start, and before
any commit run, the coordinator finishes a recorded move, so a crash between `update-ref` and the watermark write
never leaves them disagreeing.

**Reconciling before classifying** (review of 2026-12-06). A push can land while its result is lost (bus topics are
not durable; outbound or the engine restarts), which leaves `Accepted` behind a remote head made of this node's own
commits. Every verified head is reconciled with the local branch before it is classified, under the lock:

1. A head equal to local HEAD acknowledges the push: `Accepted` moves to it.
2. A head that descends from unpushed local commits acknowledges them: `Accepted` moves to the newest unpushed
   commit the head contains (`merge-base --is-ancestor`), and only the commits after it, on either side, are
   classified.
3. A head whose tree equals local HEAD's tree changes nothing: the branch fast-forwards to it (a recorded move) and
   `Accepted` moves to it.

Only then does the diff against `Accepted` classify the head (call 5). Without this, a lost acknowledgement looks
like both sides changing, a false conflict.

**Stage 1 nodes.** A `settings.json` without `Accepted` takes `LastPush.Commit` when the last push was `pushed`;
otherwise the next pull is a first fetch (head strict, history warnings only).

**Disabling and moving.** Disabling keeps `Accepted` and the allowed signers, so re-enabling continues where the node
stopped; a local head is never "occupied". A `configure` that moves the repository or the node clears `Accepted`, the
pending import and any refused head, as `forgetPush` clears the push state.

## PRs

| PR | Content | Depends on |
| --- | --- | --- |
| 1 | Unbound segments: an optional segment `link`, validators that skip an unbound segment, render and preview (landed, #487) | — |
| 2 | Roles: the local role, the DDNS and ACME gates, API (landed, #488) | — |
| 2b | Explicit takeover: a standby refuses to apply (review of 2026-12-06) | 2 |
| 3 | Allowed signers: a local setting with its API, the node's own key at enable (landed, #486) | — |
| 4 | Pull: `Accepted`, catch-up by `Processed`, outbound fetch since `Accepted`, strict range verification | 3 |
| 5 | Pending imports and conflicts: classify, accept, keep this node's, replay unpushed commits | 4 |
| 6 | Join an existing repository | 1, 5 |
| 7 | Rotation by a new repository: a reset of the local history, and docs (replaces in-place rotation, review of 2026-12-06) | 6 |
| 8 | Web: status, pending import and its review, conflict, refused history, join, takeover, moving to a new repository | 2b, 3, 5 (6, 7 as they land) |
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
   - **Follow-up, PR 2b: explicit takeover** (review of 2026-12-06), `internal/engine/applies_api.go`,
     `sync_role.go`, `socket_linux.go`. Nothing stops an apply on a standby today, which would run a second copy of
     the shared DHCP servers, router advertisements, virtual addresses and VPN tunnels.
     - `appliesHandler.create` refuses a new apply on a standby before it renders: `409 CONFLICT` with the key
       `api.apply.standby` ("This node is a standby: it applies nothing until it is taken over. Switch it to active
       first."). The handler gets the role as a `func() bool`, wired from `syncCoordinator.standby` beside
       `followRole`; an unreadable role counts as a standby, as it does for DDNS and ACME.
     - Not gated: previews, confirming or rolling back an apply created before the switch, the boot unit's restore of
       the confirmed generation (a standby keeps running what it runs), and the install seed's apply (a new
       installation is active).
     - Takeover is the existing `PUT /api/v1/sync/role` to `active`, then the ordinary apply. No endpoint is added.
       Takeover addressing needs no code: the standby's own folder holds the addresses it takes over with (spec,
       Roles); call 9 documents it.
     - Web (`SyncPanel.tsx`, the apply screen): `backups.sync.role.description` says a standby applies nothing; the
       apply screen shows the refusal with a link to the role on **System › Backups**.
     - Tests: an apply on a standby is refused with the key and renders nothing; switched to active, the same apply
       goes through; an apply awaiting confirmation when the node becomes a standby can still be confirmed and rolled
       back; an unreadable `settings.json` refuses the apply.
     - Not planned: an alarm on the active node when another node's commit suggests it is active too. Standby nodes
       commit their own folders routinely, so a folder change says nothing about the role, and a role trailer would
       add a commit format for a case the docs prevent (stop the old node first).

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
     `Accepted`. Recorded moves and the reconciliation before classifying (state machine, review of 2026-12-06)
     land here: a held head is reconciled first, so a lost push acknowledgement is never held.
   - **Job:** `gitsync.Fetch` gains `Since` (`Accepted`). With `Since` set, outbound fetches the remote's `main` into
     `refs/remotes/origin/main` of its clone, never into the `refs/heads/main` that pushes use, and runs fetches and
     pushes behind one lock. That lock also serializes fetch against fetch and probe (review of 2026-12-06):
     outbound starts one goroutine per job (`outbound.go:275-286`), and two `sync-fetch` jobs would otherwise write
     the inbox bundle at once. A missing clone, or a `Since` the clone lacks, falls back to a full clone.
   - **History size** (review of 2026-12-06): a restore or join needs the whole history as one bundle within
     `gitsync.BundleMax` (256 MiB), and outbound learns the size only after `bundle create` (`outbound/gitsync.go:487`).
     After each successful push, outbound reports its clone's pack size (`git count-objects -v`, `size-pack`) in the
     result; above three quarters of `BundleMax`, the node raises `sync/historyLarge` (a warning that a restore from
     this repository will soon be refused, and that moving to a new repository, call 7, starts a short history). It
     clears below the threshold. Test: a result over the threshold raises it, one under clears it.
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
       through Accept or Keep. The confirmed head's objects reach the engine as a full bundle of that head (review of
       2026-12-06), as a restore's do, never as an incremental bundle against an `Accepted` the head does not
       descend from: the confirmation names the head, outbound fetches the remote's `main` in full and refuses
       it when it is not that head (the remote moved again), and the engine refuses a bundle whose ref differs
       (`syncFetchChanged`);
     - an unsigned commit, an unknown signer, a merge, a path its signer may not change, a symlinked or oversized
       document. A newer commit on top does not clear it; a rewritten history does, through the same
       confirmation, and so does adding a missing signer (PR 3). A later head equal to `Accepted`, or descending from
       it with its whole range verified, clears the refusal without a confirmation (review of 2026-12-06): history
       was rewritten back onto what this node already took, so there is nothing to confirm. A newer schema or an
       unknown add-on property is not a refusal: it is a pending import that cannot be accepted yet (PR 5).
   - Tests (two engines and outbounds on one bare repository): a node's own push, then a pull, takes nothing; another
     node's folder change is accepted with nothing saved; an administrator's commit with no trailer is accepted, and
     the next local save still commits; each refusal above with nothing saved; a force-push is `diverged` until
     confirmed; a fetch and a push at once both complete. Review of 2026-12-06: a push that landed while its result
     was lost (the result dropped, then a pull) moves `Accepted` and is neither held nor a conflict; a remote head
     made of the first of two unpushed commits acknowledges that one and leaves the second unpushed; a crash after
     `update-ref` and before the watermark write is finished at start; two fetches at once run one after the other;
     after a refused head, a rewritten head on top of `Accepted` clears the refusal without confirmation; a confirmed
     diverged head is read from a full bundle of that head, and a remote that moved again meanwhile is refused.

5. **Pending imports and conflicts (PR 5), new `internal/engine/sync_import.go`.**
   - **Classify** a verified head, once reconciled (state machine), by `git diff --name-only Accepted head`, under
     the lock:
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
     `JoinFromSync` with the pinned catalog, `identity.FromSyncDocuments`, then `previewRestore`.
   - **Joining two writers' folders** (review of 2026-12-06), `internal/config/sync_linux.go`. `JoinFromSync`
     (`:337`) was written for a restore, where one node wrote both sides at once; it refuses a tree whose re-split
     differs from what was read. With two writers, `shared/` and `nodes/<self>/` come from different nodes and
     moments, and four routine cases fail that check, naming the wrong file. The node cannot repair them: it never
     pushes while an import waits, and Keep brings the other node's deletions back. `JoinFromSync` gains a mode for
     imports (a restore keeps the strict one) that resolves them, and reports what it did in the import's preview:
     - **Orphans.** Another node deleted a shared object (a segment, an IPsec connection, an add-on) for which this
       node's folder still holds its own fields. `mergeSync` (`:435`) appends the own fragment as a new item, whose
       re-split leaves `{id}` in `shared/`. The join drops an own fragment whose shared object is gone, and lists it.
       When the dropped fragment binds this node's management or recovery segment, the import cannot be accepted:
       it stays pending with `config.sync.managementSegmentGone`, naming the segment, and Keep is offered.
     - **Schema skew.** Each folder's manifest gives its documents' schema version, and today the merged document
       takes the own folder's. Upgrades work on whole declarations (`decodeSavedWith`, `legacy.go:57`), not on one
       side's fragment, so the join does not upgrade a side alone. A side newer than the node reads is the existing
       newer-schema case. When the own folder is older than `shared/` and did not change since `Accepted` (it is only
       this node's own writing from before its upgrade), the join takes the own side from the node's current saved
       version, split at its schema, instead of the repository's. Any other mismatch (the own folder changed too, or
       `shared/` is the older side, written by a node not yet upgraded) keeps the import pending with
       `config.sync.schemaSkew`, naming both versions; it clears once the other node is upgraded and writes again,
       and Keep is offered.
     - **Secret names on both sides.** A secret name in this node's folder (a PPPoE password) can collide with a
       shared secret another node added. The join refuses with `config.sync.secretOnBothSides`, naming the secret
       and both files; renaming either secret resolves it.
     - **Moved add-on properties.** An add-on upgrade that moves a property from the node side to `shared/` leaves it
       on both sides until this node commits: shared wins and the own copy is dropped, when this node's catalog
       declares it shared. When this node's catalog still declares it node-side, it is the spec's refusal (the
       import waits for the add-on upgrade). A property moved the other way, absent from the own folder and present
       in `shared/` at `Accepted`, keeps this node's saved value.
     The joined declaration is validated as a whole, as today. Whatever the join dropped or took from the store
     differs from the head's own folder, so the run after Accept commits the own folder alone and pushes it.
     Tests (`internal/config`): each case above, joined and then split again, gives back the pruned or upgraded own
     folder and leaves `shared/` byte-identical; a pruned management binding and a secret on both sides are refused
     with their keys; a restore still refuses each case. An import that fails
     validation (a newer schema, an add-on property this node does not know or declares on the other side) stays
     pending with its errors, and **Accept** is refused until the node is upgraded or the errors are gone.
   - **Accept** (`POST /api/v1/sync/import`) takes the same checks as the sync restore: `backups.restore` and
     `backups.exportSecrets`, the account password, an `operationId`, the expected saved version, identity revision
     and head (the pending head, refused with `syncFetchChanged` when a pull replaced it), and the refusal of a
     root-administrator recovery (`sync_restore.go:447`, `:494`, `:537`). It follows the restore authorization the
     owner decided on 2026-12-06 for archive and repository restores alike: an account session gives its password
     and holds `backups.exportSecrets`; an API token restores only when its account has the built-in Administrator
     role and its scope holds every capability (`authz.Catalog()`); root over the socket needs neither. Its steps,
     in the lock order of the state machine (review of 2026-12-06; the first draft ran step 2 under `c.mu`, which
     inverts the order and deadlocks against a role or signer change):
     1. under `c.mu`: check the pending head is still the one asked for, and **reserve** it: write the head and the
        operation ID to `pending.json`, so a crash or a failure resumes the accept. While a reservation stands, a
        pull holds a newer head without replacing the pending import, and the commit run commits nothing, so the
        restored version is never committed onto the old branch. Release `c.mu`;
     2. `executeRestore` with the target `sync:<head>`, which takes the authorization lock. A refusal before the
        restore journal is prepared (a moved saved version, a validation error) clears the reservation and changes
        nothing. A failure after it (the identity publish after the configuration's) keeps the reservation: the
        retry, with the same operation ID, completes through the restore journal, as an archive restore does;
     3. under `c.mu` again, against the reservation (refused if it is gone or names another operation): move the
        branch to the head (a recorded move: `update-ref`, `read-tree`); the node's unpushed commits leave it, and
        their versions stay in the node's settings history;
     4. set `Processed` to the restored version, so no local version saved before it is replayed onto the head, move
        `Accepted` to the head, and clear the reservation.
     The restored version's tree equals the head's, so the next run commits nothing, as the spec requires, except
     where the join pruned or upgraded this node's own folder (below): that run commits the own folder alone and
     pushes it.
   - **Sessions** (review of 2026-12-06): every identity restore deletes every session
     (`identity/restore_linux.go:492`), so an Accept that carried the identity half would sign everyone out for any
     change. Accept leaves the identity half out when the import's users and credentials equal the node's at the
     expected identity revision (the identity preview counts no change), and restores the configuration alone. A real
     change to users or credentials keeps the identity half and its session invalidation, and the preview says
     "accepting signs everyone out".
   - **Resuming:** `GET /api/v1/sync` returns the reservation's operation ID with the pending import (review of
     2026-12-06), so a client that reloaded during an accept resumes it with the same ID instead of starting
     another.
   - **Keep this node's** (`POST /api/v1/sync/keep`, same checks, the expected head included), offered for any pending import, a conflict or not:
     the node writes its current saved version on top of the head, pushes, and moves `Accepted`. Refused when the
     head's schema versions are newer than the node's, and (review of 2026-12-06) when the head's `shared/` holds an
     add-on property this node's catalog does not know or places on the node side, since writing would drop it.
     `Accepted` moves to the remote head Keep built on as soon as the Keep commit exists (the head is taken: its
     changes stay in history), and to the Keep commit itself only on its `pushed` result, as any push moves it; a
     failed push therefore leaves the Keep commit unpushed, not a conflict with the head it was built on.
   - **Notifications:** `sync/import` (an import waits), `sync/conflict` (a choice is needed); both clear when it is
     resolved.
   - **Field-level review** (review of 2026-12-06). The spec's defence against a signed but unwanted change is the
     administrator reading it, and today's preview shows counts only (`backup_api.go:397-435`,
     `RestorePreviewSummary.tsx`). `config.Store.PreviewRestore` (`config/restore_linux.go:98`) and the identity
     preview gain the changed objects: collection, name, change (created, updated, deleted) and the names of the
     changed fields, with secret values never shown (a changed secret is listed by name). Accounts whose password or
     roles change are called out. The preview also says what takes effect on save (DDNS entries, ACME orders,
     notification channels, users and their credentials) and what waits for an apply. The list is capped (the
     first 200 objects, then a count), as the history warnings are. The archive restore's preview shows the same
     (`backup_api.go`), since it is the same function. Tests: an import that changes a rule's action, a DDNS
     entry's host, a channel's recipient and an account's password lists each with its fields and no secret value;
     the cap holds.
   - Tests: the spec's two-engine cases: a change on one node becomes a pending import on the other; accepting saves
     it, and a save of the imported version makes no commit; simultaneous changes are a conflict; a save while an
     import waits makes it a conflict; both choices; a save during Accept is committed after it, on the new branch; a
     refused accept leaves the branch and `Accepted` unchanged; a failure or crash after the journal is prepared is
     completed by the retry with the same operation ID; after a
     fast-forward to the other node's folder change, a local save leaves `nodes/<other>/` unchanged; a push rejected because the other node wrote only its folder is replayed and pushed; an import
     with an unknown add-on property or a newer schema stays pending and cannot be accepted; `pending.json` and the
     API responses hold no secret value. Review of 2026-12-06: an Accept while a role or signer change waits on the
     authorization lock completes both (no deadlock; run under the race detector); a pull during an Accept's
     reservation holds the newer head and replaces nothing; a reload during Accept resumes with the operation ID from
     `GET`; an Accept with unchanged users keeps every session, one with a changed password ends them; Keep's failed
     push leaves `Accepted` at the head it built on; Keep is refused for an unknown shared add-on property; an
     orphan, a schema skew and a moved add-on property are accepted and the own folder is then pushed alone; an API
     token without the Administrator role or the full scope is refused.

6. **Join an existing repository (PR 6).**
   - The panel's occupied state offers **Join** beside **Restore**. `setEnabled` (`sync.go:451`) refuses an occupied
     repository unless the node is joining or restoring, closing the API gap: today only the panel refuses
     (`SyncPanel.tsx:258-262`), and an API enable pushes a second root history that the repository rejects. The
     probe's `empty` answer, made under the pinned host key, decides; an enable with no such probe probes first.
   - **Join mode in verification:** `Verify` and `Documents` gain a join mode that requires `shared/` only, and refuse
     a name whose `nodes/<name>/` exists. Outbound's `fetchSync` passes it through.
   - **Steps:** the allowed signers, then a first fetch (head checks strict, history warnings only), then the identity
     file and passphrase, a new node name, and the **segment mapping**: the repository's segments are listed by name,
     and the administrator says which one this node's management segment is, and its recovery segment if separate.
     Every other repository segment starts unbound.
   - A new `config.JoinNode(shared SyncTree, current Declaration, mapping)` builds the joined declaration: the
     repository's `shared/`, this node's links, and its management and recovery bindings moved onto the mapped
     segments. A repository segment whose ID this node's declaration already has keeps this node's binding (review of
     2026-12-06): a node that rejoins after a move to a new repository (call 7) has the same segment IDs, and mapping
     is asked only for a management or recovery segment whose ID the repository lacks. This node's own secrets (a
     PPPoE link's password, an add-on's node-side secret) are carried into the joined secrets document, so the
     joined declaration resolves them; a name that collides with a shared secret is refused as an import's is
     (call 5). The users and credentials are the repository's, through `identity.FromSyncDocuments` as a restore
     takes them, so the joined node never writes its own users over the other node's. Its management sources must resolve in the joined declaration (aliases the repository lacks are
     refused, named). The whole declaration is validated as usual.
   - Before the join, the docs tell the administrator to add the new node's signing key to the other nodes' allowed
     signers. Otherwise they refuse its first push as an unknown signer, until the key is added (PR 3).
   - **Accounts** (review of 2026-12-06): a join replaces this node's accounts with the repository's, as a restore
     does. It takes the same confirmation and the same warning that every session ends and that the operator signs
     in again with an account from the repository, and it is refused when the repository's users leave no recovery
     administrator (`RequiresRootAdministrator`, refused as the sync restore refuses it, `sync_restore.go:494`).
     The preview lists the accounts that go and come.
   - **Claim first** (review of 2026-12-06). Two installations can pick the same free name; with the first draft, the
     loser had already replaced its settings and users when its push was refused. The join therefore claims the name
     before it saves anything:
     1. build and validate the joined declaration in memory, and write it as a commit on the fetched head (the
        repository's `shared/`, byte-identical, and the new `nodes/<name>/`), signed, on a side ref
        (`refs/andaru/claim`), not on `main`, with a join message and no saved-version trailer;
     2. push it with the fetched head as the expected remote tip (`--force-with-lease=main:<head>`, still a
        fast-forward). A refusal means another node moved `main` first: the join is refused with
        `api.sync.joinRaced`, nothing saved, and the administrator fetches again (a name now taken is refused, as
        above);
     3. once `pushed`, reserve, execute the restore and finalize as Accept does (call 5): `main` moves to the claim
        commit, `Accepted` is the claim commit, and `Processed` the restored version. The restored version's tree
        equals the claim's, so the next run commits nothing. A crash after the push resumes from the reservation with
        the same operation ID: the claim is this node's, on the remote.
   - **Trust baseline** (review of 2026-12-06): a first fetch, for a join as for a restore, trusts the head's whole
     tree once the head verifies (by design, spec "First fetch"). The fetch answer adds the head's subject and its
     `Andaru-Saved-Version` trailer to its signer and date, and each history warning names the paths its commit
     changed, so the administrator confirms what the head is, not only who signed it.
   - **The lost node's key** (review of 2026-12-06): a restore keeps the signers it verified with
     (`sync_restore.go:387`), so the lost node's key stays allowed for `node:<name>` beside the new one, and whoever holds the lost disk can
     still sign as that node. `finishRestore` drops every other key under the restored node's own principal and
     keeps the new key, the administrators and the other nodes; `Accepted` pins the history already verified.
   - Tests: a join from a two-segment repository with one mapped and one unbound; a management source naming a missing
     alias is refused; a name whose folder exists is refused; the new node's first commit leaves `shared/` byte-identical,
     and the existing node pulls the new node's folder and takes nothing. Review of 2026-12-06: two joins under one
     name, the second's push refused, leave the second node's settings, users and sessions unchanged; a crash after
     the claim's push completes on retry; a rejoin keeps the bindings of segments with known IDs; the joining node's
     PPPoE password resolves after the join; a repository without a recovery administrator is refused; an API enable
     on an occupied repository is refused; after a restore, the lost node's old key is no longer an allowed signer;
     the fetch answer carries the head's subject and trailer, and the warnings their paths.

7. **Rotation by a new repository (PR 7)** (review of 2026-12-06; replaces the in-place rotation of the first
   draft, which the owner dropped). Rotating in place cannot work: the repository's history keeps every old
   ciphertext, readable with the old identity, and a node key may rewrite only `shared/` and its own folder
   (`gitsync.May`), so no node can re-encrypt another's. Rotation is therefore a move: one node starts a new, empty
   repository with a new identity, the others join it, and the administrator deletes the old repository. Mostly docs
   (call 9); the code it needs is one action.
   - **What blocks it today:** `generateIdentity` refuses once the local repository holds a commit
     (`errSyncIdentityInUse`, `sync.go:343`), and a restore or join refuses one too (`restorable`,
     `errSyncRestoreCommits`). A node that has ever pushed cannot start a new history or join another repository.
   - **`POST /api/v1/sync/reset`** ("Start a new history"), in `sync.go` and `sync_api.go`: sync disabled, no
     interrupted restore, the account password and `backups.exportSecrets`, as enabling takes (it discards history, so
     it needs no less than enabling), root over the socket neither, audited. It removes the local
     repository (`c.repo`), and clears `Accepted`, `Moving`, the pending import, any refused head and the push state
     (`forgetPush`). Keys, the identity, the allowed signers, the role and the node name stay. Commits it removes
     were pushed to the old repository, or are versions that stay in the node's settings history. Afterwards
     `generateIdentity` is allowed again (no head), and so are a restore and a join.
   - **Steps** (docs): create the new, empty repository and add both nodes' deploy keys. On the first node: disable
     sync, start a new history, enter the new repository URL and confirm its host key, generate and download a new
     identity, enable. On each other node: disable sync, start a new history, enter the new URL, and join with the
     new identity file (call 6; segment bindings with known IDs are kept). Remove a departed node's signing key from
     every node's allowed signers. Then delete the old repository, any clone of it, and the old identity file, and
     change any secret that may have leaked at its source.
   - Outbound's push clone (`<cache>/sync/repo`) is checked to follow the new remote: a clone made for the old one is
     replaced when the remote URL changes, so a push never sends old objects to the new repository.
   - Tests: reset is refused while sync is enabled, without the password and without `backups.exportSecrets`; after a reset the node generates a new
     identity, enables on an empty repository, and pushes a root commit whose history holds no other commit; no
     `ENC[age:…]` value in the new repository decrypts with the old identity; the second node resets and joins and
     keeps its bindings; outbound's push to the new remote carries no object of the old history.

8. **Web (PR 8), `web/src/screens/SyncPanel.tsx`.**
   - Status: the last push, the unpushed commit count, the accepted commit and its signer, the last pull and its
     result, **Sync now**.
   - Pending import: the head's signer and date, `RestorePreviewSummary`, errors, **Accept** and **Keep this node's
     settings**, with Keep's refusal when the schema is newer; a conflict says both sides changed. Review of
     2026-12-06: the field-level review (call 5) lists each changed object with its changed fields, calls out
     accounts whose password or roles change, says what takes effect on save and what waits for an apply, and says
     when accepting signs everyone out; the join's pruned or kept own parts are listed; a client that reloads during
     an accept resumes it with the operation ID from `GET`.
   - Refused history: the commit and reason, and **Accept this history** behind a confirmation.
   - **Join** with the segment mapping, the accounts it replaces and the head's subject and trailer (PR 6); **Start a
     new history** behind a confirmation, in the disabled state (PR 7); the standby's refusal on the apply screen and
     a role description that says a standby applies nothing (PR 2b); the `sync/historyLarge` warning (PR 4).
   - Every text through `t()`, plural keys for counts, `npm run catalog:types`. Screenshots in the PR.

9. **Docs and lab (PR 9).**
   - `docs/settings-sync.md`: joining (signing keys first, switch the new node to standby first), roles and taking
     over (stop or cut off the old node first; jobs already handed to outbound finish; the standby's own folder holds
     the addresses it takes over with, and a client-facing address on the management segment is a shared virtual
     address), pending imports and conflicts, refused history and its repair, allowed signers, rotation by a new
     repository (call 7's steps, deleting the old repository), and removing a departed node's folder.
   - **Lab** with VM 130 and a second node on the same networks, against `andrebrait/andaru-lab-settings`:
     1. Join the second node as a standby, mapping its management segment, with one other segment unbound.
     2. A change on the active node becomes a pending import on the standby; accept it, see it saved, and see the
        standby refuse to apply it.
     3. Change both nodes at once and resolve the conflict each way.
     4. A standby sends no DDNS update while the active node does.
     5. Push an unsigned commit by hand and see it refused.
     6. Rotate: move both nodes to a new repository with a new identity, then delete the old one.
     7. Take over: stop the active node, switch the standby to active, then apply and confirm its settings.

## Decisions

Approved by the owner on 2026-12-05. They amend the spec.

- **Rotation in more than one commit** (call 7): the spec says one commit re-encrypts every secret, which the trust
  rules forbid for other nodes' folders. The plan has each node re-encrypt its own folder. Superseded on 2026-12-06:
  rotation is a move to a new repository (below).
- **Joining maps the management segment** (call 6): the spec says every segment is unbound on a newly joined node.
  Segment IDs differ between nodes, so the plan has the administrator map this node's management (and recovery)
  segment to a repository segment during the join, so a joined node is never cut off from its own web interface.

### Review of 2026-12-06

Five independent reviews of the stage 1 code and this plan, then a pass that checked each finding against the code
(main at `3338a8f2`). The owner's decisions amend the spec, which records them; the plan changes as follows.

- **Rotation is a new repository** (call 7, replacing in-place rotation): history keeps old ciphertexts, and no node
  may re-encrypt another's folder. The only code is a reset of the local history.
- **Explicit takeover** (PR 2b): a standby refuses to apply until it is switched to active, since nothing stopped an
  applied standby from running a second copy of the shared services. Takeover addressing lives in the standby's own
  folder (spec, Roles), so it needs no code.
- **Lock order** (state machine, call 5): Accept ran the restore, which takes the authorization lock, under `c.mu`,
  the reverse of every other path. It now reserves, restores without `c.mu`, and finalizes against the reservation.
- **Reconciliation** (state machine, call 4): a push whose result was lost looked like a conflict. Heads are
  reconciled by ancestry and tree before they are classified; branch moves are recorded and finished at start;
  `GET` returns a pending accept's operation ID.
- **Sessions** (call 5): every Accept ended every session. Accept leaves the identity half out when users and
  credentials are unchanged.
- **Field-level review** (calls 5, 8): counts alone gave the administrator nothing to judge a signed change by.
- **Two writers** (call 5): joining `shared/` with this node's folder failed on orphans, schema skew, secret names on
  both sides and moved add-on properties, and the node could not repair it. The join resolves each, or keeps the
  import pending with a key that names the cause.
- **Join** (call 6): the name is claimed by a push before anything is saved; the node's own secrets are carried;
  accounts are replaced with the restore's confirmation and recovery-administrator refusal; a rejoin keeps known
  bindings; `setEnabled` refuses an occupied repository.
- **Smaller** (calls 4 to 6): Keep moves `Accepted` to the head it built on and refuses unknown shared add-on
  properties; a confirmed diverged head arrives as a full bundle of that head; a rewritten head on top of `Accepted`
  clears a refusal without confirmation; a restore drops the lost node's key; first fetches show the head's subject,
  trailer and the paths behind each warning; a large history warns before a restore would be refused; fetches are
  serialized against each other too.
- **Restore authorization** (call 5): Accept follows the owner's decision for every restore: an account session
  gives its password and holds `backups.exportSecrets`; an API token needs its account to have the built-in
  Administrator role and a scope with every capability; root over the socket needs neither.

### Open questions

Asked of the owner after the review of 2026-12-06; the plan builds what is written above until they are answered.

- **A standby's own management changes.** A standby refuses every apply (PR 2b), so a change to its own management
  path (its management address or allowed sources) waits until it is taken over. Is that acceptable, or does a
  standby need an apply limited to its management path?
- **Schema skew with the older `shared/`** (call 5). When `shared/` was written by a node not yet upgraded, the import
  waits with `config.sync.schemaSkew` until that node is upgraded and writes again, with Keep offered meanwhile. Is
  waiting acceptable, or should the join upgrade the older side?

## Not in this stage

Two active nodes, address or DHCP failover, automatic takeover, managing several instances from one, per-object
"this node only" flags, merging, other remote destinations, and a CLI.
