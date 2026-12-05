# Settings sync through Git, stage 2: sync

**Spec:** [2026-12-02-settings-git-sync-design.md](../specs/2026-12-02-settings-git-sync-design.md), approved by the
owner on 2026-12-02. **Stage 1:** [2026-12-02-settings-git-sync-stage1.md](2026-12-02-settings-git-sync-stage1.md),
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
- **Verification** (`internal/gitsync/verify.go`): `Verify` checks one commit strictly. `History` checks a range but
  only warns, and falls back to the whole history when `since` is not an ancestor.
- **Fetch:** `sync-fetch` clones the whole repository each time and writes a full bundle to the inbox under a fixed
  name. Outbound already keeps a persistent bare clone for pushes (`<cache>/sync/repo`).
- **Push:** a rejected push only notifies; `Result.Behind` marks a non-fast-forward.
- **Joining:** the panel refuses a non-empty repository, in the UI only (`SyncPanel.tsx:244`). `setEnabled` does not
  check, so an API enable on an occupied repository would push a second root history and be rejected.
- **Validation** has no warning channel (`FieldError` has no severity), and a segment's `link` is required by the
  schema. Render already leaves out a segment whose link is not usable (`internal/render/resolve.go:140`) and reports
  render findings with a warning level.
- **Roles** do not exist. The safe-mode gates in `acme.go` `check` and `trigger` are the precedent for gating ACME;
  DDNS publishes jobs only from `ddnsCoordinator.schedule` (`ddns.go:423`).

## PRs

| PR | Content | Depends on |
| --- | --- | --- |
| 1 | Unbound segments: an optional segment `link`, validators that skip an unbound segment, preview findings | — |
| 2 | Roles: the local role, the DDNS and ACME gates, API | — |
| 3 | Allowed signers: a local setting with its API, the node's own key added at enable | — |
| 4 | Pull: outbound fetch since the accepted commit, strict range verification, the engine's accepted commit | 3 |
| 5 | Pending imports and conflicts: classify a pulled head, accept, keep this node's, replay unpushed commits | 4 |
| 6 | Join an existing repository | 1, 5 |
| 7 | Identity rotation | 5 |
| 8 | Web: status, pending import, conflict, signers, role, join, rotation | 2, 3, 5 (6, 7 as they land) |
| 9 | Docs and lab with two nodes | all |

Each PR gets its own review round. PRs 1, 2 and 3 can be built in parallel. The web panel grows with each engine PR
where that is small (PR 2's role selector, PR 3's signers list), and PR 8 holds the larger screens.

## Calls

1. **Unbound segments (PR 1), `internal/config`, `internal/render`.**
   - `schema.json`: a segment's `link` becomes optional. A segment with no `link` is **unbound**; it may not have
     `addressing`, the `addressing` belonging to the link side of the split.
   - Validators skip an unbound segment where they read its own addresses, instead of refusing:
     - topology (`validateTopology`, `validate.go:276`): no link-exists or MTU check for it;
     - DHCP and DNS (`services.go`: `servedPrefix`, `servedV6`, `ownAddresses`, `listensOn`), delegated DHCPv6
       (`dhcp6_delegated.go`);
     - UPnP (`upnp.go:84`, `:98`), add-on listen places (`addon_ports.go:62`, `addons.go:577`), virtual addresses
       (`virtual.go:66`, `:244`), NAT's own addresses (`nat.go:249`), DDNS (`ddns.go:120`).
   - Refused even unbound: the management segment and the recovery segment (`policy.go:384`, `:413`). A node must
     reach its own management path; joining binds it before anything is saved (PR 6).
   - Render leaves an unbound segment out as it does an unusable link (`resolve.go:140`), and adds a warning finding
     per unbound segment, which the preview lists. The two `d.Links[r.index[s.Link]]` reads (`nat.go:269`,
     `nft.go:150`) gain the same `usable` guard their callers have.
   - Binding is the ordinary segment edit; the web segment editor offers "not bound on this node".
   - Tests: a declaration with an unbound segment that DHCP, UPnP, a virtual address and a rule name validates, and
     renders without them, with one warning each; an unbound management segment is refused; split and join keep an
     unbound segment unbound.

2. **Roles (PR 2), `internal/engine`.**
   - The role is host state, in `settings.json` (`Role`, `"active"` by default, the stage 1 behaviour). It is not in
     the declaration, so it is never synced, exported or restored.
   - `GET /api/v1/sync` shows it; `PUT /api/v1/sync/role` sets it, needs `backups.create` and fresh
     reauthentication, and is audited. It works with sync disabled too, so a standby can be prepared before its first
     pull.
   - DDNS: `ddnsCoordinator.schedule` asks for no job on a standby, and keeps observing addresses and serving status;
     `updateNow` is refused with a `msg.Key` naming the role.
   - ACME: `check` places no renewal and `trigger` refuses an order on a standby, mirroring the safe-mode gates
     (`acme.go:265`, `:317`).
   - A role change nudges both coordinators, so an active node catches up at once.
   - Tests: a standby publishes no DDNS job and starts no ACME order, observed with `synctest.Wait()`; switching to
     active publishes the pending update.

3. **Allowed signers (PR 3), `internal/engine/sync.go`, `sync_api.go`.**
   - `AllowedSigners` becomes the node's setting for every verification, not only a restore's.
   - Enabling adds the node's own signing key as `node:<name>` when it is missing, so a single node verifies its own
     history. A restore keeps the list it verified with plus the new key.
   - `PUT /api/v1/sync/signers` replaces the list: `gitsync.ParseSigners`, at most `MaxSigners`, fresh
     reauthentication, `backups.exportSecrets` (a signer can change secrets), audited with the principals and key
     fingerprints. The node's own key cannot be removed while sync is enabled.
   - `configure` (`sync.go:433`) no longer clears the list on a URL or node change; it is cleared only by disabling.
   - `GET /api/v1/sync` lists the principals and fingerprints.
   - Tests: enable adds the own key; replacing the list is refused without the password or capability; a malformed
     line is refused with its line number.

4. **Pull (PR 4), `internal/gitsync`, `internal/outbound/gitsync.go`, `internal/engine/sync.go`.**
   - **State:** `settings.json` gains `Accepted`, the last remote commit the node accepted. Enabling on an empty
     repository sets it to the node's first pushed commit; a restore sets it to the restored head; each accepted pull
     moves it.
   - **Job:** `gitsync.Fetch` gains `Since` (the accepted commit). With `Since` set, outbound fetches `main` into its
     persistent clone instead of cloning, so a pull costs only the new objects.
   - **Strict verification:** a new `gitsync.Range(git, since, head, node, signers)`:
     1. `merge-base --is-ancestor since head`, else a `diverged` error: no fall-back to the whole history.
     2. Every commit in `since..head`, oldest first: signed by an allowed signer, not a merge, its diff within its
        signer's principal (`May`), and the documents of the head (`Documents`).
     3. The first commit that fails stops the range with its error; the result names it.
     `History` stays for the first fetch, whose earlier commits only warn.
   - **Bundle:** an incremental bundle `since..head` in the inbox as `pull.bundle`, beside `restore.bundle`, so a pull
     never overwrites a restore's. The engine fetches it with `transfer.fsckObjects` into `refs/andaru/pulled` and
     verifies the range again on its own copy, as a restore does (`sync_restore.go:255`).
   - **Engine loop:** `cycle` asks for a pull every `PullEvery` (5 minutes), on **Sync now**, and at once after a
     rejected push with `Behind`. Asks use the push's ID and lease pattern.
   - **Refusals** raise a notification `sync/refused` that names the commit and the reason, with nothing saved:
     - `diverged`: the head does not descend from `Accepted`. The node stops pushing and pulling until an
       administrator confirms the new head on this node (`POST /api/v1/sync/accept-history` with the head, fresh
       reauthentication, audited), after which it is checked from that head as a first fetch;
     - an unsigned commit, an unknown signer, a merge, a path its signer may not change, a symlinked or oversized
       document. A newer commit on top does not clear it: only a rewritten history does, through the same
       confirmation.
   - Tests (two engines and outbounds on one bare repository): a head with only another node's folder changed is
     accepted with nothing saved; each refusal above with nothing saved; a force-push is `diverged` until confirmed.

5. **Pending imports and conflicts (PR 5), `internal/engine/sync_import.go`.**
   - **Classify** a verified head against `Accepted` by `git diff --name-only Accepted head`:
     - only other nodes' folders: accept it. With unpushed commits, **replay** them: for each, oldest first, write
       its `shared/` and own folder onto the new head and commit it with the same message, re-signed. The paths do
       not overlap, so no content changes. Then push;
     - `shared/` or the node's own folder changed, and no unpushed commits: a **pending import**;
     - both sides changed (unpushed commits too): a **conflict**, which is a pending import the administrator must
       resolve with one of the two choices.
   - **Pending import** (`<stateDir>/sync/pending.json`, `0600`): the head, its signer and date, and the preview.
     The documents are read from the commit when needed, never stored apart. The node stops pushing while one waits.
     A later pull replaces it with the newer head.
   - **Building it** reuses the restore's document path (`readRestore`'s second half): `readTree`, `DecryptSecrets`,
     `JoinFromSync` with the pinned catalog, `identity.FromSyncDocuments`, then `previewRestore`. An import that fails
     validation (a newer schema, an add-on property this node does not know or declares on the other side) stays
     pending with its errors; accepting it is refused until the node is upgraded or the errors are gone.
   - **Accept** (`POST /api/v1/sync/import`, the head and the expected saved version and identity revision, fresh
     reauthentication, `backups.restore`): `executeRestore` with the target `sync:<head>`, then a commit on top of the
     head with `restoredFrom` = the head, so the node's history continues from it. `Accepted` moves to the head. The
     local versions it replaces stay in the node's settings history. Applying stays the ordinary apply.
   - **Keep this node's** (`POST /api/v1/sync/keep`, same checks): the node writes its current saved version on top
     of the head and pushes; `Accepted` moves to the head. Refused when the head's schema versions are newer than the
     node's.
   - **Notifications:** `sync/import` (an import waits), `sync/conflict` (a choice is needed); both clear when it is
     resolved.
   - Tests: the spec's two-engine cases: a change on one node becomes a pending import on the other; accepting saves
     it and the accepting node's next commit is empty; simultaneous changes are a conflict; both choices; a push
     rejected because the other node wrote only its folder is replayed and pushed; an import with an unknown add-on
     property stays pending and cannot be accepted.

6. **Join an existing repository (PR 6).**
   - The panel's "occupied" state offers **Join** beside **Restore**. `setEnabled` refuses an occupied repository
     unless the node is joining or restoring, closing the API gap.
   - **Join** takes the allowed signers, then a first fetch (head checks strict, history warnings only, as a
     restore), then the identity file and passphrase, and a new node name whose folder does not exist.
   - The joined declaration is the repository's `shared/` and the node's current node side: its links, management,
     and its bindings of segments the repository also has (matched by segment ID).
   - The node's management and recovery segments must exist in the repository's `shared/` and be bound, or the join
     is refused with the missing segments named. The administrator first adds them on the existing node (they are
     then shared), or joins a node whose management segment the repository already has.
   - Every other shared segment is unbound on the joined node. The preview lists them.
   - Saving uses the restore's execute path, then the node writes its folder on top of the head and pushes.
     `Accepted` is the head.
   - Tests: a join from a two-segment repository with one bound and one unbound; a join whose management segment the
     repository lacks is refused; a name whose folder exists is refused.

7. **Identity rotation (PR 7).**
   - `POST /api/v1/sync/identity/rotate` (fresh reauthentication, `backups.exportSecrets`, audited, refused while an
     import or conflict waits): generate a new identity, write it, set `IdentityExported` false, and commit `shared/`
     and the node's folder re-encrypted to it (`EncryptSecrets` re-encrypts everything, as no old ciphertext decrypts
     with the new identity). Pushing waits until the new identity file is downloaded.
   - **Other nodes' folders:** a node key may change only `shared/` and its own folder (`gitsync.May`), so the
     rotating node cannot re-encrypt another node's folder in the same commit. Each other node re-encrypts its own
     folder when it imports the new identity file: a pulled head whose `shared/` secrets fail to decrypt with its
     identity becomes a pending import that asks for the new identity file. The folder of a node that left keeps the
     old encryption; the docs say to remove it with an administrator-signed commit. This amends the spec's "in one
     commit".
   - Catch-up commits run before the swap, so `commitVersion` never decrypts an old commit's users with the new
     identity.
   - Tests: rotation re-encrypts every value in `shared/` and the own folder, and none decrypts with the old
     identity; the other node's pull asks for the new identity and, given it, re-encrypts its folder; a rotation
     while an import waits is refused.

8. **Web (PR 8), `web/src/screens/SyncPanel.tsx`.**
   - The panel (621 lines) splits into a status section and a setup section, each its own component, before it grows.
   - Status: the last push, the accepted commit and its signer, the last pull and its result, **Sync now**.
   - Pending import: the head's signer and date, `RestorePreviewSummary`, errors, **Accept**; a conflict adds **Keep
     this node's settings**, with its refusal when the schema is newer.
   - Refused history: the commit and reason, and **Accept this history** behind a confirmation.
   - Allowed signers (PR 3), role (PR 2), **Join** (PR 6), **Rotate identity** with the download step (PR 7).
   - Every text through `t()`, plural keys for counts, `npm run catalog:types`. Screenshots in the PR.

9. **Docs and lab (PR 9).**
   - `docs/settings-sync.md`: joining, roles and taking over, pending imports and conflicts, refused history and how
     to repair it, allowed signers, rotation, and removing a departed node's folder.
   - **Lab** with VM 130 and a second node on the same networks, against `andrebrait/andaru-lab-settings`:
     1. Join the second node as a standby, with one segment bound and one unbound.
     2. A change on the active node becomes a pending import on the standby; accept it and see it apply.
     3. Change both nodes at once and resolve the conflict each way.
     4. A standby sends no DDNS update while the active node does.
     5. Push an unsigned commit by hand and see it refused.
     6. Rotate the identity and import it on the standby.
     7. Take over: stop the active node, apply the standby's settings and switch it to active.

## Decisions for the owner

- **Rotation in more than one commit** (call 7): the spec says one commit re-encrypts every secret, which the trust
  rules forbid for other nodes' folders. The plan has each node re-encrypt its own folder.
- **Joining keeps the node's own bindings** (call 6): the spec says every segment is unbound on a newly joined node.
  The plan also requires the management segment to be shared and bound before the join, so a joined node is never
  cut off from its own web interface.

## Not in this stage

Two active nodes, address or DHCP failover, per-object "this node only" flags, merging, other remote destinations, and
a CLI.
