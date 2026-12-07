# Settings sync through Git, stage 2: sync

**Spec:** [2026-12-02-settings-git-sync-design.md](../specs/2026-12-02-settings-git-sync-design.md), approved by the
owner on 2026-12-02, as amended under **Decisions** below. **Stage 1:** [2026-12-02-settings-git-sync-stage1.md](2026-12-02-settings-git-sync-stage1.md),
merged and run in the lab (#434).

**Goal:** two nodes share their common settings through one repository. Each node pulls, verifies every new commit,
holds a change to `shared/` or its own folder as a pending import until an administrator accepts it, and stops pushing
when both sides changed until the administrator chooses a side. A node has a local role, `active` or `standby`; a
standby sends no DDNS update, places no ACME order, asks for no alias feed it does not run and accepts no apply until
an administrator takes it over. A second node joins an existing repository, and the sync identity is rotated by moving
to a new repository.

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
- **Joining:** the panel refuses a non-empty repository, in the UI only (`SyncPanel.tsx:258`). `setEnabled` does not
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
- **`Processed`:** the last saved version written. Catch-up starts after `Processed`; HEAD's trailer is read only
  when HEAD is the node's own commit: after `Accepted`, its committer being the node's name as the engine writes it
  (PR 4: a zero
  `Processed` cannot mean "nothing recorded", since a fresh store's first version is 0, and a crash between a commit
  and the `Processed` write must not commit older versions again on top of it). A commit with no trailer (another
  node's, an administrator's) is never a reason to stop committing, and another node's trailer never moves catch-up.

**Branch moves.** Every step that moves `main`, `Accepted` or `Processed` runs under the coordinator's lock, as
`finishRestore` does, so a save arriving meanwhile is committed after it, on the new branch. No step takes the
authorization lock while it holds the coordinator's lock: the order is the authorization lock first, then `c.mu`
(`sync_api.go:266`, `sync_role.go:92` then `:45`, `sync_signers.go:146` then `:89`), and `executeRestore` takes the
authorization lock itself (`restore_coordinator_linux.go:112`). A step that restores (Accept, join)
therefore reserves under `c.mu`, releases it, restores, and finalizes under `c.mu` again (call 5, review of
2026-12-06). A branch move is always
`update-ref` followed by `read-tree <head>`: the index must hold the new head's tree, or the next commit
(`add -A -- shared nodes/<self>`, then a commit of the whole index) would revert other nodes' folders. Every commit
run also starts with `read-tree HEAD`, so a crash between the two never leaves a stale index behind. A node with a
pending import or conflict commits locally but never pushes.

**Write order** (review of 2026-12-06). A step that moves the branch writes `Processed` first, then moves the branch
(`update-ref`, `read-tree`), then writes `Accepted`. A crash after `Processed` and before the move leaves the saved
versions up to `Processed` uncommitted, which the step's retry writes again (Keep writes the current version; an
accept resumes from its reservation, call 5; a join stopped before its branch move is run again, call 6). A crash
after the move and before `Accepted` leaves `Accepted` behind a branch that already holds the head, which the next
pull's reconciliation (below) moves. Writing `Accepted` before the move instead would leave it on a commit the
branch does not contain. No other record of a move is kept: the reservation covers the steps that restore, and
reconciliation covers the rest.

**Reconciling before classifying** (review of 2026-12-06). A push can land while its result is lost (bus topics are
not durable; outbound or the engine restarts), which leaves `Accepted` behind a remote head made of this node's own
commits. Every verified head is reconciled with the local branch before it is classified, under the lock:

1. A head that contains local commits after `Accepted` acknowledges them: `Accepted` moves to the newest local
   commit the head contains (`merge-base --is-ancestor`), local HEAD included. Only the commits after it, on either
   side, are classified; a head then equal to `Accepted` is no change, and the remaining unpushed commits are pushed
   as they are, never replayed.
2. A head whose tree equals local HEAD's tree changes nothing in the settings: the branch is reset to the head and
   `Accepted` moves to it. This is not a fast-forward: unpushed commits leave the branch, and their versions stay in
   the node's settings history; `Processed` does not change.

Only then does the diff against `Accepted` classify the head (call 5). Without this, a lost acknowledgement looks
like both sides changing, a false conflict.

**Stage 1 nodes.** A `settings.json` without `Accepted` takes `LastPush.Commit` when the last push was `pushed`;
otherwise the next pull is a first fetch (head strict, history warnings only).

**Disabling and moving.** Disabling keeps `Accepted` and the allowed signers, so re-enabling continues where the node
stopped; a local head is never "occupied". A `configure` that moves the repository (its URL or its host key) or the
node clears the pending import and any refused head, as `forgetPush` clears the push state, and keeps `Accepted`
(the owner's decision of 2026-12-06): a moved copy of the same repository then continues from it, and a repository
that holds another history is `unrelated` on the first pull (call 4). Only reset (call 7) clears `Accepted`. A move
never rotates: on an empty repository the node pushes its whole history, still encrypted to its identity.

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
and PR 3's signer list in those PRs; PR 8 holds the larger screens, and first splits `SyncPanel.tsx` (668 lines) into a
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
     - `appliesHandler.create` refuses an apply on a standby before it renders, for an account or a token, its own
       management changes included (the owner's decision of 2026-12-06): `409 CONFLICT` with the key
       `api.apply.standby` ("This node is a standby: it accepts no apply until it is taken over. Switch it to active
       first."). The handler gets the role as a `func() bool`, wired from
       `syncCoordinator.standby` beside `followRole`; an unreadable role counts as a standby, as it does for DDNS and
       ACME.
     - Not gated: root over the socket (`andaru apply`, `cmd/andaru/ctl.go:323`), which is the operator at the
       console and the repair path when `settings.json` cannot be read (then `setRole` fails on the same file,
       `sync_role.go:47`, and only root can fix or remove it); previews; the boot unit's restore of the confirmed
       generation (a standby keeps running what it runs).
     - `setRole` refuses to switch to standby while an apply awaits confirmation (`api.sync.roleApplyPending`), so no
       apply is confirmed on a standby: confirm or roll it back first. As built (PR 2b), the check is the role
       handler's, not `setRole`'s: the switch runs inside `appliesHandler.unlessAwaiting`, which holds the applies
       lock, so it cannot race an apply that is rendering, and that lock is taken before the authorization lock the
       handler's password check holds, as an apply takes them (`setRole` runs under the authorization lock, so taking
       the applies lock there would invert that order); it answers `409 APPLY_IN_PROGRESS`. The apply's and the alias
       refresh's refusals answer `409` with the code `STANDBY`, which the apply screen matches to link the role. A standby gets its management-only generation
       by a documented order, with no mechanism (spec, Roles): apply it while active, then switch.
       The install seed's apply (`install_seed.go:239`) runs as root (`install_seed.go:304`), so it is not gated
       either; a new installation has no `settings.json` anyway, which reads as active (`sync.go:289`).
     - Takeover is the existing `PUT /api/v1/sync/role` to `active`, then the ordinary apply. No endpoint is added.
       Takeover addressing needs no code: the standby's own folder holds the addresses it takes over with (spec,
       Roles); call 9 documents it.
     - Web (`SyncPanel.tsx`, the apply screen): `backups.sync.role.description` says a standby accepts no apply; the
       apply screen shows the refusal with a link to the role on **System › Backups**.
     - Tests: an apply on a standby is refused with the key and renders nothing, for an account and for a token;
       root over the socket applies on a standby; switched to active, the same apply goes through; switching to
       standby is refused while an apply awaits confirmation; an unreadable `settings.json` refuses an account's
       apply and not root's.
     - Not planned: an alarm when another node's commit suggests a second active node; folder changes say nothing
       about the role.
     - **Save-time effects on a standby** (the owner's decision of 2026-12-06, after a second review),
       `aliasfeeds.go`, `aliases_api.go`, `sync_role.go`:
       - Alias feeds: `aliasFeeds.schedule` asks on a standby only for sources the live generation uses (`w.live`),
         so the running filter's sets stay fresh, and skips sources only the saved head names: they are URLs from
         settings the standby has not applied. Skipped sources stay wanted, so their kept lists are not removed.
         `refresh` asks on a standby only for sources with `w.live`, and refuses an alias with none with `409` and
         `api.aliases.refreshStandby`, after the `404` for an alias the saved head lacks (`aliasesFeedNotFound`).
         `aliasFeeds.standby` is wired from `syncCoordinator.standby` in `followRole`. A request published before the
         switch still completes, as a DDNS job does: no recall is added.
       - Certificate placement is not gated: it writes only files of services the live generation runs, which on a
         prepared standby is the management certificate. A standby places no ACME order, so placing the active
         node's renewal on save, and at start, is what keeps its own web interface's certificate from expiring,
         for a certificate the repository holds. A certificate only this node had is not in the repository's PKI,
         so the join refuses a management binding that names one, by name (call 6), and the docs prepare a standby
         with the built-in certificate; the takeover's apply binds a shared certificate.
       - `followRole` gains the alias feeds (`feeds *aliasFeeds`, wired in `socket_linux.go`), and `roleChanged`
         nudges them too, so a node switched to active asks at once for its due saved sources, not at the takeover's
         apply. A source skipped while the node was a standby is due by then, since it was not asked for; one
         asked for while the node was last active waits out its interval. Dynamic alias sets fill as those answers
         arrive.
       - Not gated: notification channels (a standby reports on itself, so both nodes may send alerts), users and
         credentials (the administrator signs in to take over), the pruner, the secrets file, commits, and releasing
         the boot hold, which starts the add-ons of the live generation.
       - Docs: `docs/settings-sync.md`'s role description and its list of what takes effect on save say a standby
         fetches only the alias feeds its applied configuration uses, and still installs renewed certificates for
         the services it runs.
       - Tests: a standby asks for a live source and not for a saved-only one, shown with `synctest.Wait()`; a
         refresh on a standby of an alias with no live source is refused with the key; switched to active, the
         saved-only source is asked for; a standby places a certificate renewed in the saved head for its management
         service. As built (PR 2b), the last is not a test: `certSync` never reads the role, so a test would show
         nothing a role change could break; the role reaches only what `followRole` wires.

3. **Allowed signers (PR 3), `internal/engine/sync.go`, `sync_api.go`.**
   - `AllowedSigners` becomes the node's setting for every verification, not only a restore's.
   - Enabling adds the node's own signing key as `node:<name>` when it is missing, so a single node verifies its own
     history. A restore keeps the list it verified with, plus the new key (PR 6 then drops the lost node's other
     keys under its principal; the user docs change with it).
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
     `Accepted`. The write order and the reconciliation before classifying (state machine, review of 2026-12-06)
     land here: a held head is reconciled first, so a lost push acknowledgement is never held.
   - **Job:** `gitsync.Fetch` gains `Since` (`Accepted`). With `Since` set, outbound fetches the remote's `main` into
     `refs/remotes/origin/main` of its clone, never into the `refs/heads/main` that pushes use, and runs fetches and
     pushes behind one lock. That lock also serializes fetch against fetch and probe (review of 2026-12-06):
     outbound starts one goroutine per job (`outbound.go:275-286`), and two `sync-fetch` jobs would otherwise write
     the inbox bundle at once. A missing clone, or a `Since` the clone lacks, falls back to a full clone.
   - **Strict verification:** a new `gitsync.Range(git, since, head, node, signers)`:
     1. `merge-base --is-ancestor since head`, else a `diverged` error: no fall-back to the whole history.
     2. Every commit in `since..head`, oldest first: signed by an allowed signer, not a merge, its diff within its
        signer's principal (`May`).
     3. The head's documents (`Documents`).
     4. The first commit that fails stops the range; the result names it and the reason.
     `History` stays for a first fetch, whose earlier commits only warn.
   - **Bundle:** an incremental bundle `since..head` in the inbox as `pull.bundle`, beside `restore.bundle`, so a pull
     never overwrites a restore's. The engine fetches it with `transfer.fsckObjects` into `refs/andaru/pulled` and
     runs `Range` again on its own copy, as a restore verifies its head (`sync_restore.go:266-267`). A head equal to
     `Since` is answered "no change", with no bundle: git refuses an empty one.
   - **Engine loop:** `cycle` asks for a pull every `PullEvery` (5 minutes), on **Sync now**
     (`POST /api/v1/sync/pull`), and at once after a rejected push with `Behind`, with the push's ID and lease pattern.
   - **Outcome in this PR:** a head that changes only other nodes' folders, with no unpushed commits, is accepted
     (`Accepted` moves, the branch fast-forwards). Every other verified head is **held**: recorded, notified, nothing
     saved, pushing stopped. PR 5 turns held heads into imports, conflicts and replays.
   - **Refusals** raise a notification `sync/refused` that names the commit and the reason, with nothing saved:
     - `unrelated` (the owner's decision of 2026-12-06): the head has another root commit than the local branch, as
       after a URL change to a repository that holds another history. Outbound's clone lacks `Accepted` then, so the
       check is made there, before `diverged`: `gitsync.Fetch` carries the local root commit beside `Since`, and a
       head whose `rev-list --max-parents=0` does not hold it is `unrelated`. No confirmation adopts it, since its
       secrets are encrypted to another identity: `POST /api/v1/sync/history` refuses it too, and the key
       (`gitsync.unrelated`, PR 4: the check is gitsync's, run by outbound and the engine alike) says to fix the URL, or to start a new history (call 7) and join. A rejected push
       followed by this pull ends the same way. A rewritten history keeps its root and stays `diverged`;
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
   - **As built (PR 4).** A pull is a `gitsync.Fetch` with `Root` (and `Since`, or `Head` for a confirmation), answered
     on the fetch result topic and told apart from a restore's fetch by its ID. `gitsync.Pulled` is the one check, run by
     outbound and again by the engine: `Related`, then `Range` with `Since` or `Verify` without. The node keeps two
     records in `settings.json` besides `Accepted`: `Held` (a verified head not taken) and `Refused` (a refused head
     and its reason); either stops pushing, and so does a failed commit (its `Processed` may be stale, and a pushed
     head becomes `Accepted`, whose trailer catch-up no longer reads). A push is otherwise decided by the last push
     result, never by `Accepted` alone: a node moved to an empty repository must push what it took from the old one. A pull that settles with
     nothing held or refused forgets a push rejected as behind, so the push is asked for again. A pull whose `Since`
     is no longer the one pulls verify from (a push result moved `Accepted` meanwhile) is dropped and asked for again.
     A node without `Accepted` (a stage 1 node whose last push did not land) checks the range after the newest commit
     of its own the head holds, as strictly as from `Accepted`. The engine refuses a confirmation's result that names
     another head than the confirmed one, whatever outbound says. A restart between a confirmed head's branch move
     and its `Accepted` leaves the branch on the refused head, which the next run takes. `Range` calls a head
     diverged only when `Since` is not its ancestor or not in the repository: any other git failure is no refusal.
     A diverged or
     unrelated refusal stops the periodic pull, but **Sync now** still pulls, so a remote put back onto `Accepted`
     clears it. A confirmed diverged head is held with `Confirmed`, and later pulls verify from it rather than from
     `Accepted`, which the branch does not leave until Accept or Keep (PR 5): from `Accepted` every later pull would be
     `diverged` again. A head equal to the commit pulls verify from clears `Refused`, and an unconfirmed `Held`. Outbound
     fetches into the clone pushes use, so the fall-back is a missing clone made again (a full clone); a clone that
     lacks `Since` after the fetch has a remote that lacks it, which is `diverged`.
   - Tests (two engines and outbounds on one bare repository): a node's own push, then a pull, takes nothing; another
     node's folder change is accepted with nothing saved; an administrator's commit with no trailer is accepted, and the
     next local save still commits; each refusal above with nothing saved; a force-push is `diverged` until confirmed;
     after a URL change to another repository's history, the pull is `unrelated` and its confirmation is refused, and
     after a URL change to a copy of the same repository, the pull continues from `Accepted`; a fetch and a push at once
     both complete. Review of 2026-12-06: a push that landed while its result was lost (the result dropped, then a pull)
     moves `Accepted` and is neither held nor a conflict; a remote head made of the first of two unpushed commits
     acknowledges that one and leaves the second unpushed; a crash after `update-ref` and before the watermark write is
     finished at start; two fetches at once run one after the other; after a refused head, a rewritten head on top of
     `Accepted` clears the refusal without confirmation; a confirmed diverged head is read from a full bundle of that
     head, and a remote that moved again meanwhile is refused.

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
     `JoinFromSync` with the pinned catalog, `identity.FromSyncDocuments`, then `previewRestore`. An import that fails
     validation (a newer schema, an add-on property this node does not know or declares on the other side) stays
     pending with its errors, and **Accept** is refused until the node is upgraded or the errors are gone.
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
     - **Secret names on both sides.** A core secret name in this node's folder (a PPPoE password) can collide with
       a shared secret another node added. The join refuses with `config.sync.secretOnBothSides`, naming the secret
       and both files; renaming either secret resolves it. Add-on secrets (store `addon:<id>`) are exempt: their
       names are fixed by the add-on's property (`sync_linux_test.go:516`, `:538`), so the administrator cannot
       rename them, and a secret on both sides is a moved property (next case), whose own copy is dropped with it.
     - **Moved add-on properties.** An add-on upgrade that moves a property from the node side to `shared/` leaves it
       on both sides until this node commits: shared wins and the own copy, with its add-on secret, is dropped, when
       this node's catalog declares it shared. When this node's catalog still declares it node-side, it is the spec's
       refusal (the import waits for the add-on upgrade). A property moved the other way, absent from the own folder and
       present in `shared/` at `Accepted`, keeps this node's saved value.
     The joined declaration is validated as a whole, as today. Whatever the join dropped or took from the store
     differs from the head's own folder, so the run after Accept commits the own folder alone and pushes it.
     Tests (`internal/config`): each case above, joined and then split again, gives back the pruned or upgraded own
     folder and leaves `shared/` byte-identical; a pruned management binding and a secret on both sides are refused
     with their keys; a moved add-on secret is not; a restore still refuses each case.
   - **Accept** (`POST /api/v1/sync/import`) takes the sync restore's checks: `backups.restore` (the route), an
     `operationId`, the expected saved version, identity revision and head (the pending head, refused with
     `syncFetchChanged` when a pull replaced it), the expensive-operation lock (`a.backups.expensive.TryLock`,
     `sync_restore.go:514`), and the refusal of a root-administrator recovery (`sync_restore.go:553`).
     **Authorization** is the owner's restore decision of 2026-12-06 (spec, Restoring from the repository), for
     archive and repository restores alike:
     - an account session gives its password again (checked under the authorization lock, as `:520` does) and holds
       `backups.exportSecrets`;
     - an API token gives no password; it restores only when its account has the built-in Administrator role
       (`authz.AdministratorRoleID`) and its scope holds every capability (`authz.Catalog()`);
     - root over the socket needs neither.
     Today the sync restore refuses every token (`sync_restore.go:458`, `mayExportSecrets`, `backup_api.go:635`) and
     the archive restore checks only `backups.restore`; the open restore-authorization change (branch
     `restore-authorization`) moves both restores to this rule, and Accept, Keep and join reuse its check.
     Steps, in the lock order of the state machine:
     1. under `c.mu`: check the pending head is still the one asked for and that no other reservation stands, and
        **reserve** it: write the head, the operation ID and the request's expected saved version to
        `pending.json`, so a crash or a failure resumes the accept. Release `c.mu`;
     2. `executeRestore` with the target `sync:<head>`, which takes the authorization lock. A refusal before the
        restore journal is prepared (a moved saved version, a validation error) clears the reservation and changes
        nothing. A failure after it (the identity publish after the configuration's) keeps the reservation: the
        retry, with the same operation ID, completes through the restore journal, as an archive restore does;
     3. under `c.mu` again, against the reservation (refused if it is gone or names another operation), in the
        state machine's write order: set `Processed` to the restored version, so no local version saved before it is
        replayed onto the head; move the branch to the head (`update-ref`, `read-tree`), which takes the node's
        unpushed commits off it while their versions stay in the node's settings history; move `Accepted` to the
        head; clear the reservation.
     **While a reservation stands:** a pull holds a newer head without replacing the pending import; the commit run
     commits nothing, so the restored version is never committed onto the old branch; and Keep, disable,
     `configure`, reset (call 7) and an Accept with another operation ID are refused with
     `api.sync.acceptInProgress`, so nothing moves the state the reservation will finalize.
     **At start**, the engine settles prepared restore journals itself (`backups.restores.Reconcile`,
     `socket_linux.go:255`), so a reservation can outlive its operation with no client to retry it. After that
     reconcile, the coordinator reads the reservation's journal: a committed restore is finalized (step 3), an
     abandoned or absent one clears the reservation, so a node never stops committing because a client went away.
     The restored version's tree equals the head's, so the next run commits nothing, as the spec requires, except
     where the join pruned or upgraded this node's own folder (above): that run commits the own folder alone and
     pushes it.
   - **Sessions** (review of 2026-12-06): every identity restore deletes every session
     (`identity/restore_linux.go:492`), so an Accept that carried the identity half would sign everyone out for any
     change. Accept leaves the identity half out when the import's users and credentials equal the node's at the
     expected identity revision (the identity preview counts no change), and restores the configuration alone. The
     restore still checks the expected identity revision under the authorization lock, as it does when it restores
     the identity half, so an account changed between the preview and the lock refuses the accept. A real
     change to users or credentials keeps the identity half and its session invalidation, and the preview says
     "accepting signs everyone out".
   - **Resuming:** `GET /api/v1/sync` returns the reservation's operation ID with the pending import (review of
     2026-12-06), so a client that reloaded during an accept resumes it with the same ID instead of starting
     another.
   - **Keep this node's** (`POST /api/v1/sync/keep`), offered for any pending import, a conflict or not, takes
     Accept's authorization and the expected head, and no operation ID or expected revisions: it restores nothing.
     The node writes its current saved version on top of the head, pushes, and moves `Accepted`. Refused when the
     head's schema versions are newer than the node's, and (review of 2026-12-06) when the head's `shared/` holds an
     add-on property this node's catalog does not know or places on the node side, since writing would drop it.
     In the write order: `Processed` is the kept version, the branch moves to the Keep commit, and `Accepted` moves
     to the remote head Keep built on (the head is taken: its changes stay in history); it moves to the Keep commit
     itself only on its `pushed` result, as any push moves it. A failed push therefore leaves the Keep commit
     unpushed, not a conflict with the head it was built on.
   - **As built (PR 5).** The code changed the plan in these places:
     - The pending import is PR 4's held head in `settings.json` (`Held`), which gains its `kind` and the Accept's
       `reservation`, not a separate `pending.json`: one file keeps `Processed`, `Accepted` and the reservation in one
       atomic write. Its validation errors are not stored; the preview computes them on each request.
     - The API is `GET /api/v1/sync/import/preview` (the preview, with `join`, `errors`, `signsOut` and the
       reserved `operationId`), `POST /api/v1/sync/import` (Accept) and `POST /api/v1/sync/keep` (Keep, audited as
       `sync.settings_changed` with the target `keep <head>`). All three need `backups.restore` and the restore rule.
     - A failure after the journal is prepared keeps the reservation, but its audit intent stays in flight until the
       next start, as an archive restore's does, so an in-process retry is refused with `OPERATION_IN_FLIGHT`. The
       start reconciles the journal and finishes the reservation from it; a retry with the same operation ID is then
       answered from the committed journal (`replayed`). The reservation is released at once, with nothing restored,
       when the restore's journal for the operation ID was never written (a refusal of the join, the documents, a
       precondition, the identity revision, the audit or the configuration's preparation), when it names another
       restore's target, or when it is abandoned. It is kept, until the start settles it, when the journal is
       prepared (a publication may have happened) or cannot be read. A journal that committed but whose finish failed
       keeps it too, and a retry with the same operation ID finishes it at once. A resumed Accept follows its journal
       whatever the join says now: a committed one is finished, a prepared one is answered `OPERATION_IN_FLIGHT`.
       Without one, it is refused as a first Accept is when the join or its documents refuse the head, and releases
       the reservation by the same rule.
     - A pull under a reservation leaves the held head as it is and records nothing; the next pull after the accept
       takes a newer head.
     - The management refusal covers any management or recovery segment the shared folder no longer holds, not only
       one whose own fragment the join drops.
     - `sync/held` is replaced by `sync/import` and `sync/conflict`; the kind follows the branch (a conflict once
       `Accepted..HEAD` is not empty) at each run. A `sync/held` notice an earlier build raised is cleared.
     - Keep refuses with `config.sync.schemaNewer` and `config.sync.addonPropertyNodeSide` (`config.KeepRefusal`).
       The schema check covers every document Keep writes: the shared and node folders and the users' documents. A
       Keep whose commit fails puts `Processed` and the branch back.
     - An Accept's operation ID names one restore journal. The start finishes a reservation only from a committed
       journal whose target is its head, and a refused Accept releases the reservation when the ID names another
       restore's journal or an abandoned one. An operation ID the journals cannot hold is refused before anything is
       reserved. A retry of a finished Accept is answered from its journal even after a later pull held another head.
     - An add-on secret on both sides is dropped from this node's folder only when one of the add-on's properties
       moved to the shared folder; otherwise it is refused as two writers' value, as a core secret is.
     - The start removes a crash's stale locks on the local repository before it settles a reservation. A commit of
       a version already processed (an accept whose join changed this node's folder) is labelled by that version's
       changes, not as a users-only change. A created account in the preview names its password and roles.
   - **Notifications:** `sync/import` (an import waits), `sync/conflict` (a choice is needed); both clear when it is
     resolved.
   - **Field-level review** (review of 2026-12-06). The spec's defence against a signed but unwanted change is the
     administrator reading it, and today's preview shows counts only (`backup_api.go:397-435`,
     `RestorePreviewSummary.tsx`). `config.Store.PreviewRestore` (`config/restore_linux.go:98`) and the identity preview
     gain the changed objects: collection, name, change (created, updated, deleted) and the names of the changed fields,
     with secret values never shown (a changed secret is listed by name). Accounts whose password or roles change are
     called out. The preview also says what takes effect on save and what waits for an apply. On save: DDNS entries
     (nudged on save) and ACME orders (at the next check), on an active node only; notification channels; certificates
     the live services use (cert-sync places them as the saved head holds them); dynamic alias feeds (their URLs are
     fetched from the saved head, on a standby only those the live generation uses); the history's retention; users and
     their credentials. Everything else waits for an apply. `socket_linux.go:196-210` is the list of what a save nudges.
     The list is capped (the first 200 objects, then a count), as the history warnings are. The archive restore's
     preview shows the same (`backup_api.go`), since it is the same function. Tests: an import that changes a rule's
     action, a DDNS entry's host, a channel's recipient and an account's password lists each with its fields and no
     secret value; the cap holds.
   - Tests: the spec's two-engine cases: a change on one node becomes a pending import on the other; accepting saves
     it, and a save of the imported version makes no commit; simultaneous changes are a conflict; a save while an
     import waits makes it a conflict; both choices; a save during Accept is committed after it, on the new branch; a
     refused accept leaves the branch and `Accepted` unchanged; a failure or crash after the journal is prepared is
     completed by the retry with the same operation ID; after a
     fast-forward to the other node's folder change, a local save leaves `nodes/<other>/` unchanged; a push rejected because the other node wrote only its folder is replayed and pushed; an import
     with an unknown add-on property or a newer schema stays pending and cannot be accepted; `pending.json` and the
     API responses hold no secret value. Review of 2026-12-06: an Accept while a role or signer change waits on the
     authorization lock completes both (no deadlock; run under the race detector); a pull during an Accept's
     reservation holds the newer head and replaces nothing; Keep, disable, configure, reset and a second Accept are
     refused while a reservation stands; a restart with a reservation whose journal committed finalizes it, and one
     whose journal was abandoned clears it; a reload during Accept resumes with the operation ID from `GET`; an
     Accept with unchanged users keeps every session, one with a changed password ends them, and one whose account
     changed after the preview is refused; Keep's failed push leaves `Accepted` at the head it built on; Keep is
     refused for an unknown shared add-on property; an orphan, a schema skew and a moved add-on property are
     accepted and the own folder is then pushed alone; a pulled head that only acknowledges the first of two
     unpushed commits pushes the second as it is, not replayed; an API token of an Administrator account with
     every capability in scope accepts, and one without the role or the full scope is refused.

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
     takes them, so the joined node never writes its own users over the other node's. Its management sources must
     resolve in the joined declaration (aliases the repository lacks are refused, named), and so must its management
     certificate (a certificate the repository's PKI lacks is refused, named; review of 2026-12-06). The whole
     declaration is validated as usual.
   - Before the join, the docs tell the administrator to add the new node's signing key to the other nodes' allowed
     signers. Otherwise they refuse its first push as an unknown signer, until the key is added (PR 3).
   - **Accounts** (review of 2026-12-06): a join replaces this node's accounts with the repository's, as a restore
     does. It takes the same confirmation and the same warning that every session ends and that the operator signs
     in again with an account from the repository, and it is refused when the repository's users leave no recovery
     administrator (`RequiresRootAdministrator`, refused as the sync restore refuses it, `sync_restore.go:553`).
     The preview lists the accounts that go and come and names the recovery administrators, and the confirmation
     asks the operator to confirm they can sign in as one of them. The engine cannot know which passwords the
     operator holds, so this is the restore's rule, stated where the operator decides.
   - Saving uses the restore's execute path (reserve, restore, finalize, as Accept does, call 5), then the node
     writes its folder on top of the head and pushes. `Accepted` is the head. If the existing node pushed meanwhile,
     the join's push is behind: the node pulls, and the other node's change is the ordinary pending import or
     conflict (call 5). Two installations joining under one name at once needs a third node, which this stage does
     not support (Not in this stage); the review's claim-first join was dropped for that reason.
   - **Trust baseline** (review of 2026-12-06): a first fetch, for a join as for a restore, trusts the head's whole
     tree once the head verifies (by design, spec "First fetch"). The fetch answer adds the head's subject and its
     `Andaru-Saved-Version` trailer to its signer and date, and each history warning names the paths its commit
     changed, so the administrator confirms what the head is, not only who signed it.
   - **The lost node's key** (review of 2026-12-06): a restore keeps the signers it verified with
     (`sync_restore.go:387`), so the lost node's key stays allowed for `node:<name>` beside the new one, and whoever
     holds the lost disk can still sign as that node. `finishRestore` drops every other key under the restored node's
     own principal and keeps the new key, the administrators and the other nodes; `Accepted` pins the history already
     verified. The
     other nodes, and a `pre-receive` hook, still allow the old key until the administrator replaces it with the new
     one, which the docs say after every restore (call 9).
   - Tests: a join from a two-segment repository with one mapped and one unbound; a management source naming a missing
     alias is refused; a management certificate the repository lacks is refused, named; a name whose folder exists is
     refused; the new node's first commit leaves `shared/` byte-identical, and the existing node pulls the new node's
     folder and takes nothing. Review of 2026-12-06: a join whose push is behind because the existing node pushed
     meanwhile pulls and holds that change as a pending import or conflict; a rejoin keeps the bindings of segments with
     known IDs; the joining node's PPPoE password resolves after the join; a repository without a recovery administrator
     is refused; an API enable on an occupied repository is refused; after a restore, the lost node's old key is no
     longer an allowed signer; the fetch answer carries the head's subject and trailer, and the warnings their paths.

7. **Rotation by a new repository (PR 7)** (review of 2026-12-06; replaces the in-place rotation of the first
   draft, which the owner dropped, for the reasons in the spec, The sync identity, item 3). Mostly docs (call 9);
   the code it needs is one action.
   - **What blocks it today:** `generateIdentity` refuses once the local repository holds a commit
     (`errSyncIdentityInUse`, `sync.go:343`), and a restore or join refuses one too (`restorable`,
     `errSyncRestoreCommits`). A node that has ever pushed cannot start a new history or join another repository.
   - **`POST /api/v1/sync/reset`** ("Start a new history"), in `sync.go` and `sync_api.go`: sync disabled, no
     interrupted restore, no Accept reservation, the account password and `backups.exportSecrets`, as enabling takes (it
     discards history, so it needs no less than enabling), root over the socket neither, audited. It removes the local
     repository (`c.repo`) and the sync identity, sets `Processed` to zero, and clears `ExportedRecipient`, `Accepted`,
     the pending import, any refused head and the push state (`forgetPush`). It is the only way to start over: a URL or
     host-key change keeps the history and the identity, so a corrected typo or a moved repository loses nothing (the
     owner's decision of 2026-12-06, replacing the open question of folding reset into `configure`). The identity goes
     because enabling checks only that an identity exists and was exported (`setEnabled`, `sync.go:507-512`): kept, an
     administrator who skipped generating a new one would encrypt the new repository to the retired identity. After a
     reset, enabling needs a new identity, generated and exported; a node that joins imports one. `Processed` must go
     too: catch-up starts after it, so a value left from the old history would skip versions or replay those saved while
     sync was off, instead of one root commit of the saved head (`commitAll`, "a repository without a commit starts at
     the saved head"). It removes the identity first, then saves the settings, then removes the repository (review of
     2026-12-06): a crash after the identity leaves enabling refused (`errSyncIdentityRequired`) and generating refused
     while commits remain (`errSyncIdentityInUse`), so the new repository can never be encrypted to the retired
     identity, and running reset again finishes it. Keys, the allowed signers, the role and the node name stay. Commits
     it removes were pushed to the old repository, or are versions that stay in the node's settings history. Afterwards
     a restore and a join are allowed again.
   - **Steps** (docs): make no settings change on any node from the first node's reset until every node has joined:
     a `shared/` change saved on the other node in between is not in the new repository, and the join replaces it.
     Create the new, empty repository and add both nodes' deploy keys. On the first node: disable
     sync, start a new history, enter the new repository URL and confirm its host key, generate and download a new
     identity, enable. On each other node: disable sync, start a new history, enter the new URL, and join with the
     new identity file (call 6; segment bindings with known IDs are kept). Remove a departed node's signing key from
     every node's allowed signers. Then delete the old repository, any clone of it, and the old identity file, and
     change any secret that may have leaked at its source.
   - Outbound needs no change: it pushes `<commit>:main` (`outbound/gitsync.go:269`), and Git sends only objects
     reachable from the pushed commit, so its clone's old objects never reach the new repository.
   - Tests: reset is refused while sync is enabled, while an Accept is reserved, without the password and without
     `backups.exportSecrets`; after a reset, enabling without generating and exporting a new identity is refused
     (`errSyncIdentityRequired`); a reset stopped after removing the identity refuses enabling and generating until it
     runs again; a URL change alone keeps the history, the identity and `Accepted`; after a reset `Processed` is zero,
     and the node generates a new identity, enables on an empty repository, and pushes one root commit of the saved
     head; no `ENC[age:…]` value in the new repository decrypts with the old identity; the second node resets and joins
     and keeps its bindings.

8. **Web (PR 8), `web/src/screens/SyncPanel.tsx`.**
   - Status: the last push, the unpushed commit count, the accepted commit and its signer, the last pull and its
     result, **Sync now**.
   - Pending import: the head's signer and date, `RestorePreviewSummary`, errors, **Accept** and **Keep this node's
     settings**, with Keep's refusal when the schema is newer or the head holds a shared add-on property this node
     does not know; a conflict says both sides changed. Review of
     2026-12-06: the field-level review (call 5) lists each changed object with its changed fields, calls out
     accounts whose password or roles change, says what takes effect on save and what waits for an apply, and says
     when accepting signs everyone out; the join's pruned or kept own parts are listed; a client that reloads during
     an accept resumes it with the operation ID from `GET`.
   - Refused history: the commit and reason, and **Accept this history** behind a confirmation.
   - **Join** with the segment mapping, the accounts it replaces and the head's subject and trailer (PR 6); **Start a
     new history** behind a confirmation, in the disabled state (PR 7); the standby's refusal on the apply screen and
     a role description that says a standby accepts no apply and fetches only the alias feeds it runs (PR 2b); the
     repository URL field says that changing it keeps the history and the identity, and that a new identity takes
     **Start a new history** (PR 7).
   - Every text through `t()`, plural keys for counts, `npm run catalog:types`. Screenshots in the PR.

9. **Docs and lab (PR 9).**
   - `docs/settings-sync.md`: joining (signing keys first; while the new node is active, apply its management-only
     state, then switch it to standby, then join), roles and taking
     over (stop or cut off the old node first; jobs already handed to outbound finish; the standby's own folder holds
     the addresses it takes over with, and a client-facing address on the management segment is a shared virtual
     address), pending imports and conflicts, refused history and its repair, allowed signers, rotation by a new
     repository (call 7's steps, deleting the old repository), removing a departed node's folder, and replacing a
     restored node's old signing key with its new one on every other node and in a `pre-receive` hook; the upgrade
     order (the standby first, then the active node); and the repair of a role that cannot be read (root at the
     console fixes or removes the sync settings file, since an account cannot change the role then). The restore
     limit (review of 2026-12-06): a restore or join needs the whole history in one bundle of at most 256 MiB
     (`gitsync.BundleMax`); a repository whose history outgrows it is moved to a new repository (call 7), which
     starts a short history. Unchanged secrets keep their ciphertext, so that takes a very large number of saved
     versions, and the refusal at restore time names the cause (`outbound/gitsync.go:494-495`); no warning is built.
   - **Lab** with VM 130 and a second node on the same networks, against `andrebrait/andaru-lab-settings`:
     1. On the second node, while it is active, apply and confirm a state with its management path only; switch it
        to standby; join it, mapping its management segment, with one other segment unbound. Then bind
        that segment on the standby with the active node's address on it, its takeover address.
     2. A change on the active node becomes a pending import on the standby; accept it, see it saved, and see the
        standby refuse to apply it.
     3. Change both nodes at once and resolve the conflict each way.
     4. A standby sends no DDNS update while the active node does.
     5. Push an unsigned commit by hand and see it refused.
     6. Rotate: move both nodes to a new repository with a new identity, then delete the old one.
     7. Take over: stop the active node, switch the standby to active, then apply and confirm its settings, and see
        clients reach the takeover address.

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
  reconciled by ancestry and tree before they are classified; a fixed write order (`Processed`, branch, `Accepted`)
  leaves only states that reconciliation or a reservation finishes; a reservation left by a restart is settled from
  its journal; `GET` returns a pending accept's operation ID.
- **Sessions** (call 5): every Accept ended every session. Accept leaves the identity half out when users and
  credentials are unchanged.
- **Field-level review** (calls 5, 8): counts alone gave the administrator nothing to judge a signed change by.
- **Two writers** (call 5): joining `shared/` with this node's folder failed on orphans, schema skew, secret names on
  both sides and moved add-on properties, and the node could not repair it. The join resolves each, or keeps the
  import pending with a key that names the cause.
- **Join** (call 6): the node's own secrets are carried; accounts are replaced with the restore's confirmation and
  recovery-administrator refusal; a rejoin keeps known bindings; `setEnabled` refuses an occupied repository. The
  review's claim-first join was dropped: a name race needs three nodes, which this stage does not support.
- **Smaller** (calls 4 to 6): Keep moves `Accepted` to the head it built on and refuses unknown shared add-on
  properties; a confirmed diverged head arrives as a full bundle of that head; a rewritten head on top of `Accepted`
  clears a refusal without confirmation; a restore drops the lost node's key; first fetches show the head's subject,
  trailer and the paths behind each warning; fetches are serialized against each other too. The history-size
  warning the review proposed is documentation instead (call 9): the limit takes a very large number of versions,
  and the restore refusal names it.
- **Restore authorization** (call 5): Accept, Keep and join follow the owner's decision for every restore, which
  the spec records.

### Owner's answers of 2026-12-06

- **A standby's own management changes wait until takeover.** A standby refuses every apply by an account or token,
  its management changes included (PR 2b). No management-only apply is added.
- **What a standby runs comes from a documented order,** with no mechanism: while the node is still active, apply and
  confirm a state with its management path and nothing else, then switch it to standby, then join. The spec's
  Roles section, the user docs and the lab (call 9) follow it.
- **Schema skew waits, as planned** (call 5): while `shared/` is older than the node reads, the import waits with
  `config.sync.schemaSkew`, and Keep is offered. Nodes are upgraded in a documented order: the standby first, then
  the active node. The upgraded standby's own folder is then the older side, unchanged since `Accepted`, which the
  join takes from its saved version; once the active node is upgraded and saves, `shared/` is current again. Call 9
  documents the order; the spec's Schema versions section states it.
- **An unreadable role is repaired by root** (PR 2b): the node counts as a standby, `setRole` fails on the same
  file, and root over the socket, which is never gated, fixes or removes `settings.json`. No mechanism is added; call
  9 documents the repair.

- **Reset stays a separate action** (call 7): a URL or host-key change keeps the history, the identity and
  `Accepted`, so a typo fix or a moved repository loses nothing; starting over is **Start a new history**. Folding
  reset into `configure` was rejected. A second review by four models agreed and added three conditions: a
  repository with another history is `unrelated`, not a confirmable `diverged` (call 4); a move keeps `Accepted`
  (state machine); and reset removes the identity first (call 7).
- **A standby skips the alias feeds it does not run** (PR 2b): sources only its saved head names are fetched once it
  is switched to active. The owner first chose to gate certificate placement as well; all four reviewers objected,
  since a standby renews its management certificate only by placing the active node's renewal, and the owner
  agreed to keep placement.

## Not in this stage

Two active nodes, address or DHCP failover, automatic takeover, managing several instances from one, three or more
nodes in one repository, per-object "this node only" flags, merging, other remote destinations, and a CLI.
