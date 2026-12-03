# Settings backup through Git, stage 1: backup

**Spec:** [2026-12-02-settings-git-sync-design.md](../specs/2026-12-02-settings-git-sync-design.md), approved by the
owner on 2026-12-02.

**Goal:** every saved version of a node's settings becomes a signed commit in the administrator's Git repository,
split into `shared/` and `nodes/<node>/`, with secret values encrypted one by one. A lost node is rebuilt from the
repository with the identity file. No pull, pending imports, conflicts, roles or joining: those are stage 2.

## Where things run

The engine has no network (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`), no capabilities (so no
`CAP_DAC_OVERRIDE`) and `UMask=0077`. `andaru-outbound` has the network and no secret store. Both are in the
`andaru-services` group.

| Side | Holds | Does |
| --- | --- | --- |
| Engine (root) | sync settings, the age identity, the signing key, the local repository | exports each saved version, splits it, encrypts secret values, commits and signs locally |
| `andaru-outbound` | a clone in its cache directory, rebuilt when lost | fetches from the local repository and pushes; probes; fetches and verifies the remote for a restore |

- **Local repository:** `/var/lib/andaru-sync/repo`. tmpfiles creates the directory as `2750 root:andaru-services`;
  the engine initializes it with `core.sharedRepository=0640`, so outbound can read it despite the engine's umask.
  Outbound fetches from it by path, the only place the file protocol is allowed (`-c protocol.file.allow=always` on
  that one command).
- **Inbox (restore only):** `/var/lib/andaru-sync/in`, `2770 root:andaru-services`. Outbound writes each file with
  mode `0640`. The engine treats the inbox as hostile: regular files only, opened without following links, within
  the parent backup spec's limits.
- **Keys:** the signing key never leaves the engine. The deploy key travels in the non-durable `sync-push` and
  `sync-fetch` jobs, as DDNS credentials do (`internal/engine/ddns.go:399`), and outbound keeps it in memory only
  while a push waits for a retry, writing it 0600 to its cache for each git run alone. Nothing secret enters the
  bus's durable log or stays on disk.
- **Trust:** remote content is parsed and verified by outbound, which the engine already trusts for ACME
  certificates and alias feeds. A compromised outbound controls what a restore receives; it cannot sign.

## PRs

| PR | Content | Depends on |
| --- | --- | --- |
| 1 | Add-on manifest `sync` and its lint warning | — |
| 2 | Writing the Git form: split and join, per-value encryption, identity documents, determinism | — |
| 3 | Engine: settings, identity, keys, local repository, commits, API; tmpfiles and the engine unit | 2 |
| 4 | Outbound: probe and push; `git-core` in the image | 3 |
| 5 | Web: the sync panel on the backup screen | 3 |
| 6 | Restore a node from the repository | 3, 4 |
| 7 | Docs and lab | 4, 5, 6 |

Each PR gets its own review round. PR 1 and PR 2 can be built in parallel.

## Calls

1. **Add-on manifest (PR 1), `internal/addon/manifest.go`, `cmd/andaru-addon-lint`.**
   - `Property.Sync string` (`json:"sync,omitempty"`): `""`, `"shared"` or `"node"`.
   - Allowed on top-level properties only. An `object-list`'s items may not declare it.
   - `andaru-addon-lint` warns about a top-level property with no `sync`, with a `messages` key like its other
     warnings. It is not an error.
   - `GET /api/v1/addons/{slug}` serves the field as it is.

2. **Git form (PR 2), new `internal/config/sync_linux.go` and `internal/identity/sync_linux.go`.**
   - `config.SplitForSync(BackupDocuments, *addon.Catalog, node) (SyncTree, error)` and
     `config.JoinFromSync(SyncTree, *addon.Catalog, node) (RestoreDocuments, error)`, with the catalog the declaration
     reads with (pinned over live), not `Store.Catalog()`. The spec's table becomes one explicit
     field list, not a heuristic:
     - shared: segment `id`, `name`, `description`, `zone`;
     - node: segment `link` and `addressing`, `links`, `management`, IPsec `localAddress`, `upnp.externalAddress`;
     - an add-on port goes to the node side when any listen place parses as an address;
     - an add-on property goes by its manifest's `sync`; undeclared or unknown properties go to the node side.
   - **Secrets** go to the side of the objects that hold them (`heldSecrets`, `internal/config/secrets.go:167`):
     - shared when any shared object holds the secret;
     - otherwise node, including a secret nothing holds: a leftover stays private, and two nodes' leftovers never
       collide.
   - `SyncTree` holds `shared/{manifest,config,secrets,users,user-credentials}.json` and
     `nodes/<node>/{manifest,config,secrets}.json` as bytes.
   - **Determinism and readable diffs:**
     - `canonical()` (RFC 8785, one line), then `jsontext.Value.Indent`, so one changed value changes one line;
     - objects in declaration order;
     - a manifest holds only `formatVersion` and each document's `schemaVersion`.
   - **Secret values:**
     - written as `ENC[age:<base64>]`, age-encrypted to one X25519 recipient;
     - the plaintext is `{"scope","store","name","kind","value"}`, where `store` is `core` or `addon:<id>`; reading
       checks all of them;
     - `EncryptSecrets(tree, identity, previous SyncTree)` reuses the previous ciphertext when it decrypts to the same
       plaintext;
     - `DecryptSecrets` refuses a mismatch.
   - **Identity documents:**
     - `identity.SyncDocuments` drops `identityRevision` and `tokens`; password hashes become secret values;
     - `identity.FromSyncDocuments(docs, current)`, with `current` the receiving store's export with credentials, puts
       its revision back before `PrepareRestore` and keeps its API tokens of accounts the import keeps, except those
       revoked by a password the import changes or drops.
   - Tests:
     - split and join round-trip every section of the existing backup fixtures;
     - two writes of one declaration are byte-identical;
     - changing one secret changes exactly one line of `git diff`;
     - an unchanged secret keeps its ciphertext;
     - a ciphertext moved between names, folders or stores is refused;
     - an undeclared add-on property lands in the node folder;
     - a secret held only by a link, or by nothing, lands in the node folder.

3. **Engine (PR 3), new `internal/engine/sync.go`, `sync_api.go`.**
   - **State** under `<stateDir>/sync/` (`0700`):
     - `settings.json`: enabled, repository URL, pinned host key, node name, identity exported, last push result;
     - `identity`: the age X25519 identity;
     - `deploy` and `signing`: ed25519, generated with `golang.org/x/crypto/ssh` `MarshalPrivateKey`, OpenSSH format.
   - **Commits** run in one goroutine, nudged without blocking:
     - from the existing `OnSave` fan-out (`internal/engine/socket_linux.go:164`);
     - from a new `identity.Store.OnChange` hook, called after a revision bump;
     - at startup.
   - Each run:
     1. Read the `Andaru-Saved-Version` trailer of the local repository's HEAD.
     2. For every saved version above it, oldest first, export that version: `Store.Export` gains a version argument,
        since `s.read` already takes one.
     3. Users documents: catch-up versions keep HEAD's users documents; only the newest version takes the identity
        store's current documents, because users have no history.
     4. Split, encrypt against HEAD's tree, write `shared/` and `nodes/<node>/` into the work tree, and commit when
        `git status` shows a change.
     5. Commit settings: signed (`gpg.format=ssh`, `user.signingKey`), with the author `Andaru <node>`.
     6. An identity change with no new saved version makes a commit with the same trailer.
     7. After committing, publish a non-durable `sync-push` job naming the local HEAD. The engine republishes it
        every minute until a `sync-result` reports that commit (or a later one) `pushed`, `unreachable` or
        `rejected`, so a job lost while outbound is stopped or reconnecting is sent again.
   - **Commit message:**
     - built from `Store.Version(id).Changes` (collection and object name);
     - English from the catalog (`engine.sync.commitMessage`, plural keys), as engine messages are for logs;
     - the actor's login in the body;
     - the `Andaru-Saved-Version` trailer.
   - **Git** runs with:
     - `HOME` set to `<stateDir>/sync`, `GIT_CONFIG_NOSYSTEM=1`;
     - `core.hooksPath=/dev/null`, no network commands.
   - **Push results:** outbound publishes a non-durable `sync-result` (`{commit, state: pushed|unreachable|rejected,
     error}`). The engine records it in `settings.json`.
     - `unreachable` and `rejected` each raise a notification with its own key and text, cleared by a later `pushed`.
     - A rejected push stays rejected until the remote is fixed, as stage 1 has no pull. The text says so.
   - **Bus:**
     - topics `sync-push`, `sync-probe`, `sync-fetch` from the engine to outbound;
     - topics `sync-result`, `sync-probe-result`, `sync-fetch-result` back;
     - all non-durable;
     - grants added where outbound's existing topics are granted.
   - **API** under `/api/v1/sync`: `GET` status; `PUT` settings (URL, node name); `POST probe`; `POST identity`
     (generate); `POST identity/export`; `POST enable`; `POST disable`.
     - `identity`, `identity/export` and `enable` take the account password and need `backups.exportSecrets`, as
       `backupHandler.create` does (`internal/engine/backup_api.go:213`, `VerifyPassword`). Root over the socket is
       allowed, as there.
     - `enable` is refused until the identity has been exported and the host key pinned.
     - Every change is audited.
     - The identity export is age scrypt with the parent spec's passphrase rules and work factor, reusing
       `internal/backup`'s crypto.
   - Every message is a `msg.Key`; OpenAPI updated.
   - **Packaging, in this PR because the engine needs it:**
     - `packaging/tmpfiles.d`: `d /var/lib/andaru-sync 0755 root root`,
       `d /var/lib/andaru-sync/repo 2750 root andaru-services`, `d /var/lib/andaru-sync/in 2770 root andaru-services`;
     - the engine unit gains `ReadWritePaths=-/var/lib/andaru-sync`.
   - Tests:
     - a save makes exactly one signed commit, verifiable with `git verify-commit`;
     - an equal export makes none;
     - catch-up after a restart commits every missed version in order;
     - a user change makes a commit;
     - catch-up versions keep HEAD's users;
     - enable is refused without export or pin;
     - identity generation and export are refused without the password or capability.

4. **Outbound (PR 4), new `internal/outbound/gitsync.go`.**
   - **Git** runs with:
     - `HOME` set to the cache directory, `GIT_CONFIG_NOSYSTEM=1`;
     - `core.hooksPath=/dev/null`, `transfer.fsckObjects=true`, `protocol.file.allow=never` except the local fetch,
       `submodule.recurse=false`;
     - `GIT_SSH_COMMAND` = `ssh -F /dev/null -i <deploy key> -o IdentitiesOnly=yes -o UserKnownHostsFile=<pinned>
       -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o ConnectTimeout=30 -o ServerAliveInterval=15
       -o ServerAliveCountMax=4`, so a remote that stops answering ends the run.
   - **`sync-probe`:**
     - learn the remote's ed25519 host key with `ssh-keyscan -t ed25519` and report its fingerprint;
     - once pinned, run `git ls-remote` and report whether the repository is empty.
   - **`sync-push`:** fetch the engine's local repository into the cache clone, then push its branch, fast-forward only.
     - Retry on a network failure with its own loop: backoff capped at 15 minutes, one push at a time. `retry.go` is
       typed to delivery jobs and gives up after an hour.
     - The waiting push is kept in memory only. The engine asks for it again every 10 minutes while the last result
       is `unreachable`; each ask renews a 30-minute lease, so disabling sync or losing the engine ends the retries,
       and an outbound that restarted gets the push back.
     - A newer nudge replaces a waiting one; the same ask again keeps its backoff.
     - Report `pushed`, `unreachable` or `rejected`.
   - **Factory reset:** the reset stops outbound with the engine and empties `/var/lib/andaru-sync`'s `repo/` and
     `in/`, and outbound's cache clone, so it never pushes the old settings again.
   - **Image:** `git-core` is added to the `dnf -y install` line of `image/Containerfile`. The same PR checks that
     `ssh-keyscan` and `ssh-keygen` are in the base image.
   - **Tests:**
     - the production argument lists are asserted as data;
     - push runs against a bare repository through a test-only remote override;
     - an unreachable remote is retried;
     - a rejected push is reported;
     - a wrong host key is refused.

5. **Web (PR 5), `web/src/screens/SyncPanel.tsx` on the backup screen (`/system/backups`).**
   - Steps:
     1. Repository URL and probe.
     2. Host-key fingerprint confirmation.
     3. A non-empty repository is refused, with a pointer to restore from the repository.
     4. Node name.
     5. The deploy and signing public keys, with copy buttons. The text says to keep the signing key, because a
        restore asks for it.
     6. Generate the identity, then download it with the password and the passphrase entered twice.
     7. Enable.
   - Status shows the last commit, the last push and its error.
   - Every text goes through `t()`, with keys in `en.json`, then `npm run catalog:types`. Screenshots go in the PR.

6. **Restore from the repository (PR 6), next to archive restore on the backup screen.**
   - The form takes:
     - the repository URL, then the host-key confirmation;
     - the node name to take over;
     - allowed signers: the lost node's signing key, or administrator keys;
     - the identity file and its passphrase;
     - the account password.
   - The form needs `backups.restore` and `backups.exportSecrets`, and is audited. The allowed signers are saved when
     the restore completes.
   - **Unit:** `andaru-outbound.service` gains `ReadWritePaths=-/var/lib/andaru-sync/in`, without which
     `ProtectSystem=strict` keeps the inbox read-only for the fetch.
   - **`sync-fetch` (outbound):**
     - clone;
     - verify that the head commit is signed by an allowed signer;
     - check the head's diff against its parent by the signer's principal, as the spec's steps 2 and 3 say;
     - read the principal from `%GS`;
     - require mode `100644` for each document (`git ls-tree`), then write `shared/` and `nodes/<node>/` with
       `git cat-file` into the inbox, with mode `0640`;
     - report the head, its signer principal and date.
   - **The engine:**
     - reads the inbox safely;
     - decrypts and joins;
     - hands the result to the existing restore coordinator: preview, then commit with the expected saved version;
     - sets the node name and initializes its local repository from the restored state.
   - The UI shows the head's signer and date for confirmation before the preview.
   - Tests:
     - a round trip from one engine's repository to a fresh engine;
     - refused: an unsigned head, a head by an unknown signer, a head whose `node:b` signer changed `nodes/a/`, a
       symlinked or oversized document, and a wrong passphrase;
     - warned of, not refused: a commit below the head that fails the head's checks, only after an interrupted
       restore's head when the new head descends from it, and through the whole history otherwise.

7. **Docs and lab (PR 7).**
   - User docs: setup, keeping the identity file and the signing key, a rejected push, and restore.
   - User docs: set up the repository to accept signed commits only (for example a GitHub ruleset requiring signed
     commits on `main`), and what the restore's warning about earlier commits means.
   - **Lab** on VM 130 against a private repository:
     1. Enable.
     2. Save a change and see the commit.
     3. Change a secret and see one line change.
     4. Change a user.
     5. Cut the network, save, restore the network and see the push.
     6. Reinstall from the image and restore from the repository.

## Not in this stage

Pull, pending imports, conflicts, roles, joining a second node, unbound segments, identity rotation, editing allowed
signers outside restore, and a CLI. Restore's fetch is the only read from the remote. The local repository has no
size cap: Git stores each version as small deltas.
