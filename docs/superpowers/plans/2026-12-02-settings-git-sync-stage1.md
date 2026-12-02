# Settings backup through Git, stage 1: backup

**Spec:** [2026-12-02-settings-git-sync-design.md](../specs/2026-12-02-settings-git-sync-design.md), approved by the
owner on 2026-12-02.

**Goal:** every saved version of a node's settings becomes a signed commit in the administrator's Git repository,
split into `shared/` and `nodes/<node>/`, with secret values encrypted one by one. A lost node is rebuilt from the
repository with the identity file. No pull, pending imports, conflicts, roles or joining: those are stage 2.

## Where things run

The engine has no network (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`), so Git's network side runs in
`andaru-outbound`, which already talks to the outside world for the engine. Parsing a repository the administrator
does not fully control also stays out of the root process.

| Side | Holds | Does |
| --- | --- | --- |
| Engine (root) | sync settings, the age identity, the deploy and signing keys, the last written tree | exports each saved version, splits it, encrypts secret values, writes it to the spool, publishes a job, records results |
| `andaru-outbound` | a clone in its cache directory, rebuilt by cloning when lost | copies the spooled tree into the clone, commits, signs, pushes; fetches and verifies for a restore |

- **Spool:** `/var/lib/andaru-sync/out/<version>/` (`0750 root:andaru-outbound`), written by the engine, read by
  outbound. Documents can exceed the bus's 512 KiB `MaxPayload`, so they never travel on the bus.
- **Inbox:** `/var/lib/andaru-sync/in/<request>/` (`0700 andaru-outbound`), written by outbound for a restore. The
  engine treats it as hostile: regular files only, opened without following links, within the parent backup spec's
  limits.
- **Keys:** the deploy and signing keys travel in each job's payload, as ACME and delivery credentials already do, and
  outbound keeps them only in its 0600 cache while a job waits for a retry.
- **Trust:** outbound verifies signatures with the allowed signers the job carries. The engine accepts its verdict, as
  it accepts outbound's ACME certificates.

## PRs

| PR | Content | Depends on |
| --- | --- | --- |
| 1 | Add-on manifest `sync` and its lint warning | — |
| 2 | Writing the Git form: split and join, per-value encryption, identity documents, determinism | — |
| 3 | Engine: sync settings, identity, keys, spool, jobs, results, API | 2 |
| 4 | Outbound: probe, commit, sign, push | 3 |
| 5 | Web: **System → Backup → Sync** | 3 |
| 6 | Restore a node from the repository | 3, 4 |
| 7 | Image, docs, lab | 4 |

Each PR gets its own review round. PR 1 and PR 2 can be built in parallel.

## Calls

1. **Add-on manifest (PR 1), `internal/addon/manifest.go`, `cmd/andaru-addon-lint`.**
   - `Property.Sync string` (`json:"sync,omitempty"`): `""`, `"shared"` or `"node"`.
   - Allowed on top-level properties only. An `object-list`'s items may not declare it; they follow their property.
   - `andaru-addon-lint` warns about a top-level property with no `sync`, with a `messages` key like its other
     warnings. It is not an error, so existing catalogs keep linting.
   - `GET /api/v1/addons/{slug}` serves the field as it is.
2. **Git form (PR 2), new `internal/config/sync.go` and `internal/identity/sync_linux.go`.**
   - `config.SplitForSync(BackupDocuments, *addon.Catalog) (SyncTree, error)` and `config.JoinFromSync(SyncTree,
     *addon.Catalog) (RestoreDocuments, error)`, with the spec's table as one explicit field list, not a heuristic:
     - shared: segment `id`/`name`/`description`/`zone`;
     - node: segment `link`/`addressing`, `links`, `management`, IPsec `localAddress`, `upnp.externalAddress`;
     - an add-on port goes to the node side when any listen place parses as an address;
     - each add-on property goes by its manifest's `sync`, and undeclared or unknown ones go to the node side.
   - `SyncTree` holds `shared/{manifest,config,secrets,users,user-credentials}.json` and
     `nodes/<node>/{manifest,config,secrets}.json` as bytes.
   - **Determinism:** the canonical JSON the store already writes (`canonical.go`), and objects in declaration order.
     A manifest holds only `formatVersion` and each document's `schemaVersion`.
   - **Secret values:** `ENC[age:<base64>]`, age to one X25519 recipient. The plaintext is
     `{"scope","name","kind","value"}`, and reading checks all three.
     - `EncryptSecrets(tree, identity, previous SyncTree)` reuses the previous ciphertext when decrypting it gives the
       same plaintext.
     - `DecryptSecrets` refuses a scope, name or kind mismatch.
   - **Identity documents:** `identity.SyncDocuments` drops `identityRevision` and `tokens`, and password hashes are
     secret values. `identity.FromSyncDocuments(docs, revision)` puts the receiving store's revision back before
     `PrepareRestore`.
   - Tests:
     - split and join round-trip every section of the existing backup fixtures;
     - two writes of one declaration are byte-identical;
     - an unchanged secret keeps its ciphertext;
     - a moved ciphertext is refused;
     - an undeclared add-on property lands in the node folder.
3. **Engine (PR 3), new `internal/engine/sync.go`, `sync_api.go`.**
   - **State** under `<stateDir>/sync/` (`0700`):
     - `settings.json`: enabled, repository URL, pinned host key, node name, allowed signers, identity exported;
     - `identity` (the age X25519 identity);
     - `deploy` and `signing` (ed25519, generated with `golang.org/x/crypto/ssh` `MarshalPrivateKey`, OpenSSH
       format);
     - `tree/`, the last written `SyncTree`;
     - `results.json`, the last committed and pushed versions.
   - **Export at a version:** `Store.Export` gains a version argument (`s.read` already takes one). The coordinator
     handles saved versions in order from the `OnSave` hook and from startup catch-up.
     - For each version: export it, take the identity store's documents, split, encrypt, compare with `tree/`.
     - When unchanged: record the version as done.
     - Otherwise: write `out/<version>/`, replace `tree/`, and publish a durable `sync/commit` event carrying
       `{version, actor, summary, repository, hostKey, node, deployKey, signingKey}`.
     - The summary comes from `Store.Version`. Identity changes trigger an export of the current saved version, so
       user changes are committed too.
   - **Results:** a durable consumer of `sync/result` (`{version, commit, state: committed|pushed|failed, error}`)
     updates `results.json` and removes spool directories up to the pushed version.
     - A push failure raises a notification through the existing notify layer, which clears when a push succeeds.
     - A rejected push is reported as `failed` with its own `msg.Key` (stage 2 adds the fetch and classify).
   - **Bus grants:** `sync/commit` and `sync/probe` are published by the engine and consumed by outbound;
     `sync/result` and `sync/probe-result` go the other way. Both sides are added to the grants that name outbound's
     topics today.
   - **API** under `/api/v1/sync`: `GET` status; `PUT` settings; `POST probe`; `POST identity` (generate);
     `POST identity/export`; `POST enable`; `POST disable`.
     - `identity/export` and `enable` take the account password and need `backups.exportSecrets`, as
       `backupHandler.create` does today, with `VerifyPassword`. Root over the socket is allowed, as there.
     - `enable` is refused until the identity has been exported and the host key pinned.
     - Every change is audited.
     - The export is age scrypt with the parent spec's passphrase rules and work factor, reusing `internal/backup`'s
       crypto.
   - Every message is a `msg.Key`; OpenAPI updated.
   - Tests:
     - a save produces exactly one spooled version and one event;
     - an equal export produces none;
     - catch-up after a restart resumes from `results.json`;
     - enable is refused without export or pin;
     - export is refused without the password or capability.
4. **Outbound (PR 4), new `internal/outbound/gitsync.go`.**
   - Runs `/usr/bin/git` with a fixed argument list and environment:
     - `HOME` set to the cache directory;
     - `GIT_CONFIG_NOSYSTEM=1`;
     - `GIT_SSH_COMMAND` with `-i <deploy key>`, `-o IdentitiesOnly=yes`, a `UserKnownHostsFile` written from the
       pinned key, `-o StrictHostKeyChecking=yes`;
     - `core.hooksPath=/dev/null`, `transfer.fsckObjects=true`, `protocol.file.allow=never`,
       `submodule.recurse=false`;
     - `gpg.format=ssh`, `user.signingKey`, `commit.gpgSign=true`.
   - **`sync/probe`:** connect with an empty known-hosts file to learn the host key (`ssh-keyscan`), then, once pinned,
     `git ls-remote`. It reports the key's fingerprint, whether the repository is empty, and which `nodes/*` folders
     exist, so setup can refuse a taken name.
   - **`sync/commit`:**
     - clone or fetch;
     - replace `shared/` and `nodes/<node>/` in the work tree from `out/<version>/`;
     - commit only when `git status` shows a change, with the author `Andaru <node>`, the message, and an
       `Andaru-Saved-Version` trailer;
     - push fast-forward only.
     - At-least-once delivery is safe: a version already committed changes nothing.
     - Network failures retry with the existing `retry.go` backoff.
   - The unit gains `ReadWritePaths=/var/lib/andaru-sync/in` and nothing else.
   - Tests run against a local bare repository over `file://` (tests only; production refuses `file`) and an SSH
     test server: commit, an equal commit skipped, a signed commit verifiable with `git verify-commit`, a rejected
     push reported, a wrong host key refused.
5. **Web (PR 5), `web/src/screens/SyncPanel.tsx` in the backup screen.**
   - Steps:
     1. repository URL and probe;
     2. host-key fingerprint confirmation;
     3. node name, refusing taken names;
     4. the deploy and signing public keys, with copy buttons;
     5. generate the identity, then download it with password and passphrase twice;
     6. enable.
   - Status shows the last pushed version and commit, pending versions and the last error.
   - Allowed signers are edited here for PR 6.
   - Every text through `t()`, keys in `en.json`, `npm run catalog:types`; screenshots in the PR.
6. **Restore from the repository (PR 6).**
   - `sync/fetch` (outbound):
     - clone;
     - verify that the head commit is signed by one of the job's allowed signers;
     - write `shared/` and the chosen `nodes/<node>/` from that commit with `git cat-file` into `in/<request>/`;
     - report the head, its signer principal and date.
   - The engine:
     - reads the inbox safely;
     - asks for the identity file and passphrase;
     - decrypts and joins;
     - feeds the result to the existing restore coordinator (preview, then commit with the expected saved version);
     - takes the node's folder over by setting the node name.
   - The UI shows the head's signer and date for confirmation before the preview.
   - Available from the backup screen and from setup's restore step, which already restores archives with a root
     administrator.
   - Tests: a round trip from one engine's repository to a fresh one, an unsigned or unknown-signer head refused, a
     symlinked or oversized document refused, a wrong passphrase refused.
7. **Image, docs, lab (PR 7).**
   - `image/Containerfile`: add `git-core` to the `dnf -y install` line (`ssh` and `ssh-keygen` come with the base).
     This corrects the spec's "Andaru package" wording, which predates the image.
   - `packaging/tmpfiles.d`: `d /var/lib/andaru-sync 0755 root root`, `d /var/lib/andaru-sync/out 0750 root
     andaru-outbound`, `d /var/lib/andaru-sync/in 0700 andaru-outbound andaru-outbound`.
   - The engine unit gains `ReadWritePaths=/var/lib/andaru-sync`.
   - User docs for setup, the identity file and restore. Man page for the API endpoints if the CLI gains none.
   - **Lab** on VM 130 against a private repository:
     - enable;
     - save, see the commit;
     - change a secret, see one line change;
     - reinstall from the image and restore from the repository.

## Not in this stage

Pull, pending imports, conflicts, roles, joining a second node, unbound segments, identity rotation and a CLI. The
fetch in PR 6 serves restore only.
