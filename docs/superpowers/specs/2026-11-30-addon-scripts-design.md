# Add-on scripts

Status: draft for the owner's review, 2026-11-30; slice 1 (the script runtime) built. It adds scripts to the add-on contract of the
[add-ons design](2026-11-27-addons-design.md), the [richer add-ons design](2026-11-30-addon-settings-haproxy-design.md)
and the [rootless add-ons design](2026-11-30-rootless-addons-design.md). It replaces the HAProxy image and its sidecar plan.

## Owner decisions, 2026-11-30

- **Andaru may run add-on code,** if it is reasonably secure and is reviewed alongside the add-on's manifest. It is then no
  different from any other code Andaru runs.
- **No images of our own for glue.** A second artifact to build, sign, mirror and publish is work the catalog already
  covers. A third party's image would also be more opaque than a script that sits in plain text next to its manifest.
- **The language is Starlark.** It is Python-like and hermetic by design, so it is safe by default.

## Objective

An add-on can carry scripts in its catalog entry, which Andaru runs to do two jobs:

- **render** the add-on's configuration files from its settings, as HAProxy's `haproxy.cfg`;
- **handle** bus events and reloads, by asking Andaru to act on the add-on's own runtime, such as writing to its admin
  socket.

The container then runs the application's official image, unmodified.

## Scripts in the catalog

- **Where they live:** `scripts/` in the add-on's catalog entry holds `*.star` files, and `data/` holds files they read,
  such as HAProxy's condition catalog. Both are flat: a script is `scripts/<name>.star` (`[a-z][a-z0-9_]{0,63}`), a
  data file `data/<name>` (letters, digits, `_`, `.` and `-`, at most 64, starting with a letter or digit). Each holds UTF-8 text
  of at most 1 MiB, and all of them together at most 4 MiB. Every file is listed in the signed `catalog.json` with its
  size and sha256, as the manifest is. A pin copies them with the rest of the entry, so an installed add-on keeps the
  scripts of its pinned version.
- **The manifest names its entry points:**

  ```json
  "scripts": {
    "render": "scripts/haproxy.star",
    "events": {"certificate/renewed": "scripts/haproxy.star"},
    "reload": "scripts/haproxy.star"
  }
  ```

  Each named file defines the function for its job: `render`, `on_event` and `reload`. A topic in `events` must also be in
  the manifest's `bus.subscribe`, and the administrator grants it as any other topic. A test file (`*_test.star`) is no
  entry point.
- **The manifest's rules:** an add-on whose `settingsActivation` is `reload` names a `reload` handler, and only such an
  add-on does. `events` and `sockets` need a rootless add-on (no `systemAccess`); one with system access may still
  render.
- **Review:** the add-ons repository reviews scripts with the manifest, in the same pull request. Catalog CI lints and tests
  them before anything is signed.

## The language

Andaru embeds Starlark from `go.starlark.net`, which is pure Go and already used this way by Bazel and Tilt.

- **No outside world:** a script has no filesystem, network, clock, randomness or environment. It sees only what Andaru
  passes it.
- **Dialect:** Starlark's standard one, with `set`: no `while`, no recursion, no reassigned globals.
- **Modules:** `load()` reads only other files of the same add-on's `scripts/`. `data/` files are read with
  `data("name")`, which returns their text.
- **Builtins:** Starlark's own (`fail` among them), plus `json` (`encode`, `decode`, `indent`), `data()` and the action
  constructors below. There is no `re`; patterns are checked by the manifest. Quoting is plain string work, so it is
  written in Starlark: HAProxy's quoting ports as a function of its script. A helper module comes when a script needs
  something Starlark cannot express.
- **Limits:** each call has a step limit (100 million steps), an output cap (16 MiB of files, errors and actions
  together, each counting 64 bytes beside its text) and a wall-clock timeout (10 seconds). An answer's text must be
  UTF-8, and an error's path an RFC 6901 JSON Pointer with no control character.

## Running scripts

Scripts run in a helper process, `andaru-addon-script`, never inside the engine.

- **Sandbox:** each run is a transient systemd unit (`systemd-run --pipe --wait`) with:
  - `DynamicUser=yes`, `PrivateNetwork=yes`, `PrivateTmp=yes`, `PrivateDevices=yes` and `ProtectSystem=strict`, with
    `/tmp` and `/var/tmp` inaccessible (the private ones would stay writable);
  - `ProtectHome=yes`, `NoNewPrivileges=yes`, `ProtectProc=invisible` and the kernel, clock, hostname and control-group
    protections;
  - an empty capability set, `RestrictNamespaces=yes`, a `@system-service` system-call filter without `@network-io`, so
    the helper cannot even create a socket (systemd 262 refuses `RestrictAddressFamilies=none` for a transient unit),
    `MemoryMax=256M` with no swap, `CPUQuota=100%` and `RuntimeMaxSec=15`.
- **Input and output:** the helper reads one JSON request on stdin (the job, the add-on's pinned script files, and the job's
  inputs) and writes one JSON answer on stdout. It reads no file itself.
- **Effect:** an interpreter bug lands in an empty, unprivileged sandbox. A script can only compute an answer, and Andaru
  decides what to do with it.

### Render

`render(ctx)` returns `{"files": {name: text}, "errors": [{"path": …, "message": …}]}`.

- **`ctx` holds:**
  - `settings`, validated by the manifest;
  - `ports`, each with its name, protocol, where it listens and its descriptor (`fd@N`);
  - `certificates`, each with its ID and container paths: the certificates the settings bind, and those any settings list
    names, bound to a file or not;
  - `secrets`, each with its stored name (`secret`) and its file's container path (`file`): those bound to a file, and
    those a settings list's rows hold, whose `settings` value is `{"secret": "<name>"}`. A row secret that is
    unresolved or missing has no entry (the render is refused at its row, but a preview still runs the script), so a
    script finds a row's file by its name and handles its absence;
  - `addon`, the add-on's ID, slug and version.
- **When it runs:** at preview and at apply, from the saved settings.
- **Files:** they are written to the add-on's settings directory (`/run/andaru/settings/` in the container) and belong to
  the generation, so rollback restores them. A name is letters, digits, `_`, `.` and `-`, at most 64, starting
  with a letter or digit, and not one Andaru writes there already (`ports.json`, the settings bound to files).
- **Errors:** an entry in `errors` (`ADDON_SCRIPT_ERROR`) becomes a preview finding at its settings path, a JSON Pointer
  below the add-on's settings, and blocks the apply, as a validation error does. Its `message` is translatable, never English:
  `{"i18n": "messages.<name>", "args": {name: value}}`. The add-on's `i18n/en.json` holds the text, with `{name}`
  placeholders that the arguments (strings or integers, as given) fill. A `messages.` key is the scripts', not the
  manifest's, so no manifest text has to use it. Another locale may hold only keys `en.json` has. A key `en.json`
  lacks, or a placeholder with no argument, fails the script (`ADDON_SCRIPT_FAILED`). A script failure (a Starlark error,
  the step limit, the memory cap or the timeout) is a finding too, `ADDON_SCRIPT_FAILED`, naming the add-on. Invalid
  settings are no input: the script does not run on them.
- **Rendered once:** the output depends only on its inputs, so the engine keeps its last 64 answers by the request's
  hash, and an apply reuses what its preview rendered.
- **The handlers' bundle:** an add-on with handlers has `/run/andaru-addon-scripts/<slug>.json` in the generation,
  root's alone: its script and data files, its sockets, and the context of this render. Its handlers run on that, so
  they need neither the catalog nor a render of their own, and a rollback brings back the context of the files it
  restores. A reload counts it with the settings files: it changes when they do.

### Events and reloads

`on_event(ctx, topic, event)` and `reload(ctx)` return a list of actions, which Andaru carries out in order:

- **`socket(name, data)`:** sends `data` to the add-on's Unix socket `name`, ends its side of the connection, and passes
  the reply, read to its end (at most 1 MiB, within 10 seconds), to the next action.
  - The socket is `<name>.sock` in the add-on's runtime directory (`/run/andaru-addon-<slug>/sockets/`, which systemd
    creates for each start), mounted into the container at `/run/andaru/sockets/`.
  - The manifest declares it: `"sockets": ["admin", "master"]` (`[a-z][a-z0-9_]{0,31}`).
  - The add-on's user owns that directory, so Andaru resolves the path without following a symlink and connects only
    to a socket, through the descriptor that resolved it.
- **`expect(contains=…)`:** fails the handler unless the last reply contains the text, so a refused command is an error
  The error gives the reply's length, never its text: a reply may hold a credential too short for the scrub to find.
- **`signal(name)`:** sends `HUP`, `INT`, `QUIT`, `TERM`, `USR1`, `USR2` or `WINCH` to the container's main process,
  by `podman kill` as the add-on's user.
- **`restart()`:** restarts the add-on if it runs (`systemctl try-restart`): one stopped by hand or by safe mode stays
  stopped.
- **`log(message)`:** writes to the add-on's log: the journal, about its service (`OBJECT_SYSTEMD_UNIT`), which its log
  shows. A message is cut at 64 KiB, so it fits one journal datagram.

The handler can't act anywhere else: it has no host paths, no exec in the container and no other add-on. A failed reload
handler fails the reload, with the steps the [rootless design](2026-11-30-rootless-addons-design.md) gives.

A reload re-renders the files first, then calls `reload(ctx)` with the new context. `on_event` gets the same context as the
last render.

- **Where they run:** in `andaru realize`, which keeps root's capabilities; the engine has none, so it can neither
  signal as the add-on's user nor reach a socket only its owner may write.
- **Reloads** run in the apply, on the new generation's bundle, and only on an add-on that is running; one that is not
  is started on its new files. One still starting is reloaded once it runs, as it may have read the old files; one
  still starting after the apply's wait for its generation (30 seconds) is stopped, and the apply starts it on its new
  files. One waiting to restart after a crash reads the new files when it starts.
- **Events:** the engine subscribes each handler of the live generation to the topics the administrator granted the
  add-on, and hands their events, one at a time and in order, to `andaru realize addon-event`. Realize runs the handler
  of the live generation's bundle under the generations lock, so never during an apply, and does nothing while safe
  mode or the settings hold keeps add-ons off, or to an add-on that is not running. The handler and its actions get 30
  seconds together, well within an apply's wait for the lock. Up to 64 events wait; more are
  dropped and logged. A failed handler is logged, and fails nothing else. A new live generation replaces the
  subscriptions; its handler starts once the replaced one's event in flight has finished.

## HAProxy

- **Image:** the official `haproxy:3.2`, unmodified, under the rootless runtime, with the descriptors it inherits.
- **Render:** `scripts/haproxy.star` ports the generator of `andaru-project/addons#5` to Starlark:
  - frontends (shared ones merged), rules, backends and SPOE;
  - TLS profiles, crt-lists and the list files;
  - custom text with its section-keyword guard;
  - `bind fd@N` and `quic+fd@N` from `ctx.ports`.

  Its condition catalog moves to `data/conditions.json`.
- **Certificates:** `on_event` for `certificate/renewed`, on a certificate the settings name, reloads HAProxy as `reload`
  does: the new workers read the renewed files, and open connections finish on the old ones. A live swap
  (`set ssl cert`, then `commit ssl cert`) is not possible from a script: `set ssl cert` takes the certificate's PEM,
  key included, which a script never sees and HAProxy cannot read from a file on the runtime API.
- **Reload:** `reload` returns `socket("master", "reload\n")` and `expect(contains="Success=1")`: the master answers
  `Success=0` with HAProxy's messages when it refuses the configuration, and keeps the old workers. The master holds the
  inherited sockets, so it is the one that can load the new configuration. The add-on declares only that socket.
- **Tests:** the generator's golden configurations and hostile-input cases become `*_test.star` files.
  - CI runs them, then checks each golden configuration with `haproxy -c` in the official image, with dummy listeners in
    place of the `fd@` binds.
  - The keyword-dump drift check also moves to that image.
- **Retired:** the Go module, the Containerfile and the image workflow of `addons#5`, and the owner setup they needed (the
  signing environment, the Quay robot and the public GHCR package).

## Lint and tests

- `andaru-addon-lint` checks scripts without running them:
  - every file compiles against the builtins scripts have, so an unknown name is an error too;
  - the entry points define their job's function, and every `load()` names a file of the add-on's `scripts/` that
    defines what it loads;
  - every socket a handler names literally is declared;
  - event topics are subscribed (the manifest's own check).
- `andaru-addon-lint test DIR [SLUG...]` runs every `test_*` function of each `scripts/*_test.star` with the same limits as
  production. A test loads `render` or a handler, calls it with fixture inputs, and checks the output, calling `fail()`
  when it is wrong. Actions compare with `==`, so a test writes `[socket("master", "reload")]` as it expects it.
- Andaru's own tests cover the interpreter's confinement (no file, no `load()` outside `scripts/`, no `data()` outside
  `data/`), the limits, every action, the symlink-safe socket path, and the rollback of rendered files. The sandbox's
  properties are checked as arguments there; what they do (no network or socket, no writes, the memory cap) is
  qualified on the box.

## Slices

1. **Script runtime** (andaru):
   - `andaru-addon-script` and its sandbox;
   - the manifest's `scripts` and `sockets`;
   - render at preview and apply, files in the generation;
   - the actions, events and reload;
   - lint and test support.
2. **HAProxy** (addons): the Starlark port, `data/conditions.json`, tests and CI, the manifest, and the retirement of the
   image.
3. **Lab:**
   - render, reload, the reload on a certificate renewal and a failed reload on a nightly;
   - the sandbox checks on the box;
   - render time for a large configuration.

Script runtime comes after the rootless runtime's slices 1 to 3 (runtime, ports, reloads), which it builds on.

## Security

- **What runs on the host:** only Starlark, which has no access to anything, inside a sandbox with no privileges, network or
  files.
- **What a script can make Andaru do:** write files into its own settings directory, and send declared commands to its own
  sockets, signals and restarts to its own container.
- **Review:** scripts are reviewed and signed with the manifest. A third-party add-on's logic is plain text in its pull
  request, not inside an image layer.
- **Limits:** a runaway script hits its step limit, memory cap or timeout, and its add-on's apply or event fails. Nothing
  else does.
