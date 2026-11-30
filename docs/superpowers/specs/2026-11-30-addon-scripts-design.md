# Add-on scripts

Status: draft for the owner's review, 2026-11-30. It adds scripts to the add-on contract of the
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
  such as HAProxy's condition catalog. Every file is listed in the signed `catalog.json` with its size and sha256, as the
  manifest is. A pin copies them with the rest of the entry, so an installed add-on keeps the scripts of its pinned
  version.
- **The manifest names its entry points:**

  ```json
  "scripts": {
    "render": "scripts/haproxy.star",
    "events": {"certificate/renewed": "scripts/haproxy.star"},
    "reload": "scripts/haproxy.star"
  }
  ```

  Each named file defines the function for its job: `render`, `on_event` and `reload`. A topic in `events` must also be in
  the manifest's `bus.subscribe`, and the administrator grants it as any other topic.
- **Review:** the add-ons repository reviews scripts with the manifest, in the same pull request. Catalog CI lints and tests
  them before anything is signed.

## The language

Andaru embeds Starlark from `go.starlark.net`, which is pure Go and already used this way by Bazel and Tilt.

- **No outside world:** a script has no filesystem, network, clock, randomness or environment. It sees only what Andaru
  passes it.
- **Modules:** `load()` reads only other files of the same add-on's `scripts/`. `data/` files are read with
  `data("name")`, which returns their text.
- **Builtins:** Starlark's own, plus `json` (`encode`, `decode`) and a `strings` helper set with the quoting functions add-ons
  need. There is no `re`; patterns are checked by the manifest.
- **Limits:** each call has a step limit, an output cap (16 MiB of files and actions together) and a wall-clock timeout.

## Running scripts

Scripts run in a helper process, `andaru-addon-script`, never inside the engine.

- **Sandbox:** each run is a transient systemd unit with:
  - `DynamicUser=yes`, `PrivateNetwork=yes`, `PrivateTmp=yes` and `ProtectSystem=strict`;
  - `ProtectHome=yes` and `NoNewPrivileges=yes`;
  - an empty capability set, a `@system-service` system-call filter, `MemoryMax=256M` and `CPUQuota=100%`.
- **Input and output:** the helper reads one JSON request on stdin (the job, the add-on's pinned script files, and the job's
  inputs) and writes one JSON answer on stdout. It reads no file itself.
- **Effect:** an interpreter bug lands in an empty, unprivileged sandbox. A script can only compute an answer, and Andaru
  decides what to do with it.

### Render

`render(ctx)` returns `{"files": {name: text}, "errors": [{"path": …, "message": …}]}`.

- **`ctx` holds:**
  - `settings`, validated by the manifest;
  - `ports`, each with its name, protocol, where it listens and its descriptor (`fd@N`);
  - `certificates`, each with its ID and container paths;
  - `addon`, the add-on's ID, slug and version.
- **When it runs:** at preview and at apply, from the saved settings.
- **Files:** they are written to the add-on's settings directory (`/run/andaru/settings/` in the container) and belong to
  the generation, so rollback restores them. Names follow the settings-file pattern.
- **Errors:** an entry in `errors` becomes a preview finding at its settings path and blocks the apply, as a validation
  error does. A script failure (a Starlark error, the step limit or the timeout) is a finding too, naming the add-on.
- **Rendered once:** the output depends only on its inputs, so Andaru renders once per apply and caches the result by the
  inputs' hash.

### Events and reloads

`on_event(ctx, topic, event)` and `reload(ctx)` return a list of actions, which Andaru carries out in order:

- **`socket(name, data)`:** sends `data` to the add-on's Unix socket `name` and passes the reply to the next action.
  - The socket lives in the add-on's runtime directory (`/run/andaru-addon-<slug>/sockets/`, mounted into the container).
  - The manifest declares it: `"sockets": ["admin", "master"]`.
- **`expect(contains=…)`:** fails the handler unless the last reply contains the text, so a refused command is an error.
- **`signal(name)`:** sends a signal to the container's main process.
- **`restart()`:** restarts the add-on.
- **`log(message)`:** writes to the add-on's log.

The handler can't act anywhere else: it has no host paths, no exec in the container and no other add-on. A failed reload
handler fails the reload, with the steps the [rootless design](2026-11-30-rootless-addons-design.md) gives.

A reload re-renders the files first, then calls `reload(ctx)` with the new context. `on_event` gets the same context as the
last render.

## HAProxy

- **Image:** the official `haproxy:3.2`, unmodified, under the rootless runtime, with the descriptors it inherits.
- **Render:** `scripts/haproxy.star` ports the generator of `andaru-project/addons#5` to Starlark:
  - frontends (shared ones merged), rules, backends and SPOE;
  - TLS profiles, crt-lists and the list files;
  - custom text with its section-keyword guard;
  - `bind fd@N` and `quic+fd@N` from `ctx.ports`.

  Its condition catalog moves to `data/conditions.json`.
- **Certificates:** `on_event` for `certificate/renewed` returns `socket("admin", "set ssl cert …")`,
  `socket("admin", "commit ssl cert …")` and `expect(contains="Success")`.
- **Reload:** `reload` returns `socket("master", "reload")` and checks the master's answer. The master holds the inherited
  sockets, so it is the one that can load the new configuration.
- **Tests:** the generator's golden configurations and hostile-input cases become `*_test.star` files.
  - CI runs them, then checks each golden configuration with `haproxy -c` in the official image, with dummy listeners in
    place of the `fd@` binds.
  - The keyword-dump drift check also moves to that image.
- **Retired:** the Go module, the Containerfile and the image workflow of `addons#5`, and the owner setup they needed (the
  signing environment, the Quay robot and the public GHCR package).

## Lint and tests

- `andaru-addon-lint` checks scripts:
  - every file parses;
  - the entry points exist;
  - `load()` stays within the add-on;
  - socket names are declared;
  - event topics are subscribed.
- `andaru-addon-lint test` runs each `*_test.star` with the same limits as production. A test calls `render` or a handler
  with fixture inputs and asserts the output.
- Andaru's own tests cover the helper's sandbox (it can't open a file, the network or a socket), the limits, every action,
  and the rollback of rendered files.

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
   - render, reload, certificate swap and a failed reload on a nightly;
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
