# Richer add-ons and the HAProxy add-on

Status: draft for the owner's review, 2026-11-30. It extends the
[add-ons design](2026-11-27-addons-design.md) and answers
[#283](https://github.com/andaru-project/andaru/issues/283). Contracts stay provisional until Andaru 1.0.

## Objective

HAProxy becomes installable from the add-on catalog, with a settings UI as complete as a core feature's.

This expands what every add-on can do. It is not a new kind of add-on. HAProxy is the first to use all of it, and it
stays an ordinary add-on:

- It comes from the signed add-ons repository (`andaru-project/addons`), which tests and audits its integration code.
- It runs as a confined container, installed on request and never bundled.
- Its version comes from the catalog.
- Andaru renders its settings pages from the manifest. No add-on JavaScript runs in the web UI.

The integration code is the add-on's own: it lives in its image and turns the settings Andaru hands it into the
application's configuration. That is the existing contract: Andaru passes bindings, the add-on owns its config
generation, with no template engine in Andaru.

## Owner decisions, 2026-11-30

- HAProxy runs as a container, installed from the catalog. Its version comes from the catalog.
- This is an expansion of the add-on system (tabs, richer fields, diagnostics), not a separate kind of add-on and
  not a plugin API.
- HAProxy needs three things beyond today's add-ons:
  - reading certificates;
  - being notified when a certificate changes, so the new one goes live through HAProxy's runtime API, without a
    restart. Settings changes may restart HAProxy.
  - a richer, tabbed settings UI.
- Add-ons open no firewall ports. The administrator writes the rules for what an add-on serves.
- When uninstalling any add-on, the administrator chooses whether to keep its settings.
- HAProxy's first slice includes TCP mode.
- HTTP/3 and SPOE are first-class parts of the add-on, not afterthoughts.

## What the platform already has

**Certificates.** A `certificate-reference` property lets the administrator pick a certificate. At apply time, render
writes that certificate's files into the add-on's certs directory, and cert-sync keeps them current after a renewal.
The administrator's choice is the grant: an add-on sees only the certificates its settings name.

**Change notification.** After cert-sync places the renewed files, the engine publishes `certificate.renewed.v1` on
`certificate/renewed` (`internal/engine/pki_api.go:656`). The event is published after the files are written
(`certSync.sync`), so the add-on reads the new files. An add-on may subscribe to `certificate/renewed`, exactly: it is on
the add-on allowlist in `internal/addon/manifest.go`. A manifest asks for the topic in `bus.subscribe`, and the administrator grants it,
Android-style, as with any other topic. The event carries the certificate's ID, name, fingerprint, serial and
validity, never key material. The add-on acts on that event itself. Nothing in the platform changes for this.

## Platform changes

They change manifest v1 in place. Andaru has not been released, so nothing outside these repositories depends on the
old shape: a change that reads better may break existing manifests, as long as the catalog's own manifests are updated
with it.

### Settings pages (tabs)

`pages` groups the properties into tabs on the add-on's page:

```json
"pages": [
  {"name": "frontends", "title": "Frontends", "properties": ["frontends"]},
  {"name": "backends", "title": "Backends", "properties": ["backends"]},
  {"name": "general", "title": "General", "properties": ["timeoutClient", "timeoutServer", "logLevel"]}
]
```

- Each property is on at most one page. Properties on no page go to a first **General** page.
- A manifest without `pages` gets today's single form.
- Status, logs and the lifecycle controls keep their place above the tabs.

### Lists of objects

A new property type, `object-list`, holds rows of named fields: HAProxy's frontends, backends and a backend's servers.

```json
{"name": "backends", "type": "object-list", "title": "Backends", "key": "name", "columns": ["name", "mode", "balance"],
 "items": [
   {"name": "name", "type": "string", "required": true, "pattern": "^[a-z][a-z0-9-]{0,31}$", "title": "Name"},
   {"name": "mode", "type": "enum", "options": [{"value": "http", "title": "HTTP"}, {"value": "tcp", "title": "TCP"}], "default": "http", "title": "Mode"},
   {"name": "balance", "type": "enum", "options": [{"value": "roundrobin", "title": "Round robin"}, {"value": "leastconn", "title": "Fewest connections"}, {"value": "source", "title": "Source address"}], "default": "roundrobin", "title": "Balance"},
   {"name": "servers", "type": "object-list", "key": "name", "columns": ["name", "address", "port"], "items": ["…"], "title": "Servers"}
 ],
 "binding": {"type": "file", "name": "backends", "format": "json"}}
```

- `items` are properties of the existing types, plus `object-list` one level down: two levels of lists at most.
- `key` names a required string item, always shown (no `visibleWhen`), that is unique within the list. References use
  it.
- `columns` are the items the UI shows in the list's table. The rest are edited in the row's dialog.
- `minItems` and `maxItems` apply.
- An item may not carry its own `binding`; the list is bound whole.
- Validation reports errors at their JSON Pointer, as now (`/backends/2/servers/0/port`), and the UI shows each one
  on its row and field.

### References between lists

A `reference` property names a row of another list by its key:

```json
{"name": "backend", "type": "reference", "list": "/backends", "title": "Backend"}
```

- The UI offers the list's keys.
- Saving refuses a reference to a row that does not exist. A row that is still referenced cannot be deleted or have
  its key renamed; the error names the referencing field.
- `list` names a top-level `object-list`.
- `where` narrows the rows on offer to those whose enum field has one of the listed values:
  `{"property": "type", "in": ["http", "https"]}`. Saving refuses a reference to a row outside it. A rule list can
  then name only frontends of its own kind, and the conditions it offers fit that kind.

### Fields shown only when they apply

`visibleWhen` shows a property only when a sibling enum or boolean has one of the listed values:

```json
{"name": "httpRedirect", "type": "boolean", "title": "Redirect HTTP to HTTPS", "visibleWhen": {"property": "mode", "in": ["http"]}}
```

- A hidden property is neither required nor validated.
- On save, the platform strips a hidden property from the settings, so a stale value never reaches the add-on.
- `property` names a sibling at the same level, so a server's field can depend on another field of that server.
- `visibleWhen` may also be a list of such conditions, all of which must hold: an `https` frontend's `hsts` shows
  when `type` is `https` and `shared` is false. There are no other expressions.

### Deprecated fields and options

A property or an enum option may carry `deprecated`: `{"note": …, "replacement": …}`, both optional texts.

- The UI marks it **Deprecated**, says what to use instead, and lists it after the current options.
- It still works: saving accepts it, and an existing value keeps working.
- When a saved setting uses one, the add-on page shows a notice saying which one and what replaces it.

### Advanced settings and custom text

- **Collapsed fields:** `advanced: true` on a property puts it in a collapsed **Advanced** section of its page or row
  dialog.
- **Multi-line text:** a new property type, `text`, holds multi-line text, with `maxLength` and no NUL bytes. It is the
  only type that allows newlines. The editor is monospaced.

The add-on decides what a `text` setting means. For HAProxy it is configuration lines, written as given.

### Lists into the container

`file` bindings now also take an `object-list`, with `format: "json"`:

- The list is written as a JSON array to `/run/andaru/settings/<name>.json`. That is a read-only directory mount, so
  an atomic replace reaches a running container.
- A `certificate-reference` inside a list writes its files to the certs directory, as one at the top level does. In
  the JSON, the value becomes an object with the certificate's ID and its container paths: `cert`, `key` and `bundle`.
  A trust reference (`"format": "trust"`, [#460](https://github.com/andaru-project/andaru/issues/460)) may name a CA,
  and its object holds only `id` and `cert`: no key is placed for it.
- A `secret-reference` inside a list ([#461](https://github.com/andaru-project/andaru/issues/461)) takes no binding.
  Each row's secret is stored in the add-on's secret store under a name the row itself holds (`{"secret": "<name>"}`,
  the form names a new row's `<item>_<12 hex digits>`), so it stays with its row when rows move or others go, as a
  Kubernetes `secretKeyRef` names its Secret instead of a position. Removing the row, or the secret, removes the
  stored value. Two settings of one add-on may not hold the same name. The value is placed at
  `/run/andaru/secrets/andaru-addon-<slug>-item-<name>.secret`, and in the JSON the row's value becomes `{"file":
  "<that path>"}`. It is backed up, synced with its list, scrubbed from outputs and checked for being unresolved as a
  top-level secret is.

### Binding low ports

The `unprivileged` profile may request `NET_BIND_SERVICE`, and only that, so a non-root process can listen on ports
below 1024. Today that profile may request no capability at all.

### Keeping settings on uninstall

Uninstalling an add-on asks whether to keep its settings. This applies to every add-on.

- **Keep:** the entry stays in `declaration.addons` with `"installed": false`, along with its `addon:<id>` secret
  scope. Render skips it: no unit, no files. Installing the add-on again stages the image and sets `installed` back.
  The kept settings are validated against the manifest being installed, and the errors are shown if they no longer
  fit.
- **Delete:** today's behaviour. The entry and its secret scope go in the same apply.
- **API:** `DELETE /api/v1/config/addons/{id}?settings=keep|delete`, with no default, so a client must choose.

### Diagnostics pages

An add-on may declare `diagnostics`: read-only tools, shown on a **Diagnostics** tab of its page, one section each.

```json
"diagnostics": [
  {"name": "peers", "title": "Peers", "permission": "diagnostics", "auto": true,
   "command": ["tailscale", "status", "--json"],
   "output": {"format": "json-table", "rows": "/Peer",
              "columns": [{"pointer": "/HostName", "title": "Host"}, {"pointer": "/Online", "title": "Online"},
                          {"pointer": "/Relay", "title": "Relay"}, {"pointer": "/CurAddr", "title": "Direct address"}]}},
  {"name": "ping", "title": "Ping a peer", "permission": "diagnostics",
   "inputs": [{"name": "peer", "type": "string", "format": "hostname", "required": true, "title": "Peer"}],
   "command": ["tailscale", "ping", "--c", "3", "{peer}"],
   "output": {"format": "text"}}
]
```

- **Command:** an argument vector run in the add-on's running container with `podman exec`, never through a shell.
  `andaru realize` runs it for the engine.
  - A `{name}` placeholder must be a whole argument. It takes the value of the input of that name.
  - Inputs are properties of the scalar types (`string`, `enum`, `integer` and `boolean`), validated as settings are
    before anything runs.
- **Output:**
  - `text`: shown as is, monospaced.
  - `json-table`: `rows` points to an array, or to an object whose values are the rows. Each column is a JSON Pointer
    into a row.
  - Output is capped at 1 MiB. A run is limited to `timeoutSeconds`: at most 30, 10 by default.
- **Running:**
  - An `auto` tool, with no inputs, runs when its section opens and on a refresh button.
  - The others run from a form.
  - A stopped add-on shows its tools disabled.
- **Permissions:**
  - A tool names one of the manifest's `permissions`, and the user needs that capability as well as `addons.read`.
  - Each run is audited, with the tool's name and inputs.
  - Tools are read-only by contract: the add-ons repository's review refuses a tool that changes anything.

**For Tailscale:**
- **Peers:** each peer with its addresses and whether it is online. A peer with no direct address is reached through a
  relay (DERP), named in its `Relay` column.
- **Ping a peer:** `tailscale ping`, which says whether the path is direct or through a relay.
- **Network check:** `tailscale netcheck`, with each relay region's latency.

**For HAProxy:** a **Status** tool. `andaru-haproxy status` reads the runtime API and prints each frontend, backend
and server with its state, health-check result, current sessions and the last state change. This replaces the
earlier "status per server" item.

## The HAProxy add-on

It lives in `andaru-project/addons` as `haproxy/`: the manifest, its scripts and their data.

The [add-on scripts design](2026-11-30-addon-scripts-design.md) replaced the image this section first planned: the
add-on runs the official `haproxy:3.2` image, unmodified, rootless and with `settingsActivation: reload`
([rootless add-ons](2026-11-30-rootless-addons-design.md), "HAProxy"), and its scripts render the configuration and
handle reloads. Under "Image and process" below, steps 1, 2 and 4 and the recreation on a settings change no longer
apply, nor do the image build, signing and mirroring, or the manifest's runtime and health below; step 3 is decided
separately.

### Image and process

The image is based on the upstream HAProxy LTS image (3.2), plus `andaru-haproxy`, a static Go binary that runs as
PID 1:

1. It reads the settings JSON files, writes `/tmp/haproxy.cfg`, and checks it with `haproxy -c`. A failed check exits
   with HAProxy's message, so the unit fails and the apply rolls back.
2. It starts HAProxy with its runtime API on a socket inside the container (`stats socket ... level admin`), not
   reachable from outside it, and forwards stop signals.
3. With the `certificate/renewed` grant, it subscribes on the bus. On an event for a certificate its settings name,
   it reads the new files and hands them to HAProxy over the runtime API: `set ssl cert <file>` with the new PEM, then
   `commit ssl cert <file>`. HAProxy serves the new certificate to new handshakes at once. There is no reload, no new
   workers, and open connections are untouched. A refused `set` is aborted (`abort ssl cert`), the old certificate
   stays, and the failure is logged.
4. It serves the health check on `127.0.0.1` from the runtime API.

Without the grant, a renewed certificate takes effect at the next restart. The settings page warns about this when
the grant is denied.

A settings change recreates the container, as for every add-on: HAProxy restarts with the new configuration. Only
certificates change live.

### Manifest

- **Runtime:** `network: host`, profile `unprivileged`, `capabilities: ["NET_BIND_SERVICE"]`, a non-root user, and
  `settingsActivation: recreate`.
- **Bus:** `subscribe: [{"topic": "certificate/renewed"}]`.
- **Storage:** none. HAProxy keeps no state worth keeping.
- **Logs:** HAProxy's log, from the container's output.
- **Health:** the generator's endpoint.

The add-on opens no firewall port. The settings page says which addresses and ports the frontends listen on, so the
administrator can write the rules.

### Settings

Tabs: **Frontends**, **HTTP rules**, **TCP rules**, **Backends**, **SPOE agents** and **General**. Rules are lists of
their own, each rule naming its frontend, so a rule's conditions stay within two list levels.

**Frontend** (a list keyed by `name`). Its `type` decides which options apply, and each option is shown only for the
types it fits:

- `type`:
  - `http`: plain HTTP;
  - `https`: HTTP with TLS terminated here;
  - `tcp`: plain TCP, or TLS passed through untouched, routed by SNI;
  - `tcp-tls`: TCP with TLS terminated here, forwarded as plain TCP.
- `binds`: a list of the add-on's ports, by name, each with `custom` options (advanced) for that bind line. Where a
  port listens is the administrator's choice on the add-on's ports
  ([rootless add-ons](2026-11-30-rootless-addons-design.md), "HAProxy").
- `https` and `tcp-tls`:
  - `certificates`: a list of certificates, chosen by SNI, each with a `name` (a list's key is a string) and `custom`
    options (advanced) for its crt-list line;
  - `tlsProfile`, overriding the general one.
- `https` only:
  - `hsts`, with a max age;
  - `http2`, on by default;
  - HTTP/3, on each UDP port among its binds.
- `http` only: `redirectToHttps`.
- `http` and `https`: `forwardedFor`.
- `defaultBackend`, naming a backend of the frontend's kind: HTTP for `http` and `https`, TCP for the others.
- `spoe`: a list of SPOE agents (references) the frontend asks, each with `onError`: let the request through, or
  refuse it.
- `timeouts`: overrides of the general ones.
- Advanced custom text:
  - `custom` (`text`): lines written as given at the end of the frontend's section;
  - `bindOptions`: options appended to every bind line;
  - `tlsOptions` (`https` and `tcp-tls`): options appended to every TLS bind line.

**Shared frontends.** Several sites often share one address and port, such as 443. pfSense does this with a primary
frontend and shared ones that add to it. Here, a frontend with `shared` set names its `primary` frontend, which must be
of the same type and not shared itself. A shared frontend has no binds, TLS options or timeouts of its own: those are
hidden and come from the primary. It adds:

- its `certificates`, which join the primary's for SNI selection;
- its rules, which apply after the primary's, in list order;
- its SPOE agents.

It has no `defaultBackend`: only the primary has one. The generator merges each primary and its shared frontends into
one HAProxy frontend. Two frontends that are not shared may not bind the same address and port; saving refuses it.
Sharing is opt-in, and each site keeps a settings row of its own.

**HTTP rule** and **TCP rule**. These are two lists, each keyed by `name` and kept in order. An HTTP rule's
`frontend` may name only an `http` or `https` frontend, and a TCP rule's only a `tcp` or `tcp-tls` one
(`reference.where`). A frontend's rules apply in list order.

- `conditions`, all of which must match, each optionally negated. Each condition has a `name`, the list's key, and is a
  sample fetch, with its arguments, a match method and the values to match. HTTP rules offer the fetches HAProxy allows in `http-request`
  rules, and TCP rules those it allows in `tcp-request content` rules. The fetches that need TLS terminated here
  (`ssl_fc_*`) are marked in the catalog. The generator refuses them on a frontend whose type does not terminate TLS,
  and the UI says so in their help text.
- `action`:
  - `useBackend`, naming a backend of the rule's kind;
  - `deny`, with a status (HTTP) or a closed connection (TCP);
  - `redirect`, with a location and a code (HTTP only);
  - `setHeader`, with a name and a value (HTTP only);
  - `allow`, which ends the access rules for the request.
  - `custom` (advanced): a rule line written as given, such as `http-request set-var(txn.x) str(y)`.
- A condition may also be `custom` (advanced): an ACL criterion written as given, for what the catalog does not offer.

**Conditions generated from HAProxy.** The add-on must not fall behind HAProxy, so its list of conditions is generated
from the HAProxy it ships, not written by hand:

- **The dump.** `haproxy -dKsmp` lists every sample fetch with its arguments and their types, its output type (`addr`,
  `str`, `sint`, `bool`, `meth`, `bin`, `any`) and the rule contexts it works in. `haproxy -dKacl` lists the ACL
  forms (`hdr_beg = req.hdr -m beg`). The image build writes both dumps into the repository as `haproxy/acl/`
  `fetches.txt` and `acls.txt`.
- **The catalog.** `haproxy/acl/catalog.json` holds one entry for each fetch that works in a frontend's
  `tcp-request content` or `http-request` rules, the contexts a rule uses. Each entry is either offered or excluded.
  An offered entry's rule kinds come from the dump's context columns. Its need for TLS terminated here is curated.
  - An offered entry has a title, a description (the help text in the UI, written from HAProxy's documentation of that
    fetch), a category (Connection, TLS, HTTP request, Variables and so on), and the meaning of each argument. An
    argument's meaning comes from a short vocabulary: header name, cookie name, URL parameter, occurrence, variable
    name, and so on. The entry also gives the default match method.
  - An excluded entry gives the reason: an alias of another fetch (`req_ssl_sni` is `req.ssl_sni`), internal or
    statistics only, or a context a rule cannot use.
  - A deprecated fetch is offered, but marked `deprecated` with its replacement, so the UI steers away from it. The
    same goes for any HAProxy option the settings expose.
- **What the input looks like.** It follows from the fetch's output type:
  - `addr`: networks, loaded from a list file with `-n`;
  - `sint`: integers or ranges, with `eq`, `ge`, `gt`, `le` and `lt`;
  - `str`: strings, with the match methods HAProxy offers for strings (`str`, `beg`, `end`, `sub`, `dir`, `dom`,
    `reg` and `len`);
  - `bool`: no value;
  - `meth`: methods.
- **The manifest.** A script turns the catalog into the manifest's condition fields: the fetch enum, with each
  option's title and description; one argument field per argument meaning; and the value fields, each shown with
  `visibleWhen` for the fetches that take it. The generator embeds the same catalog to validate a condition and write
  its `acl` line.
- **The check.** CI regenerates the dumps with the image's HAProxy and fails when:
  - a fetch in a rule context is missing from the catalog;
  - the catalog names a fetch HAProxy no longer has;
  - the committed manifest differs from what the script generates.

  A new HAProxy version cannot ship until each of its new fetches is offered or excluded, with a reason.

**Backend** (a list keyed by `name`):

- `mode`: `http` or `tcp`. A rule or frontend may name only a backend of its own kind.
- `balance`: `roundrobin`, `leastconn` or `source`.
- `servers`: a list of `name`, `address` and `port`, with:
  - `weight`;
  - `backup`;
  - `tls`, which verifies the server against the system trust store, or not at all;
  - `sendProxy`: PROXY protocol v2;
  - `custom` (advanced): options appended to that server's line.
- `healthCheck`: `none`, `tcp`, or `http` with `path` and `expectStatus`.
- `stickiness`: `none`, a `cookie` (HTTP), or `source`.
- Advanced custom text:
  - `custom` (`text`): lines written as given at the end of the backend's section;
  - `serverOptions`: options appended to every server line.

**SPOE agent** (a list keyed by `name`):

- `kind`:
  - `crowdsec`: CrowdSec's HAProxy SPOA bouncer, with the messages and variables its documentation defines. A ban
    denies the request with 403.
  - `custom`: `messages`, each with an `event` (on the frontend's HTTP or TCP request) and its `args` as
    `name=sample` pairs. The sample expression is checked against a strict character set.
- `servers`: the agent's addresses and ports.
- `timeoutProcessing`.
- `custom` (advanced, `text`): lines written as given in the agent's `spoe-agent` section.

The generator writes the agent's SPOE configuration, and since HAProxy 3.1 a `mode spop` backend for its servers.

**General:**

- the default `connect`, `client` and `server` timeouts;
- `maxConnections`;
- `logLevel`;
- `tlsProfile`: `intermediate` (TLS 1.2 and 1.3, ECDHE only; the default) or `modern` (TLS 1.3 only).
- `customGlobal` and `customDefaults` (advanced, `text`): lines written as given in `global` and `defaults`.

Custom text covers each place pfSense's HAProxy package has a pass-through field, plus `defaults` and SPOE agents:

| Place | pfSense field | Here |
| --- | --- | --- |
| `global` | Global Advanced pass thru | `customGlobal` |
| `defaults` | none | `customDefaults` |
| frontend section | Advanced pass thru | frontend `custom` |
| every bind line | Bind pass thru | frontend `bindOptions` |
| one bind line | external address Advanced | bind `custom` |
| TLS bind lines | Advanced ssl options | frontend `tlsOptions` |
| one certificate's crt-list line | Advanced certificate specific ssl options | certificate `custom` |
| rule | custom ACL and action | condition and action `custom` |
| backend section | Backend pass thru | backend `custom` |
| every server line | Per server pass thru | backend `serverOptions` |
| one server line | server Advanced | server `custom` |
| `spoe-agent` section | none | agent `custom` |

Options on a single line (binds, certificates, servers) are `string`, so they cannot hold a newline. Sections take
`text`.

Custom text goes through `haproxy -c` with the rest. A line HAProxy refuses fails the check, and the container
does not start. The apply then rolls back, and the add-on's log shows HAProxy's message. The generator refuses only
what would break out of its place: a section keyword (`frontend`, `backend`, `listen`, `global`, `defaults` and the
like) at the start of a line.

### Generator defaults

These come from the owner's pfSense HAProxy modernization
([pfsense/FreeBSD-ports#1450](https://github.com/pfsense/FreeBSD-ports/pull/1450)):

- **Threads:** no `nbthread` line, so HAProxy picks the thread count itself.
- **No DH parameters:** both TLS profiles use ECDHE only, and TLS 1.3 has no DHE. So no `tune.ssl.default-dh-param`
  is written, and there is no field for one.
- **IP lists without DNS:** network lists (every `addr` condition) are written to files and loaded with `-n`, so
  HAProxy never tries to resolve an IPv6 entry as a host name. Without `-n` that costs two DNS round trips per entry at
  every check and start.
- **One file per list:** each list is written once per configuration, however many rules use it.

Certificates are chosen by SNI among those the frontend's binds name.

### HTTP/3

An `https` frontend serves HTTP/3 on each UDP port among its binds:

- `quic+fd@<n>` on the port's descriptors, with the same certificates, `alpn h3`;
- an `alt-svc` header on its HTTP responses, so browsers move to HTTP/3. `alt-svc` names a port on the address the
  client already reached, so it names only a UDP port that listens everywhere the frontend's TCP ports do (each place
  they name is among its own); a UDP port that listens elsewhere still serves HTTP/3, unadvertised.

QUIC needs a TLS library with full QUIC support. The official `haproxy:3.2` image has it: `haproxy -vv` lists `+QUIC` and
`-QUIC_OPENSSL_COMPAT`, built with OpenSSL 3.5. The firewall rule for UDP on that port is the administrator's.

### Address aliases (a later slice)

Conditions on addresses (`src`, `hdr_ip` and the others) take networks typed in. Taking an Andaru address alias instead needs `alias-reference`,
which the manifest reserves today. That slice adds three things:

- the property type;
- the alias's current entries written to a settings file, kept current as cert-sync does for certificates;
- an `alias/<id>` bus grant, so the generator swaps the list live over the runtime API (`prepare acl`, `add acl`,
  `commit acl`) without a restart.

### Not in the first slices

- Basic authentication and other secrets.

## Slices

1. **Settings UI** (andaru): `pages`, `object-list`, `reference`, `visibleWhen`, their validation and their screens,
   plus the JSON list binding and `NET_BIND_SERVICE`.
2. **Keeping settings on uninstall** (andaru).
3. **HAProxy** (addons): frontends, rules, backends, the TLS profiles and the certificate swap. It brings the
   generator with its unit tests, the image build, signing and mirror job, the manifest, and lint in the repository's
   CI.
4. **HTTP/3** (addons), with the image's QUIC check.
5. **SPOE** (addons): CrowdSec and custom agents.
6. **Address aliases** (andaru and addons).
7. **Diagnostics** (andaru, then addons): the `diagnostics` manifest section, its runner, API and tab; then Tailscale's
   tools and HAProxy's status.
8. **Lab:**
   - HTTP and HTTPS frontends on a lab box, with an ACME certificate renewed early;
   - the certificate swap: a long download stays open across the renewal, and new handshakes get the new certificate;
   - HTTP/3 from a browser and `curl --http3`;
   - TCP SNI passthrough;
   - backend failover by health check;
   - a CrowdSec ban through the SPOA bouncer.

   The results go into `docs/research/haproxy-lab-qualification.md`.

## Security

- **Certificates:** the add-on sees the certificates its settings name, and the renewal metadata of every
  certificate, once the administrator grants `certificate/renewed`. It never sees another certificate's key.
- **Capabilities:** `NET_BIND_SERVICE` lets the container listen on low ports, on any address of the box, since it
  runs with host networking. It is not exposed by that alone: the firewall decides who reaches those ports, and its
  rules are the administrator's.
- **Custom text:** an administrator who can write settings can write any HAProxy configuration through the custom
  fields, within the container's confinement. That is the point of them. They are marked advanced, and editing them
  needs the same `configuration.write` as any other setting.
- **Untrusted input:** the manifest validates the settings: Andaru checks names, choices, ranges, required fields,
  keys and references against it before the generator runs, and refuses line breaks in single-line fields, so the
  generator never sees settings the manifest refuses. The generator checks only what the manifest cannot express:
  HAProxy's own rules (which conditions a frontend type takes, the arguments a fetch needs), rules across fields, the
  ports and certificates Andaru passes, and whatever could break out of its place: it writes every ordinary setting into
  HAProxy's configuration as a quoted value, or as a line of a list file, and refuses what it cannot quote safely (host
  names, addresses, networks, values with control characters). Custom text is written as given, as the settings above
  say, and the generator only keeps it from opening a section or commenting out what follows it.
