# Richer add-ons, slice 1: settings pages, and the HAProxy add-on

**Spec:** [2026-11-30-addon-settings-haproxy-design.md](../specs/2026-11-30-addon-settings-haproxy-design.md),
approved by the owner on 2026-11-30.

**Goal:** HAProxy is installable from the catalog. Its frontends, backends and servers are edited on tabbed settings
pages, and a renewed certificate goes live without a restart.

## PRs

| PR | Repository | Content | Depends on |
| --- | --- | --- | --- |
| 1a | andaru | Manifest additions, settings validation, render, the add-on API view | — |
| 1b | andaru | The settings screens: tabs, lists, references, conditional fields | 1a |
| 2 | andaru | Keep or delete settings on uninstall | 1a |
| 3a | addons | `haproxy/`: the generator and its tests, the Containerfile, and the image build, sign and mirror job | — |
| 3b | addons | The HAProxy manifest, with `ADDON_LINT` moved to an Andaru commit that has 1a | 1a, 3a |
| 4 | addons | HTTP/3, with the image's QUIC check | 3a |
| 5 | addons | SPOE: CrowdSec and custom agents | 3a |

Each PR gets its own review round. 3a can be built alongside 1a: it follows the spec's binding contract, not 1a's
code.

## Calls

1. **Manifest (1a), `internal/addon/manifest.go`.**
   - `Manifest.Pages []Page`, where a `Page` is `{name, title, description?, properties[]}`. The rules:
     - page names are unique and match the property name pattern;
     - every listed property exists, at the top level only;
     - no property is on two pages.
   - `Property` gains:
     - `Items []Property`, `Key`, `Columns` for `object-list`;
     - `List` for `reference`;
     - `VisibleWhen *Condition{Property, In []string}` on any property.
   - `object-list` rules:
     - `items` are non-empty;
     - `key` names a required `string` item with no `visibleWhen`;
     - `columns` name items;
     - nesting is limited to two list levels;
     - items take no `binding`, and may have a `default`, which materializes in each row;
     - `secret-reference` items are refused;
     - `minItems` and `maxItems` are checked as `validateCardinality` does.
   - `reference` names a top-level `object-list` by JSON Pointer (`/backends`) and has no default. An optional
     `where: {property, in}` limits it to rows whose enum field has one of the values; saving checks it.
   - `EnumOption` gains an optional `group` (a Text). The UI groups a long enum by it and makes it searchable.
   - `visibleWhen` is one condition or a list of them, all of which must hold. Each `property` names a sibling `enum` or `boolean`. Each value of `in` is one of that enum's options, or
     `"true"`/`"false"`. There are no cycles: a property may not depend on one that is itself conditional.
   - `deprecated: {note?, replacement?}` on a property or an enum option, and `advanced: true` on a property.
   - A `text` property type: multi-line, `maxLength`, no NUL. It is the only type that allows newlines.
   - A `file` binding with `format: "json"` is allowed on an `object-list` only. Its `name` follows the secret file
     name pattern and shares that namespace.
   - The `unprivileged` profile may list `NET_BIND_SERVICE`, and only that capability.
2. **Settings (1a), `internal/addon/settings.go`.**
   - `validateValue` recurses into `object-list` rows: each row is a JSON object with only declared items, and keys
     are unique.
   - Visibility is evaluated per object, against the row's own values with defaults applied. A hidden property is
     dropped from the output and never validated or required. A hidden property that is present in the input is
     dropped silently, since a UI that switches mode leaves stale values behind.
   - After the values check out, `reference` values are checked against the referenced list's keys. The error sits at
     the reference's path.
   - Row errors use full pointers (`/backends/2/servers/0/port`).
   - Defaults materialize inside rows too.
   - Deleting or renaming a referenced row needs no special path: the reference then fails validation, and the error
     names the referencing field.
3. **Render (1a), `internal/render/addons.go`.**
   - An `object-list` with a JSON `file` binding becomes `/run/andaru-addons/<slug>/settings/<name>.json` (`0400`,
     owned by the container's UID, as secrets are). The directory is mounted read-only at `/run/andaru/settings`.
   - A `certificate-reference` inside a list writes its files under `certs/` with a name derived from the certificate
     ID: `cert-<id>.crt`, `.key`, `.pem`.
   - In the JSON, that value becomes `{"id": …, "cert": …, "key": …, "bundle": …}`, holding container paths.
   - cert-sync's add-on file set gains these files, so a renewal rewrites them.
   - `NET_BIND_SERVICE` renders as `AddCapability=NET_BIND_SERVICE`.
4. **API (1a).** `GET /api/v1/addons/{slug}` already serves the manifest's properties. It now serves `pages` and the
   new property fields as they are. The web types follow in 1b.
5. **Web (1b).**
   - `AddonPropertyForm` renders `pages` as tabs.
   - An `object-list` shows as a table of its `columns`, with add, edit and delete. Rows are edited in a dialog that
     reuses the property form recursively, with a nested list's table inside.
   - A `reference` is a select over the list's current keys, including rows not saved yet.
   - `deprecated` shows a badge with the replacement, and deprecated options are listed last. A saved value that
     uses one raises a notice on the add-on page. `advanced` fields go into a collapsed Advanced section, and `text`
     is a monospaced multi-line editor.
   - An enum with options in `group`s, or with more than 10 options, is a searchable select grouped by `group`.
   - `visibleWhen` hides fields live.
   - Engine errors are mapped onto the row and field they name.
   - Front-end copy review; screenshots in the PR.
6. **Uninstall (2).**
   - `DELETE /api/v1/config/addons/{id}?settings=keep|delete`, which is required.
   - `keep` sets `"installed": false` and keeps the `addon:<id>` scope. Render, bus grants, cert-sync and
     add-on-image retention skip such entries.
   - Install of a kept entry stages the image and sets `installed: true` through the normal save path, which validates
     the kept settings against the manifest being installed.
   - The web uninstall dialog asks the question.
7. **HAProxy (3a, 3b).**
   - `andaru-haproxy` (Go, static) follows the spec's generator defaults (no `nbthread`, no DH parameters, IP lists
     loaded with `-n`, each list written once). It reads `/run/andaru/settings/*.json`, writes and checks the configuration, runs
     `haproxy`, and swaps certificates over the runtime API on `certificate/renewed`. It reads the bus over the
     socket and token in `ANDARU_BUS_*`.
   - The rule conditions come from `haproxy/acl/catalog.json`, which covers every rule-context fetch of
     `haproxy -dKsmp`, each offered or excluded. A script generates the manifest's condition fields from it, and CI
     fails on drift (the spec's "Conditions generated from HAProxy").
   - Unit tests: the generated configuration of a fixture setting, quoting of hostile input, and the certificate swap
     against a fake runtime socket.
   - The image: upstream `haproxy:3.2`, with the binary added, built for amd64 and arm64, signed with cosign and
     mirrored to Quay, as Andaru's release images are.

## Lab, after 1a, 1b, 3b, 4 and 5 merge

The spec's lab list, on a nightly with the published catalog entry. The results go into
`docs/research/haproxy-lab-qualification.md`.

## Not in this slice

Address aliases and diagnostics (the spec's slices 6 and 7), the spec's "Not in the first slices" list, and reload
on settings changes.
