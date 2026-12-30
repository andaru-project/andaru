# Localization

Every text Andaru shows a person can be translated. Product names stay plain: the add-on's `name`, its software's
`application.name`, and Andaru's own.

Add-on manifests are done: every text field takes `{"i18n": "key"}`, and `andaru-addon-lint` refuses English written in a
manifest (#311). This design covers the rest:

1. messages from add-on scripts;
2. Andaru's web UI;
3. the messages the engine sends to the UI: validation errors, preview findings, refusals.

The localization layer ships now, with English its only language (owner, 2026-12-01). Adding a language then means
adding catalogs, with no code changes.

## Locale

- **Which locale:** the account's language, a `language` field in its existing preferences (`/api/v1/session/preferences`,
  the document the client owns; owner, 2026-12-01), only when its user picked one. Otherwise, and on the login
  screen, before anyone is signed in: the language picked in the login screen's small selector, kept in the browser
  (`localStorage`) and on no account, when there is one; else the browser's `navigator.languages`, matched against the
  locales Andaru ships, falling back to `en`.
- **Where it applies:** the web UI resolves every text itself, its own, the engine's and the add-ons', so the engine
  stays locale-free and never needs the user's language (owner, 2026-12-01). The engine sends an add-on's texts as the
  keys the manifest wrote, `{"i18n": key}`, with the add-on's catalogs beside them (`i18n`, by locale); the UI resolves
  each key in the closest locale the add-on ships, falling back to `en` (`addonTexts` in `web/src/i18n.ts`). One request
  carries the page's language: that for pfBlockerNG's catalog of feeds (`GET /api/v1/pfblockerng/catalog?locale=`), as
  pfBlockerNG's Core resolves its own texts. The engine only passes the language on.
- **Formats:** dates, numbers and byte counts go through `Intl` with the chosen locale. Most of that is already in
  `web/src/format.ts`.

## Add-on script messages

Today a render script reports a refusal as `{"path": …, "message": "integers/0: \"x\" is not a whole number"}`, in
English.

- **The shape:** a message becomes a key with arguments: `"message": {"i18n": "messages.notWholeNumber", "args":
  {"value": "x"}}`. The add-on's `i18n/<locale>.json` holds `"messages.notWholeNumber": "{value} is not a whole number"`.
  `messages.` keys are the scripts', so no manifest text has to use them.
- **Placeholders:** `{name}` is replaced with the argument as given. Arguments are values (strings or integers), never
  texts, so they are not translated.
- **Refusals:** the engine refuses a plain-string message, as it does any malformed answer. A key the add-on's `en.json`
  lacks, or a placeholder with no argument, fails the script (`ADDON_SCRIPT_FAILED`): the script is wrong, not the
  settings.
- **Resolution:** the finding carries the message's text in every locale the add-on ships (`texts`) and the script's
  arguments (`args`); the UI fills the closest locale's. The engine fills the English only for logs and the CLI.
- **`log` actions:** these write to the add-on's journal and stay English, like every log line. Logs are records for
  diagnosis, not texts shown to explain something.

## Andaru's web UI

- **Catalogs:** `web/src/locales/<locale>.json` are flat key-to-string maps, like the add-ons' files. `en.json` holds
  every key. Keys are named by screen and purpose: `addons.update.install`, `common.save`.
- **Translation function:** `t(key, args)` from a small module of our own. It does `{name}` placeholders and plurals
  through `Intl.PluralRules`, with keys such as `addons.count.one` and `addons.count.other`. It adds no dependency. The
  UI's needs are labels, sentences with values and counts, which this covers. If a translator later needs ICU select or
  nested plurals, `@formatjs/intl` can replace it behind the same `t`.
- **Guard:** a local lint rule (written to ESLint's rule API, run by oxlint) refuses written text as JSX text; in
  `label`, `title`, `placeholder`, `description`, `aria-label`, `alt`, `error`, `message` and `notice`, as props or
  object keys; and as the argument of state setters that show text (`setError`, `setNotice` and the like). It covers
  every file under `web/src` but tests, so a new file is guarded from its first line; anywhere else it refuses a
  string that reads as a sentence. No file is exempt, and a test refuses disable comments (`eslint-disable`,
  `oxlint-disable`) for the rule. Text without a letter (separators, numbers) and an explicit list of product names
  and codes (such as PPP) pass.
- **Typed keys:** `t()` takes only a key of `en.json`, or the base of a plural family (`x` for `x.one` and
  `x.other`), with exactly the arguments its text names, and `count: number` for a family. A union of keys, as a
  ternary builds, must be given arguments when any of them has placeholders, and is checked against any one key's. The types come from
  `web/src/catalogArgs.ts`, which `web/scripts/catalog-types.mjs` (`npm run catalog:types`) writes from `en.json`; a
  test regenerates it in memory and fails when the checked-in file is stale. `npm run build` regenerates it first;
  `npm run typecheck` checks the file as it is, so that CI sees a stale one. A key built at runtime is a template
  whose varying part has a union type, so the compiler still checks every key it can build; `engineText` resolves the
  engine's keys through an untyped lookup.
- **Unused keys:** a test fails on an `en.json` entry no code uses: one whose key is no string in `web/src` outside tests, matches
  no template there that starts as a key does (each `${…}` matching anything), and is no plural form of a used base.
  `engine.*` keys are the engine's, which `internal/catalogcheck` guards.
- **Tests:** tests keep asserting English text, which `en.json` provides, so they still read as the page does.

## Engine messages

These include field errors, preview findings, refusals and lifecycle errors. They already carry a stable `code` (such as
`ADDON_IMAGE_NOT_STAGED`), or a `path` for field errors, but their meaning is in the English `message`.

- **The shape:** each message gains `key`, its name in the catalog, and `params`, the values it names. The UI renders it
  with `engineText({ key, params, message })`, which looks up `engine.<key>`. The `key` is separate from the error `code`: a code is part of the API contract that
  clients branch on (`NOT_FOUND`), and one code carries many messages ("The instance does not exist.", "The client is
  not connected."), so each message gets its own key while the code stays as it is. Field errors and findings carry
  `key` and `params` the same way.
- **The English message stays:** it is the English rendering, for the CLI, logs and older clients. Nothing parses it.
  A message without a key, or with one an older UI does not know, shows its English.
- **The UI translates at its boundary:** `ApiClient` renders the message of an error, its field errors and the
  preview's findings as they arrive, so screens keep showing `.message`.
- **A guard:** a Go test (`internal/catalogcheck`) parses the engine's source. A message type is any struct with
  `Key`, `Message` and `Params` fields, so a new one is checked without being listed. Every key is a string literal
  with an `engine.<key>` entry in `web/src/locales/en.json` (or its plural forms), every placeholder of that English is
  among the message's params, and a literal English message matches the catalog. A message without a key may carry
  only English from elsewhere (an error's text, a remote service, an add-on): one that writes a string literal fails.
  Helpers are followed to their callers, closures within their own function, so a new helper needs no list either.

This was the largest part: about 1,500 messages, moved by package (andaru#324 to andaru#330, then the guard's
refusal of unkeyed text). A message without a key falls back to its English `message`. The guard follows written
English into a local variable and through a `fmt.Sprintf` format a helper takes; its limit is English held further
away, in an error (`errors.New("…")` sent as `err.Error()`) or a table read by index, which passes as English from
elsewhere.

## Order

1. **Script messages.** The contract, the engine's checks and HAProxy's scripts. This is small and closes the
   add-ons.
2. **The web UI's own strings,** by screen. The lint guard is on from the first PR, for the screens already moved.
3. **Engine codes,** by package. Then add-on texts resolved in the UI, and the language picker, which offers the
   shipped locales: `en` alone for now.

## Decisions

- **The account's language** is a field of its existing preferences, set only when its user picks one; until then, and
  on the login screen, it is the browser's (owner, 2026-12-01).
- **The picker** is one selector, on the login screen and on the Session page. The login screen's keeps the pick in
  the browser. The Session page's also saves it as the account's `language`, which sign-in applies by making it the
  browser's pick, so the login screen then offers it too. A pick reloads the page in the new locale.
- **Add-on keys** cannot be checked by the compiler, as the UI's own are: the engine checks them when the catalog
  loads (every key in `en.json`, every locale's keys in `en.json`, a translation naming only its English's
  placeholders), and `andaru-addon-lint` refuses a text written in English instead of a key (owner, 2026-12-01).
- **Only `en` ships** for now, but the layer ships whole: every text goes through it, so a translation is a catalog to
  add (owner, 2026-12-01).
