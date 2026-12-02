# Repository rules

## Localization

Every text a person reads is translatable ([design](docs/superpowers/specs/2026-12-01-localization-design.md)).

- **Web UI:** show text with `t('key', args)` from `web/src/i18n.ts`, and add the English to `web/src/locales/en.json`
  (flat, keys sorted, named by screen and purpose). Counts use plural keys (`key.one`, `key.other`), never `s` suffixes.
  `npm run lint` refuses written text in JSX, in text props and object keys (`label`, `title`, `placeholder`,
  `description`, `aria-label`, `alt`, `error`, `message`, `notice`) and in setters such as `setError` and `setNotice`,
  and any string that reads as a sentence, in every file under `web/src` but tests. No file is exempt, and a test
  refuses `eslint-disable` comments for the rule.
  The compiler holds every `t()` call to the catalog: its key (a plural family by its base) and its arguments come
  from `web/src/catalogArgs.ts`, which `npm run catalog:types` writes from `en.json`; a test fails when it is stale,
  and another fails on a key no code uses.
- **Add-ons:** manifest texts are `{"i18n": "key"}` and script messages are `messages.*` keys with arguments;
  `andaru-addon-lint` refuses English. The engine never resolves them: it ships each manifest's catalogs beside its
  keys, and a script message's texts with its arguments, and the UI resolves them (`addonTexts`, `engineText`).
- **Engine messages:** a message for the user is a `*msg.Error` (`internal/msg`): a `msg.Key` constant naming
  `engine.<key>` in `web/src/locales/en.json` and its `Params`; its English for logs, the CLI and operators is that
  catalog's text, which Go reads from the same file (`web/src/locales`, embedded) ([design](docs/superpowers/specs/2026-12-01-engine-message-type-design.md)). Helpers take it
  (`writeMessage`, `invalidMessage`, `failure`, `fault`, `find`); text from elsewhere (an error from a library, a
  remote service or an add-on) travels as the `{detail}` of a keyed message (`msg.Wrap`). The web UI renders the key,
  and the engine's English only for a key it does not know. Logs are not localized. `internal/catalogcheck` refuses a key that is
  not a constant, a constant missing from the catalog, an `engine.` catalog entry no constant names, a literal params
  map missing a placeholder of its text, and a message (any struct with `Key`, `Message` and `Params`) built without
  its key.

## Secrets

- **Typed secrets** ([#381](https://github.com/andaru-project/andaru/issues/381)): new code carries a secret in the
  types of `internal/secret`, never in a `string`. A reference to a stored secret is a `secret.Secret`; a loaded one
  is a `secret.RevealedSecret` (from `Secret.Reveal`, or `secret.Labelled` for a credential with no stored name); its
  value is a `secret.RevealedSecretValue` (from `RevealedSecret.Value`), which helpers take as it is. Each prints,
  logs and serializes as a marker, never the value. Only the final call into a library converts the value,
  `string(v)`. `internal/secretcheck` (run by `go test`) refuses revealing a secret, taking its value, converting the
  value and building one from a plain string anywhere but the call sites on its allowlist; adding a site there is a
  reviewed change.
