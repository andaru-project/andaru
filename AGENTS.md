# Repository rules

## Localization

Every text a person reads is translatable ([design](docs/superpowers/specs/2026-12-01-localization-design.md)).

- **Web UI:** show text with `t('key', args)` from `web/src/i18n.ts`, and add the English to `web/src/locales/en.json`
  (flat, keys sorted, named by screen and purpose). Counts use plural keys (`key.one`, `key.other`), never `s` suffixes.
  `npm run lint` refuses written text in JSX, in text props and object keys (`label`, `title`, `placeholder`,
  `description`, `aria-label`, `alt`, `error`, `message`, `notice`) and in setters such as `setError` and `setNotice`,
  and any string that reads as a sentence, in every file under `web/src` but tests. No file is exempt, and a test
  refuses `eslint-disable` comments for the rule.
- **Add-ons:** manifest texts are `{"i18n": "key"}` and script messages are `messages.*` keys with arguments;
  `andaru-addon-lint` refuses English.
- **Engine messages:** an error, field error or finding carries its English `message` and a catalog `key` with
  `params` (`writeKeyedError`, `invalidKeyedField`, `FieldError{Key: …}`, `Finding{Key: …}`); the UI shows
  `engine.<key>` from `web/src/locales/en.json`. Keys are string literals, and `internal/catalogcheck` refuses a key
  missing from the catalog, a placeholder without its param, and a message without a key that writes its own English
  (only English from elsewhere, such as `err.Error()`, may go unkeyed). The error `code` stays for clients to branch on.
