# Repository rules

## Localization

Every text a person reads is translatable ([design](docs/superpowers/specs/2026-12-01-localization-design.md)).

- **Web UI:** show text with `t('key', args)` from `web/src/i18n.ts`, and add the English to `web/src/locales/en.json`
  (flat, keys sorted, named by screen and purpose). Counts use plural keys (`key.one`, `key.other`), never `s` suffixes.
  `npm run lint` refuses written text in JSX, in text props and object keys (`label`, `title`, `placeholder`,
  `description`, `aria-label`, `alt`, `error`, `message`, `notice`) and in setters such as `setError` and `setNotice`,
  in every file under `web/src`. `web/eslint/untranslated.json` lists the files written before the rule: it only
  shrinks, and CI refuses a pull request that adds to it.
- **Add-ons:** manifest texts are `{"i18n": "key"}` and script messages are `messages.*` keys with arguments;
  `andaru-addon-lint` refuses English.
- **Engine messages:** carry a stable `code` (and, as the design's last step lands, `params`) beside their English
  `message`, so the UI can render them with `t("engine." + code, params)`.
