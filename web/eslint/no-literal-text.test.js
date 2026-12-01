import { RuleTester } from 'eslint';
import tseslint from 'typescript-eslint';
import { describe, it } from 'vitest';
import rule from './no-literal-text.js';

RuleTester.describe = describe;
RuleTester.it = it;

new RuleTester({ languageOptions: { parser: tseslint.parser, parserOptions: { ecmaFeatures: { jsx: true } } } }).run('no-literal-text', rule, {
  valid: [
    '<Text>{t("a.b")}</Text>',
    '<Button label={t("a")} title={name} />',
    '<Text> — </Text>',
    '<Text>{count} / {total}</Text>',
    '<Title>Andaru</Title>',
    '<Select data={["x"]} value="dark" />',
    '<Modal closeButtonProps={{ "aria-label": t("common.close") }} />',
  ],
  invalid: [
    { code: '<Text>Sign in</Text>', errors: 1 },
    { code: '<Text>{"Sign in"}</Text>', errors: 1 },
    { code: '<TextInput label="Login" />', errors: 1 },
    { code: '<TextInput placeholder={`Name`} />', errors: 1 },
    { code: '<Burger aria-label="Open" />', errors: 1 },
    { code: '<Modal closeButtonProps={{ "aria-label": "Close" }} />', errors: 1 },
  ],
});
