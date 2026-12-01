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
    '<Text>{`${a} · ${b}`}</Text>',
    '<Image alt="" />',
    '<Comp props={{ [label]: "Hello" }} />',
    'setError("")',
    'setSelected("Interfaces")',
    'setStatus("loading")',
    'import x from "Some Module"',
    'console.error("Could not load the thing")',
    't("Some key with spaces")',
    'type Mode = "Some mode name"',
    '<div className="Card header" />',
    'const headers = { "Content-Type": "application/json" }',
    'const id = "rule-1"',
    '<Title>{flag ? "Andaru" : "Netplane"}</Title>',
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
    { code: '<Burger aria-label={open ? "Close" : "Open"} />', errors: 1 },
    { code: '<Badge>{ok ? "Connected" : "Connection lost"}</Badge>', errors: 1 },
    { code: '<Text>{`Preview: ${x}`}</Text>', errors: 1 },
    { code: '<Text>{x && "Shown"}</Text>', errors: 1 },
    { code: '<Text>{`${name || "Unknown"}`}</Text>', errors: 1 },
    { code: '<Image alt="Logo" />', errors: 1 },
    { code: '<TextInput error="Required" />', errors: 1 },
    { code: 'const schemes = [{ value: "auto", label: "System" }];', errors: 1 },
    { code: 'setSaveError("Could not save.")', errors: 1 },
    { code: 'setNotice(`Saved ${name}.`)', errors: 1 },
    { code: 'notifications.show({ message: "Done" })', errors: 1 },
    { code: 'function check() { return "Choose at least one ingress zone."; }', errors: 1 },
    { code: 'const labels = { applied: "Applied and confirmed" }', errors: 1 },
    { code: 'throw new Error("Application root is missing.")', errors: 1 },
    { code: 'setErrors(new Map([["name", "Enter a name."]]))', errors: 1 },
    { code: 'form.setFieldError("name", "Required")', errors: 1 },
    { code: 'const why = `Could not apply ${n} changes`', errors: 1 },
  ],
});
