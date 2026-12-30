import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

const web = resolve(import.meta.dirname, '..');

const cases = {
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
    'setErrors(new Map())',
    'setErrors({ name: t("form.required") })',
    'setClearMessage({ color: "green", text: t("upnp.clear.done") })',
    'const states = { error: { color: "red", label: t("updates.state.error") } }',
    'import x from "Some Module"',
    'console.error("Could not load the thing")',
    't("Some key with spaces")',
    'type Mode = "Some mode name"',
    '<div className="Card header" />',
    'const headers = { "Content-Type": "application/json" }',
    'const id = "rule-1"',
    'const icon = "M3 3h10v10H3z M5 5 L9 9"',
    'const path = `M ${x} ${y} L${a} ${b}Z`',
    'const pair = "A B"',
    'const x = { label: "PPP" }',
    'const h = "GET /api/v1/config"',
    'const rate = `${n} kbps`',
    'const ct = { "Content-Type": "application/json" }',
    '<Text>{"UTC (+00:00)"}</Text>',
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
    { code: 'setErrors({ name: "Required" })', errors: 1 },
    { code: 'setErrors(new Map([["name", "Required"]]))', errors: 1 },
    { code: 'const why = `Could not apply ${n} changes`', errors: 1 },
    { code: 'const said = `This ${what} was changed by someone else.`', errors: 1 },
    { code: '<Loader aria-label={`Loading ${what}`} />', errors: 1 },
    { code: 'function f() { return "SMTP host cannot contain whitespace."; }', errors: 1 },
    { code: 'const m = "A username requires a password."', errors: 1 },
    { code: 'const m = `${n} changes could not be applied.`', errors: 1 },
    { code: '<Table.Td data-label="Saved version" />', errors: 1 },
    { code: '<Select nothingFoundMessage="No zones match this search" />', errors: 1 },
    { code: '<Button>OK</Button>', errors: 1 },
  ],
};

// Each case is a file of its own, and oxlint reads them all in one run, with the rule as npm run lint loads it.
const folder = mkdtempSync(join(tmpdir(), 'no-literal-text-'));
afterAll(() => rmSync(folder, { recursive: true }));
const name = (kind, i) => `${kind}-${i}.tsx`;
writeFileSync(join(folder, '.oxlintrc.json'), JSON.stringify({
  jsPlugins: [resolve(web, 'eslint/plugin.js')],
  categories: { correctness: 'off' },
  rules: { 'andaru/no-literal-text': 'error' },
}));
cases.valid.forEach((code, i) => writeFileSync(join(folder, name('valid', i)), code));
cases.invalid.forEach(({ code }, i) => writeFileSync(join(folder, name('invalid', i)), code));
const run = spawnSync(resolve(web, 'node_modules/.bin/oxlint'), ['--format', 'json', '.'], { cwd: folder, encoding: 'utf8' });
const report = JSON.parse(run.stdout);
const found = (file) => report.diagnostics.filter((d) => d.filename === file).map((d) => d.code);

it('reads every case', () => {
  expect(report.number_of_files).toBe(cases.valid.length + cases.invalid.length);
});

describe('valid', () => {
  it.each(cases.valid.map((code, i) => [code, name('valid', i)]))('%s', (_, file) => {
    expect(found(file)).toEqual([]);
  });
});

describe('invalid', () => {
  it.each(cases.invalid.map(({ code, errors }, i) => [code, name('invalid', i), errors]))('%s', (_, file, errors) => {
    expect(found(file)).toEqual(Array(errors).fill('andaru(no-literal-text)'));
  });
});
